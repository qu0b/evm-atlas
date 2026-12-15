//! Stage-3 research prototype: static ABI calldata parameter type inference.
//!
//! This self-contained integration test explores how far a small abstract interpreter over the
//! existing `disassemble` + `ControlFlowGraph` + `analyze_bytecode` pipeline can recover canonical
//! Solidity parameter types from hand-assembled Solidity/Vyper-style function bodies.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, VecDeque};

const MAX_BLOCK_VISITS: usize = 4;
const MAX_STEPS: usize = 4096;
const MAX_QUEUE: usize = 2048;
const MAX_STACK: usize = 256;
/// Upper bound on inferred parameter positions so an adversarial aligned
/// `CALLDATALOAD` offset or huge `CALLDATASIZE` guard can never allocate a
/// multi-gigabyte parameter vector.
const MAX_INFERRED_ARGS: usize = 64;

/// Minimal 256-bit unsigned integer (four big-endian `u64` limbs) used only by this prototype.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = U256([0, 0, 0, 0]);
    const ONE: Self = U256([0, 0, 0, 1]);
    const MAX: Self = U256([u64::MAX; 4]);

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, chunk) in bytes.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(chunk);
            limbs[i] = u64::from_be_bytes(buf);
        }
        Self(limbs)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 {
            Some(self.0[3])
        } else {
            None
        }
    }

    fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in (0..4).rev() {
            let lhs = self.0[i] as u128;
            let rhs_plus_borrow = rhs.0[i] as u128 + borrow;
            if lhs >= rhs_plus_borrow {
                out[i] = (lhs - rhs_plus_borrow) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - rhs_plus_borrow) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn and(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn shl(self, bits: usize) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        if bits == 0 {
            return self;
        }
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + word_shift;
            if src >= 4 {
                continue;
            }
            let mut value = self.0[src] << bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                value |= self.0[src + 1] >> (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn shr(self, bits: usize) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        if bits == 0 {
            return self;
        }
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            if i < word_shift {
                continue;
            }
            let src = i - word_shift;
            let mut value = self.0[src] >> bit_shift;
            if bit_shift > 0 && src > 0 {
                value |= self.0[src - 1] << (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn low_bits_mask(width: usize) -> Self {
        if width >= 256 {
            Self::MAX
        } else {
            Self::ONE.shl(width).sub(Self::ONE)
        }
    }

    fn high_bytes_mask(nbytes: usize) -> Self {
        if nbytes == 0 {
            Self::ZERO
        } else if nbytes >= 32 {
            Self::MAX
        } else {
            Self::MAX.shl(256 - 8 * nbytes)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParamType {
    Bool,
    Uint(u16),
    Int(u16),
    Address,
    Bytes(u16),
    DynamicBytes,
    DynamicUint256Array,
}

impl ParamType {
    fn canonical(self) -> String {
        match self {
            ParamType::Bool => "bool".to_string(),
            ParamType::Uint(bits) => format!("uint{bits}"),
            ParamType::Int(bits) => format!("int{bits}"),
            ParamType::Address => "address".to_string(),
            ParamType::Bytes(n) => format!("bytes{n}"),
            ParamType::DynamicBytes => "bytes".to_string(),
            ParamType::DynamicUint256Array => "uint256[]".to_string(),
        }
    }

    fn specificity(self) -> u8 {
        match self {
            ParamType::Uint(_) => 1,
            ParamType::Int(_) | ParamType::Bytes(_) => 2,
            ParamType::Bool => 3,
            ParamType::Address => 4,
            ParamType::DynamicBytes | ParamType::DynamicUint256Array => 5,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ArgTypeState {
    kind: Option<ParamType>,
    dynamic_bytes: bool,
    dynamic_array: bool,
}

impl ArgTypeState {
    fn refine(&mut self, ty: ParamType) {
        let Some(current) = self.kind else {
            self.kind = Some(ty);
            return;
        };
        let chosen = match (current, ty) {
            (ParamType::Uint(a), ParamType::Uint(b)) => ParamType::Uint(a.min(b)),
            (ParamType::Int(a), ParamType::Int(b)) => ParamType::Int(a.min(b)),
            (ParamType::Bytes(a), ParamType::Bytes(b)) => ParamType::Bytes(a.min(b)),
            (current, new) if new.specificity() > current.specificity() => new,
            (current, _) => current,
        };
        self.kind = Some(chosen);
    }

    fn resolve(&self) -> String {
        if self.dynamic_array {
            return ParamType::DynamicUint256Array.canonical();
        }
        if self.dynamic_bytes {
            return ParamType::DynamicBytes.canonical();
        }
        self.kind
            .map(ParamType::canonical)
            .unwrap_or_else(|| ParamType::Uint(256).canonical())
    }
}

#[derive(Clone, Debug, Default)]
struct InferenceEvidence {
    args: BTreeMap<usize, ArgTypeState>,
    min_args: usize,
}

impl InferenceEvidence {
    fn touch(&mut self, idx: usize) {
        if idx < MAX_INFERRED_ARGS {
            self.args.entry(idx).or_default();
        }
    }

    fn refine(&mut self, idx: usize, ty: ParamType) {
        if idx < MAX_INFERRED_ARGS {
            self.args.entry(idx).or_default().refine(ty);
        }
    }

    fn refine_from_mask(&mut self, idx: usize, mask: U256) {
        if idx >= MAX_INFERRED_ARGS || mask == U256::ZERO || mask == U256::MAX {
            return;
        }
        if mask == U256::ONE {
            self.refine(idx, ParamType::Bool);
            return;
        }
        if let Some(width) = (8..=248)
            .step_by(8)
            .find(|&width| mask == U256::low_bits_mask(width))
        {
            if width == 160 {
                self.refine(idx, ParamType::Address);
            } else {
                self.refine(idx, ParamType::Uint(width as u16));
            }
            return;
        }
        if let Some(nbytes) = (1usize..32).find(|&nbytes| mask == U256::high_bytes_mask(nbytes)) {
            self.refine(idx, ParamType::Bytes(nbytes as u16));
        }
    }

    fn mark_dynamic_bytes(&mut self, idx: usize) {
        if idx < MAX_INFERRED_ARGS {
            self.args.entry(idx).or_default().dynamic_bytes = true;
        }
    }

    fn mark_dynamic_array(&mut self, idx: usize) {
        if idx < MAX_INFERRED_ARGS {
            self.args.entry(idx).or_default().dynamic_array = true;
        }
    }

    fn record_min_total_calldata(&mut self, total_bytes: u64) {
        let payload = total_bytes.saturating_sub(4);
        let words = payload.saturating_add(31) / 32;
        let args = usize::try_from(words)
            .unwrap_or(usize::MAX)
            .min(MAX_INFERRED_ARGS);
        self.min_args = self.min_args.max(args);
    }

    fn finish(&self) -> Vec<String> {
        let max_seen = self
            .args
            .keys()
            .next_back()
            .map(|&idx| idx.saturating_add(1))
            .unwrap_or(0);
        let arg_count = self.min_args.max(max_seen).min(MAX_INFERRED_ARGS);
        (0..arg_count)
            .map(|idx| {
                self.args
                    .get(&idx)
                    .map(ArgTypeState::resolve)
                    .unwrap_or_else(|| ParamType::Uint(256).canonical())
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InferredFunctionParams {
    param_types: Vec<String>,
}

impl InferredFunctionParams {
    fn signature_hint(&self, selector: &str) -> String {
        format!("fn_{selector}({})", self.param_types.join(","))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AbsVal {
    Unknown,
    Const(U256),
    CallDataSize,
    CallDataRemaining(u64),
    CallDataWord { idx: usize, mask: Option<U256> },
    DynamicPtr { idx: usize, offset: u64 },
    DynamicLen { idx: usize },
    DynamicArraySize { idx: usize },
    DynamicElement { idx: usize },
    IsZero(Box<AbsVal>),
    ShiftLeft { shift: u64, inner: Box<AbsVal> },
    ShiftRight { shift: u64, inner: Box<AbsVal> },
}

struct StepState<'a> {
    stack: Vec<AbsVal>,
    evidence: &'a mut InferenceEvidence,
}

impl StepState<'_> {
    fn pop(&mut self) -> AbsVal {
        self.stack.pop().unwrap_or(AbsVal::Unknown)
    }

    fn push(&mut self, value: AbsVal) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(value);
    }

    fn step(&mut self, insn: &Instruction) {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => self.push(AbsVal::Const(U256::ZERO)),
            0x60..=0x7f => {
                let value = match insn.imm_as_word32() {
                    Some(bytes) => AbsVal::Const(U256::from_be_bytes(bytes)),
                    None => AbsVal::Unknown,
                };
                self.push(value);
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if self.stack.len() > depth {
                    let value = self.stack[self.stack.len() - 1 - depth].clone();
                    self.push(value);
                } else {
                    self.push(AbsVal::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if self.stack.len() > depth {
                    let top = self.stack.len() - 1;
                    self.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = self.pop();
            }
            0x36 => self.push(AbsVal::CallDataSize),
            0x35 => self.step_calldataload(),
            0x37 => self.step_calldatacopy(),
            0x01 => self.step_add(),
            0x02 => self.step_mul(),
            0x03 => self.step_sub(),
            0x05 => self.step_sdiv(),
            0x07 => self.step_smod(),
            0x0b => self.step_signextend(),
            0x10 => self.step_lt(),
            0x11 => self.step_gt(),
            0x12 => self.step_slt(),
            0x13 => self.step_sgt(),
            0x14 => self.step_eq(),
            0x15 => self.step_iszero(),
            0x16 => self.step_and(),
            0x1b => self.step_shl(),
            0x1c => self.step_shr(),
            0x1d => self.step_sar(),
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(AbsVal::Unknown);
                }
            }
        }
    }

    fn step_calldataload(&mut self) {
        let offset = self.pop();
        let result = match offset {
            AbsVal::Const(value) => match value.to_u64() {
                Some(off) if off >= 4 && (off - 4).is_multiple_of(32) => {
                    match usize::try_from((off - 4) / 32) {
                        Ok(idx) if idx < MAX_INFERRED_ARGS => {
                            self.evidence.touch(idx);
                            AbsVal::CallDataWord { idx, mask: None }
                        }
                        _ => AbsVal::Unknown,
                    }
                }
                // Offsets below 4 address the selector/prefix, and unaligned
                // offsets are never ABI head words.
                _ => AbsVal::Unknown,
            },
            AbsVal::CallDataWord { idx, .. } => AbsVal::DynamicLen { idx },
            AbsVal::DynamicPtr { idx, offset } => {
                if offset == 0 {
                    AbsVal::DynamicLen { idx }
                } else {
                    self.evidence.mark_dynamic_array(idx);
                    AbsVal::DynamicElement { idx }
                }
            }
            AbsVal::DynamicElement { idx } => {
                self.evidence.mark_dynamic_array(idx);
                AbsVal::Unknown
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_calldatacopy(&mut self) {
        let _dest = self.pop();
        let offset = self.pop();
        let size = self.pop();
        // A scaled length (`len * 32`) is array-copy evidence, not bytes evidence.
        if let AbsVal::DynamicArraySize { idx } = &size {
            self.evidence.mark_dynamic_array(*idx);
            return;
        }
        match &offset {
            AbsVal::DynamicPtr { idx, offset } if *offset >= 32 => {
                self.evidence.mark_dynamic_bytes(*idx);
            }
            AbsVal::CallDataWord { idx, .. } | AbsVal::DynamicElement { idx } => {
                self.evidence.mark_dynamic_bytes(*idx);
            }
            _ => {}
        }
    }

    fn step_add(&mut self) {
        let a = self.pop();
        let b = self.pop();
        let result = match (a, b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => AbsVal::Const(x.add(y)),
            (AbsVal::CallDataWord { idx, mask }, AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::CallDataWord { idx, mask }) => match c.to_u64() {
                Some(4) => AbsVal::DynamicPtr { idx, offset: 0 },
                Some(0) => AbsVal::CallDataWord { idx, mask },
                _ => AbsVal::Unknown,
            },
            (AbsVal::DynamicPtr { idx, offset }, AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::DynamicPtr { idx, offset }) => match c.to_u64() {
                Some(extra) => AbsVal::DynamicPtr {
                    idx,
                    offset: offset.saturating_add(extra),
                },
                None => AbsVal::Unknown,
            },
            (AbsVal::DynamicPtr { idx, offset }, AbsVal::Unknown)
            | (AbsVal::Unknown, AbsVal::DynamicPtr { idx, offset }) => {
                if offset >= 32 {
                    AbsVal::DynamicElement { idx }
                } else {
                    AbsVal::Unknown
                }
            }
            (AbsVal::DynamicElement { idx }, AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::DynamicElement { idx }) => match c.to_u64() {
                Some(_) => AbsVal::DynamicElement { idx },
                None => AbsVal::Unknown,
            },
            (AbsVal::DynamicElement { idx }, AbsVal::Unknown)
            | (AbsVal::Unknown, AbsVal::DynamicElement { idx }) => AbsVal::DynamicElement { idx },
            (AbsVal::CallDataRemaining(k), AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::CallDataRemaining(k)) => match c.to_u64() {
                Some(extra) if extra <= k => AbsVal::CallDataRemaining(k - extra),
                _ => AbsVal::Unknown,
            },
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_mul(&mut self) {
        let a = self.pop();
        let b = self.pop();
        let result = match (&a, &b) {
            (AbsVal::DynamicLen { idx }, AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::DynamicLen { idx })
                if c.to_u64() == Some(32) =>
            {
                self.evidence.mark_dynamic_array(*idx);
                AbsVal::DynamicArraySize { idx: *idx }
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_sdiv(&mut self) {
        let a = self.pop();
        let b = self.pop();
        self.refine_signed_word(&a);
        self.refine_signed_word(&b);
        self.push(AbsVal::Unknown);
    }

    fn step_smod(&mut self) {
        let a = self.pop();
        let b = self.pop();
        self.refine_signed_word(&a);
        self.refine_signed_word(&b);
        self.push(AbsVal::Unknown);
    }

    fn step_sar(&mut self) {
        let _shift = self.pop();
        let value = self.pop();
        self.refine_signed_word(&value);
        self.push(AbsVal::Unknown);
    }

    fn refine_signed_word(&mut self, value: &AbsVal) {
        if let AbsVal::CallDataWord { idx, .. } = value {
            self.evidence.refine(*idx, ParamType::Int(256));
        }
    }

    fn step_sub(&mut self) {
        let a = self.pop();
        let b = self.pop();
        let result = match (a, b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => AbsVal::Const(x.sub(y)),
            (AbsVal::CallDataSize, AbsVal::Const(c)) => match c.to_u64() {
                Some(k) => AbsVal::CallDataRemaining(k),
                None => AbsVal::Unknown,
            },
            (AbsVal::CallDataRemaining(k), AbsVal::Const(c)) => match c.to_u64() {
                Some(extra) if extra <= k => AbsVal::CallDataRemaining(k - extra),
                _ => AbsVal::Unknown,
            },
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_lt(&mut self) {
        let a = self.pop();
        let b = self.pop();
        match (&a, &b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => {
                self.push(bool_const(*x < *y));
            }
            // `1 < x` is the unsigned `x > 1` bool validation guard.
            (AbsVal::Const(one), AbsVal::CallDataWord { idx, .. }) if *one == U256::ONE => {
                self.evidence.refine(*idx, ParamType::Bool);
                self.push(AbsVal::Unknown);
            }
            // `x < 2` constrains an ABI bool to {0, 1}.
            (AbsVal::CallDataWord { idx, .. }, AbsVal::Const(limit))
                if limit.to_u64() == Some(2) =>
            {
                self.evidence.refine(*idx, ParamType::Bool);
                self.push(AbsVal::Unknown);
            }
            _ => {
                if let Some(offset) = calldatasize_offset(&a)
                    && let AbsVal::Const(threshold) = &b
                    && let Some(threshold) = threshold.to_u64()
                {
                    self.evidence
                        .record_min_total_calldata(threshold.saturating_add(offset));
                }
                self.push(AbsVal::Unknown);
            }
        }
    }

    fn step_gt(&mut self) {
        let a = self.pop();
        let b = self.pop();
        match (&a, &b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => {
                self.push(bool_const(*x > *y));
            }
            (AbsVal::CallDataWord { idx, .. }, AbsVal::Const(one)) if *one == U256::ONE => {
                self.evidence.refine(*idx, ParamType::Bool);
                self.push(AbsVal::Unknown);
            }
            _ => {
                if let AbsVal::Const(threshold) = &a
                    && let Some(offset) = calldatasize_offset(&b)
                    && let Some(threshold) = threshold.to_u64()
                {
                    self.evidence
                        .record_min_total_calldata(threshold.saturating_add(offset));
                }
                self.push(AbsVal::Unknown);
            }
        }
    }

    fn step_slt(&mut self) {
        let a = self.pop();
        let b = self.pop();
        match (&a, &b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => {
                self.push(bool_const(signed_less(*x, *y)));
            }
            _ => {
                // Honest calldata lengths are non-negative, so `slt` is also used
                // by Solidity `--via-ir` for `calldatasize - 4` bounds checks.
                if let Some(offset) = calldatasize_offset(&a)
                    && let AbsVal::Const(threshold) = &b
                    && let Some(threshold) = threshold.to_u64()
                {
                    self.evidence
                        .record_min_total_calldata(threshold.saturating_add(offset));
                }
                self.refine_signed_word(&a);
                self.refine_signed_word(&b);
                self.push(AbsVal::Unknown);
            }
        }
    }

    fn step_sgt(&mut self) {
        let a = self.pop();
        let b = self.pop();
        match (&a, &b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => {
                self.push(bool_const(signed_less(*y, *x)));
            }
            _ => {
                if let AbsVal::Const(threshold) = &a
                    && let Some(offset) = calldatasize_offset(&b)
                    && let Some(threshold) = threshold.to_u64()
                {
                    self.evidence
                        .record_min_total_calldata(threshold.saturating_add(offset));
                }
                self.refine_signed_word(&a);
                self.refine_signed_word(&b);
                self.push(AbsVal::Unknown);
            }
        }
    }

    fn step_eq(&mut self) {
        let a = self.pop();
        let b = self.pop();
        match (&a, &b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => {
                self.push(bool_const(x == y));
            }
            (
                AbsVal::CallDataWord {
                    idx: left_idx,
                    mask: left_mask,
                },
                AbsVal::CallDataWord {
                    idx: right_idx,
                    mask: right_mask,
                },
            ) if left_idx == right_idx => {
                if *left_mask == Some(U256::ONE) || *right_mask == Some(U256::ONE) {
                    self.evidence.refine(*left_idx, ParamType::Bool);
                }
                self.push(AbsVal::Unknown);
            }
            // Vyper validates addresses with `shr(160, word) == 0`.
            (AbsVal::ShiftRight { shift, inner }, AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::ShiftRight { shift, inner })
                if *shift == 160 && c.is_zero() =>
            {
                if let AbsVal::CallDataWord { idx, .. } = inner.as_ref() {
                    self.evidence.refine(*idx, ParamType::Address);
                }
                self.push(AbsVal::Unknown);
            }
            _ => self.push(AbsVal::Unknown),
        }
    }

    fn step_iszero(&mut self) {
        let value = self.pop();
        let result = match value {
            AbsVal::Const(c) => bool_const(c.is_zero()),
            AbsVal::IsZero(inner) => {
                if let AbsVal::CallDataWord { idx, mask } = *inner
                    && (mask.is_none() || mask == Some(U256::ONE))
                {
                    self.evidence.refine(idx, ParamType::Bool);
                }
                AbsVal::Unknown
            }
            // `iszero(shr(160, word))` is the Vyper address clamp.
            AbsVal::ShiftRight { shift: 160, inner } => {
                if let AbsVal::CallDataWord { idx, .. } = inner.as_ref() {
                    self.evidence.refine(*idx, ParamType::Address);
                }
                AbsVal::Unknown
            }
            other => AbsVal::IsZero(Box::new(other)),
        };
        self.push(result);
    }

    fn step_and(&mut self) {
        let a = self.pop();
        let b = self.pop();
        let result = match (a, b) {
            (AbsVal::Const(x), AbsVal::Const(y)) => AbsVal::Const(x.and(y)),
            (AbsVal::CallDataWord { idx, mask }, AbsVal::Const(and_mask))
            | (AbsVal::Const(and_mask), AbsVal::CallDataWord { idx, mask }) => {
                self.apply_word_mask(idx, mask, and_mask)
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn apply_word_mask(&mut self, idx: usize, prior: Option<U256>, mask: U256) -> AbsVal {
        self.evidence.touch(idx);
        let combined = match prior {
            Some(previous) => previous.and(mask),
            None => mask,
        };
        // Refine from the effective combined mask so repeated masks cannot
        // widen an already-narrowed parameter (e.g. AND 0xffff then AND 0xff).
        self.evidence.refine_from_mask(idx, combined);
        AbsVal::CallDataWord {
            idx,
            mask: if combined == U256::MAX {
                None
            } else {
                Some(combined)
            },
        }
    }

    fn step_signextend(&mut self) {
        let byte_index = self.pop();
        let value = self.pop();
        let result = match (byte_index, value) {
            (AbsVal::Const(index), AbsVal::CallDataWord { idx, .. }) => {
                if let Some(index) = index.to_u64()
                    && index <= 31
                {
                    let bits = u16::try_from((index + 1) * 8).unwrap_or(256);
                    self.evidence.refine(idx, ParamType::Int(bits));
                }
                AbsVal::CallDataWord { idx, mask: None }
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_shl(&mut self) {
        let shift_value = self.pop();
        let value = self.pop();
        let result = match (shift_value, value) {
            (AbsVal::Const(shift), AbsVal::Const(value)) => match shift.to_u64() {
                Some(bits) => AbsVal::Const(value.shl(shift_to_usize(bits))),
                None => AbsVal::Const(U256::ZERO),
            },
            (AbsVal::Const(shift), val @ AbsVal::CallDataWord { .. }) => match shift.to_u64() {
                Some(0) => val,
                Some(bits) => AbsVal::ShiftLeft {
                    shift: bits,
                    inner: Box::new(val),
                },
                None => AbsVal::Const(U256::ZERO),
            },
            (
                AbsVal::Const(shift),
                AbsVal::ShiftRight {
                    shift: inner_shift,
                    inner,
                },
            ) => match shift.to_u64() {
                Some(bits)
                    if bits == inner_shift && bits > 0 && bits < 256 && bits.is_multiple_of(8) =>
                {
                    let nbytes = ((256 - bits) / 8) as u16;
                    if let AbsVal::CallDataWord { idx, .. } = inner.as_ref() {
                        self.evidence.refine(*idx, ParamType::Bytes(nbytes));
                    }
                    *inner
                }
                Some(bits) if bits >= 256 => AbsVal::Const(U256::ZERO),
                _ => AbsVal::Unknown,
            },
            // `len << 5` is a uint256[] byte-size (`len * 32`), not bytes.
            (AbsVal::Const(shift), AbsVal::DynamicLen { idx }) => match shift.to_u64() {
                Some(5) => {
                    self.evidence.mark_dynamic_array(idx);
                    AbsVal::DynamicArraySize { idx }
                }
                Some(bits) if bits >= 256 => AbsVal::Const(U256::ZERO),
                _ => AbsVal::Unknown,
            },
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_shr(&mut self) {
        let shift_value = self.pop();
        let value = self.pop();
        let result = match (shift_value, value) {
            (AbsVal::Const(shift), AbsVal::Const(value)) => match shift.to_u64() {
                Some(bits) => AbsVal::Const(value.shr(shift_to_usize(bits))),
                None => AbsVal::Const(U256::ZERO),
            },
            (
                AbsVal::Const(shift),
                AbsVal::ShiftLeft {
                    shift: inner_shift,
                    inner,
                },
            ) if shift.to_u64() == Some(inner_shift) => {
                if inner_shift <= 256
                    && let AbsVal::CallDataWord { idx, .. } = inner.as_ref()
                {
                    let kept_bits = 256 - inner_shift as usize;
                    if kept_bits == 160 {
                        self.evidence.refine(*idx, ParamType::Address);
                    } else if kept_bits > 0 && kept_bits < 256 && kept_bits.is_multiple_of(8) {
                        self.evidence
                            .refine(*idx, ParamType::Uint(kept_bits as u16));
                    }
                }
                *inner
            }
            (AbsVal::Const(shift), val @ AbsVal::CallDataWord { idx, .. }) => {
                match shift.to_u64() {
                    Some(0) => val,
                    Some(bits) if bits >= 256 => AbsVal::Const(U256::ZERO),
                    Some(bits) => {
                        // `SHR(shift)` extracts the high `(256 - shift)` bits.
                        if bits.is_multiple_of(8) {
                            let nbytes = (256 - bits) / 8;
                            if (1..=31).contains(&nbytes) {
                                self.evidence.refine(idx, ParamType::Bytes(nbytes as u16));
                            }
                        }
                        AbsVal::ShiftRight {
                            shift: bits,
                            inner: Box::new(val),
                        }
                    }
                    None => AbsVal::Const(U256::ZERO),
                }
            }
            (
                AbsVal::Const(shift),
                AbsVal::ShiftRight {
                    shift: inner_shift,
                    inner,
                },
            ) => match shift.to_u64() {
                Some(0) => AbsVal::ShiftRight {
                    shift: inner_shift,
                    inner,
                },
                Some(bits) => {
                    let total = inner_shift.saturating_add(bits);
                    if total >= 256 {
                        AbsVal::Const(U256::ZERO)
                    } else if let AbsVal::CallDataWord { idx, .. } = inner.as_ref() {
                        if total.is_multiple_of(8) {
                            let nbytes = (256 - total) / 8;
                            if (1..=31).contains(&nbytes) {
                                self.evidence.refine(*idx, ParamType::Bytes(nbytes as u16));
                            }
                        }
                        AbsVal::ShiftRight {
                            shift: total,
                            inner: inner.clone(),
                        }
                    } else {
                        AbsVal::Unknown
                    }
                }
                None => AbsVal::Const(U256::ZERO),
            },
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }
}

fn bool_const(value: bool) -> AbsVal {
    AbsVal::Const(if value { U256::ONE } else { U256::ZERO })
}

fn signed_less(a: U256, b: U256) -> bool {
    let a_negative = a.0[0] & (1u64 << 63) != 0;
    let b_negative = b.0[0] & (1u64 << 63) != 0;
    if a_negative != b_negative {
        a_negative
    } else {
        a < b
    }
}

fn shift_to_usize(bits: u64) -> usize {
    usize::try_from(bits).unwrap_or(usize::MAX)
}

fn calldatasize_offset(value: &AbsVal) -> Option<u64> {
    match value {
        AbsVal::CallDataSize => Some(0),
        AbsVal::CallDataRemaining(k) => Some(*k),
        _ => None,
    }
}

/// Infer canonical ABI parameter types for the function starting at `entry_pc`.
fn infer_function_params(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> InferredFunctionParams {
    let mut evidence = InferenceEvidence::default();
    let Some((start_block_pc, start_insn_idx)) = locate_entry(insns, cfg, entry_pc) else {
        return InferredFunctionParams {
            param_types: evidence.finish(),
        };
    };

    let mut queue = VecDeque::new();
    queue.push_back((start_block_pc, start_insn_idx, Vec::new()));
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut scheduled: BTreeMap<usize, usize> = BTreeMap::new();
    scheduled.insert(start_block_pc, 1);
    let mut steps = 0usize;

    while let Some((block_pc, start_idx, stack)) = queue.pop_front() {
        if steps >= MAX_STEPS {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let visit_count = visits.entry(block_pc).or_insert(0);
        if *visit_count >= MAX_BLOCK_VISITS {
            continue;
        }
        *visit_count += 1;
        steps += 1;

        if start_idx >= block.insn_end {
            continue;
        }
        let mut state = StepState {
            stack,
            evidence: &mut evidence,
        };
        for idx in start_idx..block.insn_end {
            let Some(insn) = insns.get(idx) else {
                break;
            };
            state.step(insn);
        }
        if queue.len() >= MAX_QUEUE {
            continue;
        }
        for edge in &block.edges {
            if queue.len() >= MAX_QUEUE {
                break;
            }
            if let Some(target) = cfg.blocks.get(&edge.target_pc) {
                let pending = scheduled.entry(edge.target_pc).or_insert(0);
                if *pending >= MAX_BLOCK_VISITS {
                    continue;
                }
                *pending += 1;
                queue.push_back((edge.target_pc, target.insn_start, state.stack.clone()));
            }
        }
    }

    InferredFunctionParams {
        param_types: evidence.finish(),
    }
}

fn locate_entry(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> Option<(usize, usize)> {
    if let Some(block) = cfg.blocks.get(&entry_pc) {
        return Some((entry_pc, block.insn_start));
    }
    for block in cfg.blocks.values() {
        if entry_pc < block.start_pc || entry_pc >= block.end_pc {
            continue;
        }
        for (idx, insn) in insns
            .get(block.insn_start..block.insn_end)?
            .iter()
            .enumerate()
        {
            if insn.pc == entry_pc {
                return Some((block.start_pc, block.insn_start + idx));
            }
        }
    }
    None
}

/// Tiny two-pass assembler for hand-assembled test function bodies.
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, opcode: u8) {
        self.code.push(opcode);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.op(0x5f);
            return;
        }
        let len = bytes.len().min(32);
        self.op(0x5f + len as u8);
        self.raw(&bytes[..len]);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes(&bytes[first..]);
    }

    fn push_word(&mut self, bytes: [u8; 32]) {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(32);
        if first == 32 {
            self.op(0x5f);
        } else {
            self.push_bytes(&bytes[first..]);
        }
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn jumpdest(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61);
        let fixup_pos = self.code.len();
        self.raw(&[0, 0]);
        self.fixups.push((fixup_pos, name.to_string()));
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = self.labels.get(&name).copied().unwrap_or(0);
            let target = u16::try_from(target).unwrap_or(0).to_be_bytes();
            self.code[pos] = target[0];
            self.code[pos + 1] = target[1];
        }
        self.code
    }
}

fn push_low_mask(asm: &mut Asm, bits: usize) {
    let nbytes = bits / 8;
    let mut bytes = [0xffu8; 32];
    bytes[..32 - nbytes].fill(0);
    asm.push_word(bytes);
}

fn push_high_bytes_mask(asm: &mut Asm, nbytes: usize) {
    let mut bytes = [0u8; 32];
    bytes[..nbytes].fill(0xff);
    asm.push_word(bytes);
}

fn emit_calldata_guard(asm: &mut Asm, arity: usize, revert_label: &str) {
    asm.push_u64(4 + 32 * arity as u64);
    asm.op(0x36);
    asm.op(0x10);
    asm.jumpi(revert_label);
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.jumpdest(label);
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
}

fn load_static_arg(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(0x35);
}

fn infer_code(code: &[u8]) -> InferredFunctionParams {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    infer_function_params(&insns, &cfg, 0)
}

fn build_total_supply() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 0, "revert");
    asm.op(0x5f);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_balance_of() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 1, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_transfer() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_transfer_from() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 3, "revert");
    // First address at 4.
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    // Second address via ADD(4, 32) form.
    asm.push_u64(0x04);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x35);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    // uint256 at 0x44.
    load_static_arg(&mut asm, 0x44);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_set_approval_for_all() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    asm.op(0x80);
    asm.push_u64(0x01);
    asm.op(0x16);
    asm.op(0x14);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_supports_interface() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 1, "revert");
    load_static_arg(&mut asm, 0x04);
    push_high_bytes_mask(&mut asm, 4);
    asm.op(0x16);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_swap() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 128);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(0x02);
    asm.op(0x0b);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_execute() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    // Dynamic bytes offset at 0x24 -> 4 + offset -> length -> payload pointer.
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(0x04);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.op(0x90);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.push_u64(0x00);
    asm.op(0x37);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

fn build_batch_array() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 1, "revert");
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(0x04);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.op(0x50);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x35);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.finish()
}

#[test]
fn total_supply_has_no_parameters() {
    let inferred = infer_code(&build_total_supply());
    assert!(inferred.param_types.is_empty());
    assert_eq!(inferred.signature_hint("0x18160ddd"), "fn_0x18160ddd()");
}

#[test]
fn balance_of_infers_address() {
    let inferred = infer_code(&build_balance_of());
    assert_eq!(inferred.param_types, vec!["address"]);
}

#[test]
fn transfer_infers_address_and_uint256() {
    let inferred = infer_code(&build_transfer());
    assert_eq!(inferred.param_types, vec!["address", "uint256"]);
}

#[test]
fn transfer_from_infers_three_arguments_with_add_offset_form() {
    let inferred = infer_code(&build_transfer_from());
    assert_eq!(inferred.param_types, vec!["address", "address", "uint256"]);
}

#[test]
fn set_approval_for_all_infers_bool() {
    let inferred = infer_code(&build_set_approval_for_all());
    assert_eq!(inferred.param_types, vec!["address", "bool"]);
}

#[test]
fn supports_interface_infers_bytes4() {
    let inferred = infer_code(&build_supports_interface());
    assert_eq!(inferred.param_types, vec!["bytes4"]);
}

#[test]
fn swap_infers_uint128_and_int24() {
    let inferred = infer_code(&build_swap());
    assert_eq!(inferred.param_types, vec!["uint128", "int24"]);
}

#[test]
fn execute_infers_address_and_dynamic_bytes() {
    let inferred = infer_code(&build_execute());
    assert_eq!(inferred.param_types, vec!["address", "bytes"]);
}

#[test]
fn batch_infers_dynamic_uint256_array() {
    let inferred = infer_code(&build_batch_array());
    assert_eq!(inferred.param_types, vec!["uint256[]"]);
}

#[test]
fn calldatasize_total_size_guard_infers_minimum_arity() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 3, "revert");
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["uint256", "uint256", "uint256"]);
}

#[test]
fn calldatasize_sub_guard_infers_minimum_arity() {
    let mut asm = Asm::new();
    asm.push_u64(64);
    asm.push_u64(0x04);
    asm.op(0x36);
    asm.op(0x03);
    asm.op(0x10);
    asm.jumpi("revert");
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["uint256", "uint256"]);
}

#[test]
fn literal_and_add_offset_forms_agree() {
    let mut literal = Asm::new();
    load_static_arg(&mut literal, 0x24);
    push_low_mask(&mut literal, 160);
    literal.op(0x16);
    literal.op(0x50);
    literal.op(0x00);

    let mut added = Asm::new();
    added.push_u64(0x04);
    added.push_u64(0x20);
    added.op(0x01);
    added.op(0x35);
    push_low_mask(&mut added, 160);
    added.op(0x16);
    added.op(0x50);
    added.op(0x00);

    let from_literal = infer_code(&literal.finish());
    let from_add = infer_code(&added.finish());
    assert_eq!(from_literal.param_types, vec!["uint256", "address"]);
    assert_eq!(from_literal, from_add);
}

#[test]
fn bool_refinement_patterns() {
    // ISZERO(ISZERO(arg)).
    let mut double_iszero = Asm::new();
    load_static_arg(&mut double_iszero, 0x04);
    double_iszero.op(0x80);
    double_iszero.op(0x15);
    double_iszero.op(0x15);
    double_iszero.op(0x50);
    double_iszero.op(0x50);
    double_iszero.op(0x00);
    assert_eq!(
        infer_code(&double_iszero.finish()).param_types,
        vec!["bool"]
    );

    // GT(arg, 1) validation guard.
    let mut gt_one = Asm::new();
    gt_one.push_u64(0x01);
    load_static_arg(&mut gt_one, 0x04);
    gt_one.op(0x11);
    gt_one.op(0x50);
    gt_one.op(0x00);
    assert_eq!(infer_code(&gt_one.finish()).param_types, vec!["bool"]);
}

#[test]
fn dispatcher_integration_with_analyze_bytecode() {
    let mut asm = Asm::new();
    asm.push_u64(0x04);
    asm.op(0x36);
    asm.op(0x10);
    asm.jumpi("fallback");
    asm.op(0x5f);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);

    asm.op(0x80);
    asm.push_bytes(&[0x70, 0xa0, 0x82, 0x31]);
    asm.op(0x14);
    asm.jumpi("balanceOf");

    asm.op(0x80);
    asm.push_bytes(&[0x18, 0x16, 0x0d, 0xdd]);
    asm.op(0x14);
    asm.jumpi("totalSupply");

    asm.jumpdest("fallback");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    asm.jumpdest("balanceOf");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    asm.op(0x00);

    asm.jumpdest("totalSupply");
    asm.op(0x5f);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    let code = asm.finish();
    let (analysis, insns, cfg) = analyze_bytecode(&code);
    assert_eq!(analysis.dispatch.functions.len(), 2);

    let mut by_selector = BTreeMap::new();
    for function in &analysis.dispatch.functions {
        let inferred = infer_function_params(&insns, &cfg, function.entry_pc);
        by_selector.insert(function.selector.clone(), inferred);
    }

    let balance = by_selector
        .get("0x70a08231")
        .expect("balanceOf selector recovered");
    assert_eq!(balance.param_types, vec!["address"]);
    assert_eq!(
        balance.signature_hint("0x70a08231"),
        "fn_0x70a08231(address)"
    );

    let total = by_selector
        .get("0x18160ddd")
        .expect("totalSupply selector recovered");
    assert!(total.param_types.is_empty());
}

#[test]
fn adversarial_inputs_are_safe_and_deterministic() {
    let empty: &[u8] = &[];
    let (analysis, insns, cfg) = analyze_bytecode(empty);
    assert_eq!(analysis.instruction_count, 0);
    assert!(insns.is_empty());
    assert!(cfg.blocks.is_empty());
    let empty_result = infer_function_params(&insns, &cfg, 0);
    assert!(empty_result.param_types.is_empty());
    let missing_entry = infer_function_params(&insns, &cfg, 0xdead);
    assert_eq!(empty_result, missing_entry);

    let cyclic = [0x5b, 0x60, 0x04, 0x35, 0x50, 0x60, 0x00, 0x56];
    let cyclic_insns = disassemble(&cyclic);
    let cyclic_cfg = ControlFlowGraph::build(&cyclic_insns);
    let first = infer_function_params(&cyclic_insns, &cyclic_cfg, 0);
    let second = infer_function_params(&cyclic_insns, &cyclic_cfg, 0);
    assert_eq!(first, second);
    assert_eq!(first.param_types, vec!["uint256"]);

    let malformed_samples: &[&[u8]] = &[
        &[0x60],
        &[0x7f, 0xab, 0xcd],
        &[
            0x01, 0x03, 0x90, 0x85, 0x1c, 0x0b, 0x16, 0x14, 0x11, 0x10, 0x00,
        ],
        &[0x0c, 0x21, 0x5b, 0x56, 0xfe, 0x7f],
        &[0x5b, 0x60, 0x00, 0x57],
    ];
    for sample in malformed_samples {
        let (_, sample_insns, sample_cfg) = analyze_bytecode(sample);
        let run_a = infer_function_params(&sample_insns, &sample_cfg, 0);
        let run_b = infer_function_params(&sample_insns, &sample_cfg, 0);
        assert_eq!(run_a, run_b);
        let missing = infer_function_params(&sample_insns, &sample_cfg, usize::MAX);
        assert!(missing.param_types.is_empty());
    }
}

#[test]
fn multi_use_params_keep_most_specific_type() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    // Arg 0 loaded unmasked for an event-like MSTORE, then masked as an address,
    // then loaded unmasked again; the generic later load must not clobber it.
    load_static_arg(&mut asm, 0x04);
    asm.op(0x5f);
    asm.op(0x52); // MSTORE
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x04);
    asm.op(0x50);
    // Arg 1 used as bytes4, then also loaded unmasked.
    load_static_arg(&mut asm, 0x24);
    push_high_bytes_mask(&mut asm, 4);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["address", "bytes4"]);
}

#[test]
fn bytes4_and_uint32_are_discriminated() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 4, "revert");
    // High-bit mask selects the ABI bytes4 left-aligned value.
    load_static_arg(&mut asm, 0x04);
    push_high_bytes_mask(&mut asm, 4);
    asm.op(0x16);
    asm.op(0x50);
    // Low-bit mask selects uint32.
    load_static_arg(&mut asm, 0x24);
    push_low_mask(&mut asm, 32);
    asm.op(0x16);
    asm.op(0x50);
    // `SHL(224); SHR(224)` keeps the low 32 bits: uint32 cleanup.
    load_static_arg(&mut asm, 0x44);
    asm.push_u64(224);
    asm.op(0x1b);
    asm.push_u64(224);
    asm.op(0x1c);
    asm.op(0x50);
    // A lone `SHR(224)` extracts the high 4 bytes: bytes4 selector/value form.
    load_static_arg(&mut asm, 0x64);
    asm.push_u64(224);
    asm.op(0x1c);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(
        inferred.param_types,
        vec!["bytes4", "uint32", "uint32", "bytes4"]
    );
}

#[test]
fn signextend_narrows_signed_params_and_signed_ops_infer_int() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 3, "revert");
    // Signed comparison first yields int256, then SIGNEXTEND narrows to int24.
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(0);
    asm.op(0x12); // SLT
    asm.op(0x50);
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(2);
    asm.op(0x0b); // SIGNEXTEND 2 -> int24
    asm.op(0x50);
    // SIGNEXTEND byte 0 -> int8.
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(0);
    asm.op(0x0b);
    asm.op(0x50);
    // SDIV alone identifies a signed 256-bit parameter.
    load_static_arg(&mut asm, 0x44);
    asm.push_u64(1);
    asm.op(0x05); // SDIV
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["int24", "int8", "int256"]);
}

#[test]
fn vyper_shr160_address_clamp_is_recognized() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    // assert iszero(shr(160, word))
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(160);
    asm.op(0x1c);
    asm.op(0x15);
    asm.op(0x50);
    // assert eq(shr(160, word), 0)
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(160);
    asm.op(0x1c);
    asm.push_u64(0);
    asm.op(0x14);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["address", "address"]);
}

#[test]
fn via_ir_slt_guard_and_dynamic_bytes_decoding() {
    let mut asm = Asm::new();
    // SLT(CALLDATASIZE - 4, 64) bound check, as emitted by Solidity --via-ir.
    asm.push_u64(64);
    asm.push_u64(4);
    asm.op(0x36);
    asm.op(0x03);
    asm.op(0x12);
    asm.jumpi("revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(4);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.op(0x90);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x5f);
    asm.op(0x37);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["address", "bytes"]);
}

#[test]
fn via_ir_slt_guard_and_dynamic_uint256_array_decoding() {
    let mut asm = Asm::new();
    asm.push_u64(32);
    asm.push_u64(4);
    asm.op(0x36);
    asm.op(0x03);
    asm.op(0x12);
    asm.jumpi("revert");
    // Array length at offset word + 4, byte size = len << 5, CALDATACOPY payload.
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(4);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.push_u64(5);
    asm.op(0x1b);
    asm.op(0x90);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x5f);
    asm.op(0x37);
    // Loop-style element load at data pointer + unknown index.
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(4);
    asm.op(0x01);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x5f);
    asm.op(0x54); // SLOAD -> Unknown index
    asm.op(0x01);
    asm.op(0x35);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["uint256[]"]);
}

#[test]
fn multi_dynamic_head_words_infer_tuple_types() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 3, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    // bytes at head word 1 (offset 0x24).
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(4);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.op(0x90);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x5f);
    asm.op(0x37);
    // uint256[] at head word 2 (offset 0x44).
    load_static_arg(&mut asm, 0x44);
    asm.push_u64(4);
    asm.op(0x01);
    asm.op(0x80);
    asm.op(0x35);
    asm.op(0x50);
    asm.push_u64(0x20);
    asm.op(0x01);
    asm.op(0x35);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["address", "bytes", "uint256[]"]);
}

#[test]
fn repeated_masks_narrow_to_smallest_width() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    push_low_mask(&mut asm, 16);
    asm.op(0x16);
    push_low_mask(&mut asm, 8);
    asm.op(0x16);
    asm.op(0x50);
    load_static_arg(&mut asm, 0x24);
    push_low_mask(&mut asm, 8);
    asm.op(0x16);
    push_low_mask(&mut asm, 16);
    asm.op(0x16);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["uint8", "uint8"]);
}

#[test]
fn bool_and_mask_and_lt_guard_are_recognized() {
    let mut asm = Asm::new();
    emit_calldata_guard(&mut asm, 2, "revert");
    load_static_arg(&mut asm, 0x04);
    asm.push_u64(1);
    asm.op(0x16);
    asm.op(0x50);
    // LT(1, x) is equivalent to the GT(x, 1) revert guard.
    load_static_arg(&mut asm, 0x24);
    asm.push_u64(1);
    asm.op(0x10);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["bool", "bool"]);
}

#[test]
fn adversarial_huge_and_unaligned_calldataload_offsets_are_ignored() {
    let mut asm = Asm::new();
    // CALLDATALOAD(u256::MAX).
    asm.push_word([0xff; 32]);
    asm.op(0x35);
    asm.op(0x50);
    // A huge aligned offset would map to parameter index 1_000_000.
    asm.push_u64(4 + 32 * 1_000_000);
    asm.op(0x35);
    asm.op(0x50);
    // Selector/prefix reads (< 4) and unaligned reads must not create params.
    for offset in [0u64, 1, 2, 3, 5, 33, 35] {
        asm.push_u64(offset);
        asm.op(0x35);
        asm.op(0x50);
    }
    asm.op(0x00);
    let inferred = infer_code(&asm.finish());
    assert!(inferred.param_types.is_empty());
}

#[test]
fn offset_36_without_offset_4_leaves_a_default_gap_argument() {
    let mut asm = Asm::new();
    load_static_arg(&mut asm, 0x24);
    push_low_mask(&mut asm, 160);
    asm.op(0x16);
    asm.op(0x50);
    asm.op(0x00);
    let inferred = infer_code(&asm.finish());
    assert_eq!(inferred.param_types, vec!["uint256", "address"]);
}

#[test]
fn huge_calldatasize_guard_is_clamped_and_deterministic() {
    let mut asm = Asm::new();
    asm.push_u64(u64::MAX);
    asm.op(0x36);
    asm.op(0x10);
    asm.jumpi("revert");
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    let code = asm.finish();
    let first = infer_code(&code);
    let second = infer_code(&code);
    assert_eq!(first, second);
    assert_eq!(first.param_types.len(), MAX_INFERRED_ARGS);
}

#[test]
fn deep_diamond_24k_bytecode_is_bounded_and_deterministic() {
    let mut asm = Asm::new();
    for i in 0..64usize {
        asm.push_u64(1);
        asm.jumpi(&format!("true_{i}"));
        load_static_arg(&mut asm, 0x04);
        push_low_mask(&mut asm, 160);
        asm.op(0x16);
        asm.op(0x50);
        asm.push_label(&format!("end_{i}"));
        asm.op(0x56);
        asm.jumpdest(&format!("true_{i}"));
        load_static_arg(&mut asm, 0x24);
        asm.op(0x50);
        asm.jumpdest(&format!("end_{i}"));
    }
    while asm.code.len() < 24 * 1024 {
        asm.op(0x5f);
        asm.op(0x50);
    }
    asm.op(0x00);
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024);
    let (_, insns, cfg) = analyze_bytecode(&code);
    let first = infer_function_params(&insns, &cfg, 0);
    let second = infer_function_params(&insns, &cfg, 0);
    assert_eq!(first, second);
    assert!(first.param_types.len() <= MAX_INFERRED_ARGS);
}
