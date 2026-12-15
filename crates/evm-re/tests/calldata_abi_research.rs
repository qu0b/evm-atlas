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
const MAX_STACK: usize = 256;
const LOW_MASK_WIDTHS: [u16; 8] = [8, 16, 32, 64, 96, 128, 160, 256];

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
            ParamType::Address | ParamType::Bool => 3,
            ParamType::DynamicBytes | ParamType::DynamicUint256Array => 4,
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
        match self.kind {
            None => self.kind = Some(ty),
            Some(current) if ty.specificity() > current.specificity() => self.kind = Some(ty),
            Some(_) => {}
        }
    }

    fn resolve(&self) -> String {
        if self.dynamic_bytes {
            return ParamType::DynamicBytes.canonical();
        }
        if self.dynamic_array {
            return ParamType::DynamicUint256Array.canonical();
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
        self.args.entry(idx).or_default();
    }

    fn refine(&mut self, idx: usize, ty: ParamType) {
        self.args.entry(idx).or_default().refine(ty);
    }

    fn mark_dynamic_bytes(&mut self, idx: usize) {
        self.args.entry(idx).or_default().dynamic_bytes = true;
    }

    fn mark_dynamic_array(&mut self, idx: usize) {
        self.args.entry(idx).or_default().dynamic_array = true;
    }

    fn record_min_total_calldata(&mut self, total_bytes: u64) {
        let payload = total_bytes.saturating_sub(4);
        let words = payload.saturating_add(31) / 32;
        let args = usize::try_from(words).unwrap_or(usize::MAX);
        self.min_args = self.min_args.max(args);
    }

    fn finish(&self) -> Vec<String> {
        let max_seen = self
            .args
            .keys()
            .next_back()
            .map(|&idx| idx.saturating_add(1))
            .unwrap_or(0);
        let arg_count = self.min_args.max(max_seen);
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
    IsZero(Box<AbsVal>),
    ShiftLeft { shift: u64, inner: Box<AbsVal> },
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
            0x03 => self.step_sub(),
            0x10 => self.step_lt(),
            0x11 => self.step_gt(),
            0x14 => self.step_eq(),
            0x15 => self.step_iszero(),
            0x16 => self.step_and(),
            0x0b => self.step_signextend(),
            0x1b => self.step_shl(),
            0x1c => self.step_shr(),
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
                Some(off) if off >= 4 && (off - 4) % 32 == 0 => {
                    match usize::try_from((off - 4) / 32) {
                        Ok(idx) => {
                            self.evidence.touch(idx);
                            AbsVal::CallDataWord { idx, mask: None }
                        }
                        Err(_) => AbsVal::Unknown,
                    }
                }
                _ => AbsVal::Unknown,
            },
            AbsVal::CallDataWord { idx, .. } => AbsVal::DynamicLen { idx },
            AbsVal::DynamicPtr { idx, offset } => {
                if offset == 0 {
                    AbsVal::DynamicLen { idx }
                } else {
                    self.evidence.mark_dynamic_array(idx);
                    AbsVal::Unknown
                }
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }

    fn step_calldatacopy(&mut self) {
        let dest = self.pop();
        let offset = self.pop();
        let size = self.pop();
        for value in [&dest, &offset, &size] {
            if let AbsVal::DynamicPtr { idx, .. } | AbsVal::DynamicLen { idx } = value {
                self.evidence.mark_dynamic_bytes(*idx);
            }
        }
        if let AbsVal::CallDataWord { idx, .. } = &offset {
            self.evidence.mark_dynamic_bytes(*idx);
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
            (AbsVal::CallDataRemaining(k), AbsVal::Const(c))
            | (AbsVal::Const(c), AbsVal::CallDataRemaining(k)) => match c.to_u64() {
                Some(extra) if extra <= k => AbsVal::CallDataRemaining(k - extra),
                _ => AbsVal::Unknown,
            },
            _ => AbsVal::Unknown,
        };
        self.push(result);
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
            _ => {
                if let Some(offset) = calldatasize_offset(&a)
                    && let AbsVal::Const(threshold) = b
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
                if let AbsVal::Const(threshold) = a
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
            _ => self.push(AbsVal::Unknown),
        }
    }

    fn step_iszero(&mut self) {
        let value = self.pop();
        let result = match value {
            AbsVal::Const(c) => bool_const(c.is_zero()),
            AbsVal::IsZero(inner) => {
                if let AbsVal::CallDataWord { idx, .. } = *inner {
                    self.evidence.refine(idx, ParamType::Bool);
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
        if mask != U256::MAX {
            if let Some(width) = LOW_MASK_WIDTHS
                .iter()
                .copied()
                .find(|&width| mask == U256::low_bits_mask(width as usize))
            {
                if width == 160 {
                    self.evidence.refine(idx, ParamType::Address);
                } else {
                    self.evidence.refine(idx, ParamType::Uint(width));
                }
            } else if let Some(nbytes) =
                (1u16..32).find(|&nbytes| mask == U256::high_bytes_mask(nbytes as usize))
            {
                self.evidence.refine(idx, ParamType::Bytes(nbytes));
            }
        }
        AbsVal::CallDataWord {
            idx,
            mask: Some(combined),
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
                None => AbsVal::Unknown,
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
                if let AbsVal::CallDataWord { idx, .. } = inner.as_ref()
                    && inner_shift <= 256
                {
                    let kept_bits = 256 - inner_shift as usize;
                    if kept_bits == 160 {
                        self.evidence.refine(*idx, ParamType::Address);
                    } else if let Some(width) = LOW_MASK_WIDTHS
                        .iter()
                        .copied()
                        .find(|&width| width as usize == kept_bits)
                    {
                        self.evidence.refine(*idx, ParamType::Uint(width));
                    }
                }
                *inner
            }
            (AbsVal::Const(shift), val @ AbsVal::CallDataWord { idx, .. }) => {
                if shift.to_u64() == Some(224) {
                    self.evidence.refine(idx, ParamType::Bytes(4));
                }
                val
            }
            _ => AbsVal::Unknown,
        };
        self.push(result);
    }
}

fn bool_const(value: bool) -> AbsVal {
    AbsVal::Const(if value { U256::ONE } else { U256::ZERO })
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
        for edge in &block.edges {
            if let Some(target) = cfg.blocks.get(&edge.target_pc) {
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
