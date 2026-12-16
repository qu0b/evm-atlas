//! Stage-3 research prototype: initcode/runtime splitter, constructor argument and
//! immutable-patch decoder, and CREATE/CREATE2 factory child extractor.
//!
//! This file is intentionally self-contained (test-only) so it can land without touching
//! `crates/evm-re/src/`. It reuses the public `evm-re` disassembler, metadata parser, CFG
//! reachability, proxy detector, and `analyze_bytecode` pipeline.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::{ContractMetadata, parse_metadata, strip_metadata};
use evm_re::proxy::ProxyKind;
use std::collections::{BTreeMap, BTreeSet};

/// A big-endian 256-bit EVM word.
pub type Word = [u8; 32];

const MAX_TRACKED_MEMORY: usize = 1 << 16;
const MAX_CHILD_BYTECODE: usize = 1 << 16;
const MEMORY_WRITE_BUDGET: usize = 1 << 20;
const MAX_SIM_STEPS: usize = 32_768;
const MAX_REACHABLE_BLOCKS: usize = 4_096;
const MAX_STACK: usize = 1_024;
const MAX_RECURSION_DEPTH: usize = 3;
const MAX_CREATE_EVENTS: usize = 512;
const MAX_EXTRACTED_CHILD_BYTES: usize = 4 << 20;
const MAX_FACTORY_NODES: usize = 256;
const MAX_FACTORY_CHILD_BYTES: usize = 4 << 20;

// ---------------------------------------------------------------------------
// Word helpers
// ---------------------------------------------------------------------------

pub fn word_zero() -> Word {
    [0u8; 32]
}

pub fn word_from_u64(value: u64) -> Word {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

pub fn word_from_imm(imm: &[u8]) -> Word {
    let mut out = [0u8; 32];
    let len = imm.len().min(32);
    out[32 - len..].copy_from_slice(&imm[..len]);
    out
}

pub fn word_as_u64(word: &Word) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(buf))
}

pub fn word_as_usize(word: &Word) -> Option<usize> {
    word_as_u64(word).and_then(|v| usize::try_from(v).ok())
}

pub fn word_as_address(word: &Word) -> Option<[u8; 20]> {
    if word[..12].iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&word[12..]);
    Some(out)
}

fn word_is_zero(word: &Word) -> bool {
    word.iter().all(|&b| b == 0)
}

fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_and(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn shift_amount(shift: &Word) -> usize {
    match word_as_u64(shift) {
        Some(v) if v < 256 => v as usize,
        _ => 256,
    }
}

fn word_shl(value: &Word, shift: usize) -> Word {
    let mut out = [0u8; 32];
    if shift >= 256 {
        return out;
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src >= 32 {
            break;
        }
        let low = value[src] as u16;
        let high = if src + 1 < 32 {
            value[src + 1] as u16
        } else {
            0
        };
        *slot = if bit_shift == 0 {
            low as u8
        } else {
            ((low << bit_shift) | (high >> (8 - bit_shift))) as u8
        };
    }
    out
}

fn word_shr(value: &Word, shift: usize) -> Word {
    let mut out = [0u8; 32];
    if shift >= 256 {
        return out;
    }
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(src) = i.checked_sub(byte_shift) else {
            continue;
        };
        let high = value[src] as u16;
        let neighbor = if src > 0 { value[src - 1] as u16 } else { 0 };
        *slot = if bit_shift == 0 {
            high as u8
        } else {
            ((high >> bit_shift) | (neighbor << (8 - bit_shift))) as u8
        };
    }
    out
}

// ---------------------------------------------------------------------------
// Public research report types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    Empty,
    Runtime,
    Initcode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSplit {
    /// Byte offset of the embedded runtime inside the creation bytecode.
    pub runtime_offset: usize,
    pub runtime_len: usize,
    pub runtime: Vec<u8>,
    /// CBOR metadata parsed from the runtime slice (offsets relative to `runtime`).
    pub metadata: Option<ContractMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedArg {
    Static(Word),
    DynamicString {
        head_index: usize,
        offset: usize,
        value: String,
    },
    DynamicBytes {
        head_index: usize,
        offset: usize,
        value: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstructorArgs {
    /// Offset of the first trailing argument byte in the outer bytecode.
    pub offset: usize,
    pub raw: Vec<u8>,
    pub args: Vec<DecodedArg>,
    /// Non-word-aligned bytes left over after the ABI head/tail.
    pub trailing_partial_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutablePatch {
    /// Memory offset patched in the runtime buffer (CODECOPY destination base is 0).
    pub runtime_offset: usize,
    pub pc: usize,
    pub width: u8,
    pub value: Option<Word>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitcodeReport {
    pub kind: CodeKind,
    pub runtime_split: Option<RuntimeSplit>,
    pub constructor_args: Option<ConstructorArgs>,
    pub immutable_patches: Vec<ImmutablePatch>,
    pub analysis_truncated: bool,
}

impl InitcodeReport {
    pub fn is_initcode(&self) -> bool {
        self.kind == CodeKind::Initcode
    }

    pub fn is_immutable_patched(&self) -> bool {
        !self.immutable_patches.is_empty()
    }

    pub fn patched_runtime_offsets(&self) -> Vec<usize> {
        self.immutable_patches
            .iter()
            .map(|p| p.runtime_offset)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateKind {
    Create,
    Create2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaltProvenance {
    Constant(Word),
    Calldata,
    Caller,
    KeccakOrDerived,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionSource {
    Codecopy,
    InlinePushMstore,
    Mixed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRuntimeSummary {
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub function_selectors: Vec<String>,
    pub proxy_kind: ProxyKind,
    pub static_proxy_target: Option<String>,
    pub metadata_compiler: Option<String>,
    pub metadata_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildContract {
    pub embedded_initcode: Vec<u8>,
    pub extraction_source: ExtractionSource,
    pub runtime_split: Option<RuntimeSplit>,
    pub summary: Option<ChildRuntimeSummary>,
    pub nested_factory: Option<Box<FactoryReport>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSite {
    pub pc: usize,
    pub kind: CreateKind,
    pub value: Option<Word>,
    pub mem_offset: Option<usize>,
    pub mem_size: Option<usize>,
    pub salt: Option<SaltProvenance>,
    pub child: Option<ChildContract>,
    pub depth_capped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryReport {
    pub runtime_len: usize,
    pub create_sites: Vec<CreateSite>,
    pub analysis_truncated: bool,
}

// ---------------------------------------------------------------------------
// Internal symbolic stack / bounded memory machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum SymVal {
    Const(Word),
    Calldata,
    Caller,
    Keccak,
    Derived,
    Unknown,
}

impl SymVal {
    fn const_word(&self) -> Option<&Word> {
        match self {
            SymVal::Const(word) => Some(word),
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        self.const_word().and_then(word_as_usize)
    }
}

fn combine_provenance(vals: &[&SymVal]) -> SymVal {
    let mut has_keccak = false;
    let mut has_calldata = false;
    let mut has_caller = false;
    let mut has_derived = false;
    let mut has_unknown = false;
    for val in vals {
        match val {
            SymVal::Const(_) => {}
            SymVal::Keccak => has_keccak = true,
            SymVal::Calldata => has_calldata = true,
            SymVal::Caller => has_caller = true,
            SymVal::Derived => has_derived = true,
            SymVal::Unknown => has_unknown = true,
        }
    }
    if has_keccak {
        SymVal::Keccak
    } else if has_calldata {
        SymVal::Calldata
    } else if has_caller {
        SymVal::Caller
    } else if has_derived {
        SymVal::Derived
    } else if has_unknown {
        SymVal::Unknown
    } else {
        SymVal::Derived
    }
}

fn binary_const_op(top: SymVal, second: SymVal, fold: impl FnOnce(&Word, &Word) -> Word) -> SymVal {
    match (&top, &second) {
        (SymVal::Const(a), SymVal::Const(b)) => SymVal::Const(fold(a, b)),
        _ => combine_provenance(&[&top, &second]),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CodecopyEvent {
    pc: usize,
    dest: Option<usize>,
    src_offset: Option<usize>,
    len: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReturnEvent {
    pc: usize,
    offset: Option<usize>,
    len: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MstoreEvent {
    pc: usize,
    offset: Option<usize>,
    value: Option<Word>,
    width: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawCreateEvent {
    pc: usize,
    kind: CreateKind,
    value: Option<Word>,
    mem_offset: Option<usize>,
    mem_size: Option<usize>,
    salt: Option<SymVal>,
    child_initcode: Option<Vec<u8>>,
    extraction_source: Option<ExtractionSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecMode {
    Initcode,
    Runtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemOrigin {
    Codecopy,
    Inline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemByte {
    byte: u8,
    origin: MemOrigin,
}

struct Machine<'a> {
    code: &'a [u8],
    mode: ExecMode,
    stack: Vec<SymVal>,
    memory: BTreeMap<usize, MemByte>,
    memory_budget: usize,
    codecopy_events: Vec<CodecopyEvent>,
    return_events: Vec<ReturnEvent>,
    mstore_events: Vec<MstoreEvent>,
    create_events: Vec<RawCreateEvent>,
    extracted_child_bytes: usize,
    extraction_capped: bool,
    truncated: bool,
}

impl<'a> Machine<'a> {
    fn new(code: &'a [u8], mode: ExecMode) -> Self {
        Self {
            code,
            mode,
            stack: Vec::new(),
            memory: BTreeMap::new(),
            memory_budget: MEMORY_WRITE_BUDGET,
            codecopy_events: Vec::new(),
            return_events: Vec::new(),
            mstore_events: Vec::new(),
            create_events: Vec::new(),
            extracted_child_bytes: 0,
            extraction_capped: false,
            truncated: false,
        }
    }

    fn pop(&mut self) -> SymVal {
        self.stack.pop().unwrap_or(SymVal::Unknown)
    }

    fn push(&mut self, value: SymVal) {
        if self.stack.len() >= MAX_STACK {
            self.truncated = true;
            return;
        }
        self.stack.push(value);
    }

    fn invalidate_memory(&mut self, offset: usize, len: usize) {
        if len == 0 {
            return;
        }
        let Some(end) = offset.checked_add(len) else {
            self.memory.clear();
            return;
        };
        let lo = offset.min(MAX_TRACKED_MEMORY);
        let hi = end.min(MAX_TRACKED_MEMORY);
        if lo >= hi {
            return;
        }
        let keys: Vec<usize> = self.memory.range(lo..hi).map(|(&k, _)| k).collect();
        for key in keys {
            self.memory.remove(&key);
        }
    }

    fn write_memory(&mut self, offset: usize, data: &[u8], origin: MemOrigin) {
        let Some(end) = offset.checked_add(data.len()) else {
            self.truncated = true;
            return;
        };
        if end > MAX_TRACKED_MEMORY || data.len() > self.memory_budget {
            self.truncated = true;
            self.invalidate_memory(offset, data.len());
            return;
        }
        self.memory_budget -= data.len();
        for (i, &byte) in data.iter().enumerate() {
            self.memory.insert(offset + i, MemByte { byte, origin });
        }
    }

    fn read_memory(&self, offset: usize, len: usize) -> Option<(Vec<u8>, ExtractionSource)> {
        if len == 0 || len > MAX_CHILD_BYTECODE {
            return None;
        }
        let end = offset.checked_add(len)?;
        if end > MAX_TRACKED_MEMORY {
            return None;
        }
        let mut bytes = Vec::with_capacity(len);
        let mut origin: Option<MemOrigin> = None;
        let mut mixed = false;
        for i in 0..len {
            let entry = self.memory.get(&(offset + i))?;
            match origin {
                Some(prev) if prev != entry.origin => mixed = true,
                None => origin = Some(entry.origin),
                _ => {}
            }
            bytes.push(entry.byte);
        }
        let source = if mixed {
            ExtractionSource::Mixed
        } else {
            match origin.unwrap_or(MemOrigin::Inline) {
                MemOrigin::Codecopy => ExtractionSource::Codecopy,
                MemOrigin::Inline => ExtractionSource::InlinePushMstore,
            }
        };
        Some((bytes, source))
    }

    fn read_memory_word(&self, offset: usize) -> Option<Word> {
        let end = offset.checked_add(32)?;
        if end > MAX_TRACKED_MEMORY {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.memory.get(&(offset + i))?.byte;
        }
        Some(out)
    }

    fn record_create(
        &mut self,
        pc: usize,
        kind: CreateKind,
        value: SymVal,
        mem_offset: SymVal,
        mem_size: SymVal,
        salt: Option<SymVal>,
    ) {
        if self.create_events.len() >= MAX_CREATE_EVENTS {
            self.extraction_capped = true;
            return;
        }
        let offset_usize = mem_offset.as_usize();
        let size_usize = mem_size.as_usize();
        let (child_initcode, extraction_source) = match (offset_usize, size_usize) {
            (Some(off), Some(size)) => {
                if size > MAX_CHILD_BYTECODE
                    || size > MAX_EXTRACTED_CHILD_BYTES.saturating_sub(self.extracted_child_bytes)
                {
                    self.extraction_capped = true;
                    (None, None)
                } else {
                    match self.read_memory(off, size) {
                        Some((bytes, source)) => {
                            self.extracted_child_bytes += bytes.len();
                            (Some(bytes), Some(source))
                        }
                        None => (None, None),
                    }
                }
            }
            _ => (None, None),
        };
        self.create_events.push(RawCreateEvent {
            pc,
            kind,
            value: value.const_word().copied(),
            mem_offset: offset_usize,
            mem_size: size_usize,
            salt,
            child_initcode,
            extraction_source,
        });
    }

    fn execute(&mut self, insn: &Instruction) {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => self.push(SymVal::Const(word_zero())),
            0x60..=0x7f => self.push(SymVal::Const(word_from_imm(&insn.immediate))),
            0x01 => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, word_add));
            }
            0x03 => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, word_sub));
            }
            0x10 | 0x11 | 0x14 => {
                let top = self.pop();
                let second = self.pop();
                let result = match (&top, &second) {
                    (SymVal::Const(a), SymVal::Const(b)) => {
                        let is_true = match byte {
                            0x10 => a < b,
                            0x11 => a > b,
                            _ => a == b,
                        };
                        SymVal::Const(word_from_u64(u64::from(is_true)))
                    }
                    _ => combine_provenance(&[&top, &second]),
                };
                self.push(result);
            }
            0x15 => {
                let top = self.pop();
                let result = match &top {
                    SymVal::Const(word) => {
                        SymVal::Const(word_from_u64(u64::from(word_is_zero(word))))
                    }
                    _ => top,
                };
                self.push(result);
            }
            0x16 => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, word_and));
            }
            0x17 => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, word_or));
            }
            0x18 => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, word_xor));
            }
            0x1b => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, |shift, value| {
                    word_shl(value, shift_amount(shift))
                }));
            }
            0x1c => {
                let top = self.pop();
                let second = self.pop();
                self.push(binary_const_op(top, second, |shift, value| {
                    word_shr(value, shift_amount(shift))
                }));
            }
            0x20 => {
                let _offset = self.pop();
                let _size = self.pop();
                self.push(SymVal::Keccak);
            }
            0x33 => {
                self.push(SymVal::Caller);
            }
            0x35 => {
                let _offset = self.pop();
                let value = if self.mode == ExecMode::Initcode {
                    SymVal::Const(word_zero())
                } else {
                    SymVal::Calldata
                };
                self.push(value);
            }
            0x36 => {
                let value = if self.mode == ExecMode::Initcode {
                    SymVal::Const(word_zero())
                } else {
                    SymVal::Calldata
                };
                self.push(value);
            }
            0x37 => {
                let dest = self.pop();
                let _offset = self.pop();
                let size = self.pop();
                if let (Some(dest), Some(size)) = (dest.as_usize(), size.as_usize()) {
                    self.invalidate_memory(dest, size);
                }
            }
            0x38 => {
                self.push(SymVal::Const(word_from_u64(self.code.len() as u64)));
            }
            0x39 => {
                let dest = self.pop();
                let src = self.pop();
                let size = self.pop();
                let dest_usize = dest.as_usize();
                let src_usize = src.as_usize();
                let size_usize = size.as_usize();
                self.codecopy_events.push(CodecopyEvent {
                    pc: insn.pc,
                    dest: dest_usize,
                    src_offset: src_usize,
                    len: size_usize,
                });
                match (dest_usize, src_usize, size_usize) {
                    (Some(dest), Some(src), Some(size)) => {
                        if let Some(end) = src.checked_add(size)
                            && size > 0
                            && end <= self.code.len()
                        {
                            let code = self.code;
                            let data = &code[src..end];
                            self.write_memory(dest, data, MemOrigin::Codecopy);
                        } else {
                            self.invalidate_memory(dest, size);
                        }
                    }
                    (Some(dest), _, Some(size)) => self.invalidate_memory(dest, size),
                    _ => {}
                }
            }
            0x3d => {
                // RETURNDATASIZE is used as a cheap zero by constructor / clone idioms.
                self.push(SymVal::Const(word_zero()));
            }
            0x3e => {
                let dest = self.pop();
                let _offset = self.pop();
                let size = self.pop();
                if let (Some(dest), Some(size)) = (dest.as_usize(), size.as_usize()) {
                    self.invalidate_memory(dest, size);
                }
            }
            0x50 => {
                let _ = self.pop();
            }
            0x51 => {
                let offset = self.pop();
                let value = offset
                    .as_usize()
                    .and_then(|off| self.read_memory_word(off))
                    .map_or(SymVal::Derived, SymVal::Const);
                self.push(value);
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                let offset_usize = offset.as_usize();
                let const_value = value.const_word().copied();
                self.mstore_events.push(MstoreEvent {
                    pc: insn.pc,
                    offset: offset_usize,
                    value: const_value,
                    width: 32,
                });
                match (offset_usize, const_value) {
                    (Some(off), Some(word)) => {
                        self.write_memory(off, &word, MemOrigin::Inline);
                    }
                    (Some(off), None) => self.invalidate_memory(off, 32),
                    _ => {}
                }
            }
            0x53 => {
                let offset = self.pop();
                let value = self.pop();
                let offset_usize = offset.as_usize();
                let const_value = value.const_word().copied();
                self.mstore_events.push(MstoreEvent {
                    pc: insn.pc,
                    offset: offset_usize,
                    value: const_value,
                    width: 1,
                });
                match (offset_usize, const_value) {
                    (Some(off), Some(word)) => {
                        self.write_memory(off, &[word[31]], MemOrigin::Inline);
                    }
                    (Some(off), None) => self.invalidate_memory(off, 1),
                    _ => {}
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize + 1;
                if self.stack.len() >= depth {
                    let value = self.stack[self.stack.len() - depth].clone();
                    self.push(value);
                } else {
                    self.push(SymVal::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90) as usize + 1;
                let len = self.stack.len();
                if len > depth {
                    self.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0xf0 => {
                let value = self.pop();
                let offset = self.pop();
                let size = self.pop();
                self.record_create(insn.pc, CreateKind::Create, value, offset, size, None);
                self.push(SymVal::Derived);
            }
            0xf3 => {
                let offset = self.pop();
                let size = self.pop();
                self.return_events.push(ReturnEvent {
                    pc: insn.pc,
                    offset: offset.as_usize(),
                    len: size.as_usize(),
                });
            }
            0xf5 => {
                let value = self.pop();
                let offset = self.pop();
                let size = self.pop();
                let salt = self.pop();
                self.record_create(
                    insn.pc,
                    CreateKind::Create2,
                    value,
                    offset,
                    size,
                    Some(salt),
                );
                self.push(SymVal::Derived);
            }
            0xfd => {
                let _ = self.pop();
                let _ = self.pop();
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let mut popped = Vec::with_capacity(inputs);
                for _ in 0..inputs {
                    popped.push(self.pop());
                }
                let outputs = insn.opcode.outputs as usize;
                if outputs > 0 {
                    let value = if popped.is_empty() {
                        SymVal::Derived
                    } else {
                        let refs: Vec<&SymVal> = popped.iter().collect();
                        combine_provenance(&refs)
                    };
                    for _ in 0..outputs {
                        self.push(value.clone());
                    }
                }
            }
        }
    }
}

struct SimulationOutput {
    codecopy_events: Vec<CodecopyEvent>,
    return_events: Vec<ReturnEvent>,
    mstore_events: Vec<MstoreEvent>,
    create_events: Vec<RawCreateEvent>,
    truncated: bool,
}

fn simulate(
    code: &[u8],
    insns: &[Instruction],
    reachable: &BTreeSet<usize>,
    mode: ExecMode,
) -> SimulationOutput {
    let mut machine = Machine::new(code, mode);
    let mut steps = 0usize;
    let mut truncated = false;
    for insn in insns {
        if !reachable.contains(&insn.pc) {
            continue;
        }
        if steps >= MAX_SIM_STEPS {
            truncated = true;
            break;
        }
        steps += 1;
        machine.execute(insn);
        if machine.truncated {
            truncated = true;
            break;
        }
    }
    SimulationOutput {
        codecopy_events: machine.codecopy_events,
        return_events: machine.return_events,
        mstore_events: machine.mstore_events,
        create_events: machine.create_events,
        truncated: truncated || machine.truncated || machine.extraction_capped,
    }
}

fn reachable_instruction_pcs(insns: &[Instruction]) -> (BTreeSet<usize>, bool) {
    if insns.is_empty() {
        return (BTreeSet::new(), false);
    }
    let cfg = ControlFlowGraph::build(insns);
    let blocks = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
    let truncated = blocks.len() >= MAX_REACHABLE_BLOCKS;
    let mut pcs = BTreeSet::new();
    for block_pc in blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                pcs.insert(insn.pc);
            }
        }
    }
    (pcs, truncated)
}

// ---------------------------------------------------------------------------
// Constructor argument ABI slicer
// ---------------------------------------------------------------------------

fn parse_abi_tail(raw: &[u8], offset: usize) -> Option<(usize, DecodedArg)> {
    if offset.checked_add(32)? > raw.len() {
        return None;
    }
    let len = word_as_usize(&word_from_slice(&raw[offset..offset + 32]))?;
    let data_start = offset.checked_add(32)?;
    let data_end = data_start.checked_add(len)?;
    if data_end > raw.len() {
        return None;
    }
    let padded_len = len.checked_add(31).map(|n| (n / 32) * 32)?;
    let padded_end = data_start.checked_add(padded_len)?;
    if padded_end > raw.len() {
        return None;
    }
    let data = &raw[data_start..data_end];
    let arg = match std::str::from_utf8(data) {
        Ok(text) => DecodedArg::DynamicString {
            head_index: 0,
            offset,
            value: text.to_string(),
        },
        Err(_) => DecodedArg::DynamicBytes {
            head_index: 0,
            offset,
            value: data.to_vec(),
        },
    };
    Some((padded_end, arg))
}

fn word_from_slice(slice: &[u8]) -> Word {
    let mut word = [0u8; 32];
    let len = slice.len().min(32);
    word[..len].copy_from_slice(&slice[..len]);
    word
}

pub fn decode_constructor_args(raw: &[u8], offset: usize) -> ConstructorArgs {
    let word_count = raw.len() / 32;
    let full_len = word_count * 32;

    // ABI encoders place the first dynamic tail exactly at the end of the head. Find the
    // smallest word-aligned head length whose pointer is backed by a well-formed tail.
    let mut head_len = full_len;
    for candidate in (32..=full_len).step_by(32) {
        let mut valid = false;
        for i in 0..(candidate / 32) {
            let word = word_from_slice(&raw[i * 32..(i + 1) * 32]);
            if word_as_usize(&word) == Some(candidate) && parse_abi_tail(raw, candidate).is_some() {
                valid = true;
                break;
            }
        }
        if valid {
            head_len = candidate;
            break;
        }
    }

    let mut args = Vec::new();
    for i in 0..(head_len / 32) {
        let word = word_from_slice(&raw[i * 32..(i + 1) * 32]);
        let dynamic_offset = word_as_usize(&word)
            .filter(|&off| off >= head_len && off % 32 == 0 && parse_abi_tail(raw, off).is_some());
        if let Some(dyn_off) = dynamic_offset {
            if let Some((_end, mut arg)) = parse_abi_tail(raw, dyn_off) {
                match &mut arg {
                    DecodedArg::DynamicString { head_index, .. }
                    | DecodedArg::DynamicBytes { head_index, .. } => *head_index = i,
                    DecodedArg::Static(_) => {}
                }
                args.push(arg);
            } else {
                args.push(DecodedArg::Static(word));
            }
        } else {
            args.push(DecodedArg::Static(word));
        }
    }

    ConstructorArgs {
        offset,
        trailing_partial_bytes: raw.len().saturating_sub(full_len),
        raw: raw.to_vec(),
        args,
    }
}

// ---------------------------------------------------------------------------
// Initcode / runtime classifier and splitter
// ---------------------------------------------------------------------------

fn find_runtime_candidate(
    code_len: usize,
    sim: &SimulationOutput,
) -> Option<(CodecopyEvent, ReturnEvent)> {
    for codecopy in &sim.codecopy_events {
        let (Some(dest), Some(src), Some(len)) = (codecopy.dest, codecopy.src_offset, codecopy.len)
        else {
            continue;
        };
        if len == 0 || dest.checked_add(len).is_none() {
            continue;
        }
        let Some(end) = src.checked_add(len) else {
            continue;
        };
        if end > code_len {
            continue;
        }
        for ret in &sim.return_events {
            if ret.pc <= codecopy.pc {
                continue;
            }
            if ret.offset != Some(dest) || ret.len != Some(len) {
                continue;
            }
            let Some(return_end) = ret.pc.checked_add(1) else {
                continue;
            };
            // Deployment epilogues read runtime bytes that live after the RETURN instruction.
            if src < return_end {
                continue;
            }
            return Some((codecopy.clone(), ret.clone()));
        }
    }
    None
}

/// Detect a Solidity/Vyper dispatcher selector extraction (`CALLDATALOAD` followed by
/// a shift/divide that isolates the top 4 bytes of calldata) before `limit_pc`.
/// Such code is a runtime contract, never a constructor deployment epilogue.
fn has_selector_extraction_before(insns: &[Instruction], limit_pc: usize) -> bool {
    for (i, insn) in insns.iter().enumerate() {
        if insn.pc >= limit_pc {
            break;
        }
        if insn.opcode.byte != 0x35 {
            continue;
        }
        let end = (i + 12).min(insns.len());
        let mut j = i + 1;
        while j + 1 < end && insns[j + 1].pc < limit_pc {
            let op = &insns[j];
            let next = insns[j + 1].opcode.byte;
            if op.opcode.byte == 0x60 && op.immediate == [0xe0] && (next == 0x1c || next == 0x04) {
                return true;
            }
            if op.opcode.byte == 0x7c
                && op.immediate.len() == 29
                && op.immediate.first() == Some(&0x01)
                && op.immediate[1..].iter().all(|&b| b == 0)
                && next == 0x04
            {
                return true;
            }
            j += 1;
        }
    }
    false
}

pub fn analyze_initcode(bytecode: &[u8]) -> InitcodeReport {
    if bytecode.is_empty() {
        return InitcodeReport {
            kind: CodeKind::Empty,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: false,
        };
    }

    let insns = disassemble(bytecode);
    let (reachable, reach_truncated) = reachable_instruction_pcs(&insns);
    let mut sim = simulate(bytecode, &insns, &reachable, ExecMode::Initcode);
    let mut truncated = reach_truncated || sim.truncated;
    let mut candidate = find_runtime_candidate(bytecode.len(), &sim);

    if candidate.is_none() {
        // Dynamic jumps in some constructor prologues can hide the epilogue from static CFG
        // reachability. Fall back to a bounded linear pass over all decoded instructions.
        let all_pcs: BTreeSet<usize> = insns.iter().map(|i| i.pc).collect();
        let linear_sim = simulate(bytecode, &insns, &all_pcs, ExecMode::Initcode);
        if let Some(found) = find_runtime_candidate(bytecode.len(), &linear_sim) {
            candidate = Some(found);
            truncated |= linear_sim.truncated;
            sim = linear_sim;
        }
    }

    let Some((codecopy, ret)) = candidate else {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    };
    if has_selector_extraction_before(&insns, codecopy.pc) {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    }

    let Some(runtime_offset) = codecopy.src_offset else {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    };
    let Some(runtime_len) = codecopy.len else {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    };
    let Some(runtime_end) = runtime_offset.checked_add(runtime_len) else {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    };
    if runtime_end > bytecode.len() {
        return InitcodeReport {
            kind: CodeKind::Runtime,
            runtime_split: None,
            constructor_args: None,
            immutable_patches: Vec::new(),
            analysis_truncated: truncated,
        };
    }

    let runtime_bytes = bytecode[runtime_offset..runtime_end].to_vec();
    let metadata = parse_metadata(&runtime_bytes);
    let runtime_split = RuntimeSplit {
        runtime_offset,
        runtime_len,
        runtime: runtime_bytes,
        metadata,
    };

    let constructor_args = Some(decode_constructor_args(
        &bytecode[runtime_end..],
        runtime_end,
    ));

    let dest_base = codecopy.dest.unwrap_or(0);
    let mut immutable_patches = Vec::new();
    for event in &sim.mstore_events {
        if event.pc <= codecopy.pc || event.pc >= ret.pc {
            continue;
        }
        let Some(offset) = event.offset else {
            continue;
        };
        // Slot 0x40 is the Solidity free-memory pointer; its initialization is not an
        // immutable patch even when it occurs between CODECOPY and RETURN.
        if offset == 0x40 {
            continue;
        }
        let Some(runtime_patch_offset) = offset.checked_sub(dest_base) else {
            continue;
        };
        let Some(patch_end) = runtime_patch_offset.checked_add(event.width as usize) else {
            continue;
        };
        if patch_end > runtime_len {
            continue;
        }
        immutable_patches.push(ImmutablePatch {
            runtime_offset: runtime_patch_offset,
            pc: event.pc,
            width: event.width,
            value: event.value,
        });
    }

    InitcodeReport {
        kind: CodeKind::Initcode,
        runtime_split: Some(runtime_split),
        constructor_args,
        immutable_patches,
        analysis_truncated: truncated,
    }
}

// ---------------------------------------------------------------------------
// Factory CREATE / CREATE2 analyzer with recursive child analysis
// ---------------------------------------------------------------------------

fn salt_provenance(value: &SymVal) -> SaltProvenance {
    match value {
        SymVal::Const(word) => SaltProvenance::Constant(*word),
        SymVal::Calldata => SaltProvenance::Calldata,
        SymVal::Caller => SaltProvenance::Caller,
        SymVal::Keccak | SymVal::Derived => SaltProvenance::KeccakOrDerived,
        SymVal::Unknown => SaltProvenance::Unknown,
    }
}

fn summarize_runtime(runtime: &[u8]) -> ChildRuntimeSummary {
    let (analysis, _insns, _cfg) = evm_re::analyze_bytecode(runtime);
    let mut function_selectors: Vec<String> = analysis
        .dispatch
        .functions
        .iter()
        .map(|entry| entry.selector.clone())
        .collect();
    function_selectors.sort();
    ChildRuntimeSummary {
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        instruction_count: analysis.instruction_count,
        block_count: analysis.block_count,
        function_selectors,
        proxy_kind: analysis.proxy.kind,
        static_proxy_target: analysis.proxy.static_target,
        metadata_compiler: analysis.metadata.as_ref().and_then(|m| m.compiler.clone()),
        metadata_version: analysis
            .metadata
            .as_ref()
            .and_then(|m| m.compiler_version.clone()),
    }
}

pub fn analyze_factory(runtime: &[u8]) -> FactoryReport {
    analyze_factory_with_depth(runtime, MAX_RECURSION_DEPTH)
}

pub fn analyze_factory_with_depth(runtime: &[u8], max_depth: usize) -> FactoryReport {
    let mut budget = FactoryBudget::new();
    analyze_factory_inner(runtime, max_depth, 0, &mut budget, &[])
}

struct FactoryBudget {
    nodes_remaining: usize,
    child_bytes_remaining: usize,
}

impl FactoryBudget {
    fn new() -> Self {
        Self {
            nodes_remaining: MAX_FACTORY_NODES,
            child_bytes_remaining: MAX_FACTORY_CHILD_BYTES,
        }
    }
}

fn analyze_factory_inner(
    runtime: &[u8],
    max_depth: usize,
    depth: usize,
    budget: &mut FactoryBudget,
    ancestors: &[Vec<u8>],
) -> FactoryReport {
    if runtime.is_empty() {
        return FactoryReport {
            runtime_len: 0,
            create_sites: Vec::new(),
            analysis_truncated: false,
        };
    }
    let (exec_slice, _metadata) = strip_metadata(runtime);
    let insns = disassemble(exec_slice);
    let (reachable, reach_truncated) = reachable_instruction_pcs(&insns);
    let sim = simulate(runtime, &insns, &reachable, ExecMode::Runtime);
    let mut truncated = reach_truncated || sim.truncated;

    let mut sites = Vec::with_capacity(sim.create_events.len());
    for event in &sim.create_events {
        let mut site = CreateSite {
            pc: event.pc,
            kind: event.kind,
            value: event.value,
            mem_offset: event.mem_offset,
            mem_size: event.mem_size,
            salt: event.salt.as_ref().map(salt_provenance),
            child: None,
            depth_capped: false,
        };

        if depth >= max_depth {
            site.depth_capped = true;
            sites.push(site);
            continue;
        }

        if let Some(initcode) = &event.child_initcode {
            if budget.nodes_remaining == 0 || initcode.len() > budget.child_bytes_remaining {
                truncated = true;
                site.depth_capped = true;
                sites.push(site);
                continue;
            }
            budget.nodes_remaining -= 1;
            budget.child_bytes_remaining -= initcode.len();

            let initcode_report = analyze_initcode(initcode);
            let runtime_split = initcode_report.runtime_split;
            let is_cycle = runtime_split.as_ref().is_some_and(|split| {
                split.runtime.as_slice() == runtime
                    || ancestors
                        .iter()
                        .any(|ancestor| ancestor.as_slice() == split.runtime.as_slice())
            });
            let summary = runtime_split
                .as_ref()
                .map(|split| summarize_runtime(&split.runtime));
            let nested_factory = if is_cycle {
                truncated = true;
                site.depth_capped = true;
                None
            } else {
                runtime_split.as_ref().map(|split| {
                    let mut next_ancestors = Vec::with_capacity(ancestors.len() + 1);
                    next_ancestors.extend_from_slice(ancestors);
                    next_ancestors.push(runtime.to_vec());
                    Box::new(analyze_factory_inner(
                        &split.runtime,
                        max_depth,
                        depth + 1,
                        budget,
                        &next_ancestors,
                    ))
                })
            };
            let extraction_source = event.extraction_source.unwrap_or(ExtractionSource::Mixed);
            site.child = Some(ChildContract {
                embedded_initcode: initcode.clone(),
                extraction_source,
                runtime_split,
                summary,
                nested_factory,
            });
        }
        sites.push(site);
    }

    FactoryReport {
        runtime_len: runtime.len(),
        create_sites: sites,
        analysis_truncated: truncated,
    }
}

// ---------------------------------------------------------------------------
// CREATE2 / EIP-1167 address helpers
// ---------------------------------------------------------------------------

fn parse_hex_word(hex: &str) -> Option<Word> {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Keccak-256 of `bytes` as a 32-byte word.
pub fn keccak_word(bytes: &[u8]) -> Option<Word> {
    parse_hex_word(&evm_re::keccak256_hex(bytes))
}

/// EIP-1014 CREATE2 address: keccak256(0xff || deployer || salt || init_code_hash)[12..].
pub fn create2_address(deployer: [u8; 20], salt: &Word, init_code_hash: &Word) -> Option<[u8; 20]> {
    let mut preimage = Vec::with_capacity(85);
    preimage.push(0xff);
    preimage.extend_from_slice(&deployer);
    preimage.extend_from_slice(salt);
    preimage.extend_from_slice(init_code_hash);
    let hash = keccak_word(&preimage)?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    Some(address)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eip1167Target {
    /// Target embedded as a constant PUSHn immediate in runtime bytecode.
    Constant([u8; 20]),
    /// Target read dynamically from calldata word at offset 4 inside runtime bytecode.
    DynamicCalldata,
}

/// Extract the implementation target from an EIP-1167 minimal-proxy runtime.
/// Supports both the standard inline PUSH20 (and leading-zero PUSHn) constant form and
/// the dynamic `PUSH1 0x04; CALLDATALOAD` form.
pub fn extract_eip1167_target(runtime: &[u8]) -> Option<Eip1167Target> {
    let prefix = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d];
    if !runtime.starts_with(&prefix) {
        return None;
    }
    let rest = &runtime[prefix.len()..];
    if rest.starts_with(&[0x60, 0x04, 0x35]) {
        return Some(Eip1167Target::DynamicCalldata);
    }
    let op = *rest.first()?;
    if !(0x60..=0x73).contains(&op) {
        return None;
    }
    let push_len = (op - 0x5f) as usize;
    if push_len == 0 || push_len > 20 || rest.len() < 1 + push_len {
        return None;
    }
    let mut address = [0u8; 20];
    address[20 - push_len..].copy_from_slice(&rest[1..1 + push_len]);
    Some(Eip1167Target::Constant(address))
}

// ---------------------------------------------------------------------------
// Test bytecode builders
// ---------------------------------------------------------------------------

fn emit_push_fixed(code: &mut Vec<u8>, value: u64, width: usize) {
    code.push(0x5f + width as u8);
    let bytes = value.to_be_bytes();
    code.extend_from_slice(&bytes[8 - width..]);
}

fn build_dispatch_runtime(selectors: &[[u8; 4]]) -> Vec<u8> {
    // PUSH1 0x00; CALLDATALOAD; PUSH1 0xe0; SHR; <selector comparisons>; REVERT fallback
    let mut code = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c];
    let mut patch_positions = Vec::new();
    for selector in selectors {
        code.push(0x80); // DUP1
        code.push(0x63); // PUSH4
        code.extend_from_slice(selector);
        code.push(0x14); // EQ
        code.push(0x61); // PUSH2 target
        patch_positions.push(code.len());
        code.extend_from_slice(&[0x00, 0x00]);
        code.push(0x57); // JUMPI
    }
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // REVERT fallback
    let mut body_pcs = Vec::new();
    for _ in selectors {
        body_pcs.push(code.len());
        code.push(0x5b); // JUMPDEST
        code.push(0x00); // STOP
    }
    for (patch_pos, body_pc) in patch_positions.into_iter().zip(body_pcs) {
        code[patch_pos] = (body_pc >> 8) as u8;
        code[patch_pos + 1] = (body_pc & 0xff) as u8;
    }
    code
}

fn solc_metadata_tail(version: [u8; 3]) -> Vec<u8> {
    // CBOR map(1) { "solc": h'000814' } + 2-byte big-endian length.
    let mut cbor = vec![0xa1, 0x64, b's', b'o', b'l', b'c', 0x43];
    cbor.extend_from_slice(&version);
    let cbor_len = cbor.len() as u16;
    let mut tail = cbor;
    tail.extend_from_slice(&cbor_len.to_be_bytes());
    tail
}

fn build_solidity_initcode(
    runtime: &[u8],
    extra_ctor: &[u8],
    patches: &[(usize, Word)],
) -> Vec<u8> {
    build_solidity_initcode_custom(runtime, extra_ctor, patches, 0, &[])
}

fn emit_push_usize(code: &mut Vec<u8>, value: usize) -> usize {
    if value <= 0xff {
        emit_push_fixed(code, value as u64, 1);
        2
    } else if value <= 0xffff {
        emit_push_fixed(code, value as u64, 2);
        3
    } else {
        emit_push_fixed(code, value as u64, 4);
        5
    }
}

fn build_solidity_initcode_custom(
    runtime: &[u8],
    extra_ctor: &[u8],
    patches: &[(usize, Word)],
    dest: usize,
    after_codecopy: &[u8],
) -> Vec<u8> {
    let dest_push_len = if dest <= 0xff {
        2
    } else if dest <= 0xffff {
        3
    } else {
        5
    };
    let epilogue_len = 3
        + 3
        + dest_push_len
        + 1
        + after_codecopy.len()
        + patches.len() * 37
        + 3
        + dest_push_len
        + 1;
    let runtime_offset = extra_ctor.len() + epilogue_len;
    let mut code = Vec::new();
    code.extend_from_slice(extra_ctor);
    emit_push_fixed(&mut code, runtime.len() as u64, 2);
    emit_push_fixed(&mut code, runtime_offset as u64, 2);
    emit_push_usize(&mut code, dest);
    code.push(0x39); // CODECOPY
    code.extend_from_slice(after_codecopy);
    for (patch_offset, value) in patches {
        code.push(0x7f); // PUSH32
        code.extend_from_slice(value);
        emit_push_fixed(&mut code, (dest + patch_offset) as u64, 2);
        code.push(0x52); // MSTORE
    }
    emit_push_fixed(&mut code, runtime.len() as u64, 2);
    emit_push_usize(&mut code, dest);
    code.push(0xf3); // RETURN
    assert_eq!(code.len(), runtime_offset);
    code.extend_from_slice(runtime);
    code
}

fn build_dynamic_length_initcode(runtime: &[u8]) -> Vec<u8> {
    // Vyper-like prologue using CODESIZE SUB and RETURNDATASIZE as a zero push.
    let mut code = Vec::new();
    let placeholder = 0x0eu8;
    code.extend_from_slice(&[0x60, placeholder]); // PUSH1 runtime_offset
    code.push(0x38); // CODESIZE
    code.push(0x03); // SUB -> CODESIZE - offset
    code.extend_from_slice(&[0x60, placeholder]); // PUSH1 runtime_offset
    code.push(0x3d); // RETURNDATASIZE (0)
    code.push(0x39); // CODECOPY
    code.extend_from_slice(&[0x60, placeholder]); // PUSH1 runtime_offset
    code.push(0x38); // CODESIZE
    code.push(0x03); // SUB
    code.push(0x3d); // RETURNDATASIZE (0)
    code.push(0xf3); // RETURN
    assert_eq!(code.len(), placeholder as usize);
    code.extend_from_slice(runtime);
    code
}

fn eip1167_runtime(implementation: [u8; 20]) -> Vec<u8> {
    let mut runtime = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    runtime.extend_from_slice(&implementation);
    runtime.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    runtime
}

/// Minimal proxy runtime whose target is loaded from `CALLDATALOAD(4)` instead of PUSH20.
fn dynamic_eip1167_runtime() -> Vec<u8> {
    let mut runtime = vec![
        0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x60, 0x04, 0x35,
    ];
    runtime.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x19, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    runtime
}

fn eip1167_initcode_for_runtime(runtime: &[u8]) -> Vec<u8> {
    assert!(runtime.len() <= 0xff);
    let mut initcode = vec![
        0x3d,
        0x60,
        runtime.len() as u8,
        0x80,
        0x60,
        0x0a,
        0x3d,
        0x39,
        0x81,
        0xf3,
    ];
    initcode.extend_from_slice(runtime);
    initcode
}

fn eip1167_initcode(implementation: [u8; 20]) -> Vec<u8> {
    eip1167_initcode_for_runtime(&eip1167_runtime(implementation))
}

fn build_codecopy_factory(child_initcode: &[u8], kind: CreateKind, salt_ops: &[u8]) -> Vec<u8> {
    build_codecopy_factory_with_value(child_initcode, kind, salt_ops, 0)
}

fn build_codecopy_factory_with_value(
    child_initcode: &[u8],
    kind: CreateKind,
    salt_ops: &[u8],
    value: u64,
) -> Vec<u8> {
    // Data section layout: [prefix][child initcode]. data_offset is the prefix length.
    let mut code = Vec::new();
    emit_push_fixed(&mut code, child_initcode.len() as u64, 2);
    emit_push_fixed(&mut code, 0, 2); // patched below
    code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
    code.push(0x39); // CODECOPY
    debug_assert_eq!(code.len(), 9);
    code.extend_from_slice(salt_ops);
    emit_push_fixed(&mut code, child_initcode.len() as u64, 2);
    code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0 offset
    let value_width = if value <= 0xff { 1 } else { 2 };
    emit_push_fixed(&mut code, value, value_width);
    code.push(match kind {
        CreateKind::Create => 0xf0,
        CreateKind::Create2 => 0xf5,
    });
    code.push(0x00); // STOP
    let data_offset = code.len();
    // Patch PUSH2 data_offset immediate (bytes 4..6 after PUSH2 at byte 3).
    code[4] = (data_offset >> 8) as u8;
    code[5] = (data_offset & 0xff) as u8;
    code.extend_from_slice(child_initcode);
    code
}

fn build_inline_clone_factory(implementation: [u8; 20], kind: CreateKind) -> Vec<u8> {
    build_inline_factory_from_initcode(&eip1167_initcode(implementation), kind)
}

fn build_inline_factory_from_initcode(initcode: &[u8], kind: CreateKind) -> Vec<u8> {
    assert!(initcode.len() <= 64);
    let first = word_from_slice(&initcode[..32]);
    let second = word_from_slice(&initcode[32..]);
    let mut code = Vec::new();
    // mstore(0x00, initcode[0..32])
    code.push(0x7f);
    code.extend_from_slice(&first);
    code.extend_from_slice(&[0x60, 0x00, 0x52]);
    // mstore(0x20, initcode[32..] padded)
    code.push(0x7f);
    code.extend_from_slice(&second);
    code.extend_from_slice(&[0x60, 0x20, 0x52]);
    if kind == CreateKind::Create2 {
        // Constant salt.
        code.push(0x7f);
        code.extend_from_slice(&word_from_u64(0x1234_5678));
    }
    emit_push_fixed(&mut code, initcode.len() as u64, 1);
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00]);
    code.push(match kind {
        CreateKind::Create => 0xf0,
        CreateKind::Create2 => 0xf5,
    });
    code.push(0x00);
    code
}

fn build_oz_style_inline_clone_factory(implementation: [u8; 20]) -> Vec<u8> {
    // Inline minimal-proxy stub built with SHL/OR/MSTORE at fixed memory offsets.
    let mut code = Vec::new();
    // Fix the free memory pointer so MLOAD(0x40) resolves to 0x80.
    code.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52]);
    // ptr := mload(0x40) -> constant 0x80
    code.extend_from_slice(&[0x60, 0x40, 0x51]);
    // mstore(ptr, first word of clone initcode)
    let initcode = eip1167_initcode(implementation);
    let first = word_from_slice(&initcode[..32]);
    code.push(0x7f);
    code.extend_from_slice(&first);
    // Swap value/offset: PUSH32 then DUP? Simpler use DUP2/DUP1 pattern:
    // Stack currently [ptr], push value -> [ptr, value]; we need offset on top.
    // SWAP1 -> [value, ptr]; MSTORE pops offset=ptr, value=value.
    code.push(0x90); // SWAP1
    code.push(0x52); // MSTORE
    // mstore(add(ptr, 0x20), initcode[32..] padded)
    code.extend_from_slice(&[0x60, 0x40, 0x51]); // MLOAD 0x40 -> ptr
    code.extend_from_slice(&[0x60, 0x20, 0x01]); // PUSH1 0x20; ADD -> ptr+32? top order: push 0x20 top, add
    let second = word_from_slice(&initcode[32..]);
    code.push(0x7f);
    code.extend_from_slice(&second);
    code.push(0x90); // SWAP1 -> [value, dest]
    code.push(0x52); // MSTORE
    // create(0, ptr, len): push size, then offset ptr, then value on top.
    emit_push_fixed(&mut code, initcode.len() as u64, 1);
    code.extend_from_slice(&[0x60, 0x40, 0x51]); // ptr
    code.extend_from_slice(&[0x60, 0x00]); // value
    code.push(0xf0);
    code.push(0x00);
    code
}

fn build_nested_factory_chain(leaf_selector: [u8; 4], levels: usize) -> Vec<u8> {
    let leaf_runtime = build_dispatch_runtime(&[leaf_selector]);
    let mut child_initcode = build_solidity_initcode(&leaf_runtime, &[], &[]);
    let mut root_runtime = Vec::new();
    for _ in 0..levels {
        let salt_ops = vec![0x60, 0x2a];
        root_runtime = build_codecopy_factory(&child_initcode, CreateKind::Create2, &salt_ops);
        child_initcode = build_solidity_initcode(&root_runtime, &[], &[]);
    }
    root_runtime
}

fn random_bytecode(seed: u64, max_len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    let len = (state as usize) % (max_len + 1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 33) as u8);
    }
    out
}

fn build_runtime_returning_code_literal(selector: [u8; 4], literal: &[u8]) -> Vec<u8> {
    let mut code = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]; // selector extraction
    code.push(0x80); // DUP1
    code.push(0x63); // PUSH4 selector
    code.extend_from_slice(&selector);
    code.push(0x14); // EQ
    code.push(0x61); // PUSH2 body
    let body_patch = code.len();
    code.extend_from_slice(&[0x00, 0x00]);
    code.push(0x57); // JUMPI
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // REVERT fallback

    let body_pc = code.len();
    code.push(0x5b); // JUMPDEST
    emit_push_fixed(&mut code, literal.len() as u64, 2);
    code.push(0x61); // PUSH2 data_offset (patched below)
    let data_patch = code.len();
    code.extend_from_slice(&[0x00, 0x00]);
    code.extend_from_slice(&[0x60, 0x00]); // dest 0
    code.push(0x39); // CODECOPY
    emit_push_fixed(&mut code, literal.len() as u64, 2);
    code.extend_from_slice(&[0x60, 0x00]); // offset 0
    code.push(0xf3); // RETURN
    let data_offset = code.len();
    code[body_patch] = (body_pc >> 8) as u8;
    code[body_patch + 1] = (body_pc & 0xff) as u8;
    code[data_patch] = (data_offset >> 8) as u8;
    code[data_patch + 1] = (data_offset & 0xff) as u8;
    code.extend_from_slice(literal);
    code
}

fn build_wide_codecopy_factory_with_target(
    child_initcode: &[u8],
    sites: usize,
    kind: CreateKind,
    target_total_len: Option<usize>,
) -> Vec<u8> {
    let mut code = Vec::new();
    let mut data_offset_patches = Vec::new();
    for i in 0..sites {
        emit_push_fixed(&mut code, child_initcode.len() as u64, 2);
        let patch = code.len() + 1;
        emit_push_fixed(&mut code, 0, 2);
        data_offset_patches.push(patch);
        code.extend_from_slice(&[0x60, 0x00]); // dest 0
        code.push(0x39); // CODECOPY
        if kind == CreateKind::Create2 {
            code.extend_from_slice(&[0x60, (i % 256) as u8]); // constant salt
        }
        emit_push_fixed(&mut code, child_initcode.len() as u64, 2);
        code.extend_from_slice(&[0x60, 0x00]); // offset
        code.extend_from_slice(&[0x60, 0x00]); // value
        code.push(match kind {
            CreateKind::Create => 0xf0,
            CreateKind::Create2 => 0xf5,
        });
    }
    code.push(0x00); // STOP
    if let Some(total_len) = target_total_len {
        let target_code_len = total_len - child_initcode.len();
        assert!(code.len() <= target_code_len);
        while code.len() < target_code_len {
            code.push(0x5f); // PUSH0 padding after STOP (unreachable)
        }
    }
    let data_offset = code.len();
    for patch in data_offset_patches {
        code[patch] = (data_offset >> 8) as u8;
        code[patch + 1] = (data_offset & 0xff) as u8;
    }
    code.extend_from_slice(child_initcode);
    if let Some(total_len) = target_total_len {
        assert_eq!(code.len(), total_len);
    }
    code
}

fn build_wide_codecopy_factory(child_initcode: &[u8], sites: usize, kind: CreateKind) -> Vec<u8> {
    build_wide_codecopy_factory_with_target(child_initcode, sites, kind, None)
}

fn build_self_embedding_factory() -> Vec<u8> {
    let mut code = Vec::new();
    let len_patch = code.len() + 1;
    emit_push_fixed(&mut code, 0, 2); // size (patched below)
    emit_push_fixed(&mut code, 0, 2); // src offset 0
    code.extend_from_slice(&[0x60, 0x00, 0x39]); // dest 0; CODECOPY
    code.extend_from_slice(&[0x60, 0x2a]); // salt 0x2a
    let size_patch = code.len() + 1;
    emit_push_fixed(&mut code, 0, 2); // size (patched below)
    code.extend_from_slice(&[0x60, 0x00]); // offset 0
    code.extend_from_slice(&[0x60, 0x00]); // value 0
    code.extend_from_slice(&[0xf5, 0x00]); // CREATE2; STOP
    let len = code.len();
    code[len_patch] = (len >> 8) as u8;
    code[len_patch + 1] = (len & 0xff) as u8;
    code[size_patch] = (len >> 8) as u8;
    code[size_patch + 1] = (len & 0xff) as u8;
    code
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn plain_runtime_and_empty_are_not_initcode() {
    let runtime = build_dispatch_runtime(&[[0x12, 0x34, 0x56, 0x78]]);
    let report = analyze_initcode(&runtime);
    assert_eq!(report.kind, CodeKind::Runtime);
    assert!(!report.is_initcode());
    assert!(report.runtime_split.is_none());
    assert!(report.constructor_args.is_none());
    assert!(report.immutable_patches.is_empty());
    assert!(!report.is_immutable_patched());
    assert!(!report.analysis_truncated);

    let empty = analyze_initcode(&[]);
    assert_eq!(empty.kind, CodeKind::Empty);
    assert!(empty.runtime_split.is_none());
    assert!(empty.constructor_args.is_none());
    assert!(empty.patched_runtime_offsets().is_empty());
}

#[test]
fn splits_standard_solidity_initcode_with_cbor_metadata() {
    let mut runtime = build_dispatch_runtime(&[[0xab, 0xcd, 0xef, 0x01]]);
    let exec_len = runtime.len();
    let metadata = solc_metadata_tail([0, 8, 20]);
    let metadata_len = metadata.len();
    runtime.extend_from_slice(&metadata);

    let initcode = build_solidity_initcode(&runtime, &[], &[]);
    let report = analyze_initcode(&initcode);
    assert!(report.is_initcode());
    assert_eq!(report.kind, CodeKind::Initcode);
    let split = report.runtime_split.as_ref().expect("runtime split");
    assert_eq!(split.runtime_len, runtime.len());
    assert_eq!(split.runtime, runtime);
    assert_eq!(split.runtime_offset, initcode.len() - runtime.len());

    let parsed = split.metadata.as_ref().expect("CBOR metadata");
    assert_eq!(parsed.compiler.as_deref(), Some("solc"));
    assert_eq!(parsed.compiler_version.as_deref(), Some("0.8.20"));
    assert_eq!(parsed.offset, exec_len);
    assert_eq!(parsed.tail_len, metadata_len);
    assert!(
        report
            .constructor_args
            .as_ref()
            .is_some_and(|a| a.args.is_empty())
    );
    assert!(report.immutable_patches.is_empty());
}

#[test]
fn splits_vyper_style_codesize_sub_initcode() {
    let runtime = build_dispatch_runtime(&[[0xde, 0xad, 0xbe, 0xef]]);
    let initcode = build_dynamic_length_initcode(&runtime);
    let report = analyze_initcode(&initcode);
    assert!(report.is_initcode());
    let split = report.runtime_split.as_ref().expect("runtime split");
    assert_eq!(split.runtime_offset, 14);
    assert_eq!(split.runtime_len, runtime.len());
    assert_eq!(split.runtime, runtime);
    assert!(split.metadata.is_none());
    let args = report.constructor_args.as_ref().expect("args container");
    assert!(args.args.is_empty());
    assert_eq!(args.offset, initcode.len());
}

#[test]
fn slices_trailing_abi_constructor_args_address_uint256_string() {
    let runtime = build_dispatch_runtime(&[[0x11, 0x22, 0x33, 0x44]]);
    let mut initcode = build_solidity_initcode(&runtime, &[], &[]);
    let runtime_end = initcode.len();

    let address = [0xaa; 20];
    let mut address_word = [0u8; 32];
    address_word[12..].copy_from_slice(&address);
    let uint_word = word_from_u64(0x1234_5678_9abc_def0);

    // head: address, uint256, offset(0x60); tail: length(5) + "hello" padded.
    let mut tail = Vec::new();
    let mut length_word = [0u8; 32];
    length_word[31] = 5;
    tail.extend_from_slice(&length_word);
    let mut text_word = [0u8; 32];
    text_word[..5].copy_from_slice(b"hello");
    tail.extend_from_slice(&text_word);

    let mut args = Vec::new();
    args.extend_from_slice(&address_word);
    args.extend_from_slice(&uint_word);
    args.extend_from_slice(&word_from_u64(0x60));
    args.extend_from_slice(&tail);
    initcode.extend_from_slice(&args);

    let report = analyze_initcode(&initcode);
    assert!(report.is_initcode());
    let split = report.runtime_split.as_ref().expect("runtime split");
    assert_eq!(split.runtime, runtime);
    let decoded = report.constructor_args.as_ref().expect("constructor args");
    assert_eq!(decoded.offset, runtime_end);
    assert_eq!(decoded.raw, args);
    assert_eq!(decoded.trailing_partial_bytes, 0);
    assert_eq!(decoded.args.len(), 3);
    match &decoded.args[0] {
        DecodedArg::Static(word) => {
            assert_eq!(word_as_address(word), Some(address));
            assert_eq!(word_as_u64(word), None);
        }
        other => panic!("unexpected arg: {other:?}"),
    }
    match &decoded.args[1] {
        DecodedArg::Static(word) => assert_eq!(word_as_u64(word), Some(0x1234_5678_9abc_def0)),
        other => panic!("unexpected arg: {other:?}"),
    }
    match &decoded.args[2] {
        DecodedArg::DynamicString {
            head_index,
            offset,
            value,
        } => {
            assert_eq!(*head_index, 2);
            assert_eq!(*offset, 0x60);
            assert_eq!(value, "hello");
        }
        other => panic!("unexpected arg: {other:?}"),
    }
}

#[test]
fn constructor_args_without_trailing_data_is_empty() {
    let runtime = vec![0x00; 48];
    let initcode = build_solidity_initcode(&runtime, &[], &[]);
    let report = analyze_initcode(&initcode);
    let decoded = report.constructor_args.as_ref().expect("constructor args");
    assert_eq!(decoded.offset, initcode.len());
    assert!(decoded.raw.is_empty());
    assert!(decoded.args.is_empty());
    assert_eq!(decoded.trailing_partial_bytes, 0);

    // Non-ABI trailing garbage is preserved as a partial slice and never panics.
    let mut with_garbage = initcode.clone();
    with_garbage.extend_from_slice(&[0xde, 0xad, 0xbe]);
    let report = analyze_initcode(&with_garbage);
    let decoded = report.constructor_args.as_ref().expect("constructor args");
    assert_eq!(decoded.raw, vec![0xde, 0xad, 0xbe]);
    assert!(decoded.args.is_empty());
    assert_eq!(decoded.trailing_partial_bytes, 3);
}

#[test]
fn decodes_dynamic_bytes_when_tail_is_not_utf8() {
    let runtime = vec![0x00; 48];
    let mut initcode = build_solidity_initcode(&runtime, &[], &[]);
    let mut args = Vec::new();
    args.extend_from_slice(&word_from_u64(0x20)); // one dynamic arg at 0x20
    args.extend_from_slice(&word_from_u64(3)); // length 3
    let mut data = [0u8; 32];
    data[..3].copy_from_slice(&[0xff, 0x00, 0xfe]);
    args.extend_from_slice(&data);
    initcode.extend_from_slice(&args);

    let report = analyze_initcode(&initcode);
    let decoded = report.constructor_args.as_ref().expect("constructor args");
    assert_eq!(decoded.args.len(), 1);
    match &decoded.args[0] {
        DecodedArg::DynamicBytes {
            head_index,
            offset,
            value,
        } => {
            assert_eq!(*head_index, 0);
            assert_eq!(*offset, 0x20);
            assert_eq!(value, &vec![0xff, 0x00, 0xfe]);
        }
        other => panic!("unexpected arg: {other:?}"),
    }
}

#[test]
fn detects_immutable_mstore_patches_and_distinguishes_unpatched() {
    let runtime = vec![0x00; 128];
    // Pre-CODECOPY free-memory-pointer store at 0x40 is still inside the runtime range
    // and must not be reported as an immutable patch.
    let mut prologue = Vec::new();
    prologue.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52]);

    let unpatched = build_solidity_initcode(&runtime, &prologue, &[]);
    let report = analyze_initcode(&unpatched);
    assert!(report.is_initcode());
    assert!(!report.is_immutable_patched());
    assert!(report.immutable_patches.is_empty());

    let patch_value = word_from_u64(0xdead_beef);
    let patched = build_solidity_initcode(&runtime, &prologue, &[(0x60, patch_value)]);
    let report = analyze_initcode(&patched);
    assert!(report.is_initcode());
    assert!(report.is_immutable_patched());
    assert_eq!(report.patched_runtime_offsets(), vec![0x60]);
    assert_eq!(report.immutable_patches.len(), 1);
    let patch = &report.immutable_patches[0];
    assert_eq!(patch.runtime_offset, 0x60);
    assert_eq!(patch.width, 32);
    assert_eq!(patch.value, Some(patch_value));
    let split = report.runtime_split.as_ref().expect("runtime split");
    assert_eq!(split.runtime, runtime);
}

#[test]
fn extracts_eip1167_clone_factory_with_create_and_detects_proxy_child() {
    let implementation = [0x42; 20];
    let factory = build_inline_clone_factory(implementation, CreateKind::Create);
    let report = analyze_factory(&factory);
    assert_eq!(report.runtime_len, factory.len());
    assert!(!report.analysis_truncated);
    assert_eq!(report.create_sites.len(), 1);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create);
    assert!(site.salt.is_none());
    assert_eq!(site.mem_offset, Some(0));
    assert_eq!(site.mem_size, Some(55));
    assert_eq!(site.value, Some(word_zero()));
    assert!(!site.depth_capped);

    let child = site.child.as_ref().expect("child contract");
    assert_eq!(child.embedded_initcode, eip1167_initcode(implementation));
    assert_eq!(child.extraction_source, ExtractionSource::InlinePushMstore);
    let split = child.runtime_split.as_ref().expect("child runtime split");
    assert_eq!(split.runtime, eip1167_runtime(implementation));
    assert_eq!(split.runtime_len, 45);
    let summary = child.summary.as_ref().expect("child summary");
    assert_eq!(summary.proxy_kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(
        summary.static_proxy_target.as_deref(),
        Some("0x4242424242424242424242424242424242424242")
    );
    assert_eq!(summary.raw_len, 45);
    assert!(summary.function_selectors.is_empty());
}

#[test]
fn extracts_eip1167_clone_factory_with_create2_constant_salt() {
    let implementation = [0x7a; 20];
    let factory = build_inline_clone_factory(implementation, CreateKind::Create2);
    let report = analyze_factory(&factory);
    assert_eq!(report.create_sites.len(), 1);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create2);
    assert_eq!(
        site.salt,
        Some(SaltProvenance::Constant(word_from_u64(0x1234_5678)))
    );
    let child = site.child.as_ref().expect("child contract");
    assert_eq!(child.extraction_source, ExtractionSource::InlinePushMstore);
    assert_eq!(
        child.summary.as_ref().map(|s| &s.proxy_kind),
        Some(&ProxyKind::Eip1167MinimalProxy)
    );
}

#[test]
fn extracts_mload_relative_mstore_clone_factory_via_concrete_memory() {
    let implementation = [0x99; 20];
    let factory = build_oz_style_inline_clone_factory(implementation);
    let report = analyze_factory(&factory);
    assert_eq!(report.create_sites.len(), 1);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create);
    assert_eq!(site.mem_offset, Some(0x80));
    assert_eq!(site.mem_size, Some(55));
    let child = site.child.as_ref().expect("child contract");
    assert_eq!(child.embedded_initcode, eip1167_initcode(implementation));
    assert_eq!(child.extraction_source, ExtractionSource::InlinePushMstore);
    assert_eq!(
        child.summary.as_ref().map(|s| &s.proxy_kind),
        Some(&ProxyKind::Eip1167MinimalProxy)
    );
}

#[test]
fn classifies_create2_calldata_salt_provenance() {
    let child_runtime = vec![0x00; 48];
    let child_initcode = build_solidity_initcode(&child_runtime, &[], &[]);
    // PUSH1 0x04; CALLDATALOAD
    let factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x60, 0x04, 0x35]);
    let report = analyze_factory(&factory);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create2);
    assert_eq!(site.salt, Some(SaltProvenance::Calldata));
    let child = site.child.as_ref().expect("child contract");
    assert_eq!(child.extraction_source, ExtractionSource::Codecopy);
    assert_eq!(child.embedded_initcode, child_initcode);
}

#[test]
fn classifies_create2_keccak_derived_and_unknown_salt_provenance() {
    let child_runtime = vec![0x00; 48];
    let child_initcode = build_solidity_initcode(&child_runtime, &[], &[]);

    // PUSH1 0x20; PUSH1 0x00; KECCAK256
    let keccak_factory = build_codecopy_factory(
        &child_initcode,
        CreateKind::Create2,
        &[0x60, 0x20, 0x60, 0x00, 0x20],
    );
    let keccak_report = analyze_factory(&keccak_factory);
    assert_eq!(
        keccak_report.create_sites[0].salt,
        Some(SaltProvenance::KeccakOrDerived)
    );

    // TIMESTAMP is treated as non-constant derived provenance.
    let timestamp_factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x42]);
    let timestamp_report = analyze_factory(&timestamp_factory);
    assert_eq!(
        timestamp_report.create_sites[0].salt,
        Some(SaltProvenance::KeccakOrDerived)
    );

    // POP on an empty stack forces the final salt pop to underflow -> Unknown.
    let unknown_factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x50]);
    let unknown_report = analyze_factory(&unknown_factory);
    assert_eq!(
        unknown_report.create_sites[0].salt,
        Some(SaltProvenance::Unknown)
    );
}

#[test]
fn extracts_codecopy_data_section_child_and_analyzes_selectors() {
    let child_selectors = [
        [0xa9, 0x05, 0x9c, 0xbb],
        [0x70, 0xa0, 0x82, 0x31],
        [0x18, 0x16, 0x0d, 0xdd],
    ];
    let child_runtime = build_dispatch_runtime(&child_selectors);
    let child_initcode = build_solidity_initcode(&child_runtime, &[], &[]);
    let mut salt_ops = vec![0x7f];
    salt_ops.extend_from_slice(&word_from_u64(0xfeed_face));
    let factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &salt_ops);
    let report = analyze_factory(&factory);
    assert_eq!(report.create_sites.len(), 1);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create2);
    assert_eq!(site.mem_offset, Some(0));
    assert_eq!(site.mem_size, Some(child_initcode.len()));
    assert_eq!(
        site.salt,
        Some(SaltProvenance::Constant(word_from_u64(0xfeed_face)))
    );
    let child = site.child.as_ref().expect("child contract");
    assert_eq!(child.extraction_source, ExtractionSource::Codecopy);
    assert_eq!(child.embedded_initcode, child_initcode);
    let split = child.runtime_split.as_ref().expect("child runtime split");
    assert_eq!(split.runtime, child_runtime);
    assert!(split.metadata.is_none());
    let summary = child.summary.as_ref().expect("summary");
    assert_eq!(
        summary.function_selectors,
        vec!["0x18160ddd", "0x70a08231", "0xa9059cbb"]
    );
    assert_eq!(summary.proxy_kind, ProxyKind::None);
    assert!(summary.static_proxy_target.is_none());
    assert!(summary.metadata_compiler.is_none());
    assert!(summary.metadata_version.is_none());
    assert_eq!(summary.raw_len, child_runtime.len());
    assert!(summary.exec_len <= summary.raw_len);
    assert!(summary.instruction_count > 0);
    assert!(summary.block_count > 0);
    assert!(summary.codehash.starts_with("0x"));
    let nested = child.nested_factory.as_ref().expect("nested analysis");
    assert!(nested.create_sites.is_empty());
}

#[test]
fn handles_create_and_create2_sites_in_one_factory() {
    let child_runtime = build_dispatch_runtime(&[[0x12, 0x34, 0x56, 0x78]]);
    let child_initcode = build_solidity_initcode(&child_runtime, &[], &[]);

    let mut factory = Vec::new();
    let mut data_offset_patches = Vec::new();
    // Site 1: CODECOPY child data to memory 0, then CREATE.
    data_offset_patches.push(factory.len() + 4);
    emit_push_fixed(&mut factory, child_initcode.len() as u64, 2);
    emit_push_fixed(&mut factory, 0, 2);
    factory.extend_from_slice(&[0x60, 0x00, 0x39]);
    emit_push_fixed(&mut factory, child_initcode.len() as u64, 2);
    factory.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf0]);
    // Site 2: CODECOPY the same data section again, then CREATE2 with constant salt 0x77.
    data_offset_patches.push(factory.len() + 4);
    emit_push_fixed(&mut factory, child_initcode.len() as u64, 2);
    emit_push_fixed(&mut factory, 0, 2);
    factory.extend_from_slice(&[0x60, 0x00, 0x39]);
    factory.extend_from_slice(&[0x60, 0x77]);
    emit_push_fixed(&mut factory, child_initcode.len() as u64, 2);
    factory.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf5, 0x00]);
    let data_offset = factory.len();
    for pos in data_offset_patches {
        factory[pos] = (data_offset >> 8) as u8;
        factory[pos + 1] = (data_offset & 0xff) as u8;
    }
    factory.extend_from_slice(&child_initcode);

    let report = analyze_factory(&factory);
    assert_eq!(report.create_sites.len(), 2);
    assert_eq!(report.create_sites[0].kind, CreateKind::Create);
    assert!(report.create_sites[0].salt.is_none());
    assert_eq!(report.create_sites[1].kind, CreateKind::Create2);
    assert_eq!(
        report.create_sites[1].salt,
        Some(SaltProvenance::Constant(word_from_u64(0x77)))
    );
    for site in &report.create_sites {
        let child = site.child.as_ref().expect("child contract");
        assert_eq!(child.embedded_initcode, child_initcode);
        assert_eq!(child.extraction_source, ExtractionSource::Codecopy);
        assert_eq!(
            child.summary.as_ref().map(|s| s.function_selectors.clone()),
            Some(vec!["0x12345678".to_string()])
        );
    }
}

#[test]
fn recursively_analyzes_nested_factory_chain_with_depth_cap() {
    // Root factory embeds a factory runtime, which embeds a factory runtime, which embeds a
    // plain contract runtime with one selector.
    let leaf_selector = [0xca, 0xfe, 0xba, 0xbe];
    let root_runtime = build_nested_factory_chain(leaf_selector, 3);
    let report = analyze_factory_with_depth(&root_runtime, 4);
    let root_site = &report.create_sites[0];
    let level1 = root_site.child.as_ref().expect("level1 child");
    let level1_factory = level1
        .nested_factory
        .as_ref()
        .expect("level1 nested factory");
    assert_eq!(level1_factory.create_sites.len(), 1);
    let level2 = level1_factory.create_sites[0]
        .child
        .as_ref()
        .expect("level2 child");
    let level2_factory = level2
        .nested_factory
        .as_ref()
        .expect("level2 nested factory");
    assert_eq!(level2_factory.create_sites.len(), 1);
    let leaf = level2_factory.create_sites[0]
        .child
        .as_ref()
        .expect("leaf child");
    let leaf_summary = leaf.summary.as_ref().expect("leaf summary");
    assert_eq!(
        leaf_summary.function_selectors,
        vec!["0xcafebabe".to_string()]
    );

    // Strict recursion cap: at max_depth=1 the direct child runtime is analyzed for create
    // sites, but no embedded grandchild is extracted.
    let capped = analyze_factory_with_depth(&root_runtime, 1);
    let capped_level1 = capped.create_sites[0]
        .child
        .as_ref()
        .expect("direct child at depth 1")
        .nested_factory
        .as_ref()
        .expect("capped factory analysis");
    assert_eq!(capped_level1.create_sites.len(), 1);
    assert!(capped_level1.create_sites[0].depth_capped);
    assert!(capped_level1.create_sites[0].child.is_none());

    // max_depth=0 performs no child extraction at all.
    let zero = analyze_factory_with_depth(&root_runtime, 0);
    assert_eq!(zero.create_sites.len(), 1);
    assert!(zero.create_sites[0].depth_capped);
    assert!(zero.create_sites[0].child.is_none());
}

#[test]
fn factory_without_create_sites_reports_empty() {
    let runtime = build_dispatch_runtime(&[[0x01, 0x02, 0x03, 0x04]]);
    let report = analyze_factory(&runtime);
    assert_eq!(report.runtime_len, runtime.len());
    assert!(report.create_sites.is_empty());
    assert!(!report.analysis_truncated);

    let empty = analyze_factory(&[]);
    assert_eq!(empty.runtime_len, 0);
    assert!(empty.create_sites.is_empty());
}

#[test]
fn adversarial_truncated_and_overflow_bytecodes_never_panic_and_stay_bounded() {
    let mut adversarial = Vec::new();
    // Huge CODECOPY size/source (u64::MAX) that would overflow naive usize addition.
    adversarial.push(0x67); // PUSH8 size
    adversarial.extend_from_slice(&[0xff; 8]);
    adversarial.push(0x67); // PUSH8 src
    adversarial.extend_from_slice(&[0xff; 8]);
    adversarial.extend_from_slice(&[0x60, 0x00]); // PUSH1 0 dest
    adversarial.push(0x39); // CODECOPY
    adversarial.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf3]); // RETURN(0, 0)
    let report = analyze_initcode(&adversarial);
    assert_eq!(report.kind, CodeKind::Runtime);
    assert!(report.runtime_split.is_none());

    // Truncated PUSH immediates and truncation-prone opcode streams.
    let truncated_inputs: [&[u8]; 5] = [
        &[0x7f],
        &[0x7f, 0x01, 0x02],
        &[0x61, 0xff],
        &[0x3d, 0x60, 0x2d, 0x80, 0x60, 0x0a, 0x3d, 0x39],
        &[0x5b, 0x5b, 0x5b],
    ];
    for input in truncated_inputs {
        let report = analyze_initcode(input);
        if let Some(split) = report.runtime_split {
            assert!(split.runtime_offset + split.runtime_len <= input.len());
        }
        let factory_report = analyze_factory(input);
        for site in &factory_report.create_sites {
            if let Some(child) = &site.child {
                assert!(child.embedded_initcode.len() <= MAX_CHILD_BYTECODE);
            }
        }
    }

    // Adversarial factory CREATE2 with huge memory size/offset.
    let mut huge_factory = Vec::new();
    huge_factory.push(0x7f);
    huge_factory.extend_from_slice(&[0xff; 32]); // salt
    huge_factory.push(0x7f);
    huge_factory.extend_from_slice(&[0xff; 32]); // size
    huge_factory.push(0x7f);
    huge_factory.extend_from_slice(&[0xff; 32]); // offset
    huge_factory.extend_from_slice(&[0x60, 0x00]); // value
    huge_factory.extend_from_slice(&[0xf5, 0x00]); // CREATE2; STOP
    let report = analyze_factory(&huge_factory);
    assert!(report.create_sites.len() <= 1);
    for site in &report.create_sites {
        assert!(site.child.is_none());
    }

    // Randomized small inputs: zero panics, deterministic, bounded outputs.
    for seed in 0..256u64 {
        let bytes = random_bytecode(seed, 96);
        let first = analyze_initcode(&bytes);
        let second = analyze_initcode(&bytes);
        assert_eq!(first, second);
        if let Some(split) = &first.runtime_split {
            assert!(split.runtime_offset + split.runtime_len <= bytes.len());
        }
        let factory_a = analyze_factory(&bytes);
        let factory_b = analyze_factory(&bytes);
        assert_eq!(factory_a, factory_b);
    }

    // Long linear stream hits the reachability/simulation cap with bounded work.
    let long_stream = vec![0x5b; 6000]; // > MAX_REACHABLE_BLOCKS JUMPDESTs
    let report = analyze_initcode(&long_stream);
    assert_eq!(report.kind, CodeKind::Runtime);
    assert!(report.analysis_truncated);
    let factory_report = analyze_factory(&long_stream);
    assert!(factory_report.create_sites.is_empty());
    assert!(factory_report.analysis_truncated);
}

#[test]
fn deterministic_output_across_repeated_runs() {
    let implementation = [0x5c; 20];
    let factory = build_inline_clone_factory(implementation, CreateKind::Create2);
    let a = analyze_factory(&factory);
    let b = analyze_factory(&factory);
    assert_eq!(a, b);
    assert_eq!(a.create_sites.len(), 1);

    let runtime = vec![0x00; 64];
    let initcode = build_solidity_initcode(&runtime, &[], &[(0x20, word_from_u64(7))]);
    let report_a = analyze_initcode(&initcode);
    let report_b = analyze_initcode(&initcode);
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.patched_runtime_offsets(), vec![0x20]);
}

#[test]
fn word_arithmetic_and_shift_helpers_are_bounded_and_correct() {
    assert_eq!(
        word_as_u64(&word_from_u64(0x0102_0304_0506_0708)),
        Some(0x0102_0304_0506_0708)
    );
    assert_eq!(word_as_u64(&word_from_imm(&[0x12, 0x34])), Some(0x1234));
    assert_eq!(word_as_u64(&word_from_imm(&[0xff; 32])), None);
    assert_eq!(word_as_usize(&word_from_u64(17)), Some(17));

    let a = word_from_u64(0x1234);
    let b = word_from_u64(0x00ff);
    assert_eq!(word_add(&a, &b), word_from_u64(0x1333));
    assert_eq!(word_sub(&a, &b), word_from_u64(0x1135));
    assert_eq!(word_and(&a, &b), word_from_u64(0x0034));
    assert_eq!(word_or(&a, &b), word_from_u64(0x12ff));
    assert_eq!(word_xor(&a, &b), word_from_u64(0x12cb));
    assert_eq!(word_shl(&a, 8), word_from_u64(0x123400));
    assert_eq!(word_shl(&a, 256), word_zero());
    assert_eq!(word_shr(&a, 8), word_from_u64(0x12));
    assert_eq!(word_shr(&a, 4), word_from_u64(0x0123));
    assert_eq!(word_shr(&a, 256), word_zero());

    let mut address_word = [0u8; 32];
    address_word[12..].copy_from_slice(&[0x11; 20]);
    assert_eq!(word_as_address(&address_word), Some([0x11; 20]));
    // A small integer also fits the low-20-byte address shape; high bytes reject non-addresses.
    let mut low_address = [0u8; 32];
    low_address[31] = 1;
    assert_eq!(
        word_as_address(&low_address),
        Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    );
    assert_eq!(word_as_address(&word_from_imm(&[0xff; 32])), None);
}

// Keep `parse_metadata` and `word_from_slice` referenced through a direct metadata-boundary
// helper assertion so the prototype exercises both direct and strip_metadata paths.
#[test]
fn direct_metadata_boundary_matches_strip_metadata_view() {
    let mut runtime = vec![0x00; 32];
    runtime.extend_from_slice(&solc_metadata_tail([0, 8, 26]));
    let parsed = parse_metadata(&runtime).expect("direct metadata parse");
    let (exec, stripped) = strip_metadata(&runtime);
    assert_eq!(exec.len(), parsed.offset);
    assert_eq!(stripped.expect("stripped metadata"), parsed);
    assert_eq!(runtime.len(), parsed.offset + parsed.tail_len);
}

#[test]
fn runtime_with_dispatcher_and_codecopy_return_is_not_initcode() {
    let selector = [0x12, 0x34, 0x56, 0x78];
    let literal = b"hello-from-runtime-code";
    let runtime = build_runtime_returning_code_literal(selector, literal);
    let report = analyze_initcode(&runtime);
    assert_eq!(report.kind, CodeKind::Runtime);
    assert!(!report.is_initcode());
    assert!(report.runtime_split.is_none());
    assert!(report.constructor_args.is_none());
    assert!(report.immutable_patches.is_empty());

    // Repeating the analysis is deterministic and still classifies as runtime code.
    let report2 = analyze_initcode(&runtime);
    assert_eq!(report2.kind, CodeKind::Runtime);
}

#[test]
fn nonzero_dest_immutable_patch_is_relative_and_skips_free_memory_pointer() {
    let runtime = vec![0u8; 128];
    let patch_value = word_from_u64(0xfeed_beef);
    // CODECOPY into dest 0x80; initialize MSTORE(0x40, 0x80) after CODECOPY (must be
    // ignored), then patch runtime offset 0x10 at absolute memory offset 0x90.
    let after_codecopy = [
        0x60, 0x80, // PUSH1 0x80 value
        0x60, 0x40, // PUSH1 0x40 offset
        0x52, // MSTORE
    ];
    let initcode = build_solidity_initcode_custom(
        &runtime,
        &[],
        &[(0x10, patch_value)],
        0x80,
        &after_codecopy,
    );
    let report = analyze_initcode(&initcode);
    assert!(report.is_initcode());
    let split = report.runtime_split.as_ref().expect("runtime split");
    assert_eq!(split.runtime_offset, initcode.len() - runtime.len());
    assert_eq!(split.runtime_len, runtime.len());
    assert_eq!(split.runtime, runtime);
    assert_eq!(report.immutable_patches.len(), 1);
    assert_eq!(report.patched_runtime_offsets(), vec![0x10]);
    assert_eq!(report.immutable_patches[0].value, Some(patch_value));
    assert_eq!(report.immutable_patches[0].width, 32);

    // Without patches, the free-memory pointer MSTORE after CODECOPY is not a patch.
    let unpatched = build_solidity_initcode_custom(&runtime, &[], &[], 0x80, &after_codecopy);
    let unpatched_report = analyze_initcode(&unpatched);
    assert!(unpatched_report.is_initcode());
    assert!(unpatched_report.immutable_patches.is_empty());
}

#[test]
fn create2_exact_stack_order_and_all_salt_provenance_variants() {
    let child_initcode = build_solidity_initcode(&[0u8; 48], &[], &[]);

    // Non-zero value and a distinct constant salt: catches any value/offset/size/salt pop order mix-up.
    let mut constant_salt = vec![0x62]; // PUSH3
    constant_salt.extend_from_slice(&[0x12, 0x34, 0x56]);
    let factory =
        build_codecopy_factory_with_value(&child_initcode, CreateKind::Create2, &constant_salt, 7);
    let report = analyze_factory(&factory);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create2);
    assert_eq!(site.value, Some(word_from_u64(7)));
    assert_eq!(site.mem_offset, Some(0));
    assert_eq!(site.mem_size, Some(child_initcode.len()));
    assert_eq!(
        site.salt,
        Some(SaltProvenance::Constant(word_from_u64(0x123456)))
    );
    assert_eq!(
        site.child.as_ref().map(|c| c.embedded_initcode.clone()),
        Some(child_initcode.clone())
    );

    let caller_factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x33]);
    assert_eq!(
        analyze_factory(&caller_factory).create_sites[0].salt,
        Some(SaltProvenance::Caller)
    );

    let calldata_factory =
        build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x60, 0x04, 0x35]);
    assert_eq!(
        analyze_factory(&calldata_factory).create_sites[0].salt,
        Some(SaltProvenance::Calldata)
    );

    let keccak_factory = build_codecopy_factory(
        &child_initcode,
        CreateKind::Create2,
        &[0x60, 0x20, 0x60, 0x00, 0x20],
    );
    assert_eq!(
        analyze_factory(&keccak_factory).create_sites[0].salt,
        Some(SaltProvenance::KeccakOrDerived)
    );

    let unknown_factory = build_codecopy_factory(&child_initcode, CreateKind::Create2, &[0x50]);
    assert_eq!(
        analyze_factory(&unknown_factory).create_sites[0].salt,
        Some(SaltProvenance::Unknown)
    );
}

#[test]
fn create2_address_matches_eip1014_reference_vector() {
    let deployer = [0u8; 20];
    let salt = word_zero();
    let init_hash = keccak_word(&[0x00]).expect("keccak word");
    let address = create2_address(deployer, &salt, &init_hash).expect("create2 address");
    assert_eq!(
        address,
        [
            0x4d, 0x1a, 0x2e, 0x2b, 0xb4, 0xf8, 0x8f, 0x02, 0x50, 0xf2, 0x6f, 0xff, 0xf0, 0x98,
            0xb0, 0xb3, 0x0b, 0x26, 0xbf, 0x38
        ]
    );
}

#[test]
fn extract_eip1167_target_handles_static_push20_and_dynamic_calldataload() {
    let implementation = [0x5a; 20];
    let static_runtime = eip1167_runtime(implementation);
    assert_eq!(
        extract_eip1167_target(&static_runtime),
        Some(Eip1167Target::Constant(implementation))
    );

    let dynamic_runtime = dynamic_eip1167_runtime();
    assert_eq!(
        extract_eip1167_target(&dynamic_runtime),
        Some(Eip1167Target::DynamicCalldata)
    );
    assert_eq!(extract_eip1167_target(&[0x00, 0x01]), None);

    // Factory extraction still recovers the dynamic-target clone initcode and runtime.
    let dynamic_initcode = eip1167_initcode_for_runtime(&dynamic_runtime);
    let factory = build_inline_factory_from_initcode(&dynamic_initcode, CreateKind::Create2);
    let report = analyze_factory(&factory);
    let child = report.create_sites[0]
        .child
        .as_ref()
        .expect("dynamic child");
    assert_eq!(child.embedded_initcode, dynamic_initcode);
    let split = child.runtime_split.as_ref().expect("dynamic split");
    assert_eq!(split.runtime, dynamic_runtime);
    assert_eq!(
        extract_eip1167_target(&split.runtime),
        Some(Eip1167Target::DynamicCalldata)
    );
}

#[test]
fn recursive_factory_depth_cap_and_wide_branch_budget_terminate() {
    // Default depth cap: follow a long nested chain and verify it stops at MAX_RECURSION_DEPTH.
    let leaf_selector = [0xba, 0xad, 0xf0, 0x0d];
    let deep_root = build_nested_factory_chain(leaf_selector, 8);
    let deep_report = analyze_factory(&deep_root);
    let mut report = deep_report;
    let mut levels = 0usize;
    loop {
        let site = &report.create_sites[0];
        if site.depth_capped {
            assert!(site.child.is_none());
            break;
        }
        levels += 1;
        assert!(levels <= MAX_RECURSION_DEPTH, "unbounded recursion");
        let child = site.child.as_ref().expect("child");
        match child.nested_factory.as_ref() {
            Some(nested) => report = (**nested).clone(),
            None => break,
        }
    }
    assert_eq!(levels, MAX_RECURSION_DEPTH);

    // Wide branching (10^depth) must be capped by the global analysis node budget.
    let leaf_runtime = vec![0x00; 16];
    let mut child_initcode = build_solidity_initcode(&leaf_runtime, &[], &[]);
    for _ in 0..4 {
        let wide_runtime = build_wide_codecopy_factory(&child_initcode, 10, CreateKind::Create2);
        child_initcode = build_solidity_initcode(&wide_runtime, &[], &[]);
    }
    let wide_root = build_wide_codecopy_factory(&child_initcode, 10, CreateKind::Create2);
    let first = analyze_factory(&wide_root);
    let second = analyze_factory(&wide_root);
    assert_eq!(first, second);
    assert!(first.analysis_truncated);

    fn count_sites(report: &FactoryReport, remaining: &mut usize) -> usize {
        if *remaining == 0 {
            return 0;
        }
        *remaining -= 1;
        let mut total = report.create_sites.len();
        for site in &report.create_sites {
            if let Some(child) = &site.child
                && let Some(nested) = &child.nested_factory
            {
                total += count_sites(nested, remaining);
            }
        }
        total
    }
    let mut budget = MAX_FACTORY_NODES * 4;
    let total_sites = count_sites(&first, &mut budget);
    assert!(total_sites <= (MAX_FACTORY_NODES + 1) * 10);
}

#[test]
fn self_embedding_factory_terminates_with_bounded_analysis() {
    let runtime = build_self_embedding_factory();
    assert_eq!(runtime.len() as u64, {
        let len = runtime.len() as u64;
        // First two bytes of the first PUSH2 immediate encode the bytecode length.
        (u16::from_be_bytes([runtime[1], runtime[2]]) as u64).max(len)
    });
    let report = analyze_factory(&runtime);
    assert_eq!(report.create_sites.len(), 1);
    let site = &report.create_sites[0];
    assert_eq!(site.kind, CreateKind::Create2);
    assert_eq!(
        site.salt,
        Some(SaltProvenance::Constant(word_from_u64(0x2a)))
    );
    let child = site.child.as_ref().expect("self child");
    assert_eq!(child.embedded_initcode, runtime);
    assert!(child.nested_factory.is_none());
}

#[test]
fn u256_overflow_and_nonzero_dest_codecopy_are_bounded() {
    // CODECOPY with u256 max source and size against non-zero dest must not panic.
    let mut adversarial = Vec::new();
    adversarial.push(0x7f); // PUSH32 size = 2^256 - 1
    adversarial.extend_from_slice(&[0xff; 32]);
    adversarial.push(0x7f); // PUSH32 src = 2^256 - 1
    adversarial.extend_from_slice(&[0xff; 32]);
    adversarial.extend_from_slice(&[0x60, 0x80]); // dest 0x80
    adversarial.push(0x39); // CODECOPY
    adversarial.extend_from_slice(&[0x60, 0x80, 0x60, 0x00, 0xf3]); // RETURN(0x80, 0)
    let report = analyze_initcode(&adversarial);
    assert_eq!(report.kind, CodeKind::Runtime);
    assert!(report.runtime_split.is_none());

    // CODECOPY with 32-byte truncated PUSH32 immediate has zero-padded immediate and stays bounded.
    let truncated_push32 = [0x7f, 0x01, 0x02, 0x03];
    let report = analyze_initcode(&truncated_push32);
    assert!(report.kind == CodeKind::Runtime || report.is_initcode());

    // MSTORE with overflowing offset never panics or reports a patch.
    let mut overflow_mstore = Vec::new();
    overflow_mstore.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x39]);
    overflow_mstore.push(0x7f);
    overflow_mstore.extend_from_slice(&[0xff; 32]);
    overflow_mstore.extend_from_slice(&[0x60, 0x00, 0x52]);
    overflow_mstore.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let report = analyze_initcode(&overflow_mstore);
    assert!(report.immutable_patches.is_empty());
}

#[test]
fn stress_24k_multi_create2_factory_is_bounded_and_deterministic() {
    let child_runtime = vec![0u8; 48];
    let child_initcode = build_solidity_initcode(&child_runtime, &[], &[]);
    let factory = build_wide_codecopy_factory_with_target(
        &child_initcode,
        100,
        CreateKind::Create2,
        Some(24_576),
    );
    assert_eq!(factory.len(), 24_576);

    let first = analyze_factory(&factory);
    let second = analyze_factory(&factory);
    assert_eq!(first, second);
    assert_eq!(first.runtime_len, 24_576);
    assert_eq!(first.create_sites.len(), 100);
    for (i, site) in first.create_sites.iter().enumerate() {
        assert_eq!(site.kind, CreateKind::Create2);
        assert_eq!(site.value, Some(word_zero()));
        assert_eq!(site.mem_offset, Some(0));
        assert_eq!(site.mem_size, Some(child_initcode.len()));
        assert_eq!(
            site.salt,
            Some(SaltProvenance::Constant(word_from_u64((i % 256) as u64)))
        );
        let child = site.child.as_ref().expect("stress child");
        assert_eq!(child.embedded_initcode, child_initcode);
        assert_eq!(child.extraction_source, ExtractionSource::Codecopy);
        assert_eq!(
            child.runtime_split.as_ref().map(|s| s.runtime.clone()),
            Some(child_runtime.clone())
        );
    }
}

#[test]
fn cbor_metadata_inside_runtime_with_trailing_args_has_exact_boundary() {
    let mut runtime = build_dispatch_runtime(&[[0xaa, 0xbb, 0xcc, 0xdd]]);
    let metadata = solc_metadata_tail([0, 8, 21]);
    runtime.extend_from_slice(&metadata);
    let mut initcode = build_solidity_initcode(&runtime, &[], &[]);
    let runtime_end = initcode.len();

    // One static address argument after the runtime (including its CBOR metadata).
    let mut arg = [0u8; 32];
    arg[12..].copy_from_slice(&[0xbb; 20]);
    initcode.extend_from_slice(&arg);

    let report = analyze_initcode(&initcode);
    assert!(report.is_initcode());
    let split = report.runtime_split.as_ref().expect("split");
    assert_eq!(split.runtime_offset + split.runtime_len, runtime_end);
    assert_eq!(split.runtime, runtime);
    assert!(split.metadata.is_some());
    let args = report.constructor_args.as_ref().expect("args");
    assert_eq!(args.offset, runtime_end);
    assert_eq!(args.raw, arg);
    assert_eq!(args.args.len(), 1);
    assert_eq!(args.trailing_partial_bytes, 0);

    // Exact zero trailing bytes yields empty args, not a phantom zero word.
    let no_args = analyze_initcode(&build_solidity_initcode(&runtime, &[], &[]));
    let empty = no_args.constructor_args.as_ref().expect("empty args");
    assert_eq!(empty.offset, runtime_end);
    assert!(empty.raw.is_empty());
    assert!(empty.args.is_empty());
    assert_eq!(empty.trailing_partial_bytes, 0);

    // 32 zero trailing bytes decode as a single zero static arg (all-zero constructor arg).
    let mut with_zero_arg = initcode[..runtime_end].to_vec();
    with_zero_arg.extend_from_slice(&[0u8; 32]);
    let zero_report = analyze_initcode(&with_zero_arg);
    let zero_args = zero_report.constructor_args.as_ref().expect("zero args");
    assert_eq!(zero_args.args.len(), 1);
    assert_eq!(zero_args.args[0], DecodedArg::Static(word_zero()));
}
