//! Stage-3 research prototype: static `LOG0..LOG4` event argument type & provenance decoder.
//!
//! This file is intentionally self-contained and only touches the integration-test scope. It uses
//! `evm_re::{disasm, cfg, selector, keccak256_hex, decode_hex_bytecode}` and adds a bounded
//! abstract interpreter that tracks:
//!   * constant vs dynamic `topic0` event signatures,
//!   * indexed `topic1..topic3` value provenance and inferred Solidity ABI types,
//!   * non-indexed `MSTORE` payload words inside `[offset..offset + size)` with
//!     latest-write-wins memory semantics and hard bounds caps,
//!   * enclosing function selector attribution and canonical pseudo-Solidity declarations.

use evm_re::cfg::ControlFlowGraph;
use evm_re::decode_hex_bytecode;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::selector::analyze_dispatch_and_events;
use std::collections::{BTreeMap, VecDeque};

// ---------------------------------------------------------------------------
// Small bounded 256-bit helpers
// ---------------------------------------------------------------------------

const ADDRESS_MASK: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

fn word_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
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
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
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

fn word_shl(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let mut out = [0u8; 32];
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for i in 0..32 {
        let src = if i + byte_shift < 32 {
            value[i + byte_shift]
        } else {
            0
        };
        let next = if i + byte_shift + 1 < 32 {
            value[i + byte_shift + 1]
        } else {
            0
        };
        out[i] = if bit_shift == 0 {
            src
        } else {
            (src << bit_shift) | (next >> (8 - bit_shift))
        };
    }
    out
}

fn word_shr(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let mut out = [0u8; 32];
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for i in (0..32).rev() {
        let src = if i >= byte_shift {
            value[i - byte_shift]
        } else {
            0
        };
        let prev = if i > byte_shift {
            value[i - byte_shift - 1]
        } else {
            0
        };
        out[i] = if bit_shift == 0 {
            src
        } else {
            (src >> bit_shift) | (prev << (8 - bit_shift))
        };
    }
    out
}

fn word_hex(word: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for &b in word {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn word_from_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex_bytecode(hex).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn keccak_word(text: &str) -> [u8; 32] {
    let hash_hex = keccak256_hex(text.as_bytes());
    word_from_hex(&hash_hex).unwrap_or([0u8; 32])
}

// ---------------------------------------------------------------------------
// Abstract values, ABI types, and memory model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SolType {
    Address,
    Bool,
    Uint(usize),
    Bytes(usize),
    Bytes32,
}

impl SolType {
    fn solidity_name(self) -> String {
        match self {
            SolType::Address => "address".to_string(),
            SolType::Bool => "bool".to_string(),
            SolType::Uint(n) => format!("uint{n}"),
            SolType::Bytes(n) => format!("bytes{n}"),
            SolType::Bytes32 => "bytes32".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Provenance {
    Constant,
    Caller,
    Address,
    Origin,
    CallValue,
    CalldataWord(u64),
    CalldataWordDynamic(String),
    CopiedBytes(String),
    StorageSlot(String),
    StorageMapping(String),
    Computed,
    Unknown,
}

impl Provenance {
    fn describe(&self) -> String {
        match self {
            Provenance::Constant => "Constant".to_string(),
            Provenance::Caller => "Caller".to_string(),
            Provenance::Address => "Address".to_string(),
            Provenance::Origin => "Origin".to_string(),
            Provenance::CallValue => "CallValue".to_string(),
            Provenance::CalldataWord(off) => format!("CalldataWord({off})"),
            Provenance::CalldataWordDynamic(expr) => format!("CalldataWordDynamic({expr})"),
            Provenance::CopiedBytes(expr) => format!("CopiedBytes({expr})"),
            Provenance::StorageSlot(slot) => format!("StorageSlot({slot})"),
            Provenance::StorageMapping(m) => format!("StorageMapping({m})"),
            Provenance::Computed => "Computed".to_string(),
            Provenance::Unknown => "Unknown".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Sym {
    provenance: Provenance,
    ty: Option<SolType>,
    constant: Option<[u8; 32]>,
}

impl Sym {
    fn constant_word(word: [u8; 32]) -> Self {
        Self {
            provenance: Provenance::Constant,
            ty: None,
            constant: Some(word),
        }
    }

    fn constant_u64(value: u64) -> Self {
        Self::constant_word(word_from_u64(value))
    }

    fn env(provenance: Provenance, ty: SolType) -> Self {
        Self {
            provenance,
            ty: Some(ty),
            constant: None,
        }
    }

    fn computed(ty: Option<SolType>) -> Self {
        Self {
            provenance: Provenance::Computed,
            ty,
            constant: None,
        }
    }

    fn unknown() -> Self {
        Self {
            provenance: Provenance::Unknown,
            ty: None,
            constant: None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        self.constant.as_ref().and_then(word_as_u64)
    }
}

fn join_sym(a: &Sym, b: &Sym) -> Sym {
    if a == b {
        return a.clone();
    }
    if a.provenance == Provenance::Unknown || b.provenance == Provenance::Unknown {
        return Sym::unknown();
    }
    if a.provenance == Provenance::Constant || b.provenance == Provenance::Constant {
        return Sym::unknown();
    }
    if a.provenance == b.provenance {
        return Sym {
            provenance: a.provenance.clone(),
            ty: if a.ty == b.ty { a.ty } else { None },
            constant: None,
        };
    }
    Sym::unknown()
}

const MAX_MEM_OFFSET: u64 = 0x10000;
const MAX_MEM_WRITES: usize = 512;
const MAX_STACK: usize = 1024;
const MAX_BLOCKS_PROCESSED: usize = 2048;
const MAX_BLOCK_VISITS: usize = 8;
const MAX_LOG_DATA_BYTES: u64 = 4096;
const MAX_LOG_DATA_WORDS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct MemState {
    /// 32-byte writes keyed by their exact start offset. Overlapping writes are invalidated so
    /// only intact words are ever recovered.
    writes: BTreeMap<u64, Sym>,
}

impl MemState {
    /// Invalidate every tracked 32-byte word that overlaps the byte range
    /// `[start, start + len)`. Invalidating even writes whose start is beyond `MAX_MEM_OFFSET`
    /// is important at the cap boundary: an out-of-cap write can still partially overwrite a
    /// tracked word that begins at or below the cap.
    fn invalidate_range(&mut self, start: u64, len: u64) {
        if len == 0 || self.writes.is_empty() {
            return;
        }
        let end = start.saturating_add(len);
        let lower = start.saturating_sub(31);
        let overlapping: Vec<u64> = self
            .writes
            .range(lower..)
            .take_while(|&(&k, _)| k < end)
            .map(|(&k, _)| k)
            .filter(|&k| k.saturating_add(32) > start)
            .collect();
        for key in overlapping {
            self.writes.remove(&key);
        }
    }

    fn store_word(&mut self, offset: u64, value: Sym) {
        self.invalidate_range(offset, 32);
        if offset <= MAX_MEM_OFFSET && self.writes.len() < MAX_MEM_WRITES {
            self.writes.insert(offset, value);
        }
    }

    fn store_byte(&mut self, offset: u64) {
        self.invalidate_range(offset, 1);
    }

    fn load_word(&self, offset: u64) -> Option<Sym> {
        self.writes.get(&offset).cloned()
    }

    fn clear(&mut self) {
        self.writes.clear();
    }

    fn join(&self, other: &Self) -> Self {
        let mut writes = BTreeMap::new();
        for (offset, value) in &self.writes {
            if let Some(other_value) = other.writes.get(offset)
                && value == other_value
            {
                writes.insert(*offset, value.clone());
            }
        }
        Self { writes }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockState {
    stack: Vec<Sym>,
    mem: MemState,
}

impl BlockState {
    fn empty() -> Self {
        Self {
            stack: Vec::new(),
            mem: MemState::default(),
        }
    }

    fn join(&self, other: &Self) -> Self {
        let stack = if self.stack.len() == other.stack.len() {
            self.stack
                .iter()
                .zip(other.stack.iter())
                .map(|(a, b)| join_sym(a, b))
                .collect()
        } else {
            let len = self.stack.len().max(other.stack.len());
            vec![Sym::unknown(); len]
        };
        Self {
            stack,
            mem: self.mem.join(&other.mem),
        }
    }
}

fn push_sym(stack: &mut Vec<Sym>, value: Sym) {
    if stack.len() < MAX_STACK {
        stack.push(value);
    }
}

fn pop_sym(stack: &mut Vec<Sym>) -> Sym {
    stack.pop().unwrap_or_else(Sym::unknown)
}

fn classify_mask(mask: &[u8; 32]) -> Option<SolType> {
    if mask == &ADDRESS_MASK {
        return Some(SolType::Address);
    }
    if mask.iter().all(|&b| b == 0xff) {
        return None;
    }
    let ones = mask.iter().map(|b| b.count_ones() as usize).sum::<usize>();
    if ones == 0 {
        return None;
    }
    // Contiguous low-bit mask `(1 << ones) - 1`.
    let mut trailing_ones = 0usize;
    for &b in mask.iter().rev() {
        if b == 0xff {
            trailing_ones += 8;
        } else {
            let mut v = b;
            while v & 1 == 1 {
                trailing_ones += 1;
                v >>= 1;
            }
            break;
        }
    }
    if trailing_ones == ones {
        if ones == 160 {
            return Some(SolType::Address);
        }
        if ones == 1 {
            return Some(SolType::Bool);
        }
        if ones % 8 == 0 && (8..=256).contains(&ones) {
            return Some(SolType::Uint(ones));
        }
    }
    // Contiguous high-bit mask, e.g. bytesN left-aligned in a 32-byte word.
    let mut leading_ones = 0usize;
    for &b in mask.iter() {
        if b == 0xff {
            leading_ones += 8;
        } else {
            let mut v = b;
            let mut count = 0usize;
            while v & 0x80 != 0 {
                count += 1;
                v <<= 1;
            }
            leading_ones += count;
            break;
        }
    }
    if leading_ones == ones && ones % 8 == 0 && (8..=256).contains(&ones) {
        return Some(SolType::Bytes(ones / 8));
    }
    None
}

// ---------------------------------------------------------------------------
// Symbolic block execution
// ---------------------------------------------------------------------------

fn invalidate_memory_output(state: &mut BlockState, dest: &Sym, size: &Sym) {
    if size.as_u64() == Some(0) {
        return;
    }
    match (dest.as_u64(), size.as_u64()) {
        (Some(d), Some(sz)) => state.mem.invalidate_range(d, sz),
        _ => state.mem.clear(),
    }
}

fn exec_external_copy(state: &mut BlockState, dest: &Sym, size: &Sym, kind: &str) {
    if size.as_u64() == Some(0) {
        return;
    }
    invalidate_memory_output(state, dest, size);
    if let (Some(d), Some(sz)) = (dest.as_u64(), size.as_u64())
        && sz >= 32
        && d <= MAX_MEM_OFFSET
        && state.mem.writes.len() < MAX_MEM_WRITES
    {
        let provenance = if kind == "calldatacopy" {
            Provenance::CalldataWordDynamic(format!("{kind}(dest=0x{d:x}, size=0x{sz:x})"))
        } else {
            Provenance::CopiedBytes(format!("{kind}(dest=0x{d:x}, size=0x{sz:x})"))
        };
        state.mem.writes.insert(
            d,
            Sym {
                provenance,
                ty: None,
                constant: None,
            },
        );
    }
}

fn exec_mcopy(state: &mut BlockState, dest: &Sym, src: &Sym, size: &Sym) {
    if size.as_u64() == Some(0) {
        return;
    }
    let (Some(d), Some(s), Some(sz)) = (dest.as_u64(), src.as_u64(), size.as_u64()) else {
        state.mem.clear();
        return;
    };
    let end = s.saturating_add(sz);
    let mut copied: Vec<(u64, Sym)> = Vec::new();
    for (&k, value) in &state.mem.writes {
        if k >= s
            && let Some(k_end) = k.checked_add(32)
            && k_end <= end
            && let Some(new_off) = d.checked_add(k - s)
        {
            copied.push((new_off, value.clone()));
        }
    }
    state.mem.invalidate_range(d, sz);
    for (new_off, value) in copied {
        if new_off <= MAX_MEM_OFFSET && state.mem.writes.len() < MAX_MEM_WRITES {
            state.mem.writes.insert(new_off, value);
        }
    }
    // If the copy region starts with bytes whose source word is not tracked, record a dynamic
    // marker rather than leaving an empty slot (the prior MSTORE at `d` was invalidated above).
    if sz >= 32
        && d <= MAX_MEM_OFFSET
        && !state.mem.writes.contains_key(&d)
        && state.mem.writes.len() < MAX_MEM_WRITES
    {
        state.mem.writes.insert(
            d,
            Sym {
                provenance: Provenance::CopiedBytes(format!(
                    "mcopy(dest=0x{d:x}, src=0x{s:x}, size=0x{sz:x})"
                )),
                ty: None,
                constant: None,
            },
        );
    }
}

fn exec_insn(state: &mut BlockState, insn: &Instruction) {
    match insn.opcode.byte {
        0x5f => push_sym(&mut state.stack, Sym::constant_u64(0)),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            push_sym(&mut state.stack, Sym::constant_word(word));
        }
        0x80..=0x8f => {
            let depth = usize::from(insn.opcode.byte - 0x80);
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Sym::unknown()
            };
            push_sym(&mut state.stack, value);
        }
        0x90..=0x9f => {
            let depth = usize::from(insn.opcode.byte - 0x90 + 1);
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop_sym(&mut state.stack);
        }
        0x30 => push_sym(
            &mut state.stack,
            Sym::env(Provenance::Address, SolType::Address),
        ),
        0x32 => push_sym(
            &mut state.stack,
            Sym::env(Provenance::Origin, SolType::Address),
        ),
        0x33 => push_sym(
            &mut state.stack,
            Sym::env(Provenance::Caller, SolType::Address),
        ),
        0x34 => push_sym(
            &mut state.stack,
            Sym::env(Provenance::CallValue, SolType::Uint(256)),
        ),
        0x35 => {
            let offset = pop_sym(&mut state.stack);
            let value = if let Some(off) = offset.as_u64() {
                Sym {
                    provenance: Provenance::CalldataWord(off),
                    ty: None,
                    constant: None,
                }
            } else {
                Sym {
                    provenance: Provenance::CalldataWordDynamic(offset.provenance.describe()),
                    ty: None,
                    constant: None,
                }
            };
            push_sym(&mut state.stack, value);
        }
        0x36 => push_sym(&mut state.stack, Sym::computed(Some(SolType::Uint(256)))),
        0x38 | 0x3a | 0x3d | 0x42 | 0x43 | 0x44 | 0x45 | 0x46 | 0x47 | 0x48 | 0x4a => {
            push_sym(&mut state.stack, Sym::computed(Some(SolType::Uint(256))));
        }
        0x51 => {
            let offset = pop_sym(&mut state.stack);
            let value = offset
                .as_u64()
                .and_then(|off| state.mem.load_word(off))
                .unwrap_or_else(Sym::unknown);
            push_sym(&mut state.stack, value);
        }
        0x52 => {
            let offset = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            if let Some(off) = offset.as_u64() {
                state.mem.store_word(off, value);
            } else {
                state.mem.clear();
            }
        }
        0x53 => {
            let offset = pop_sym(&mut state.stack);
            let _value = pop_sym(&mut state.stack);
            if let Some(off) = offset.as_u64() {
                state.mem.store_byte(off);
            } else {
                state.mem.clear();
            }
        }
        0x37 | 0x39 | 0x3e => {
            let dest = pop_sym(&mut state.stack);
            let _src = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            let kind = match insn.opcode.byte {
                0x37 => "calldatacopy",
                0x39 => "codecopy",
                _ => "returndatacopy",
            };
            exec_external_copy(state, &dest, &size, kind);
        }
        0x3c => {
            let _address = pop_sym(&mut state.stack);
            let dest = pop_sym(&mut state.stack);
            let _src = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            exec_external_copy(state, &dest, &size, "extcodecopy");
        }
        0x5e => {
            let dest = pop_sym(&mut state.stack);
            let src = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            exec_mcopy(state, &dest, &src, &size);
        }
        0x54 => {
            let slot = pop_sym(&mut state.stack);
            let label = slot_storage_label(&slot);
            push_sym(
                &mut state.stack,
                Sym {
                    provenance: Provenance::StorageSlot(label),
                    ty: None,
                    constant: None,
                },
            );
        }
        0x55 => {
            let _slot = pop_sym(&mut state.stack);
            let _value = pop_sym(&mut state.stack);
        }
        0x5c => {
            let slot = pop_sym(&mut state.stack);
            let label = format!("tload({})", slot_storage_label(&slot));
            push_sym(
                &mut state.stack,
                Sym {
                    provenance: Provenance::StorageSlot(label),
                    ty: None,
                    constant: None,
                },
            );
        }
        0x5d => {
            let _slot = pop_sym(&mut state.stack);
            let _value = pop_sym(&mut state.stack);
        }
        0x58 => push_sym(
            &mut state.stack,
            Sym::constant_u64(u64::try_from(insn.pc).unwrap_or(u64::MAX)),
        ),
        0x20 => {
            let offset = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            let value = if let (Some(off), Some(sz)) = (offset.as_u64(), size.as_u64())
                && off == 0
                && sz == 0x40
                && let (Some(a), Some(b)) = (
                    state.mem.load_word(0).and_then(|s| s.constant),
                    state.mem.load_word(0x20).and_then(|s| s.constant),
                ) {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&a);
                buf[32..].copy_from_slice(&b);
                let mut hash = keccak256_hex(&buf);
                if let Some(stripped) = hash.strip_prefix("0x") {
                    hash = stripped.to_string();
                }
                word_from_hex(&hash)
                    .map(Sym::constant_word)
                    .unwrap_or_else(|| Sym::computed(Some(SolType::Bytes32)))
            } else if offset.as_u64() == Some(0)
                && size.as_u64() == Some(0x40)
                && let Some(base) = state.mem.load_word(0x20).and_then(|s| s.as_u64())
            {
                let key = state
                    .mem
                    .load_word(0)
                    .map(|s| s.provenance.describe())
                    .unwrap_or_else(|| "Unknown".to_string());
                Sym {
                    provenance: Provenance::StorageMapping(format!(
                        "mapping(slot=0x{base:x}, key={key})"
                    )),
                    ty: Some(SolType::Bytes32),
                    constant: None,
                }
            } else {
                Sym::computed(Some(SolType::Bytes32))
            };
            push_sym(&mut state.stack, value);
        }
        0x15 => {
            let value = pop_sym(&mut state.stack);
            if let Some(word) = value.constant {
                push_sym(
                    &mut state.stack,
                    Sym::constant_u64(if word_is_zero(&word) { 1 } else { 0 }),
                );
            } else {
                let provenance = match value.provenance {
                    Provenance::Unknown => Provenance::Unknown,
                    Provenance::Constant => Provenance::Computed,
                    other => other,
                };
                push_sym(
                    &mut state.stack,
                    Sym {
                        provenance,
                        ty: Some(SolType::Bool),
                        constant: None,
                    },
                );
            }
        }
        0x19 => {
            let value = pop_sym(&mut state.stack);
            if let Some(word) = value.constant {
                push_sym(&mut state.stack, Sym::constant_word(word_not(&word)));
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x16 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(&mut state.stack, Sym::constant_word(word_and(&wa, &wb)));
            } else if let Some(mask) = a.constant.or(b.constant) {
                let other = if a.constant.is_some() { b } else { a };
                if mask.iter().all(|&byte| byte == 0xff) {
                    push_sym(&mut state.stack, other);
                } else if let Some(ty) = classify_mask(&mask) {
                    push_sym(
                        &mut state.stack,
                        Sym {
                            provenance: other.provenance,
                            ty: Some(ty),
                            constant: None,
                        },
                    );
                } else {
                    push_sym(&mut state.stack, Sym::computed(None));
                }
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x17 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(&mut state.stack, Sym::constant_word(word_or(&wa, &wb)));
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x18 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(&mut state.stack, Sym::constant_word(word_xor(&wa, &wb)));
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x01 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(&mut state.stack, Sym::constant_word(word_add(&wa, &wb)));
            } else if a.as_u64() == Some(0) {
                push_sym(&mut state.stack, b);
            } else if b.as_u64() == Some(0) {
                push_sym(&mut state.stack, a);
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x03 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(&mut state.stack, Sym::constant_word(word_sub(&wa, &wb)));
            } else if b.as_u64() == Some(0) {
                push_sym(&mut state.stack, a);
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x02 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if a.as_u64() == Some(0) || b.as_u64() == Some(0) {
                push_sym(&mut state.stack, Sym::constant_u64(0));
            } else if let (Some(wa), Some(wb)) = (a.constant, b.constant)
                && let (Some(va), Some(vb)) = (word_as_u64(&wa), word_as_u64(&wb))
            {
                push_sym(
                    &mut state.stack,
                    Sym::constant_word(word_from_u64(va.wrapping_mul(vb))),
                );
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x04 | 0x06 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant)
                && let (Some(va), Some(vb)) = (word_as_u64(&wa), word_as_u64(&wb))
                && vb != 0
            {
                let result = if insn.opcode.byte == 0x04 {
                    va / vb
                } else {
                    va % vb
                };
                push_sym(&mut state.stack, Sym::constant_u64(result));
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x1b => {
            let shift = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            if let (Some(wv), Some(ws)) = (value.constant, shift.as_u64()) {
                push_sym(&mut state.stack, Sym::constant_word(word_shl(&wv, ws)));
            } else if let Some(ws) = shift.as_u64() {
                if ws == 0 {
                    push_sym(&mut state.stack, value);
                } else if ws % 8 == 0 && ws < 256 {
                    let ty = SolType::Bytes(((256 - ws) / 8) as usize);
                    push_sym(
                        &mut state.stack,
                        Sym {
                            provenance: value.provenance,
                            ty: Some(ty),
                            constant: None,
                        },
                    );
                } else {
                    push_sym(&mut state.stack, Sym::computed(None));
                }
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x1c => {
            let shift = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            if let (Some(wv), Some(ws)) = (value.constant, shift.as_u64()) {
                push_sym(&mut state.stack, Sym::constant_word(word_shr(&wv, ws)));
            } else if let Some(ws) = shift.as_u64() {
                if ws == 0 {
                    push_sym(&mut state.stack, value);
                } else {
                    let ty = if ws == 224 && value.provenance == Provenance::CalldataWord(0) {
                        Some(SolType::Bytes(4))
                    } else {
                        value.ty
                    };
                    push_sym(
                        &mut state.stack,
                        Sym {
                            provenance: value.provenance,
                            ty,
                            constant: None,
                        },
                    );
                }
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x1a => {
            let index = pop_sym(&mut state.stack);
            let value = pop_sym(&mut state.stack);
            if let (Some(wi), Some(wv)) = (index.as_u64(), value.constant)
                && wi < 32
            {
                let mut out = [0u8; 32];
                out[31] = wv[wi as usize];
                push_sym(&mut state.stack, Sym::constant_word(out));
            } else {
                push_sym(&mut state.stack, Sym::computed(None));
            }
        }
        0x14 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                push_sym(
                    &mut state.stack,
                    Sym::constant_u64(if wa == wb { 1 } else { 0 }),
                );
            } else {
                push_sym(&mut state.stack, Sym::computed(Some(SolType::Bool)));
            }
        }
        0x10 | 0x11 => {
            let a = pop_sym(&mut state.stack);
            let b = pop_sym(&mut state.stack);
            if let (Some(wa), Some(wb)) = (a.constant, b.constant) {
                let result = if insn.opcode.byte == 0x10 {
                    wa < wb
                } else {
                    wa > wb
                };
                push_sym(
                    &mut state.stack,
                    Sym::constant_u64(if result { 1 } else { 0 }),
                );
            } else {
                push_sym(&mut state.stack, Sym::computed(Some(SolType::Bool)));
            }
        }
        0x12 | 0x13 | 0x07 | 0x05 | 0x0a | 0x0b => {
            let _a = pop_sym(&mut state.stack);
            let _b = pop_sym(&mut state.stack);
            push_sym(&mut state.stack, Sym::computed(None));
        }
        0xf1 | 0xf2 => {
            let _gas = pop_sym(&mut state.stack);
            let _address = pop_sym(&mut state.stack);
            let _value = pop_sym(&mut state.stack);
            let _in_offset = pop_sym(&mut state.stack);
            let _in_size = pop_sym(&mut state.stack);
            let out_offset = pop_sym(&mut state.stack);
            let out_size = pop_sym(&mut state.stack);
            invalidate_memory_output(state, &out_offset, &out_size);
            push_sym(&mut state.stack, Sym::unknown());
        }
        0xf4 | 0xfa => {
            let _gas = pop_sym(&mut state.stack);
            let _address = pop_sym(&mut state.stack);
            let _in_offset = pop_sym(&mut state.stack);
            let _in_size = pop_sym(&mut state.stack);
            let out_offset = pop_sym(&mut state.stack);
            let out_size = pop_sym(&mut state.stack);
            invalidate_memory_output(state, &out_offset, &out_size);
            push_sym(&mut state.stack, Sym::unknown());
        }
        0x56 => {
            let _dest = pop_sym(&mut state.stack);
        }
        0x57 => {
            let _dest = pop_sym(&mut state.stack);
            let _cond = pop_sym(&mut state.stack);
        }
        0x5b | 0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = pop_sym(&mut state.stack);
            }
            for _ in 0..insn.opcode.outputs {
                push_sym(&mut state.stack, Sym::unknown());
            }
        }
    }
}

fn slot_storage_label(slot: &Sym) -> String {
    if let Some(value) = slot.as_u64() {
        format!("0x{value:x}")
    } else if let Some(word) = slot.constant {
        word_hex(&word)
    } else if let Provenance::StorageMapping(ref label) = slot.provenance {
        label.clone()
    } else {
        slot.provenance.describe()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawLog {
    pc: usize,
    arity: u8,
    offset: Sym,
    size: Sym,
    topics: Vec<Sym>,
    mem: MemState,
}

impl RawLog {
    fn unresolved(insn: &Instruction) -> Self {
        let arity = insn.opcode.byte.saturating_sub(0xa0);
        Self {
            pc: insn.pc,
            arity,
            offset: Sym::unknown(),
            size: Sym::unknown(),
            topics: vec![Sym::unknown(); usize::from(arity)],
            mem: MemState::default(),
        }
    }
}

fn exec_block(
    block_insns: &[Instruction],
    entry: &BlockState,
    mut logs: Option<&mut Vec<RawLog>>,
) -> BlockState {
    let mut state = entry.clone();
    for insn in block_insns {
        if insn.opcode.is_log() {
            let arity = insn.opcode.byte - 0xa0;
            let offset = pop_sym(&mut state.stack);
            let size = pop_sym(&mut state.stack);
            let mut topics = Vec::with_capacity(usize::from(arity));
            for _ in 0..arity {
                topics.push(pop_sym(&mut state.stack));
            }
            if let Some(out) = logs.as_deref_mut() {
                out.push(RawLog {
                    pc: insn.pc,
                    arity,
                    offset,
                    size,
                    topics,
                    mem: state.mem.clone(),
                });
            }
        } else {
            exec_insn(&mut state, insn);
        }
    }
    state
}

struct RegionAnalysis {
    logs: BTreeMap<usize, RawLog>,
}

fn analyze_region(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> RegionAnalysis {
    if !cfg.blocks.contains_key(&entry_pc) {
        return RegionAnalysis {
            logs: BTreeMap::new(),
        };
    }

    let mut block_in: BTreeMap<usize, BlockState> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    block_in.insert(entry_pc, BlockState::empty());
    queue.push_back(entry_pc);
    let mut processed = 0usize;

    while let Some(pc) = queue.pop_front() {
        if processed >= MAX_BLOCKS_PROCESSED {
            break;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let Some(entry_state) = block_in.get(&pc).cloned() else {
            continue;
        };
        let visit_count = visits.entry(pc).or_insert(0);
        if *visit_count >= MAX_BLOCK_VISITS {
            continue;
        }
        *visit_count += 1;
        processed += 1;

        let out_state = exec_block(&insns[block.insn_start..block.insn_end], &entry_state, None);
        for edge in &block.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            match block_in.get(&target).cloned() {
                None => {
                    block_in.insert(target, out_state.clone());
                    queue.push_back(target);
                }
                Some(existing) => {
                    let joined = existing.join(&out_state);
                    if joined != existing {
                        block_in.insert(target, joined);
                        queue.push_back(target);
                    }
                }
            }
        }
    }

    let mut logs = BTreeMap::new();
    for (&pc, state) in &block_in {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let mut block_logs = Vec::new();
        let _ = exec_block(
            &insns[block.insn_start..block.insn_end],
            state,
            Some(&mut block_logs),
        );
        for raw in block_logs {
            logs.entry(raw.pc).or_insert(raw);
        }
    }
    RegionAnalysis { logs }
}

// ---------------------------------------------------------------------------
// Event shape recognition and decoding
// ---------------------------------------------------------------------------

const TRANSFER_PARAMS: &[(SolType, bool)] = &[
    (SolType::Address, true),
    (SolType::Address, true),
    (SolType::Uint(256), false),
];
const APPROVAL_PARAMS: &[(SolType, bool)] = &[
    (SolType::Address, true),
    (SolType::Address, true),
    (SolType::Uint(256), false),
];
const OWNERSHIP_PARAMS: &[(SolType, bool)] = &[(SolType::Address, true), (SolType::Address, true)];

struct KnownEventShape {
    name: &'static str,
    params: &'static [(SolType, bool)],
}

fn lookup_known_event(topic0: &str) -> Option<KnownEventShape> {
    let candidates = [
        (
            "Transfer",
            "Transfer(address,address,uint256)",
            TRANSFER_PARAMS,
        ),
        (
            "Approval",
            "Approval(address,address,uint256)",
            APPROVAL_PARAMS,
        ),
        (
            "OwnershipTransferred",
            "OwnershipTransferred(address,address)",
            OWNERSHIP_PARAMS,
        ),
    ];
    for (name, signature, params) in candidates {
        if keccak256_hex(signature.as_bytes()) == topic0 {
            return Some(KnownEventShape { name, params });
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Topic0Info {
    Anonymous,
    Constant {
        hash: String,
        known_signature: Option<String>,
    },
    Dynamic {
        provenance: Provenance,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventArg {
    name: String,
    ty: SolType,
    indexed: bool,
    provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadShape {
    Static,
    DynamicSize,
    DynamicOffset,
    DynamicLayout,
    Mixed,
    TooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DataPayload {
    offset: Option<u64>,
    size: Option<u64>,
    offset_word: Option<String>,
    size_word: Option<String>,
    words: Vec<EventArg>,
    shape: PayloadShape,
    dynamic: bool,
    truncated: bool,
    head_pointers: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LogSite {
    pc: usize,
    arity: u8,
    selectors: Vec<String>,
    topic0: Topic0Info,
    indexed: Vec<EventArg>,
    data: DataPayload,
    known_signature: Option<String>,
    pseudo_declaration: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractEventAnalysis {
    functions: Vec<String>,
    logs: Vec<LogSite>,
}

fn infer_indexed_type(sym: &Sym, canonical: Option<SolType>) -> SolType {
    if let Some(ty) = canonical {
        return ty;
    }
    if let Some(ty) = sym.ty {
        return ty;
    }
    match sym.provenance {
        Provenance::Caller | Provenance::Address | Provenance::Origin => SolType::Address,
        Provenance::CallValue => SolType::Uint(256),
        _ => SolType::Bytes32,
    }
}

fn infer_data_type(sym: &Sym, canonical: Option<SolType>) -> SolType {
    if let Some(ty) = canonical {
        return ty;
    }
    if let Some(ty) = sym.ty {
        return ty;
    }
    match sym.provenance {
        Provenance::Caller | Provenance::Address | Provenance::Origin => SolType::Address,
        Provenance::CallValue
        | Provenance::CalldataWord(_)
        | Provenance::StorageSlot(_)
        | Provenance::StorageMapping(_)
        | Provenance::Constant => SolType::Uint(256),
        Provenance::CalldataWordDynamic(_) => SolType::Uint(256),
        Provenance::CopiedBytes(_) => SolType::Bytes32,
        Provenance::Computed => SolType::Uint(256),
        Provenance::Unknown => SolType::Bytes32,
    }
}

fn build_log_site(raw: &RawLog, selectors: Vec<String>) -> LogSite {
    let topic0_info = if raw.arity == 0 {
        Topic0Info::Anonymous
    } else if let Some(topic) = raw.topics.first() {
        if let Some(word) = topic.constant {
            let hash = word_hex(&word);
            let known = lookup_known_event(&hash);
            Topic0Info::Constant {
                hash,
                known_signature: known.as_ref().map(|shape| shape.name.to_string()),
            }
        } else {
            Topic0Info::Dynamic {
                provenance: topic.provenance.clone(),
            }
        }
    } else {
        Topic0Info::Dynamic {
            provenance: Provenance::Unknown,
        }
    };

    let known = match &topic0_info {
        Topic0Info::Constant { hash, .. } => lookup_known_event(hash),
        _ => None,
    };
    let known_signature = known.as_ref().map(|shape| shape.name.to_string());
    let indexed_topics = raw.topics.iter().skip(1);
    let indexed_count = raw.arity.saturating_sub(1) as usize;

    let canonical_compatible = known.as_ref().is_some_and(|shape| {
        let expected_indexed = shape.params.iter().filter(|(_, indexed)| *indexed).count();
        let expected_data = shape.params.iter().filter(|(_, indexed)| !*indexed).count() as u64;
        expected_indexed == indexed_count
            && match raw.size.as_u64() {
                Some(size) => size == expected_data * 32,
                None => true,
            }
    });

    let canonical_indexed: Vec<SolType> = if canonical_compatible {
        known
            .as_ref()
            .map(|shape| {
                shape
                    .params
                    .iter()
                    .filter_map(|(ty, indexed)| indexed.then_some(*ty))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let canonical_nonindexed: Vec<SolType> = if canonical_compatible {
        known
            .as_ref()
            .map(|shape| {
                shape
                    .params
                    .iter()
                    .filter_map(|(ty, indexed)| (!indexed).then_some(*ty))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut indexed_pairs = Vec::new();
    for (i, topic) in indexed_topics.enumerate() {
        let canonical = canonical_indexed.get(i).copied();
        indexed_pairs.push((
            infer_indexed_type(topic, canonical),
            topic.provenance.clone(),
        ));
    }

    let offset_const = raw.offset.as_u64();
    let size_const = raw.size.as_u64();
    let mut data_pairs: Vec<(SolType, Provenance)> = Vec::new();
    let mut head_pointers = Vec::new();
    let mut dynamic = false;
    let mut truncated = false;
    let mut shape = PayloadShape::Static;

    if raw.offset.constant.is_none() {
        dynamic = true;
        shape = PayloadShape::DynamicOffset;
    } else if offset_const.is_none() {
        truncated = true;
        shape = PayloadShape::TooLarge;
    }
    if raw.size.constant.is_none() {
        dynamic = true;
        if shape != PayloadShape::DynamicOffset {
            shape = PayloadShape::DynamicSize;
        }
    } else if size_const.is_none() {
        truncated = true;
        shape = PayloadShape::TooLarge;
    }

    if let (Some(offset), Some(size)) = (offset_const, size_const) {
        if size > MAX_LOG_DATA_BYTES {
            truncated = true;
            shape = PayloadShape::TooLarge;
        }
        let span_fits = match offset.checked_add(size) {
            Some(_) => true,
            None => {
                truncated = true;
                shape = PayloadShape::TooLarge;
                false
            }
        };
        if size % 32 != 0 && shape != PayloadShape::TooLarge {
            shape = PayloadShape::Mixed;
        }
        let capped_bytes = size.min(MAX_LOG_DATA_BYTES);
        let word_count = usize::try_from(capped_bytes.div_ceil(32))
            .unwrap_or(MAX_LOG_DATA_WORDS)
            .min(MAX_LOG_DATA_WORDS);
        if span_fits {
            for i in 0..word_count {
                let word_offset = match offset.checked_add((i as u64) * 32) {
                    Some(value) => value,
                    None => {
                        truncated = true;
                        break;
                    }
                };
                let sym = if word_offset <= MAX_MEM_OFFSET {
                    raw.mem.load_word(word_offset).unwrap_or_else(Sym::unknown)
                } else {
                    truncated = true;
                    Sym::unknown()
                };
                if let Some(value) = sym.as_u64()
                    && value > 0
                    && value % 32 == 0
                    && value < size
                {
                    head_pointers.push(value);
                }
                let canonical = canonical_nonindexed.get(i).copied();
                data_pairs.push((infer_data_type(&sym, canonical), sym.provenance.clone()));
            }
        }
    }

    if !head_pointers.is_empty() && shape == PayloadShape::Static {
        shape = PayloadShape::DynamicLayout;
    }

    let mut indexed_args = Vec::new();
    for (ty, provenance) in indexed_pairs {
        indexed_args.push(EventArg {
            name: format!("arg{}", indexed_args.len()),
            ty,
            indexed: true,
            provenance,
        });
    }
    let base = indexed_args.len();
    let mut data_words = Vec::new();
    for (i, (ty, provenance)) in data_pairs.into_iter().enumerate() {
        data_words.push(EventArg {
            name: format!("arg{}", base + i),
            ty,
            indexed: false,
            provenance,
        });
    }

    let data = DataPayload {
        offset: offset_const,
        size: size_const,
        offset_word: raw.offset.constant.map(|word| word_hex(&word)),
        size_word: raw.size.constant.map(|word| word_hex(&word)),
        words: data_words,
        shape,
        dynamic,
        truncated,
        head_pointers,
    };

    let pseudo_declaration = synthesize_declaration(raw, &topic0_info, &indexed_args, &data);

    LogSite {
        pc: raw.pc,
        arity: raw.arity,
        selectors,
        topic0: topic0_info,
        indexed: indexed_args,
        data,
        known_signature,
        pseudo_declaration,
    }
}

fn synthesize_declaration(
    raw: &RawLog,
    topic0: &Topic0Info,
    indexed: &[EventArg],
    data: &DataPayload,
) -> String {
    let header = match topic0 {
        Topic0Info::Anonymous => format!("event Anonymous_pc_{:04x}", raw.pc),
        Topic0Info::Constant { hash, .. } => {
            let prefix = hash.get(2..10).unwrap_or("unknown");
            format!("event Event_{prefix}")
        }
        Topic0Info::Dynamic { .. } => format!("event DynamicEvent_pc_{:04x}", raw.pc),
    };
    let mut params = Vec::new();
    for arg in indexed {
        params.push(format!("{} indexed {}", arg.ty.solidity_name(), arg.name));
    }
    for arg in &data.words {
        params.push(format!("{} {}", arg.ty.solidity_name(), arg.name));
    }
    let suffix = if matches!(topic0, Topic0Info::Anonymous) {
        " anonymous"
    } else {
        ""
    };
    format!("{header}({}){suffix}", params.join(", "))
}

fn analyze_events(code: &[u8]) -> ContractEventAnalysis {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut functions = dispatch.functions;
    functions.sort_by(|a, b| a.selector.cmp(&b.selector));

    let mut selectors_by_log: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut raw_by_log: BTreeMap<usize, RawLog> = BTreeMap::new();

    for function in &functions {
        let region = analyze_region(&insns, &cfg, function.entry_pc);
        for (&log_pc, raw) in &region.logs {
            let selectors = selectors_by_log.entry(log_pc).or_default();
            if !selectors.contains(&function.selector) {
                selectors.push(function.selector.clone());
            }
            raw_by_log.entry(log_pc).or_insert_with(|| raw.clone());
        }
    }

    let global = analyze_region(&insns, &cfg, 0);
    for (&log_pc, raw) in &global.logs {
        raw_by_log.entry(log_pc).or_insert_with(|| raw.clone());
    }

    let mut logs = Vec::new();
    for insn in &insns {
        if !insn.opcode.is_log() {
            continue;
        }
        let raw = raw_by_log
            .get(&insn.pc)
            .cloned()
            .unwrap_or_else(|| RawLog::unresolved(insn));
        let mut selectors = selectors_by_log.get(&insn.pc).cloned().unwrap_or_default();
        selectors.sort();
        selectors.dedup();
        logs.push(build_log_site(&raw, selectors));
    }

    ContractEventAnalysis {
        functions: functions.into_iter().map(|f| f.selector).collect(),
        logs,
    }
}

// ---------------------------------------------------------------------------
// Tiny deterministic bytecode assembler for synthetic contracts
// ---------------------------------------------------------------------------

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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.op(0x5f);
        } else {
            self.op(0x60 + (bytes.len() as u8 - 1));
            self.code.extend_from_slice(bytes);
        }
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let raw = value.to_be_bytes();
        let first = raw.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes(&raw[first..]);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        self.push_bytes(&word);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let offset = self.code.len();
        self.code.push(0);
        self.code.push(0);
        self.fixups.push((offset, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn build(mut self) -> Vec<u8> {
        for (offset, label) in self.fixups.clone() {
            let target = self.labels.get(&label).copied().unwrap_or(0);
            let bytes = u16::try_from(target).unwrap_or(u16::MAX).to_be_bytes();
            self.code[offset] = bytes[0];
            self.code[offset + 1] = bytes[1];
        }
        self.code
    }
}

type BodyFn<'a> = &'a dyn Fn(&mut Asm);

fn build_multi_contract(entries: &[([u8; 4], BodyFn<'_>)]) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x36); // CALLDATASIZE
    asm.push_u64(4);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    asm.push_u64(0);
    asm.op(0x35); // CALLDATALOAD
    asm.push_u64(0xe0);
    asm.op(0x1c); // SHR
    for (i, (selector, _)) in entries.iter().enumerate() {
        asm.op(0x80); // DUP1
        asm.push_bytes(selector);
        asm.op(0x14); // EQ
        asm.push_label(&format!("body_{i}"));
        asm.op(0x57); // JUMPI
    }
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd); // REVERT
    asm.label("revert");
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd); // REVERT
    for (i, (_, body)) in entries.iter().enumerate() {
        asm.label(&format!("body_{i}"));
        body(&mut asm);
        asm.op(0x00); // STOP
    }
    asm.build()
}

fn build_contract(selector: [u8; 4], body: BodyFn<'_>) -> Vec<u8> {
    build_multi_contract(&[(selector, body)])
}

fn push_address_mask(asm: &mut Asm) {
    asm.push_bytes(&ADDRESS_MASK[12..]);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn erc20_transfer_log3_shape_and_provenance() {
    let body = |asm: &mut Asm| {
        // topic2: to = calldata[4] & address_mask
        asm.push_u64(4);
        asm.op(0x35);
        push_address_mask(asm);
        asm.op(0x16); // AND
        // topic1: from = CALLER
        asm.op(0x33);
        // non-indexed value = calldata[36] stored at memory 0x80
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52); // MSTORE
        asm.push_word(keccak_word("Transfer(address,address,uint256)"));
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa3); // LOG3
    };
    let code = build_contract([0xa9, 0x05, 0x9c, 0xbb], &body);
    let result = analyze_events(&code);

    assert_eq!(result.functions, vec!["0xa9059cbb"]);
    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 3);
    assert_eq!(log.selectors, vec!["0xa9059cbb"]);
    assert_eq!(log.known_signature.as_deref(), Some("Transfer"));
    assert!(matches!(
        &log.topic0,
        Topic0Info::Constant { hash, known_signature }
            if hash == &keccak256_hex(b"Transfer(address,address,uint256)")
                && known_signature.as_deref() == Some("Transfer")
    ));

    assert_eq!(log.indexed.len(), 2);
    assert_eq!(log.indexed[0].ty, SolType::Address);
    assert_eq!(log.indexed[0].provenance, Provenance::Caller);
    assert_eq!(log.indexed[1].ty, SolType::Address);
    assert_eq!(log.indexed[1].provenance, Provenance::CalldataWord(4));

    assert_eq!(log.data.offset, Some(0x80));
    assert_eq!(log.data.size, Some(0x20));
    assert_eq!(log.data.shape, PayloadShape::Static);
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(36));
    assert_eq!(
        log.pseudo_declaration,
        "event Event_ddf252ad(address indexed arg0, address indexed arg1, uint256 arg2)"
    );
}

#[test]
fn erc20_approval_log3_shape_and_provenance() {
    let body = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        push_address_mask(asm);
        asm.op(0x16); // spender
        asm.op(0x33); // owner
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(keccak_word("Approval(address,address,uint256)"));
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa3);
    };
    let code = build_contract([0x09, 0x5e, 0xa7, 0xb3], &body);
    let result = analyze_events(&code);

    assert_eq!(result.functions, vec!["0x095ea7b3"]);
    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.known_signature.as_deref(), Some("Approval"));
    assert_eq!(log.indexed.len(), 2);
    assert_eq!(log.indexed[0].provenance, Provenance::Caller);
    assert_eq!(log.indexed[0].ty, SolType::Address);
    assert_eq!(log.indexed[1].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.indexed[1].ty, SolType::Address);
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(36));
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert!(log.pseudo_declaration.starts_with("event Event_8c5be1e5("));
    assert!(
        log.pseudo_declaration
            .ends_with("(address indexed arg0, address indexed arg1, uint256 arg2)")
    );
}

#[test]
fn ownable_ownership_transferred_log3_zero_data() {
    let body = |asm: &mut Asm| {
        // topic2: newOwner = calldata[4] (shape recognition supplies address type)
        asm.push_u64(4);
        asm.op(0x35);
        // topic1: previousOwner = SLOAD(0)
        asm.push_u64(0);
        asm.op(0x54);
        asm.push_word(keccak_word("OwnershipTransferred(address,address)"));
        asm.push_u64(0);
        asm.push_u64(0);
        asm.op(0xa3);
    };
    let code = build_contract([0xf2, 0xfd, 0xe3, 0x8b], &body);
    let result = analyze_events(&code);

    assert_eq!(result.functions, vec!["0xf2fde38b"]);
    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 3);
    assert_eq!(log.known_signature.as_deref(), Some("OwnershipTransferred"));
    assert_eq!(log.indexed.len(), 2);
    assert_eq!(
        log.indexed[0].provenance,
        Provenance::StorageSlot("0x0".into())
    );
    assert_eq!(log.indexed[0].ty, SolType::Address);
    assert_eq!(log.indexed[1].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.indexed[1].ty, SolType::Address);
    assert_eq!(log.data.offset, Some(0));
    assert_eq!(log.data.size, Some(0));
    assert!(log.data.words.is_empty());
    assert_eq!(
        log.pseudo_declaration,
        "event Event_8be0079c(address indexed arg0, address indexed arg1)"
    );
}

#[test]
fn multi_word_swap_payload_types_and_provenance() {
    let topic0 = keccak_word("Swap(address,uint256,uint256,address,bool)");
    let body = |asm: &mut Asm| {
        // topic1: sender = CALLER
        asm.op(0x33);
        // word0 at 0x80: CALLVALUE (uint256)
        asm.op(0x34);
        asm.push_u64(0x80);
        asm.op(0x52);
        // word1 at 0xa0: ADDRESS (address)
        asm.op(0x30);
        asm.push_u64(0xa0);
        asm.op(0x52);
        // word2 at 0xc0: calldata[4] & 1 (bool)
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(1);
        asm.op(0x16);
        asm.push_u64(0xc0);
        asm.op(0x52);
        // word3 at 0xe0: calldata[36] (uint256)
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(0xe0);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x80);
        asm.push_u64(0x80);
        asm.op(0xa2); // LOG2
    };
    let code = build_contract([0x12, 0x34, 0x56, 0x78], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 2);
    assert_eq!(log.indexed.len(), 1);
    assert_eq!(log.indexed[0].provenance, Provenance::Caller);
    assert_eq!(log.indexed[0].ty, SolType::Address);

    assert_eq!(log.data.offset, Some(0x80));
    assert_eq!(log.data.size, Some(0x80));
    assert_eq!(log.data.words.len(), 4);
    assert_eq!(log.data.words[0].provenance, Provenance::CallValue);
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert_eq!(log.data.words[1].provenance, Provenance::Address);
    assert_eq!(log.data.words[1].ty, SolType::Address);
    assert_eq!(log.data.words[2].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.data.words[2].ty, SolType::Bool);
    assert_eq!(log.data.words[3].provenance, Provenance::CalldataWord(36));
    assert_eq!(log.data.words[3].ty, SolType::Uint(256));
    assert!(log.data.head_pointers.is_empty());
    assert!(log.pseudo_declaration.starts_with("event Event_"));
    assert!(
        log.pseudo_declaration.ends_with(
            "(address indexed arg0, uint256 arg1, address arg2, bool arg3, uint256 arg4)"
        )
    );
}

#[test]
fn dynamic_log_size_falls_back_without_panic() {
    let topic0 = keccak_word("Note(uint256)");
    let body = |asm: &mut Asm| {
        asm.push_word(topic0);
        asm.op(0x36); // CALLDATASIZE as dynamic size
        asm.push_u64(0);
        asm.op(0xa1); // LOG1
    };
    let code = build_contract([0xaa, 0xbb, 0xcc, 0xdd], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 1);
    assert!(log.indexed.is_empty());
    assert!(log.data.dynamic);
    assert_eq!(log.data.shape, PayloadShape::DynamicSize);
    assert!(log.data.size.is_none());
    assert!(log.data.size_word.is_none());
    assert!(log.data.words.is_empty());
    assert!(matches!(log.topic0, Topic0Info::Constant { .. }));
    assert!(log.pseudo_declaration.starts_with("event Event_"));
}

#[test]
fn log0_anonymous_event_recovery() {
    let body = |asm: &mut Asm| {
        asm.op(0x34); // CALLVALUE
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa0); // LOG0
    };
    let code = build_contract([0x01, 0x02, 0x03, 0x04], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 0);
    assert_eq!(log.topic0, Topic0Info::Anonymous);
    assert_eq!(log.selectors, vec!["0x01020304"]);
    assert!(log.indexed.is_empty());
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CallValue);
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert!(log.known_signature.is_none());
    assert!(log.pseudo_declaration.starts_with("event Anonymous_pc_"));
    assert!(log.pseudo_declaration.ends_with(" anonymous"));
    assert!(log.pseudo_declaration.contains("uint256 arg0"));
}

#[test]
fn log1_zero_indexed_event() {
    let topic0 = keccak_word("Ping(uint256)");
    let body = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1); // LOG1: topic0 only
    };
    let code = build_contract([0x05, 0x06, 0x07, 0x08], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 1);
    assert!(log.indexed.is_empty());
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert_eq!(log.data.words[0].name, "arg0");
    assert!(log.pseudo_declaration.ends_with("(uint256 arg0)"));
}

#[test]
fn memory_overwrite_before_log_latest_write_wins() {
    let topic0 = keccak_word("Update(uint256)");
    let body = |asm: &mut Asm| {
        // First write CALLVALUE, then overwrite the same slot with calldata[4].
        asm.op(0x34);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };
    let code = build_contract([0x09, 0x0a, 0x0b, 0x0c], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
}

#[test]
fn overlapping_memory_write_invalidates_word() {
    let topic0 = keccak_word("Overlap(uint256)");
    let body = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        // Overlapping write at 0x90 corrupts the 0x80 word.
        asm.op(0x34);
        asm.push_u64(0x90);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };
    let code = build_contract([0x0d, 0x0e, 0x0f, 0x10], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::Unknown);
}

#[test]
fn multi_selector_attribution_and_multiple_events_in_one_function() {
    let first = keccak_word("First(uint256)");
    let second = keccak_word("Second(uint256)");
    let third = keccak_word("Third(uint256)");

    let body_a = |asm: &mut Asm| {
        // Event 1: LOG1 with topic0 = first, one data word from calldata[4].
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(first);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
        // Event 2 in the same function: LOG0 anonymous payload.
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(0xa0);
        asm.op(0x52);
        asm.push_u64(0x20);
        asm.push_u64(0xa0);
        asm.op(0xa0);
    };
    let body_b = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(second);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };
    let body_c = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_word(third);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };

    let entries: &[([u8; 4], BodyFn<'_>)] = &[
        ([0x11, 0x11, 0x11, 0x11], &body_a),
        ([0x22, 0x22, 0x22, 0x22], &body_b),
        ([0x33, 0x33, 0x33, 0x33], &body_c),
    ];
    let code = build_multi_contract(entries);
    let result = analyze_events(&code);

    assert_eq!(
        result.functions,
        vec!["0x11111111", "0x22222222", "0x33333333"]
    );
    assert_eq!(result.logs.len(), 4);

    let a_logs: Vec<&LogSite> = result
        .logs
        .iter()
        .filter(|log| log.selectors == vec!["0x11111111"])
        .collect();
    assert_eq!(a_logs.len(), 2);
    assert!(matches!(a_logs[0].topic0, Topic0Info::Constant { .. }));
    assert_eq!(a_logs[1].topic0, Topic0Info::Anonymous);
    assert_eq!(
        a_logs[1].data.words[0].provenance,
        Provenance::CalldataWord(36)
    );

    let b_log = result
        .logs
        .iter()
        .find(|log| log.selectors == vec!["0x22222222"])
        .expect("selector B log");
    assert_eq!(b_log.data.size, Some(0x20));
    let c_log = result
        .logs
        .iter()
        .find(|log| log.selectors == vec!["0x33333333"])
        .expect("selector C log");
    assert_eq!(c_log.data.size, Some(0x20));
}

#[test]
fn log4_three_indexed_topics_types_and_dynamic_topic0() {
    let body = |asm: &mut Asm| {
        // topic3: raw calldata[68] -> default bytes32
        asm.push_u64(68);
        asm.op(0x35);
        // topic2: calldata[36] & uint64 mask -> uint64
        asm.push_u64(36);
        asm.op(0x35);
        let mut mask64 = [0u8; 8];
        mask64.copy_from_slice(&u64::MAX.to_be_bytes());
        asm.push_bytes(&mask64);
        asm.op(0x16);
        // topic1: calldata[4] & 1 -> bool
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(1);
        asm.op(0x16);
        // topic0: dynamic calldata[0]
        asm.push_u64(0);
        asm.op(0x35);
        asm.push_u64(0);
        asm.push_u64(0);
        asm.op(0xa4); // LOG4
    };
    let code = build_contract([0x44, 0x44, 0x44, 0x44], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 4);
    assert!(matches!(
        &log.topic0,
        Topic0Info::Dynamic { provenance } if provenance == &Provenance::CalldataWord(0)
    ));
    assert!(log.known_signature.is_none());
    assert_eq!(log.indexed.len(), 3);
    assert_eq!(log.indexed[0].ty, SolType::Bool);
    assert_eq!(log.indexed[0].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.indexed[1].ty, SolType::Uint(64));
    assert_eq!(log.indexed[1].provenance, Provenance::CalldataWord(36));
    assert_eq!(log.indexed[2].ty, SolType::Bytes32);
    assert_eq!(log.indexed[2].provenance, Provenance::CalldataWord(68));
    assert!(log.pseudo_declaration.starts_with("event DynamicEvent_pc_"));
    assert!(
        log.pseudo_declaration
            .ends_with("(bool indexed arg0, uint64 indexed arg1, bytes32 indexed arg2)")
    );
}

#[test]
fn adversarial_huge_log_sizes_do_not_allocate_or_panic() {
    let topic0 = keccak_word("Huge(uint256)");
    let body = |asm: &mut Asm| {
        // Size u256::MAX, huge offset: must clamp without allocation.
        asm.push_word(topic0);
        asm.push_word([0xff; 32]);
        asm.push_word([0xff; 32]);
        asm.op(0xa1);
        // Size 0x20 but huge offset: also clamped.
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_word([0xff; 32]);
        asm.op(0xa1);
        // Size 0x40 with offset 0 and no writes: bounded missing words.
        asm.push_word(topic0);
        asm.push_u64(0x40);
        asm.push_u64(0);
        asm.op(0xa1);
    };
    let code = build_contract([0x55, 0x55, 0x55, 0x55], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 3);
    for log in &result.logs[..2] {
        assert!(log.data.truncated);
        assert!(log.data.words.len() <= MAX_LOG_DATA_WORDS);
        assert!(log.data.words.is_empty());
    }
    assert!(result.logs[0].data.size.is_none());
    assert!(result.logs[0].data.offset.is_none());
    assert_eq!(result.logs[1].data.size, Some(0x20));
    assert!(result.logs[1].data.offset.is_none());
    assert_eq!(result.logs[2].data.size, Some(0x40));
    assert_eq!(result.logs[2].data.words.len(), 2);
    assert_eq!(result.logs[2].data.words[0].provenance, Provenance::Unknown);
    assert!(result.logs.iter().all(|log| log.data.words.len() <= 128));
}

#[test]
fn empty_and_truncated_bytecode_are_graceful() {
    let empty = analyze_events(&[]);
    assert!(empty.functions.is_empty());
    assert!(empty.logs.is_empty());

    // Truncated PUSH32 immediate must not panic.
    let truncated_push = analyze_events(&[0x7f, 0xaa, 0xbb]);
    assert!(truncated_push.logs.is_empty());

    // Bare LOG4 with empty stack produces an unresolved, bounded log site.
    let bare_log = analyze_events(&[0xa4]);
    assert_eq!(bare_log.functions.len(), 0);
    assert_eq!(bare_log.logs.len(), 1);
    assert_eq!(bare_log.logs[0].arity, 4);
    assert!(bare_log.logs[0].data.dynamic);
    assert!(matches!(
        bare_log.logs[0].topic0,
        Topic0Info::Dynamic {
            provenance: Provenance::Unknown
        }
    ));
    assert!(bare_log.logs[0].pseudo_declaration.contains("arg0"));
}

#[test]
fn deterministic_output_across_runs() {
    let topic0 = keccak_word("Deterministic(uint256,address,bool)");
    let body = |asm: &mut Asm| {
        asm.op(0x33);
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.op(0x34);
        asm.push_u64(0xa0);
        asm.op(0x52);
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(1);
        asm.op(0x16);
        asm.push_u64(0xc0);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x60);
        asm.push_u64(0x80);
        asm.op(0xa2); // LOG2 with one indexed topic and 3 data words
    };
    let code = build_contract([0x77, 0x77, 0x77, 0x77], &body);

    let first = analyze_events(&code);
    let second = analyze_events(&code);
    let third = analyze_events(&code);

    assert_eq!(first, second);
    assert_eq!(second, third);
    assert_eq!(first.logs.len(), 1);
    assert_eq!(first.logs[0].data.words.len(), 3);
    assert_eq!(
        first.logs[0].pseudo_declaration,
        second.logs[0].pseudo_declaration
    );

    // Byte-size invariants for bounded output.
    assert!(first.logs[0].data.words.len() <= MAX_LOG_DATA_WORDS);
    assert!(first.logs.iter().all(|log| log.data.words.len() <= 128));
}

#[test]
fn mapping_storage_provenance_and_bytesn_inference() {
    let topic0 = keccak_word("Mapped(bytes4,bytes20,address)");
    let body = |asm: &mut Asm| {
        // topic3: bytes20 high mask over calldata[4]
        asm.push_u64(4);
        asm.op(0x35);
        let mut high20_mask = [0u8; 32];
        high20_mask[..20].fill(0xff);
        asm.push_word(high20_mask);
        asm.op(0x16);
        // topic2: bytes4 via SHL 224 over calldata[36]
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(224);
        asm.op(0x1b);
        // topic1: mapping slot keccak256(key || slot=0x3)
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0);
        asm.op(0x52);
        asm.push_u64(3);
        asm.push_u64(0x20);
        asm.op(0x52);
        asm.push_u64(0x40);
        asm.push_u64(0);
        asm.op(0x20);
        asm.op(0x54);
        asm.push_word(topic0);
        asm.push_u64(0);
        asm.push_u64(0);
        asm.op(0xa4);
    };
    let code = build_contract([0x88, 0x88, 0x88, 0x88], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.indexed.len(), 3);
    // topic1 = mapping SLOAD (unknown stored type falls back to bytes32)
    assert_eq!(log.indexed[0].ty, SolType::Bytes32);
    assert!(matches!(
        &log.indexed[0].provenance,
        Provenance::StorageSlot(label)
            if label == "0x3" || label.contains("mapping(slot=0x3")
    ));
    // topic2 = bytes4 via SHL 224
    assert_eq!(log.indexed[1].ty, SolType::Bytes(4));
    // topic3 = high-bit mask bytes20
    assert_eq!(log.indexed[2].ty, SolType::Bytes(20));
    assert!(log.pseudo_declaration.contains("bytes4 indexed arg1"));
    assert!(log.pseudo_declaration.contains("bytes20 indexed arg2"));
}

#[test]
fn standard_event_topic0_hashes_match_spec() {
    assert_eq!(
        word_hex(&keccak_word("Transfer(address,address,uint256)")),
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    assert_eq!(
        word_hex(&keccak_word("Approval(address,address,uint256)")),
        "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
    );
    assert_eq!(
        word_hex(&keccak_word("OwnershipTransferred(address,address)")),
        "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"
    );
}

#[test]
fn log4_preserves_topic0_through_topic3_order() {
    let topic0 = keccak_word("Ordered4(address,uint64,bytes32)");
    let body = |asm: &mut Asm| {
        // LOG4 pops offset, size, topic0, topic1, topic2, topic3: push deepest topic first.
        asm.push_u64(68);
        asm.op(0x35); // topic3: raw calldata[68] -> bytes32
        asm.push_u64(36);
        asm.op(0x35);
        let mut mask64 = [0u8; 8];
        mask64.copy_from_slice(&u64::MAX.to_be_bytes());
        asm.push_bytes(&mask64);
        asm.op(0x16); // topic2: calldata[36] & uint64 mask -> uint64
        asm.op(0x33); // topic1: CALLER -> address
        asm.push_word(topic0); // topic0
        // Non-indexed payload at 0x80 from calldata[4].
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa4);
    };
    let code = build_contract([0x4a, 0x4b, 0x4c, 0x4d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 4);
    let expected_hash = word_hex(&topic0);
    assert!(matches!(
        &log.topic0,
        Topic0Info::Constant { hash, known_signature }
            if hash == &expected_hash && known_signature.is_none()
    ));
    assert_eq!(log.indexed.len(), 3);
    assert_eq!(log.indexed[0].name, "arg0");
    assert_eq!(log.indexed[0].ty, SolType::Address);
    assert_eq!(log.indexed[0].provenance, Provenance::Caller);
    assert_eq!(log.indexed[1].name, "arg1");
    assert_eq!(log.indexed[1].ty, SolType::Uint(64));
    assert_eq!(log.indexed[1].provenance, Provenance::CalldataWord(36));
    assert_eq!(log.indexed[2].name, "arg2");
    assert_eq!(log.indexed[2].ty, SolType::Bytes32);
    assert_eq!(log.indexed[2].provenance, Provenance::CalldataWord(68));
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert_eq!(
        log.pseudo_declaration,
        format!(
            "event Event_{}(address indexed arg0, uint64 indexed arg1, bytes32 indexed arg2, uint256 arg3)",
            expected_hash.get(2..10).unwrap_or("unknown")
        )
    );
}

#[test]
fn partial_overlap_and_cap_boundary_invalidate_memory_words() {
    let topic = keccak_word("OverlapCase(uint256)");
    let body = |asm: &mut Asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52); // MSTORE(0x80, calldata[4])
        asm.op(0x34);
        asm.push_u64(0x90);
        asm.op(0x52); // MSTORE(0x90, CALLVALUE) partially overlaps 0x80..0xa0
        // First log reads the now-invalidated 0x80 word.
        asm.push_word(topic);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
        // Second log reads the intact latest write at 0x90.
        asm.push_word(topic);
        asm.push_u64(0x20);
        asm.push_u64(0x90);
        asm.op(0xa1);
        // Tracked word starting exactly at the cap, then an out-of-cap overlapping write.
        asm.op(0x33);
        asm.push_u64(MAX_MEM_OFFSET);
        asm.op(0x52);
        asm.push_u64(0x2a);
        asm.push_u64(MAX_MEM_OFFSET + 1);
        asm.op(0x52);
        asm.push_word(topic);
        asm.push_u64(0x20);
        asm.push_u64(MAX_MEM_OFFSET);
        asm.op(0xa1);
    };
    let code = build_contract([0x5a, 0x5b, 0x5c, 0x5d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 3);
    assert_eq!(result.logs[0].data.words[0].provenance, Provenance::Unknown);
    assert_eq!(result.logs[1].data.words.len(), 1);
    assert_eq!(
        result.logs[1].data.words[0].provenance,
        Provenance::CallValue
    );
    assert_eq!(result.logs[1].data.words[0].ty, SolType::Uint(256));
    assert_eq!(result.logs[2].data.words.len(), 1);
    assert_eq!(result.logs[2].data.words[0].provenance, Provenance::Unknown);
}

#[test]
fn calldatacopy_and_mcopy_clobber_stale_mstore_words() {
    let topic = keccak_word("Buffers(uint256)");
    let body = |asm: &mut Asm| {
        // Stale MSTORE at 0x80, then CALLDATACOPY overwrites [0x80..0xa0).
        asm.op(0x33); // CALLER
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_u64(0x20); // size
        asm.push_u64(0x20); // calldata source offset
        asm.push_u64(0x80); // destination offset (top)
        asm.op(0x37); // CALLDATACOPY
        asm.push_word(topic);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);

        // Stale MSTORE at 0xc0, then MCOPY copies the word at 0x100 over it.
        asm.op(0x34); // CALLVALUE at 0x100
        asm.push_u64(0x100);
        asm.op(0x52);
        asm.op(0x33); // CALLER stale at 0xc0
        asm.push_u64(0xc0);
        asm.op(0x52);
        asm.push_u64(0x20); // size
        asm.push_u64(0x100); // source offset
        asm.push_u64(0xc0); // destination offset (top)
        asm.op(0x5e); // MCOPY
        asm.push_word(topic);
        asm.push_u64(0x20);
        asm.push_u64(0xc0);
        asm.op(0xa1);
    };
    let code = build_contract([0x6a, 0x6b, 0x6c, 0x6d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 2);
    assert!(matches!(
        &result.logs[0].data.words[0].provenance,
        Provenance::CalldataWordDynamic(expr) if expr.contains("calldatacopy")
    ));
    assert_eq!(
        result.logs[1].data.words[0].provenance,
        Provenance::CallValue
    );
    assert_eq!(result.logs[1].data.words[0].ty, SolType::Uint(256));
}

#[test]
fn indexed_keccak256_dynamic_topic_is_bytes32_not_uint256() {
    let topic0 = keccak_word("HashedString(string)");
    let body = |asm: &mut Asm| {
        // memory[0x80..0xa0) = calldata[4] as stand-in string bytes.
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x80);
        asm.op(0x52);
        // keccak256(offset=0x80, size=0x20) -> indexed topic1.
        asm.push_u64(0x20); // size
        asm.push_u64(0x80); // offset (top)
        asm.op(0x20);
        // Non-indexed payload word at 0xc0.
        asm.push_u64(36);
        asm.op(0x35);
        asm.push_u64(0xc0);
        asm.op(0x52);
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0xc0);
        asm.op(0xa2);
    };
    let code = build_contract([0x7a, 0x7b, 0x7c, 0x7d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 2);
    assert_eq!(log.indexed.len(), 1);
    assert_eq!(log.indexed[0].ty, SolType::Bytes32);
    assert_ne!(log.indexed[0].ty, SolType::Uint(256));
    assert_eq!(log.indexed[0].provenance, Provenance::Computed);
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(36));
    assert!(
        log.pseudo_declaration
            .ends_with("(bytes32 indexed arg0, uint256 arg1)")
    );
}

#[test]
fn zero_sized_log_emits_no_args_despite_prior_mstore() {
    let topic0 = keccak_word("Empty()");
    let body = |asm: &mut Asm| {
        asm.op(0x34); // CALLVALUE
        asm.push_u64(0x80);
        asm.op(0x52); // MSTORE(0x80, CALLVALUE)
        asm.push_word(topic0);
        asm.push_u64(0); // size = 0
        asm.push_u64(0x80); // offset
        asm.op(0xa1);
    };
    let code = build_contract([0x8a, 0x8b, 0x8c, 0x8d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.arity, 1);
    assert!(log.indexed.is_empty());
    assert_eq!(log.data.offset, Some(0x80));
    assert_eq!(log.data.size, Some(0));
    assert_eq!(log.data.shape, PayloadShape::Static);
    assert!(log.data.words.is_empty());
    assert!(!log.data.truncated);
    assert!(log.pseudo_declaration.ends_with("()"));
    assert!(!log.pseudo_declaration.contains("arg0"));
}

#[test]
fn log_offset_plus_size_overflow_is_truncated_and_bounded() {
    let topic0 = keccak_word("Overflow(uint256)");
    let body = |asm: &mut Asm| {
        // offset = u64::MAX, size = 0x20 -> offset + size overflows u64.
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(u64::MAX);
        asm.op(0xa1);
        // offset = u64::MAX - 16, size = 0x40 -> overflow even before second word.
        asm.push_word(topic0);
        asm.push_u64(0x40);
        asm.push_u64(u64::MAX - 16);
        asm.op(0xa1);
        // Both offset and size are u256::MAX.
        asm.push_word(topic0);
        asm.push_word([0xff; 32]);
        asm.push_word([0xff; 32]);
        asm.op(0xa1);
        // offset = 0, size = u64::MAX -> clamped to MAX_LOG_DATA_WORDS.
        asm.push_word(topic0);
        asm.push_u64(u64::MAX);
        asm.push_u64(0);
        asm.op(0xa1);
    };
    let code = build_contract([0x9a, 0x9b, 0x9c, 0x9d], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 4);
    assert_eq!(result.logs[0].data.offset, Some(u64::MAX));
    assert_eq!(result.logs[0].data.size, Some(0x20));
    assert!(result.logs[0].data.truncated);
    assert_eq!(result.logs[0].data.shape, PayloadShape::TooLarge);
    assert!(result.logs[0].data.words.is_empty());

    assert_eq!(result.logs[1].data.offset, Some(u64::MAX - 16));
    assert_eq!(result.logs[1].data.size, Some(0x40));
    assert!(result.logs[1].data.truncated);
    assert_eq!(result.logs[1].data.shape, PayloadShape::TooLarge);
    assert!(result.logs[1].data.words.is_empty());

    assert!(result.logs[2].data.truncated);
    assert_eq!(result.logs[2].data.shape, PayloadShape::TooLarge);
    assert!(result.logs[2].data.words.is_empty());

    assert!(result.logs[3].data.truncated);
    assert_eq!(result.logs[3].data.shape, PayloadShape::TooLarge);
    assert_eq!(result.logs[3].data.words.len(), MAX_LOG_DATA_WORDS);
    assert!(
        result
            .logs
            .iter()
            .all(|log| log.data.words.len() <= MAX_LOG_DATA_WORDS)
    );
}

#[test]
fn free_memory_pointer_and_yul_scratch_do_not_corrupt_payload() {
    let topic0 = keccak_word("PointerPayload(uint256)");
    let body = |asm: &mut Asm| {
        // MSTORE(0x40, 0x80): initialize free-memory pointer.
        asm.push_u64(0x80);
        asm.push_u64(0x40);
        asm.op(0x52);
        // Yul --via-ir scratch-space writes at 0x00 and 0x20.
        asm.op(0x33);
        asm.push_u64(0x00);
        asm.op(0x52);
        asm.op(0x34);
        asm.push_u64(0x20);
        asm.op(0x52);
        // MSTORE(mload(0x40), calldata[4]): write event payload at pointer.
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(0x40);
        asm.op(0x51);
        asm.op(0x52);
        // MSTORE(0x40, mload(0x40) + 0x20): advance pointer.
        asm.push_u64(0x40);
        asm.op(0x51);
        asm.push_u64(0x20);
        asm.op(0x01);
        asm.push_u64(0x40);
        asm.op(0x52);
        // Emit log using the old pointer, which must remain intact.
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };
    let code = build_contract([0xaa, 0xab, 0xac, 0xad], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.data.offset, Some(0x80));
    assert_eq!(log.data.size, Some(0x20));
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::CalldataWord(4));
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
}

#[test]
fn cross_block_merge_does_not_leak_stale_mstore() {
    let topic0 = keccak_word("Merged(uint256)");
    let body = |asm: &mut Asm| {
        // Branch on calldata[4] & 1.
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_u64(1);
        asm.op(0x16);
        asm.push_label("branch_b");
        asm.op(0x57); // JUMPI

        // Branch A: MSTORE(0x80, CALLVALUE).
        asm.op(0x34);
        asm.push_u64(0x80);
        asm.op(0x52);
        asm.push_label("merge");
        asm.op(0x56); // JUMP

        asm.label("branch_b");
        // Branch B: MSTORE(0x80, CALLER).
        asm.op(0x33);
        asm.push_u64(0x80);
        asm.op(0x52);

        asm.label("merge");
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x80);
        asm.op(0xa1);
    };
    let code = build_contract([0xba, 0xbb, 0xbc, 0xbd], &body);
    let result = analyze_events(&code);

    assert_eq!(result.logs.len(), 1);
    let log = &result.logs[0];
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::Unknown);
}

#[test]
fn stress_24k_bytecode_with_500_mstores_and_log4_stays_bounded() {
    let topic0 = keccak_word("Stress(uint256,address,uint256)");
    let body = |asm: &mut Asm| {
        for i in 0..500u64 {
            let offset = 0x100 + i * 0x20;
            asm.push_u64((i % 251) + 1);
            asm.push_u64(offset);
            asm.op(0x52);
        }
        // topic3 raw calldata[36]
        asm.push_u64(36);
        asm.op(0x35);
        // topic2 CALLER
        asm.op(0x33);
        // topic1 raw calldata[4]
        asm.push_u64(4);
        asm.op(0x35);
        // topic0
        asm.push_word(topic0);
        asm.push_u64(0x20);
        asm.push_u64(0x100);
        asm.op(0xa4);
    };
    let mut code = build_contract([0xca, 0xcb, 0xcc, 0xcd], &body);
    let target = 24 * 1024;
    assert!(
        code.len() < target,
        "body unexpectedly large: {}",
        code.len()
    );
    while code.len() < target {
        if code.len() + 2 <= target {
            code.push(0x5f); // PUSH0
            code.push(0x50); // POP (balanced unreachable padding)
        } else {
            code.push(0x00);
        }
    }
    assert_eq!(code.len(), target);

    let first = analyze_events(&code);
    let second = analyze_events(&code);
    assert_eq!(first, second);
    assert_eq!(first.logs.len(), 1);
    let log = &first.logs[0];
    assert_eq!(log.arity, 4);
    assert_eq!(log.indexed.len(), 3);
    assert_eq!(log.data.offset, Some(0x100));
    assert_eq!(log.data.size, Some(0x20));
    assert_eq!(log.data.words.len(), 1);
    assert_eq!(log.data.words[0].provenance, Provenance::Constant);
    assert_eq!(log.data.words[0].ty, SolType::Uint(256));
    assert!(first.logs.iter().all(|l| l.data.words.len() <= 128));
}
