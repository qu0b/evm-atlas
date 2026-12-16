//! Standalone, deterministic, offline V1 -> V2 EVM storage-layout compatibility and
//! proxy-upgrade migration research verifier.
//!
//! This integration test intentionally lives outside `evm_re`'s production modules
//! (zero edits to `src/`) and implements a small, self-contained EVM bytecode reader:
//!
//! * strict CBOR auxdata stripping (invalid/spoofed trailers are never trusted),
//! * reachable-only abstract interpretation from PC 0 (dead blocks are ignored),
//! * persistent `SLOAD`/`SSTORE` storage-layout recovery and separate transient
//!   `TLOAD`/`TSTORE` tracking,
//! * scalar slots, packed bitfields, 1D/2D mappings (Solidity and Vyper orders),
//!   dynamic arrays, ERC-7201 namespaced roots/offsets, and EIP-1967/EIP-1822 slots,
//! * pairwise V1 -> V2 diffing with four breaking hazards and a deterministic JSON report.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Minimal 256-bit unsigned integer (little-endian 64-bit limbs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: U256 = U256([0, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(buf);
        }
        U256(limbs)
    }

    fn from_slice_be(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        let take = bytes.len().min(32);
        out[32 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
        Self::from_be_bytes(out)
    }

    fn from_hex(s: &str) -> Self {
        let cleaned = s.strip_prefix("0x").unwrap_or(s);
        let padded = if cleaned.len() % 2 == 1 {
            format!("0{cleaned}")
        } else {
            cleaned.to_string()
        };
        let raw = hex::decode(padded).expect("valid hex");
        Self::from_slice_be(&raw)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn to_hex(self) -> String {
        format!("0x{}", hex::encode(self.to_be_bytes()))
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[1..].iter().all(|&x| x == 0) {
            Some(self.0[0])
        } else {
            None
        }
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn bit_length(self) -> u32 {
        for i in (0..4).rev() {
            let limb = self.0[i];
            if limb != 0 {
                return (i as u32) * 64 + (64 - limb.leading_zeros());
            }
        }
        0
    }

    fn low_byte(self) -> u8 {
        (self.0[0] & 0xff) as u8
    }

    fn wrapping_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for ((out_limb, a), b) in out.iter_mut().zip(self.0).zip(rhs.0) {
            let sum = a as u128 + b as u128 + carry;
            *out_limb = sum as u64;
            carry = sum >> 64;
        }
        U256(out)
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for ((out_limb, a), b) in out.iter_mut().zip(self.0).zip(rhs.0) {
            let diff = a as i128 - b as i128 - borrow;
            if diff < 0 {
                *out_limb = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *out_limb = diff as u64;
                borrow = 0;
            }
        }
        U256(out)
    }

    fn bit_and(self, rhs: Self) -> Self {
        U256([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn bit_or(self, rhs: Self) -> Self {
        U256([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }

    fn bit_not(self) -> Self {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn shift_left(self, shift: u32) -> Self {
        if shift >= 256 {
            return U256::ZERO;
        }
        let word = (shift / 64) as usize;
        let bits = shift % 64;
        let mut out = [0u64; 4];
        for i in (0..4).rev() {
            if i < word {
                continue;
            }
            let mut v = self.0[i - word] << bits;
            if bits != 0 && i > word {
                v |= self.0[i - word - 1] >> (64 - bits);
            }
            out[i] = v;
        }
        U256(out)
    }

    fn shift_right(self, shift: u32) -> Self {
        if shift >= 256 {
            return U256::ZERO;
        }
        let word = (shift / 64) as usize;
        let bits = shift % 64;
        let mut out = [0u64; 4];
        for (i, out_limb) in out.iter_mut().enumerate() {
            let src = i + word;
            if src >= 4 {
                break;
            }
            let mut v = self.0[src] >> bits;
            if bits != 0 && src + 1 < 4 {
                v |= self.0[src + 1] << (64 - bits);
            }
            *out_limb = v;
        }
        U256(out)
    }
}

// ---------------------------------------------------------------------------
// Keccak-256 helpers and canonical constants
// ---------------------------------------------------------------------------

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn keccak_u256(bytes: &[u8]) -> U256 {
    U256::from_be_bytes(keccak256(bytes))
}

fn selector4(signature: &str) -> [u8; 4] {
    let digest = keccak256(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

fn eip1967_slot(label: &str) -> U256 {
    keccak_u256(label.as_bytes()).wrapping_sub(U256::from_u64(1))
}

fn erc7201_root(namespace_id: &str) -> U256 {
    let id_hash = keccak_u256(namespace_id.as_bytes());
    let preimage = id_hash.wrapping_sub(U256::from_u64(1));
    keccak_u256(&preimage.to_be_bytes()).bit_and(U256::from_u64(0xff).bit_not())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ProxyRole {
    Implementation,
    Admin,
    Beacon,
    Proxiable,
}

impl ProxyRole {
    fn as_str(self) -> &'static str {
        match self {
            ProxyRole::Implementation => "eip1967_implementation",
            ProxyRole::Admin => "eip1967_admin",
            ProxyRole::Beacon => "eip1967_beacon",
            ProxyRole::Proxiable => "eip1822_proxiable",
        }
    }
}

struct ProxySlotTable {
    implementation: U256,
    admin: U256,
    beacon: U256,
    proxiable: U256,
}

fn proxy_slot_table() -> &'static ProxySlotTable {
    static TABLE: std::sync::OnceLock<ProxySlotTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| ProxySlotTable {
        implementation: eip1967_slot("eip1967.proxy.implementation"),
        admin: eip1967_slot("eip1967.proxy.admin"),
        beacon: eip1967_slot("eip1967.proxy.beacon"),
        proxiable: keccak_u256(b"PROXIABLE"),
    })
}

fn proxy_role_for_slot(slot: U256) -> Option<ProxyRole> {
    let table = proxy_slot_table();
    if slot == table.implementation {
        Some(ProxyRole::Implementation)
    } else if slot == table.admin {
        Some(ProxyRole::Admin)
    } else if slot == table.beacon {
        Some(ProxyRole::Beacon)
    } else if slot == table.proxiable {
        Some(ProxyRole::Proxiable)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Strict CBOR metadata trailer stripping
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MetadataInfo {
    offset: usize,
    cbor_len: usize,
    keys: BTreeSet<String>,
}

struct CborReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_head(&mut self) -> Option<(u8, u64)> {
        let first = *self.data.get(self.pos)?;
        self.pos += 1;
        let major = first >> 5;
        let ai = first & 0x1f;
        let value = match ai {
            0..=23 => ai as u64,
            24 => {
                let b = *self.data.get(self.pos)?;
                self.pos += 1;
                b as u64
            }
            25 => {
                let slice = self.data.get(self.pos..self.pos + 2)?;
                self.pos += 2;
                u16::from_be_bytes([slice[0], slice[1]]) as u64
            }
            26 => {
                let slice = self.data.get(self.pos..self.pos + 4)?;
                self.pos += 4;
                u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64
            }
            27 => {
                let slice = self.data.get(self.pos..self.pos + 8)?;
                self.pos += 8;
                let mut buf = [0u8; 8];
                buf.copy_from_slice(slice);
                u64::from_be_bytes(buf)
            }
            _ => return None,
        };
        Some((major, value))
    }

    fn skip_value(&mut self, depth: u32) -> Option<()> {
        if depth > 12 {
            return None;
        }
        let (major, value) = self.read_head()?;
        match major {
            0 | 1 => Some(()),
            2 | 3 => {
                let len = usize::try_from(value).ok()?;
                let end = self.pos.checked_add(len)?;
                if end > self.data.len() {
                    return None;
                }
                if major == 3 {
                    std::str::from_utf8(&self.data[self.pos..end]).ok()?;
                }
                self.pos = end;
                Some(())
            }
            4 => {
                if value > 256 {
                    return None;
                }
                for _ in 0..value {
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            5 => {
                if value > 256 {
                    return None;
                }
                for _ in 0..value {
                    let (kmajor, klen) = self.read_head()?;
                    if kmajor != 3 {
                        return None;
                    }
                    let klen = usize::try_from(klen).ok()?;
                    let end = self.pos.checked_add(klen)?;
                    if end > self.data.len() {
                        return None;
                    }
                    std::str::from_utf8(&self.data[self.pos..end]).ok()?;
                    self.pos = end;
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            6 => self.skip_value(depth + 1),
            7 => Some(()),
            _ => None,
        }
    }
}

fn parse_cbor_metadata(slice: &[u8]) -> Option<BTreeSet<String>> {
    if slice.len() < 4 || slice.len() > 1024 {
        return None;
    }
    let mut reader = CborReader::new(slice);
    let (major, value) = reader.read_head()?;
    let mut keys = BTreeSet::new();
    let mut numeric_array = false;
    match major {
        5 => {
            if value == 0 || value > 32 {
                return None;
            }
            for _ in 0..value {
                let (kmajor, klen) = reader.read_head()?;
                if kmajor != 3 {
                    return None;
                }
                let klen = usize::try_from(klen).ok()?;
                let end = reader.pos.checked_add(klen)?;
                if end > slice.len() {
                    return None;
                }
                let key = std::str::from_utf8(&slice[reader.pos..end])
                    .ok()?
                    .to_string();
                reader.pos = end;
                keys.insert(key);
                reader.skip_value(0)?;
            }
        }
        4 => {
            if value == 0 || value > 16 {
                return None;
            }
            numeric_array = true;
            for _ in 0..value {
                if reader.pos >= slice.len() {
                    return None;
                }
                let peek_major = slice[reader.pos] >> 5;
                if peek_major != 0 {
                    numeric_array = false;
                }
                reader.skip_value(0)?;
            }
        }
        _ => return None,
    }
    if reader.pos != slice.len() {
        return None;
    }
    let known_key = keys.iter().any(|k| {
        matches!(
            k.as_str(),
            "ipfs" | "bzzr0" | "bzzr1" | "solc" | "vyper" | "experimental"
        )
    });
    if known_key || numeric_array {
        Some(keys)
    } else {
        None
    }
}

fn is_instruction_boundary(raw: &[u8], offset: usize) -> bool {
    let mut pc = 0usize;
    while pc < offset {
        let Some(&op) = raw.get(pc) else {
            return false;
        };
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let Some(next) = pc.checked_add(1).and_then(|p| p.checked_add(imm_len)) else {
            return false;
        };
        if next > offset {
            return false;
        }
        pc = next;
    }
    pc == offset
}

fn strip_cbor_metadata(raw: &[u8]) -> (Vec<u8>, Option<MetadataInfo>) {
    if raw.len() < 4 {
        return (raw.to_vec(), None);
    }
    let cbor_len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    if !(4..=1024).contains(&cbor_len) || cbor_len + 2 > raw.len() {
        return (raw.to_vec(), None);
    }
    let offset = raw.len() - 2 - cbor_len;
    if !is_instruction_boundary(raw, offset) {
        return (raw.to_vec(), None);
    }
    let slice = &raw[offset..raw.len() - 2];
    if let Some(keys) = parse_cbor_metadata(slice) {
        (
            raw[..offset].to_vec(),
            Some(MetadataInfo {
                offset,
                cbor_len,
                keys,
            }),
        )
    } else {
        (raw.to_vec(), None)
    }
}

// ---------------------------------------------------------------------------
// Disassembler
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Insn {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

fn disassemble(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let start = pc + 1;
        let end = (start + imm_len).min(code.len());
        let mut imm = code[start..end].to_vec();
        if imm.len() < imm_len {
            imm.resize(imm_len, 0);
        }
        out.push(Insn { pc, op, imm });
        pc = start + imm_len;
    }
    out
}

// ---------------------------------------------------------------------------
// Symbolic values and layout model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MappingOrder {
    Solidity,
    Vyper,
}

impl MappingOrder {
    fn as_str(self) -> &'static str {
        match self {
            MappingOrder::Solidity => "solidity_keccak_key_base",
            MappingOrder::Vyper => "vyper_keccak_base_key",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BaseLocation {
    Plain(U256),
    Namespaced {
        root: U256,
        offset: U256,
        id_hash: Option<U256>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SlotTarget {
    Plain(U256),
    Mapping {
        location: BaseLocation,
        depth: u8,
        order: MappingOrder,
    },
    Array {
        base: U256,
    },
    Namespaced {
        root: U256,
        offset: U256,
        id_hash: Option<U256>,
    },
    NamespacedMapping {
        root: U256,
        offset: U256,
        id_hash: Option<U256>,
        depth: u8,
        order: MappingOrder,
    },
    Proxy {
        role: ProxyRole,
        slot: U256,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitKind {
    Loaded,
    Cleared,
    Const,
    Write,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BitValue {
    target: Option<SlotTarget>,
    value: Option<U256>,
    bit_offset: u32,
    bit_width: u32,
    kind: BitKind,
    transient: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Unknown,
    Const(U256),
    NsRoot {
        root: U256,
        id_hash: Option<U256>,
    },
    NsSlot {
        root: U256,
        offset: U256,
        id_hash: Option<U256>,
    },
    KeccakOfConst {
        preimage: U256,
        hash: U256,
    },
    MappingSlot {
        location: BaseLocation,
        depth: u8,
        order: MappingOrder,
    },
    ArraySlot {
        base: U256,
    },
    Bits(BitValue),
}

fn const_from_value(value: &Value) -> Option<U256> {
    match value {
        Value::Const(v) => Some(*v),
        Value::Bits(b) if b.kind == BitKind::Const => b.value,
        _ => None,
    }
}

fn const_u32(value: &Value) -> Option<u32> {
    let v = const_from_value(value)?;
    let n = v.to_u64()?;
    u32::try_from(n).ok()
}

fn likely_namespace_root(v: U256) -> bool {
    // ERC-7201 roots are `keccak256(...) & ~0xff`: full-entropy high bits and a zero low byte.
    v.low_byte() == 0 && v.to_be_bytes()[..16].iter().any(|&b| b != 0)
}

/// ERC-7201 roots always end in a zero low byte, so a direct `PUSH32(root + k)`
/// constant keeps the same high 31 bytes while encoding `k` in its low byte.
/// Recover `(root, k)` when the masked constant looks like a full-entropy root.
/// EIP-1967/EIP-1822 proxy slots are never treated as namespaced constants.
fn namespaced_constant_parts(v: U256) -> Option<(U256, u32)> {
    if proxy_role_for_slot(v).is_some() {
        return None;
    }
    let root = v.bit_and(U256::from_u64(0xff).bit_not());
    if likely_namespace_root(root) {
        Some((root, v.low_byte() as u32))
    } else {
        None
    }
}

fn classify_plain_constant(v: U256) -> SlotTarget {
    if let Some(role) = proxy_role_for_slot(v) {
        SlotTarget::Proxy { role, slot: v }
    } else if let Some((root, offset)) = namespaced_constant_parts(v) {
        SlotTarget::Namespaced {
            root,
            offset: U256::from_u64(offset as u64),
            id_hash: None,
        }
    } else {
        SlotTarget::Plain(v)
    }
}

fn resolve_target(value: &Value) -> Option<SlotTarget> {
    match value {
        Value::Const(v) => Some(classify_plain_constant(*v)),
        Value::NsRoot { root, id_hash } => Some(SlotTarget::Namespaced {
            root: *root,
            offset: U256::ZERO,
            id_hash: *id_hash,
        }),
        Value::NsSlot {
            root,
            offset,
            id_hash,
        } => Some(SlotTarget::Namespaced {
            root: *root,
            offset: *offset,
            id_hash: *id_hash,
        }),
        Value::MappingSlot {
            location,
            depth,
            order,
        } => match location {
            BaseLocation::Plain(_) => Some(SlotTarget::Mapping {
                location: location.clone(),
                depth: *depth,
                order: *order,
            }),
            BaseLocation::Namespaced {
                root,
                offset,
                id_hash,
            } => Some(SlotTarget::NamespacedMapping {
                root: *root,
                offset: *offset,
                id_hash: *id_hash,
                depth: *depth,
                order: *order,
            }),
        },
        Value::ArraySlot { base } => Some(SlotTarget::Array { base: *base }),
        Value::Bits(b) if b.kind == BitKind::Const => b.value.map(classify_plain_constant),
        _ => None,
    }
}

fn contiguous_low_ones_width(mask: U256) -> Option<u32> {
    if mask.is_zero() {
        return Some(0);
    }
    let bits = mask.bit_length();
    if bits == 256 {
        return if mask == U256::ZERO.bit_not() {
            Some(256)
        } else {
            None
        };
    }
    let expected = U256::from_u64(1)
        .shift_left(bits)
        .wrapping_sub(U256::from_u64(1));
    if mask == expected { Some(bits) } else { None }
}

fn bit_run(value: U256) -> Option<(u32, u32)> {
    if value.is_zero() {
        return None;
    }
    let bytes = value.to_be_bytes();
    let mut first_one = None;
    let mut last_one = None;
    for (byte_idx, byte) in bytes.iter().enumerate() {
        if *byte != 0 {
            for bit in 0..8u32 {
                if (byte >> (7 - bit)) & 1 == 1 {
                    let pos = (byte_idx as u32) * 8 + bit;
                    if first_one.is_none() {
                        first_one = Some(pos);
                    }
                    last_one = Some(pos);
                }
            }
        }
    }
    let first = first_one?;
    let last = last_one?;
    let width = last - first + 1;
    for pos in first..=last {
        let byte = bytes[(pos / 8) as usize];
        if (byte >> (7 - (pos % 8))) & 1 == 0 {
            return None;
        }
    }
    Some((256 - (last + 1), width))
}

// ---------------------------------------------------------------------------
// Layout model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FieldLocation {
    Slot(U256),
    Namespaced { root: U256, offset: U256 },
}

impl FieldLocation {
    fn display(&self) -> String {
        match self {
            FieldLocation::Slot(slot) => format!("slot {}", slot.to_hex()),
            FieldLocation::Namespaced { root, offset } => {
                format!("namespace {} offset {}", root.to_hex(), offset.to_hex())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FieldKind {
    Scalar,
    Mapping { depth: u8, order: MappingOrder },
    DynamicArray,
    Proxy(ProxyRole),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ValueType {
    Bool,
    Address,
    Uint(u32),
    Mapping,
    Array,
    Proxy,
}

impl ValueType {
    fn from_width(width: u32) -> Self {
        match width {
            0 | 1 => ValueType::Bool,
            160 => ValueType::Address,
            w => ValueType::Uint(w),
        }
    }

    fn display(&self) -> String {
        match self {
            ValueType::Bool => "bool".to_string(),
            ValueType::Address => "address".to_string(),
            ValueType::Uint(w) => format!("uint{w}"),
            ValueType::Mapping => "mapping".to_string(),
            ValueType::Array => "dynamic_array".to_string(),
            ValueType::Proxy => "proxy_slot".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoveredField {
    location: FieldLocation,
    kind: FieldKind,
    bit_offset: u32,
    bit_width: u32,
    value_type: ValueType,
    id_hash: Option<U256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Layout {
    fields: Vec<RecoveredField>,
    transient: Vec<RecoveredField>,
    namespaces: BTreeMap<U256, Option<U256>>,
    selectors: BTreeSet<[u8; 4]>,
    metadata_stripped: usize,
    reachable_instruction_count: usize,
    unreachable_instruction_count: usize,
}

#[derive(Default)]
struct LayoutBuilder {
    fields: BTreeMap<FieldLocation, Vec<RecoveredField>>,
    transient: BTreeMap<FieldLocation, Vec<RecoveredField>>,
}

impl LayoutBuilder {
    fn record_target(
        &mut self,
        target: &SlotTarget,
        bit_offset: u32,
        bit_width: u32,
        transient: bool,
    ) {
        let (location, kind, value_type, id_hash) = match target {
            SlotTarget::Plain(slot) => (
                FieldLocation::Slot(*slot),
                FieldKind::Scalar,
                ValueType::from_width(bit_width),
                None,
            ),
            SlotTarget::Mapping {
                location,
                depth,
                order,
            } => {
                let loc = match location {
                    BaseLocation::Plain(base) => FieldLocation::Slot(*base),
                    BaseLocation::Namespaced { root, offset, .. } => FieldLocation::Namespaced {
                        root: *root,
                        offset: *offset,
                    },
                };
                let id = match location {
                    BaseLocation::Plain(_) => None,
                    BaseLocation::Namespaced { id_hash, .. } => *id_hash,
                };
                (
                    loc,
                    FieldKind::Mapping {
                        depth: *depth,
                        order: *order,
                    },
                    ValueType::Mapping,
                    id,
                )
            }
            SlotTarget::Array { base } => (
                FieldLocation::Slot(*base),
                FieldKind::DynamicArray,
                ValueType::Array,
                None,
            ),
            SlotTarget::Namespaced {
                root,
                offset,
                id_hash,
            } => (
                FieldLocation::Namespaced {
                    root: *root,
                    offset: *offset,
                },
                FieldKind::Scalar,
                ValueType::from_width(bit_width),
                *id_hash,
            ),
            SlotTarget::NamespacedMapping {
                root,
                offset,
                id_hash,
                depth,
                order,
            } => (
                FieldLocation::Namespaced {
                    root: *root,
                    offset: *offset,
                },
                FieldKind::Mapping {
                    depth: *depth,
                    order: *order,
                },
                ValueType::Mapping,
                *id_hash,
            ),
            SlotTarget::Proxy { role, slot } => (
                FieldLocation::Slot(*slot),
                FieldKind::Proxy(*role),
                ValueType::Proxy,
                None,
            ),
        };
        let map = if transient {
            &mut self.transient
        } else {
            &mut self.fields
        };
        let entry = map.entry(location.clone()).or_default();
        let new_field = RecoveredField {
            location,
            kind: kind.clone(),
            bit_offset,
            bit_width,
            value_type,
            id_hash,
        };
        let scalar_like = matches!(kind, FieldKind::Scalar);
        if !scalar_like {
            entry.retain(|f| !matches!(f.kind, FieldKind::Scalar));
            // Replace same-kind entries, but preserve conflicting non-scalar kinds for diffing.
            if let Some(existing) = entry.iter_mut().find(|f| {
                std::mem::discriminant(&f.kind) == std::mem::discriminant(&kind)
                    && matches!(
                        f.kind,
                        FieldKind::Mapping { .. } | FieldKind::Proxy(_) | FieldKind::DynamicArray
                    )
            }) {
                *existing = new_field;
            } else {
                entry.push(new_field);
            }
            return;
        }
        if entry.iter().any(|f| !matches!(f.kind, FieldKind::Scalar)) {
            // Scalar placeholder such as a dynamic array length read is superseded.
            return;
        }
        if bit_width == 0 {
            return;
        }
        let full_placeholder = bit_offset == 0 && bit_width == 256;
        if !full_placeholder {
            entry.retain(|f| !(f.bit_offset == 0 && f.bit_width == 256));
            if let Some(existing) = entry.iter_mut().find(|f| f.bit_offset == bit_offset) {
                if bit_width < existing.bit_width {
                    *existing = new_field;
                }
            } else {
                entry.push(new_field);
            }
        } else if entry.is_empty() {
            entry.push(new_field);
        }
    }

    fn record_bits(&mut self, value: &Value) {
        if let Value::Bits(bits) = value
            && let Some(target) = &bits.target
            && bits.kind == BitKind::Loaded
            && (bits.bit_offset > 0 || bits.bit_width < 256)
        {
            self.record_target(target, bits.bit_offset, bits.bit_width, bits.transient);
        }
    }

    fn finalize(
        self,
        selectors: BTreeSet<[u8; 4]>,
        metadata_stripped: usize,
        reachable_instruction_count: usize,
        unreachable_instruction_count: usize,
    ) -> Layout {
        let mut fields = Vec::new();
        for (_, mut list) in self.fields {
            list.sort_by(|a, b| {
                (
                    &a.kind,
                    &a.location,
                    a.bit_offset,
                    a.bit_width,
                    &a.value_type,
                )
                    .cmp(&(
                        &b.kind,
                        &b.location,
                        b.bit_offset,
                        b.bit_width,
                        &b.value_type,
                    ))
            });
            fields.extend(list);
        }
        fields.sort_by(|a, b| {
            (
                &a.location,
                &a.kind,
                a.bit_offset,
                a.bit_width,
                &a.value_type,
            )
                .cmp(&(
                    &b.location,
                    &b.kind,
                    b.bit_offset,
                    b.bit_width,
                    &b.value_type,
                ))
        });
        let mut transient = Vec::new();
        for (_, mut list) in self.transient {
            list.sort_by(|a, b| {
                (&a.location, a.bit_offset, a.bit_width, &a.value_type).cmp(&(
                    &b.location,
                    b.bit_offset,
                    b.bit_width,
                    &b.value_type,
                ))
            });
            transient.extend(list);
        }
        transient.sort_by(|a, b| {
            (&a.location, a.bit_offset, a.bit_width, &a.value_type).cmp(&(
                &b.location,
                b.bit_offset,
                b.bit_width,
                &b.value_type,
            ))
        });
        let mut namespaces: BTreeMap<U256, Option<U256>> = BTreeMap::new();
        for field in &fields {
            if let FieldLocation::Namespaced { root, .. } = field.location {
                let entry = namespaces.entry(root).or_insert(None);
                if entry.is_none() {
                    *entry = field.id_hash;
                }
            }
        }
        Layout {
            fields,
            transient,
            namespaces,
            selectors,
            metadata_stripped,
            reachable_instruction_count,
            unreachable_instruction_count,
        }
    }
}

// ---------------------------------------------------------------------------
// Abstract interpreter over reachable bytecode
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ExecState {
    stack: Vec<Value>,
    mem_words: BTreeMap<usize, Value>,
    mem_bytes: BTreeMap<usize, u8>,
}

fn pop_value(stack: &mut Vec<Value>) -> Value {
    stack.pop().unwrap_or(Value::Unknown)
}

fn join_value(a: &Value, b: &Value) -> Value {
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (Value::Const(x), Value::Const(y)) if x == y => Value::Const(*x),
        (Value::Bits(x), Value::Bits(y))
            if x.target == y.target && x.target.is_some() && x.kind == y.kind =>
        {
            let width = x.bit_width.min(y.bit_width);
            let offset = x.bit_offset.min(y.bit_offset);
            Value::Bits(BitValue {
                target: x.target.clone(),
                value: if x.value == y.value { x.value } else { None },
                bit_offset: offset,
                bit_width: width,
                kind: x.kind,
                transient: x.transient,
            })
        }
        _ => Value::Unknown,
    }
}

fn join_states(a: &ExecState, b: &ExecState) -> ExecState {
    let max_stack = a.stack.len().max(b.stack.len());
    let mut stack = Vec::with_capacity(max_stack);
    for i in 0..max_stack {
        match (a.stack.get(i), b.stack.get(i)) {
            (Some(x), Some(y)) => stack.push(join_value(x, y)),
            _ => stack.push(Value::Unknown),
        }
    }
    let mut mem_words = a.mem_words.clone();
    for (offset, value) in &b.mem_words {
        if let Some(existing) = mem_words.get(offset) {
            mem_words.insert(*offset, join_value(existing, value));
        } else {
            mem_words.insert(*offset, value.clone());
        }
    }
    let mut mem_bytes = a.mem_bytes.clone();
    mem_bytes.extend(b.mem_bytes.iter().map(|(k, v)| (*k, *v)));
    ExecState {
        stack,
        mem_words,
        mem_bytes,
    }
}

fn invalidate_mem_words(state: &mut ExecState, start: usize, end: usize) {
    let keys: Vec<usize> = state
        .mem_words
        .keys()
        .copied()
        .filter(|k| *k < end && k.saturating_add(32) > start)
        .collect();
    for key in keys {
        state.mem_words.remove(&key);
    }
}

fn write_mem_word(state: &mut ExecState, offset: usize, value: Value) {
    let Some(end) = offset.checked_add(32) else {
        return;
    };
    invalidate_mem_words(state, offset, end);
    if let Some(const_val) = const_from_value(&value) {
        let bytes = const_val.to_be_bytes();
        for (i, byte) in bytes.iter().enumerate() {
            state.mem_bytes.insert(offset + i, *byte);
        }
    } else {
        for i in 0..32 {
            state.mem_bytes.remove(&(offset + i));
        }
    }
    state.mem_words.insert(offset, value);
}

const MAX_ANALYZED_MEM_OP: usize = 1 << 20;

fn read_concrete_mem_bytes(state: &ExecState, offset: usize, len: usize) -> Option<Vec<u8>> {
    if len > MAX_ANALYZED_MEM_OP {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let idx = offset.checked_add(i)?;
        out.push(*state.mem_bytes.get(&idx)?);
    }
    Some(out)
}

fn as_base_location(value: &Value) -> Option<BaseLocation> {
    match value {
        Value::Const(v) => {
            if let Some((root, offset)) = namespaced_constant_parts(*v) {
                Some(BaseLocation::Namespaced {
                    root,
                    offset: U256::from_u64(offset as u64),
                    id_hash: None,
                })
            } else {
                Some(BaseLocation::Plain(*v))
            }
        }
        Value::NsRoot { root, id_hash } => Some(BaseLocation::Namespaced {
            root: *root,
            offset: U256::ZERO,
            id_hash: *id_hash,
        }),
        Value::NsSlot {
            root,
            offset,
            id_hash,
        } => Some(BaseLocation::Namespaced {
            root: *root,
            offset: *offset,
            id_hash: *id_hash,
        }),
        Value::MappingSlot { location, .. } => Some(location.clone()),
        Value::ArraySlot { base } => Some(BaseLocation::Plain(*base)),
        Value::Bits(b) if b.kind == BitKind::Const => {
            b.value.and_then(|v| as_base_location(&Value::Const(v)))
        }
        _ => None,
    }
}

fn is_key_like(value: &Value) -> bool {
    matches!(value, Value::Unknown)
        || matches!(value, Value::Const(_))
        || matches!(value, Value::Bits(b) if b.target.is_none())
}

fn mapping_value_from_base(base: BaseLocation, order: MappingOrder, depth: u8) -> Value {
    let depth = match &base {
        BaseLocation::Plain(_) => depth.max(1),
        BaseLocation::Namespaced { .. } => depth.max(1),
    };
    Value::MappingSlot {
        location: base,
        depth,
        order,
    }
}

fn apply_and(a: Value, b: Value, builder: &mut LayoutBuilder) -> Value {
    let a_const = const_from_value(&a);
    let b_const = const_from_value(&b);
    if let (Some(x), Some(y)) = (a_const, b_const) {
        if let Value::Bits(bits) = &b
            && bits.target.is_some()
            && bits.kind == BitKind::Cleared
        {
            let mask = y;
            if let Some(width) = contiguous_low_ones_width(mask)
                && (width < bits.bit_width || bits.bit_offset > 0)
            {
                let mut new_bits = bits.clone();
                new_bits.bit_width = bits.bit_width.min(width);
                new_bits.value = bits.value.map(|v| v.bit_and(mask));
                return Value::Bits(new_bits);
            }
        }
        return Value::Const(x.bit_and(y));
    }

    let (mask_const, other) = if let Some(mask) = a_const {
        (mask, b)
    } else if let Some(mask) = b_const {
        (mask, a)
    } else {
        return Value::Unknown;
    };

    if mask_const == U256::from_u64(0xff).bit_not()
        && let Value::KeccakOfConst { preimage, hash } = &other
    {
        let root = hash.bit_and(mask_const);
        return Value::NsRoot {
            root,
            id_hash: Some(preimage.wrapping_add(U256::from_u64(1))),
        };
    }

    if let Some(width) = contiguous_low_ones_width(mask_const) {
        match other {
            Value::Bits(mut bits) => {
                let new_width = bits.bit_width.min(width);
                let new_value = bits.value.map(|v| v.bit_and(mask_const));
                bits.bit_width = new_width;
                bits.value = new_value;
                let result = Value::Bits(bits);
                builder.record_bits(&result);
                result
            }
            Value::Const(v) => Value::Const(v.bit_and(mask_const)),
            Value::NsRoot { root, id_hash } => Value::NsRoot {
                root: root.bit_and(mask_const),
                id_hash,
            },
            _ => {
                if width < 256 {
                    Value::Bits(BitValue {
                        target: None,
                        value: None,
                        bit_offset: 0,
                        bit_width: width,
                        kind: BitKind::Const,
                        transient: false,
                    })
                } else {
                    Value::Unknown
                }
            }
        }
    } else {
        match other {
            Value::Bits(mut bits) if bits.target.is_some() => {
                bits.kind = BitKind::Cleared;
                bits.bit_offset = 0;
                bits.bit_width = 256;
                bits.value = None;
                Value::Bits(bits)
            }
            Value::Bits(bits) if bits.target.is_none() => Value::Bits(BitValue {
                target: None,
                value: bits.value.map(|v| v.bit_and(mask_const)),
                bit_offset: 0,
                bit_width: 256,
                kind: BitKind::Const,
                transient: bits.transient,
            }),
            Value::Const(v) => Value::Const(v.bit_and(mask_const)),
            _ => Value::Unknown,
        }
    }
}

fn shift_left_result(value: Value, shift: u32) -> Value {
    match value {
        Value::Const(v) => {
            let width = v.bit_length().max(1);
            Value::Bits(BitValue {
                target: None,
                value: Some(v.shift_left(shift)),
                bit_offset: shift,
                bit_width: width,
                kind: BitKind::Const,
                transient: false,
            })
        }
        Value::Bits(mut bits) if bits.target.is_none() => {
            bits.value = bits.value.map(|v| v.shift_left(shift));
            bits.bit_offset = bits.bit_offset.saturating_add(shift);
            Value::Bits(bits)
        }
        _ => Value::Unknown,
    }
}

fn shift_right_result(value: Value, shift: u32, builder: &mut LayoutBuilder) -> Value {
    match value {
        Value::Const(v) => Value::Const(v.shift_right(shift)),
        Value::Bits(mut bits) => {
            bits.value = bits.value.map(|v| v.shift_right(shift));
            if bits.target.is_some() {
                bits.bit_offset = bits.bit_offset.saturating_add(shift);
                bits.bit_width = bits.bit_width.saturating_sub(shift);
                let result = Value::Bits(bits);
                builder.record_bits(&result);
                result
            } else {
                Value::Bits(bits)
            }
        }
        _ => Value::Unknown,
    }
}

fn apply_or(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Const(x), Value::Const(y)) => Value::Const(x.bit_or(y)),
        (Value::Bits(mut x), Value::Bits(y)) => {
            if x.target.is_some() && matches!(x.kind, BitKind::Cleared | BitKind::Write) {
                if y.target.is_none() {
                    let offset = y.bit_offset;
                    let width = if y.bit_width == 0 {
                        y.value.and_then(bit_run).map(|(_, w)| w).unwrap_or(0)
                    } else {
                        y.bit_width
                    };
                    x.kind = BitKind::Write;
                    x.bit_offset = offset;
                    x.bit_width = width;
                    x.value = None;
                    return Value::Bits(x);
                }
                if x.kind == BitKind::Write {
                    return Value::Bits(x);
                }
                x.value = None;
                return Value::Bits(x);
            }
            if y.target.is_some() && matches!(y.kind, BitKind::Cleared | BitKind::Write) {
                return apply_or(Value::Bits(y), Value::Bits(x));
            }
            let value = x.value.zip(y.value).map(|(a, b)| a.bit_or(b));
            let offset = x.bit_offset.min(y.bit_offset);
            let end = x
                .bit_offset
                .saturating_add(x.bit_width)
                .max(y.bit_offset.saturating_add(y.bit_width));
            Value::Bits(BitValue {
                target: None,
                value,
                bit_offset: offset,
                bit_width: end.saturating_sub(offset),
                kind: BitKind::Const,
                transient: x.transient || y.transient,
            })
        }
        (Value::Bits(target_bits), other) | (other, Value::Bits(target_bits))
            if target_bits.target.is_some() && target_bits.kind == BitKind::Cleared =>
        {
            if let Some(const_val) = const_from_value(&other)
                && let Some((offset, width)) = bit_run(const_val)
            {
                let mut out = target_bits;
                out.kind = BitKind::Write;
                out.bit_offset = offset;
                out.bit_width = width;
                out.value = None;
                return Value::Bits(out);
            }
            Value::Unknown
        }
        _ => Value::Unknown,
    }
}

fn apply_add(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Const(x), Value::Const(y)) => {
            if let Some((root, offset)) = namespaced_constant_parts(x) {
                Value::NsSlot {
                    root,
                    offset: U256::from_u64(offset as u64).wrapping_add(y),
                    id_hash: None,
                }
            } else if let Some((root, offset)) = namespaced_constant_parts(y) {
                Value::NsSlot {
                    root,
                    offset: U256::from_u64(offset as u64).wrapping_add(x),
                    id_hash: None,
                }
            } else {
                Value::Const(x.wrapping_add(y))
            }
        }
        (Value::NsRoot { root, id_hash }, Value::Const(offset))
        | (Value::Const(offset), Value::NsRoot { root, id_hash }) => Value::NsSlot {
            root,
            offset,
            id_hash,
        },
        (
            Value::NsSlot {
                root,
                offset,
                id_hash,
            },
            Value::Const(delta),
        )
        | (
            Value::Const(delta),
            Value::NsSlot {
                root,
                offset,
                id_hash,
            },
        ) => Value::NsSlot {
            root,
            offset: offset.wrapping_add(delta),
            id_hash,
        },
        (Value::KeccakOfConst { preimage, .. }, _) | (_, Value::KeccakOfConst { preimage, .. }) => {
            Value::ArraySlot { base: preimage }
        }
        (
            Value::MappingSlot {
                location,
                depth,
                order,
            },
            _,
        )
        | (
            _,
            Value::MappingSlot {
                location,
                depth,
                order,
            },
        ) => Value::MappingSlot {
            location,
            depth,
            order,
        },
        (Value::ArraySlot { base }, _) | (_, Value::ArraySlot { base }) => {
            Value::ArraySlot { base }
        }
        (Value::Bits(x), Value::Bits(y)) => {
            let value = x.value.zip(y.value).map(|(a, b)| a.wrapping_add(b));
            let offset = x.bit_offset.min(y.bit_offset);
            let end = x
                .bit_offset
                .saturating_add(x.bit_width)
                .max(y.bit_offset.saturating_add(y.bit_width));
            Value::Bits(BitValue {
                target: None,
                value,
                bit_offset: offset,
                bit_width: end.saturating_sub(offset),
                kind: BitKind::Const,
                transient: x.transient || y.transient,
            })
        }
        _ => Value::Unknown,
    }
}

fn apply_sub(a: Value, b: Value) -> Value {
    let (Some(x), Some(y)) = (const_from_value(&a), const_from_value(&b)) else {
        return Value::Unknown;
    };
    Value::Const(x.wrapping_sub(y))
}

fn stack_effect(op: u8) -> Option<(usize, usize)> {
    let effect = match op {
        0x01..=0x0b => (2, 1),
        0x10..=0x14 => (2, 1),
        0x15 | 0x19 => (1, 1),
        0x16..=0x18 => (2, 1),
        0x1a..=0x1d => (2, 1),
        0x20 => (2, 1),
        0x30 | 0x32..=0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x41..=0x4a => (0, 1),
        0x31 | 0x3b | 0x3f | 0x40 | 0x51 | 0x54 | 0x5c => (1, 1),
        0x35 => (1, 1),
        0x37 | 0x39 | 0x3e | 0x5e => (3, 0),
        0x3c => (4, 0),
        0x50 => (1, 0),
        0x52 | 0x53 | 0x55 | 0x57 | 0x5d => (2, 0),
        0x56 | 0x5b | 0x5a | 0x58 | 0x59 | 0x5f => (0, 1),
        0xa0..=0xa4 => ((op - 0xa0 + 2) as usize, 0),
        0xf0 => (3, 1),
        0xf1 => (7, 1),
        0xf2 => (7, 1),
        0xf3 | 0xfd => (2, 0),
        0xf4 | 0xfa => (6, 1),
        0xf5 => (4, 1),
        0xff => (1, 0),
        _ => return None,
    };
    Some(effect)
}

fn pop_n(stack: &mut Vec<Value>, n: usize) -> Vec<Value> {
    (0..n).map(|_| pop_value(stack)).collect()
}

fn push_unknowns(stack: &mut Vec<Value>, n: usize) {
    for _ in 0..n {
        stack.push(Value::Unknown);
    }
}

fn process_keccak32(word: Option<Value>, state: &ExecState, offset: usize) -> Value {
    if let Some(word) = word
        && let Some(preimage) = const_from_value(&word)
    {
        return Value::KeccakOfConst {
            preimage,
            hash: keccak_u256(&preimage.to_be_bytes()),
        };
    }
    if let Some(bytes) = read_concrete_mem_bytes(state, offset, 32) {
        return Value::Const(U256::from_be_bytes(keccak256(&bytes)));
    }
    Value::Unknown
}

fn process_keccak64(state: &ExecState, offset: usize) -> Value {
    let w0 = state.mem_words.get(&offset).cloned();
    let w1 = state.mem_words.get(&(offset + 32)).cloned();
    if let (Some(w0), Some(w1)) = (w0, w1) {
        if let Value::MappingSlot {
            location,
            depth,
            order,
        } = &w0
            && is_key_like(&w1)
        {
            return mapping_value_from_base(location.clone(), *order, depth.saturating_add(1));
        }
        if let Value::MappingSlot {
            location,
            depth,
            order,
        } = &w1
            && is_key_like(&w0)
        {
            return mapping_value_from_base(location.clone(), *order, depth.saturating_add(1));
        }
        let base0 = as_base_location(&w0);
        let base1 = as_base_location(&w1);
        if let Some(base) = base1
            && is_key_like(&w0)
        {
            if matches!(w0, Value::Const(_)) && matches!(w1, Value::Const(_)) && base0.is_some() {
                // Both words look like constants: default to Solidity key||base ordering.
            }
            return mapping_value_from_base(base, MappingOrder::Solidity, 1);
        }
        if let Some(base) = base0
            && is_key_like(&w1)
        {
            return mapping_value_from_base(base, MappingOrder::Vyper, 1);
        }
    }
    if let Some(bytes) = read_concrete_mem_bytes(state, offset, 64) {
        return Value::Const(U256::from_be_bytes(keccak256(&bytes)));
    }
    Value::Unknown
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Next,
    Jump(Option<usize>),
    JumpIf {
        target: Option<usize>,
        condition: Option<bool>,
    },
    Stop,
}

fn execute_step(
    state: &mut ExecState,
    insn: &Insn,
    code: &[u8],
    builder: &mut LayoutBuilder,
    selectors: &mut BTreeSet<[u8; 4]>,
) -> Flow {
    let op = insn.op;
    match op {
        0x5f => state.stack.push(Value::Const(U256::ZERO)),
        0x60..=0x7f => {
            if op == 0x63 && insn.imm.len() == 4 {
                selectors.insert([insn.imm[0], insn.imm[1], insn.imm[2], insn.imm[3]]);
            }
            state
                .stack
                .push(Value::Const(U256::from_slice_be(&insn.imm)));
        }
        0x80..=0x8f => {
            let depth = (op - 0x80) as usize;
            if state.stack.len() > depth {
                let value = state.stack[state.stack.len() - 1 - depth].clone();
                state.stack.push(value);
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x90..=0x9f => {
            let depth = (op - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            pop_value(&mut state.stack);
        }
        0x01 => {
            let a = pop_value(&mut state.stack);
            let b = pop_value(&mut state.stack);
            let result = apply_add(a, b);
            state.stack.push(result);
        }
        0x03 => {
            let a = pop_value(&mut state.stack);
            let b = pop_value(&mut state.stack);
            let result = apply_sub(a, b);
            state.stack.push(result);
        }
        0x16 => {
            let a = pop_value(&mut state.stack);
            let b = pop_value(&mut state.stack);
            let result = apply_and(a, b, builder);
            state.stack.push(result);
        }
        0x17 => {
            let a = pop_value(&mut state.stack);
            let b = pop_value(&mut state.stack);
            let result = apply_or(a, b);
            state.stack.push(result);
        }
        0x1b => {
            let shift = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let Some(shift) = const_u32(&shift) {
                let result = if shift >= 256 {
                    Value::Const(U256::ZERO)
                } else {
                    shift_left_result(value, shift)
                };
                state.stack.push(result);
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x1c => {
            let shift = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let Some(shift) = const_u32(&shift) {
                let result = if shift >= 256 {
                    Value::Const(U256::ZERO)
                } else {
                    shift_right_result(value, shift, builder)
                };
                state.stack.push(result);
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x19 => {
            let value = pop_value(&mut state.stack);
            if let Some(v) = const_from_value(&value) {
                state.stack.push(Value::Const(v.bit_not()));
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x15 => {
            let value = pop_value(&mut state.stack);
            if let Some(v) = const_from_value(&value) {
                state.stack.push(Value::Const(if v.is_zero() {
                    U256::from_u64(1)
                } else {
                    U256::ZERO
                }));
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x14 => {
            let a = pop_value(&mut state.stack);
            let b = pop_value(&mut state.stack);
            if let (Some(x), Some(y)) = (const_from_value(&a), const_from_value(&b)) {
                state.stack.push(Value::Const(if x == y {
                    U256::from_u64(1)
                } else {
                    U256::ZERO
                }));
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x0a => {
            let _ = pop_n(&mut state.stack, 2);
            state.stack.push(Value::Unknown);
        }
        0x52 => {
            let offset = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let Some(off) = const_from_value(&offset).and_then(U256::to_u64) {
                let off = off as usize;
                write_mem_word(state, off, value);
            }
        }
        0x53 => {
            let offset = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let (Some(off), Some(v)) = (
                const_from_value(&offset).and_then(U256::to_u64),
                const_from_value(&value),
            ) {
                let off = off as usize;
                if let Some(end) = off.checked_add(1) {
                    invalidate_mem_words(state, off, end);
                    state.mem_bytes.insert(off, v.low_byte());
                }
            }
        }
        0x51 => {
            let offset = pop_value(&mut state.stack);
            if let Some(off) = const_from_value(&offset).and_then(U256::to_u64) {
                let off = off as usize;
                if let Some(word) = state.mem_words.get(&off) {
                    state.stack.push(word.clone());
                } else if let Some(bytes) = read_concrete_mem_bytes(state, off, 32) {
                    state
                        .stack
                        .push(Value::Const(U256::from_be_bytes(bytes.try_into().unwrap())));
                } else {
                    state.stack.push(Value::Unknown);
                }
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x35 => {
            let _ = pop_value(&mut state.stack);
            state.stack.push(Value::Unknown);
        }
        0x39 => {
            let dest = pop_value(&mut state.stack);
            let src = pop_value(&mut state.stack);
            let len = pop_value(&mut state.stack);
            if let (Some(d), Some(s), Some(l)) = (
                const_from_value(&dest).and_then(U256::to_u64),
                const_from_value(&src).and_then(U256::to_u64),
                const_from_value(&len).and_then(U256::to_u64),
            ) {
                let d = d as usize;
                let s = s as usize;
                if let Ok(l) = usize::try_from(l)
                    && l <= MAX_ANALYZED_MEM_OP
                {
                    invalidate_mem_words(state, d, d.saturating_add(l));
                    for i in 0..l {
                        let (Some(dst), Some(src)) = (d.checked_add(i), s.checked_add(i)) else {
                            break;
                        };
                        if let Some(byte) = code.get(src) {
                            state.mem_bytes.insert(dst, *byte);
                        } else {
                            state.mem_bytes.remove(&dst);
                        }
                    }
                }
            }
        }
        0x37 | 0x3e | 0x5e => {
            let dest = pop_value(&mut state.stack);
            let _src = pop_value(&mut state.stack);
            let len = pop_value(&mut state.stack);
            if let (Some(d), Some(l)) = (
                const_from_value(&dest).and_then(U256::to_u64),
                const_from_value(&len).and_then(U256::to_u64),
            ) {
                let d = d as usize;
                if let Ok(l) = usize::try_from(l)
                    && l <= MAX_ANALYZED_MEM_OP
                {
                    invalidate_mem_words(state, d, d.saturating_add(l));
                    for i in 0..l {
                        let Some(dst) = d.checked_add(i) else {
                            break;
                        };
                        state.mem_bytes.remove(&dst);
                    }
                }
            }
        }
        0x20 => {
            let offset = pop_value(&mut state.stack);
            let size = pop_value(&mut state.stack);
            let off = const_from_value(&offset).and_then(U256::to_u64);
            let sz = const_from_value(&size).and_then(U256::to_u64);
            let result = match (off, sz) {
                (Some(off), Some(32)) => {
                    let off = off as usize;
                    let word = state.mem_words.get(&off).cloned();
                    process_keccak32(word, state, off)
                }
                (Some(off), Some(64)) => process_keccak64(state, off as usize),
                (Some(off), Some(sz)) => {
                    let off = off as usize;
                    if let Ok(sz) = usize::try_from(sz)
                        && sz <= MAX_ANALYZED_MEM_OP
                        && let Some(bytes) = read_concrete_mem_bytes(state, off, sz)
                    {
                        Value::Const(U256::from_be_bytes(keccak256(&bytes)))
                    } else {
                        Value::Unknown
                    }
                }
                _ => Value::Unknown,
            };
            state.stack.push(result);
        }
        0x54 => {
            let key = pop_value(&mut state.stack);
            if let Some(target) = resolve_target(&key) {
                builder.record_target(&target, 0, 256, false);
                state.stack.push(Value::Bits(BitValue {
                    target: Some(target),
                    value: None,
                    bit_offset: 0,
                    bit_width: 256,
                    kind: BitKind::Loaded,
                    transient: false,
                }));
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x55 => {
            let key = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let Some(target) = resolve_target(&key) {
                let (offset, width) = match &value {
                    Value::Bits(bits) if bits.kind == BitKind::Write => {
                        (bits.bit_offset, bits.bit_width)
                    }
                    Value::Bits(bits)
                        if bits.target.is_none()
                            && bits.kind == BitKind::Const
                            && !(bits.bit_offset == 0 && bits.bit_width == 256) =>
                    {
                        (bits.bit_offset, bits.bit_width)
                    }
                    Value::Bits(bits)
                        if bits.target.is_some()
                            && (bits.bit_offset > 0 || bits.bit_width < 256) =>
                    {
                        (bits.bit_offset, bits.bit_width)
                    }
                    _ => (0, 256),
                };
                builder.record_target(&target, offset, width, false);
            }
        }
        0x5c => {
            let key = pop_value(&mut state.stack);
            if let Some(target) = resolve_target(&key) {
                builder.record_target(&target, 0, 256, true);
                state.stack.push(Value::Bits(BitValue {
                    target: Some(target),
                    value: None,
                    bit_offset: 0,
                    bit_width: 256,
                    kind: BitKind::Loaded,
                    transient: true,
                }));
            } else {
                state.stack.push(Value::Unknown);
            }
        }
        0x5d => {
            let key = pop_value(&mut state.stack);
            let value = pop_value(&mut state.stack);
            if let Some(target) = resolve_target(&key) {
                let (offset, width) = match &value {
                    Value::Bits(bits) if bits.kind == BitKind::Write => {
                        (bits.bit_offset, bits.bit_width)
                    }
                    _ => (0, 256),
                };
                builder.record_target(&target, offset, width, true);
                let _ = value;
            }
        }
        0x56 | 0x57 => {
            let target = pop_value(&mut state.stack);
            let condition = if op == 0x57 {
                Some(pop_value(&mut state.stack))
            } else {
                None
            };
            let target_pc = const_from_value(&target)
                .and_then(U256::to_u64)
                .and_then(|v| usize::try_from(v).ok());
            if op == 0x56 {
                return Flow::Jump(target_pc);
            }
            let cond = condition
                .as_ref()
                .and_then(const_from_value)
                .map(|v| !v.is_zero());
            return Flow::JumpIf {
                target: target_pc,
                condition: cond,
            };
        }
        0x00 | 0xf3 | 0xfd | 0xfe | 0xff => return Flow::Stop,
        0x30 | 0x33 | 0x34 | 0x36 | 0x38 => {
            // address/caller/callvalue/calldatasize/codesize (dynamic values)
            state.stack.push(Value::Unknown);
        }
        0x31 | 0x3b | 0x3f | 0x40 | 0x41..=0x4a => {
            let _ = pop_n(&mut state.stack, 1);
            state.stack.push(Value::Unknown);
        }
        0x3c => {
            let _ = pop_n(&mut state.stack, 4);
        }
        0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa => {
            let (inputs, outputs) = stack_effect(op).unwrap_or((0, 1));
            let _ = pop_n(&mut state.stack, inputs);
            push_unknowns(&mut state.stack, outputs);
        }
        0xa0..=0xa4 => {
            let n = (op - 0xa0 + 2) as usize;
            let _ = pop_n(&mut state.stack, n);
        }
        _ => {
            if let Some((inputs, outputs)) = stack_effect(op) {
                let _ = pop_n(&mut state.stack, inputs);
                push_unknowns(&mut state.stack, outputs);
            } else {
                return Flow::Stop;
            }
        }
    }
    Flow::Next
}

fn recover_layout_with_limits(raw: &[u8], max_steps: usize) -> Layout {
    let (code, metadata) = strip_cbor_metadata(raw);
    let metadata_stripped = metadata.as_ref().map(|m| m.offset).unwrap_or(raw.len());
    let insns = disassemble(&code);
    let mut pc_to_idx: BTreeMap<usize, usize> = BTreeMap::new();
    let mut valid_jumpdests: BTreeSet<usize> = BTreeSet::new();
    for (idx, insn) in insns.iter().enumerate() {
        pc_to_idx.insert(insn.pc, idx);
        if insn.op == 0x5b {
            valid_jumpdests.insert(insn.pc);
        }
    }

    let mut builder = LayoutBuilder::default();
    let mut selectors: BTreeSet<[u8; 4]> = BTreeSet::new();
    let mut reachable_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut states: BTreeMap<usize, ExecState> = BTreeMap::new();
    let mut visits: BTreeMap<usize, u32> = BTreeMap::new();
    let mut queue: VecDeque<(usize, ExecState)> = VecDeque::new();
    if !insns.is_empty() {
        let start = ExecState::default();
        states.insert(0, start.clone());
        queue.push_back((0, start));
    }

    let mut steps = 0usize;
    while let Some((idx, mut state)) = queue.pop_front() {
        if steps >= max_steps {
            break;
        }
        let Some(insn) = insns.get(idx) else {
            continue;
        };
        let pc = insn.pc;
        let count = visits.entry(idx).or_insert(0);
        *count += 1;
        if *count > 12 {
            continue;
        }
        reachable_pcs.insert(pc);
        steps += 1;

        let flow = execute_step(&mut state, insn, &code, &mut builder, &mut selectors);
        match flow {
            Flow::Next => {
                if let Some(next) = insns.get(idx + 1) {
                    enqueue_or_merge(&insns, &pc_to_idx, next.pc, state, &mut states, &mut queue);
                }
            }
            Flow::Jump(target_pc) => {
                if let Some(target_pc) = target_pc.filter(|target| valid_jumpdests.contains(target))
                {
                    enqueue_or_merge(
                        &insns,
                        &pc_to_idx,
                        target_pc,
                        state,
                        &mut states,
                        &mut queue,
                    );
                }
            }
            Flow::JumpIf { target, condition } => {
                let should_jump = condition != Some(false);
                let should_fallthrough = condition != Some(true);
                if should_jump
                    && let Some(target_pc) =
                        target.filter(|target| valid_jumpdests.contains(target))
                {
                    enqueue_or_merge(
                        &insns,
                        &pc_to_idx,
                        target_pc,
                        state.clone(),
                        &mut states,
                        &mut queue,
                    );
                }
                if should_fallthrough && let Some(next) = insns.get(idx + 1) {
                    enqueue_or_merge(&insns, &pc_to_idx, next.pc, state, &mut states, &mut queue);
                }
            }
            Flow::Stop => {}
        }
    }

    let reachable_instruction_count = reachable_pcs.len();
    let unreachable_instruction_count = insns.len().saturating_sub(reachable_instruction_count);
    builder.finalize(
        selectors,
        metadata_stripped,
        reachable_instruction_count,
        unreachable_instruction_count,
    )
}

fn enqueue_or_merge(
    insns: &[Insn],
    pc_to_idx: &BTreeMap<usize, usize>,
    target_pc: usize,
    state: ExecState,
    states: &mut BTreeMap<usize, ExecState>,
    queue: &mut VecDeque<(usize, ExecState)>,
) {
    let Some(&idx) = pc_to_idx.get(&target_pc) else {
        return;
    };
    if states.get(&idx) == Some(&state) {
        return;
    }
    let merged = if let Some(existing) = states.get(&idx) {
        let joined = join_states(existing, &state);
        if joined == *existing {
            return;
        }
        joined
    } else {
        state
    };
    states.insert(idx, merged.clone());
    queue.push_back((idx, merged));
    let _ = insns;
}

fn recover_layout(raw: &[u8]) -> Layout {
    recover_layout_with_limits(raw, 500_000)
}

// ---------------------------------------------------------------------------
// Diff, findings, verdict and deterministic JSON report
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Verdict {
    SafeUpgrade,
    SafeWithAppends,
    WarningDeprecatedSlots,
    BreakingMigration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
    Warning,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum FindingCode {
    SlotKindCollision,
    SlotInsertionOrReorderingShift,
    PackedBitfieldOverlapOrTypeNarrowing,
    Erc7201NamespaceRootDriftOrRemoval,
}

impl FindingCode {
    fn as_str(self) -> &'static str {
        match self {
            FindingCode::SlotKindCollision => "SlotKindCollision",
            FindingCode::SlotInsertionOrReorderingShift => "SlotInsertionOrReorderingShift",
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing => {
                "PackedBitfieldOverlapOrTypeNarrowing"
            }
            FindingCode::Erc7201NamespaceRootDriftOrRemoval => "Erc7201NamespaceRootDriftOrRemoval",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum DiffKind {
    Preserved,
    Appended,
    Removed,
    KindChanged,
    PackingChanged,
    Shifted,
    NamespaceDrift,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    code: FindingCode,
    code_name: String,
    severity: Severity,
    slot: String,
    detail: String,
    remediation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SlotDiff {
    slot: String,
    change: DiffKind,
    v1_kind: Option<String>,
    v2_kind: Option<String>,
    v1_type: Option<String>,
    v2_type: Option<String>,
    v1_bit_range: Option<String>,
    v2_bit_range: Option<String>,
    remediation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MigrationReport {
    schema_version: u32,
    contract_label: String,
    verdict: Verdict,
    breaking_findings: usize,
    summary: BTreeMap<String, usize>,
    findings: Vec<Finding>,
    diffs: Vec<SlotDiff>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BitInfo {
    offset: u32,
    width: u32,
    ty: ValueType,
}

impl BitInfo {
    fn bit_range(&self) -> String {
        format!("{}:{}", self.offset, self.width)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntryKind {
    Scalar,
    Mapping { depth: u8, order: MappingOrder },
    DynamicArray,
    Proxy(ProxyRole),
}

impl EntryKind {
    fn display(&self) -> String {
        match self {
            EntryKind::Scalar => "scalar".to_string(),
            EntryKind::Mapping { depth, order } => {
                format!("mapping(depth={depth}, order={})", order.as_str())
            }
            EntryKind::DynamicArray => "dynamic_array".to_string(),
            EntryKind::Proxy(role) => format!("proxy({})", role.as_str()),
        }
    }

    fn order_rank(&self) -> u8 {
        match self {
            EntryKind::Scalar => 0,
            EntryKind::Mapping { .. } => 1,
            EntryKind::DynamicArray => 2,
            EntryKind::Proxy(_) => 3,
        }
    }
}

type SlotSignature = (u8, u8, u8, Vec<(u32, u32, ValueType)>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct SlotEntry {
    kind: EntryKind,
    bits: Vec<BitInfo>,
}

impl SlotEntry {
    fn from_fields(fields: &[&RecoveredField]) -> Option<Self> {
        let mut kind: Option<EntryKind> = None;
        let mut bits = Vec::new();
        for field in fields {
            let next_kind = match field.kind {
                FieldKind::Scalar => EntryKind::Scalar,
                FieldKind::Mapping { depth, order } => EntryKind::Mapping { depth, order },
                FieldKind::DynamicArray => EntryKind::DynamicArray,
                FieldKind::Proxy(role) => EntryKind::Proxy(role),
            };
            match next_kind {
                EntryKind::Scalar => {
                    if !matches!(
                        kind,
                        Some(
                            EntryKind::Mapping { .. }
                                | EntryKind::DynamicArray
                                | EntryKind::Proxy(_)
                        )
                    ) {
                        let b = BitInfo {
                            offset: field.bit_offset,
                            width: field.bit_width,
                            ty: field.value_type,
                        };
                        if !bits.contains(&b) {
                            bits.push(b);
                        }
                    }
                }
                other => {
                    if kind.is_none() || other.order_rank() > kind.as_ref().unwrap().order_rank() {
                        kind = Some(other);
                    }
                }
            }
        }
        let kind = kind.unwrap_or(EntryKind::Scalar);
        if matches!(kind, EntryKind::Scalar) {
            bits.sort_by_key(|a| (a.offset, a.width, a.ty));
        } else {
            bits.clear();
        }
        Some(SlotEntry { kind, bits })
    }

    fn signature(&self) -> SlotSignature {
        let (depth, order) = match self.kind {
            EntryKind::Mapping { depth, order } => (depth, order as u8),
            EntryKind::Proxy(role) => (
                0,
                match role {
                    ProxyRole::Implementation => 1,
                    ProxyRole::Admin => 2,
                    ProxyRole::Beacon => 3,
                    ProxyRole::Proxiable => 4,
                },
            ),
            _ => (0, 0),
        };
        (
            self.kind.order_rank(),
            depth,
            order,
            self.bits
                .iter()
                .map(|b| (b.offset, b.width, b.ty))
                .collect(),
        )
    }

    fn primary_type(&self) -> Option<String> {
        match self.kind {
            EntryKind::Scalar => Some(
                self.bits
                    .first()
                    .map(|b| b.ty.display())
                    .unwrap_or_else(|| "unknown".to_string()),
            ),
            EntryKind::Mapping { .. } => Some("mapping".to_string()),
            EntryKind::DynamicArray => Some("dynamic_array".to_string()),
            EntryKind::Proxy(_) => Some("proxy_slot".to_string()),
        }
    }

    fn primary_bit_range(&self) -> Option<String> {
        match self.kind {
            EntryKind::Scalar if !self.bits.is_empty() => {
                if self.bits.len() == 1 {
                    Some(self.bits[0].bit_range())
                } else {
                    Some(
                        self.bits
                            .iter()
                            .map(BitInfo::bit_range)
                            .collect::<Vec<_>>()
                            .join(","),
                    )
                }
            }
            _ => None,
        }
    }
}

fn build_slot_map(layout: &Layout) -> BTreeMap<U256, SlotEntry> {
    let mut grouped: BTreeMap<U256, Vec<&RecoveredField>> = BTreeMap::new();
    for field in &layout.fields {
        if let FieldLocation::Slot(slot) = field.location {
            grouped.entry(slot).or_default().push(field);
        }
    }
    let mut map = BTreeMap::new();
    for (slot, fields) in grouped {
        if let Some(entry) = SlotEntry::from_fields(&fields) {
            map.insert(slot, entry);
        }
    }
    map
}

fn build_namespace_map(layout: &Layout) -> BTreeMap<U256, BTreeMap<U256, SlotEntry>> {
    let mut grouped: BTreeMap<U256, BTreeMap<U256, Vec<&RecoveredField>>> = BTreeMap::new();
    for field in &layout.fields {
        if let FieldLocation::Namespaced { root, offset } = field.location {
            grouped
                .entry(root)
                .or_default()
                .entry(offset)
                .or_default()
                .push(field);
        }
    }
    let mut out = BTreeMap::new();
    for (root, offsets) in grouped {
        let mut slot_map = BTreeMap::new();
        for (offset, fields) in offsets {
            if let Some(entry) = SlotEntry::from_fields(&fields) {
                slot_map.insert(offset, entry);
            }
        }
        out.insert(root, slot_map);
    }
    out
}

fn make_finding(
    code: FindingCode,
    severity: Severity,
    slot: String,
    detail: String,
    remediation: String,
) -> Finding {
    Finding {
        code,
        code_name: code.as_str().to_string(),
        severity,
        slot,
        detail,
        remediation,
    }
}

fn make_diff(
    slot: String,
    change: DiffKind,
    v1: Option<&SlotEntry>,
    v2: Option<&SlotEntry>,
    remediation: String,
) -> SlotDiff {
    SlotDiff {
        slot,
        change,
        v1_kind: v1.map(|e| e.kind.display()),
        v2_kind: v2.map(|e| e.kind.display()),
        v1_type: v1.and_then(SlotEntry::primary_type),
        v2_type: v2.and_then(SlotEntry::primary_type),
        v1_bit_range: v1.and_then(SlotEntry::primary_bit_range),
        v2_bit_range: v2.and_then(SlotEntry::primary_bit_range),
        remediation,
    }
}

fn bits_overlap(a: &BitInfo, b: &BitInfo) -> bool {
    let a_end = a.offset + a.width;
    let b_end = b.offset + b.width;
    a.offset < b_end && b.offset < a_end
}

fn analyze_scalar_packing(
    slot_label: &str,
    v1_entry: &SlotEntry,
    v2_entry: &SlotEntry,
    diffs: &mut Vec<SlotDiff>,
    findings: &mut Vec<Finding>,
) {
    let mut matched_v2 = BTreeSet::new();
    let mut changed = false;
    for b1 in &v1_entry.bits {
        let same_pos = v2_entry
            .bits
            .iter()
            .enumerate()
            .find(|(_, b2)| b2.offset == b1.offset && b2.width == b1.width && b2.ty == b1.ty);
        if let Some((idx, _)) = same_pos {
            matched_v2.insert(idx);
            continue;
        }
        let same_offset = v2_entry
            .bits
            .iter()
            .enumerate()
            .find(|(_, b2)| b2.offset == b1.offset);
        if let Some((idx, b2)) = same_offset {
            matched_v2.insert(idx);
            changed = true;
            let (detail, remediation) = if b2.width < b1.width {
                (
                    format!(
                        "bitfield at {} narrowed from {} bits to {} bits",
                        slot_label, b1.width, b2.width
                    ),
                    "keep the original bit width and append new fields in unused higher bits or a new slot".to_string(),
                )
            } else if b2.width > b1.width {
                (
                    format!(
                        "bitfield at {} widened/changed type from {} bits to {} bits",
                        slot_label, b1.width, b2.width
                    ),
                    "do not repurpose an existing packed field; add a new slot instead".to_string(),
                )
            } else {
                (
                    format!(
                        "bitfield at {} changed type from {} to {}",
                        slot_label,
                        b1.ty.display(),
                        b2.ty.display()
                    ),
                    "preserve the original field type or use a new slot".to_string(),
                )
            };
            findings.push(make_finding(
                FindingCode::PackedBitfieldOverlapOrTypeNarrowing,
                Severity::High,
                slot_label.to_string(),
                detail,
                remediation.clone(),
            ));
            diffs.push(make_diff(
                format!("{slot_label} [bit {}:{}]", b1.offset, b1.width),
                DiffKind::PackingChanged,
                Some(v1_entry),
                Some(v2_entry),
                remediation,
            ));
        } else {
            let overlapping = v2_entry.bits.iter().any(|b2| bits_overlap(b1, b2));
            changed = true;
            if overlapping {
                findings.push(make_finding(
                    FindingCode::PackedBitfieldOverlapOrTypeNarrowing,
                    Severity::High,
                    slot_label.to_string(),
                    format!(
                        "packed bitfield at {} shifted/replaced; occupied bits {}:{} overlap a new field",
                        slot_label, b1.offset, b1.width
                    ),
                    "preserve existing bit offsets and widths; packing a new value into occupied bits breaks storage".to_string(),
                ));
            } else {
                findings.push(make_finding(
                    FindingCode::PackedBitfieldOverlapOrTypeNarrowing,
                    Severity::High,
                    slot_label.to_string(),
                    format!(
                        "packed bitfield at {} shifted or removed (was bits {}:{})",
                        slot_label, b1.offset, b1.width
                    ),
                    "keep existing packed field bit offsets stable across upgrades".to_string(),
                ));
            }
            diffs.push(make_diff(
                format!("{slot_label} [bit {}:{}]", b1.offset, b1.width),
                DiffKind::PackingChanged,
                Some(v1_entry),
                Some(v2_entry),
                "preserve existing packed bit offsets and widths".to_string(),
            ));
        }
    }
    for (idx, b2) in v2_entry.bits.iter().enumerate() {
        if matched_v2.contains(&idx) {
            continue;
        }
        let overlap = v1_entry.bits.iter().find(|b1| bits_overlap(b1, b2));
        if let Some(b1) = overlap {
            changed = true;
            findings.push(make_finding(
                FindingCode::PackedBitfieldOverlapOrTypeNarrowing,
                Severity::High,
                slot_label.to_string(),
                format!(
                    "new packed field bits {}:{} at {} overlaps occupied V1 bits {}:{}",
                    b2.offset, b2.width, slot_label, b1.offset, b1.width
                ),
                "place new packed fields only in unused high bits or a fresh slot".to_string(),
            ));
            diffs.push(make_diff(
                format!("{slot_label} [bit {}:{}]", b2.offset, b2.width),
                DiffKind::PackingChanged,
                Some(v1_entry),
                Some(v2_entry),
                "do not overlap previously occupied bits".to_string(),
            ));
        } else {
            diffs.push(make_diff(
                format!("{slot_label} [bit {}:{}]", b2.offset, b2.width),
                DiffKind::Appended,
                Some(v1_entry),
                Some(v2_entry),
                "new packed field occupies previously unused bits; safe append".to_string(),
            ));
        }
    }
    if !changed
        && matched_v2.len() == v1_entry.bits.len()
        && v2_entry.bits.len() == v1_entry.bits.len()
    {
        diffs.push(make_diff(
            slot_label.to_string(),
            DiffKind::Preserved,
            Some(v1_entry),
            Some(v2_entry),
            "storage slot unchanged".to_string(),
        ));
    }
}

fn compare_slot_same_position(
    slot_label: &str,
    v1_entry: &SlotEntry,
    v2_entry: &SlotEntry,
    diffs: &mut Vec<SlotDiff>,
    findings: &mut Vec<Finding>,
) {
    let same_kind_disc =
        std::mem::discriminant(&v1_entry.kind) == std::mem::discriminant(&v2_entry.kind);
    if !same_kind_disc {
        let collision = matches!(v1_entry.kind, EntryKind::Scalar)
            && matches!(
                v2_entry.kind,
                EntryKind::Mapping { .. } | EntryKind::DynamicArray
            )
            || matches!(v2_entry.kind, EntryKind::Scalar)
                && matches!(
                    v1_entry.kind,
                    EntryKind::Mapping { .. } | EntryKind::DynamicArray
                )
            || matches!(v1_entry.kind, EntryKind::Proxy(_))
            || matches!(v2_entry.kind, EntryKind::Proxy(_))
            || matches!(
                (&v1_entry.kind, &v2_entry.kind),
                (EntryKind::Mapping { .. }, EntryKind::DynamicArray)
                    | (EntryKind::DynamicArray, EntryKind::Mapping { .. })
            );
        if collision {
            findings.push(make_finding(
                FindingCode::SlotKindCollision,
                Severity::Critical,
                slot_label.to_string(),
                format!(
                    "slot {} reused with incompatible kind: {} -> {}",
                    slot_label,
                    v1_entry.kind.display(),
                    v2_entry.kind.display()
                ),
                "never reuse a scalar slot as a mapping/array base (or vice versa); preserve proxy slots and allocate fresh slots".to_string(),
            ));
            diffs.push(make_diff(
                slot_label.to_string(),
                DiffKind::KindChanged,
                Some(v1_entry),
                Some(v2_entry),
                "allocate a new slot for the new kind and keep the old slot intact".to_string(),
            ));
        } else {
            findings.push(make_finding(
                FindingCode::SlotInsertionOrReorderingShift,
                Severity::Critical,
                slot_label.to_string(),
                format!(
                    "slot {} semantic kind/role changed: {} -> {}",
                    slot_label,
                    v1_entry.kind.display(),
                    v2_entry.kind.display()
                ),
                "preserve mapping order/depth and slot semantics across upgrades".to_string(),
            ));
            diffs.push(make_diff(
                slot_label.to_string(),
                DiffKind::Shifted,
                Some(v1_entry),
                Some(v2_entry),
                "do not swap or reorder variable types/roles".to_string(),
            ));
        }
        return;
    }
    match (&v1_entry.kind, &v2_entry.kind) {
        (EntryKind::Scalar, EntryKind::Scalar) => {
            if v1_entry.bits == v2_entry.bits {
                diffs.push(make_diff(
                    slot_label.to_string(),
                    DiffKind::Preserved,
                    Some(v1_entry),
                    Some(v2_entry),
                    "storage slot unchanged".to_string(),
                ));
            } else {
                analyze_scalar_packing(slot_label, v1_entry, v2_entry, diffs, findings);
            }
        }
        (
            EntryKind::Mapping {
                depth: d1,
                order: o1,
            },
            EntryKind::Mapping {
                depth: d2,
                order: o2,
            },
        ) => {
            if d1 == d2 && o1 == o2 {
                diffs.push(make_diff(
                    slot_label.to_string(),
                    DiffKind::Preserved,
                    Some(v1_entry),
                    Some(v2_entry),
                    "mapping base and encoding unchanged".to_string(),
                ));
            } else {
                findings.push(make_finding(
                    FindingCode::SlotInsertionOrReorderingShift,
                    Severity::Critical,
                    slot_label.to_string(),
                    format!(
                        "mapping encoding at {} changed: depth/order {} -> {}",
                        slot_label,
                        v1_entry.kind.display(),
                        v2_entry.kind.display()
                    ),
                    "keep the same mapping key/base encoding order across upgrades".to_string(),
                ));
                diffs.push(make_diff(
                    slot_label.to_string(),
                    DiffKind::Shifted,
                    Some(v1_entry),
                    Some(v2_entry),
                    "do not change mapping encoding without a migration".to_string(),
                ));
            }
        }
        (EntryKind::Proxy(p1), EntryKind::Proxy(p2)) => {
            if p1 == p2 {
                diffs.push(make_diff(
                    slot_label.to_string(),
                    DiffKind::Preserved,
                    Some(v1_entry),
                    Some(v2_entry),
                    "proxy slot unchanged".to_string(),
                ));
            } else {
                findings.push(make_finding(
                    FindingCode::SlotKindCollision,
                    Severity::Critical,
                    slot_label.to_string(),
                    format!(
                        "proxy slot {} role changed: {} -> {}",
                        slot_label,
                        p1.as_str(),
                        p2.as_str()
                    ),
                    "do not repurpose EIP-1967/EIP-1822 slots".to_string(),
                ));
                diffs.push(make_diff(
                    slot_label.to_string(),
                    DiffKind::KindChanged,
                    Some(v1_entry),
                    Some(v2_entry),
                    "keep proxy role slots immutable".to_string(),
                ));
            }
        }
        (EntryKind::DynamicArray, EntryKind::DynamicArray) => {
            diffs.push(make_diff(
                slot_label.to_string(),
                DiffKind::Preserved,
                Some(v1_entry),
                Some(v2_entry),
                "dynamic array base unchanged".to_string(),
            ));
        }
        _ => {}
    }
}

fn verify_layouts_internal(v1: &Layout, v2: &Layout, contract_label: &str) -> MigrationReport {
    let mut diffs: Vec<SlotDiff> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let s1 = build_slot_map(v1);
    let s2 = build_slot_map(v2);
    let ns1 = build_namespace_map(v1);
    let ns2 = build_namespace_map(v2);

    let max_v1_slot = s1.keys().next_back().copied().unwrap_or(U256::ZERO);

    // Numeric collision sanity check between proxy/namespace slots and plain slots in V2.
    let mut numeric_plain: BTreeMap<U256, String> = BTreeMap::new();
    for (slot, entry) in &s2 {
        if !matches!(entry.kind, EntryKind::Proxy(_)) {
            numeric_plain.insert(*slot, entry.kind.display());
        }
    }
    for (root, offsets) in &ns2 {
        for offset in offsets.keys() {
            let numeric = root.wrapping_add(*offset);
            if let Some(other_kind) = numeric_plain.get(&numeric) {
                let label = FieldLocation::Namespaced {
                    root: *root,
                    offset: *offset,
                }
                .display();
                findings.push(make_finding(
                    FindingCode::SlotKindCollision,
                    Severity::Critical,
                    label.clone(),
                    format!(
                        "ERC-7201 namespace slot {} collides with sequential slot kind {}",
                        numeric.to_hex(),
                        other_kind
                    ),
                    "namespace fields must not overlap sequential slots".to_string(),
                ));
                diffs.push(make_diff(
                    label,
                    DiffKind::KindChanged,
                    None,
                    None,
                    "keep namespace roots disjoint from sequential slots".to_string(),
                ));
            }
        }
    }

    // 1) exact same-slot preservation.
    let mut exact_handled_v1: BTreeSet<U256> = BTreeSet::new();
    let mut exact_handled_v2: BTreeSet<U256> = BTreeSet::new();
    for (slot, e1) in &s1 {
        if let Some(e2) = s2.get(slot)
            && e1 == e2
        {
            diffs.push(make_diff(
                FieldLocation::Slot(*slot).display(),
                DiffKind::Preserved,
                Some(e1),
                Some(e2),
                "storage slot unchanged".to_string(),
            ));
            exact_handled_v1.insert(*slot);
            exact_handled_v2.insert(*slot);
        }
    }

    // 2) match remaining V1 entries to V2 entries by signature at different slots (shift/reorder).
    let mut sig_to_v2: BTreeMap<SlotSignature, Vec<U256>> = BTreeMap::new();
    for (slot, entry) in &s2 {
        if exact_handled_v2.contains(slot) {
            continue;
        }
        sig_to_v2.entry(entry.signature()).or_default().push(*slot);
    }
    let unpaired_v2_count = s2
        .keys()
        .filter(|slot| !exact_handled_v2.contains(slot))
        .count() as u64;
    let moved_target_bound = max_v1_slot.wrapping_add(U256::from_u64(unpaired_v2_count + 1));
    let mut moved_v1: BTreeMap<U256, U256> = BTreeMap::new();
    let mut moved_v2: BTreeSet<U256> = BTreeSet::new();
    for (slot, entry) in &s1 {
        if exact_handled_v1.contains(slot) {
            continue;
        }
        let sig = entry.signature();
        if let Some(candidates) = sig_to_v2.get_mut(&sig)
            && let Some(pos) = candidates
                .iter()
                .position(|target| target != slot && *target <= moved_target_bound)
        {
            let target = candidates.remove(pos);
            moved_v1.insert(*slot, target);
            moved_v2.insert(target);
            let label = format!(
                "{} -> {}",
                FieldLocation::Slot(*slot).display(),
                FieldLocation::Slot(target).display()
            );
            findings.push(make_finding(
                FindingCode::SlotInsertionOrReorderingShift,
                Severity::Critical,
                label.clone(),
                format!(
                    "V1 field signature at slot {} moved to V2 slot {} (insertion/reordering shift)",
                    slot.to_hex(),
                    target.to_hex()
                ),
                "append new variables after the highest occupied V1 slot; never insert before existing variables".to_string(),
            ));
            diffs.push(make_diff(
                label,
                DiffKind::Shifted,
                Some(entry),
                s2.get(&target),
                "preserve original slot indices; append only after V1 max slot".to_string(),
            ));
        }
    }

    // 3) changed-kind / packing checks for remaining unhandled fields on either side.
    let mut remaining_slots: BTreeSet<U256> = BTreeSet::new();
    for slot in s1.keys() {
        if !exact_handled_v1.contains(slot) && !moved_v1.contains_key(slot) {
            remaining_slots.insert(*slot);
        }
    }
    for slot in s2.keys() {
        if !exact_handled_v2.contains(slot) && !moved_v2.contains(slot) {
            remaining_slots.insert(*slot);
        }
    }
    for slot in &remaining_slots {
        let label = FieldLocation::Slot(*slot).display();
        let v1_unhandled = s1
            .get(slot)
            .filter(|_| !exact_handled_v1.contains(slot) && !moved_v1.contains_key(slot));
        let v2_unhandled = s2
            .get(slot)
            .filter(|_| !exact_handled_v2.contains(slot) && !moved_v2.contains(slot));
        match (v1_unhandled, v2_unhandled) {
            (Some(e1), Some(e2)) => {
                compare_slot_same_position(&label, e1, e2, &mut diffs, &mut findings);
            }
            (Some(e1), None) => {
                diffs.push(make_diff(
                    label.clone(),
                    DiffKind::Removed,
                    Some(e1),
                    None,
                    "slot deprecated/unused in V2; do not reuse it for incompatible data"
                        .to_string(),
                ));
            }
            (None, Some(e2)) => {
                let insertion = !moved_v1.is_empty() && *slot <= max_v1_slot;
                let change = if insertion {
                    DiffKind::Shifted
                } else {
                    DiffKind::Appended
                };
                let remediation = if insertion {
                    "inserted before an existing V1 slot; reorder to append after V1's highest slot"
                        .to_string()
                } else {
                    "new slot appended after V1's highest occupied slot".to_string()
                };
                if insertion {
                    findings.push(make_finding(
                        FindingCode::SlotInsertionOrReorderingShift,
                        Severity::Critical,
                        label.clone(),
                        format!(
                            "V2 inserts a new field at slot {} before/between existing V1 slots",
                            slot.to_hex()
                        ),
                        remediation.clone(),
                    ));
                }
                diffs.push(make_diff(label, change, None, Some(e2), remediation));
            }
            (None, None) => {}
        }
    }

    // 4) ERC-7201 namespaces.
    for (root, offsets1) in &ns1 {
        let root_label = format!("namespace root {}", root.to_hex());
        match ns2.get(root) {
            None => {
                let id1 = v1.namespaces.get(root).copied().flatten();
                let id_mismatch = id1.and_then(|id| {
                    v2.namespaces
                        .iter()
                        .find(|(r, id2)| **r != *root && **id2 == Some(id))
                        .map(|(r, _)| *r)
                });
                let detail = if let Some(new_root) = id_mismatch {
                    format!(
                        "ERC-7201 namespace root {} mutated to {} for the same namespace id hash",
                        root.to_hex(),
                        new_root.to_hex()
                    )
                } else {
                    format!(
                        "ERC-7201 namespace root {} dropped/removed in V2",
                        root.to_hex()
                    )
                };
                findings.push(make_finding(
                    FindingCode::Erc7201NamespaceRootDriftOrRemoval,
                    Severity::High,
                    root_label.clone(),
                    detail,
                    "keep the exact ERC-7201 root formula/id stable and append new fields at fresh offsets".to_string(),
                ));
                diffs.push(make_diff(
                    root_label,
                    DiffKind::NamespaceDrift,
                    None,
                    None,
                    "preserve existing ERC-7201 namespace roots".to_string(),
                ));
            }
            Some(offsets2) => {
                let all_offsets: BTreeSet<U256> =
                    offsets1.keys().chain(offsets2.keys()).copied().collect();
                for offset in &all_offsets {
                    let label = FieldLocation::Namespaced {
                        root: *root,
                        offset: *offset,
                    }
                    .display();
                    match (offsets1.get(offset), offsets2.get(offset)) {
                        (Some(e1), Some(e2)) => {
                            if e1.kind.signature_compatible(&e2.kind) {
                                if matches!(e1.kind, EntryKind::Scalar) && e1.bits != e2.bits {
                                    analyze_scalar_packing(
                                        &label,
                                        e1,
                                        e2,
                                        &mut diffs,
                                        &mut findings,
                                    );
                                } else {
                                    diffs.push(make_diff(
                                        label,
                                        DiffKind::Preserved,
                                        Some(e1),
                                        Some(e2),
                                        "namespace field unchanged".to_string(),
                                    ));
                                }
                            } else {
                                findings.push(make_finding(
                                    FindingCode::Erc7201NamespaceRootDriftOrRemoval,
                                    Severity::High,
                                    label.clone(),
                                    format!(
                                        "ERC-7201 occupied offset {} reused incompatibly: {} -> {}",
                                        offset.to_hex(),
                                        e1.kind.display(),
                                        e2.kind.display()
                                    ),
                                    "never repurpose an occupied namespace offset; append at fresh offsets".to_string(),
                                ));
                                diffs.push(make_diff(
                                    label,
                                    DiffKind::NamespaceDrift,
                                    Some(e1),
                                    Some(e2),
                                    "use a fresh offset in the same namespace or a new disjoint namespace".to_string(),
                                ));
                            }
                        }
                        (Some(e1), None) => {
                            diffs.push(make_diff(
                                label,
                                DiffKind::Removed,
                                Some(e1),
                                None,
                                "namespace field no longer used; keep offset reserved".to_string(),
                            ));
                        }
                        (None, Some(e2)) => {
                            diffs.push(make_diff(
                                label,
                                DiffKind::Appended,
                                None,
                                Some(e2),
                                "new namespace field appended at a fresh offset".to_string(),
                            ));
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    }
    for (root, offsets2) in &ns2 {
        if ns1.contains_key(root) {
            continue;
        }
        diffs.push(make_diff(
            format!("namespace root {}", root.to_hex()),
            DiffKind::Appended,
            None,
            None,
            "new disjoint ERC-7201 namespace; existing namespaces untouched".to_string(),
        ));
        for offset in offsets2.keys() {
            diffs.push(make_diff(
                FieldLocation::Namespaced {
                    root: *root,
                    offset: *offset,
                }
                .display(),
                DiffKind::Appended,
                None,
                None,
                "new disjoint namespace field".to_string(),
            ));
        }
    }

    // 5) transient storage is tracked separately and never collides with persistent storage.
    let t1: BTreeSet<(FieldLocation, u32, u32, ValueType)> = v1
        .transient
        .iter()
        .map(|f| (f.location.clone(), f.bit_offset, f.bit_width, f.value_type))
        .collect();
    let t2: BTreeSet<(FieldLocation, u32, u32, ValueType)> = v2
        .transient
        .iter()
        .map(|f| (f.location.clone(), f.bit_offset, f.bit_width, f.value_type))
        .collect();
    for field in &v2.transient {
        let key = (
            field.location.clone(),
            field.bit_offset,
            field.bit_width,
            field.value_type,
        );
        if !t1.contains(&key) {
            diffs.push(make_diff(
                format!("transient {}", field.location.display()),
                DiffKind::Appended,
                None,
                None,
                "EIP-1153 transient storage is isolated from persistent slots".to_string(),
            ));
        }
    }
    for field in &v1.transient {
        let key = (
            field.location.clone(),
            field.bit_offset,
            field.bit_width,
            field.value_type,
        );
        if !t2.contains(&key) {
            diffs.push(make_diff(
                format!("transient {}", field.location.display()),
                DiffKind::Preserved,
                None,
                None,
                "transient storage change does not alter persistent storage layout".to_string(),
            ));
        }
    }

    // Deduplicate/sort deterministically.
    findings.sort_by(|a, b| {
        (a.code, a.severity, &a.slot, &a.detail).cmp(&(b.code, b.severity, &b.slot, &b.detail))
    });
    findings.dedup();
    diffs.sort_by(|a, b| {
        (
            &a.slot,
            a.change,
            &a.v1_kind,
            &a.v2_kind,
            &a.v1_bit_range,
            &a.v2_bit_range,
        )
            .cmp(&(
                &b.slot,
                b.change,
                &b.v1_kind,
                &b.v2_kind,
                &b.v1_bit_range,
                &b.v2_bit_range,
            ))
    });
    diffs.dedup();

    let breaking_findings = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
        .count();
    let any_removed = diffs.iter().any(|d| d.change == DiffKind::Removed);
    let any_appended = diffs.iter().any(|d| d.change == DiffKind::Appended);
    let verdict = if breaking_findings > 0 {
        Verdict::BreakingMigration
    } else if any_removed {
        Verdict::WarningDeprecatedSlots
    } else if any_appended {
        Verdict::SafeWithAppends
    } else {
        Verdict::SafeUpgrade
    };

    let mut summary = BTreeMap::new();
    summary.insert("v1_fields".to_string(), v1.fields.len());
    summary.insert("v2_fields".to_string(), v2.fields.len());
    summary.insert(
        "preserved".to_string(),
        diffs
            .iter()
            .filter(|d| d.change == DiffKind::Preserved)
            .count(),
    );
    summary.insert(
        "appended".to_string(),
        diffs
            .iter()
            .filter(|d| d.change == DiffKind::Appended)
            .count(),
    );
    summary.insert(
        "removed".to_string(),
        diffs
            .iter()
            .filter(|d| d.change == DiffKind::Removed)
            .count(),
    );
    summary.insert("breaking_findings".to_string(), breaking_findings);
    summary.insert("transient_v1".to_string(), v1.transient.len());
    summary.insert("transient_v2".to_string(), v2.transient.len());

    MigrationReport {
        schema_version: 1,
        contract_label: contract_label.to_string(),
        verdict,
        breaking_findings,
        summary,
        findings,
        diffs,
    }
}

trait KindCompat {
    fn signature_compatible(&self, other: &EntryKind) -> bool;
}

impl KindCompat for EntryKind {
    fn signature_compatible(&self, other: &EntryKind) -> bool {
        match (self, other) {
            (EntryKind::Scalar, EntryKind::Scalar) => true,
            (
                EntryKind::Mapping {
                    depth: d1,
                    order: o1,
                },
                EntryKind::Mapping {
                    depth: d2,
                    order: o2,
                },
            ) => d1 == d2 && o1 == o2,
            (EntryKind::DynamicArray, EntryKind::DynamicArray) => true,
            (EntryKind::Proxy(a), EntryKind::Proxy(b)) => a == b,
            _ => false,
        }
    }
}

fn verify_upgrade_labeled(v1_raw: &[u8], v2_raw: &[u8], label: &str) -> MigrationReport {
    let v1 = recover_layout(v1_raw);
    let v2 = recover_layout(v2_raw);
    verify_layouts_internal(&v1, &v2, label)
}

fn verify_upgrade(v1_raw: &[u8], v2_raw: &[u8]) -> MigrationReport {
    verify_upgrade_labeled(v1_raw, v2_raw, "")
}

fn report_json(report: &MigrationReport) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

// ---------------------------------------------------------------------------
// Test assembler helpers and offline regression suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(part);
        }
        out
    }

    fn push_u64(v: u64) -> Vec<u8> {
        if v == 0 {
            return vec![0x5f];
        }
        let bytes = v.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        let slice = &bytes[first..];
        let mut out = vec![0x5f + slice.len() as u8];
        out.extend_from_slice(slice);
        out
    }

    fn push_u256(value: U256) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        if let Some(first) = bytes.iter().position(|&b| b != 0) {
            let slice = &bytes[first..];
            let mut out = vec![0x5f + slice.len() as u8];
            out.extend_from_slice(slice);
            out
        } else {
            vec![0x5f]
        }
    }

    fn push4(sel: [u8; 4]) -> Vec<u8> {
        let mut out = vec![0x63];
        out.extend_from_slice(&sel);
        out
    }

    fn low_mask(width: u32) -> U256 {
        if width >= 256 {
            U256::ZERO.bit_not()
        } else if width == 0 {
            U256::ZERO
        } else {
            U256::from_u64(1)
                .shift_left(width)
                .wrapping_sub(U256::from_u64(1))
        }
    }

    fn slot_read(slot: u64) -> Vec<u8> {
        cat(&[push_u64(slot), vec![0x54, 0x50]])
    }

    fn slot_read_u256(slot: U256) -> Vec<u8> {
        cat(&[push_u256(slot), vec![0x54, 0x50]])
    }

    fn slot_write(slot: u64) -> Vec<u8> {
        cat(&[vec![0x5f], push_u64(slot), vec![0x55]])
    }

    fn packed_read(slot: u64, offset: u32, width: u32) -> Vec<u8> {
        let mut out = cat(&[push_u64(slot), vec![0x54]]);
        if offset > 0 {
            out.extend(cat(&[push_u64(offset as u64), vec![0x1c]]));
        }
        out.extend(cat(&[push_u256(low_mask(width)), vec![0x16, 0x50]]));
        out
    }

    fn packed_write(slot: u64, offset: u32, width: u32) -> Vec<u8> {
        let mask = low_mask(width);
        let clear = mask.shift_left(offset).bit_not();
        let mut out = cat(&[
            push_u64(4),
            vec![0x35], // calldataload -> unknown symbolic field value
            push_u256(mask),
            vec![0x16], // AND mask -> bit width
        ]);
        if offset > 0 {
            out.extend(cat(&[push_u64(offset as u64), vec![0x1b]])); // SHL offset
        }
        out.extend(cat(&[
            push_u64(slot),
            vec![0x54],
            push_u256(clear),
            vec![0x16], // clear old bits
            vec![0x17], // OR new bits
            push_u64(slot),
            vec![0x55],
        ]));
        out
    }

    fn mstore_expr(offset: u64, value_expr: Vec<u8>) -> Vec<u8> {
        cat(&[value_expr, push_u64(offset), vec![0x52]])
    }

    fn keccak_mem(offset: u64, size: u64) -> Vec<u8> {
        cat(&[push_u64(size), push_u64(offset), vec![0x20]])
    }

    fn mapping_read(base: u64, key_expr: Vec<u8>, vyper: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if vyper {
            out.extend(mstore_expr(0, push_u64(base)));
            out.extend(mstore_expr(0x20, key_expr));
        } else {
            out.extend(mstore_expr(0, key_expr));
            out.extend(mstore_expr(0x20, push_u64(base)));
        }
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn mapping_write(base: u64, key_expr: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(mstore_expr(0, key_expr));
        out.extend(mstore_expr(0x20, push_u64(base)));
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x5f, 0x90, 0x55]); // PUSH0, SWAP1, SSTORE(key, 0)
        out
    }

    fn mapping2d_read(base: u64, key1: Vec<u8>, key2: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(mstore_expr(0, key1));
        out.extend(mstore_expr(0x20, push_u64(base)));
        out.extend(keccak_mem(0, 0x40));
        out.extend(cat(&[push_u64(0x20), vec![0x52]])); // store h1 at 0x20
        out.extend(mstore_expr(0, key2));
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn dynamic_array_element_read(base: u64, index_expr: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(slot_read(base)); // array length read
        out.extend(mstore_expr(0, push_u64(base)));
        out.extend(keccak_mem(0, 0x20));
        out.extend(index_expr);
        out.push(0x01); // ADD index -> array element slot
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn erc7201_base_on_stack(namespace_id: &str, offset: u64) -> Vec<u8> {
        let preimage = keccak_u256(namespace_id.as_bytes()).wrapping_sub(U256::from_u64(1));
        let mut out = Vec::new();
        out.extend(mstore_expr(0, push_u256(preimage)));
        out.extend(keccak_mem(0, 0x20));
        out.extend(cat(&[
            push_u256(U256::from_u64(0xff).bit_not()),
            vec![0x16],
        ]));
        if offset > 0 {
            out.extend(cat(&[push_u64(offset), vec![0x01]]));
        }
        out
    }

    fn erc7201_read(namespace_id: &str, offset: u64) -> Vec<u8> {
        let mut out = erc7201_base_on_stack(namespace_id, offset);
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn erc7201_mapping_read(namespace_id: &str, offset: u64, key_expr: Vec<u8>) -> Vec<u8> {
        let mut out = erc7201_base_on_stack(namespace_id, offset);
        out.extend(cat(&[push_u64(0x20), vec![0x52]])); // mstore(0x20, namespace base)
        out.extend(mstore_expr(0, key_expr));
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn direct_namespace_read(root: U256, offset: u64) -> Vec<u8> {
        cat(&[push_u256(root), push_u64(offset), vec![0x01, 0x54, 0x50]])
    }

    fn direct_push32_read(slot: U256) -> Vec<u8> {
        cat(&[push_u256(slot), vec![0x54, 0x50]])
    }

    fn direct_namespace_mapping_read(root: U256, offset: u64, key_expr: Vec<u8>) -> Vec<u8> {
        let base = root.wrapping_add(U256::from_u64(offset));
        let mut out = Vec::new();
        out.extend(mstore_expr(0, key_expr));
        out.extend(mstore_expr(0x20, push_u256(base)));
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn mapping2d_read_vyper(base: u64, key1: Vec<u8>, key2: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(mstore_expr(0, push_u64(base)));
        out.extend(mstore_expr(0x20, key1));
        out.extend(keccak_mem(0, 0x40));
        out.extend(cat(&[push_u64(0), vec![0x52]])); // mstore(0, h1)
        out.extend(mstore_expr(0x20, key2));
        out.extend(keccak_mem(0, 0x40));
        out.extend(vec![0x54, 0x50]);
        out
    }

    fn solidity_cbor_metadata(fake_tail: &[u8]) -> Vec<u8> {
        let mut digest = [0u8; 34];
        digest[0] = 0x12;
        digest[1] = 0x20;
        let copy = fake_tail.len().min(32);
        digest[2..2 + copy].copy_from_slice(&fake_tail[..copy]);
        let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 34];
        cbor.extend_from_slice(&digest);
        let len = cbor.len() as u16;
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    fn slot_fields(layout: &Layout, slot: U256) -> Vec<&RecoveredField> {
        layout
            .fields
            .iter()
            .filter(|f| f.location == FieldLocation::Slot(slot))
            .collect()
    }

    fn has_finding(report: &MigrationReport, code: FindingCode) -> bool {
        report.findings.iter().any(|f| f.code == code)
    }

    fn assert_clean(report: &MigrationReport) {
        assert_eq!(
            report.breaking_findings, 0,
            "unexpected breaking findings: {:?}",
            report.findings
        );
        assert!(
            report.findings.is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert!(matches!(
            report.verdict,
            Verdict::SafeUpgrade | Verdict::SafeWithAppends
        ));
    }

    // --- Keccak-256 and canonical constants ---------------------------------

    #[test]
    fn keccak_vectors_match_standard_keccak256() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            keccak_u256(b""),
            U256::from_hex("0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        );
        assert_eq!(keccak256(b"abc").len(), 32);
    }

    #[test]
    fn eip1967_and_eip1822_slots_match_canonical_values() {
        let table = proxy_slot_table();
        assert_eq!(
            table.implementation,
            U256::from_hex("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
        );
        assert_eq!(
            table.admin,
            U256::from_hex("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
        );
        assert_eq!(
            table.beacon,
            U256::from_hex("0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50")
        );
        assert_eq!(
            table.proxiable,
            U256::from_hex("0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7")
        );
        // Independently re-derive every slot from the preimage strings.
        assert_eq!(
            table.implementation,
            eip1967_slot("eip1967.proxy.implementation")
        );
        assert_eq!(table.admin, eip1967_slot("eip1967.proxy.admin"));
        assert_eq!(table.beacon, eip1967_slot("eip1967.proxy.beacon"));
        assert_eq!(table.proxiable, keccak_u256(b"PROXIABLE"));
        assert_eq!(
            proxy_role_for_slot(table.implementation),
            Some(ProxyRole::Implementation)
        );
        assert_eq!(proxy_role_for_slot(table.admin), Some(ProxyRole::Admin));
        assert_eq!(proxy_role_for_slot(table.beacon), Some(ProxyRole::Beacon));
        assert_eq!(
            proxy_role_for_slot(table.proxiable),
            Some(ProxyRole::Proxiable)
        );
        assert_eq!(proxy_role_for_slot(U256::from_u64(7)), None);
    }

    #[test]
    fn erc7201_roots_match_keccak_formula() {
        let root = erc7201_root("example.main");
        assert_eq!(
            root,
            U256::from_hex("0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500")
        );
        assert_eq!(root.low_byte(), 0);
        assert_eq!(
            erc7201_root("evm-atlas.storage.v1"),
            U256::from_hex("0x977396de53816dba5c63b310b3520f24919811d915f2e0a64c04e8ccc4393300")
        );
        assert_eq!(
            erc7201_root("evm-atlas.storage.v2"),
            U256::from_hex("0x0eb0336c8eda1a7eb4f0bcf09a6806e72ba28e536e8cc2ec5f411323caa87700")
        );
        assert_eq!(
            erc7201_root("openzeppelin.storage.accesscontrol"),
            U256::from_hex("0x92f20c0d74ce0f38236648d26654a79b080cbf4dd36eb5de373fefe0e958c600")
        );
        // Verify the preimage/mask formula directly.
        let id_hash = keccak_u256(b"evm-atlas.storage.v1");
        let encoded = id_hash.wrapping_sub(U256::from_u64(1)).to_be_bytes();
        let derived = keccak_u256(&encoded).bit_and(U256::from_u64(0xff).bit_not());
        assert_eq!(derived, erc7201_root("evm-atlas.storage.v1"));
    }

    #[test]
    fn four_byte_selectors_match_keccak256() {
        assert_eq!(
            selector4("transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
        assert_eq!(selector4("balanceOf(address)"), [0x70, 0xa0, 0x82, 0x31]);
        assert_eq!(selector4("totalSupply()"), [0x18, 0x16, 0x0d, 0xdd]);
        assert_eq!(selector4("owner()"), [0x8d, 0xa5, 0xcb, 0x5b]);
        let digest = keccak256(b"transfer(address,uint256)");
        assert_eq!(selector4("transfer(address,uint256)"), digest[..4]);
    }

    // --- Storage layout recovery -------------------------------------------

    #[test]
    fn recovers_scalar_slots_from_reachable_sload_sstore() {
        let raw = cat(&[
            slot_read(0),
            slot_write(1),
            slot_read(2),
            slot_write(2),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert_eq!(slot_fields(&layout, U256::from_u64(1)).len(), 1);
        assert_eq!(slot_fields(&layout, U256::from_u64(2)).len(), 1);
        for slot in 0..3 {
            let fields = slot_fields(&layout, U256::from_u64(slot));
            assert_eq!(fields[0].kind, FieldKind::Scalar);
            assert_eq!(fields[0].bit_offset, 0);
            assert_eq!(fields[0].bit_width, 256);
            assert_eq!(fields[0].value_type, ValueType::Uint(256));
        }
        assert_eq!(layout.metadata_stripped, raw.len());
        assert!(layout.transient.is_empty());
    }

    #[test]
    fn strips_cbor_metadata_and_ignores_bytes_inside_metadata() {
        let code = cat(&[slot_read(0), vec![0x00]]);
        let fake_tail = cat(&[
            vec![0x60, 0x09, 0x54, 0x50], // PUSH1 9 SLOAD POP as fake metadata bytes
            vec![0x60, 0x0a, 0x60, 0x00, 0x55],
        ]);
        let meta = solidity_cbor_metadata(&fake_tail);
        let mut raw = code.clone();
        raw.extend_from_slice(&meta);
        let (stripped, info) = strip_cbor_metadata(&raw);
        assert_eq!(stripped, code);
        let info = info.expect("valid metadata trailer");
        assert_eq!(info.offset, code.len());
        assert_eq!(info.cbor_len, meta.len() - 2);
        assert!(info.keys.contains("ipfs"));
        let layout = recover_layout(&raw);
        assert_eq!(layout.metadata_stripped, code.len());
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert!(slot_fields(&layout, U256::from_u64(9)).is_empty());
        assert!(slot_fields(&layout, U256::from_u64(10)).is_empty());
    }

    #[test]
    fn does_not_strip_invalid_or_unknown_cbor_trailer() {
        let code = cat(&[slot_read(0), vec![0x00]]);
        // Unknown map key: structurally valid CBOR but not a recognized compiler metadata map.
        let mut unknown = vec![0xa1, 0x61, b'x', 0x01];
        let len = unknown.len() as u16;
        unknown.extend_from_slice(&len.to_be_bytes());
        let mut raw = code.clone();
        raw.extend_from_slice(&unknown);
        let (stripped, info) = strip_cbor_metadata(&raw);
        assert_eq!(stripped, raw);
        assert!(info.is_none());

        // Invalid CBOR payload: must not truncate actual code.
        let mut invalid = vec![0xff, 0x01, 0x02, 0x03];
        let len = invalid.len() as u16;
        invalid.extend_from_slice(&len.to_be_bytes());
        let mut raw2 = code.clone();
        raw2.extend_from_slice(&invalid);
        let (stripped2, info2) = strip_cbor_metadata(&raw2);
        assert_eq!(stripped2, raw2);
        assert!(info2.is_none());
        let layout = recover_layout(&raw);
        assert_eq!(layout.metadata_stripped, raw.len());
    }

    #[test]
    fn ignores_dead_blocks_after_stop_and_after_jump() {
        // Dead bytes after STOP.
        let raw_stop = cat(&[slot_read(1), vec![0x00], slot_write(9), slot_read(10)]);
        let layout = recover_layout(&raw_stop);
        assert_eq!(slot_fields(&layout, U256::from_u64(1)).len(), 1);
        assert!(slot_fields(&layout, U256::from_u64(9)).is_empty());
        assert!(slot_fields(&layout, U256::from_u64(10)).is_empty());
        assert!(layout.unreachable_instruction_count > 0);

        // Unconditional jump over a dead block containing spoofed storage accesses.
        let dead = cat(&[slot_write(7), slot_read(8)]);
        let mut code = slot_read(2);
        let jump_pc = code.len();
        let dest = jump_pc + 4 + dead.len();
        code.extend_from_slice(&[0x61, (dest >> 8) as u8, dest as u8, 0x56]);
        code.extend_from_slice(&dead);
        assert_eq!(code.len(), dest);
        code.push(0x5b); // JUMPDEST
        code.extend_from_slice(&slot_read(3));
        code.push(0x00);
        let layout2 = recover_layout(&code);
        assert_eq!(slot_fields(&layout2, U256::from_u64(2)).len(), 1);
        assert_eq!(slot_fields(&layout2, U256::from_u64(3)).len(), 1);
        assert!(slot_fields(&layout2, U256::from_u64(7)).is_empty());
        assert!(slot_fields(&layout2, U256::from_u64(8)).is_empty());
    }

    #[test]
    fn tracks_tload_tstore_transient_storage_separately() {
        let raw = cat(&[
            slot_read(0),
            slot_read(1),
            push_u64(0),
            vec![0x5c, 0x50], // TLOAD slot 0; POP
            vec![0x5f],
            push_u64(1),
            vec![0x5d], // TSTORE slot 1, value 0
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert_eq!(slot_fields(&layout, U256::from_u64(1)).len(), 1);
        assert_eq!(layout.transient.len(), 2);
        assert_eq!(
            layout.transient[0].location,
            FieldLocation::Slot(U256::from_u64(0))
        );
        assert_eq!(
            layout.transient[1].location,
            FieldLocation::Slot(U256::from_u64(1))
        );
        for field in &layout.fields {
            assert_eq!(field.kind, FieldKind::Scalar);
        }
    }

    #[test]
    fn recovers_packed_bitfields_from_shr_and_and_masks() {
        let raw = cat(&[
            packed_read(0, 0, 160),
            packed_read(0, 160, 1),
            packed_read(0, 8, 8),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        let fields = slot_fields(&layout, U256::from_u64(0));
        assert_eq!(fields.len(), 3);
        assert!(fields.iter().any(|f| {
            f.bit_offset == 0 && f.bit_width == 160 && f.value_type == ValueType::Address
        }));
        assert!(fields.iter().any(|f| {
            f.bit_offset == 160 && f.bit_width == 1 && f.value_type == ValueType::Bool
        }));
        assert!(fields.iter().any(|f| {
            f.bit_offset == 8 && f.bit_width == 8 && f.value_type == ValueType::Uint(8)
        }));
    }

    #[test]
    fn recovers_packed_bitfield_from_shl_or_write_sequence() {
        let raw = cat(&[packed_write(0, 160, 1), vec![0x00]]);
        let layout = recover_layout(&raw);
        let fields = slot_fields(&layout, U256::from_u64(0));
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].bit_offset, 160);
        assert_eq!(fields[0].bit_width, 1);
        assert_eq!(fields[0].value_type, ValueType::Bool);
    }

    #[test]
    fn recovers_solidity_and_vyper_mapping_orders() {
        let sol = cat(&[mapping_read(2, vec![0x33], false), vec![0x00]]);
        let sol_layout = recover_layout(&sol);
        assert_eq!(slot_fields(&sol_layout, U256::from_u64(2)).len(), 1);
        assert_eq!(
            slot_fields(&sol_layout, U256::from_u64(2))[0].kind,
            FieldKind::Mapping {
                depth: 1,
                order: MappingOrder::Solidity,
            }
        );

        let vy = cat(&[mapping_read(3, vec![0x33], true), vec![0x00]]);
        let vy_layout = recover_layout(&vy);
        assert_eq!(
            slot_fields(&vy_layout, U256::from_u64(3))[0].kind,
            FieldKind::Mapping {
                depth: 1,
                order: MappingOrder::Vyper,
            }
        );

        let write = cat(&[mapping_write(4, vec![0x33]), vec![0x00]]);
        let write_layout = recover_layout(&write);
        assert_eq!(
            slot_fields(&write_layout, U256::from_u64(4))[0].kind,
            FieldKind::Mapping {
                depth: 1,
                order: MappingOrder::Solidity,
            }
        );
    }

    #[test]
    fn recovers_two_dimensional_mapping_depth() {
        let raw = cat(&[mapping2d_read(4, vec![0x33], vec![0x34]), vec![0x00]]);
        let layout = recover_layout(&raw);
        let fields = slot_fields(&layout, U256::from_u64(4));
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields[0].kind,
            FieldKind::Mapping {
                depth: 2,
                order: MappingOrder::Solidity,
            }
        );
    }

    #[test]
    fn recovers_dynamic_array_base_and_element_access() {
        let raw = cat(&[dynamic_array_element_read(5, vec![0x33]), vec![0x00]]);
        let layout = recover_layout(&raw);
        let fields = slot_fields(&layout, U256::from_u64(5));
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind, FieldKind::DynamicArray);
        assert_eq!(fields[0].value_type, ValueType::Array);
    }

    #[test]
    fn recovers_erc7201_formula_namespace_root_and_offsets() {
        let raw = cat(&[
            erc7201_read("example.main", 0),
            erc7201_read("example.main", 1),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        let root = erc7201_root("example.main");
        let id_hash = keccak_u256(b"example.main");
        assert_eq!(layout.namespaces.get(&root), Some(&Some(id_hash)));
        let offset0 = layout.fields.iter().any(|f| {
            f.location
                == FieldLocation::Namespaced {
                    root,
                    offset: U256::from_u64(0),
                }
        });
        let offset1 = layout.fields.iter().any(|f| {
            f.location
                == FieldLocation::Namespaced {
                    root,
                    offset: U256::from_u64(1),
                }
        });
        assert!(offset0 && offset1);
        assert!(slot_fields(&layout, U256::from_u64(0)).is_empty());
    }

    #[test]
    fn recovers_direct_push32_erc7201_root_without_formula() {
        let root = erc7201_root("evm-atlas.storage.v1");
        let raw = cat(&[
            direct_namespace_read(root, 0),
            direct_namespace_read(root, 2),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        assert!(layout.namespaces.contains_key(&root));
        assert!(layout.fields.iter().any(|f| {
            f.location
                == FieldLocation::Namespaced {
                    root,
                    offset: U256::from_u64(2),
                }
        }));
        assert!(
            layout
                .fields
                .iter()
                .all(|f| !matches!(f.kind, FieldKind::Proxy(_)))
        );
    }

    #[test]
    fn recovers_eip1967_and_eip1822_proxy_slots() {
        let table = proxy_slot_table();
        let raw = cat(&[
            slot_read_u256(table.implementation),
            slot_read_u256(table.admin),
            slot_read_u256(table.beacon),
            slot_read_u256(table.proxiable),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        let roles: Vec<ProxyRole> = layout
            .fields
            .iter()
            .filter_map(|f| match f.kind {
                FieldKind::Proxy(role) => Some(role),
                _ => None,
            })
            .collect();
        let expected: BTreeSet<ProxyRole> = [
            ProxyRole::Implementation,
            ProxyRole::Admin,
            ProxyRole::Beacon,
            ProxyRole::Proxiable,
        ]
        .into_iter()
        .collect();
        assert_eq!(roles.len(), 4);
        assert_eq!(roles.into_iter().collect::<BTreeSet<_>>(), expected);
        assert_eq!(layout.fields.len(), 4);
    }

    #[test]
    fn recovers_reachable_four_byte_selectors_and_ignores_dead_selector() {
        let transfer = selector4("transfer(address,uint256)");
        let balance = selector4("balanceOf(address)");
        let supply = selector4("totalSupply()");
        let owner = selector4("owner()");
        let dead_sel = [0xde, 0xad, 0xbe, 0xef];
        let raw = cat(&[
            push4(transfer),
            vec![0x50],
            push4(balance),
            vec![0x50],
            push4(supply),
            vec![0x50],
            push4(owner),
            vec![0x50],
            vec![0x00],
            push4(dead_sel),
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        assert!(layout.selectors.contains(&transfer));
        assert!(layout.selectors.contains(&balance));
        assert!(layout.selectors.contains(&supply));
        assert!(layout.selectors.contains(&owner));
        assert!(!layout.selectors.contains(&dead_sel));
        assert_eq!(layout.selectors.len(), 4);
    }

    #[test]
    fn handles_truncated_push_and_empty_bytecode_without_panicking() {
        let empty = recover_layout(&[]);
        assert!(empty.fields.is_empty());
        assert!(empty.transient.is_empty());
        assert!(empty.selectors.is_empty());
        let truncated = recover_layout(&[0x61, 0x12]);
        assert!(truncated.fields.is_empty());
        let truncated_push32 = recover_layout(&[0x7f, 0x01, 0x02]);
        assert!(truncated_push32.fields.is_empty());
        let immediate_sload = recover_layout(&[0x60, 0x54, 0x00]);
        assert!(immediate_sload.fields.is_empty());
    }

    // --- Breaking upgrade hazards ------------------------------------------

    #[test]
    fn detects_slot_kind_collision_scalar_to_mapping() {
        let v1 = cat(&[slot_read(0), slot_write(1), vec![0x00]]);
        let v2 = cat(&[slot_read(0), mapping_read(1, vec![0x33], false), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(&report, FindingCode::SlotKindCollision));
        assert!(report.breaking_findings >= 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == FindingCode::SlotKindCollision
                    && f.severity == Severity::Critical)
        );
    }

    #[test]
    fn detects_slot_kind_collision_mapping_to_scalar() {
        let v1 = cat(&[mapping_read(2, vec![0x33], false), vec![0x00]]);
        let v2 = cat(&[slot_write(2), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(&report, FindingCode::SlotKindCollision));
    }

    #[test]
    fn detects_slot_kind_collision_proxy_slot_reused_as_mapping_base() {
        let implementation = proxy_slot_table().implementation;
        let v1 = cat(&[slot_read_u256(implementation), vec![0x00]]);
        // Consume the proxy slot as a mapping base in V2: legitimate encoders never do this.
        let mut v2 = Vec::new();
        v2.extend(mstore_expr(0, vec![0x33]));
        v2.extend(mstore_expr(0x20, push_u256(implementation)));
        v2.extend(keccak_mem(0, 0x40));
        v2.extend(vec![0x54, 0x50, 0x00]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(&report, FindingCode::SlotKindCollision));
    }

    #[test]
    fn detects_slot_insertion_shift_before_existing_variables() {
        let v1 = cat(&[
            packed_read(0, 0, 160),
            slot_read(1),
            mapping_read(2, vec![0x33], false),
            vec![0x00],
        ]);
        let v2 = cat(&[
            packed_read(0, 0, 64),
            packed_read(1, 0, 160),
            slot_read(2),
            mapping_read(3, vec![0x33], false),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::SlotInsertionOrReorderingShift
        ));
        assert!(report.diffs.iter().any(|d| d.change == DiffKind::Shifted));
        assert!(report.breaking_findings >= 2);
    }

    #[test]
    fn detects_slot_reordering_swap_of_types() {
        let v1 = cat(&[packed_read(0, 0, 160), slot_read(1), vec![0x00]]);
        let v2 = cat(&[slot_read(0), packed_read(1, 0, 160), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::SlotInsertionOrReorderingShift
        ));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::Critical)
        );
    }

    #[test]
    fn detects_packed_narrowing_and_overlapping_new_field() {
        let v1 = cat(&[packed_read(0, 0, 128), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 0, 64), packed_read(0, 64, 64), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing
        ));
        assert!(report.findings.iter().any(|f| f.severity == Severity::High));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.detail.contains("narrowed") || f.detail.contains("overlaps"))
        );
    }

    #[test]
    fn detects_packed_bit_offset_shift() {
        let v1 = cat(&[packed_read(0, 0, 1), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 8, 1), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing
        ));
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.change == DiffKind::PackingChanged)
        );
    }

    #[test]
    fn detects_uint256_repacked_into_address_plus_bool() {
        let v1 = cat(&[slot_read(0), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 0, 160), packed_read(0, 160, 1), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing
        ));
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.v1_type.as_deref() == Some("uint256"))
        );
    }

    #[test]
    fn detects_erc7201_namespace_root_drift() {
        let v1 = cat(&[erc7201_read("evm-atlas.storage.v1", 0), vec![0x00]]);
        let v2 = cat(&[erc7201_read("evm-atlas.storage.v2", 0), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.change == DiffKind::NamespaceDrift)
        );
    }

    #[test]
    fn detects_erc7201_namespace_root_removal() {
        let v1 = cat(&[erc7201_read("example.main", 0), vec![0x00]]);
        let v2 = cat(&[slot_read(0), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
        assert!(report.findings.iter().any(|f| f.code
            == FindingCode::Erc7201NamespaceRootDriftOrRemoval
            && f.severity == Severity::High));
    }

    #[test]
    fn detects_erc7201_incompatible_offset_reuse() {
        let v1 = cat(&[erc7201_read("example.main", 0), vec![0x00]]);
        let v2 = cat(&[
            erc7201_mapping_read("example.main", 0, vec![0x33]),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.change == DiffKind::NamespaceDrift)
        );
    }

    #[test]
    fn emits_warning_deprecated_slots_when_v1_slot_is_unused() {
        let v1 = cat(&[slot_read(0), slot_read(1), vec![0x00]]);
        let v2 = cat(&[slot_read(0), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::WarningDeprecatedSlots);
        assert_eq!(report.breaking_findings, 0);
        assert!(report.findings.is_empty());
        assert!(report.diffs.iter().any(|d| d.change == DiffKind::Removed));
    }

    // --- Clean upgrade controls --------------------------------------------

    #[test]
    fn clean_logic_only_upgrade_is_safe_upgrade() {
        let mapping = mapping_read(2, vec![0x33], false);
        let v1 = cat(&[slot_read(0), slot_write(1), mapping.clone(), vec![0x00]]);
        let v2 = cat(&[
            slot_read(0),
            slot_write(1),
            mapping,
            vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x50], // extra pure logic
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeUpgrade);
        assert_clean(&report);
    }

    #[test]
    fn clean_append_after_highest_slot_is_safe_with_appends() {
        let v1 = cat(&[slot_read(0), slot_write(1), vec![0x00]]);
        let v2 = cat(&[
            slot_read(0),
            slot_write(1),
            slot_read(2),
            mapping_read(3, vec![0x33], false),
            slot_write(4),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
        assert!(report.diffs.iter().any(|d| d.change == DiffKind::Appended));
    }

    #[test]
    fn clean_gap_consumption_append_is_safe_with_appends() {
        // V1 logically reserves __gap starting at slot 2; V2 consumes slot 2 without shifting earlier slots.
        let v1 = cat(&[slot_read(0), slot_read(1), vec![0x00]]);
        let v2 = cat(&[slot_read(0), slot_read(1), slot_read(2), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
    }

    #[test]
    fn clean_non_overlapping_high_bit_packing_is_safe() {
        let v1 = cat(&[packed_read(0, 0, 160), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 0, 160), packed_read(0, 160, 1), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
        let v2_layout = recover_layout(&v2);
        let fields = slot_fields(&v2_layout, U256::from_u64(0));
        assert!(
            fields
                .iter()
                .any(|f| f.bit_offset == 0 && f.bit_width == 160)
        );
        assert!(
            fields
                .iter()
                .any(|f| f.bit_offset == 160 && f.bit_width == 1)
        );
    }

    #[test]
    fn clean_erc7201_offset_append_is_safe() {
        let v1 = cat(&[erc7201_read("example.main", 0), vec![0x00]]);
        let v2 = cat(&[
            erc7201_read("example.main", 0),
            erc7201_read("example.main", 1),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
    }

    #[test]
    fn clean_new_disjoint_erc7201_namespace_is_safe() {
        let v1 = cat(&[erc7201_read("evm-atlas.storage.v1", 0), vec![0x00]]);
        let v2 = cat(&[
            erc7201_read("evm-atlas.storage.v1", 0),
            erc7201_read("evm-atlas.storage.v2", 0),
            erc7201_read("evm-atlas.storage.v2", 1),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
        let layout = recover_layout(&v2);
        assert!(
            layout
                .namespaces
                .contains_key(&erc7201_root("evm-atlas.storage.v1"))
        );
        assert!(
            layout
                .namespaces
                .contains_key(&erc7201_root("evm-atlas.storage.v2"))
        );
    }

    #[test]
    fn clean_transient_reentrancy_lock_addition_is_safe() {
        let v1 = cat(&[slot_read(0), slot_write(1), vec![0x00]]);
        let v2 = cat(&[
            slot_read(0),
            slot_write(1),
            // transient lock reuses numeric slot 0 but must never collide with persistent slot 0
            push_u64(0),
            vec![0x5c, 0x15, 0x5b], // TLOAD 0, ISZERO, JUMPDEST
            vec![0x5f, 0x50, 0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_clean(&report);
        assert!(matches!(
            report.verdict,
            Verdict::SafeUpgrade | Verdict::SafeWithAppends
        ));
        assert!(!has_finding(&report, FindingCode::SlotKindCollision));
        let layout = recover_layout(&v2);
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert_eq!(layout.transient.len(), 1);
        assert_eq!(
            layout.transient[0].location,
            FieldLocation::Slot(U256::from_u64(0))
        );
    }

    #[test]
    fn clean_eip1967_proxy_upgrade_with_preserved_slots_is_safe() {
        let implementation = proxy_slot_table().implementation;
        let v1 = cat(&[slot_read_u256(implementation), slot_read(0), vec![0x00]]);
        let v2 = cat(&[
            slot_read_u256(implementation),
            slot_read(0),
            // logic-only change
            vec![0x60, 0x01, 0x50, 0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeUpgrade);
        assert_clean(&report);
    }

    // --- Report, determinism, and performance ------------------------------

    #[test]
    fn report_json_is_deterministic_and_properly_escaped() {
        let v1 = cat(&[slot_read(0), mapping_read(1, vec![0x33], false), vec![0x00]]);
        let v2 = cat(&[slot_read(0), vec![0x00]]);
        let label = "upgrade \"v2\" \\ path\nline";
        let report = verify_upgrade_labeled(&v1, &v2, label);
        let json1 = report_json(&report);
        let json2 = report_json(&verify_upgrade_labeled(&v1, &v2, label));
        assert_eq!(json1, json2);
        assert!(json1.contains("\\\"v2\\\""));
        assert!(json1.contains("\\\\ path"));
        assert!(json1.contains("\\nline"));
        let parsed: MigrationReport = serde_json::from_str(&json1).expect("valid JSON");
        assert_eq!(parsed, report);
        assert!(parsed.summary.contains_key("breaking_findings"));
        assert!(parsed.findings.iter().all(|f| !f.remediation.is_empty()));
    }

    #[test]
    fn adversarial_24kib_diff_latency_is_below_one_second() {
        fn large_contract(extra_slot: u64, tamper: bool) -> Vec<u8> {
            let mut code = Vec::new();
            let mut slot = 0u64;
            while code.len() < 24 * 1024 {
                if tamper && slot == 17 {
                    // breaking kind collision buried inside the large contract
                    code.extend_from_slice(&mapping_read(slot, vec![0x33], false));
                } else {
                    code.extend_from_slice(&slot_read(slot));
                }
                slot += 1;
            }
            code.extend_from_slice(&slot_read(extra_slot));
            code.push(0x00);
            code
        }
        let v1 = large_contract(0, false);
        let v2 = large_contract(9000, true);
        assert!(v1.len() >= 24 * 1024);
        assert!(v2.len() >= 24 * 1024);
        let started = Instant::now();
        let report = verify_upgrade(&v1, &v2);
        let elapsed = started.elapsed();
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(&report, FindingCode::SlotKindCollision));
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "24 KiB adversarial diff took {elapsed:?}"
        );
    }

    // --- Red-team regression suite -----------------------------------------

    #[test]
    fn red_team_push0_and_push1_zero_are_equivalent() {
        let v1 = cat(&[
            vec![0x60, 0x00, 0x54, 0x50],       // PUSH1 0x00 SLOAD POP
            vec![0x60, 0x00, 0x60, 0x01, 0x55], // PUSH1 0 PUSH1 1 SSTORE
            vec![0x60, 0x00, 0x54, 0x50],
            vec![0x00],
        ]);
        let v2 = cat(&[
            vec![0x5f, 0x54, 0x50],       // PUSH0 SLOAD POP
            vec![0x5f, 0x60, 0x01, 0x55], // PUSH0 PUSH1 1 SSTORE
            vec![0x60, 0x00, 0x54, 0x50],
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeUpgrade);
        assert_clean(&report);
        let l1 = recover_layout(&v1);
        let l2 = recover_layout(&v2);
        assert_eq!(l1.fields, l2.fields);
    }

    #[test]
    fn red_team_uint256_to_address_and_bool_flags_narrowing() {
        let v1 = cat(&[slot_read(0), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 0, 160), packed_read(0, 160, 8), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing
        ));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::High && f.detail.contains("narrowed"))
        );
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.v1_type.as_deref() == Some("uint256"))
        );
    }

    #[test]
    fn red_team_clean_high_bit_bool_and_uint88_packing_is_safe_with_appends() {
        let v1 = cat(&[packed_read(0, 0, 160), vec![0x00]]);
        let v2 = cat(&[
            packed_read(0, 0, 160),
            packed_read(0, 160, 8),
            packed_read(0, 168, 88),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
        let layout = recover_layout(&v2);
        let fields = slot_fields(&layout, U256::from_u64(0));
        assert!(
            fields
                .iter()
                .any(|f| f.bit_offset == 0 && f.bit_width == 160)
        );
        assert!(
            fields
                .iter()
                .any(|f| f.bit_offset == 160 && f.bit_width == 8)
        );
        assert!(
            fields
                .iter()
                .any(|f| f.bit_offset == 168 && f.bit_width == 88)
        );
    }

    #[test]
    fn red_team_splitting_occupied_uint96_bitfield_is_flagged() {
        let v1 = cat(&[packed_read(0, 160, 96), vec![0x00]]);
        let v2 = cat(&[packed_read(0, 160, 32), packed_read(0, 192, 64), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::PackedBitfieldOverlapOrTypeNarrowing
        ));
        assert!(report.breaking_findings >= 1);
    }

    #[test]
    fn red_team_mapping1d_to_mapping2d_collision_solidity() {
        let v1 = cat(&[mapping_read(2, vec![0x33], false), vec![0x00]]);
        let v2 = cat(&[mapping2d_read(2, vec![0x33], vec![0x34]), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(!report.findings.is_empty());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::Critical)
        );
    }

    #[test]
    fn red_team_mapping1d_to_mapping2d_collision_vyper() {
        let v1 = cat(&[mapping_read(3, vec![0x33], true), vec![0x00]]);
        let v2 = cat(&[mapping2d_read_vyper(3, vec![0x33], vec![0x34]), vec![0x00]]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(!report.findings.is_empty());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::Critical)
        );
    }

    #[test]
    fn red_team_mapping1d_to_dynamic_array_collision_both_orders() {
        for vyper in [false, true] {
            let v1 = cat(&[mapping_read(4, vec![0x33], vyper), vec![0x00]]);
            let v2 = cat(&[dynamic_array_element_read(4, vec![0x33]), vec![0x00]]);
            let report = verify_upgrade(&v1, &v2);
            assert_eq!(report.verdict, Verdict::BreakingMigration, "vyper={vyper}");
            assert!(has_finding(&report, FindingCode::SlotKindCollision));
        }
    }

    #[test]
    fn red_team_dynamic_array_add_keccak_is_preserved_without_fp() {
        let v1 = cat(&[dynamic_array_element_read(5, vec![0x33]), vec![0x00]]);
        let v2 = cat(&[
            dynamic_array_element_read(5, vec![0x34]),
            dynamic_array_element_read(5, vec![0x35]),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeUpgrade);
        assert_clean(&report);
        assert!(report.diffs.iter().any(|d| d.change == DiffKind::Preserved));
        let layout = recover_layout(&v2);
        let fields = slot_fields(&layout, U256::from_u64(5));
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind, FieldKind::DynamicArray);
    }

    #[test]
    fn red_team_direct_push32_root_plus_offset_is_namespaced_and_clean_append() {
        let root = erc7201_root("example.main");
        let v1 = cat(&[direct_push32_read(root), vec![0x00]]);
        let v2 = cat(&[
            direct_push32_read(root),
            direct_push32_read(root.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let l1 = recover_layout(&v1);
        assert!(l1.namespaces.contains_key(&root));
        let l2 = recover_layout(&v2);
        assert!(l2.namespaces.contains_key(&root));
        assert!(l2.fields.iter().any(|f| {
            f.location
                == FieldLocation::Namespaced {
                    root,
                    offset: U256::from_u64(1),
                }
        }));
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
    }

    #[test]
    fn red_team_direct_push32_offset_and_add_form_are_equivalent() {
        let root = erc7201_root("example.main");
        let v1 = cat(&[direct_namespace_read(root, 1), vec![0x00]]);
        let v2 = cat(&[
            direct_push32_read(root.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let l1 = recover_layout(&v1);
        let l2 = recover_layout(&v2);
        assert_eq!(l1.fields, l2.fields);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeUpgrade);
        assert_clean(&report);
    }

    #[test]
    fn red_team_namespace_direct_scalar_to_formula_mapping_is_flagged() {
        let root = erc7201_root("example.main");
        let v1 = cat(&[
            direct_push32_read(root.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let v2 = cat(&[
            erc7201_mapping_read("example.main", 1, vec![0x33]),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
    }

    #[test]
    fn red_team_direct_namespace_root_mutation_and_drop_are_flagged() {
        let root1 = erc7201_root("evm-atlas.storage.v1");
        let root2 = erc7201_root("evm-atlas.storage.v2");
        let v1 = cat(&[
            direct_push32_read(root1.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let mutated = cat(&[
            direct_push32_read(root2.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &mutated);
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));

        let dropped = cat(&[slot_read(0), vec![0x00]]);
        let drop_report = verify_upgrade(&v1, &dropped);
        assert_eq!(drop_report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &drop_report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
    }

    #[test]
    fn red_team_disjoint_direct_erc7201_namespace_append_is_clean() {
        let root1 = erc7201_root("evm-atlas.storage.v1");
        let root2 = erc7201_root("evm-atlas.storage.v2");
        let v1 = cat(&[direct_push32_read(root1), vec![0x00]]);
        let v2 = cat(&[
            direct_push32_read(root1),
            direct_push32_read(root2),
            direct_push32_read(root2.wrapping_add(U256::from_u64(1))),
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_eq!(report.verdict, Verdict::SafeWithAppends);
        assert_clean(&report);
        let layout = recover_layout(&v2);
        assert!(layout.namespaces.contains_key(&root1));
        assert!(layout.namespaces.contains_key(&root2));
    }

    #[test]
    fn red_team_transient_never_collides_with_eip1967_proxy_slot() {
        let implementation = proxy_slot_table().implementation;
        let v1 = cat(&[slot_read_u256(implementation), slot_read(0), vec![0x00]]);
        let v2 = cat(&[
            slot_read_u256(implementation),
            slot_read(0),
            push_u256(implementation),
            vec![0x5c, 0x50], // TLOAD implementation slot; POP
            vec![0x5f],
            push_u256(implementation),
            vec![0x5d], // TSTORE implementation slot, 0
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_clean(&report);
        assert!(!has_finding(&report, FindingCode::SlotKindCollision));
        let layout = recover_layout(&v2);
        assert!(
            layout
                .fields
                .iter()
                .any(|f| f.kind == FieldKind::Proxy(ProxyRole::Implementation))
        );
        assert_eq!(layout.transient.len(), 1);
        assert_eq!(
            layout.transient[0].kind,
            FieldKind::Proxy(ProxyRole::Implementation)
        );

        // Entirely transient proxy constant must not pollute persistent fields.
        let p1 = cat(&[slot_read(0), vec![0x00]]);
        let p2 = cat(&[
            slot_read(0),
            push_u256(implementation),
            vec![0x5c, 0x50],
            vec![0x5f],
            push_u256(implementation),
            vec![0x5d],
            vec![0x00],
        ]);
        let transient_only = verify_upgrade(&p1, &p2);
        assert_clean(&transient_only);
        let layout2 = recover_layout(&p2);
        assert!(
            layout2
                .fields
                .iter()
                .all(|f| !matches!(f.kind, FieldKind::Proxy(_)))
        );
        assert_eq!(slot_fields(&layout2, U256::from_u64(0)).len(), 1);
    }

    #[test]
    fn red_team_transient_never_collides_with_erc7201_namespace_slots() {
        let root = erc7201_root("example.main");
        let v1 = cat(&[erc7201_read("example.main", 0), vec![0x00]]);
        let v2 = cat(&[
            erc7201_read("example.main", 0),
            push_u256(root),
            vec![0x5c, 0x50], // TLOAD namespace offset 0
            vec![0x5f],
            push_u256(root.wrapping_add(U256::from_u64(1))),
            vec![0x5d], // TSTORE namespace offset 1, 0
            vec![0x00],
        ]);
        let report = verify_upgrade(&v1, &v2);
        assert_clean(&report);
        let layout = recover_layout(&v2);
        assert_eq!(layout.transient.len(), 2);
        assert!(layout.fields.iter().all(|f| matches!(
            f.location,
            FieldLocation::Namespaced { root: r, offset }
                if r == root && offset == U256::ZERO
        )));
        assert_eq!(
            layout.namespaces.get(&root),
            Some(&Some(keccak_u256(b"example.main")))
        );
    }

    #[test]
    fn red_team_dead_code_spoofed_proxy_and_namespace_constants_ignored() {
        let implementation = proxy_slot_table().implementation;
        let root = erc7201_root("example.main");
        let mut dead = Vec::new();
        dead.extend(slot_read_u256(implementation));
        dead.extend(direct_namespace_read(root, 0));
        dead.extend(direct_push32_read(root.wrapping_add(U256::from_u64(1))));
        dead.extend(mapping_read(9, vec![0x33], false));
        dead.extend(slot_write(11));

        let raw_stop = cat(&[slot_read(0), vec![0x00], dead.clone()]);
        let layout = recover_layout(&raw_stop);
        assert_eq!(layout.fields.len(), 1);
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert!(
            layout
                .fields
                .iter()
                .all(|f| !matches!(f.kind, FieldKind::Proxy(_)))
        );
        assert!(layout.namespaces.is_empty());
        assert!(layout.unreachable_instruction_count > 0);

        let mut code = slot_read(2);
        let jump_pc = code.len();
        let dest = jump_pc + 4 + dead.len();
        code.extend_from_slice(&[0x61, (dest >> 8) as u8, dest as u8, 0x56]);
        code.extend_from_slice(&dead);
        assert_eq!(code.len(), dest);
        code.push(0x5b);
        code.extend_from_slice(&slot_read(3));
        code.push(0x00);
        let layout2 = recover_layout(&code);
        assert_eq!(slot_fields(&layout2, U256::from_u64(2)).len(), 1);
        assert_eq!(slot_fields(&layout2, U256::from_u64(3)).len(), 1);
        assert_eq!(layout2.fields.len(), 2);
        assert!(
            layout2
                .fields
                .iter()
                .all(|f| !matches!(f.kind, FieldKind::Proxy(_)))
        );
        assert!(layout2.namespaces.is_empty());
    }

    #[test]
    fn red_team_report_json_escapes_quotes_backslashes_newlines_and_controls() {
        let v1 = cat(&[slot_read(0), vec![0x00]]);
        let v2 = cat(&[mapping_read(0, vec![0x33], false), vec![0x00]]);
        let label = "upgrade \"v2\" \\ path\nline\ttab\u{0001}end";
        let report = verify_upgrade_labeled(&v1, &v2, label);
        let json = report_json(&report);
        assert!(json.contains("\\\"v2\\\""));
        assert!(json.contains("\\\\ path"));
        assert!(json.contains("\\nline"));
        assert!(json.contains("\\ttab"));
        assert!(json.contains("\\u0001end"));
        let parsed: MigrationReport = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed, report);
    }

    #[test]
    fn red_team_adversarial_24kib_mixed_diff_is_below_one_second() {
        fn mixed(root: U256, extra: u64, tamper: bool) -> Vec<u8> {
            let mut code = Vec::new();
            let mut i = 0u64;
            while code.len() < 24 * 1024 {
                match i % 5 {
                    0 => code.extend_from_slice(&slot_read(i)),
                    1 => code.extend_from_slice(&packed_read(i, 0, 160)),
                    2 => code.extend_from_slice(&mapping_read(i, vec![0x33], false)),
                    3 => code.extend_from_slice(&erc7201_read("example.main", i % 4)),
                    _ => code.extend_from_slice(&direct_push32_read(
                        root.wrapping_add(U256::from_u64(i % 3)),
                    )),
                }
                i += 1;
            }
            if tamper {
                code.extend_from_slice(&direct_namespace_mapping_read(root, 2, vec![0x33]));
            } else {
                code.extend_from_slice(&slot_read(extra));
            }
            code.push(0x00);
            code
        }
        let root = erc7201_root("example.main");
        let v1 = mixed(root, 0, false);
        let v2 = mixed(root, 9000, true);
        assert!(v1.len() >= 24 * 1024);
        assert!(v2.len() >= 24 * 1024);
        let started = Instant::now();
        let report = verify_upgrade(&v1, &v2);
        let elapsed = started.elapsed();
        assert_eq!(report.verdict, Verdict::BreakingMigration);
        assert!(has_finding(
            &report,
            FindingCode::Erc7201NamespaceRootDriftOrRemoval
        ));
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "24 KiB mixed adversarial diff took {elapsed:?}"
        );
    }

    #[test]
    fn red_team_cbor_trailer_inside_push_immediate_is_not_stripped() {
        // A tiny valid CBOR map with a known key ("solc"), followed by its
        // two-byte big-endian length, hidden inside a PUSH32 immediate.
        let cbor = vec![0xa1, 0x64, b's', b'o', b'l', b'c', 0x00];
        let mut raw = cat(&[slot_read(0), vec![0x7f]]);
        let mut immediate = vec![0u8; 32];
        let tail = cbor.len() + 2;
        immediate[32 - tail..32 - 2].copy_from_slice(&cbor);
        immediate[30] = (cbor.len() >> 8) as u8;
        immediate[31] = (cbor.len() & 0xff) as u8;
        raw.extend_from_slice(&immediate);
        let (stripped, info) = strip_cbor_metadata(&raw);
        assert_eq!(stripped, raw);
        assert!(info.is_none());
        let layout = recover_layout(&raw);
        assert_eq!(layout.metadata_stripped, raw.len());
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
    }

    #[test]
    fn red_team_extreme_memory_and_shift_constants_do_not_panic() {
        let raw = cat(&[
            slot_read(0),
            vec![0x5f],
            push_u64(u64::MAX),
            vec![0x52], // MSTORE at usize::MAX offset
            vec![0x60, 0xff],
            push_u64(u64::MAX),
            vec![0x53], // MSTORE8 at usize::MAX offset
            push_u64(u64::MAX),
            vec![0x5f, 0x20, 0x50], // KECCAK256 with huge size
            push_u64(u64::MAX),
            vec![0x5f],
            push_u64(u64::MAX),
            vec![0x39], // CODECOPY with huge length/dest
            push_u64(u64::MAX),
            push_u64(u64::MAX),
            push_u64(u64::MAX),
            vec![0x37], // CALLDATACOPY with huge length/dest
            push_u64(u64::MAX),
            vec![0x51, 0x50], // MLOAD at usize::MAX
            push_u64(1),
            push_u64(u32::MAX as u64),
            vec![0x1b],
            push_u64(1),
            vec![0x17, 0x50], // huge SHL then OR
            push_u64(1),
            push_u64(u32::MAX as u64),
            vec![0x1c, 0x50], // huge SHR
            vec![0x00],
        ]);
        let layout = recover_layout(&raw);
        assert_eq!(slot_fields(&layout, U256::from_u64(0)).len(), 1);
        assert_eq!(layout.fields.len(), 1);
    }
}
