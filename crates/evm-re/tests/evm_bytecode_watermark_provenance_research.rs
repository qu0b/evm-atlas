//! Stage-3 research prototype: bounded CBOR/auxdata forensics and provenance.
//!
//! This integration test is intentionally self-contained: it adds a strict
//! RFC-8949 CBOR decoder, Base58btc CIDv0 encoding, multi-section auxdata
//! scanning, immutable-normalized provenance matching, and deterministic JSON
//! reporting without changing any library source file.

use evm_re::disasm::disassemble;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 128;
const MAX_AUXDATA_LEN: usize = 4096;
const MAX_VYPER_IMMUTABLE_TAIL: usize = 2048;
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    UnexpectedEof,
    TrailingBytes,
    MaxDepthExceeded,
    MaxItemsExceeded,
    InvalidAdditionalInfo,
    IndefiniteLength,
    NonCanonical,
    InvalidUtf8,
    InvalidSimple,
    InvalidMetadataKey,
    DuplicateKey,
    InvalidMetadataValue(&'static str),
    MissingKnownKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CborValue {
    UInt(u64),
    NegInt(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
    Simple(u8),
    Tag(u64, Box<CborValue>),
}

struct CborParser<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> CborParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            items: 0,
        }
    }

    fn parse(mut self) -> Result<CborValue, CborError> {
        let value = self.parse_value(0)?;
        if self.pos != self.data.len() {
            return Err(CborError::TrailingBytes);
        }
        Ok(value)
    }

    fn read_byte(&mut self) -> Result<u8, CborError> {
        let byte = *self.data.get(self.pos).ok_or(CborError::UnexpectedEof)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_head(&mut self) -> Result<(u8, u64), CborError> {
        let first = self.read_byte()?;
        let major = first >> 5;
        let info = first & 0x1f;
        if major == 7 && (25..=27).contains(&info) {
            return Err(CborError::InvalidAdditionalInfo);
        }
        let val = match info {
            0..=23 => info as u64,
            24 => {
                let v = self.read_byte()? as u64;
                if major == 7 {
                    if v < 32 {
                        return Err(CborError::InvalidSimple);
                    }
                } else if v < 24 {
                    return Err(CborError::NonCanonical);
                }
                v
            }
            25 => {
                let b0 = self.read_byte()?;
                let b1 = self.read_byte()?;
                let v = u16::from_be_bytes([b0, b1]) as u64;
                if v <= 0xff {
                    return Err(CborError::NonCanonical);
                }
                v
            }
            26 => {
                let mut bytes = [0u8; 4];
                for slot in &mut bytes {
                    *slot = self.read_byte()?;
                }
                let v = u32::from_be_bytes(bytes) as u64;
                if v <= 0xffff {
                    return Err(CborError::NonCanonical);
                }
                v
            }
            27 => {
                let mut bytes = [0u8; 8];
                for slot in &mut bytes {
                    *slot = self.read_byte()?;
                }
                let v = u64::from_be_bytes(bytes);
                if v <= 0xffff_ffff {
                    return Err(CborError::NonCanonical);
                }
                v
            }
            31 => return Err(CborError::IndefiniteLength),
            _ => return Err(CborError::InvalidAdditionalInfo),
        };
        Ok((major, val))
    }

    fn read_slice(&mut self, len: u64) -> Result<&'a [u8], CborError> {
        let len = usize::try_from(len).map_err(|_| CborError::UnexpectedEof)?;
        let end = self.pos.checked_add(len).ok_or(CborError::UnexpectedEof)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(CborError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    fn parse_value(&mut self, depth: usize) -> Result<CborValue, CborError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(CborError::MaxDepthExceeded);
        }
        self.items = self
            .items
            .checked_add(1)
            .ok_or(CborError::MaxItemsExceeded)?;
        if self.items > MAX_CBOR_ITEMS {
            return Err(CborError::MaxItemsExceeded);
        }

        let (major, val) = self.read_head()?;
        match major {
            0 => Ok(CborValue::UInt(val)),
            1 => Ok(CborValue::NegInt(val)),
            2 => Ok(CborValue::Bytes(self.read_slice(val)?.to_vec())),
            3 => {
                let raw = self.read_slice(val)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| CborError::InvalidUtf8)?
                    .to_string();
                Ok(CborValue::Text(text))
            }
            4 => {
                let len = usize::try_from(val).map_err(|_| CborError::MaxItemsExceeded)?;
                if len > MAX_CBOR_ITEMS {
                    return Err(CborError::MaxItemsExceeded);
                }
                if self
                    .items
                    .checked_add(len)
                    .is_none_or(|n| n > MAX_CBOR_ITEMS)
                {
                    return Err(CborError::MaxItemsExceeded);
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let len = usize::try_from(val).map_err(|_| CborError::MaxItemsExceeded)?;
                let needed = len.checked_mul(2).ok_or(CborError::MaxItemsExceeded)?;
                if needed > MAX_CBOR_ITEMS
                    || self
                        .items
                        .checked_add(needed)
                        .is_none_or(|n| n > MAX_CBOR_ITEMS)
                {
                    return Err(CborError::MaxItemsExceeded);
                }
                let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(len);
                for _ in 0..len {
                    let key = self.parse_value(depth + 1)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(CborError::DuplicateKey);
                    }
                    let value = self.parse_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let inner = self.parse_value(depth + 1)?;
                Ok(CborValue::Tag(val, Box::new(inner)))
            }
            7 => match val {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                23 => Ok(CborValue::Simple(23)),
                32..=255 => Ok(CborValue::Simple(val as u8)),
                _ => Err(CborError::InvalidSimple),
            },
            _ => Err(CborError::InvalidAdditionalInfo),
        }
    }
}

pub fn decode_cbor(data: &[u8]) -> Result<CborValue, CborError> {
    CborParser::new(data).parse()
}

/// Encode bytes using the Bitcoin/IPFS Base58btc alphabet.
pub fn base58btc_encode(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits = Vec::<u8>::new();
    for &byte in &input[leading_zeros..] {
        let mut carry = byte as u32;
        for digit in &mut digits {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &digit in digits.iter().rev() {
        out.push(BASE58_ALPHABET[digit as usize] as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidV0Error {
    InvalidLength(usize),
    UnsupportedMultihashPrefix(u8, u8),
    NotCidV0,
}

impl std::fmt::Display for CidV0Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(f, "CIDv0 multihash must be 34 bytes, got {len}"),
            Self::UnsupportedMultihashPrefix(a, b) => {
                write!(f, "unsupported multihash prefix 0x{a:02x}{b:02x}")
            }
            Self::NotCidV0 => f.write_str("encoded multihash is not a CIDv0"),
        }
    }
}

impl std::error::Error for CidV0Error {}

/// Convert a 34-byte SHA-256 multihash (`0x12 0x20 || digest`) to CIDv0.
pub fn cidv0_from_multihash(multihash: &[u8]) -> Result<String, CidV0Error> {
    if multihash.len() != 34 {
        return Err(CidV0Error::InvalidLength(multihash.len()));
    }
    if multihash[0] != 0x12 || multihash[1] != 0x20 {
        return Err(CidV0Error::UnsupportedMultihashPrefix(
            multihash[0],
            multihash[1],
        ));
    }
    let encoded = base58btc_encode(multihash);
    if !encoded.starts_with("Qm") {
        return Err(CidV0Error::NotCidV0);
    }
    Ok(encoded)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataForensics {
    pub offset: usize,
    pub cbor_len: usize,
    pub tail_len: usize,
    pub end_offset: usize,
    pub keys: Vec<String>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
    pub ipfs_multihash_hex: Option<String>,
    pub ipfs_cid: Option<String>,
    pub bzzr0_hex: Option<String>,
    pub bzzr1_hex: Option<String>,
    pub experimental: bool,
    pub vyper_integrity: Option<String>,
    pub unknown_keys: Vec<String>,
    pub unknown_fields: BTreeMap<String, CborValue>,
}

pub fn parse_metadata_payload(slice: &[u8], offset: usize) -> Result<MetadataForensics, CborError> {
    let value = decode_cbor(slice)?;
    let entries = match value {
        CborValue::Map(entries) => entries,
        _ => return Err(CborError::InvalidMetadataKey),
    };

    let mut keys = Vec::with_capacity(entries.len());
    let mut compiler = None;
    let mut compiler_version = None;
    let mut ipfs_multihash_hex = None;
    let mut ipfs_cid = None;
    let mut bzzr0_hex = None;
    let mut bzzr1_hex = None;
    let mut experimental = false;
    let mut vyper_integrity = None;
    let mut unknown_keys = Vec::new();
    let mut unknown_fields = BTreeMap::new();
    let mut has_known_key = false;

    for (key_value, value) in entries {
        let key = match key_value {
            CborValue::Text(text) => text,
            _ => return Err(CborError::InvalidMetadataKey),
        };
        if keys.contains(&key) {
            return Err(CborError::DuplicateKey);
        }
        keys.push(key.clone());
        match key.as_str() {
            "ipfs" => {
                has_known_key = true;
                let bytes = match value {
                    CborValue::Bytes(bytes) => bytes,
                    _ => return Err(CborError::InvalidMetadataValue("ipfs")),
                };
                // IPFS metadata entries are SHA-256 multihashes (CIDv0 payloads):
                // reject wrong lengths or non-0x1220 prefixes instead of half-accepting them.
                let cid = cidv0_from_multihash(&bytes)
                    .map_err(|_| CborError::InvalidMetadataValue("ipfs"))?;
                ipfs_multihash_hex = Some(format!("0x{}", hex::encode(&bytes)));
                ipfs_cid = Some(cid);
            }
            "bzzr0" => {
                has_known_key = true;
                let bytes = match value {
                    CborValue::Bytes(bytes) => bytes,
                    _ => return Err(CborError::InvalidMetadataValue("bzzr0")),
                };
                bzzr0_hex = Some(format!("0x{}", hex::encode(bytes)));
            }
            "bzzr1" => {
                has_known_key = true;
                let bytes = match value {
                    CborValue::Bytes(bytes) => bytes,
                    _ => return Err(CborError::InvalidMetadataValue("bzzr1")),
                };
                bzzr1_hex = Some(format!("0x{}", hex::encode(bytes)));
            }
            "solc" => {
                has_known_key = true;
                compiler = Some("solc".to_string());
                compiler_version = Some(match value {
                    CborValue::Bytes(bytes) if bytes.len() == 3 => {
                        format!("{}.{}.{}", bytes[0], bytes[1], bytes[2])
                    }
                    CborValue::Text(text) if !text.is_empty() => text,
                    _ => return Err(CborError::InvalidMetadataValue("solc")),
                });
            }
            "vyper" => {
                has_known_key = true;
                compiler = Some("vyper".to_string());
                compiler_version = Some(match value {
                    CborValue::Array(items) if !items.is_empty() && items.len() <= 8 => {
                        let mut parts = Vec::with_capacity(items.len());
                        for item in items {
                            match item {
                                CborValue::UInt(n) => parts.push(n.to_string()),
                                _ => return Err(CborError::InvalidMetadataValue("vyper")),
                            }
                        }
                        parts.join(".")
                    }
                    CborValue::Text(text) if !text.is_empty() => text,
                    _ => return Err(CborError::InvalidMetadataValue("vyper")),
                });
            }
            "experimental" => {
                has_known_key = true;
                experimental = match value {
                    CborValue::Bool(flag) => flag,
                    _ => return Err(CborError::InvalidMetadataValue("experimental")),
                };
            }
            "integrity" => {
                vyper_integrity = Some(match value {
                    CborValue::Bytes(bytes) => format!("0x{}", hex::encode(bytes)),
                    CborValue::Text(text) => text,
                    CborValue::Array(items) => {
                        let mut parts = Vec::with_capacity(items.len());
                        for item in items {
                            match item {
                                CborValue::UInt(n) => parts.push(n.to_string()),
                                _ => return Err(CborError::InvalidMetadataValue("integrity")),
                            }
                        }
                        parts.join(".")
                    }
                    _ => return Err(CborError::InvalidMetadataValue("integrity")),
                });
            }
            _ => {
                unknown_keys.push(key.clone());
                unknown_fields.insert(key, value);
            }
        }
    }

    if !has_known_key {
        return Err(CborError::MissingKnownKey);
    }
    if compiler.is_none()
        && (ipfs_multihash_hex.is_some() || bzzr0_hex.is_some() || bzzr1_hex.is_some())
    {
        compiler = Some("solc".to_string());
    }

    Ok(MetadataForensics {
        offset,
        cbor_len: slice.len(),
        tail_len: slice.len() + 2,
        end_offset: offset + slice.len() + 2,
        keys,
        compiler,
        compiler_version,
        ipfs_multihash_hex,
        ipfs_cid,
        bzzr0_hex,
        bzzr1_hex,
        experimental,
        vyper_integrity,
        unknown_keys,
        unknown_fields,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuxdataSection {
    pub metadata: MetadataForensics,
    pub is_outer: bool,
    pub trailing_immutables_len: usize,
    pub metadata_hash: String,
}

/// Locate all valid CBOR auxdata trailers in bytecode, including embedded
/// child-contract trailers inside factory bytecode. Trailer validation requires
/// exact 2-byte length framing, a fully consumed bounded CBOR map, and a known
/// compiler/metadata key.
pub fn scan_auxdata_sections(bytecode: &[u8]) -> Vec<AuxdataSection> {
    let mut sections = Vec::new();
    if bytecode.len() < 4 {
        return sections;
    }

    for end in 4..=bytecode.len() {
        let cbor_len = u16::from_be_bytes([bytecode[end - 2], bytecode[end - 1]]) as usize;
        if !(4..=MAX_AUXDATA_LEN).contains(&cbor_len) {
            continue;
        }
        let tail_len = cbor_len + 2;
        if tail_len > end {
            continue;
        }
        let offset = end - tail_len;
        let slice = &bytecode[offset..end - 2];
        let Some(first) = slice.first() else {
            continue;
        };
        if first >> 5 != 5 {
            continue;
        }
        let Ok(metadata) = parse_metadata_payload(slice, offset) else {
            continue;
        };
        let metadata_hash = evm_re::keccak256_hex(&bytecode[offset..end]);
        sections.push(AuxdataSection {
            metadata,
            is_outer: false,
            trailing_immutables_len: 0,
            metadata_hash,
        });
    }

    sections.sort_by_key(|section| (section.metadata.offset, section.metadata.cbor_len));

    if let Some(max_end) = sections
        .iter()
        .map(|section| section.metadata.end_offset)
        .max()
        && let Some(index) = sections
            .iter()
            .position(|section| section.metadata.end_offset == max_end)
    {
        let remaining = bytecode.len().saturating_sub(max_end);
        let is_vyper_immutable_tail = sections[index].metadata.compiler.as_deref() == Some("vyper")
            && remaining > 0
            && remaining % 32 == 0
            && remaining <= MAX_VYPER_IMMUTABLE_TAIL;
        if remaining == 0 || is_vyper_immutable_tail {
            sections[index].is_outer = true;
            sections[index].trailing_immutables_len = remaining;
        }
    }

    sections
}

pub fn outer_auxdata(bytecode: &[u8]) -> Option<AuxdataSection> {
    scan_auxdata_sections(bytecode)
        .into_iter()
        .find(|section| section.is_outer)
}

/// Strip only the outer auxdata trailer (plus any post-CBOR Vyper immutables).
pub fn strip_outer_auxdata(bytecode: &[u8]) -> (&[u8], Option<AuxdataSection>) {
    let outer = outer_auxdata(bytecode);
    let exec_end = outer
        .as_ref()
        .map(|section| section.metadata.offset)
        .unwrap_or(bytecode.len());
    (&bytecode[..exec_end], outer)
}

fn normalize_immutable_pushes(exec: &[u8]) -> (Vec<u8>, usize) {
    let mut normalized = exec.to_vec();
    let mut push_count = 0usize;
    for instruction in disassemble(exec) {
        let opcode = instruction.opcode.byte;
        if opcode == 0x73 || opcode == 0x7f {
            push_count += 1;
            let start = instruction.pc + 1;
            let end = (start + instruction.opcode.immediate_len as usize).min(exec.len());
            if start <= end && start < normalized.len() {
                for byte in &mut normalized[start..end] {
                    *byte = 0;
                }
            }
        }
    }
    (normalized, push_count)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractProvenance {
    pub raw_codehash: String,
    pub normalized_codehash: String,
    pub executable_len: usize,
    pub push20_push32_count: usize,
    pub outer_metadata: Option<MetadataForensics>,
    pub outer_metadata_hash: Option<String>,
    pub trailing_immutables_len: usize,
}

pub fn build_provenance(bytecode: &[u8]) -> ContractProvenance {
    let outer = outer_auxdata(bytecode);
    let exec_end = outer
        .as_ref()
        .map(|section| section.metadata.offset)
        .unwrap_or(bytecode.len());
    let exec = &bytecode[..exec_end];
    let (normalized, push20_push32_count) = normalize_immutable_pushes(exec);

    ContractProvenance {
        raw_codehash: evm_re::keccak256_hex(bytecode),
        normalized_codehash: evm_re::keccak256_hex(&normalized),
        executable_len: exec_end,
        push20_push32_count,
        outer_metadata: outer.as_ref().map(|section| section.metadata.clone()),
        outer_metadata_hash: outer.as_ref().map(|section| section.metadata_hash.clone()),
        trailing_immutables_len: outer
            .as_ref()
            .map(|section| section.trailing_immutables_len)
            .unwrap_or(0),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchClassification {
    FullMatch,
    PartialMatch,
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceComparison {
    pub classification: MatchClassification,
    pub metadata_differs: bool,
    pub immutables_differ_count: usize,
    pub raw_codehash_a: String,
    pub raw_codehash_b: String,
    pub normalized_codehash_a: String,
    pub normalized_codehash_b: String,
}

fn immutable_push_values(exec: &[u8]) -> Vec<(u8, Vec<u8>)> {
    disassemble(exec)
        .into_iter()
        .filter(|instruction| instruction.opcode.byte == 0x73 || instruction.opcode.byte == 0x7f)
        .map(|instruction| (instruction.opcode.byte, instruction.immediate))
        .collect()
}

fn count_immutable_diffs(a_exec: &[u8], b_exec: &[u8], a_tail: &[u8], b_tail: &[u8]) -> usize {
    let a_pushes = immutable_push_values(a_exec);
    let b_pushes = immutable_push_values(b_exec);
    let mut count = a_pushes.len().abs_diff(b_pushes.len());
    for (a_push, b_push) in a_pushes.iter().zip(b_pushes.iter()) {
        if a_push != b_push {
            count += 1;
        }
    }

    let a_slots = a_tail.len() / 32;
    let b_slots = b_tail.len() / 32;
    count += a_slots.abs_diff(b_slots);
    for index in 0..a_slots.min(b_slots) {
        let a_slot = &a_tail[index * 32..(index + 1) * 32];
        let b_slot = &b_tail[index * 32..(index + 1) * 32];
        if a_slot != b_slot {
            count += 1;
        }
    }
    count
}

pub fn compare_provenance(a: &[u8], b: &[u8]) -> ProvenanceComparison {
    let a_prov = build_provenance(a);
    let b_prov = build_provenance(b);
    let metadata_differs = a_prov.outer_metadata_hash != b_prov.outer_metadata_hash;

    let classification = if a == b {
        MatchClassification::FullMatch
    } else if a_prov.normalized_codehash == b_prov.normalized_codehash {
        MatchClassification::PartialMatch
    } else {
        MatchClassification::Mismatch
    };

    let immutables_differ_count = match classification {
        MatchClassification::PartialMatch => {
            let a_exec = &a[..a_prov.executable_len];
            let b_exec = &b[..b_prov.executable_len];
            let a_tail = &a[a.len() - a_prov.trailing_immutables_len..];
            let b_tail = &b[b.len() - b_prov.trailing_immutables_len..];
            count_immutable_diffs(a_exec, b_exec, a_tail, b_tail)
        }
        _ => 0,
    };

    ProvenanceComparison {
        classification,
        metadata_differs,
        immutables_differ_count,
        raw_codehash_a: a_prov.raw_codehash,
        raw_codehash_b: b_prov.raw_codehash,
        normalized_codehash_a: a_prov.normalized_codehash,
        normalized_codehash_b: b_prov.normalized_codehash,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicsReport {
    pub schema_version: u32,
    pub raw_len: usize,
    pub raw_codehash: String,
    pub executable_len: usize,
    pub normalized_codehash: String,
    pub push20_push32_count: usize,
    pub trailing_immutables_len: usize,
    pub outer_metadata_hash: Option<String>,
    pub outer_metadata: Option<MetadataForensics>,
    pub sections: Vec<AuxdataSection>,
}

pub fn build_forensics_report(bytecode: &[u8]) -> ForensicsReport {
    let sections = scan_auxdata_sections(bytecode);
    let outer = sections.iter().find(|section| section.is_outer).cloned();
    let exec_end = outer
        .as_ref()
        .map(|section| section.metadata.offset)
        .unwrap_or(bytecode.len());
    let exec = &bytecode[..exec_end];
    let (normalized, push20_push32_count) = normalize_immutable_pushes(exec);

    ForensicsReport {
        schema_version: 1,
        raw_len: bytecode.len(),
        raw_codehash: evm_re::keccak256_hex(bytecode),
        executable_len: exec_end,
        normalized_codehash: evm_re::keccak256_hex(&normalized),
        push20_push32_count,
        trailing_immutables_len: outer
            .as_ref()
            .map(|section| section.trailing_immutables_len)
            .unwrap_or(0),
        outer_metadata_hash: outer.as_ref().map(|section| section.metadata_hash.clone()),
        outer_metadata: outer.map(|section| section.metadata),
        sections,
    }
}

pub fn forensics_report_json(bytecode: &[u8]) -> String {
    let report = build_forensics_report(bytecode);
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
}

fn cbor_head(major: u8, value: u64) -> Vec<u8> {
    let prefix = major << 5;
    if value < 24 {
        vec![prefix | value as u8]
    } else if value <= 0xff {
        vec![prefix | 24, value as u8]
    } else if value <= 0xffff {
        let mut out = vec![prefix | 25];
        out.extend_from_slice(&(value as u16).to_be_bytes());
        out
    } else if value <= 0xffff_ffff {
        let mut out = vec![prefix | 26];
        out.extend_from_slice(&(value as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![prefix | 27];
        out.extend_from_slice(&value.to_be_bytes());
        out
    }
}

fn cbor_uint(value: u64) -> Vec<u8> {
    cbor_head(0, value)
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = cbor_head(3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = cbor_head(4, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn cbor_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend_from_slice(&cbor_text(key));
        out.extend_from_slice(value);
    }
    out
}

fn cbor_bool(value: bool) -> Vec<u8> {
    vec![if value { 0xf5 } else { 0xf4 }]
}

fn attach_cbor_tail(exec: &[u8], cbor: &[u8]) -> Vec<u8> {
    assert!(cbor.len() <= u16::MAX as usize);
    let mut out = exec.to_vec();
    out.extend_from_slice(cbor);
    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    out
}

fn ipfs_multihash(digest: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0x12, 0x20];
    out.extend_from_slice(digest);
    out
}

fn digest_from_hex(value: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(value, &mut out).expect("valid 32-byte hex digest");
    out
}

fn sample_solc_code() -> Vec<u8> {
    vec![
        0x60, 0x80, 0x60, 0x40, 0x52, 0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00,
        0xf3,
    ]
}

fn sample_immutable_code(address: &[u8; 20], salt: &[u8; 32]) -> Vec<u8> {
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    code.push(0x73);
    code.extend_from_slice(address);
    code.push(0x7f);
    code.extend_from_slice(salt);
    code.extend_from_slice(&[0x14, 0x15, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    code
}

fn solc_metadata(version: [u8; 3], digest: &[u8; 32]) -> Vec<u8> {
    cbor_map(&[
        ("ipfs", cbor_bytes(&ipfs_multihash(digest))),
        ("solc", cbor_bytes(&version)),
    ])
}

#[test]
fn base58btc_encodes_leading_zero_bytes() {
    assert_eq!(base58btc_encode(&[]), "");
    assert_eq!(base58btc_encode(&[0, 0, 0]), "111");
    assert_eq!(base58btc_encode(&[0, 0, 1]), "112");
    assert_eq!(base58btc_encode(b"hello"), "Cn8eVZg");
}

#[test]
fn cidv0_canonical_sha256_empty_and_known_empty_vector() {
    let sha_empty =
        digest_from_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let multihash = ipfs_multihash(&sha_empty);
    assert_eq!(
        hex::encode(&multihash),
        "1220e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        cidv0_from_multihash(&multihash).expect("valid CIDv0"),
        "QmdfTbBqBPQ7VNxZEYEj14VmRuZBkqFbiwReogJgS1zR1n"
    );

    // Well-known empty CIDv0 vector (multihash 0x1220 || bfccda...).
    let known = hex::decode("1220bfccda787baba32b59c78450ac3d20b633360b43992c77289f9ed46d843561e6")
        .expect("valid hex");
    assert_eq!(
        cidv0_from_multihash(&known).expect("valid CIDv0"),
        "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH"
    );
}

#[test]
fn cidv0_canonical_sha256_hello_vector() {
    let digest =
        digest_from_hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    let cid = cidv0_from_multihash(&ipfs_multihash(&digest)).expect("valid CIDv0");
    assert_eq!(cid, "QmRN6wdp1S2A5EtjW9A3M1vKSBuQQGcgvuhoMUoEz4iiT5");
    assert!(cid.starts_with("Qm"));
}

#[test]
fn cidv0_rejects_non_1220_and_wrong_length_multihashes() {
    assert_eq!(
        cidv0_from_multihash(&[0u8; 33]),
        Err(CidV0Error::InvalidLength(33))
    );
    let mut wrong_prefix = ipfs_multihash(&[0x11; 32]);
    wrong_prefix[0] = 0x13;
    assert_eq!(
        cidv0_from_multihash(&wrong_prefix),
        Err(CidV0Error::UnsupportedMultihashPrefix(0x13, 0x20))
    );
    let mut wrong_code = ipfs_multihash(&[0x11; 32]);
    wrong_code[1] = 0x22;
    assert_eq!(
        cidv0_from_multihash(&wrong_code),
        Err(CidV0Error::UnsupportedMultihashPrefix(0x12, 0x22))
    );
    assert!(!CidV0Error::InvalidLength(0).to_string().is_empty());
}

#[test]
fn decodes_solc_0_8_28_ipfs_and_solc_metadata() {
    let digest =
        digest_from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let cbor = solc_metadata([0, 8, 28], &digest);
    let code = attach_cbor_tail(&sample_solc_code(), &cbor);
    let sections = scan_auxdata_sections(&code);
    assert_eq!(sections.len(), 1);
    let section = &sections[0];
    assert!(section.is_outer);
    assert_eq!(section.trailing_immutables_len, 0);
    let meta = &section.metadata;
    assert_eq!(meta.offset, sample_solc_code().len());
    assert_eq!(meta.cbor_len, cbor.len());
    assert_eq!(meta.tail_len, cbor.len() + 2);
    assert_eq!(meta.end_offset, code.len());
    assert_eq!(meta.compiler.as_deref(), Some("solc"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.8.28"));
    assert_eq!(meta.keys, vec!["ipfs".to_string(), "solc".to_string()]);
    assert!(
        meta.ipfs_cid
            .as_deref()
            .is_some_and(|cid| cid.starts_with("Qm"))
    );
    assert_eq!(
        meta.ipfs_multihash_hex.as_deref(),
        Some(format!("0x1220{}", hex::encode(digest)).as_str())
    );
    assert!(!meta.experimental);
    assert_eq!(meta.vyper_integrity, None);
    assert_eq!(meta.bzzr0_hex, None);
    assert_eq!(meta.bzzr1_hex, None);
    assert!(meta.unknown_keys.is_empty());
    assert!(meta.unknown_fields.is_empty());
    assert_eq!(
        section.metadata_hash,
        evm_re::keccak256_hex(&code[meta.offset..])
    );
}

#[test]
fn decodes_solc_0_5_17_bzzr1_metadata() {
    let swarm = [0x5au8; 32];
    let cbor = cbor_map(&[
        ("bzzr1", cbor_bytes(&swarm)),
        ("solc", cbor_bytes(&[0, 5, 17])),
    ]);
    let code = attach_cbor_tail(&sample_solc_code(), &cbor);
    let meta = parse_metadata_payload(&cbor, sample_solc_code().len()).expect("valid metadata");
    assert_eq!(meta.compiler.as_deref(), Some("solc"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.5.17"));
    assert_eq!(
        meta.bzzr1_hex.as_deref(),
        Some(format!("0x{}", hex::encode(swarm)).as_str())
    );
    assert_eq!(meta.bzzr0_hex, None);
    assert_eq!(meta.ipfs_cid, None);
    // bzzr0-only and bzzr1-only maps still default to solc.
    let bzzr0_cbor = cbor_map(&[("bzzr0", cbor_bytes(&[0x33; 32]))]);
    let bzzr0 = parse_metadata_payload(&bzzr0_cbor, 0).expect("valid bzzr0 metadata");
    assert_eq!(bzzr0.compiler.as_deref(), Some("solc"));
    assert_eq!(
        bzzr0.bzzr0_hex.as_deref(),
        Some(format!("0x{}", "33".repeat(32)).as_str())
    );
    assert_eq!(
        outer_auxdata(&code).map(|s| s.metadata.offset),
        Some(sample_solc_code().len())
    );
}

#[test]
fn decodes_solc_0_6_12_ipfs_experimental_metadata() {
    let digest = [0x44u8; 32];
    let cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&ipfs_multihash(&digest))),
        ("solc", cbor_bytes(&[0, 6, 12])),
        ("experimental", cbor_bool(true)),
    ]);
    let code = attach_cbor_tail(&sample_solc_code(), &cbor);
    let meta = outer_auxdata(&code).expect("outer metadata").metadata;
    assert_eq!(meta.compiler_version.as_deref(), Some("0.6.12"));
    assert!(meta.experimental);
    assert_eq!(meta.keys.len(), 3);
    assert!(
        meta.ipfs_cid
            .as_deref()
            .is_some_and(|cid| cid.starts_with("Qm"))
    );
}

#[test]
fn decodes_solc_string_version_metadata() {
    let cbor = cbor_map(&[("solc", cbor_text("0.8.28"))]);
    let meta = parse_metadata_payload(&cbor, 0).expect("valid string solc version");
    assert_eq!(meta.compiler.as_deref(), Some("solc"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.8.28"));
}

#[test]
fn decodes_vyper_0_3_10_with_post_cbor_immutables() {
    let cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let mut code = attach_cbor_tail(&sample_solc_code(), &cbor);
    let cbor_end = code.len();
    code.extend_from_slice(&[0x11u8; 64]);

    let sections = scan_auxdata_sections(&code);
    assert_eq!(sections.len(), 1);
    let section = &sections[0];
    assert!(section.is_outer);
    assert_eq!(section.trailing_immutables_len, 64);
    assert_eq!(section.metadata.end_offset, cbor_end);
    assert_eq!(section.metadata.compiler.as_deref(), Some("vyper"));
    assert_eq!(section.metadata.compiler_version.as_deref(), Some("0.3.10"));

    let (stripped, outer) = strip_outer_auxdata(&code);
    assert_eq!(stripped, sample_solc_code().as_slice());
    assert_eq!(outer.expect("outer").trailing_immutables_len, 64);
}

#[test]
fn decodes_vyper_0_4_0_string_and_integrity() {
    let integrity = [0xabu8; 32];
    let cbor = cbor_map(&[
        ("vyper", cbor_text("0.4.0")),
        ("integrity", cbor_bytes(&integrity)),
        ("experimental", cbor_bool(false)),
    ]);
    let meta = parse_metadata_payload(&cbor, 0).expect("valid vyper integrity metadata");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.4.0"));
    assert_eq!(
        meta.vyper_integrity.as_deref(),
        Some(format!("0x{}", hex::encode(integrity)).as_str())
    );
    assert!(!meta.experimental);

    let array_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(4), cbor_uint(0)]),
    )]);
    let array_meta = parse_metadata_payload(&array_cbor, 0).expect("valid vyper array version");
    assert_eq!(array_meta.compiler_version.as_deref(), Some("0.4.0"));

    let text_integrity = cbor_map(&[
        ("vyper", cbor_text("0.4.0")),
        ("integrity", cbor_text("abc123")),
    ]);
    let text_meta = parse_metadata_payload(&text_integrity, 0).expect("valid text integrity");
    assert_eq!(text_meta.vyper_integrity.as_deref(), Some("abc123"));
}

#[test]
fn decodes_unknown_custom_keys_without_losing_values() {
    let cbor = cbor_map(&[
        ("solc", cbor_bytes(&[0, 8, 28])),
        (
            "custom",
            cbor_array(&[
                cbor_uint(7),
                vec![0x21], // -2
                cbor_text("label"),
                cbor_bool(true),
                vec![0xf6], // null
            ]),
        ),
    ]);
    let meta = parse_metadata_payload(&cbor, 0).expect("custom key metadata");
    assert_eq!(meta.unknown_keys, vec!["custom".to_string()]);
    let custom = meta.unknown_fields.get("custom").expect("custom value");
    match custom {
        CborValue::Array(items) => {
            assert_eq!(items[0], CborValue::UInt(7));
            assert_eq!(items[1], CborValue::NegInt(1));
            assert_eq!(items[2], CborValue::Text("label".to_string()));
            assert_eq!(items[3], CborValue::Bool(true));
            assert_eq!(items[4], CborValue::Null);
        }
        other => panic!("unexpected custom value: {other:?}"),
    }
}

#[test]
fn decodes_tagged_and_simple_cbor_values() {
    let tagged = decode_cbor(&[0xc0, 0x01]).expect("tag 0 wrapping uint 1");
    assert_eq!(tagged, CborValue::Tag(0, Box::new(CborValue::UInt(1))));
    let simple = decode_cbor(&[0xf8, 0x20]).expect("simple value 32");
    assert_eq!(simple, CborValue::Simple(32));
    let undefined = decode_cbor(&[0xf7]).expect("undefined/simple 23");
    assert_eq!(undefined, CborValue::Simple(23));
}

#[test]
fn cbor_rejects_trailing_bytes_inside_slice() {
    let mut cbor = cbor_map(&[("solc", cbor_bytes(&[0, 8, 28]))]);
    cbor.push(0x00);
    assert_eq!(decode_cbor(&cbor), Err(CborError::TrailingBytes));
    assert_eq!(
        parse_metadata_payload(&cbor, 0),
        Err(CborError::TrailingBytes)
    );

    // Exact-length framing must fail when the payload contains an extra byte.
    let bad = attach_cbor_tail(&sample_solc_code(), &cbor);
    assert!(scan_auxdata_sections(&bad).is_empty());

    // A clean map with an extra byte *after* the 2-byte length is not outer metadata.
    let clean = cbor_map(&[("solc", cbor_bytes(&[0, 8, 28]))]);
    let mut framed = sample_solc_code();
    framed.extend_from_slice(&clean);
    framed.extend_from_slice(&(clean.len() as u16).to_be_bytes());
    assert_eq!(
        outer_auxdata(&framed).map(|s| s.metadata.offset),
        Some(sample_solc_code().len())
    );
    framed.push(0x00);
    assert!(outer_auxdata(&framed).is_none());
}

#[test]
fn cbor_rejects_truncated_inputs_without_panics() {
    assert_eq!(decode_cbor(&[]), Err(CborError::UnexpectedEof));
    assert_eq!(decode_cbor(&[0x18]), Err(CborError::UnexpectedEof));
    assert_eq!(decode_cbor(&[0x19, 0x01]), Err(CborError::UnexpectedEof));
    assert_eq!(
        decode_cbor(&[0x44, 0x01, 0x02]),
        Err(CborError::UnexpectedEof)
    );
    assert_eq!(
        decode_cbor(&[0x5a, 0xff, 0xff, 0xff, 0xff]),
        Err(CborError::UnexpectedEof)
    );
    assert_eq!(decode_cbor(&[0x82, 0x01]), Err(CborError::UnexpectedEof));
    assert_eq!(
        decode_cbor(&[0xa2, 0x61, b'a', 0x01]),
        Err(CborError::UnexpectedEof)
    );
}

#[test]
fn cbor_rejects_non_canonical_and_indefinite_encodings() {
    assert_eq!(decode_cbor(&[0x18, 0x05]), Err(CborError::NonCanonical));
    assert_eq!(
        decode_cbor(&[0x19, 0x00, 0xff]),
        Err(CborError::NonCanonical)
    );
    assert_eq!(
        decode_cbor(&[0x1a, 0x00, 0x00, 0xff, 0xff]),
        Err(CborError::NonCanonical)
    );
    assert_eq!(
        decode_cbor(&[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]),
        Err(CborError::NonCanonical)
    );
    assert_eq!(decode_cbor(&[0x5f]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0x7f]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0x9f]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0xbf]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0x1c]), Err(CborError::InvalidAdditionalInfo));
    assert_eq!(decode_cbor(&[0x1d]), Err(CborError::InvalidAdditionalInfo));
    assert_eq!(decode_cbor(&[0x1e]), Err(CborError::InvalidAdditionalInfo));
}

#[test]
fn cbor_rejects_nested_depth_bombs() {
    let mut nested = vec![0x81u8; MAX_CBOR_DEPTH + 4];
    nested.push(0x00);
    assert_eq!(decode_cbor(&nested), Err(CborError::MaxDepthExceeded));

    // Exactly eight nested single-item arrays plus a scalar at depth 8 are allowed.
    let allowed = vec![0x81u8; MAX_CBOR_DEPTH]
        .into_iter()
        .chain(std::iter::once(0x00))
        .collect::<Vec<_>>();
    assert!(decode_cbor(&allowed).is_ok());

    // A 24 KiB nested-array bomb is rejected immediately without recursion blowup.
    let mut huge_bomb = vec![0x81u8; 24 * 1024];
    huge_bomb.push(0x00);
    let start = Instant::now();
    assert_eq!(decode_cbor(&huge_bomb), Err(CborError::MaxDepthExceeded));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn cbor_rejects_item_count_bombs() {
    let mut array = vec![0x98, 0x80]; // array(128)
    array.extend(std::iter::repeat_n(0x00u8, 128));
    assert_eq!(decode_cbor(&array), Err(CborError::MaxItemsExceeded));

    let mut small_array = vec![0x81, 0xf6];
    assert!(decode_cbor(&small_array).is_ok());
    small_array.push(0x00);
    assert_eq!(decode_cbor(&small_array), Err(CborError::TrailingBytes));

    // Declared huge array/map lengths are rejected before allocation/looping.
    assert_eq!(
        decode_cbor(&[0x9a, 0xff, 0xff, 0xff, 0xff]),
        Err(CborError::MaxItemsExceeded)
    );
    assert_eq!(
        decode_cbor(&[0xba, 0xff, 0xff, 0xff, 0xff]),
        Err(CborError::MaxItemsExceeded)
    );
}

#[test]
fn cbor_rejects_invalid_utf8_and_invalid_simple_values() {
    assert_eq!(
        decode_cbor(&[0x62, 0xff, 0xfe]),
        Err(CborError::InvalidUtf8)
    );
    assert_eq!(decode_cbor(&[0xf8, 0x1f]), Err(CborError::InvalidSimple));
    assert_eq!(decode_cbor(&[0xf8, 0x14]), Err(CborError::InvalidSimple));
    assert_eq!(
        decode_cbor(&[0xf9, 0x00, 0x00]),
        Err(CborError::InvalidAdditionalInfo)
    );
    assert_eq!(decode_cbor(&[0xfc]), Err(CborError::InvalidAdditionalInfo));
}

#[test]
fn metadata_rejects_malformed_field_types_and_missing_known_keys() {
    let missing = cbor_map(&[("custom", cbor_uint(1))]);
    assert_eq!(
        parse_metadata_payload(&missing, 0),
        Err(CborError::MissingKnownKey)
    );

    let wrong_ipfs = cbor_map(&[("ipfs", cbor_text("not-bytes"))]);
    assert_eq!(
        parse_metadata_payload(&wrong_ipfs, 0),
        Err(CborError::InvalidMetadataValue("ipfs"))
    );

    let wrong_solc = cbor_map(&[("solc", cbor_bytes(&[0, 8]))]);
    assert_eq!(
        parse_metadata_payload(&wrong_solc, 0),
        Err(CborError::InvalidMetadataValue("solc"))
    );

    let wrong_experimental = cbor_map(&[("experimental", cbor_uint(1))]);
    assert_eq!(
        parse_metadata_payload(&wrong_experimental, 0),
        Err(CborError::InvalidMetadataValue("experimental"))
    );

    let wrong_vyper = cbor_map(&[("vyper", cbor_uint(4))]);
    assert_eq!(
        parse_metadata_payload(&wrong_vyper, 0),
        Err(CborError::InvalidMetadataValue("vyper"))
    );

    let duplicate = cbor_map(&[
        ("solc", cbor_bytes(&[0, 8, 28])),
        ("solc", cbor_bytes(&[0, 8, 28])),
    ]);
    assert_eq!(
        parse_metadata_payload(&duplicate, 0),
        Err(CborError::DuplicateKey)
    );

    let non_text_key = [0xa1, 0x01, 0x02];
    assert_eq!(
        parse_metadata_payload(&non_text_key, 0),
        Err(CborError::InvalidMetadataKey)
    );

    let non_map = cbor_uint(1);
    assert_eq!(
        parse_metadata_payload(&non_map, 0),
        Err(CborError::InvalidMetadataKey)
    );
}

#[test]
fn scanner_extracts_inner_and_outer_factory_sections() {
    let child_digest = [0x01u8; 32];
    let outer_digest = [0x02u8; 32];
    let child_cbor = solc_metadata([0, 8, 28], &child_digest);
    let child_exec = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let child_bytecode = attach_cbor_tail(&child_exec, &child_cbor);

    let outer_cbor = solc_metadata([0, 8, 28], &outer_digest);
    let mut factory_exec = sample_solc_code();
    factory_exec.extend_from_slice(&child_bytecode);
    factory_exec.extend_from_slice(&[0x60, 0x00, 0x52, 0x00]);
    let factory = attach_cbor_tail(&factory_exec, &outer_cbor);

    let sections = scan_auxdata_sections(&factory);
    assert_eq!(sections.len(), 2);
    assert!(!sections[0].is_outer);
    assert!(sections[1].is_outer);
    assert_eq!(
        sections[0].metadata.offset,
        sample_solc_code().len() + child_exec.len()
    );
    assert_eq!(
        sections[0].metadata.compiler_version.as_deref(),
        Some("0.8.28")
    );
    assert_ne!(sections[0].metadata.ipfs_cid, sections[1].metadata.ipfs_cid);
    assert_eq!(
        sections[1].metadata.offset,
        factory.len() - outer_cbor.len() - 2
    );

    let outer = outer_auxdata(&factory).expect("outer factory trailer");
    assert_eq!(outer.metadata.offset, sections[1].metadata.offset);
    let (exec, stripped_outer) = strip_outer_auxdata(&factory);
    assert_eq!(exec.len(), outer.metadata.offset);
    assert_eq!(
        stripped_outer.expect("outer").metadata.offset,
        outer.metadata.offset
    );
    assert!(exec.ends_with(&[0x60, 0x00, 0x52, 0x00]));
}

#[test]
fn scanner_sorts_multiple_embedded_factory_sections() {
    let child_a = attach_cbor_tail(&[0x60, 0x00], &solc_metadata([0, 8, 20], &[0x11; 32]));
    let child_b = attach_cbor_tail(&[0x60, 0x01], &solc_metadata([0, 8, 21], &[0x22; 32]));
    let mut factory_exec = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    let child_a_offset = factory_exec.len();
    factory_exec.extend_from_slice(&child_a);
    let child_b_offset = factory_exec.len();
    factory_exec.extend_from_slice(&child_b);
    let factory = attach_cbor_tail(&factory_exec, &solc_metadata([0, 8, 28], &[0x33; 32]));

    let sections = scan_auxdata_sections(&factory);
    assert_eq!(sections.len(), 3);
    assert!(sections.windows(2).all(|pair| {
        (pair[0].metadata.offset, pair[0].metadata.cbor_len)
            < (pair[1].metadata.offset, pair[1].metadata.cbor_len)
    }));
    assert_eq!(sections[0].metadata.offset, child_a_offset + 2);
    assert_eq!(sections[1].metadata.offset, child_b_offset + 2);
    assert_eq!(
        sections.iter().filter(|section| section.is_outer).count(),
        1
    );
    assert!(sections[2].is_outer);
    assert_eq!(
        sections[0].metadata.compiler_version.as_deref(),
        Some("0.8.20")
    );
    assert_eq!(
        sections[1].metadata.compiler_version.as_deref(),
        Some("0.8.21")
    );
    assert_eq!(
        sections[2].metadata.compiler_version.as_deref(),
        Some("0.8.28")
    );
}

#[test]
fn scanner_rejects_random_bytes_and_invalid_length_framing() {
    let mut noise = Vec::new();
    for i in 0u8..255 {
        noise.push(i.wrapping_mul(37).wrapping_add(11));
    }
    noise.extend_from_slice(&[0xa2, 0x64, b'i', b'p', b'f', b's']);
    assert!(scan_auxdata_sections(&noise).is_empty());

    // Valid CBOR map, but missing a recognized compiler/metadata key.
    let unknown_map = attach_cbor_tail(&[0x60, 0x00], &cbor_map(&[("custom", cbor_uint(1))]));
    assert!(scan_auxdata_sections(&unknown_map).is_empty());

    // Valid CBOR with known key, but the trailing length is off by one.
    let cbor = solc_metadata([0, 8, 28], &[0x44; 32]);
    let mut bad_length = vec![0x60, 0x00];
    bad_length.extend_from_slice(&cbor);
    bad_length.extend_from_slice(&((cbor.len() - 1) as u16).to_be_bytes());
    assert!(scan_auxdata_sections(&bad_length).is_empty());

    // Truncated slice at the start of a CBOR map must not panic or match.
    let mut truncated = vec![0xa2, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08];
    truncated.extend_from_slice(&8u16.to_be_bytes());
    assert!(scan_auxdata_sections(&truncated).is_empty());
}

#[test]
fn scanner_rejects_overlong_0xffff_and_small_truncated_trailers() {
    let mut overlong = sample_solc_code();
    overlong.extend_from_slice(&[0xa0]);
    overlong.extend_from_slice(&0xffffu16.to_be_bytes());
    assert!(scan_auxdata_sections(&overlong).is_empty());

    // Length field claims far more than available bytecode.
    let mut tiny = vec![0x60, 0x00, 0xa1, 0x64, b's', b'o', b'l', b'c'];
    tiny.extend_from_slice(&100u16.to_be_bytes());
    assert!(scan_auxdata_sections(&tiny).is_empty());

    assert!(scan_auxdata_sections(&[]).is_empty());
    assert!(scan_auxdata_sections(&[0x00]).is_empty());
    assert!(scan_auxdata_sections(&[0x00, 0x00, 0x00, 0x00]).is_empty());
}

#[test]
fn scanner_recognizes_vyper_post_cbor_immutables_and_ignores_inner_only() {
    let vyper_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let mut code = attach_cbor_tail(&[0x60, 0x00, 0x00], &vyper_cbor);
    code.extend_from_slice(&[0x99u8; 32 * 3]);
    let outer = outer_auxdata(&code).expect("vyper outer trailer");
    assert!(outer.is_outer);
    assert_eq!(outer.trailing_immutables_len, 96);
    assert_eq!(outer.metadata.offset, 3);
    assert_eq!(outer.metadata.end_offset, code.len() - 96);

    // An embedded child trailer followed by non-32-byte-aligned factory code is not outer.
    let child = attach_cbor_tail(&[0x60, 0x00], &solc_metadata([0, 8, 28], &[0x55; 32]));
    let mut bytecode = vec![0x60, 0x80];
    bytecode.extend_from_slice(&child);
    bytecode.extend_from_slice(&[0x60, 0x00, 0x52]);
    let sections = scan_auxdata_sections(&bytecode);
    assert_eq!(sections.len(), 1);
    assert!(!sections[0].is_outer);
    assert!(outer_auxdata(&bytecode).is_none());
}

#[test]
fn provenance_full_match_for_identical_bytecode() {
    let digest = [0x77u8; 32];
    let code = attach_cbor_tail(&sample_solc_code(), &solc_metadata([0, 8, 28], &digest));
    let comparison = compare_provenance(&code, &code);
    assert_eq!(comparison.classification, MatchClassification::FullMatch);
    assert!(!comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 0);
    assert_eq!(comparison.raw_codehash_a, comparison.raw_codehash_b);
    assert_eq!(
        comparison.normalized_codehash_a,
        comparison.normalized_codehash_b
    );
    assert_eq!(comparison.raw_codehash_a, evm_re::keccak256_hex(&code));
}

#[test]
fn provenance_partial_match_when_only_ipfs_metadata_hash_differs() {
    let exec = sample_solc_code();
    let a = attach_cbor_tail(&exec, &solc_metadata([0, 8, 28], &[0xaa; 32]));
    let b = attach_cbor_tail(&exec, &solc_metadata([0, 8, 28], &[0xbb; 32]));
    let comparison = compare_provenance(&a, &b);
    assert_eq!(comparison.classification, MatchClassification::PartialMatch);
    assert!(comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 0);
    assert_ne!(comparison.raw_codehash_a, comparison.raw_codehash_b);
    assert_eq!(
        comparison.normalized_codehash_a,
        comparison.normalized_codehash_b
    );
}

#[test]
fn provenance_partial_match_when_only_immutable_push20_differs() {
    let digest = [0xccu8; 32];
    let metadata = solc_metadata([0, 8, 28], &digest);
    let a_exec = sample_immutable_code(&[0x11; 20], &[0x22; 32]);
    let b_exec = sample_immutable_code(&[0x33; 20], &[0x22; 32]);
    let a = attach_cbor_tail(&a_exec, &metadata);
    let b = attach_cbor_tail(&b_exec, &metadata);

    let a_prov = build_provenance(&a);
    let b_prov = build_provenance(&b);
    assert_eq!(a_prov.push20_push32_count, 2);
    assert_eq!(a_prov.push20_push32_count, b_prov.push20_push32_count);
    assert_eq!(a_prov.executable_len, a_exec.len());
    assert_eq!(a_prov.trailing_immutables_len, 0);
    assert!(a_prov.outer_metadata.is_some());
    assert_eq!(a_prov.outer_metadata_hash, b_prov.outer_metadata_hash);

    let comparison = compare_provenance(&a, &b);
    assert_eq!(comparison.classification, MatchClassification::PartialMatch);
    assert!(!comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 1);
    assert_eq!(
        comparison.normalized_codehash_a,
        comparison.normalized_codehash_b
    );
    assert_ne!(comparison.raw_codehash_a, comparison.raw_codehash_b);
}

#[test]
fn provenance_partial_match_counts_multiple_push_immutable_diffs() {
    let metadata = solc_metadata([0, 8, 28], &[0xdd; 32]);
    let a = attach_cbor_tail(&sample_immutable_code(&[0x01; 20], &[0x02; 32]), &metadata);
    let b = attach_cbor_tail(&sample_immutable_code(&[0x03; 20], &[0x04; 32]), &metadata);
    let comparison = compare_provenance(&a, &b);
    assert_eq!(comparison.classification, MatchClassification::PartialMatch);
    assert!(!comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 2);
}

#[test]
fn provenance_partial_match_for_vyper_post_cbor_immutables() {
    let vyper_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(3), cbor_uint(10)]),
    )]);
    let exec = sample_solc_code();
    let mut a = attach_cbor_tail(&exec, &vyper_cbor);
    let mut b = attach_cbor_tail(&exec, &vyper_cbor);
    a.extend_from_slice(&[0x01u8; 64]);
    b.extend_from_slice(&[0x01u8; 32]);
    b.extend_from_slice(&[0x02u8; 32]);

    let a_prov = build_provenance(&a);
    let b_prov = build_provenance(&b);
    assert_eq!(a_prov.trailing_immutables_len, 64);
    assert_eq!(b_prov.trailing_immutables_len, 64);
    assert_eq!(a_prov.executable_len, exec.len());

    let comparison = compare_provenance(&a, &b);
    assert_eq!(comparison.classification, MatchClassification::PartialMatch);
    assert!(!comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 1);
}

#[test]
fn provenance_mismatch_when_executable_logic_control_flow_differs() {
    let metadata = solc_metadata([0, 8, 28], &[0xee; 32]);
    let mut a_exec = sample_solc_code();
    a_exec.push(0x00);
    let mut b_exec = sample_solc_code();
    b_exec.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST; STOP
    let a = attach_cbor_tail(&a_exec, &metadata);
    let b = attach_cbor_tail(&b_exec, &metadata);

    let comparison = compare_provenance(&a, &b);
    assert_eq!(comparison.classification, MatchClassification::Mismatch);
    assert!(!comparison.metadata_differs);
    assert_eq!(comparison.immutables_differ_count, 0);
    assert_ne!(
        comparison.normalized_codehash_a,
        comparison.normalized_codehash_b
    );
}

#[test]
fn crosscheck_with_evm_re_analyze_for_solc_metadata() {
    let digest = [0x8au8; 32];
    let swarm = [0x7bu8; 32];
    let cbor = cbor_map(&[
        ("ipfs", cbor_bytes(&ipfs_multihash(&digest))),
        ("bzzr1", cbor_bytes(&swarm)),
        ("solc", cbor_bytes(&[0, 8, 28])),
        ("experimental", cbor_bool(true)),
    ]);
    let code = attach_cbor_tail(&sample_solc_code(), &cbor);

    let report = build_forensics_report(&code);
    let (analysis, instructions, _cfg) = evm_re::analyze_bytecode(&code);
    let meta = report.outer_metadata.as_ref().expect("outer metadata");
    let evm_meta = analysis.metadata.as_ref().expect("evm_re metadata");
    assert_eq!(analysis.codehash, report.raw_codehash);
    assert_eq!(analysis.raw_len, report.raw_len);
    assert_eq!(analysis.exec_len, report.executable_len);
    assert_eq!(analysis.exec_len, meta.offset);
    assert_eq!(evm_meta.offset, meta.offset);
    assert_eq!(evm_meta.tail_len, meta.tail_len);
    assert_eq!(evm_meta.compiler, meta.compiler);
    assert_eq!(evm_meta.compiler_version, meta.compiler_version);
    assert_eq!(evm_meta.ipfs_hex, meta.ipfs_multihash_hex);
    assert_eq!(evm_meta.swarm_hex, meta.bzzr1_hex);
    assert_eq!(evm_meta.experimental, meta.experimental);
    assert_eq!(evm_meta.keys, meta.keys);
    assert_eq!(instructions.len(), analysis.instruction_count);
}

#[test]
fn crosscheck_with_evm_re_analyze_for_vyper_post_cbor_immutables() {
    let cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(4), cbor_uint(0)]),
    )]);
    let exec = sample_solc_code();
    let mut code = attach_cbor_tail(&exec, &cbor);
    code.extend_from_slice(&[0x12u8; 64]);

    let report = build_forensics_report(&code);
    let (analysis, _instructions, _cfg) = evm_re::analyze_bytecode(&code);
    let meta = report.outer_metadata.as_ref().expect("outer metadata");
    let evm_meta = analysis.metadata.as_ref().expect("evm_re metadata");
    assert_eq!(analysis.exec_len, exec.len());
    assert_eq!(report.executable_len, exec.len());
    assert_eq!(evm_meta.offset, meta.offset);
    assert_eq!(evm_meta.compiler, meta.compiler);
    assert_eq!(evm_meta.compiler_version, meta.compiler_version);
    assert_eq!(
        evm_meta.tail_len,
        meta.tail_len + report.trailing_immutables_len
    );
    assert_eq!(report.trailing_immutables_len, 64);
    // Provenance normalization strips the whole metadata+immutable tail.
    let provenance = build_provenance(&code);
    assert_eq!(provenance.executable_len, exec.len());
    assert_eq!(provenance.normalized_codehash, evm_re::keccak256_hex(&exec));
}

#[test]
fn forensics_report_json_is_deterministic_and_complete() {
    let digest = [0x3cu8; 32];
    let cbor = solc_metadata([0, 8, 28], &digest);
    let child = attach_cbor_tail(&[0x60, 0x00], &solc_metadata([0, 6, 12], &[0x4d; 32]));
    let mut exec = sample_solc_code();
    exec.extend_from_slice(&child);
    let code = attach_cbor_tail(&exec, &cbor);

    let json_a = forensics_report_json(&code);
    let json_b = forensics_report_json(&code);
    assert_eq!(json_a, json_b);

    let value: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON report");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["raw_len"], code.len());
    assert_eq!(value["raw_codehash"], evm_re::keccak256_hex(&code).as_str());
    assert_eq!(value["sections"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        value["outer_metadata"]["ipfs_cid"]
            .as_str()
            .map(|cid| cid.starts_with("Qm")),
        Some(true)
    );
    assert_eq!(
        value["outer_metadata"]["compiler_version"],
        serde_json::Value::String("0.8.28".to_string())
    );

    let report = build_forensics_report(&code);
    assert_eq!(report.sections.len(), 2);
    assert_eq!(
        report.outer_metadata_hash.as_deref(),
        Some(report.sections[1].metadata_hash.as_str())
    );
    let reparsed: ForensicsReport =
        serde_json::from_str(&json_a).expect("report round-trips through JSON");
    assert_eq!(reparsed, report);
}

#[test]
fn adversarial_24k_random_inputs_stay_bounded_and_panic_free() {
    let mut hostile = vec![0u8; 24 * 1024];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for byte in &mut hostile {
        state ^= state << 7;
        state ^= state >> 9;
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d);
        *byte = state as u8;
    }
    // Inject tempting map headers and length suffixes throughout.
    for chunk in hostile.chunks_mut(37) {
        if chunk.len() >= 4 {
            chunk[0] = 0xa2;
            chunk[1] = 0x64;
            chunk[2] = b'i';
            chunk[3] = b'p';
        }
    }

    let start = Instant::now();
    let sections = scan_auxdata_sections(&hostile);
    let provenance = build_provenance(&hostile);
    let json = forensics_report_json(&hostile);
    let _ = decode_cbor(&hostile);
    let _ = sections;
    assert!(!json.is_empty());
    assert!(provenance.executable_len <= hostile.len());
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn adversarial_24k_many_valid_auxdata_sections_stay_under_latency_bound() {
    let cbor = solc_metadata([0, 8, 28], &[0x5e; 32]);
    let unit = attach_cbor_tail(&[], &cbor);
    let repeats = (24 * 1024) / unit.len();
    let mut flood = Vec::with_capacity(unit.len() * repeats);
    for _ in 0..repeats {
        flood.extend_from_slice(&unit);
    }
    assert!(flood.len() >= 24 * 1024 - unit.len());

    let start = Instant::now();
    let sections = scan_auxdata_sections(&flood);
    let report = build_forensics_report(&flood);
    assert_eq!(sections.len(), repeats);
    assert_eq!(report.sections.len(), repeats);
    assert!(report.sections.iter().any(|section| section.is_outer));
    // Every embedded section parses cleanly as full 0.8.28 metadata.
    assert!(sections.iter().all(|section| {
        section.metadata.compiler_version.as_deref() == Some("0.8.28")
            && section.metadata.ipfs_cid.is_some()
    }));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn cbor_rejects_all_reserved_additional_infos_and_indefinite_forms() {
    for major in 0u8..8 {
        let prefix = major << 5;
        for info in 28u8..=30 {
            assert_eq!(
                decode_cbor(&[prefix | info]),
                Err(CborError::InvalidAdditionalInfo),
                "major {major} info {info}"
            );
        }
        assert_eq!(
            decode_cbor(&[prefix | 31]),
            Err(CborError::IndefiniteLength),
            "major {major} info 31"
        );
    }
    assert_eq!(decode_cbor(&[0xbf, 0xff]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0x9f, 0xff]), Err(CborError::IndefiniteLength));
    assert_eq!(decode_cbor(&[0xff]), Err(CborError::IndefiniteLength));
}

#[test]
fn cbor_rejects_u64_max_length_bombs_without_panic_or_oom() {
    let max_len_bytes = [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_len_bytes), Err(CborError::UnexpectedEof));
    let max_len_text = [0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_len_text), Err(CborError::UnexpectedEof));
    let max_array = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_array), Err(CborError::MaxItemsExceeded));
    let max_map = [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_map), Err(CborError::MaxItemsExceeded));

    // The same extreme u64 encoding is still valid for scalar integers.
    let max_uint = [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_uint), Ok(CborValue::UInt(u64::MAX)));
    let max_neg = [0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(decode_cbor(&max_neg), Ok(CborValue::NegInt(u64::MAX)));

    // Framed as metadata with a u16 length, the decoder still fails cleanly.
    let bomb = vec![
        0xa1, 0x64, b'i', b'p', b'f', b's', 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    let mut code = sample_solc_code();
    code.extend_from_slice(&bomb);
    code.extend_from_slice(&(bomb.len() as u16).to_be_bytes());
    assert!(scan_auxdata_sections(&code).is_empty());
}

#[test]
fn cbor_rejects_invalid_utf8_text_strings_without_panics() {
    let bad_sequences: &[&[u8]] = &[
        &[0x62, 0xff, 0xfe],
        &[0x61, 0x80],
        &[0x62, 0xc0, 0xaf],
        &[0x63, 0xed, 0xa0, 0x80],
        &[0x64, 0xf4, 0x90, 0x80, 0x80],
        &[0x62, 0xe2, 0x82],
    ];
    for bytes in bad_sequences {
        assert_eq!(
            decode_cbor(bytes),
            Err(CborError::InvalidUtf8),
            "bytes {bytes:02x?}"
        );
    }
    let bad_map = [0xa1, 0x62, 0xff, 0xfe, 0x00];
    assert_eq!(decode_cbor(&bad_map), Err(CborError::InvalidUtf8));
    assert_eq!(
        decode_cbor(&[0x64, 0xf0, 0x9f, 0x98, 0x80]),
        Ok(CborValue::Text("\u{1f600}".to_string()))
    );
}

#[test]
fn cbor_rejects_duplicate_map_keys_at_any_depth() {
    let duplicate_text = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
    assert_eq!(decode_cbor(&duplicate_text), Err(CborError::DuplicateKey));
    let duplicate_array_key = [0xa2, 0x80, 0x01, 0x80, 0x02];
    assert_eq!(
        decode_cbor(&duplicate_array_key),
        Err(CborError::DuplicateKey)
    );

    let nested_duplicate = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
    let cbor = cbor_map(&[
        ("solc", cbor_bytes(&[0, 8, 28])),
        ("custom", nested_duplicate.to_vec()),
    ]);
    assert_eq!(
        parse_metadata_payload(&cbor, 0),
        Err(CborError::DuplicateKey)
    );
}

#[test]
fn base58btc_leading_zero_and_canonical_cidv0_vectors() {
    assert_eq!(base58btc_encode(&[]), "");
    assert_eq!(base58btc_encode(&[0]), "1");
    assert_eq!(base58btc_encode(&[0, 0]), "11");
    assert_eq!(base58btc_encode(&[0, 0, 0]), "111");
    assert_eq!(base58btc_encode(&[0, 0, 1]), "112");
    assert_eq!(base58btc_encode(&[0, 0, 0, 0]), "1111");
    assert_eq!(base58btc_encode(&[1]), "2");
    assert_eq!(base58btc_encode(b"hello"), "Cn8eVZg");

    // 0x1220 || sha256("") is a canonical CIDv0 payload.
    let sha_empty =
        digest_from_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(
        cidv0_from_multihash(&ipfs_multihash(&sha_empty)).expect("valid CIDv0"),
        "QmdfTbBqBPQ7VNxZEYEj14VmRuZBkqFbiwReogJgS1zR1n"
    );

    // QmbFMke1... is the CIDv0 for the multihash 0x1220bfccda... (not sha256("")).
    let known = hex::decode("1220bfccda787baba32b59c78450ac3d20b633360b43992c77289f9ed46d843561e6")
        .expect("valid hex");
    assert_eq!(
        cidv0_from_multihash(&known).expect("valid CIDv0"),
        "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH"
    );

    assert_eq!(cidv0_from_multihash(&[]), Err(CidV0Error::InvalidLength(0)));
    assert_eq!(
        cidv0_from_multihash(&[0u8; 35]),
        Err(CidV0Error::InvalidLength(35))
    );
}

#[test]
fn metadata_rejects_invalid_ipfs_multihash_lengths_and_prefixes() {
    let short = cbor_map(&[("ipfs", cbor_bytes(&[0x12, 0x20, 0x00]))]);
    assert_eq!(
        parse_metadata_payload(&short, 0),
        Err(CborError::InvalidMetadataValue("ipfs"))
    );

    let mut long_bytes = vec![0x12, 0x20];
    long_bytes.extend_from_slice(&[0u8; 33]);
    assert_eq!(long_bytes.len(), 35);
    let long = cbor_map(&[("ipfs", cbor_bytes(&long_bytes))]);
    assert_eq!(
        parse_metadata_payload(&long, 0),
        Err(CborError::InvalidMetadataValue("ipfs"))
    );

    let mut bad_prefix = ipfs_multihash(&[0x44; 32]);
    bad_prefix[0] = 0x13;
    let wrong_prefix = cbor_map(&[("ipfs", cbor_bytes(&bad_prefix))]);
    assert_eq!(
        parse_metadata_payload(&wrong_prefix, 0),
        Err(CborError::InvalidMetadataValue("ipfs"))
    );

    let mut bad_digest_len = ipfs_multihash(&[0x44; 32]);
    bad_digest_len[1] = 0x22;
    let wrong_digest_len = cbor_map(&[("ipfs", cbor_bytes(&bad_digest_len))]);
    assert_eq!(
        parse_metadata_payload(&wrong_digest_len, 0),
        Err(CborError::InvalidMetadataValue("ipfs"))
    );

    // Invalid IPFS payloads must not be accepted as scanner auxdata sections.
    let mut code = sample_solc_code();
    code.extend_from_slice(&short);
    code.extend_from_slice(&(short.len() as u16).to_be_bytes());
    assert!(scan_auxdata_sections(&code).is_empty());
}

#[test]
fn scanner_does_not_confuse_crafted_push32_trailer_with_outer_auxdata() {
    let digest = [0x9au8; 32];
    let real_cbor = solc_metadata([0, 8, 28], &digest);
    let crafted_cbor = cbor_map(&[("solc", cbor_bytes(&[0, 6, 12]))]);
    let mut crafted_tail = crafted_cbor.clone();
    crafted_tail.extend_from_slice(&(crafted_cbor.len() as u16).to_be_bytes());
    assert!(crafted_tail.len() <= 32);

    let mut exec = sample_solc_code();
    let push32_pc = exec.len();
    exec.push(0x7f);
    let mut immediate = [0u8; 32];
    immediate[..crafted_tail.len()].copy_from_slice(&crafted_tail);
    exec.extend_from_slice(&immediate);
    exec.extend_from_slice(&[0x00, 0x52, 0x00]);
    let code = attach_cbor_tail(&exec, &real_cbor);

    let sections = scan_auxdata_sections(&code);
    assert!(
        sections
            .iter()
            .any(|section| section.metadata.offset == push32_pc + 1)
    );
    let outer = outer_auxdata(&code).expect("real outer trailer");
    assert!(outer.is_outer);
    assert_eq!(outer.metadata.offset, exec.len());
    assert_eq!(outer.metadata.compiler_version.as_deref(), Some("0.8.28"));
    assert_eq!(
        outer.metadata.ipfs_multihash_hex.as_deref(),
        Some(format!("0x1220{}", hex::encode(digest)).as_str())
    );
    assert_eq!(sections.iter().filter(|s| s.is_outer).count(), 1);
    assert!(
        sections
            .iter()
            .filter(|s| !s.is_outer)
            .all(|s| s.metadata.end_offset <= exec.len())
    );
    let (stripped, outer) = strip_outer_auxdata(&code);
    assert_eq!(stripped, exec.as_slice());
    assert_eq!(outer.expect("outer").metadata.offset, exec.len());
    assert_eq!(build_provenance(&code).executable_len, exec.len());
}

#[test]
fn provenance_vyper_post_cbor_immutables_one_two_and_four_slots() {
    let vyper_cbor = cbor_map(&[(
        "vyper",
        cbor_array(&[cbor_uint(0), cbor_uint(4), cbor_uint(0)]),
    )]);
    let mut exec = sample_solc_code();
    exec.extend_from_slice(&[0x60, 0x00, 0x52, 0x00]);

    for slots in [1usize, 2, 4] {
        let tail_len = slots * 32;
        let mut a_tail = vec![0xabu8; tail_len];
        for (index, byte) in a_tail.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(3).wrapping_add(1);
        }
        let mut b_tail = a_tail.clone();
        b_tail[0] ^= 0xff;

        let mut a = attach_cbor_tail(&exec, &vyper_cbor);
        a.extend_from_slice(&a_tail);
        let mut b = attach_cbor_tail(&exec, &vyper_cbor);
        b.extend_from_slice(&b_tail);

        let outer = outer_auxdata(&a).expect("vyper outer trailer");
        assert!(outer.is_outer);
        assert_eq!(outer.trailing_immutables_len, tail_len);
        assert_eq!(outer.metadata.offset, exec.len());
        assert_eq!(outer.metadata.end_offset, exec.len() + vyper_cbor.len() + 2);
        assert_eq!(outer.metadata.compiler.as_deref(), Some("vyper"));
        assert_eq!(outer.metadata.compiler_version.as_deref(), Some("0.4.0"));

        let a_prov = build_provenance(&a);
        let b_prov = build_provenance(&b);
        assert_eq!(a_prov.executable_len, exec.len());
        assert_eq!(b_prov.executable_len, exec.len());
        assert_eq!(a_prov.trailing_immutables_len, tail_len);
        assert_eq!(b_prov.trailing_immutables_len, tail_len);

        let comparison = compare_provenance(&a, &b);
        assert_eq!(comparison.classification, MatchClassification::PartialMatch);
        assert!(!comparison.metadata_differs);
        assert_eq!(comparison.immutables_differ_count, 1);
        assert_eq!(
            comparison.normalized_codehash_a,
            comparison.normalized_codehash_b
        );
        assert_ne!(comparison.raw_codehash_a, comparison.raw_codehash_b);
    }
}

#[test]
fn provenance_mismatch_for_selector_jump_target_and_push1_diffs() {
    let metadata = solc_metadata([0, 8, 28], &[0x6au8; 32]);

    let with_selector = |selector: [u8; 4]| {
        let mut code = vec![0x63];
        code.extend_from_slice(&selector);
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x00]);
        code
    };
    let selector_a = attach_cbor_tail(&with_selector([0x12, 0x34, 0x56, 0x78]), &metadata);
    let selector_b = attach_cbor_tail(&with_selector([0xde, 0xad, 0xbe, 0xef]), &metadata);
    let selector_cmp = compare_provenance(&selector_a, &selector_b);
    assert_eq!(selector_cmp.classification, MatchClassification::Mismatch);
    assert!(!selector_cmp.metadata_differs);
    assert_eq!(selector_cmp.immutables_differ_count, 0);
    assert_ne!(
        selector_cmp.normalized_codehash_a,
        selector_cmp.normalized_codehash_b
    );

    let with_jump_target = |target: [u8; 2]| {
        let mut code = vec![0x61];
        code.extend_from_slice(&target);
        code.extend_from_slice(&[0x56, 0x5b, 0x00]);
        code
    };
    let jump_a = attach_cbor_tail(&with_jump_target([0x00, 0x10]), &metadata);
    let jump_b = attach_cbor_tail(&with_jump_target([0x00, 0x20]), &metadata);
    let jump_cmp = compare_provenance(&jump_a, &jump_b);
    assert_eq!(jump_cmp.classification, MatchClassification::Mismatch);
    assert!(!jump_cmp.metadata_differs);
    assert_eq!(jump_cmp.immutables_differ_count, 0);
    assert_ne!(
        jump_cmp.normalized_codehash_a,
        jump_cmp.normalized_codehash_b
    );

    let push1_a = attach_cbor_tail(&[0x60, 0x01, 0x00], &metadata);
    let push1_b = attach_cbor_tail(&[0x60, 0x02, 0x00], &metadata);
    let push1_cmp = compare_provenance(&push1_a, &push1_b);
    assert_eq!(push1_cmp.classification, MatchClassification::Mismatch);
    assert!(!push1_cmp.metadata_differs);
    assert_eq!(push1_cmp.immutables_differ_count, 0);
}

#[test]
fn forensics_report_json_escapes_hostile_unknown_keys_and_values() {
    let hostile_key = "weird\"key\\\n\t\u{0001}\u{1f600}";
    let hostile_value = "line1\nline2\r\t\"quoted\"\\slash\u{0007}\u{2028}";
    let cbor = cbor_map(&[
        ("solc", cbor_text("0.8.28")),
        (hostile_key, cbor_text(hostile_value)),
    ]);
    let code = attach_cbor_tail(&sample_solc_code(), &cbor);
    let json = forensics_report_json(&code);
    assert!(!json.contains('\u{0001}'));
    let value: serde_json::Value = serde_json::from_str(&json).expect("escaped JSON parses");
    assert_eq!(value["outer_metadata"]["unknown_keys"][0], hostile_key);
    let reparsed: ForensicsReport =
        serde_json::from_str(&json).expect("escaped report round-trips");
    let meta = reparsed.outer_metadata.expect("outer metadata");
    assert_eq!(meta.unknown_keys, vec![hostile_key.to_string()]);
    assert_eq!(
        meta.unknown_fields.get(hostile_key),
        Some(&CborValue::Text(hostile_value.to_string()))
    );
}

#[test]
fn adversarial_empty_single_byte_all_zero_and_24k_inputs_are_fast() {
    for input in [&[][..], &[0x00][..], &[0x60][..], &[0x7f][..], &[0xff][..]] {
        let start = Instant::now();
        let sections = scan_auxdata_sections(input);
        let provenance = build_provenance(input);
        let json = forensics_report_json(input);
        assert!(sections.is_empty());
        assert_eq!(provenance.executable_len, input.len());
        assert_eq!(provenance.trailing_immutables_len, 0);
        let _: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    let all_zero = vec![0u8; 24 * 1024];
    let start = Instant::now();
    assert!(scan_auxdata_sections(&all_zero).is_empty());
    let provenance = build_provenance(&all_zero);
    assert_eq!(provenance.executable_len, all_zero.len());
    assert_eq!(provenance.push20_push32_count, 0);
    let json = forensics_report_json(&all_zero);
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(value["raw_len"], all_zero.len());
    assert_eq!(value["sections"].as_array().map(Vec::len), Some(0));
    assert!(start.elapsed() < Duration::from_secs(1));

    let all_push20 = vec![0x73u8; 24 * 1024];
    let start = Instant::now();
    let provenance = build_provenance(&all_push20);
    assert_eq!(provenance.executable_len, all_push20.len());
    assert!(provenance.push20_push32_count > 0);
    let json = forensics_report_json(&all_push20);
    let _: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert!(start.elapsed() < Duration::from_secs(1));
}
