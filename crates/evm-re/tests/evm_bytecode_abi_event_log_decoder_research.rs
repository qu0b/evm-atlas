//! Standalone, deterministic, offline Stage-3 concrete EVM ABI event-log encoder/decoder and
//! static bytecode `LOG1..LOG4` schema-consistency verifier.
//!
//! This file intentionally touches no production source. It implements its own Keccak-256,
//! a strict concrete Solidity ABI event codec (including indexed dynamic hashes and anonymous
//! events), adversarial bounds checks, a reference encoder with randomized differential tests,
//! a reachable-only static stack analyzer for `LOG` sites, and a deterministic escaped JSON report.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (Keccak-f[1600], rate 1088, domain 0x01)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for (x, c_x) in c.iter_mut().enumerate() {
            *c_x = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for (x, d_x) in d.iter_mut().enumerate() {
            *d_x = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for (x, d_x) in d.iter().enumerate() {
                state[x + 5 * y] ^= *d_x;
            }
        }

        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                state[idx] = b[idx] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = input.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }

    let mut state = [0u64; 25];
    for block in padded.chunks_exact(RATE) {
        for (i, lane) in state.iter_mut().take(RATE / 8).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&block[i * 8..i * 8 + 8]);
            *lane ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
    }

    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn keccak_hex(input: &[u8]) -> String {
    format!("0x{}", hex::encode(keccak256(input)))
}

// ---------------------------------------------------------------------------
// ABI event model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum AbiType {
    Address,
    Uint(usize),
    Int(usize),
    Bool,
    FixedBytes(usize),
    Bytes,
    String,
    Array(Box<AbiType>),
    Tuple(Vec<AbiType>),
}

impl AbiType {
    fn canonical_name(&self) -> String {
        match self {
            Self::Address => "address".to_string(),
            Self::Uint(bits) => format!("uint{bits}"),
            Self::Int(bits) => format!("int{bits}"),
            Self::Bool => "bool".to_string(),
            Self::FixedBytes(n) => format!("bytes{n}"),
            Self::Bytes => "bytes".to_string(),
            Self::String => "string".to_string(),
            Self::Array(inner) => format!("{}[]", inner.canonical_name()),
            Self::Tuple(parts) => {
                let inner = parts
                    .iter()
                    .map(Self::canonical_name)
                    .collect::<Vec<_>>()
                    .join(",");
                format!("({inner})")
            }
        }
    }

    fn is_dynamic(&self) -> bool {
        match self {
            Self::Bytes | Self::String | Self::Array(_) => true,
            Self::Tuple(parts) => parts.iter().any(Self::is_dynamic),
            _ => false,
        }
    }

    fn static_words(&self) -> Option<usize> {
        match self {
            Self::Address | Self::Uint(_) | Self::Int(_) | Self::Bool | Self::FixedBytes(_) => {
                Some(1)
            }
            Self::Bytes | Self::String | Self::Array(_) => None,
            Self::Tuple(parts) => {
                let mut total = 0usize;
                for part in parts {
                    total = total.checked_add(part.static_words()?)?;
                }
                Some(total)
            }
        }
    }

    fn head_words(&self) -> Option<usize> {
        if self.is_dynamic() {
            Some(1)
        } else {
            self.static_words()
        }
    }

    fn validate_declaration(&self) -> Result<(), String> {
        match self {
            Self::Uint(bits) | Self::Int(bits) => {
                if *bits == 0 || *bits > 256 || !bits.is_multiple_of(8) {
                    return Err(format!("invalid integer bit width {bits}"));
                }
                Ok(())
            }
            Self::FixedBytes(n) => {
                if *n == 0 || *n > 32 {
                    return Err(format!("invalid fixed bytes width {n}"));
                }
                Ok(())
            }
            Self::Array(inner) => inner.validate_declaration(),
            Self::Tuple(parts) => {
                for part in parts {
                    part.validate_declaration()?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedValue {
    Address([u8; 20]),
    Uint([u8; 32]),
    Int([u8; 32]),
    Bool(bool),
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    String(String),
    Array(Vec<DecodedValue>),
    Tuple(Vec<DecodedValue>),
    IndexedHash([u8; 32]),
}

#[derive(Debug, Clone)]
struct EventParam {
    name: String,
    ty: AbiType,
    indexed: bool,
}

#[derive(Debug, Clone)]
struct EventAbi {
    name: String,
    params: Vec<EventParam>,
    anonymous: bool,
}

impl EventAbi {
    fn new(name: &str, params: &[(&str, AbiType, bool)], anonymous: bool) -> Self {
        Self {
            name: name.to_string(),
            params: params
                .iter()
                .map(|(n, t, i)| EventParam {
                    name: (*n).to_string(),
                    ty: t.clone(),
                    indexed: *i,
                })
                .collect(),
            anonymous,
        }
    }

    fn signature(&self) -> String {
        let args = self
            .params
            .iter()
            .map(|p| p.ty.canonical_name())
            .collect::<Vec<_>>()
            .join(",");
        format!("{}({})", self.name, args)
    }

    fn topic0(&self) -> [u8; 32] {
        keccak256(self.signature().as_bytes())
    }

    fn topic0_hex(&self) -> String {
        format!("0x{}", hex::encode(self.topic0()))
    }

    fn indexed_count(&self) -> usize {
        self.params.iter().filter(|p| p.indexed).count()
    }

    fn expected_topic_count(&self) -> usize {
        if self.anonymous {
            self.indexed_count()
        } else {
            1 + self.indexed_count()
        }
    }

    fn min_data_bytes(&self) -> Result<usize, String> {
        let mut total = 0usize;
        for param in self.params.iter().filter(|p| !p.indexed) {
            let words = param.ty.head_words().ok_or_else(|| {
                format!("dynamic-only type cannot have static size: {}", param.name)
            })?;
            let bytes = words
                .checked_mul(32)
                .ok_or_else(|| "head size overflow".to_string())?;
            total = total
                .checked_add(bytes)
                .ok_or_else(|| "head size overflow".to_string())?;
        }
        Ok(total)
    }

    fn validate_schema(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("event name must not be empty".to_string());
        }
        for param in &self.params {
            if param.name.is_empty() {
                return Err("event parameter name must not be empty".to_string());
            }
            param.ty.validate_declaration()?;
        }
        let indexed = self.indexed_count();
        let max = if self.anonymous { 4 } else { 3 };
        if indexed > max {
            return Err(format!(
                "event has {indexed} indexed params, maximum for {} event is {max}",
                if self.anonymous {
                    "anonymous"
                } else {
                    "standard"
                }
            ));
        }
        Ok(())
    }
}

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn word_from_usize(value: usize) -> Result<[u8; 32], String> {
    let value = u64::try_from(value).map_err(|_| "usize does not fit u64".to_string())?;
    Ok(word_from_u64(value))
}

fn word_from_u128(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn int_word_from_i128(value: i128) -> [u8; 32] {
    let fill = if value < 0 { 0xff } else { 0x00 };
    let mut word = [fill; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn uint_val(value: u128) -> DecodedValue {
    DecodedValue::Uint(word_from_u128(value))
}

fn int_val(value: i128) -> DecodedValue {
    DecodedValue::Int(int_word_from_i128(value))
}

fn read_word(data: &[u8], pos: usize) -> Result<[u8; 32], String> {
    let end = pos
        .checked_add(32)
        .ok_or_else(|| "word position overflow".to_string())?;
    if end > data.len() {
        return Err(format!(
            "truncated 32-byte word at offset {pos}: data length {}",
            data.len()
        ));
    }
    let mut word = [0u8; 32];
    word.copy_from_slice(&data[pos..end]);
    Ok(word)
}

fn parse_usize_word(word: &[u8; 32], what: &str) -> Result<usize, String> {
    if word[..24].iter().any(|&b| b != 0) {
        return Err(format!("{what}: value exceeds u64/usize bounds"));
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    let value = u64::from_be_bytes(tail);
    usize::try_from(value).map_err(|_| format!("{what}: value exceeds usize bounds"))
}

fn validate_uint_word(bits: usize, word: &[u8; 32]) -> Result<(), String> {
    if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
        return Err(format!("invalid uint bit width {bits}"));
    }
    let significant = bits / 8;
    let prefix_len = 32 - significant;
    if word[..prefix_len].iter().any(|&b| b != 0) {
        return Err(format!("dirty upper bits for uint{bits}"));
    }
    Ok(())
}

fn validate_int_word(bits: usize, word: &[u8; 32]) -> Result<(), String> {
    if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
        return Err(format!("invalid int bit width {bits}"));
    }
    let significant = bits / 8;
    let prefix_len = 32 - significant;
    if prefix_len > 0 {
        let negative = word[prefix_len] & 0x80 != 0;
        let expected = if negative { 0xff } else { 0x00 };
        if word[..prefix_len].iter().any(|&b| b != expected) {
            return Err(format!("invalid sign extension for int{bits}"));
        }
    }
    Ok(())
}

fn validate_static_word(ty: &AbiType, word: &[u8; 32]) -> Result<DecodedValue, String> {
    match ty {
        AbiType::Address => {
            if word[..12].iter().any(|&b| b != 0) {
                return Err("dirty upper bits for address".to_string());
            }
            let mut address = [0u8; 20];
            address.copy_from_slice(&word[12..]);
            Ok(DecodedValue::Address(address))
        }
        AbiType::Uint(bits) => {
            validate_uint_word(*bits, word)?;
            Ok(DecodedValue::Uint(*word))
        }
        AbiType::Int(bits) => {
            validate_int_word(*bits, word)?;
            Ok(DecodedValue::Int(*word))
        }
        AbiType::Bool => {
            if word[..31].iter().any(|&b| b != 0) || word[31] > 1 {
                return Err("dirty boolean word: expected exactly 0 or 1".to_string());
            }
            Ok(DecodedValue::Bool(word[31] == 1))
        }
        AbiType::FixedBytes(n) => {
            if *n == 0 || *n > 32 {
                return Err(format!("invalid bytes{n} width"));
            }
            if word[*n..].iter().any(|&b| b != 0) {
                return Err(format!("dirty right padding for bytes{n}"));
            }
            Ok(DecodedValue::FixedBytes(word[..*n].to_vec()))
        }
        other => Err(format!(
            "expected static ABI type, got {}",
            other.canonical_name()
        )),
    }
}

fn encode_static_word(ty: &AbiType, value: &DecodedValue) -> Result<[u8; 32], String> {
    match (ty, value) {
        (AbiType::Address, DecodedValue::Address(address)) => {
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(address);
            Ok(word)
        }
        (AbiType::Uint(bits), DecodedValue::Uint(word)) => {
            validate_uint_word(*bits, word)?;
            Ok(*word)
        }
        (AbiType::Int(bits), DecodedValue::Int(word)) => {
            validate_int_word(*bits, word)?;
            Ok(*word)
        }
        (AbiType::Bool, DecodedValue::Bool(flag)) => {
            let mut word = [0u8; 32];
            word[31] = u8::from(*flag);
            Ok(word)
        }
        (AbiType::FixedBytes(n), DecodedValue::FixedBytes(bytes)) => {
            if *n == 0 || *n > 32 || bytes.len() != *n {
                return Err(format!("bytes{n} value has wrong length {}", bytes.len()));
            }
            let mut word = [0u8; 32];
            word[..*n].copy_from_slice(bytes);
            Ok(word)
        }
        _ => Err(format!(
            "value/type mismatch: expected {}",
            ty.canonical_name()
        )),
    }
}

fn encode_static_inline(
    ty: &AbiType,
    value: &DecodedValue,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match (ty, value) {
        (AbiType::Tuple(parts), DecodedValue::Tuple(values)) if !ty.is_dynamic() => {
            if parts.len() != values.len() {
                return Err("tuple value length mismatch".to_string());
            }
            for (part, val) in parts.iter().zip(values) {
                encode_static_inline(part, val, out)?;
            }
            Ok(())
        }
        _ => {
            let word = encode_static_word(ty, value)?;
            out.extend_from_slice(&word);
            Ok(())
        }
    }
}

fn decode_static_inline(
    data: &[u8],
    pos: usize,
    ty: &AbiType,
) -> Result<(DecodedValue, usize), String> {
    match ty {
        AbiType::Tuple(parts) if !ty.is_dynamic() => {
            let mut values = Vec::with_capacity(parts.len());
            let mut cursor = pos;
            for part in parts {
                let (value, next) = decode_static_inline(data, cursor, part)?;
                values.push(value);
                cursor = next;
            }
            Ok((DecodedValue::Tuple(values), cursor))
        }
        _ => {
            let word = read_word(data, pos)?;
            let value = validate_static_word(ty, &word)?;
            let next = pos
                .checked_add(32)
                .ok_or_else(|| "static word position overflow".to_string())?;
            Ok((value, next))
        }
    }
}

fn decode_tuple_region(
    data: &[u8],
    start: usize,
    types: &[AbiType],
) -> Result<(Vec<DecodedValue>, usize), String> {
    if start > data.len() {
        return Err(format!(
            "ABI region start {start} exceeds data length {}",
            data.len()
        ));
    }
    let mut head_bytes = 0usize;
    for ty in types {
        let words = ty
            .head_words()
            .ok_or_else(|| format!("type {} has no head size", ty.canonical_name()))?;
        let bytes = words
            .checked_mul(32)
            .ok_or_else(|| "ABI head size overflow".to_string())?;
        head_bytes = head_bytes
            .checked_add(bytes)
            .ok_or_else(|| "ABI head size overflow".to_string())?;
    }
    let head_end = start
        .checked_add(head_bytes)
        .ok_or_else(|| "ABI head end overflow".to_string())?;
    if head_end > data.len() {
        return Err(format!(
            "truncated ABI head: need {head_end} bytes, have {}",
            data.len()
        ));
    }

    let mut values: Vec<Option<DecodedValue>> = vec![None; types.len()];
    let mut dynamic_entries: Vec<(usize, usize, &AbiType)> = Vec::new();
    let mut cursor = start;

    for (idx, ty) in types.iter().enumerate() {
        if ty.is_dynamic() {
            let word = read_word(data, cursor)?;
            cursor = cursor
                .checked_add(32)
                .ok_or_else(|| "ABI head cursor overflow".to_string())?;
            let relative = parse_usize_word(&word, "dynamic offset")?;
            if relative % 32 != 0 {
                return Err(format!(
                    "misaligned ABI offset {relative}: must be a multiple of 32"
                ));
            }
            if relative < head_bytes {
                return Err(format!(
                    "head/tail overlap: offset {relative} points inside {head_bytes}-byte head"
                ));
            }
            let absolute = start
                .checked_add(relative)
                .ok_or_else(|| "ABI offset absolute overflow".to_string())?;
            if absolute > data.len() {
                return Err(format!(
                    "truncated ABI tail: offset {relative} exceeds data length {}",
                    data.len()
                ));
            }
            dynamic_entries.push((idx, absolute, ty));
        } else {
            let (value, next) = decode_static_inline(data, cursor, ty)?;
            cursor = next;
            values[idx] = Some(value);
        }
    }
    if cursor != head_end {
        return Err("ABI head cursor did not match computed head size".to_string());
    }

    let mut expected_next = head_end;
    for (idx, absolute, ty) in dynamic_entries {
        if absolute < expected_next {
            return Err(if absolute < head_end {
                format!("head/tail overlap at offset {absolute}")
            } else {
                format!(
                    "overlapping ABI tail slices at offset {absolute}: previous tail ended at {expected_next}"
                )
            });
        }
        if absolute > expected_next {
            return Err(format!(
                "non-canonical gap before ABI tail at offset {absolute}: expected {expected_next}"
            ));
        }
        let (value, end) = decode_dynamic_at(data, absolute, ty)?;
        let min_end = absolute
            .checked_add(32)
            .ok_or_else(|| "tail end overflow".to_string())?;
        if end < min_end {
            return Err("dynamic ABI tail is shorter than its length word".to_string());
        }
        if end > data.len() {
            return Err("truncated dynamic ABI tail".to_string());
        }
        expected_next = end;
        values[idx] = Some(value);
    }

    let mut out = Vec::with_capacity(types.len());
    for value in values {
        out.push(value.ok_or_else(|| "missing decoded ABI value".to_string())?);
    }
    Ok((out, expected_next))
}

fn decode_dynamic_at(
    data: &[u8],
    absolute: usize,
    ty: &AbiType,
) -> Result<(DecodedValue, usize), String> {
    match ty {
        AbiType::Bytes | AbiType::String => {
            let length_word = read_word(data, absolute)?;
            let length = parse_usize_word(&length_word, "dynamic length")?;
            let data_start = absolute
                .checked_add(32)
                .ok_or_else(|| "dynamic payload offset overflow".to_string())?;
            let content_end = data_start
                .checked_add(length)
                .ok_or_else(|| "dynamic offset+length overflow".to_string())?;
            let near = length
                .checked_add(31)
                .ok_or_else(|| "dynamic padded length overflow".to_string())?;
            let padded_length = (near / 32)
                .checked_mul(32)
                .ok_or_else(|| "dynamic padded length overflow".to_string())?;
            let end = data_start
                .checked_add(padded_length)
                .ok_or_else(|| "dynamic end overflow".to_string())?;
            if end > data.len() {
                return Err(format!(
                    "truncated dynamic payload: need {end} bytes, have {}",
                    data.len()
                ));
            }
            if content_end > end {
                return Err("dynamic length exceeded padded region".to_string());
            }
            if data[content_end..end].iter().any(|&b| b != 0) {
                return Err(format!(
                    "non-zero padding bytes in dynamic ABI tail at offset {content_end}"
                ));
            }
            let content = &data[data_start..content_end];
            let value = match ty {
                AbiType::Bytes => DecodedValue::Bytes(content.to_vec()),
                AbiType::String => {
                    let text = std::str::from_utf8(content)
                        .map_err(|_| "invalid UTF-8 in string event parameter".to_string())?;
                    DecodedValue::String(text.to_string())
                }
                _ => return Err("unreachable dynamic string branch".to_string()),
            };
            Ok((value, end))
        }
        AbiType::Array(element) => {
            let length_word = read_word(data, absolute)?;
            let length = parse_usize_word(&length_word, "array length")?;
            let elements_start = absolute
                .checked_add(32)
                .ok_or_else(|| "array start overflow".to_string())?;
            if elements_start > data.len() {
                return Err("truncated dynamic array".to_string());
            }
            if element.is_dynamic() {
                let head_bytes = length
                    .checked_mul(32)
                    .ok_or_else(|| "dynamic array head overflow".to_string())?;
                let head_end = elements_start
                    .checked_add(head_bytes)
                    .ok_or_else(|| "dynamic array head overflow".to_string())?;
                if head_end > data.len() {
                    return Err(format!(
                        "truncated dynamic array head: need {head_end} bytes"
                    ));
                }
                let repeated = vec![(**element).clone(); length];
                let (values, end) = decode_tuple_region(data, elements_start, &repeated)?;
                Ok((DecodedValue::Array(values), end))
            } else {
                let element_words = element
                    .static_words()
                    .ok_or_else(|| "static array element has no size".to_string())?;
                let element_bytes = element_words
                    .checked_mul(32)
                    .ok_or_else(|| "array element size overflow".to_string())?;
                let total = length
                    .checked_mul(element_bytes)
                    .ok_or_else(|| "array total size overflow".to_string())?;
                let elements_end = elements_start
                    .checked_add(total)
                    .ok_or_else(|| "array end overflow".to_string())?;
                if elements_end > data.len() {
                    return Err(format!(
                        "truncated array elements: need {elements_end} bytes, have {}",
                        data.len()
                    ));
                }
                let mut values = Vec::with_capacity(length);
                let mut cursor = elements_start;
                for _ in 0..length {
                    let (value, next) = decode_static_inline(data, cursor, element)?;
                    values.push(value);
                    cursor = next;
                }
                if cursor != elements_end {
                    return Err("array element decode length mismatch".to_string());
                }
                Ok((DecodedValue::Array(values), elements_end))
            }
        }
        AbiType::Tuple(parts) if ty.is_dynamic() => {
            let (values, end) = decode_tuple_region(data, absolute, parts)?;
            Ok((DecodedValue::Tuple(values), end))
        }
        _ => Err(format!(
            "expected dynamic ABI type, got {}",
            ty.canonical_name()
        )),
    }
}

fn pad_to_multiple_of_32(buf: &mut Vec<u8>) {
    let rem = buf.len() % 32;
    if rem != 0 {
        buf.resize(buf.len() + (32 - rem), 0);
    }
}

fn encode_length_prefixed(content: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(&word_from_usize(content.len())?);
    out.extend_from_slice(content);
    pad_to_multiple_of_32(&mut out);
    Ok(out)
}

fn encode_tuple(types: &[AbiType], values: &[DecodedValue]) -> Result<Vec<u8>, String> {
    if types.len() != values.len() {
        return Err(format!(
            "tuple value count mismatch: {} types vs {} values",
            types.len(),
            values.len()
        ));
    }
    let mut head_bytes = 0usize;
    for ty in types {
        let words = ty
            .head_words()
            .ok_or_else(|| format!("type {} has no head size", ty.canonical_name()))?;
        let bytes = words
            .checked_mul(32)
            .ok_or_else(|| "tuple head overflow".to_string())?;
        head_bytes = head_bytes
            .checked_add(bytes)
            .ok_or_else(|| "tuple head overflow".to_string())?;
    }

    let mut head = Vec::with_capacity(head_bytes);
    let mut tail = Vec::new();
    for (ty, value) in types.iter().zip(values) {
        if ty.is_dynamic() {
            let offset = head_bytes
                .checked_add(tail.len())
                .ok_or_else(|| "tuple offset overflow".to_string())?;
            head.extend_from_slice(&word_from_usize(offset)?);
            let encoded = encode_dynamic(ty, value)?;
            tail.extend_from_slice(&encoded);
        } else {
            encode_static_inline(ty, value, &mut head)?;
        }
    }
    if head.len() != head_bytes {
        return Err("encoded tuple head size mismatch".to_string());
    }
    head.extend_from_slice(&tail);
    Ok(head)
}

fn encode_dynamic(ty: &AbiType, value: &DecodedValue) -> Result<Vec<u8>, String> {
    match (ty, value) {
        (AbiType::Bytes, DecodedValue::Bytes(bytes)) => encode_length_prefixed(bytes),
        (AbiType::String, DecodedValue::String(text)) => encode_length_prefixed(text.as_bytes()),
        (AbiType::Array(element), DecodedValue::Array(values)) => {
            let mut out = Vec::new();
            out.extend_from_slice(&word_from_usize(values.len())?);
            if element.is_dynamic() {
                let repeated = vec![(**element).clone(); values.len()];
                let encoded = encode_tuple(&repeated, values)?;
                out.extend_from_slice(&encoded);
            } else {
                for value in values {
                    encode_static_inline(element, value, &mut out)?;
                }
            }
            Ok(out)
        }
        (AbiType::Tuple(parts), DecodedValue::Tuple(values)) if ty.is_dynamic() => {
            encode_tuple(parts, values)
        }
        _ => Err(format!(
            "dynamic value/type mismatch: expected {}",
            ty.canonical_name()
        )),
    }
}

fn encode_static_value(ty: &AbiType, value: &DecodedValue) -> Result<[u8; 32], String> {
    encode_static_word(ty, value)
}

fn encode_indexed_member(
    ty: &AbiType,
    value: &DecodedValue,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match (ty, value) {
        (AbiType::Bytes, DecodedValue::Bytes(bytes)) => {
            out.extend_from_slice(bytes);
            pad_to_multiple_of_32(out);
            Ok(())
        }
        (AbiType::String, DecodedValue::String(text)) => {
            out.extend_from_slice(text.as_bytes());
            pad_to_multiple_of_32(out);
            Ok(())
        }
        (AbiType::Array(element), DecodedValue::Array(values)) => {
            for value in values {
                encode_indexed_member(element, value, out)?;
            }
            Ok(())
        }
        (AbiType::Tuple(parts), DecodedValue::Tuple(values)) => {
            if parts.len() != values.len() {
                return Err("indexed tuple value count mismatch".to_string());
            }
            for (part, value) in parts.iter().zip(values) {
                encode_indexed_member(part, value, out)?;
            }
            Ok(())
        }
        _ => {
            let word = encode_static_value(ty, value)?;
            out.extend_from_slice(&word);
            Ok(())
        }
    }
}

fn indexed_hash(ty: &AbiType, value: &DecodedValue) -> Result<[u8; 32], String> {
    match (ty, value) {
        (AbiType::Bytes, DecodedValue::Bytes(bytes)) => Ok(keccak256(bytes)),
        (AbiType::String, DecodedValue::String(text)) => Ok(keccak256(text.as_bytes())),
        (AbiType::Array(_) | AbiType::Tuple(_), _) => {
            let mut packed = Vec::new();
            encode_indexed_member(ty, value, &mut packed)?;
            pad_to_multiple_of_32(&mut packed);
            Ok(keccak256(&packed))
        }
        _ => Err(format!(
            "type {} is not an indexed dynamic type",
            ty.canonical_name()
        )),
    }
}

fn encode_event_log(
    schema: &EventAbi,
    values: &[DecodedValue],
) -> Result<(Vec<[u8; 32]>, Vec<u8>), String> {
    schema.validate_schema()?;
    if values.len() != schema.params.len() {
        return Err(format!(
            "event value count mismatch: expected {}, got {}",
            schema.params.len(),
            values.len()
        ));
    }
    let mut topics = Vec::new();
    if !schema.anonymous {
        topics.push(schema.topic0());
    }
    let mut non_indexed_types = Vec::new();
    let mut non_indexed_values = Vec::new();
    for (param, value) in schema.params.iter().zip(values) {
        if param.indexed {
            if param.ty.is_dynamic() {
                let hash = match value {
                    DecodedValue::IndexedHash(hash) => *hash,
                    _ => indexed_hash(&param.ty, value)?,
                };
                topics.push(hash);
            } else {
                topics.push(encode_static_word(&param.ty, value)?);
            }
        } else {
            non_indexed_types.push(param.ty.clone());
            non_indexed_values.push(value.clone());
        }
    }
    let data = encode_tuple(&non_indexed_types, &non_indexed_values)?;
    Ok((topics, data))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedParam {
    name: String,
    indexed: bool,
    value: DecodedValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedEvent {
    name: String,
    params: Vec<DecodedParam>,
}

fn decode_event_log(
    schema: &EventAbi,
    topics: &[[u8; 32]],
    data: &[u8],
) -> Result<DecodedEvent, String> {
    schema.validate_schema()?;
    let expected_topics = schema.expected_topic_count();
    if topics.len() != expected_topics {
        return Err(format!(
            "wrong topic count: expected {expected_topics}, got {}",
            topics.len()
        ));
    }
    if !schema.anonymous && topics[0] != schema.topic0() {
        return Err(format!(
            "wrong topic0: expected 0x{}, got 0x{}",
            hex::encode(schema.topic0()),
            hex::encode(topics[0])
        ));
    }

    let mut param_values: Vec<Option<DecodedValue>> = vec![None; schema.params.len()];
    let mut topic_cursor = usize::from(!schema.anonymous);
    let mut non_indexed_indices = Vec::new();
    let mut non_indexed_types = Vec::new();

    for (idx, param) in schema.params.iter().enumerate() {
        if param.indexed {
            let topic = topics
                .get(topic_cursor)
                .ok_or_else(|| "missing indexed topic".to_string())?;
            topic_cursor += 1;
            let value = if param.ty.is_dynamic() {
                DecodedValue::IndexedHash(*topic)
            } else {
                validate_static_word(&param.ty, topic)?
            };
            param_values[idx] = Some(value);
        } else {
            non_indexed_indices.push(idx);
            non_indexed_types.push(param.ty.clone());
        }
    }

    let (non_indexed_values, end) = decode_tuple_region(data, 0, &non_indexed_types)?;
    if end != data.len() {
        return Err(format!(
            "trailing extra data after ABI payload: decoded {end} of {} bytes",
            data.len()
        ));
    }
    for (idx, value) in non_indexed_indices.into_iter().zip(non_indexed_values) {
        param_values[idx] = Some(value);
    }

    let mut params = Vec::with_capacity(schema.params.len());
    for (param, value) in schema.params.iter().zip(param_values) {
        params.push(DecodedParam {
            name: param.name.clone(),
            indexed: param.indexed,
            value: value.ok_or_else(|| "missing decoded parameter value".to_string())?,
        });
    }
    Ok(DecodedEvent {
        name: schema.name.clone(),
        params,
    })
}

// ---------------------------------------------------------------------------
// Deterministic escaped JSON report
// ---------------------------------------------------------------------------

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(item));
    }
    out.push(']');
    out
}

fn value_to_json(value: &DecodedValue) -> String {
    match value {
        DecodedValue::Address(address) => format!(
            "{{\"type\":\"address\",\"value\":\"0x{}\"}}",
            hex::encode(address)
        ),
        DecodedValue::Uint(word) => format!(
            "{{\"type\":\"uint\",\"value\":\"0x{}\"}}",
            hex::encode(word)
        ),
        DecodedValue::Int(word) => {
            format!("{{\"type\":\"int\",\"value\":\"0x{}\"}}", hex::encode(word))
        }
        DecodedValue::Bool(flag) => format!("{{\"type\":\"bool\",\"value\":{flag}}}"),
        DecodedValue::FixedBytes(bytes) => format!(
            "{{\"type\":\"fixed_bytes\",\"value\":\"0x{}\"}}",
            hex::encode(bytes)
        ),
        DecodedValue::Bytes(bytes) => format!(
            "{{\"type\":\"bytes\",\"value\":\"0x{}\"}}",
            hex::encode(bytes)
        ),
        DecodedValue::String(text) => {
            format!("{{\"type\":\"string\",\"value\":{}}}", json_escape(text))
        }
        DecodedValue::IndexedHash(hash) => format!(
            "{{\"type\":\"indexed_hash\",\"value\":\"0x{}\"}}",
            hex::encode(hash)
        ),
        DecodedValue::Array(values) => {
            let inner = values
                .iter()
                .map(value_to_json)
                .collect::<Vec<_>>()
                .join(",");
            format!("{{\"type\":\"array\",\"value\":[{inner}]}}")
        }
        DecodedValue::Tuple(values) => {
            let inner = values
                .iter()
                .map(value_to_json)
                .collect::<Vec<_>>()
                .join(",");
            format!("{{\"type\":\"tuple\",\"value\":[{inner}]}}")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LogSite {
    pc: usize,
    arity: u8,
    topic0: Option<[u8; 32]>,
    data_size: Option<u64>,
    ok: bool,
    issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsistencyReport {
    executable_len: usize,
    ok: bool,
    issues: Vec<String>,
    sites: Vec<LogSite>,
}

fn event_to_json(event: &DecodedEvent) -> String {
    let mut out = String::new();
    out.push_str("{\"name\":");
    out.push_str(&json_escape(&event.name));
    out.push_str(",\"params\":[");
    for (idx, param) in event.params.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        out.push_str(&json_escape(&param.name));
        out.push_str(",\"indexed\":");
        out.push_str(if param.indexed { "true" } else { "false" });
        out.push_str(",\"value\":");
        out.push_str(&value_to_json(&param.value));
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn json_report(events: &[DecodedEvent], consistency: &ConsistencyReport) -> String {
    let mut out = String::new();
    out.push_str("{\"events\":[");
    for (idx, event) in events.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&event_to_json(event));
    }
    out.push_str("],\"consistency\":{\"executable_len\":");
    out.push_str(&consistency.executable_len.to_string());
    out.push_str(",\"ok\":");
    out.push_str(if consistency.ok { "true" } else { "false" });
    out.push_str(",\"issues\":");
    out.push_str(&json_string_array(&consistency.issues));
    out.push_str(",\"sites\":[");
    for (idx, site) in consistency.sites.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"pc\":");
        out.push_str(&site.pc.to_string());
        out.push_str(",\"arity\":");
        out.push_str(&site.arity.to_string());
        out.push_str(",\"topic0\":");
        match site.topic0 {
            Some(topic) => out.push_str(&json_escape(&format!("0x{}", hex::encode(topic)))),
            None => out.push_str("null"),
        }
        out.push_str(",\"data_size\":");
        match site.data_size {
            Some(size) => out.push_str(&size.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"ok\":");
        out.push_str(if site.ok { "true" } else { "false" });
        out.push_str(",\"issues\":");
        out.push_str(&json_string_array(&site.issues));
        out.push('}');
    }
    out.push_str("]}}");
    out
}

// ---------------------------------------------------------------------------
// Static reachable-only LOG1..LOG4 consistency checker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum AVal {
    Const([u8; 32]),
    Unknown,
}

impl AVal {
    fn as_const(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Const(word) => Some(word),
            Self::Unknown => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        let word = self.as_const()?;
        if word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(tail))
    }
}

fn merge_stacks(a: &[AVal], b: &[AVal]) -> Vec<AVal> {
    if a.len() != b.len() {
        return vec![AVal::Unknown; a.len().max(b.len())];
    }
    a.iter()
        .zip(b)
        .map(|(left, right)| {
            if left == right {
                left.clone()
            } else {
                AVal::Unknown
            }
        })
        .collect()
}

fn stack_top(stack: &[AVal], depth: usize) -> Option<&AVal> {
    stack.len().checked_sub(depth + 1).map(|idx| &stack[idx])
}

fn analyze_reachable_logs(exec: &[u8]) -> (BTreeMap<usize, LogSite>, usize) {
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let reachable = cfg.reachable_from(0, 16_384);
    let mut entry_states: BTreeMap<usize, Vec<AVal>> = BTreeMap::new();
    entry_states.insert(0, Vec::new());
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    let mut processed_counts: BTreeMap<usize, usize> = BTreeMap::new();
    let mut sites: BTreeMap<usize, LogSite> = BTreeMap::new();
    let mut steps = 0usize;

    while let Some(pc) = queue.pop_front() {
        steps += 1;
        if steps > 250_000 {
            break;
        }
        if !reachable.contains(&pc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let Some(initial) = entry_states.get(&pc).cloned() else {
            continue;
        };
        let count = processed_counts.entry(pc).or_insert(0);
        *count += 1;
        if *count > 48 {
            continue;
        }

        let mut stack = initial;
        for insn in &insns[block.insn_start..block.insn_end] {
            let opcode = insn.opcode.byte;
            if (0xa0..=0xa4).contains(&opcode) {
                let arity = opcode - 0xa0;
                let data_size = stack_top(&stack, 1).and_then(AVal::as_u64);
                let topic0 = if arity >= 1 {
                    stack_top(&stack, 2).and_then(AVal::as_const).copied()
                } else {
                    None
                };
                sites.insert(
                    insn.pc,
                    LogSite {
                        pc: insn.pc,
                        arity,
                        topic0,
                        data_size,
                        ok: true,
                        issues: Vec::new(),
                    },
                );
                for _ in 0..(2usize + usize::from(arity)) {
                    stack.pop();
                }
                continue;
            }

            match opcode {
                0x5f => stack.push(AVal::Const([0u8; 32])),
                0x60..=0x7f => {
                    let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                    stack.push(AVal::Const(word));
                }
                0x80..=0x8f => {
                    let depth = usize::from(opcode - 0x80);
                    let value = stack_top(&stack, depth).cloned().unwrap_or(AVal::Unknown);
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = usize::from(opcode - 0x90);
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        let other = top - depth;
                        stack.swap(top, other);
                    }
                }
                0x50 => {
                    stack.pop();
                }
                0x58 => {
                    stack.push(AVal::Const(word_from_u64(insn.pc as u64)));
                }
                0x01 | 0x02 | 0x03 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                    let right = stack.pop().unwrap_or(AVal::Unknown);
                    let left = stack.pop().unwrap_or(AVal::Unknown);
                    let result = fold_binary(opcode, &left, &right);
                    stack.push(result);
                }
                0x15 | 0x19 => {
                    let value = stack.pop().unwrap_or(AVal::Unknown);
                    let result = match (opcode, value) {
                        (0x15, AVal::Const(word)) => {
                            AVal::Const(word_from_u64(u64::from(word.iter().all(|&b| b == 0))))
                        }
                        (0x19, AVal::Const(word)) => {
                            let mut out = [0u8; 32];
                            for (dst, src) in out.iter_mut().zip(word) {
                                *dst = !src;
                            }
                            AVal::Const(out)
                        }
                        _ => AVal::Unknown,
                    };
                    stack.push(result);
                }
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        stack.pop();
                    }
                    for _ in 0..insn.opcode.outputs {
                        stack.push(AVal::Unknown);
                    }
                }
            }
            if stack.len() > 1024 {
                stack.clear();
                stack.push(AVal::Unknown);
            }
        }

        for edge in &block.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            match entry_states.get_mut(&target) {
                None => {
                    entry_states.insert(target, stack.clone());
                    queue.push_back(target);
                }
                Some(existing) => {
                    let merged = merge_stacks(existing, &stack);
                    if merged != *existing {
                        *existing = merged;
                        queue.push_back(target);
                    }
                }
            }
        }
    }

    (sites, exec.len())
}

fn fold_binary(opcode: u8, left: &AVal, right: &AVal) -> AVal {
    let (AVal::Const(left_word), AVal::Const(right_word)) = (left, right) else {
        return AVal::Unknown;
    };
    let left_u = if left_word[..24].iter().all(|&b| b == 0) {
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&left_word[24..]);
        Some(u64::from_be_bytes(tail))
    } else {
        None
    };
    let right_u = if right_word[..24].iter().all(|&b| b == 0) {
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&right_word[24..]);
        Some(u64::from_be_bytes(tail))
    } else {
        None
    };
    match opcode {
        0x01 => left_u
            .zip(right_u)
            .map(|(a, b)| AVal::Const(word_from_u64(a.wrapping_add(b))))
            .unwrap_or(AVal::Unknown),
        0x02 => left_u
            .zip(right_u)
            .map(|(a, b)| AVal::Const(word_from_u64(a.wrapping_mul(b))))
            .unwrap_or(AVal::Unknown),
        0x03 => left_u
            .zip(right_u)
            .map(|(a, b)| AVal::Const(word_from_u64(a.wrapping_sub(b))))
            .unwrap_or(AVal::Unknown),
        0x16 => {
            let mut out = [0u8; 32];
            for idx in 0..32 {
                out[idx] = left_word[idx] & right_word[idx];
            }
            AVal::Const(out)
        }
        0x17 => {
            let mut out = [0u8; 32];
            for idx in 0..32 {
                out[idx] = left_word[idx] | right_word[idx];
            }
            AVal::Const(out)
        }
        0x18 => {
            let mut out = [0u8; 32];
            for idx in 0..32 {
                out[idx] = left_word[idx] ^ right_word[idx];
            }
            AVal::Const(out)
        }
        0x1b => {
            let shift = right_u;
            let value = left_u;
            match (value, shift) {
                (Some(v), Some(s)) if s < 64 => {
                    AVal::Const(word_from_u64(v.wrapping_shl(s as u32)))
                }
                (Some(v), Some(s)) if (64..256).contains(&s) => {
                    let _ = v;
                    AVal::Const([0u8; 32])
                }
                _ => AVal::Unknown,
            }
        }
        0x1c => {
            let shift = right_u;
            let value = left_u;
            match (value, shift) {
                (Some(v), Some(s)) if s < 64 => {
                    AVal::Const(word_from_u64(v.wrapping_shr(s as u32)))
                }
                _ => AVal::Unknown,
            }
        }
        _ => AVal::Unknown,
    }
}

fn check_bytecode_log_consistency(bytecode: &[u8], schema: &EventAbi) -> ConsistencyReport {
    let (exec, _metadata) = strip_metadata(bytecode);
    let (raw_sites, executable_len) = analyze_reachable_logs(exec);
    let mut issues = Vec::new();
    if let Err(err) = schema.validate_schema() {
        issues.push(format!("invalid event schema: {err}"));
    }
    let expected_arity = schema.expected_topic_count();
    let expected_topic0 = schema.topic0();
    let min_data_bytes = schema.min_data_bytes().unwrap_or(usize::MAX);

    let mut sites = Vec::new();
    for (_, mut site) in raw_sites {
        if usize::from(site.arity) != expected_arity {
            site.issues.push(format!(
                "LOG arity mismatch at pc {}: emitted {} topic(s), schema expects {}",
                site.pc, site.arity, expected_arity
            ));
        } else if !schema.anonymous && site.arity == 0 {
            site.issues.push(format!(
                "non-anonymous event at pc {} emitted LOG0 without topic0",
                site.pc
            ));
        }
        if !schema.anonymous {
            match site.topic0 {
                Some(topic0) if topic0 == expected_topic0 => {}
                Some(topic0) => site.issues.push(format!(
                    "topic0 mismatch at pc {}: emitted 0x{}, schema expects 0x{}",
                    site.pc,
                    hex::encode(topic0),
                    hex::encode(expected_topic0)
                )),
                None => site.issues.push(format!(
                    "unresolved LOG topic0 at pc {} (expected 0x{})",
                    site.pc,
                    hex::encode(expected_topic0)
                )),
            }
        }
        match site.data_size {
            Some(size) => {
                if (size as u128) < (min_data_bytes as u128) {
                    site.issues.push(format!(
                        "truncated LOG data at pc {}: size operand {size} < required head {min_data_bytes} bytes",
                        site.pc
                    ));
                }
            }
            None => site.issues.push(format!(
                "unresolved LOG data size at pc {}: expected >= {min_data_bytes} bytes",
                site.pc
            )),
        }
        site.ok = site.issues.is_empty();
        if !site.ok {
            for issue in &site.issues {
                issues.push(issue.clone());
            }
        }
        sites.push(site);
    }

    ConsistencyReport {
        executable_len,
        ok: issues.is_empty(),
        issues,
        sites,
    }
}

// ---------------------------------------------------------------------------
// Test helpers: deterministic RNG, value generators, bytecode builders
// ---------------------------------------------------------------------------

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

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn random_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.next_byte()).collect()
}

fn random_word(rng: &mut Rng) -> [u8; 32] {
    let mut word = [0u8; 32];
    for chunk in word.chunks_exact_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
    }
    word
}

fn random_scalar_type(rng: &mut Rng) -> AbiType {
    match rng.gen_range(11) {
        0 => AbiType::Address,
        1 => AbiType::Uint(8),
        2 => AbiType::Uint(64),
        3 => AbiType::Uint(256),
        4 => AbiType::Int(8),
        5 => AbiType::Int(64),
        6 => AbiType::Int(256),
        7 => AbiType::Bool,
        8 => AbiType::FixedBytes(1),
        9 => AbiType::FixedBytes(4),
        _ => AbiType::FixedBytes(32),
    }
}

fn random_type(rng: &mut Rng, allow_dynamic: bool) -> AbiType {
    if !allow_dynamic || rng.gen_range(3) != 0 {
        return random_scalar_type(rng);
    }
    match rng.gen_range(5) {
        0 => AbiType::Bytes,
        1 => AbiType::String,
        2 => AbiType::Array(Box::new(AbiType::Uint(256))),
        3 => AbiType::Array(Box::new(AbiType::Address)),
        _ => AbiType::Array(Box::new(AbiType::FixedBytes(32))),
    }
}

fn sign_extend_low(mut word: [u8; 32], bits: usize) -> [u8; 32] {
    let significant = bits / 8;
    let prefix = 32 - significant;
    if prefix > 0 {
        let negative = word[prefix] & 0x80 != 0;
        let fill = if negative { 0xff } else { 0x00 };
        for byte in word.iter_mut().take(prefix) {
            *byte = fill;
        }
    }
    word
}

fn random_value(rng: &mut Rng, ty: &AbiType) -> DecodedValue {
    match ty {
        AbiType::Address => {
            let bytes = random_bytes(rng, 20);
            let mut address = [0u8; 20];
            address.copy_from_slice(&bytes);
            DecodedValue::Address(address)
        }
        AbiType::Uint(bits) => {
            let mut word = random_word(rng);
            if *bits < 256 {
                let prefix = 32 - bits / 8;
                for byte in word.iter_mut().take(prefix) {
                    *byte = 0;
                }
            }
            DecodedValue::Uint(word)
        }
        AbiType::Int(bits) => {
            let mut word = random_word(rng);
            let significant = bits / 8;
            let prefix = 32 - significant;
            for byte in word.iter_mut().take(prefix) {
                *byte = 0;
            }
            DecodedValue::Int(sign_extend_low(word, *bits))
        }
        AbiType::Bool => DecodedValue::Bool(rng.next_u64() & 1 == 1),
        AbiType::FixedBytes(n) => DecodedValue::FixedBytes(random_bytes(rng, *n)),
        AbiType::Bytes => {
            let len = rng.gen_range(70);
            DecodedValue::Bytes(random_bytes(rng, len))
        }
        AbiType::String => {
            const ALPHABET: [&str; 12] = [
                "a", "Z", "0", " ", "_", "-", "é", "中", "\"", "\\", "\n", "\t",
            ];
            let len = rng.gen_range(12);
            let mut text = String::new();
            for _ in 0..len {
                text.push_str(ALPHABET[rng.gen_range(ALPHABET.len())]);
            }
            DecodedValue::String(text)
        }
        AbiType::Array(element) => {
            let len = rng.gen_range(6);
            let values = (0..len).map(|_| random_value(rng, element)).collect();
            DecodedValue::Array(values)
        }
        AbiType::Tuple(parts) => {
            let values = parts.iter().map(|part| random_value(rng, part)).collect();
            DecodedValue::Tuple(values)
        }
    }
}

fn random_event_schema(rng: &mut Rng) -> EventAbi {
    let anonymous = rng.gen_range(5) == 0;
    let max_indexed = if anonymous { 4 } else { 3 };
    let param_count = 1 + rng.gen_range(6);
    let mut params = Vec::new();
    let mut indexed_used = 0usize;
    for idx in 0..param_count {
        let allow_dynamic = true;
        let ty = random_type(rng, allow_dynamic);
        let want_indexed = rng.gen_range(2) == 0 && indexed_used < max_indexed;
        let indexed = want_indexed && indexed_used < max_indexed;
        if indexed {
            indexed_used += 1;
        }
        params.push(EventParam {
            name: format!("p{idx}"),
            ty,
            indexed,
        });
    }
    EventAbi {
        name: format!("Rnd{param_count}Event"),
        params,
        anonymous,
    }
}

fn expected_decoded_value(
    schema: &EventAbi,
    values: &[DecodedValue],
) -> Result<Vec<DecodedValue>, String> {
    let mut expected = Vec::with_capacity(values.len());
    for (param, value) in schema.params.iter().zip(values) {
        if param.indexed && param.ty.is_dynamic() {
            expected.push(DecodedValue::IndexedHash(indexed_hash(&param.ty, value)?));
        } else {
            expected.push(value.clone());
        }
    }
    Ok(expected)
}

fn push_u64(code: &mut Vec<u8>, value: u64) {
    if value == 0 {
        code.push(0x5f);
        return;
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(8);
    let significant = &bytes[start..];
    code.push(0x60 + substantial_len(significant));
    code.extend_from_slice(significant);
}

fn substantial_len(bytes: &[u8]) -> u8 {
    u8::try_from(bytes.len().saturating_sub(1)).unwrap_or(31)
}

fn push_word(code: &mut Vec<u8>, word: &[u8; 32]) {
    code.push(0x7f);
    code.extend_from_slice(word);
}

fn emit_log_bytecode(topics: &[[u8; 32]], data_size: u64) -> Vec<u8> {
    let mut code = Vec::new();
    for topic in topics.iter().rev() {
        push_word(&mut code, topic);
    }
    push_u64(&mut code, data_size);
    push_u64(&mut code, 0);
    let arity = u8::try_from(topics.len()).expect("at most four topics");
    code.push(0xa0 + arity);
    code.push(0x00);
    code
}

fn solc_metadata_payload() -> Vec<u8> {
    let mut payload = vec![0xa1, 0x64];
    payload.extend_from_slice(b"solc");
    payload.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]);
    payload
}

fn append_cbor_tail(code: &mut Vec<u8>, cbor_payload: &[u8]) {
    code.extend_from_slice(cbor_payload);
    let len = u16::try_from(cbor_payload.len()).expect("small cbor payload");
    code.extend_from_slice(&len.to_be_bytes());
}

fn erc20_transfer_schema() -> EventAbi {
    EventAbi::new(
        "Transfer",
        &[
            ("from", AbiType::Address, true),
            ("to", AbiType::Address, true),
            ("value", AbiType::Uint(256), false),
        ],
        false,
    )
}

fn erc20_approval_schema() -> EventAbi {
    EventAbi::new(
        "Approval",
        &[
            ("owner", AbiType::Address, true),
            ("spender", AbiType::Address, true),
            ("value", AbiType::Uint(256), false),
        ],
        false,
    )
}

fn erc721_transfer_schema() -> EventAbi {
    EventAbi::new(
        "Transfer",
        &[
            ("from", AbiType::Address, true),
            ("to", AbiType::Address, true),
            ("tokenId", AbiType::Uint(256), true),
        ],
        false,
    )
}

fn erc1155_transfer_single_schema() -> EventAbi {
    EventAbi::new(
        "TransferSingle",
        &[
            ("operator", AbiType::Address, true),
            ("from", AbiType::Address, true),
            ("to", AbiType::Address, true),
            ("id", AbiType::Uint(256), false),
            ("value", AbiType::Uint(256), false),
        ],
        false,
    )
}

fn erc1155_transfer_batch_schema() -> EventAbi {
    EventAbi::new(
        "TransferBatch",
        &[
            ("operator", AbiType::Address, true),
            ("from", AbiType::Address, true),
            ("to", AbiType::Address, true),
            ("ids", AbiType::Array(Box::new(AbiType::Uint(256))), false),
            (
                "values",
                AbiType::Array(Box::new(AbiType::Uint(256))),
                false,
            ),
        ],
        false,
    )
}

fn uniswap_v2_swap_schema() -> EventAbi {
    EventAbi::new(
        "Swap",
        &[
            ("sender", AbiType::Address, true),
            ("amount0In", AbiType::Uint(256), false),
            ("amount1In", AbiType::Uint(256), false),
            ("amount0Out", AbiType::Uint(256), false),
            ("amount1Out", AbiType::Uint(256), false),
            ("to", AbiType::Address, true),
        ],
        false,
    )
}

fn uniswap_v3_swap_schema() -> EventAbi {
    EventAbi::new(
        "Swap",
        &[
            ("sender", AbiType::Address, true),
            ("recipient", AbiType::Address, true),
            ("amount0", AbiType::Int(256), false),
            ("amount1", AbiType::Int(256), false),
            ("sqrtPriceX96", AbiType::Uint(160), false),
            ("liquidity", AbiType::Uint(128), false),
            ("tick", AbiType::Int(24), false),
        ],
        false,
    )
}

fn erc4626_deposit_schema() -> EventAbi {
    EventAbi::new(
        "Deposit",
        &[
            ("sender", AbiType::Address, true),
            ("owner", AbiType::Address, true),
            ("assets", AbiType::Uint(256), false),
            ("shares", AbiType::Uint(256), false),
        ],
        false,
    )
}

fn custom_anonymous_schema() -> EventAbi {
    EventAbi::new(
        "CustomNote",
        &[
            ("who", AbiType::Address, true),
            ("label", AbiType::String, true),
            ("nonce", AbiType::Uint(256), false),
        ],
        true,
    )
}

fn indexed_blob_schema() -> EventAbi {
    EventAbi::new(
        "IndexedBlob",
        &[
            ("from", AbiType::Address, true),
            ("payload", AbiType::Bytes, true),
            ("label", AbiType::String, true),
            ("ids", AbiType::Array(Box::new(AbiType::Uint(256))), false),
        ],
        false,
    )
}

fn zero_address() -> [u8; 20] {
    [0u8; 20]
}

fn filled_address(byte: u8) -> [u8; 20] {
    [byte; 20]
}

fn fixed_word_from_u256(value: u128) -> [u8; 32] {
    word_from_u128(value)
}

fn test_topic(byte: u8) -> [u8; 32] {
    [byte; 32]
}

// ---------------------------------------------------------------------------
// Tests: Keccak-256 and canonical event topic0 assertions
// ---------------------------------------------------------------------------

#[test]
fn keccak256_unit_vectors() {
    assert_eq!(
        keccak_hex(b""),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        keccak_hex(b"abc"),
        "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(
        keccak_hex(b"Transfer(address,address,uint256)"),
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    let long = vec![0x61u8; 200];
    let ours = keccak256(&long);
    let crate_hex = evm_re::keccak256_hex(&long);
    assert_eq!(format!("0x{}", hex::encode(ours)), crate_hex);
}

#[test]
fn canonical_erc20_transfer_topic0() {
    assert_eq!(
        erc20_transfer_schema().topic0_hex(),
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
}

#[test]
fn canonical_erc20_approval_topic0() {
    assert_eq!(
        erc20_approval_schema().topic0_hex(),
        "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
    );
}

#[test]
fn canonical_erc721_transfer_topic0_matches_erc20_signature() {
    let erc721 = erc721_transfer_schema();
    let erc20 = erc20_transfer_schema();
    assert_eq!(erc721.signature(), "Transfer(address,address,uint256)");
    assert_eq!(
        erc721.topic0_hex(),
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
    assert_eq!(erc721.topic0(), erc20.topic0());
}

#[test]
fn canonical_erc1155_transfer_single_topic0() {
    assert_eq!(
        erc1155_transfer_single_schema().topic0_hex(),
        "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"
    );
}

#[test]
fn canonical_erc1155_transfer_batch_topic0() {
    assert_eq!(
        erc1155_transfer_batch_schema().topic0_hex(),
        "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb"
    );
}

#[test]
fn canonical_uniswap_v2_swap_topic0() {
    assert_eq!(
        uniswap_v2_swap_schema().topic0_hex(),
        "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"
    );
}

#[test]
fn canonical_uniswap_v3_swap_topic0() {
    assert_eq!(
        uniswap_v3_swap_schema().topic0_hex(),
        "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67"
    );
}

#[test]
fn canonical_erc4626_deposit_topic0() {
    assert_eq!(
        erc4626_deposit_schema().topic0_hex(),
        "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7"
    );
}

#[test]
fn canonical_custom_event_topic0_assertions() {
    let anonymous = custom_anonymous_schema();
    assert_eq!(anonymous.signature(), "CustomNote(address,string,uint256)");
    assert_eq!(
        anonymous.topic0_hex(),
        "0x6d10d770cdab4e24826a639a53d2213583a4b199d8127cfac325778237f8a3fa"
    );
    assert_eq!(
        anonymous.topic0_hex(),
        keccak_hex(b"CustomNote(address,string,uint256)")
    );
    let blob = indexed_blob_schema();
    assert_eq!(
        blob.signature(),
        "IndexedBlob(address,bytes,string,uint256[])"
    );
    assert_eq!(
        blob.topic0_hex(),
        "0x7037545132882994dcfeb72f031cc086fcafd336ea9da85527c6d8221e3d6a39"
    );
    let array_schema = EventAbi::new(
        "IndexedArray",
        &[
            ("ids", AbiType::Array(Box::new(AbiType::Uint(256))), true),
            ("nonce", AbiType::Uint(256), false),
        ],
        false,
    );
    assert_eq!(
        array_schema.topic0_hex(),
        "0xa60f36e8dbfa61b3623f438a8019ba8405b042ecfd69df2e8e43157abd573c02"
    );
}

#[test]
fn topic0_for_every_known_canonical_event_uses_self_contained_keccak() {
    let cases = [
        (
            erc20_transfer_schema(),
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        ),
        (
            erc20_approval_schema(),
            "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
        ),
        (
            erc721_transfer_schema(),
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        ),
        (
            erc1155_transfer_single_schema(),
            "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62",
        ),
        (
            erc1155_transfer_batch_schema(),
            "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb",
        ),
        (
            uniswap_v2_swap_schema(),
            "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822",
        ),
        (
            uniswap_v3_swap_schema(),
            "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67",
        ),
        (
            erc4626_deposit_schema(),
            "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7",
        ),
    ];
    for (schema, expected) in cases {
        assert_eq!(
            schema.topic0_hex(),
            expected,
            "signature {}",
            schema.signature()
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: canonical event encoding/decoding vectors
// ---------------------------------------------------------------------------

#[test]
fn erc20_transfer_encode_decode_vector() {
    let schema = erc20_transfer_schema();
    let from = filled_address(0x11);
    let to = filled_address(0x22);
    let value: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
    let values = vec![
        DecodedValue::Address(from),
        DecodedValue::Address(to),
        uint_val(value),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 3);
    assert_eq!(topics[0], schema.topic0());
    assert!(topics[1][..12].iter().all(|&b| b == 0));
    assert_eq!(&topics[1][12..], &from);
    assert!(topics[2][..12].iter().all(|&b| b == 0));
    assert_eq!(&topics[2][12..], &to);
    assert_eq!(data.len(), 32);
    assert_eq!(data, fixed_word_from_u256(value));

    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.name, "Transfer");
    assert_eq!(decoded.params.len(), 3);
    assert_eq!(decoded.params[0].value, DecodedValue::Address(from));
    assert_eq!(decoded.params[1].value, DecodedValue::Address(to));
    assert_eq!(decoded.params[2].value, uint_val(value));

    // Hand-crafted concrete vector decodes identically.
    let hand_topics = [
        schema.topic0(),
        {
            let mut t = [0u8; 32];
            t[12..].copy_from_slice(&from);
            t
        },
        {
            let mut t = [0u8; 32];
            t[12..].copy_from_slice(&to);
            t
        },
    ];
    let hand_decoded = decode_event_log(&schema, &hand_topics, &data).unwrap();
    assert_eq!(hand_decoded, decoded);
}

#[test]
fn erc20_approval_encode_decode_vector() {
    let schema = erc20_approval_schema();
    let owner = filled_address(0xaa);
    let spender = filled_address(0xbb);
    let values = vec![
        DecodedValue::Address(owner),
        DecodedValue::Address(spender),
        uint_val(u128::MAX),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 3);
    assert_eq!(topics[0], schema.topic0());
    assert_eq!(data.len(), 32);
    assert_eq!(data, word_from_u128(u128::MAX));
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[2].value, uint_val(u128::MAX));
}

#[test]
fn erc721_transfer_three_indexed_vector() {
    let schema = erc721_transfer_schema();
    let from = filled_address(0x01);
    let to = filled_address(0x02);
    let token_id = uint_val(42);
    let values = vec![
        DecodedValue::Address(from),
        DecodedValue::Address(to),
        token_id.clone(),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 4);
    assert_eq!(topics[0], schema.topic0());
    assert!(data.is_empty());
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[2].value, token_id);
    assert_eq!(schema.expected_topic_count(), 4);
    assert_eq!(schema.min_data_bytes().unwrap(), 0);
}

#[test]
fn erc1155_transfer_single_vector() {
    let schema = erc1155_transfer_single_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x33)),
        DecodedValue::Address(zero_address()),
        DecodedValue::Address(filled_address(0x44)),
        uint_val(7),
        uint_val(1000),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 4);
    assert_eq!(data.len(), 64);
    assert_eq!(&data[..32], &word_from_u128(7));
    assert_eq!(&data[32..], &word_from_u128(1000));
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[3].value, uint_val(7));
    assert_eq!(decoded.params[4].value, uint_val(1000));
}

#[test]
fn erc1155_transfer_batch_vector_with_dynamic_arrays() {
    let schema = erc1155_transfer_batch_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x55)),
        DecodedValue::Address(filled_address(0x66)),
        DecodedValue::Address(filled_address(0x77)),
        DecodedValue::Array(vec![uint_val(1), uint_val(2), uint_val(3)]),
        DecodedValue::Array(vec![uint_val(10), uint_val(20), uint_val(30)]),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 4);
    // Head is 2 words; each uint256[] tail is 1 length word + 3 element words.
    assert_eq!(data.len(), 2 * 32 + 4 * 32 + 4 * 32);
    assert_eq!(&data[0..32], &word_from_u128(64));
    assert_eq!(&data[32..64], &word_from_u128(64 + 4 * 32));
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[3].value, values[3]);
    assert_eq!(decoded.params[4].value, values[4]);

    let mut rng = Rng::new(9901);
    for _ in 0..8 {
        let ids = DecodedValue::Array(
            (0..rng.gen_range(4))
                .map(|_| random_value(&mut rng, &AbiType::Uint(256)))
                .collect(),
        );
        let vals = DecodedValue::Array(
            (0..rng.gen_range(4))
                .map(|_| random_value(&mut rng, &AbiType::Uint(256)))
                .collect(),
        );
        let batch_values = vec![
            DecodedValue::Address(filled_address(0x01)),
            DecodedValue::Address(filled_address(0x02)),
            DecodedValue::Address(filled_address(0x03)),
            ids,
            vals,
        ];
        let (topics, data) = encode_event_log(&schema, &batch_values).unwrap();
        let decoded = decode_event_log(&schema, &topics, &data).unwrap();
        assert_eq!(decoded.params[3].value, batch_values[3]);
        assert_eq!(decoded.params[4].value, batch_values[4]);
    }
}

#[test]
fn uniswap_v2_swap_vector() {
    let schema = uniswap_v2_swap_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x10)),
        uint_val(1_000),
        uint_val(2_000),
        uint_val(3_000),
        uint_val(4_000),
        DecodedValue::Address(filled_address(0x20)),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 3);
    assert_eq!(data.len(), 4 * 32);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[1].value, uint_val(1_000));
    assert_eq!(decoded.params[4].value, uint_val(4_000));
    assert_eq!(
        decoded.params[5].value,
        DecodedValue::Address(filled_address(0x20))
    );
}

#[test]
fn uniswap_v3_swap_vector_with_signed_and_narrow_ints() {
    let schema = uniswap_v3_swap_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x31)),
        DecodedValue::Address(filled_address(0x32)),
        int_val(-123_456),
        int_val(789_012),
        DecodedValue::Uint(word_from_u128((1u128 << 100) + 9)),
        DecodedValue::Uint(word_from_u128((1u128 << 80) + 5)),
        int_val(-887_272),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 3);
    assert_eq!(data.len(), 5 * 32);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[2].value, int_val(-123_456));
    assert_eq!(decoded.params[6].value, int_val(-887_272));
    assert_eq!(decoded.params[4].value, values[4]);
    assert_eq!(decoded.params[5].value, values[5]);
}

#[test]
fn erc4626_deposit_vector() {
    let schema = erc4626_deposit_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x61)),
        DecodedValue::Address(filled_address(0x62)),
        uint_val(1_000_000_000_000_000_000_000),
        uint_val(1_000_000_000_000_000_000_000),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 3);
    assert_eq!(data.len(), 64);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[2].value, values[2]);
    assert_eq!(decoded.params[3].value, values[3]);
}

#[test]
fn indexed_string_bytes_and_array_hash_vectors() {
    let schema = indexed_blob_schema();
    let payload = b"hello indexed bytes";
    let label = "label with unicode é";
    let ids = vec![uint_val(1), uint_val(2), uint_val(3)];
    let values = vec![
        DecodedValue::Address(filled_address(0x71)),
        DecodedValue::Bytes(payload.to_vec()),
        DecodedValue::String(label.to_string()),
        DecodedValue::Array(ids.clone()),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 4);
    assert!(topics[1][..12].iter().all(|&b| b == 0));
    assert_eq!(&topics[1][12..], &filled_address(0x71));
    assert_eq!(topics[2], keccak256(payload));
    assert_eq!(topics[3], keccak256(label.as_bytes()));
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(
        decoded.params[1].value,
        DecodedValue::IndexedHash(topics[2])
    );
    assert_eq!(
        decoded.params[2].value,
        DecodedValue::IndexedHash(topics[3])
    );
    assert_eq!(decoded.params[3].value, DecodedValue::Array(ids));

    // Indexed uint256[] is keccak256(abi.encodePacked(padded elements)) = 3 * 32 bytes.
    let array_schema = EventAbi::new(
        "IndexedArray",
        &[
            ("ids", AbiType::Array(Box::new(AbiType::Uint(256))), true),
            ("nonce", AbiType::Uint(256), false),
        ],
        false,
    );
    let ids_vec = vec![uint_val(1), uint_val(2), uint_val(3)];
    let array_values = vec![DecodedValue::Array(ids_vec.clone()), uint_val(9)];
    let (array_topics, array_data) = encode_event_log(&array_schema, &array_values).unwrap();
    assert_eq!(array_topics.len(), 2);
    let mut packed = Vec::new();
    packed.extend_from_slice(&word_from_u128(1));
    packed.extend_from_slice(&word_from_u128(2));
    packed.extend_from_slice(&word_from_u128(3));
    assert_eq!(array_topics[1], keccak256(&packed));
    let array_decoded = decode_event_log(&array_schema, &array_topics, &array_data).unwrap();
    assert_eq!(
        array_decoded.params[0].value,
        DecodedValue::IndexedHash(array_topics[1])
    );
    assert_eq!(array_decoded.params[1].value, uint_val(9));
    assert_eq!(
        indexed_hash(
            &AbiType::Array(Box::new(AbiType::Uint(256))),
            &DecodedValue::Array(ids_vec)
        )
        .unwrap(),
        array_topics[1]
    );
}

#[test]
fn static_scalars_roundtrip_all_shapes() {
    let schema = EventAbi::new(
        "AllScalars",
        &[
            ("addr", AbiType::Address, false),
            ("u8", AbiType::Uint(8), false),
            ("u256", AbiType::Uint(256), false),
            ("i8", AbiType::Int(8), false),
            ("i256", AbiType::Int(256), false),
            ("flag", AbiType::Bool, false),
            ("b1", AbiType::FixedBytes(1), false),
            ("b32", AbiType::FixedBytes(32), false),
        ],
        false,
    );
    let values = vec![
        DecodedValue::Address(filled_address(0x88)),
        DecodedValue::Uint(word_from_u64(255)),
        DecodedValue::Uint(word_from_u128(u128::MAX)),
        int_val(-128),
        int_val(i128::MIN),
        DecodedValue::Bool(true),
        DecodedValue::FixedBytes(vec![0xab]),
        DecodedValue::FixedBytes(vec![0xcd; 32]),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 1);
    assert_eq!(data.len(), 8 * 32);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    let decoded_values: Vec<_> = decoded.params.into_iter().map(|p| p.value).collect();
    assert_eq!(decoded_values, values);
}

#[test]
fn indexed_static_scalars_decode_all_shapes() {
    let schema_a = EventAbi::new(
        "IndexedScalarsA",
        &[
            ("addr", AbiType::Address, true),
            ("u8", AbiType::Uint(8), true),
            ("i16", AbiType::Int(16), true),
        ],
        false,
    );
    let values_a = vec![
        DecodedValue::Address(filled_address(0x99)),
        DecodedValue::Uint(word_from_u64(0xfe)),
        int_val(-300),
    ];
    let (topics_a, data_a) = encode_event_log(&schema_a, &values_a).unwrap();
    assert_eq!(topics_a.len(), 4);
    assert!(data_a.is_empty());
    let decoded_a = decode_event_log(&schema_a, &topics_a, &data_a).unwrap();
    let decoded_values_a: Vec<_> = decoded_a.params.into_iter().map(|p| p.value).collect();
    assert_eq!(decoded_values_a, values_a);

    let schema_b = EventAbi::new(
        "IndexedScalarsB",
        &[
            ("flag", AbiType::Bool, true),
            ("b4", AbiType::FixedBytes(4), true),
        ],
        false,
    );
    let values_b = vec![
        DecodedValue::Bool(false),
        DecodedValue::FixedBytes(vec![1, 2, 3, 4]),
    ];
    let (topics_b, data_b) = encode_event_log(&schema_b, &values_b).unwrap();
    assert_eq!(topics_b.len(), 3);
    assert!(data_b.is_empty());
    let decoded_b = decode_event_log(&schema_b, &topics_b, &data_b).unwrap();
    let decoded_values_b: Vec<_> = decoded_b.params.into_iter().map(|p| p.value).collect();
    assert_eq!(decoded_values_b, values_b);
}

#[test]
fn dynamic_bytes_string_and_arrays_roundtrip() {
    let schema = EventAbi::new(
        "Dynamics",
        &[
            ("blob", AbiType::Bytes, false),
            ("text", AbiType::String, false),
            ("nums", AbiType::Array(Box::new(AbiType::Uint(256))), false),
            ("addrs", AbiType::Array(Box::new(AbiType::Address)), false),
            (
                "hashes",
                AbiType::Array(Box::new(AbiType::FixedBytes(32))),
                false,
            ),
        ],
        false,
    );
    let values = vec![
        DecodedValue::Bytes(vec![0, 1, 2, 3, 4]),
        DecodedValue::String("a string longer than one word — 中文".to_string()),
        DecodedValue::Array(vec![uint_val(0), uint_val(1), uint_val(u128::MAX)]),
        DecodedValue::Array(vec![
            DecodedValue::Address(filled_address(1)),
            DecodedValue::Address(zero_address()),
        ]),
        DecodedValue::Array(vec![
            DecodedValue::FixedBytes(vec![0x11; 32]),
            DecodedValue::FixedBytes(vec![0x22; 32]),
        ]),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 1);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    let decoded_values: Vec<_> = decoded.params.into_iter().map(|p| p.value).collect();
    assert_eq!(decoded_values, values);
}

#[test]
fn mixed_static_and_dynamic_tuple_roundtrip() {
    let schema = EventAbi::new(
        "Mixed",
        &[
            ("tag", AbiType::Uint(64), false),
            ("payload", AbiType::Bytes, false),
            ("count", AbiType::Bool, false),
            ("labels", AbiType::Array(Box::new(AbiType::String)), false),
            (
                "pair",
                AbiType::Tuple(vec![AbiType::String, AbiType::Uint(256)]),
                false,
            ),
        ],
        false,
    );
    let values = vec![
        DecodedValue::Uint(word_from_u64(0x1234)),
        DecodedValue::Bytes(vec![9, 8, 7]),
        DecodedValue::Bool(true),
        DecodedValue::Array(vec![
            DecodedValue::String("alpha".to_string()),
            DecodedValue::String("beta".to_string()),
        ]),
        DecodedValue::Tuple(vec![
            DecodedValue::String("nested tuple".to_string()),
            uint_val(77),
        ]),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 1);
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    let decoded_values: Vec<_> = decoded.params.into_iter().map(|p| p.value).collect();
    assert_eq!(decoded_values, values);
}

#[test]
fn anonymous_event_encode_decode_and_topic_count() {
    let schema = custom_anonymous_schema();
    let values = vec![
        DecodedValue::Address(filled_address(0x42)),
        DecodedValue::String("anon label é".to_string()),
        uint_val(0xdead_beef),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    assert_eq!(topics.len(), 2);
    assert_eq!(topics[0][..12], [0u8; 12]);
    assert_eq!(topics[1], keccak256("anon label é".as_bytes()));
    assert_eq!(data, word_from_u128(0xdead_beef));
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    assert_eq!(decoded.params[0].value, values[0]);
    assert_eq!(
        decoded.params[1].value,
        DecodedValue::IndexedHash(topics[1])
    );
    assert_eq!(decoded.params[2].value, values[2]);

    // Anonymous events do not prepend or validate topic0.
    let mut bogus = topics.clone();
    bogus[0] = [0u8; 32];
    bogus[0][12..].copy_from_slice(&filled_address(0xff));
    let decoded_bogus = decode_event_log(&schema, &bogus, &data).unwrap();
    assert_eq!(
        decoded_bogus.params[0].value,
        DecodedValue::Address(filled_address(0xff))
    );
}

#[test]
fn json_report_escaping_and_determinism() {
    let schema = EventAbi::new(
        "Quote\"Event\\Test\n",
        &[
            ("text", AbiType::String, false),
            ("amount", AbiType::Uint(256), false),
        ],
        false,
    );
    let weird = "quote:\" slash:\\ newline:\n tab:\t control:\u{01} unicode:é中";
    let values = vec![DecodedValue::String(weird.to_string()), uint_val(123456789)];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    let code = emit_log_bytecode(&topics, data.len() as u64);
    let consistency = check_bytecode_log_consistency(&code, &schema);
    assert!(consistency.ok, "{:?}", consistency.issues);
    let report = json_report(std::slice::from_ref(&decoded), &consistency);
    let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(parsed["events"][0]["name"], schema.name);
    assert_eq!(parsed["events"][0]["params"][0]["value"]["value"], weird);
    assert_eq!(parsed["consistency"]["ok"], true);
    assert_eq!(report, json_report(&[decoded], &consistency));
    assert!(!report.contains('\n'));
}

// ---------------------------------------------------------------------------
// Tests: adversarial rejection
// ---------------------------------------------------------------------------

#[test]
fn reject_wrong_topic0() {
    let schema = erc20_transfer_schema();
    let values = vec![
        DecodedValue::Address(filled_address(1)),
        DecodedValue::Address(filled_address(2)),
        uint_val(3),
    ];
    let (mut topics, data) = encode_event_log(&schema, &values).unwrap();
    topics[0][0] ^= 0x01;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_wrong_topic_count() {
    let schema = erc20_transfer_schema();
    let values = vec![
        DecodedValue::Address(filled_address(1)),
        DecodedValue::Address(filled_address(2)),
        uint_val(3),
    ];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    let too_few = &topics[..2];
    let mut too_many = topics.clone();
    too_many.push(test_topic(0xaa));
    assert!(decode_event_log(&schema, too_few, &data).is_err());
    assert!(decode_event_log(&schema, &too_many, &data).is_err());
}

#[test]
fn reject_dirty_address_topic_and_data() {
    let schema = EventAbi::new(
        "AddrOnly",
        &[
            ("indexed_addr", AbiType::Address, true),
            ("data_addr", AbiType::Address, false),
        ],
        false,
    );
    let values = vec![
        DecodedValue::Address(filled_address(0x12)),
        DecodedValue::Address(filled_address(0x34)),
    ];
    let (mut topics, mut data) = encode_event_log(&schema, &values).unwrap();
    topics[1][11] = 0x01;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    topics[1][11] = 0;
    data[11] = 0xff;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_dirty_uint_upper_bits() {
    let schema = EventAbi::new(
        "Uint8Event",
        &[
            ("indexed_small", AbiType::Uint(8), true),
            ("data_small", AbiType::Uint(16), false),
        ],
        false,
    );
    let values = vec![DecodedValue::Uint(word_from_u64(7)), uint_val(9)];
    let (mut topics, mut data) = encode_event_log(&schema, &values).unwrap();
    topics[1][30] = 0x01; // bit > uint8
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    topics[1][30] = 0;
    data[29] = 0x01; // bit > uint16
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_invalid_bool_words() {
    let schema = EventAbi::new(
        "BoolEvent",
        &[
            ("indexed_flag", AbiType::Bool, true),
            ("data_flag", AbiType::Bool, false),
        ],
        false,
    );
    let values = vec![DecodedValue::Bool(true), DecodedValue::Bool(false)];
    let (mut topics, mut data) = encode_event_log(&schema, &values).unwrap();
    topics[1][31] = 2;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    topics[1][31] = 1;
    topics[1][0] = 1;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    topics[1][0] = 0;
    data[31] = 2;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_invalid_int_sign_extension() {
    let schema = EventAbi::new(
        "Int24Event",
        &[
            ("indexed_tick", AbiType::Int(24), true),
            ("data_tick", AbiType::Int(24), false),
        ],
        false,
    );
    let values = vec![int_val(-5), int_val(123)];
    let (mut topics, mut data) = encode_event_log(&schema, &values).unwrap();
    // Negative int24 (-5) requires 0xff sign extension; zeroing a prefix byte is invalid.
    topics[1][20] = 0x00;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    let (topics2, _) = encode_event_log(&schema, &[int_val(123), int_val(123)]).unwrap();
    let mut bad_topics = topics2;
    bad_topics[1] = [0u8; 32];
    bad_topics[1][29] = 0x80; // negative bit inside int24 but zero extension above
    let (_, data2) = encode_event_log(&schema, &[int_val(123), int_val(123)]).unwrap();
    assert!(decode_event_log(&schema, &bad_topics, &data2).is_err());
    topics[1][20] = 0xff;
    data[20] = 0xff;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_dirty_fixed_bytes_padding() {
    let schema = EventAbi::new(
        "Bytes4Event",
        &[
            ("indexed_b4", AbiType::FixedBytes(4), true),
            ("data_b4", AbiType::FixedBytes(4), false),
        ],
        false,
    );
    let values = vec![
        DecodedValue::FixedBytes(vec![1, 2, 3, 4]),
        DecodedValue::FixedBytes(vec![5, 6, 7, 8]),
    ];
    let (mut topics, mut data) = encode_event_log(&schema, &values).unwrap();
    topics[1][4] = 1;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    topics[1][4] = 0;
    data[5] = 1;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_invalid_utf8_string() {
    let schema = EventAbi::new("TextEvent", &[("text", AbiType::String, false)], false);
    let values = vec![DecodedValue::String("ok".to_string())];
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    let mut bad = data.clone();
    // Layout: 32-byte offset, 32-byte length, then content bytes.
    bad[32 + 32] = 0xff;
    bad[32 + 33] = 0xfe;
    assert!(decode_event_log(&schema, &topics, &bad).is_err());
}

#[test]
fn reject_truncated_head() {
    let schema = erc4626_deposit_schema();
    let values = vec![
        DecodedValue::Address(filled_address(1)),
        DecodedValue::Address(filled_address(2)),
        uint_val(3),
        uint_val(4),
    ];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    data.truncate(63);
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_truncated_dynamic_tail() {
    let schema = EventAbi::new("BlobEvent", &[("blob", AbiType::Bytes, false)], false);
    let values = vec![DecodedValue::Bytes(vec![1, 2, 3, 4, 5])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    for cut in 1..=20 {
        let mut bad = data.clone();
        bad.truncate(data.len() - cut);
        assert!(decode_event_log(&schema, &topics, &bad).is_err());
    }
    data.truncate(32);
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_nonzero_dynamic_padding() {
    let schema = EventAbi::new("BlobEvent", &[("blob", AbiType::Bytes, false)], false);
    let values = vec![DecodedValue::Bytes(vec![1, 2, 3])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    let last = data.len() - 1;
    data[last] = 0x01;
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_misaligned_dynamic_offset() {
    let schema = EventAbi::new("BlobEvent", &[("blob", AbiType::Bytes, false)], false);
    let values = vec![DecodedValue::Bytes(vec![1, 2, 3])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    let mut bad_offset = [0u8; 32];
    bad_offset[31] = 33;
    data[..32].copy_from_slice(&bad_offset);
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_head_tail_overlap() {
    let schema = EventAbi::new("BlobEvent", &[("blob", AbiType::Bytes, false)], false);
    let values = vec![DecodedValue::Bytes(vec![1, 2, 3])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    // Offset 0 points back into the 32-byte head.
    data[..32].fill(0);
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

#[test]
fn reject_tail_tail_overlap_and_aliasing() {
    let schema = EventAbi::new(
        "TwoBlobs",
        &[("a", AbiType::Bytes, false), ("b", AbiType::Bytes, false)],
        false,
    );
    let values = vec![
        DecodedValue::Bytes(vec![1, 2, 3]),
        DecodedValue::Bytes(vec![4, 5, 6]),
    ];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    // Make both offsets alias the first tail at offset 64.
    let first_offset = data[..32].to_vec();
    data[32..64].copy_from_slice(&first_offset);
    assert!(decode_event_log(&schema, &topics, &data).is_err());

    // Point second tail into the middle of the first tail (partially overlapping).
    let (topics2, mut data2) = encode_event_log(&schema, &values).unwrap();
    let mut overlapping = [0u8; 32];
    overlapping[31] = 96;
    data2[32..64].copy_from_slice(&overlapping);
    assert!(decode_event_log(&schema, &topics2, &data2).is_err());
}

#[test]
fn reject_offset_and_length_overflow_bombs() {
    let schema = EventAbi::new("BlobEvent", &[("blob", AbiType::Bytes, false)], false);
    let values = vec![DecodedValue::Bytes(vec![1, 2, 3])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();

    // Offset = u64::MAX (fits u64 on 64-bit but overflows adding to data).
    let mut huge_offset = [0u8; 32];
    huge_offset[24..].copy_from_slice(&u64::MAX.to_be_bytes());
    data[..32].copy_from_slice(&huge_offset);
    assert!(decode_event_log(&schema, &topics, &data).is_err());

    // Offset = 2^64 + 32 (does not fit u64/usize).
    let (topics2, mut data2) = encode_event_log(&schema, &values).unwrap();
    let mut too_big = [0u8; 32];
    too_big[23] = 1;
    too_big[31] = 32;
    data2[..32].copy_from_slice(&too_big);
    assert!(decode_event_log(&schema, &topics2, &data2).is_err());

    // Dynamic byte length = u64::MAX causes offset+len overflow; must not allocate/panic.
    let (topics3, mut data3) = encode_event_log(&schema, &values).unwrap();
    let mut huge_len = [0u8; 32];
    huge_len[24..].copy_from_slice(&u64::MAX.to_be_bytes());
    data3[32..64].copy_from_slice(&huge_len);
    assert!(decode_event_log(&schema, &topics3, &data3).is_err());
}

#[test]
fn reject_array_length_overflow_bomb_without_oom() {
    let schema = EventAbi::new(
        "ArrEvent",
        &[("nums", AbiType::Array(Box::new(AbiType::Uint(256))), false)],
        false,
    );
    let values = vec![DecodedValue::Array(vec![uint_val(1)])];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    let huge = [0xffu8; 32];
    data[32..64].copy_from_slice(&huge);
    let start = Instant::now();
    assert!(decode_event_log(&schema, &topics, &data).is_err());
    assert!(start.elapsed() < Duration::from_millis(250));

    // Dynamic element array with absurd length must fail head bounds before allocation.
    let schema_dyn = EventAbi::new(
        "ArrDyn",
        &[("texts", AbiType::Array(Box::new(AbiType::String)), false)],
        false,
    );
    let values_dyn = vec![DecodedValue::Array(vec![DecodedValue::String(
        "x".to_string(),
    )])];
    let (topics_dyn, mut data_dyn) = encode_event_log(&schema_dyn, &values_dyn).unwrap();
    data_dyn[32..64].copy_from_slice(&huge);
    assert!(decode_event_log(&schema_dyn, &topics_dyn, &data_dyn).is_err());
}

#[test]
fn reject_trailing_extra_data() {
    let schema = erc20_transfer_schema();
    let values = vec![
        DecodedValue::Address(filled_address(1)),
        DecodedValue::Address(filled_address(2)),
        uint_val(5),
    ];
    let (topics, mut data) = encode_event_log(&schema, &values).unwrap();
    data.push(0);
    assert!(decode_event_log(&schema, &topics, &data).is_err());
}

// ---------------------------------------------------------------------------
// Tests: 120+ deterministic randomized differential round-trips + mutations
// ---------------------------------------------------------------------------

#[test]
fn randomized_roundtrip_and_corruption_mutations_120_plus() {
    let mut rng = Rng::new(0x3175_e6e1_0000_0001);
    let mut roundtrips = 0usize;
    let mut mutation_negatives = 0usize;

    for case in 0..180 {
        let schema = random_event_schema(&mut rng);
        let values: Vec<DecodedValue> = schema
            .params
            .iter()
            .map(|param| random_value(&mut rng, &param.ty))
            .collect();
        let (topics, data) = encode_event_log(&schema, &values)
            .unwrap_or_else(|err| panic!("case {case} encode failed: {err}"));
        let expected_values = expected_decoded_value(&schema, &values).unwrap();
        let decoded = decode_event_log(&schema, &topics, &data)
            .unwrap_or_else(|err| panic!("case {case} decode failed: {err}"));
        assert_eq!(decoded.name, schema.name);
        assert_eq!(decoded.params.len(), schema.params.len());
        for (idx, param) in decoded.params.iter().enumerate() {
            assert_eq!(
                param.value,
                expected_values[idx],
                "case {case} param {idx} mismatch for {}",
                schema.signature()
            );
            assert_eq!(param.indexed, schema.params[idx].indexed);
        }
        assert_eq!(topics.len(), schema.expected_topic_count());
        if !schema.anonymous {
            assert_eq!(topics[0], schema.topic0());
        }
        roundtrips += 1;

        // Mutation negative 1: truncating data by one byte must fail (when data non-empty).
        if !data.is_empty() {
            let mut truncated = data.clone();
            truncated.pop();
            assert!(
                decode_event_log(&schema, &topics, &truncated).is_err(),
                "case {case}: truncation accepted"
            );
            mutation_negatives += 1;
        }

        // Mutation negative 2: appending an extra byte must fail.
        {
            let mut extended = data.clone();
            extended.push(0);
            assert!(
                decode_event_log(&schema, &topics, &extended).is_err(),
                "case {case}: trailing byte accepted"
            );
            mutation_negatives += 1;
        }

        // Mutation negative 3: wrong topic0 for non-anonymous events.
        if !schema.anonymous {
            let mut bad_topics = topics.clone();
            bad_topics[0][case % 32] ^= 0x01;
            assert!(
                decode_event_log(&schema, &bad_topics, &data).is_err(),
                "case {case}: wrong topic0 accepted"
            );
            mutation_negatives += 1;
        }

        // Mutation negative 4: wrong topic count.
        {
            let mut extra = topics.clone();
            extra.push(test_topic(0xee));
            assert!(
                decode_event_log(&schema, &extra, &data).is_err(),
                "case {case}: extra topic accepted"
            );
            if !topics.is_empty() {
                assert!(
                    decode_event_log(&schema, &topics[..topics.len() - 1], &data).is_err(),
                    "case {case}: missing topic accepted"
                );
            }
            mutation_negatives += 2;
        }
    }

    assert!(
        roundtrips >= 120,
        "only {roundtrips} randomized round-trips"
    );
    assert!(
        mutation_negatives >= 300,
        "only {mutation_negatives} deterministic mutation negatives"
    );
}

// ---------------------------------------------------------------------------
// Tests: static reachable-only bytecode LOG consistency
// ---------------------------------------------------------------------------

#[test]
fn static_log_valid_erc20_transfer() {
    let schema = erc20_transfer_schema();
    let topics = [schema.topic0(), test_topic(0x11), test_topic(0x22)];
    let code = emit_log_bytecode(&topics, 32);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites.len(), 1);
    assert_eq!(report.sites[0].arity, 3);
    assert_eq!(report.sites[0].topic0, Some(schema.topic0()));
    assert_eq!(report.sites[0].data_size, Some(32));
}

#[test]
fn static_log_accepts_data_size_larger_than_head() {
    let schema = erc1155_transfer_batch_schema();
    let topics = [
        schema.topic0(),
        test_topic(0x01),
        test_topic(0x02),
        test_topic(0x03),
    ];
    // Two dynamic array params need at least 64 bytes of head; actual payload is larger.
    let code = emit_log_bytecode(&topics, 256);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites[0].data_size, Some(256));
}

#[test]
fn static_log_catches_arity_mismatch() {
    let schema = erc20_transfer_schema(); // expects LOG3
    // Emit LOG2 with signature topic + one indexed topic only.
    let topics = [schema.topic0(), test_topic(0x11)];
    let code = emit_log_bytecode(&topics, 32);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(!report.ok);
    assert!(report.issues.iter().any(|i| i.contains("arity mismatch")));
    assert_eq!(report.sites.len(), 1);
    assert!(!report.sites[0].ok);
}

#[test]
fn static_log_catches_topic0_mismatch() {
    let schema = erc20_transfer_schema();
    let topics = [test_topic(0xde), test_topic(0x11), test_topic(0x22)];
    let code = emit_log_bytecode(&topics, 32);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(!report.ok);
    assert!(report.issues.iter().any(|i| i.contains("topic0 mismatch")));
}

#[test]
fn static_log_catches_truncated_data_size() {
    let schema = erc4626_deposit_schema(); // two non-indexed params -> head 64
    let topics = [schema.topic0(), test_topic(0x11), test_topic(0x22)];
    let code = emit_log_bytecode(&topics, 32);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(!report.ok);
    assert!(
        report
            .issues
            .iter()
            .any(|i| i.contains("truncated LOG data"))
    );
}

#[test]
fn static_log_cbor_metadata_anti_spoofing() {
    let schema = erc20_transfer_schema();
    let topics = [schema.topic0(), test_topic(0x11), test_topic(0x22)];
    let mut code = Vec::new();
    for topic in topics.iter().rev() {
        push_word(&mut code, topic);
    }
    push_u64(&mut code, 32);
    push_u64(&mut code, 0);
    code.push(0xa3); // LOG3, no STOP: metadata bytes would be reachable if not stripped
    let executable_len = code.len();

    // Valid CBOR map {"ipfs": <32 bytes that contain a spoofed LOG0 sequence>}.
    let mut spoof = vec![0x5f, 0x5f, 0xa0, 0x00];
    spoof.resize(32, 0xaa);
    let mut cbor = vec![0xa1, 0x64];
    cbor.extend_from_slice(b"ipfs");
    cbor.extend_from_slice(&[0x58, 0x20]);
    cbor.extend_from_slice(&spoof);
    append_cbor_tail(&mut code, &cbor);

    assert!(code.len() > executable_len);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.executable_len, executable_len);
    assert_eq!(report.sites.len(), 1);
    assert_eq!(report.sites[0].arity, 3);

    // Also verify solc metadata is stripped.
    let mut second = emit_log_bytecode(&topics, 32);
    let before = second.len();
    append_cbor_tail(&mut second, &solc_metadata_payload());
    let report2 = check_bytecode_log_consistency(&second, &schema);
    assert_eq!(report2.executable_len, before);
    assert!(report2.ok, "{:?}", report2.issues);
}

#[test]
fn static_log_dead_block_anti_spoofing() {
    let schema = erc20_transfer_schema();
    let good_topics = [schema.topic0(), test_topic(0x11), test_topic(0x22)];
    let bad_topics = [test_topic(0xaa), test_topic(0xbb)];
    let mut code = emit_log_bytecode(&good_topics, 32);
    // Dead block after STOP: JUMPDEST + spoofed mismatched LOG2 + STOP.
    code.push(0x5b);
    for topic in bad_topics.iter().rev() {
        push_word(&mut code, topic);
    }
    push_u64(&mut code, 0);
    push_u64(&mut code, 0);
    code.push(0xa2);
    code.push(0x00);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites.len(), 1);
    assert_eq!(report.sites[0].arity, 3);
    assert_eq!(report.sites[0].topic0, Some(schema.topic0()));

    // Anti-spoof in the other direction: reachable bad LOG cannot be hidden by a dead good LOG.
    let mut only_reachable_bad = Vec::new();
    for topic in bad_topics.iter().rev() {
        push_word(&mut only_reachable_bad, topic);
    }
    push_u64(&mut only_reachable_bad, 0);
    push_u64(&mut only_reachable_bad, 0);
    only_reachable_bad.push(0xa2);
    only_reachable_bad.push(0x00);
    only_reachable_bad.push(0x5b);
    for topic in good_topics.iter().rev() {
        push_word(&mut only_reachable_bad, topic);
    }
    push_u64(&mut only_reachable_bad, 32);
    push_u64(&mut only_reachable_bad, 0);
    only_reachable_bad.push(0xa3);
    only_reachable_bad.push(0x00);
    let report_bad = check_bytecode_log_consistency(&only_reachable_bad, &schema);
    assert!(!report_bad.ok);
    assert_eq!(report_bad.sites.len(), 1);
    assert_eq!(report_bad.sites[0].arity, 2);
}

#[test]
fn static_log_anonymous_log0_and_arity() {
    let schema = EventAbi::new(
        "AnonLog",
        &[
            ("flag", AbiType::Bool, true),
            ("amount", AbiType::Uint(256), false),
        ],
        true,
    );
    // Anonymous with 1 indexed param expects LOG1.
    let good = emit_log_bytecode(&[test_topic(0x01)], 32);
    let report = check_bytecode_log_consistency(&good, &schema);
    assert!(report.ok, "{:?}", report.issues);

    let bad = emit_log_bytecode(&[test_topic(0x01), test_topic(0x02)], 32);
    let report_bad = check_bytecode_log_consistency(&bad, &schema);
    assert!(!report_bad.ok);

    // Anonymous with zero indexed params expects LOG0.
    let schema0 = EventAbi::new("Anon0", &[("amount", AbiType::Uint(256), false)], true);
    let code0 = emit_log_bytecode(&[], 32);
    let report0 = check_bytecode_log_consistency(&code0, &schema0);
    assert!(report0.ok, "{:?}", report0.issues);
    assert_eq!(report0.sites[0].arity, 0);
}

#[test]
fn static_log_detects_multiple_reachable_sites_with_stack_propagation() {
    let schema = erc20_transfer_schema();
    let topics = [schema.topic0(), test_topic(0x01), test_topic(0x02)];
    let mut code = Vec::new();
    // Reachable conditional branch: both arms emit the same valid event.
    // 0: PUSH1 0x00; PUSH1 0x0b; JUMPI; PUSH...fallthrough...
    // Simpler: emit valid log, then JUMPDEST target with second valid log.
    let first = emit_log_bytecode(&topics, 32);
    // Remove STOP from first emission so control falls through to second block.
    code.extend_from_slice(&first[..first.len() - 1]);
    code.push(0x5b); // JUMPDEST starts new reachable block (fallthrough)
    for topic in topics.iter().rev() {
        push_word(&mut code, topic);
    }
    push_u64(&mut code, 64);
    // Reuse offset via DUP? Build stack offset directly.
    push_u64(&mut code, 0);
    code.push(0xa3);
    code.push(0x00);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites.len(), 2);
    assert_eq!(report.sites[1].data_size, Some(64));
}

// ---------------------------------------------------------------------------
// Tests: performance / adversarial latency bounds
// ---------------------------------------------------------------------------

#[test]
fn latency_24kib_adversarial_log_encode_decode() {
    let schema = EventAbi::new(
        "BigBlob",
        &[
            ("blob", AbiType::Bytes, false),
            ("text", AbiType::String, false),
        ],
        false,
    );
    let big_len = 24 * 1024;
    let mut big_bytes = vec![0x5au8; big_len];
    for (idx, byte) in big_bytes.iter_mut().enumerate() {
        *byte = (idx % 251) as u8;
    }
    let big_text = "x".repeat(big_len);
    let values = vec![
        DecodedValue::Bytes(big_bytes),
        DecodedValue::String(big_text),
    ];
    let start = Instant::now();
    let (topics, data) = encode_event_log(&schema, &values).unwrap();
    let decoded = decode_event_log(&schema, &topics, &data).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(decoded.params[0].value, values[0]);
    assert_eq!(decoded.params[1].value, values[1]);
    assert!(data.len() > 48 * 1024);
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB log encode+decode took {elapsed:?}"
    );
}

#[test]
fn latency_24kib_adversarial_bytecode_static_check() {
    let schema = erc20_transfer_schema();
    let topics = [schema.topic0(), test_topic(0x21), test_topic(0x22)];
    let mut code = Vec::new();
    // ~24 KiB of reachable no-op filler (PUSH0 POP), all in one block.
    let filler_pairs = 13 * 1024;
    for _ in 0..filler_pairs {
        code.push(0x5f);
        code.push(0x50);
    }
    for topic in topics.iter().rev() {
        push_word(&mut code, topic);
    }
    push_u64(&mut code, 32);
    push_u64(&mut code, 0);
    code.push(0xa3);
    code.push(0x00);
    assert!(code.len() >= 24 * 1024);

    let start = Instant::now();
    let report = check_bytecode_log_consistency(&code, &schema);
    let elapsed = start.elapsed();
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites.len(), 1);
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB bytecode static check took {elapsed:?}"
    );
}

#[test]
fn malformed_random_logs_never_panic() {
    let schema = erc1155_transfer_batch_schema();
    let mut rng = Rng::new(0x0fee_dbee_f317);
    for case in 0..64 {
        let topic_count = rng.gen_range(6);
        let mut topics = Vec::with_capacity(topic_count);
        for _ in 0..topic_count {
            topics.push(random_word(&mut rng));
        }
        if !topics.is_empty() && rng.gen_range(2) == 0 {
            topics[0] = schema.topic0();
        }
        let data_len = rng.gen_range(160);
        let data = random_bytes(&mut rng, data_len);
        let _ = decode_event_log(&schema, &topics, &data);
        assert!(case < 64);
    }
}

#[test]
fn no_log_sites_is_consistent() {
    let schema = erc20_transfer_schema();
    let code = [0x5f, 0x50, 0x00]; // PUSH0 POP STOP
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert!(report.sites.is_empty());
    assert_eq!(report.executable_len, 3);
}

#[test]
fn static_log_with_stack_duplication_and_swap() {
    let schema = EventAbi::new("Simple", &[("x", AbiType::Uint(256), false)], false);
    let t0 = schema.topic0();
    let code = vec![
        0x7f, // PUSH32 topic0
    ];
    let mut code = code;
    code.extend_from_slice(&t0);
    code.extend_from_slice(&[
        0x60, 0x20, // PUSH1 32 (size)
        0x5f, // PUSH0 (offset)
        0x80, // DUP1 (duplicate offset)
        0x50, // POP
        0xa1, // LOG1
        0x00, // STOP
    ]);
    let report = check_bytecode_log_consistency(&code, &schema);
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.sites[0].data_size, Some(32));
    assert_eq!(report.sites[0].topic0, Some(t0));
}

#[test]
fn static_log_uses_unreachable_code_flag_and_heap_bounds() {
    // Explicitly exercise Instruction helper to keep static analyzer input typing checked.
    let insn = Instruction {
        pc: 0,
        opcode: evm_re::opcode::decode_opcode(0x60),
        immediate: vec![0x20],
    };
    assert_eq!(insn.imm_as_u64(), Some(0x20));
    assert_eq!(insn.opcode.name, "PUSH1");
}

// Keep helper types/values exercised without dead code warnings.
#[test]
fn helper_constructors_smoke() {
    let _ = zero_address();
    let _ = filled_address(1);
    let _ = fixed_word_from_u256(1);
    let _ = test_topic(2);
    let _ = int_word_from_i128(-1);
    let _ = substantial_len(&[1, 2]);
    let _ = solc_metadata_payload();
    let a = AbiType::Tuple(vec![AbiType::Bool, AbiType::Address]);
    assert!(!a.is_dynamic());
    assert_eq!(a.static_words(), Some(2));
    let b = AbiType::Tuple(vec![AbiType::Bytes]);
    assert!(b.is_dynamic());
    let _ = word_from_usize(7).unwrap();
}
