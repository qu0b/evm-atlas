use serde::{Deserialize, Serialize};

/// Parsed compiler metadata stripped from the tail of EVM runtime bytecode (Solidity / Vyper CBOR auxdata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractMetadata {
    /// Byte offset where the metadata begins (also the length of executable bytecode).
    pub offset: usize,
    /// Total stripped tail length including the trailing 2-byte big-endian length field.
    pub tail_len: usize,
    /// Compiler family if recognized ("solc", "solx", "solar", "vyper", "fe", "solang", or "huff").
    pub compiler: Option<String>,
    /// Compiler version string if present (e.g., "0.8.26").
    pub compiler_version: Option<String>,
    /// IPFS CIDv0/hex digest if present.
    pub ipfs_hex: Option<String>,
    /// Swarm bzzr0/bzzr1 hex digest if present.
    pub swarm_hex: Option<String>,
    /// Whether `experimental: true` was set in metadata.
    pub experimental: bool,
    /// Raw CBOR keys discovered.
    pub keys: Vec<String>,
}

/// Maximum accepted CBOR auxdata payload length in bytes.
const MAX_CBOR_LEN: usize = 1024;
/// Maximum CBOR nesting depth accepted while skipping/parsing values.
const MAX_DEPTH: usize = 16;
/// Maximum Vyper post-CBOR immutable/data trailer scanned by [`parse_metadata`].
const MAX_IMMUTABLE_TRAILER: usize = 2048;

/// Detect and parse trailing Solidity/Vyper CBOR metadata.
/// Handles:
/// - Standard Solidity/Vyper trailing CBOR maps (`major == 5`), including `solc`, `ipfs`,
///   `bzzr0`, `bzzr1`, `experimental`, and known alternative compiler keys (`solar`, `fe`, `solang`, `huff`)
/// - Vyper 0.2.x–0.3.x trailing CBOR arrays (`major == 4`, e.g. `[0, 2, 4]` or `[{"vyper": ...}]`)
/// - Vyper >=0.3.10 post-CBOR immutable trailers (32-byte word steps and bounded non-aligned
///   trailing data)
pub fn parse_metadata(bytecode: &[u8]) -> Option<ContractMetadata> {
    if bytecode.len() < 4 {
        return None;
    }
    if let Some(meta) = parse_metadata_at_end(bytecode, bytecode.len()) {
        return Some(meta);
    }
    // Vyper >=0.3.10 appends immutable values (and sometimes other trailing data) *after* the
    // CBOR tail. Scan backwards from the end in increasing trailer length so the nearest valid
    // Vyper CBOR tail wins (word-aligned and non-aligned trailers are considered together).
    // Only Vyper metadata is accepted here and the trailing region must look like immutable
    // data rather than zero padding, so ordinary Solidity bytecode cannot easily false-positive.
    let max_tail = MAX_IMMUTABLE_TRAILER.min(bytecode.len().saturating_sub(4));
    for back in 1..=max_tail {
        let end = bytecode.len() - back;
        if end < 4 {
            break;
        }
        // Cheap pre-filter: the 2-byte length field must be plausible and point at a
        // plausible CBOR map/array header before doing any parsing work.
        let cbor_len = u16::from_be_bytes([bytecode[end - 2], bytecode[end - 1]]) as usize;
        if !(4..=MAX_CBOR_LEN).contains(&cbor_len) || cbor_len + 2 > end {
            continue;
        }
        let offset = end - 2 - cbor_len;
        let major = bytecode[offset] >> 5;
        if major != 4 && major != 5 {
            continue;
        }
        if let Some(mut meta) = parse_metadata_at_end(bytecode, end)
            && meta.compiler.as_deref() == Some("vyper")
            && is_plausible_vyper_trailer(&bytecode[end..])
        {
            meta.tail_len = bytecode.len() - meta.offset;
            return Some(meta);
        }
    }
    None
}

/// A Vyper >=0.3.10 post-CBOR immutable trailer consists of 32-byte immutable words (possibly
/// followed by bounded unaligned compiler data). Reject all-zero trailing data: that is ordinary
/// zero padding, not an immutable section, and treating it as a trailer causes false positives
/// when a Vyper-like CBOR map is embedded inside Solidity bytecode.
fn is_plausible_vyper_trailer(trailer: &[u8]) -> bool {
    !trailer.is_empty() && trailer.len() <= MAX_IMMUTABLE_TRAILER && trailer.iter().any(|&b| b != 0)
}

/// Find all trailing and embedded valid CBOR metadata tails in `bytecode`.
///
/// Useful for factory contracts that embed child creation/runtime bytecode carrying its own
/// CBOR auxdata. Results are sorted by `offset` and deduplicated by metadata start offset.
/// The scan is linear in the bytecode length and only runs the bounded CBOR parser on
/// candidate positions whose 2-byte length field and leading header byte look plausible.
pub fn find_all_metadata(bytecode: &[u8]) -> Vec<ContractMetadata> {
    let mut found = Vec::new();
    if bytecode.len() < 4 {
        return found;
    }
    for end in 4..=bytecode.len() {
        let cbor_len = u16::from_be_bytes([bytecode[end - 2], bytecode[end - 1]]) as usize;
        if !(4..=MAX_CBOR_LEN).contains(&cbor_len) || cbor_len + 2 > end {
            continue;
        }
        let offset = end - 2 - cbor_len;
        let major = bytecode[offset] >> 5;
        if major != 4 && major != 5 {
            continue;
        }
        if let Some(meta) = parse_metadata_at_end(bytecode, end) {
            found.push(meta);
        }
    }
    // Sort by start offset, preferring the longer tail when two candidates start at the same
    // offset, then drop duplicate starts and overlapping tails (e.g. a valid-looking CBOR tail
    // accidentally embedded inside another metadata map's digest bytes).
    found.sort_unstable_by_key(|m| (m.offset, std::cmp::Reverse(m.tail_len)));
    let mut deduped: Vec<ContractMetadata> = Vec::with_capacity(found.len());
    let mut last_end = 0usize;
    for meta in found {
        if let Some(last) = deduped.last()
            && (meta.offset == last.offset || meta.offset < last_end)
        {
            continue;
        }
        last_end = meta.offset + meta.tail_len;
        deduped.push(meta);
    }
    deduped
}

fn parse_vyper_array_metadata(
    cur: &mut CborCursor<'_>,
    slice: &[u8],
    offset: usize,
    cbor_len: usize,
) -> Option<ContractMetadata> {
    let arr_len = cur.read_array_header()?;
    if arr_len == 0 || arr_len > 8 {
        return None;
    }
    let mut version_parts = Vec::new();
    let mut compiler = None;
    let mut compiler_version = None;
    let mut keys = Vec::new();
    let mut saw_vyper_map = false;

    for _ in 0..arr_len {
        match cur.peek_major()? {
            0 => {
                if let Some(n) = cur.read_uint() {
                    version_parts.push(n.to_string());
                }
            }
            5 => {
                let mlen = cur.read_map_header()?;
                if mlen > 16 {
                    return None;
                }
                for _ in 0..mlen {
                    let k = cur.read_text_string()?;
                    keys.push(k.clone());
                    if k == "vyper" {
                        saw_vyper_map = true;
                        compiler = Some("vyper".to_string());
                        compiler_version = read_version_value(cur, 2)?;
                    } else {
                        cur.skip_value(2)?;
                    }
                }
            }
            _ => cur.skip_value(1)?,
        }
    }
    if cur.pos != slice.len() {
        return None;
    }
    if !saw_vyper_map {
        // The legacy flat array form is `[0, major, minor]`; requiring the leading zero avoids
        // accepting arbitrary 3-element CBOR integer arrays as Vyper metadata.
        if version_parts.len() == 3 && version_parts[0] == "0" {
            compiler = Some("vyper".to_string());
            compiler_version = Some(version_parts.join("."));
            keys.push("vyper_array".to_string());
        } else {
            return None;
        }
    }
    Some(ContractMetadata {
        offset,
        tail_len: cbor_len + 2,
        compiler,
        compiler_version,
        ipfs_hex: None,
        swarm_hex: None,
        experimental: false,
        keys,
    })
}

/// Parse a compiler version value encoded as a text string, a 3-byte binary version, an array of
/// integers (e.g. Vyper's `[0, 3, 10]`), or skip any other well-formed CBOR value.
fn read_version_value(cur: &mut CborCursor<'_>, depth: usize) -> Option<Option<String>> {
    match cur.peek_major()? {
        3 => Some(Some(cur.read_version_text()?)),
        2 => {
            let b = cur.read_byte_string()?;
            if b.len() == 3 {
                Some(Some(format!("{}.{}.{}", b[0], b[1], b[2])))
            } else {
                Some(Some(format!("0x{}", hex::encode(b))))
            }
        }
        4 => {
            let len = cur.read_array_header()?;
            let mut parts = Vec::new();
            for _ in 0..len {
                if let Some(n) = cur.read_uint() {
                    parts.push(n.to_string());
                } else {
                    cur.skip_value(depth)?;
                }
            }
            if parts.is_empty() {
                Some(None)
            } else {
                Some(Some(parts.join(".")))
            }
        }
        _ => {
            cur.skip_value(depth)?;
            Some(None)
        }
    }
}

fn parse_metadata_at_end(bytecode: &[u8], end: usize) -> Option<ContractMetadata> {
    if end < 4 || end > bytecode.len() {
        return None;
    }
    let cbor_len = u16::from_be_bytes([bytecode[end - 2], bytecode[end - 1]]) as usize;
    // Sanity bounds: Solidity/Vyper auxdata maps/arrays are typically 4..1024 bytes.
    if !(4..=MAX_CBOR_LEN).contains(&cbor_len) || cbor_len + 2 > end {
        return None;
    }
    let offset = end - 2 - cbor_len;
    let slice = &bytecode[offset..end - 2];

    let mut cur = CborCursor::new(slice);
    let top_major = cur.peek_major()?;

    // Vyper 0.2.x–0.3.3 sometimes emits a CBOR array at top-level containing either a 3-int version
    // or a map with `"vyper"`.
    if top_major == 4 {
        return parse_vyper_array_metadata(&mut cur, slice, offset, cbor_len);
    }
    if top_major != 5 {
        return None;
    }

    let map_len = cur.read_map_header()?;
    if map_len == 0 || map_len > 16 {
        return None;
    }

    let mut compiler = None;
    let mut compiler_version = None;
    let mut ipfs_hex = None;
    let mut swarm_hex = None;
    let mut experimental = false;
    let mut keys = Vec::with_capacity(map_len);
    let mut has_known_key = false;

    for _ in 0..map_len {
        let key = cur.read_text_string()?;
        keys.push(key.clone());
        match key.as_str() {
            "ipfs" => {
                has_known_key = true;
                let bytes = cur.read_byte_string()?;
                ipfs_hex = Some(format!("0x{}", hex::encode(bytes)));
            }
            "bzzr0" | "bzzr1" => {
                has_known_key = true;
                let bytes = cur.read_byte_string()?;
                swarm_hex = Some(format!("0x{}", hex::encode(bytes)));
            }
            "solc" => {
                has_known_key = true;
                compiler_version = read_version_value(&mut cur, 2)?;
                // solx has the frontend of solc, and names itself in front of its version.
                let is_solx = (compiler_version.as_deref()).is_some_and(|v| v.starts_with("solx:"));
                compiler = Some(if is_solx { "solx" } else { "solc" }.to_string());
            }
            "vyper" => {
                has_known_key = true;
                compiler = Some("vyper".to_string());
                compiler_version = read_version_value(&mut cur, 2)?;
            }
            "experimental" => {
                has_known_key = true;
                experimental = cur.read_bool()?;
            }
            "solar" | "fe" | "solang" | "huff" => {
                has_known_key = true;
                compiler = Some(key.clone());
                compiler_version = read_version_value(&mut cur, 2)?;
            }
            _ => {
                cur.skip_value(2)?;
            }
        }
    }

    // Must consume the full CBOR slice cleanly and contain at least one known compiler metadata key.
    if cur.pos != slice.len() || !has_known_key {
        return None;
    }

    if compiler.is_none() && (ipfs_hex.is_some() || swarm_hex.is_some()) {
        compiler = Some("solc".to_string());
    }

    Some(ContractMetadata {
        offset,
        tail_len: cbor_len + 2,
        compiler,
        compiler_version,
        ipfs_hex,
        swarm_hex,
        experimental,
        keys,
    })
}

/// Returns `(executable_code_slice, parsed_metadata)`.
pub fn strip_metadata(bytecode: &[u8]) -> (&[u8], Option<ContractMetadata>) {
    if let Some(meta) = parse_metadata(bytecode) {
        (&bytecode[..meta.offset], Some(meta))
    } else {
        (bytecode, None)
    }
}

struct CborCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CborCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn peek_major(&self) -> Option<u8> {
        self.data.get(self.pos).map(|b| b >> 5)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_head(&mut self) -> Option<(u8, u64)> {
        let first = self.read_byte()?;
        let major = first >> 5;
        let info = first & 0x1f;
        let (val, minimal) = match info {
            0..=23 => (info as u64, true),
            24 => {
                let v = self.read_byte()? as u64;
                (v, v >= 24)
            }
            25 => {
                let b0 = self.read_byte()?;
                let b1 = self.read_byte()?;
                let v = u16::from_be_bytes([b0, b1]) as u64;
                (v, v > 0xff)
            }
            26 => {
                let bytes = [
                    self.read_byte()?,
                    self.read_byte()?,
                    self.read_byte()?,
                    self.read_byte()?,
                ];
                let v = u32::from_be_bytes(bytes) as u64;
                (v, v > 0xffff)
            }
            27 => {
                let mut bytes = [0u8; 8];
                for slot in &mut bytes {
                    *slot = self.read_byte()?;
                }
                let v = u64::from_be_bytes(bytes);
                (v, v > 0xffff_ffff)
            }
            _ => return None,
        };
        // Reject non-canonical (over-wide) integer/length encodings. Major 7 covers simple
        // values (where over-wide simple values are still non-canonical) and floats, whose
        // payload bits are not integer lengths.
        if major != 7 {
            if !minimal {
                return None;
            }
        } else if info == 24 && val < 24 {
            return None;
        }
        Some((major, val))
    }

    fn read_map_header(&mut self) -> Option<usize> {
        let (major, len) = self.read_head()?;
        if major != 5 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        let remaining = self.remaining();
        // Each map entry needs at least one byte for its key and one for its value.
        if len > remaining / 2 {
            return None;
        }
        Some(len)
    }

    fn read_array_header(&mut self) -> Option<usize> {
        let (major, len) = self.read_head()?;
        if major != 4 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        if len > self.remaining() {
            return None;
        }
        Some(len)
    }

    fn read_uint(&mut self) -> Option<u64> {
        if self.peek_major()? != 0 {
            return None;
        }
        let (_, val) = self.read_head()?;
        Some(val)
    }

    fn read_byte_string(&mut self) -> Option<&'a [u8]> {
        let (major, len) = self.read_head()?;
        if major != 2 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        let end = self.pos.checked_add(len)?;
        let out = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn read_text_string(&mut self) -> Option<String> {
        let (major, len) = self.read_head()?;
        if major != 3 {
            return None;
        }
        self.read_utf8(usize::try_from(len).ok()?)
    }

    /// Read a text whose length may have a byte of its own although it is below 24.
    ///
    /// solx writes every version like that, also `solx:0.1.8;solc:0.8.34` with its 22 bytes.
    /// CBOR allows it (RFC 8949, section 4.1), only the preferred form is shorter.
    fn read_version_text(&mut self) -> Option<String> {
        if self.data.get(self.pos) != Some(&0x78) {
            return self.read_text_string();
        }
        self.pos += 1;
        let len = self.read_byte()?;
        self.read_utf8(len.into())
    }

    fn read_utf8(&mut self, len: usize) -> Option<String> {
        let end = self.pos.checked_add(len)?;
        let out = std::str::from_utf8(self.data.get(self.pos..end)?)
            .ok()?
            .to_string();
        self.pos = end;
        Some(out)
    }

    fn read_bool(&mut self) -> Option<bool> {
        let b = self.read_byte()?;
        match b {
            0xf4 => Some(false),
            0xf5 => Some(true),
            _ => None,
        }
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        let (major, val) = self.read_head()?;
        match major {
            0 | 1 | 7 => Some(()),
            2 | 3 => {
                let len = usize::try_from(val).ok()?;
                let end = self.pos.checked_add(len)?;
                if end > self.data.len() {
                    return None;
                }
                self.pos = end;
                Some(())
            }
            4 => {
                let len = usize::try_from(val).ok()?;
                if len > self.remaining() {
                    return None;
                }
                for _ in 0..len {
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            5 => {
                let len = usize::try_from(val).ok()?;
                if len > self.remaining() / 2 {
                    return None;
                }
                for _ in 0..len {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            6 => {
                if depth + 1 > MAX_DEPTH {
                    return None;
                }
                self.skip_value(depth + 1)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_solc_ipfs_metadata() {
        // Real solc 0.8.20 style CBOR tail: a2 64 "ipfs" 58 22 <34 bytes> 64 "solc" 43 00 08 14 00 33
        let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
        let mut cbor = Vec::new();
        cbor.push(0xa2); // map(2)
        cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
        cbor.extend_from_slice(&[0x58, 0x22]);
        cbor.extend_from_slice(&[0x12; 34]);
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
        let len = cbor.len() as u16;
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&len.to_be_bytes());

        let (exec, meta) = strip_metadata(&code);
        assert_eq!(exec.len(), 6);
        let meta = meta.expect("metadata should parse");
        assert_eq!(meta.compiler.as_deref(), Some("solc"));
        assert_eq!(meta.compiler_version.as_deref(), Some("0.8.20"));
        assert!(meta.ipfs_hex.is_some());
    }
}
