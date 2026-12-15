use serde::{Deserialize, Serialize};

/// Parsed compiler metadata stripped from the tail of EVM runtime bytecode (Solidity / Vyper CBOR auxdata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractMetadata {
    /// Byte offset where the metadata begins (also the length of executable bytecode).
    pub offset: usize,
    /// Total stripped tail length including the trailing 2-byte big-endian length field.
    pub tail_len: usize,
    /// Compiler family if recognized ("solc" or "vyper").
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

/// Detect and parse trailing Solidity/Vyper CBOR metadata.
/// Handles:
/// - Standard Solidity/Vyper trailing CBOR maps (`major == 5`)
/// - Vyper 0.2.x–0.3.x trailing CBOR arrays (`major == 4`, e.g. `[0, 2, 4]` or `[{"vyper": ...}]`)
/// - Vyper >=0.3.10 post-CBOR immutable trailers (scans backward in 32-byte steps)
pub fn parse_metadata(bytecode: &[u8]) -> Option<ContractMetadata> {
    if bytecode.len() < 4 {
        return None;
    }
    if let Some(meta) = parse_metadata_at_end(bytecode, bytecode.len()) {
        return Some(meta);
    }
    // Vyper >=0.3.10 appends 32-byte constructor immutables *after* the CBOR tail.
    let max_imm_tail = 2048.min(bytecode.len().saturating_sub(8));
    for back in (32..=max_imm_tail).step_by(32) {
        let end = bytecode.len() - back;
        if let Some(mut meta) = parse_metadata_at_end(bytecode, end)
            && meta.compiler.as_deref() == Some("vyper")
        {
            meta.tail_len = bytecode.len() - meta.offset;
            return Some(meta);
        }
    }
    None
}

fn parse_metadata_at_end(bytecode: &[u8], end: usize) -> Option<ContractMetadata> {
    if end < 4 || end > bytecode.len() {
        return None;
    }
    let cbor_len = u16::from_be_bytes([bytecode[end - 2], bytecode[end - 1]]) as usize;
    // Sanity bounds: Solidity/Vyper auxdata maps/arrays are typically 4..1024 bytes.
    if !(4..=1024).contains(&cbor_len) || cbor_len + 2 > end {
        return None;
    }
    let offset = end - 2 - cbor_len;
    let slice = &bytecode[offset..end - 2];

    let mut cur = CborCursor::new(slice);
    let top_major = cur.peek_major()?;

    // Vyper 0.2.x–0.3.3 sometimes emits a CBOR array at top-level containing either a 3-int version
    // or a map with `"vyper"`.
    if top_major == 4 {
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
                    for _ in 0..mlen {
                        let k = cur.read_text_string()?;
                        keys.push(k.clone());
                        if k == "vyper" {
                            saw_vyper_map = true;
                            compiler = Some("vyper".to_string());
                            if cur.peek_major()? == 4 {
                                let vlen = cur.read_array_header()?;
                                let mut vp = Vec::new();
                                for _ in 0..vlen {
                                    if let Some(n) = cur.read_uint() {
                                        vp.push(n.to_string());
                                    } else {
                                        cur.skip_value()?;
                                    }
                                }
                                if !vp.is_empty() {
                                    compiler_version = Some(vp.join("."));
                                }
                            } else {
                                cur.skip_value()?;
                            }
                        } else {
                            cur.skip_value()?;
                        }
                    }
                }
                _ => cur.skip_value()?,
            }
        }
        if cur.pos != slice.len() {
            return None;
        }
        if !saw_vyper_map && version_parts.len() == 3 {
            compiler = Some("vyper".to_string());
            compiler_version = Some(version_parts.join("."));
            keys.push("vyper_array".to_string());
        } else if !saw_vyper_map {
            return None;
        }
        return Some(ContractMetadata {
            offset,
            tail_len: cbor_len + 2,
            compiler,
            compiler_version,
            ipfs_hex: None,
            swarm_hex: None,
            experimental: false,
            keys,
        });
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
                compiler = Some("solc".to_string());
                match cur.peek_major()? {
                    2 => {
                        let b = cur.read_byte_string()?;
                        if b.len() == 3 {
                            compiler_version = Some(format!("{}.{}.{}", b[0], b[1], b[2]));
                        } else {
                            compiler_version = Some(format!("0x{}", hex::encode(b)));
                        }
                    }
                    3 => {
                        compiler_version = Some(cur.read_text_string()?);
                    }
                    _ => cur.skip_value()?,
                }
            }
            "vyper" => {
                has_known_key = true;
                compiler = Some("vyper".to_string());
                if cur.peek_major()? == 4 {
                    let arr_len = cur.read_array_header()?;
                    let mut parts = Vec::new();
                    for _ in 0..arr_len {
                        if let Some(n) = cur.read_uint() {
                            parts.push(n.to_string());
                        } else {
                            cur.skip_value()?;
                        }
                    }
                    if !parts.is_empty() {
                        compiler_version = Some(parts.join("."));
                    }
                } else {
                    cur.skip_value()?;
                }
            }
            "experimental" => {
                has_known_key = true;
                experimental = cur.read_bool().unwrap_or(false);
            }
            _ => {
                cur.skip_value()?;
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

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_head(&mut self) -> Option<(u8, u64)> {
        let first = self.read_byte()?;
        let major = first >> 5;
        let info = first & 0x1f;
        let val = match info {
            0..=23 => info as u64,
            24 => self.read_byte()? as u64,
            25 => {
                let b0 = self.read_byte()?;
                let b1 = self.read_byte()?;
                u16::from_be_bytes([b0, b1]) as u64
            }
            26 => {
                let bytes = [
                    self.read_byte()?,
                    self.read_byte()?,
                    self.read_byte()?,
                    self.read_byte()?,
                ];
                u32::from_be_bytes(bytes) as u64
            }
            27 => {
                let mut bytes = [0u8; 8];
                for slot in &mut bytes {
                    *slot = self.read_byte()?;
                }
                u64::from_be_bytes(bytes)
            }
            _ => return None,
        };
        Some((major, val))
    }

    fn read_map_header(&mut self) -> Option<usize> {
        let (major, len) = self.read_head()?;
        if major == 5 {
            usize::try_from(len).ok()
        } else {
            None
        }
    }

    fn read_array_header(&mut self) -> Option<usize> {
        let (major, len) = self.read_head()?;
        if major == 4 {
            usize::try_from(len).ok()
        } else {
            None
        }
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
        let len = usize::try_from(len).ok()?;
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

    fn skip_value(&mut self) -> Option<()> {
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
                for _ in 0..val {
                    self.skip_value()?;
                }
                Some(())
            }
            5 => {
                for _ in 0..val {
                    self.skip_value()?;
                    self.skip_value()?;
                }
                Some(())
            }
            6 => self.skip_value(),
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
