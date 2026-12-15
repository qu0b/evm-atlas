//! EIP-1167 minimal proxy clones and established runtime variants.
//!
//! Supported templates:
//! - standard 45-byte EIP-1167 clone and leading-zero shortened `PUSHn` targets
//! - ERC-7511 PUSH0 (Shanghai) 44-byte clone
//! - Solady 44-byte (0age) clone
//! - Solady PUSH0 45-byte clone
//! - Vyper legacy `create_forwarder_to` 51-byte clone

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1167_minimal_proxy",
    priority: 1,
    evaluate,
};

/// Shared EIP-1167 runtime prefix up to and including `PUSH` for the target.
const EIP1167_PREFIX: [u8; 9] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d];
/// Standard EIP-1167 suffix before the jump destination byte and after it.
const EIP1167_SUFFIX_HEAD: [u8; 10] = [
    0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60,
];
const EIP1167_SUFFIX_TAIL: [u8; 4] = [0x57, 0xfd, 0x5b, 0xf3];

const ERC7511_PREFIX: [u8; 9] = [0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x73];
const ERC7511_SUFFIX: [u8; 15] = [
    0x5a, 0xf4, 0x3d, 0x5f, 0x5f, 0x3e, 0x5f, 0x3d, 0x91, 0x60, 0x2a, 0x57, 0xfd, 0x5b, 0xf3,
];

const SOLADY_PREFIX: [u8; 11] = [
    0x3d, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x3d, 0x37, 0x36, 0x3d, 0x73,
];
const SOLADY_SUFFIX: [u8; 13] = [
    0x5a, 0xf4, 0x3d, 0x3d, 0x93, 0x80, 0x3e, 0x60, 0x2a, 0x57, 0xfd, 0x5b, 0xf3,
];

const SOLADY_PUSH0_PREFIX: [u8; 9] =
    [0x5f, 0x5f, 0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0x73];
const SOLADY_PUSH0_SUFFIX: [u8; 16] = [
    0x5a, 0xf4, 0x3d, 0x5f, 0x5f, 0x3e, 0x60, 0x29, 0x57, 0x3d, 0x5f, 0xfd, 0x5b, 0x3d, 0x5f, 0xf3,
];

const VYPER_PREFIX: [u8; 15] = [
    0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x61, 0x10, 0x00, 0x60, 0x00, 0x36, 0x60, 0x00, 0x73,
];
const VYPER_SUFFIX: [u8; 16] = [
    0x5a, 0xf4, 0x60, 0x2c, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x61, 0x10, 0x00, 0x60, 0x00, 0xf3,
];

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let raw = ctx.raw_bytecode;
    let target = standard_or_relaxed(raw)
        .or_else(|| fixed_variant(raw, &ERC7511_PREFIX, &ERC7511_SUFFIX))
        .or_else(|| fixed_variant(raw, &SOLADY_PREFIX, &SOLADY_SUFFIX))
        .or_else(|| fixed_variant(raw, &SOLADY_PUSH0_PREFIX, &SOLADY_PUSH0_SUFFIX))
        .or_else(|| fixed_variant(raw, &VYPER_PREFIX, &VYPER_SUFFIX));
    match target {
        Some(addr) => found(&addr),
        None => Evaluation::empty(),
    }
}

/// EIP-1167 standard and leading-zero shortened `PUSHn` variants. The suffix is
/// validated byte-for-byte including the `PUSH1 <jumpdest>` target (`len - 2`).
fn standard_or_relaxed(raw: &[u8]) -> Option<[u8; 20]> {
    if !(26..=45).contains(&raw.len()) || !raw.starts_with(&EIP1167_PREFIX) {
        return None;
    }
    let push_op = raw[9];
    if !(0x60..=0x73).contains(&push_op) {
        return None;
    }
    let push_len = (push_op - 0x5f) as usize;
    let suffix_start = 10 + push_len;
    if raw.len() != suffix_start + 15 {
        return None;
    }
    let suffix = &raw[suffix_start..];
    if suffix[..10] != EIP1167_SUFFIX_HEAD
        || suffix[10] != (raw.len() - 2) as u8
        || suffix[11..] != EIP1167_SUFFIX_TAIL
    {
        return None;
    }
    let mut addr = [0u8; 20];
    addr[20 - push_len..].copy_from_slice(&raw[10..suffix_start]);
    Some(addr)
}

fn fixed_variant(raw: &[u8], prefix: &[u8], suffix: &[u8]) -> Option<[u8; 20]> {
    if raw.len() != prefix.len() + 20 + suffix.len() {
        return None;
    }
    if !raw.starts_with(prefix) || !raw.ends_with(suffix) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&raw[prefix.len()..prefix.len() + 20]);
    Some(addr)
}

fn found(addr: &[u8]) -> Evaluation {
    let mut ev = Evaluation::kind(ProxyKind::Eip1167MinimalProxy);
    ev.static_target = Some(format!("0x{}", hex::encode(addr)));
    ev.has_delegatecall = Some(true);
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_standard_clone() {
        let raw = hex::decode(
            "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
        )
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0xbebebebebebebebebebebebebebebebebebebebe")
        );
        assert!(info.has_delegatecall);
    }

    #[test]
    fn detects_relaxed_leading_zero_clone() {
        // Z=4: PUSH16 (0x6f) with a 16-byte target (4 leading zero bytes); the
        // revert jump destination is decremented to 0x27 for the 41-byte runtime.
        let raw = hex::decode(
            "363d3d373d3d3d363d6f11223344556677889900aabbccddeeff5af43d82803e903d91602757fd5bf3",
        )
        .unwrap();
        assert_eq!(raw.len(), 41);
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0x0000000011223344556677889900aabbccddeeff")
        );
    }

    #[test]
    fn rejects_non_clone_suffix() {
        let raw = hex::decode(
            "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf4",
        )
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_ne!(info.kind, ProxyKind::Eip1167MinimalProxy);
    }

    #[test]
    fn rejects_loose_relaxed_garbage() {
        // Same length/prefix/suffix tail, but arbitrary middle bytes and a stale
        // jump destination: not a valid minimal proxy.
        let raw = hex::decode(
            "363d3d373d3d3d363d6f11223344556677889900aabbccddeeff5a00deadbeef00c0302b57fd5bf3",
        )
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_ne!(info.kind, ProxyKind::Eip1167MinimalProxy);
    }

    #[test]
    fn detects_erc7511_push0_clone() {
        let raw = hex::decode(
            "365f5f375f5f365f73bebebebebebebebebebebebebebebebebebebebe5af43d5f5f3e5f3d91602a57fd5bf3",
        )
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0xbebebebebebebebebebebebebebebebebebebebe")
        );
    }

    #[test]
    fn detects_solady_and_vyper_variants() {
        for hexcode in [
            "3d3d3d3d363d3d37363d73bebebebebebebebebebebebebebebebebebebebe5af43d3d93803e602a57fd5bf3",
            "5f5f365f5f37365f73bebebebebebebebebebebebebebebebebebebebe5af43d5f5f3e6029573d5ffd5b3d5ff3",
            "366000600037611000600036600073bebebebebebebebebebebebebebebebebebebebe5af4602c57600080fd5b6110006000f3",
        ] {
            let raw = hex::decode(hexcode).unwrap();
            let info = detect_proxy(&raw, &disassemble(&raw));
            assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy, "{hexcode}");
            assert_eq!(
                info.static_target.as_deref(),
                Some("0xbebebebebebebebebebebebebebebebebebebebe")
            );
        }
    }
}
