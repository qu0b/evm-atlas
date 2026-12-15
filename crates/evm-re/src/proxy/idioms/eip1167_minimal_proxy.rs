//! EIP-1167 minimal proxy clones (standard 45-byte and relaxed leading-zero variants).

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1167_minimal_proxy",
    priority: 1,
    evaluate,
};

const PREFIX: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
const SUFFIX: [u8; 15] = [
    0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
];

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let raw = ctx.raw_bytecode;

    if raw.len() == 45 && raw[0..10] == PREFIX && raw[30..45] == SUFFIX {
        return found(&raw[10..30]);
    }

    // Relaxed variant: leading-zero vanity targets use PUSH16..PUSH20 at offset 9.
    if (35..=46).contains(&raw.len())
        && raw.starts_with(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d])
        && raw.ends_with(&[0xfd, 0x5b, 0xf3])
        && raw.len() > 10
        && (0x60..=0x73).contains(&raw[9])
    {
        let push_len = (raw[9] - 0x5f) as usize;
        if 10 + push_len < raw.len() {
            let mut addr = [0u8; 20];
            addr[20 - push_len..].copy_from_slice(&raw[10..10 + push_len]);
            return found(&addr);
        }
    }

    Evaluation::empty()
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
        // PUSH16 (0x6f) with a 16-byte target (12 leading zero bytes).
        let raw = hex::decode("363d3d373d3d3d363d6f11223344556677889900aabbccddeeff5af43d82803e903d91602b57fd5bf3").unwrap();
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
}
