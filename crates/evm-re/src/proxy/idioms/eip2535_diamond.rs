//! EIP-2535 Diamond proxies: unmatched calls are forwarded to an address looked up by selector, or
//! the contract forwards them and also implements the Diamond Loupe.

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;
use crate::proxy::forward::Origin;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip2535_diamond",
    priority: 6,
    evaluate,
};

/// `facets()`, `facetAddresses()`, `facetAddress(bytes4)`, `facetFunctionSelectors(address)`.
const LOUPE_SELECTORS: [[u8; 4]; 4] = [
    [0x7a, 0x0e, 0xd6, 0x27],
    [0x52, 0xef, 0x6b, 0x2c],
    [0xcd, 0xff, 0xac, 0xc6],
    [0xad, 0xfc, 0xa1, 0x5e],
];

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let evidence = ctx.evidence;
    let by_selector = evidence.forwarding.origins.contains(&Origin::Selector);
    let has_loupe = LOUPE_SELECTORS
        .iter()
        .any(|s| evidence.pushed_selectors.contains(s));
    if by_selector || ctx.forwards() && has_loupe {
        Evaluation::kind(ProxyKind::Eip2535Diamond)
    } else {
        Evaluation::empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::idioms::forwarder;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_diamond_loupe_selector() {
        // PUSH4 facets(), POP, then a target the walk cannot trace.
        let raw = forwarder("637a0ed6275033");
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    }

    #[test]
    fn detects_selector_table_lookup() {
        // selector = CALLDATALOAD(0) >> 224; slot = selector XOR base; SLOAD; AND mask.
        let raw = forwarder(concat!(
            "60003560e01c",
            "7f1111111111111111111111111111111111111111111111111111111111111111",
            "18",
            "54",
            "73ffffffffffffffffffffffffffffffffffffffff",
            "16"
        ));
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    }

    #[test]
    fn selector_lookup_without_delegatecall_is_not_diamond() {
        let raw = hex::decode(concat!(
            "60003560e01c",
            "7f1111111111111111111111111111111111111111111111111111111111111111",
            "18",
            "54",
            "00"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_ne!(info.kind, ProxyKind::Eip2535Diamond);
    }
}
