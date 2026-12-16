//! EIP-2535 Diamond proxies: `DELEGATECALL` plus Diamond Loupe selectors or a
//! selector-table lookup (symbolic slot/offset derived from the calldata selector).

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip2535_diamond",
    priority: 6,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let has_diamond_marker = ctx.evidence.has_diamond_facets_selector
        || ctx.evidence.has_diamond_selector_table;
    if ctx.has_delegatecall() && has_diamond_marker {
        Evaluation::kind(ProxyKind::Eip2535Diamond)
    } else {
        Evaluation::empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_diamond_loupe_selector() {
        // PUSH4 facets(), POP, DELEGATECALL
        let raw = hex::decode("637a0ed62750f4").unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    }

    #[test]
    fn detects_selector_table_lookup() {
        // selector = CALLDATALOAD(0) >> 224; slot = selector XOR base; SLOAD; AND mask.
        let raw = hex::decode(concat!(
            "60003560e01c",
            "7f1111111111111111111111111111111111111111111111111111111111111111",
            "18",
            "54",
            "73ffffffffffffffffffffffffffffffffffffffff",
            "16",
            "5a",
            "f4"
        ))
        .unwrap();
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
