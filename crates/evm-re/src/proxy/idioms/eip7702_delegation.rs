//! EIP-7702 EOA delegation designator: exactly 23 bytes `0xef0100 || address`.

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip7702_delegation",
    priority: 0,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    if ctx.raw_bytecode.len() == 23 && ctx.raw_bytecode[0..3] == [0xef, 0x01, 0x00] {
        let mut ev = Evaluation::kind(ProxyKind::Eip7702Delegation);
        ev.static_target = Some(format!("0x{}", hex::encode(&ctx.raw_bytecode[3..23])));
        ev.has_delegatecall = Some(false);
        ev
    } else {
        Evaluation::empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_delegation_designator() {
        let raw = hex::decode("ef01001122334455667788990011223344556677889900").unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip7702Delegation);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0x1122334455667788990011223344556677889900")
        );
        assert!(!info.has_delegatecall);
    }

    #[test]
    fn rejects_wrong_prefix_or_length() {
        for raw in [
            hex::decode("ef01011122334455667788990011223344556677889900").unwrap(),
            hex::decode("ef010011223344556677889900112233445566778899").unwrap(),
            Vec::new(),
        ] {
            let info = detect_proxy(&raw, &disassemble(&raw));
            assert_ne!(info.kind, ProxyKind::Eip7702Delegation);
        }
    }
}
