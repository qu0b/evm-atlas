//! Pre-EIP-1967 ZeppelinOS / OpenZeppelin legacy proxy slots.

use super::{Context, Entry, Evaluation};
use crate::proxy::slots::{ZEPPELINOS_ADMIN_SLOT, ZEPPELINOS_IMPL_SLOT};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "zeppelin_os_legacy",
    priority: 5,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let has_impl = ctx.has_slot(ZEPPELINOS_IMPL_SLOT);
    let has_admin = ctx.has_slot(ZEPPELINOS_ADMIN_SLOT);
    let mut ev = Evaluation::empty();
    if has_impl {
        ev.slots_to_probe.push(format!("0x{ZEPPELINOS_IMPL_SLOT}"));
    }
    if has_admin {
        ev.slots_to_probe
            .push(format!("0x{ZEPPELINOS_ADMIN_SLOT}"));
    }
    if ctx.has_delegatecall() && has_impl {
        ev.kind = Some(ProxyKind::ZeppelinOsLegacyProxy);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_legacy_implementation_slot() {
        let raw = hex::decode(concat!(
            "7f7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
            "54",
            "f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::ZeppelinOsLegacyProxy);
    }

    #[test]
    fn admin_slot_alone_is_probed_but_custom() {
        let raw = hex::decode(concat!(
            "7f10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
            "54",
            "f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
        assert!(info
            .slots_to_probe
            .iter()
            .any(|s| s.ends_with("ff9390b")));
    }
}
