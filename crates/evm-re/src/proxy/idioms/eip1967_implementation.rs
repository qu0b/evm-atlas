//! EIP-1967 implementation (and admin) slot detection.

use super::{Context, Entry, Evaluation};
use crate::proxy::slots::{EIP1967_ADMIN_SLOT, EIP1967_IMPL_SLOT};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1967_implementation",
    priority: 3,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let has_impl = ctx.has_slot(EIP1967_IMPL_SLOT);
    let has_admin = ctx.has_slot(EIP1967_ADMIN_SLOT);
    let mut ev = Evaluation::empty();
    if has_impl {
        ev.slots_to_probe.push(format!("0x{EIP1967_IMPL_SLOT}"));
    }
    if has_admin {
        ev.slots_to_probe.push(format!("0x{EIP1967_ADMIN_SLOT}"));
    }
    if ctx.has_delegatecall() && has_impl {
        ev.kind = Some(ProxyKind::Eip1967TransparentOrUups);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::detect_proxy;

    #[test]
    fn matches_impl_slot_with_delegatecall() {
        let raw = hex::decode(concat!(
            "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
            "54",
            "6000f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, crate::proxy::ProxyKind::Eip1967TransparentOrUups);
        assert!(info
            .slots_to_probe
            .iter()
            .any(|s| s.ends_with("382bbc")));
    }

    #[test]
    fn slot_constant_without_delegatecall_is_not_a_proxy() {
        let raw = hex::decode(concat!(
            "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
            "00"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, crate::proxy::ProxyKind::None);
    }
}
