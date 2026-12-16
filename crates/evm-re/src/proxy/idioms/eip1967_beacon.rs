//! EIP-1967 beacon proxy slot detection.

use super::{Context, Entry, Evaluation};
use crate::proxy::slots::{EIP1967_BEACON_SLOT, EIP1967_IMPL_SLOT};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1967_beacon",
    priority: 2,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let has_beacon = ctx.has_slot(EIP1967_BEACON_SLOT);
    let has_impl = ctx.has_slot(EIP1967_IMPL_SLOT);
    let mut ev = Evaluation::empty();
    if has_beacon {
        ev.slots_to_probe.push(format!("0x{EIP1967_BEACON_SLOT}"));
    }
    if ctx.has_delegatecall() && has_beacon && !has_impl {
        ev.kind = Some(ProxyKind::Eip1967BeaconProxy);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_beacon_slot() {
        let raw = hex::decode(concat!(
            "7fa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
            "54",
            "f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1967BeaconProxy);
    }

    #[test]
    fn implementation_slot_takes_precedence_over_beacon() {
        let raw = hex::decode(concat!(
            "7fa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
            "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
            "f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1967TransparentOrUups);
    }
}
