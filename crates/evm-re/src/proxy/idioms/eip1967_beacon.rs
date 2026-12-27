//! EIP-1967 beacon proxy slot detection.

use super::{Context, Entry, Evaluation};
use crate::proxy::slots::{EIP1967_BEACON_SLOT, EIP1967_IMPL_SLOT};
use crate::proxy::ProxyKind;
use crate::proxy::forward::{Origin, Place};

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1967_beacon",
    priority: 2,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    // The beacon is usually read from its slot. OpenZeppelin 5 embeds it as an immutable instead and
    // only its constructor writes the slot, so asking any contract for `implementation()` counts.
    let asks_beacon = ctx.evidence.forwarding.origins.iter().any(|origin| {
        matches!(origin, Origin::Answer { from, implementation }
            if *implementation
                || matches!(from, Place::Slot(s) if hex::encode(s) == EIP1967_BEACON_SLOT))
    });
    let mut ev = Evaluation::empty();
    if asks_beacon || ctx.has_slot(EIP1967_BEACON_SLOT) {
        ev.slots_to_probe.push(format!("0x{EIP1967_BEACON_SLOT}"));
    }
    if asks_beacon
        || ctx.forwards_to_slot(EIP1967_BEACON_SLOT) && !ctx.forwards_to_slot(EIP1967_IMPL_SLOT)
    {
        ev.kind = Some(ProxyKind::Eip1967BeaconProxy);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::idioms::forwarder;
    use crate::proxy::slots::{EIP1967_BEACON_SLOT, EIP1967_IMPL_SLOT};
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_beacon_slot() {
        let raw = forwarder(&format!("7f{EIP1967_BEACON_SLOT}54"));
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1967BeaconProxy);
    }

    #[test]
    fn implementation_slot_takes_precedence_over_beacon() {
        let raw = forwarder(&format!(
            "7f{EIP1967_BEACON_SLOT}54507f{EIP1967_IMPL_SLOT}54"
        ));
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1967TransparentOrUups);
    }
}
