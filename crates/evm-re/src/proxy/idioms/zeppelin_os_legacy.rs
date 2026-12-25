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
    if ctx.forwards_to_slot(ZEPPELINOS_IMPL_SLOT) {
        ev.kind = Some(ProxyKind::ZeppelinOsLegacyProxy);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::idioms::forwarder;
    use crate::proxy::slots::{ZEPPELINOS_ADMIN_SLOT, ZEPPELINOS_IMPL_SLOT};
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_legacy_implementation_slot() {
        let raw = forwarder(&format!("7f{ZEPPELINOS_IMPL_SLOT}54"));
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::ZeppelinOsLegacyProxy);
    }

    #[test]
    fn admin_slot_alone_is_probed_but_custom() {
        let raw = forwarder(&format!("7f{ZEPPELINOS_ADMIN_SLOT}5450600754"));
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
        assert!(info
            .slots_to_probe
            .iter()
            .any(|s| s.ends_with("ff9390b")));
    }
}
