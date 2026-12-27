//! Proxies outside the named standards, with their target when it is embedded in the code or stored
//! in a slot of its own.

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;
use crate::proxy::forward::Origin;

pub(crate) const ENTRY: Entry = Entry {
    id: "delegatecall_forwarder",
    priority: 7,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let origins = &ctx.evidence.forwarding.origins;
    if origins.is_empty() {
        return Evaluation::empty();
    }
    let mut ev = Evaluation::kind(ProxyKind::CustomDelegatecallProxy);
    for origin in origins {
        if let Origin::Slot(slot) = origin {
            ev.slots_to_probe.push(format!("0x{}", hex::encode(slot)));
        }
    }
    // One of several possible targets is not *the* target.
    let places = origins.iter().filter(|&origin| *origin != Origin::Nowhere);
    if let [Origin::Constant(address)] = places.collect::<Vec<_>>()[..] {
        ev.static_target = Some(format!("0x{}", hex::encode(address)));
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::idioms::forwarder;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_forwarding_pattern() {
        let raw = forwarder("600754");
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
        assert_eq!(info.slots_to_probe, [format!("0x{:064x}", 7)]);
    }

    #[test]
    fn large_plain_delegatecall_is_not_a_proxy() {
        // > 2048 bytes with DELEGATECALL but no forwarding pattern and no storage-backed target.
        let mut raw = vec![0x00; 2500];
        raw.push(0xf4);
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::None);
        assert!(info.has_delegatecall);
    }
}
