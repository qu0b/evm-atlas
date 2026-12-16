//! EIP-1822 UUPS proxiable slot detection.

use super::{Context, Entry, Evaluation};
use crate::proxy::slots::EIP1822_PROXIABLE_SLOT;
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "eip1822_uups",
    priority: 4,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    let has_slot = ctx.has_slot(EIP1822_PROXIABLE_SLOT);
    let mut ev = Evaluation::empty();
    if has_slot {
        ev.slots_to_probe
            .push(format!("0x{EIP1822_PROXIABLE_SLOT}"));
    }
    if ctx.has_delegatecall() && has_slot {
        ev.kind = Some(ProxyKind::Eip1822Uups);
    }
    ev
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_uups_slot() {
        let raw = hex::decode(concat!(
            "7fc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
            "54",
            "f4"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::Eip1822Uups);
        assert!(info
            .slots_to_probe
            .iter()
            .any(|s| s.ends_with("cf622bcf7")));
    }

    #[test]
    fn ignores_uups_slot_without_delegatecall() {
        let raw = hex::decode(concat!(
            "7fc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
            "00"
        ))
        .unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::None);
        assert_eq!(info.slots_to_probe.len(), 1);
    }
}
