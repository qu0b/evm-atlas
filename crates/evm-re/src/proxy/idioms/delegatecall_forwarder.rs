//! Generic `DELEGATECALL` forwarders, including size-independent detection of
//! storage-backed `DELEGATECALL(Mask160(SLOAD(slot)))` targets in large bytecodes.

use super::{Context, Entry, Evaluation};
use crate::proxy::ProxyKind;

pub(crate) const ENTRY: Entry = Entry {
    id: "delegatecall_forwarder",
    priority: 7,
    evaluate,
};

fn evaluate(ctx: &Context<'_>) -> Evaluation {
    if !ctx.has_delegatecall() {
        return Evaluation::empty();
    }
    let matches = ctx.evidence.has_forwarding_pattern
        || ctx.evidence.storage_backed_delegatecall
        || ctx.raw_bytecode.len() <= 2048;
    if matches {
        Evaluation::kind(ProxyKind::CustomDelegatecallProxy)
    } else {
        Evaluation::empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::disasm::disassemble;
    use crate::proxy::{detect_proxy, ProxyKind};

    #[test]
    fn detects_forwarding_pattern() {
        // CALLDATACOPY ... DELEGATECALL ... RETURNDATACOPY
        let raw = hex::decode("36600060003736600060003760006000f43d600060003e00").unwrap();
        let info = detect_proxy(&raw, &disassemble(&raw));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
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
