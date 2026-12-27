//! Zero-touch proxy idioms registry.
//!
//! Every `<name>.rs` file in this directory exports `pub(crate) const ENTRY: Entry`.
//! `crates/evm-re/build.rs` discovers them automatically and generates
//! `$OUT_DIR/registry__proxy__idioms.rs`, which this module includes.

use crate::proxy::Evidence;
use crate::proxy::ProxyKind;
use crate::proxy::forward::Origin;

/// Read-only context handed to each proxy idiom.
pub(crate) struct Context<'a> {
    pub raw_bytecode: &'a [u8],
    pub evidence: &'a Evidence,
}

impl Context<'_> {
    /// The slot constant occurs in the code or is read while handling an unmatched call.
    pub(crate) fn has_slot(&self, slot: &str) -> bool {
        self.evidence.mentions(slot)
    }

    /// Unmatched calls are forwarded to the address stored at `slot`. When a forwarding target
    /// cannot be traced, reading the standard slot on the way there names the standard.
    pub(crate) fn forwards_to_slot(&self, slot: &str) -> bool {
        let forwarding = &self.evidence.forwarding;
        forwarding.origins.iter().any(|origin| match origin {
            Origin::Slot(found) => hex::encode(found) == slot,
            Origin::Unresolved => forwarding
                .slots_read
                .iter()
                .any(|read| hex::encode(read) == slot),
            _ => false,
        })
    }

    pub(crate) fn forwards(&self) -> bool {
        !self.evidence.forwarding.origins.is_empty()
    }
}

/// Evidence contributed by a single proxy idiom.
pub(crate) struct Evaluation {
    pub kind: Option<ProxyKind>,
    pub static_target: Option<String>,
    pub slots_to_probe: Vec<String>,
    pub has_delegatecall: Option<bool>,
}

impl Evaluation {
    pub(crate) fn empty() -> Self {
        Self {
            kind: None,
            static_target: None,
            slots_to_probe: Vec::new(),
            has_delegatecall: None,
        }
    }

    pub(crate) fn kind(kind: ProxyKind) -> Self {
        Self {
            kind: Some(kind),
            ..Self::empty()
        }
    }
}

/// One auto-discovered proxy idiom.
pub(crate) struct Entry {
    pub id: &'static str,
    /// Lower numbers take precedence when multiple idioms match.
    pub priority: u8,
    pub evaluate: fn(&Context<'_>) -> Evaluation,
}

/// Runtime that forwards every call to the address `target` leaves on the stack.
#[cfg(test)]
pub(crate) fn forwarder(target: &str) -> Vec<u8> {
    // CALLDATACOPY(0, 0, calldatasize); DELEGATECALL(gas, target, 0, calldatasize, 0, 0)
    hex::decode(format!("{target}365f5f375f5f365f845af400")).expect("hex")
}

include!(concat!(env!("OUT_DIR"), "/registry__proxy__idioms.rs"));
