//! Zero-touch proxy idioms registry.
//!
//! Every `<name>.rs` file in this directory exports `pub(crate) const ENTRY: Entry`.
//! `crates/evm-re/build.rs` discovers them automatically and generates
//! `$OUT_DIR/registry__proxy__idioms.rs`, which this module includes.

use crate::disasm::Instruction;
use crate::proxy::ProxyKind;
use crate::proxy::symbolic::Evidence;

/// Read-only context handed to each proxy idiom.
pub(crate) struct Context<'a> {
    pub raw_bytecode: &'a [u8],
    /// Decoded instructions, available to idioms that need raw opcode scans.
    #[allow(dead_code)]
    pub insns: &'a [Instruction],
    pub evidence: &'a Evidence,
}

impl Context<'_> {
    pub(crate) fn has_delegatecall(&self) -> bool {
        self.evidence.has_delegatecall
    }

    pub(crate) fn has_slot(&self, slot_hex: &str) -> bool {
        self.evidence.has_slot(slot_hex)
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

include!(concat!(env!("OUT_DIR"), "/registry__proxy__idioms.rs"));
