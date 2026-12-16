//! `CALLVALUE` guard idioms: each member file recognizes one way a function rejects non-zero
//! `msg.value`, and is auto-registered by `build.rs`. A function is guarded if any idiom matches.

use crate::cfa::CfaResult;
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;

include!(concat!(
    env!("OUT_DIR"),
    "/registry__selector__mutability__idioms.rs"
));

/// One `CALLVALUE` guard idiom.
pub(crate) struct Entry {
    pub detects: fn(&Ctx) -> bool,
}

pub(crate) struct Ctx<'a> {
    pub insns: &'a [Instruction],
    pub cfg: &'a ControlFlowGraph,
    pub cfa: &'a CfaResult,
    pub entry_pc: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lists_every_guard_idiom() {
        assert_eq!(
            NAMES,
            ["cfa_dominating_callvalue", "prologue_callvalue_revert"]
        );
    }
}
