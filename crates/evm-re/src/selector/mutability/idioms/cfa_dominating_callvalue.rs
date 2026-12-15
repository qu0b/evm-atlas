//! RC-CFA proved `CALLVALUE == 0` on every path from PC 0 to the function entry, e.g. a global
//! guard before the dispatcher.

use super::{Ctx, Entry};

pub(crate) const ENTRY: Entry = Entry { detects };

fn detects(c: &Ctx) -> bool {
    c.cfa.callvalue_guarded_blocks.contains(&c.entry_pc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfa::CfaResult;
    use crate::cfg::ControlFlowGraph;

    fn check(guarded: &[usize], entry_pc: usize) -> bool {
        let cfa = CfaResult {
            callvalue_guarded_blocks: guarded.iter().copied().collect(),
            ..CfaResult::default()
        };
        let cfg = ControlFlowGraph::build(&[]);
        detects(&Ctx {
            insns: &[],
            cfg: &cfg,
            cfa: &cfa,
            entry_pc,
        })
    }

    #[test]
    fn detects_entry_dominated_by_guard() {
        assert!(check(&[0x19, 0x40], 0x19));
    }

    #[test]
    fn ignores_unguarded_entry() {
        assert!(!check(&[0x40], 0x19));
    }
}
