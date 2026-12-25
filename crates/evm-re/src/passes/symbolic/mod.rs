//! Adapter pass: storage slots, calldata offsets, and call counts (`crate::ir`).

use crate::pipeline::{Cx, Pass, PassError};

pub(crate) const ENTRY: super::Entry = &SymbolicPass;

struct SymbolicPass;

impl Pass for SymbolicPass {
    fn id(&self) -> &'static str {
        "symbolic"
    }
    fn version(&self) -> u32 {
        1
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        cx.analysis.symbolic = crate::ir::analyze_symbolic(cx.code, cx.runnable);
        Ok(())
    }
}
