//! Adapter pass wrapping the existing per-block symbolic lifting analysis.

use crate::ir::analyze_symbolic;
use crate::pipeline::{Cx, Pass, PassError};

struct SymbolicPass;

impl Pass for SymbolicPass {
    fn id(&self) -> &'static str {
        "symbolic"
    }

    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        cx.analysis.symbolic = analyze_symbolic(cx.insns, cx.cfg);
        Ok(())
    }
}

fn create() -> Box<dyn Pass> {
    Box::new(SymbolicPass)
}

pub(crate) const ENTRY: super::Entry = super::Entry {
    id: "symbolic",
    version: 1,
    create,
};
