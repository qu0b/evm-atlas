//! Adapter pass: selectors, mutability, and events (`crate::selector`).

use crate::pipeline::{Cx, Pass, PassError};

pub(crate) const ENTRY: super::Entry = &DispatchPass;

struct DispatchPass;

impl Pass for DispatchPass {
    fn id(&self) -> &'static str {
        "dispatch"
    }
    fn version(&self) -> u32 {
        1
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        cx.analysis.dispatch =
            crate::selector::analyze_dispatch_and_events(cx.insns, cx.runnable);
        Ok(())
    }
}
