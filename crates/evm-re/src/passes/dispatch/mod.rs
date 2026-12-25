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
        let mut dispatch = crate::selector::analyze_dispatch_and_events(cx.code, cx.runnable);
        // It also finds each `LOG` with a constant next to it, whether or not a call can run it.
        (dispatch.events).retain(|event| cx.runnable.block_containing_pc(event.pc).is_some());
        cx.analysis.dispatch = dispatch;
        Ok(())
    }
}
