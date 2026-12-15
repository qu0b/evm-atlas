//! Adapter pass wrapping the existing selector/event dispatcher analysis.

use crate::pipeline::{Cx, Pass, PassError};
use crate::selector::analyze_dispatch_and_events;

struct DispatchPass;

impl Pass for DispatchPass {
    fn id(&self) -> &'static str {
        "dispatch"
    }

    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        cx.analysis.dispatch = analyze_dispatch_and_events(cx.insns, cx.cfg);
        Ok(())
    }
}

fn create() -> Box<dyn Pass> {
    Box::new(DispatchPass)
}

pub(crate) const ENTRY: super::Entry = super::Entry {
    id: "dispatch",
    version: 1,
    create,
};
