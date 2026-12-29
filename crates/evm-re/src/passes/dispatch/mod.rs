//! Adapter pass: selectors, mutability, and events (`crate::selector`).

use crate::analysis::{Diagnostic, DiagnosticKind};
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
        let (dispatch, is_cut_off) = crate::selector::analyze(cx.insns, cx.runnable);
        cx.analysis.dispatch = dispatch;
        if is_cut_off {
            cx.analysis.diagnostics.push(Diagnostic {
                pass: self.id().into(),
                kind: DiagnosticKind::ExplorationCap,
                message: "a limit ended the search for functions, so some may be missing".into(),
            });
        }
        Ok(())
    }
}
