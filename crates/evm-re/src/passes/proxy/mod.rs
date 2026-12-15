//! Adapter pass wrapping the existing Stage 1 `detect_proxy` analysis.

use crate::pipeline::{Cx, Pass, PassError};
use crate::proxy::detect_proxy;

struct ProxyPass;

impl Pass for ProxyPass {
    fn id(&self) -> &'static str {
        "proxy"
    }

    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        cx.analysis.proxy = detect_proxy(cx.raw_bytecode, cx.insns);
        Ok(())
    }
}

fn create() -> Box<dyn Pass> {
    Box::new(ProxyPass)
}

pub(crate) const ENTRY: super::Entry = super::Entry {
    id: "proxy",
    version: 1,
    create,
};
