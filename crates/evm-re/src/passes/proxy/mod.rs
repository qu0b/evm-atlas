//! Adapter pass: proxy, clone, and delegation classification (`crate::proxy`).

use crate::pipeline::{Cx, Pass, PassError};

pub(crate) const ENTRY: super::Entry = &ProxyPass;

struct ProxyPass;

impl Pass for ProxyPass {
    fn id(&self) -> &'static str {
        "proxy"
    }
    fn version(&self) -> u32 {
        1
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        let running = crate::running_insns(cx.insns, cx.runnable);
        cx.analysis.proxy = crate::proxy::detect_proxy(cx.raw_bytecode, &running);
        Ok(())
    }
}
