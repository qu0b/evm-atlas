//! Adapter pass: storage slots, calldata offsets, and call counts (`crate::ir`), and the events that only its
//! longer exploration finds.

use crate::cfa::ResolvedLogTopic;
use crate::pipeline::{Cx, Pass, PassError};
use crate::selector::{EventTopic, data_start_pc};

pub(crate) const ENTRY: super::Entry = &SymbolicPass;

struct SymbolicPass;

impl Pass for SymbolicPass {
    fn id(&self) -> &'static str {
        "symbolic"
    }
    fn version(&self) -> u32 {
        1
    }
    /// It adds to the events of `dispatch`.
    fn requires(&self) -> &'static [&'static str] {
        &["dispatch"]
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        let (symbolic, topics) = crate::ir::symbolic_and_topics(cx.insns, cx.runnable);
        cx.analysis.symbolic = symbolic;

        // The exploration for `dispatch` has a lower limit, which large contracts reach. If this one cannot
        // follow a jump, it enters the rest of the code as well, even that of contracts to deploy.
        let dispatch = &mut cx.analysis.dispatch;
        let mut data_start = None;
        for (entered_at, topic) in topics {
            let ResolvedLogTopic {
                topic0,
                log_arity,
                pc,
            } = topic;
            // With another number of topics it is another event: ERC-404 tokens log `Transfer` as ERC-20 and as ERC-721.
            let mut known = dispatch.events.iter();
            if known.any(|known| known.topic0 == topic0 && known.log_arity == log_arity) {
                continue;
            }
            let is_of_this_contract = entered_at == 0 || {
                let start = data_start.get_or_insert_with(|| {
                    let entry_pcs: Vec<usize> =
                        dispatch.functions.iter().map(|f| f.entry_pc).collect();
                    data_start_pc(cx.insns, cx.runnable, &entry_pcs)
                });
                entered_at < *start
            };
            if is_of_this_contract {
                dispatch.events.push(EventTopic {
                    topic0,
                    log_arity,
                    pc,
                });
            }
        }
        Ok(())
    }
}
