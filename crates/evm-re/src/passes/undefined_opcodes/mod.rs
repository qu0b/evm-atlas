//! Says in the report that a call may run into an opcode that this engine does not know.
//!
//! Execution fails there today, so nothing else in the report comes from behind it. The next fork may define the opcode,
//! and compilers use it before the table in `crate::opcode` has it. Then "no storage slot" or `pure` would be wrong, and
//! nothing would show it.

use crate::analysis::{Diagnostic, DiagnosticKind};
use crate::cfg::{BasicBlock, ControlFlowGraph};
use crate::opcode::decode_opcode;
use crate::pipeline::{Cx, Pass, PassError};
use crate::runnable_blocks;

pub(crate) const ENTRY: super::Entry = &UndefinedOpcodes;

struct UndefinedOpcodes;

/// So many places are named in the message.
const MAX_NAMED: usize = 8;

/// The opcode that is reserved for failing.
const INVALID: u8 = 0xfe;

impl Pass for UndefinedOpcodes {
    fn id(&self) -> &'static str {
        "undefined_opcodes"
    }
    fn version(&self) -> u32 {
        1
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
        // Such an opcode ends its block.
        let last = |block: &BasicBlock| &cx.insns[block.insn_end - 1];
        let mut runnable = cx.runnable.blocks.values();
        if !runnable.any(|block| last(block).opcode.is_unknown()) {
            return Ok(());
        }
        // `runnable` goes on behind it. What counts is the first one on each way, where execution fails today. Jump tables
        // are read from the code as it is, because their bytes can look like such opcodes.
        let mut insns = cx.insns.to_vec();
        for insn in insns.iter_mut().filter(|insn| insn.opcode.is_unknown()) {
            insn.opcode = decode_opcode(INVALID);
        }
        let today = runnable_blocks(&insns, &ControlFlowGraph::build(&insns), cx.raw_bytecode);
        let undefined = today.blocks.values().map(last);
        let undefined: Vec<_> = undefined.filter(|insn| insn.opcode.is_unknown()).collect();
        if undefined.is_empty() {
            return Ok(());
        }
        let named = undefined.iter().take(MAX_NAMED);
        let named = named.map(|insn| format!("{:#04x} at {:#06x}", insn.opcode.byte, insn.pc));
        let mut places = named.collect::<Vec<_>>().join(", ");
        if undefined.len() > MAX_NAMED {
            places += &format!(", and {} more", undefined.len() - MAX_NAMED);
        }
        cx.analysis.diagnostics.push(Diagnostic {
            pass: self.id().into(),
            kind: DiagnosticKind::UndefinedOpcode,
            message: format!(
                "a call may run into an opcode that this engine does not know ({places}); what the code does behind \
                 it is not in the report"
            ),
        });
        Ok(())
    }
}
