//! Selector, dispatcher, event, and mutability recovery.
//!
//! Dispatcher patterns live in `idioms/` and `CALLVALUE` guard patterns in `mutability/idioms/`,
//! one file each, auto-registered by `build.rs`.

mod events;
mod idioms;
mod mutability;
mod types;
mod walker;

pub use types::{DispatchAnalysis, EventTopic, FunctionEntry, Mutability};
pub use walker::analyze_dispatch_and_events;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::ControlFlowGraph;
    use crate::disasm::disassemble;

    #[test]
    fn extracts_selector_and_nonpayable_guard() {
        // Minimal hand-crafted Solidity-style dispatcher:
        // 00: CALLDATASIZE
        // 01: PUSH1 0x04
        // 03: LT
        // 04: PUSH1 0x2a (revert)
        // 06: JUMPI
        // 07: PUSH0
        // 08: CALLDATALOAD
        // 09: PUSH1 0xe0
        // 0b: SHR
        // 0c: DUP1
        // 0d: PUSH4 0x18160ddd (totalSupply())
        // 12: EQ
        // 13: PUSH1 0x18
        // 15: JUMPI
        // 16: PUSH1 0x2a
        // 18: JUMP  <-- wait let's compute exact offsets!
        let mut code = Vec::new();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0..7
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 7..12
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x18, 0x57, // 12..22 (0x0c..0x16)
            0x60, 0x26, // 22..24 (0x16..0x18) -> wait, 22=0x16, 23=0x17, 24=0x18
        ]);
        // Fix jump target to 0x19 (25) and revert at 0x27 (39)
        code.clear();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0x00..0x07
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 0x07..0x0c
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x19, 0x57, // 0x0c..0x16
            0x60, 0x26, 0x56, // 0x16..0x19
            // 0x19: JUMPDEST, CALLVALUE, ISZERO, PUSH1 0x22, JUMPI, PUSH0, PUSH0, REVERT
            0x5b, 0x34, 0x15, 0x60, 0x22, 0x57, 0x5f, 0x5f, 0xfd, // 0x19..0x22
            // 0x22: JUMPDEST, PUSH0, SLOAD, STOP
            0x5b, 0x5f, 0x54, 0x00, // 0x22..0x26
            // 0x26: JUMPDEST, PUSH0, PUSH0, REVERT
            0x5b, 0x5f, 0x5f, 0xfd, // 0x26..0x2a
        ]);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let dispatch = analyze_dispatch_and_events(&insns, &cfg);

        assert_eq!(dispatch.functions.len(), 1);
        assert_eq!(dispatch.functions[0].selector, "0x18160ddd");
        assert_eq!(dispatch.functions[0].entry_pc, 0x19);
        assert!(dispatch.functions[0].has_nonpayable_guard);
        assert_eq!(dispatch.functions[0].mutability, Mutability::View);
    }
}
