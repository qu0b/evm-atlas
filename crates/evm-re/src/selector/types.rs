use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mutability {
    Pure,
    View,
    Nonpayable,
    Payable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionEntry {
    /// 4-byte function selector formatted as lowercase `0x` + 8 hex chars.
    pub selector: String,
    /// Byte offset (`JUMPDEST` or fallthrough PC) of the function's entry block.
    pub entry_pc: usize,
    /// Inferred state mutability from reachable CFG blocks.
    pub mutability: Mutability,
    /// True if a `CALLVALUE` non-zero revert guard was detected at the function prologue.
    pub has_nonpayable_guard: bool,
    /// Number of statically reachable basic blocks from `entry_pc`.
    pub reachable_blocks: usize,
    /// True if reachable body hits an unresolved dynamic jump (e.g. internal function return).
    pub has_dynamic_jumps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTopic {
    /// 32-byte topic0 formatted as lowercase `0x` + 64 hex chars.
    pub topic0: String,
    /// Number of indexed+non-indexed log opcode variant (LOG1..LOG4 -> 1..4).
    pub log_arity: u8,
    /// PC of the LOG instruction.
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchAnalysis {
    pub functions: Vec<FunctionEntry>,
    pub events: Vec<EventTopic>,
    pub has_fallback_or_receive: bool,
    pub dispatcher_blocks: Vec<usize>,
    #[serde(default)]
    pub resolved_dynamic_jump_blocks: usize,
    #[serde(default)]
    pub cfa_states_explored: usize,
}
