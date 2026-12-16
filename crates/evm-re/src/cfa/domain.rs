use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

pub(super) const MAX_CALL_STRING: usize = 8;
pub(super) const MAX_MEM_RETS: usize = 4;
/// Bound the per-state constant-memory map so malformed bytecode cannot grow it to all 16 KiB offsets.
pub(super) const MAX_CONST_MEM_ENTRIES: usize = 512;

/// Abstract value tracked on the operand stack and constant-offset static memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum AbsVal {
    /// Exact 256-bit constant (big-endian 32 bytes). Also carries whether it is a valid JUMPDEST.
    Const([u8; 32]),
    /// Symbolic `CALLVALUE` value (for tracking `CALLVALUE == 0` guards across ops).
    CallValue,
    /// Logical negation `ISZERO(CALLVALUE)` (true iff `msg.value == 0`).
    CallValueIsZero,
    /// Unknown / widened value.
    Top,
}

impl AbsVal {
    pub(super) fn from_u64(v: u64) -> Self {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&v.to_be_bytes());
        AbsVal::Const(b)
    }

    pub(super) fn as_u64(&self) -> Option<u64> {
        let AbsVal::Const(b) = self else {
            return None;
        };
        if b[..24].iter().any(|&x| x != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&b[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    pub(super) fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }

    pub(super) fn as_word32(&self) -> Option<[u8; 32]> {
        match self {
            AbsVal::Const(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CfaContextKey {
    pub(super) block_pc: usize,
    /// Whether every path represented by this state already enforced `CALLVALUE == 0`.
    /// Kept in the key so guarded and unguarded paths to the same block are never merged
    /// (which would otherwise let a guarded path mask an unguarded one and misclassify a block).
    pub(super) callvalue_guarded: bool,
    /// Active return-PC `JUMPDEST` constants currently on the operand stack (top-most first).
    pub(super) call_string: Vec<usize>,
    /// Active return-PC `JUMPDEST` constants stored in Vyper static memory slots `(slot, target_pc)`.
    pub(super) mem_rets: Vec<(u64, usize)>,
}

#[derive(Debug, Clone)]
pub(super) struct AbsState {
    pub(super) stack: Vec<AbsVal>,
    /// Shared constant-memory map; copy-on-write via `Rc::make_mut` so cloning a state
    /// on a CFG edge is O(1) instead of copying every tracked memory slot.
    pub(super) const_mem: Rc<HashMap<u64, AbsVal>>,
    /// Slots in `const_mem` whose value is a valid return-PC `JUMPDEST`, kept in sync on
    /// `MSTORE` so context-key construction never has to rescan all `const_mem` entries.
    pub(super) mem_returns: Rc<BTreeMap<u64, usize>>,
    /// True if all paths reaching this state have already enforced `CALLVALUE == 0`.
    pub(super) callvalue_guarded: bool,
}

impl AbsState {
    pub(super) fn new() -> Self {
        Self {
            stack: Vec::with_capacity(32),
            const_mem: Rc::new(HashMap::new()),
            mem_returns: Rc::new(BTreeMap::new()),
            callvalue_guarded: false,
        }
    }
}

/// Returns `Some(pc)` when `val` is a `JUMPDEST` constant that can act as a return PC.
pub(super) fn mem_return_pc(val: &AbsVal, valid_jumpdests: &BTreeSet<usize>) -> Option<usize> {
    let pc = val.as_usize()?;
    if pc > 0x04 && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80) && valid_jumpdests.contains(&pc) {
        Some(pc)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLogTopic {
    pub topic0: String,
    pub log_arity: u8,
    pub pc: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfaResult {
    /// Dynamic `JUMP`/`JUMPI` edges resolved by `RC-CFA`: `from_block_pc -> {target_pc, ...}`.
    pub resolved_dynamic_edges: BTreeMap<usize, BTreeSet<usize>>,
    /// Block PCs where EVERY reaching path from PC 0 has enforced `CALLVALUE == 0`.
    pub callvalue_guarded_blocks: BTreeSet<usize>,
    /// Exact `LOG1..LOG4` `topic0` values recovered from `stack[top - 2]` across basic blocks.
    pub resolved_log_topics: Vec<ResolvedLogTopic>,
    /// Number of abstract states explored.
    pub states_explored: usize,
    /// True if the per-contract exploration cap was reached (partial degradation).
    pub hit_state_cap: bool,
}

pub(super) fn build_context_key(
    block_pc: usize,
    state: &AbsState,
    valid_jumpdests: &BTreeSet<usize>,
) -> CfaContextKey {
    let mut call_string = Vec::with_capacity(MAX_CALL_STRING);
    // Collect top-most valid JUMPDEST constants on stack (skipping tiny 0x00/0x20/0x40/0x60/0x80
    // constants that are overwhelmingly memory offsets rather than return continuations).
    for val in state.stack.iter().rev() {
        if let Some(pc) = mem_return_pc(val, valid_jumpdests) {
            // Collapse recursive cycles cleanly
            if !call_string.contains(&pc) {
                call_string.push(pc);
                if call_string.len() >= MAX_CALL_STRING {
                    break;
                }
            }
        }
    }

    let mut mem_rets = Vec::with_capacity(MAX_MEM_RETS);
    for (&slot, &pc) in state.mem_returns.iter().take(MAX_MEM_RETS) {
        mem_rets.push((slot, pc));
    }

    CfaContextKey {
        block_pc,
        callvalue_guarded: state.callvalue_guarded,
        call_string,
        mem_rets,
    }
}

pub(super) fn is_likely_bitmask(bytes: &[u8; 32]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}
