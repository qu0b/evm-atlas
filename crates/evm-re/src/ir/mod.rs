//! Per-block symbolic stack & scratch-memory lifter.
//!
//! Recovers static storage slots, Solidity and Vyper mapping layouts, ERC-7201
//! namespaced storage base slots, calldata argument offsets, and revert/custom-error
//! selectors.

mod errors;
mod expr;
mod storage;

pub use expr::SymExpr;
pub use storage::{StorageAccessKind, StorageSlotSummary};

use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use errors::RevertSelectorTracker;
use expr::{bound_or_unknown, fold_binop};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use storage::{StorageTracker, mapping_slot_from_memory};

/// Maximum number of symbolic-offset memory slots tracked per basic block.
const MAX_SYMBOLIC_MEM_ENTRIES: usize = 256;

/// Per-block scratch memory model.
///
/// Concrete offsets are keyed by `u64` so Solidity/Vyper mapping layouts can be
/// reconstructed; symbolic offsets (e.g. free-memory-pointer `mload(0x40)` values)
/// are matched structurally so revert payloads stored through them are still found.
pub(crate) struct ScratchMemory {
    concrete: BTreeMap<u64, SymExpr>,
    symbolic: Vec<(SymExpr, SymExpr)>,
}

impl ScratchMemory {
    fn new() -> Self {
        Self {
            concrete: BTreeMap::new(),
            symbolic: Vec::new(),
        }
    }

    fn store(&mut self, offset: SymExpr, value: SymExpr) {
        if let Some(o) = offset.as_u64() {
            self.concrete.insert(o, value);
            return;
        }
        if let Some((_, existing)) = self.symbolic.iter_mut().find(|(k, _)| k == &offset) {
            *existing = value;
            return;
        }
        if self.symbolic.len() >= MAX_SYMBOLIC_MEM_ENTRIES {
            self.symbolic.remove(0);
        }
        self.symbolic.push((offset, value));
    }

    pub(crate) fn load(&self, offset: &SymExpr) -> Option<&SymExpr> {
        if let Some(o) = offset.as_u64() {
            return self.concrete.get(&o);
        }
        if let Some((_, word)) = self.symbolic.iter().rev().find(|(k, _)| k == offset) {
            return Some(word);
        }
        if let SymExpr::BinOp {
            op: "ADD",
            lhs,
            rhs,
        } = offset
        {
            if lhs.as_u64() == Some(0) {
                return self.load(rhs);
            }
            if rhs.as_u64() == Some(0) {
                return self.load(lhs);
            }
        }
        None
    }

    pub(crate) fn get_concrete(&self, offset: u64) -> Option<&SymExpr> {
        self.concrete.get(&offset)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicSummary {
    /// Recovered static storage slots & mapping base slots.
    pub storage_slots: Vec<StorageSlotSummary>,
    /// Static calldata byte offsets loaded via `CALLDATALOAD` (excluding 0x0 selector read).
    pub calldata_offsets: Vec<u64>,
    /// Count of `CALL` / `STATICCALL` / `DELEGATECALL` instructions.
    pub external_call_count: usize,
    pub staticcall_count: usize,
    pub delegatecall_count: usize,
    pub create_count: usize,
    pub selfdestruct_count: usize,
    /// 4-byte revert/custom-error selectors found feeding `REVERT`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revert_selectors: Vec<String>,
    /// ERC-7201 namespaced storage base constants (`PUSH32 <slot>` feeding storage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erc7201_slots: Vec<String>,
}

/// Run a per-block symbolic stack & scratch-memory lifter across all basic blocks
/// to recover static storage slots, Solidity/Vyper mapping layouts, ERC-7201
/// namespaced storage bases, calldata argument offsets, and revert error selectors.
pub fn analyze_symbolic(insns: &[Instruction], cfg: &ControlFlowGraph) -> SymbolicSummary {
    let mut calldata_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut external_call_count = 0usize;
    let mut staticcall_count = 0usize;
    let mut delegatecall_count = 0usize;
    let mut create_count = 0usize;
    let mut selfdestruct_count = 0usize;
    let mut storage = StorageTracker::new();
    let mut revert_errors = RevertSelectorTracker::new();

    for blk in cfg.blocks.values() {
        let mut stack: Vec<SymExpr> = Vec::with_capacity(32);
        let mut mem = ScratchMemory::new();
        let mut next_input = 0usize;

        let pop = |stack: &mut Vec<SymExpr>, next_input: &mut usize| -> SymExpr {
            if let Some(v) = stack.pop() {
                v
            } else {
                let id = *next_input;
                *next_input += 1;
                SymExpr::StackInput(id)
            }
        };

        for insn in &insns[blk.insn_start..blk.insn_end] {
            let b = insn.opcode.byte;
            match b {
                // PUSH0..PUSH32
                0x5f => stack.push(SymExpr::ConstU64(0)),
                0x60..=0x7f => {
                    if let Some(v) = insn.imm_as_u64() {
                        stack.push(SymExpr::ConstU64(v));
                    } else {
                        stack.push(SymExpr::Const(format!(
                            "0x{}",
                            hex::encode(&insn.immediate)
                        )));
                    }
                }
                // DUP1..DUP16
                0x80..=0x8f => {
                    let depth = (b - 0x80) as usize;
                    if stack.len() > depth {
                        let v = stack[stack.len() - 1 - depth].clone();
                        stack.push(v);
                    } else {
                        let id = next_input;
                        next_input += 1;
                        stack.push(SymExpr::StackInput(id));
                    }
                }
                // SWAP1..SWAP16
                0x90..=0x9f => {
                    let depth = (b - 0x90 + 1) as usize;
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let _ = pop(&mut stack, &mut next_input);
                }
                // Arithmetic & Bitwise binary ops
                0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18
                | 0x1b | 0x1c => {
                    let a = pop(&mut stack, &mut next_input);
                    let c = pop(&mut stack, &mut next_input);
                    let folded = fold_binop(b, &a, &c);
                    if let Some(v) = folded {
                        stack.push(v);
                    } else {
                        let op = insn.opcode.name;
                        let expr = SymExpr::BinOp {
                            op,
                            lhs: Box::new(a),
                            rhs: Box::new(c),
                        };
                        stack.push(bound_or_unknown(expr, || SymExpr::Unknown(op.to_string())));
                    }
                }
                0x15 | 0x19 => {
                    let a = pop(&mut stack, &mut next_input);
                    let op = insn.opcode.name;
                    let expr = SymExpr::UnaryOp {
                        op,
                        arg: Box::new(a),
                    };
                    stack.push(bound_or_unknown(expr, || SymExpr::Unknown(op.to_string())));
                }
                // Environment
                0x30 => stack.push(SymExpr::Address),
                0x32 => stack.push(SymExpr::Origin),
                0x33 => stack.push(SymExpr::Caller),
                0x34 => stack.push(SymExpr::CallValue),
                0x35 => {
                    let off = pop(&mut stack, &mut next_input);
                    if let Some(v) = off.as_u64()
                        && (4..=4096).contains(&v)
                    {
                        calldata_offsets.insert(v);
                    }
                    let expr = SymExpr::CalldataLoad(Box::new(off));
                    stack.push(bound_or_unknown(expr, || {
                        SymExpr::Unknown("CALLDATALOAD".into())
                    }));
                }
                0x36 => stack.push(SymExpr::CalldataSize),
                0x42 => stack.push(SymExpr::Timestamp),
                0x43 => stack.push(SymExpr::BlockNumber),
                0x46 => stack.push(SymExpr::ChainId),

                // Scratch memory (Solidity/Vyper mapping hashing and revert data)
                0x52 => {
                    // MSTORE(offset, value)
                    let off = pop(&mut stack, &mut next_input);
                    let val = pop(&mut stack, &mut next_input);
                    mem.store(off, val);
                }
                0x51 => {
                    // MLOAD(offset)
                    let off = pop(&mut stack, &mut next_input);
                    if let Some(v) = mem.load(&off).cloned() {
                        stack.push(v);
                    } else {
                        let expr = SymExpr::MLoad(Box::new(off));
                        stack.push(bound_or_unknown(expr, || SymExpr::Unknown("MLOAD".into())));
                    }
                }
                // KECCAK256(offset, size)
                0x20 => {
                    let off = pop(&mut stack, &mut next_input);
                    let size = pop(&mut stack, &mut next_input);
                    if let Some(mapped) = mapping_slot_from_memory(&mem, &off, &size) {
                        stack.push(mapped);
                    } else {
                        let expr = SymExpr::Keccak256 {
                            offset: Box::new(off),
                            size: Box::new(size),
                        };
                        stack.push(bound_or_unknown(expr, || {
                            SymExpr::Unknown("KECCAK256".into())
                        }));
                    }
                }
                // SLOAD(slot)
                0x54 => {
                    let slot = pop(&mut stack, &mut next_input);
                    storage.record_read(&slot);
                    let expr = SymExpr::SLoad(Box::new(slot));
                    stack.push(bound_or_unknown(expr, || SymExpr::Unknown("SLOAD".into())));
                }
                // SSTORE(slot, value)
                0x55 => {
                    let slot = pop(&mut stack, &mut next_input);
                    let _val = pop(&mut stack, &mut next_input);
                    storage.record_write(&slot);
                }
                // TLOAD / TSTORE
                0x5c => {
                    let slot = pop(&mut stack, &mut next_input);
                    let expr = SymExpr::TLoad(Box::new(slot));
                    stack.push(bound_or_unknown(expr, || SymExpr::Unknown("TLOAD".into())));
                }
                0x5d => {
                    let _slot = pop(&mut stack, &mut next_input);
                    let _val = pop(&mut stack, &mut next_input);
                }
                // REVERT(offset, size)
                0xfd => {
                    let off = pop(&mut stack, &mut next_input);
                    let size = pop(&mut stack, &mut next_input);
                    revert_errors.record_revert(&mem, &off, &size);
                }
                // Calls / Creates / Selfdestruct
                0xf1 => {
                    external_call_count += 1;
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
                0xfa => {
                    staticcall_count += 1;
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
                0xf4 => {
                    delegatecall_count += 1;
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
                0xf0 | 0xf5 => {
                    create_count += 1;
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
                0xff => {
                    selfdestruct_count += 1;
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
                _ => {
                    apply_generic_stack(&mut stack, &mut next_input, insn);
                }
            }
        }
    }

    let (storage_slots, erc7201_slots) = storage.finish();

    SymbolicSummary {
        storage_slots,
        calldata_offsets: calldata_offsets.into_iter().collect(),
        external_call_count,
        staticcall_count,
        delegatecall_count,
        create_count,
        selfdestruct_count,
        revert_selectors: revert_errors.finish(),
        erc7201_slots,
    }
}

fn apply_generic_stack(stack: &mut Vec<SymExpr>, next_input: &mut usize, insn: &Instruction) {
    for _ in 0..insn.opcode.inputs {
        if stack.pop().is_none() {
            *next_input += 1;
        }
    }
    for _ in 0..insn.opcode.outputs {
        stack.push(SymExpr::Unknown(insn.opcode.name.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn recovers_solidity_mapping_slot() {
        // CALLER; PUSH0; MSTORE; PUSH1 0x03; PUSH1 0x20; MSTORE; PUSH1 0x40; PUSH0; KECCAK256; SLOAD; STOP
        let code = [
            0x33, 0x5f, 0x52, // mstore(0x00, msg.sender)
            0x60, 0x03, 0x60, 0x20, 0x52, // mstore(0x20, 0x03)
            0x60, 0x40, 0x5f, 0x20, // keccak256(0x00, 0x40)
            0x54, 0x00, // sload, stop
        ];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let sym = analyze_symbolic(&insns, &cfg);
        assert_eq!(sym.storage_slots.len(), 1);
        assert_eq!(sym.storage_slots[0].slot, "0x3");
        assert!(sym.storage_slots[0].is_mapping);
        assert_eq!(sym.storage_slots[0].access, StorageAccessKind::Read);
    }
}
