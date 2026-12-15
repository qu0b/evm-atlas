use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Lightweight symbolic expression recovered during per-block stack lifting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SymExpr {
    Const(String),
    ConstU64(u64),
    CalldataLoad(Box<SymExpr>),
    CalldataSize,
    Caller,
    CallValue,
    Origin,
    Address,
    Timestamp,
    BlockNumber,
    ChainId,
    SLoad(Box<SymExpr>),
    TLoad(Box<SymExpr>),
    MLoad(Box<SymExpr>),
    Keccak256 {
        offset: Box<SymExpr>,
        size: Box<SymExpr>,
    },
    MappingSlot {
        base_slot: u64,
        key: Box<SymExpr>,
    },
    BinOp {
        op: &'static str,
        lhs: Box<SymExpr>,
        rhs: Box<SymExpr>,
    },
    UnaryOp {
        op: &'static str,
        arg: Box<SymExpr>,
    },
    StackInput(usize),
    Unknown(String),
}

impl SymExpr {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SymExpr::ConstU64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn format_short(&self) -> String {
        match self {
            SymExpr::ConstU64(v) => format!("0x{v:x}"),
            SymExpr::Const(h) => h.clone(),
            SymExpr::CalldataLoad(off) => format!("calldata[{}]", off.format_short()),
            SymExpr::CalldataSize => "calldatasize".to_string(),
            SymExpr::Caller => "msg.sender".to_string(),
            SymExpr::CallValue => "msg.value".to_string(),
            SymExpr::Origin => "tx.origin".to_string(),
            SymExpr::Address => "address(this)".to_string(),
            SymExpr::Timestamp => "block.timestamp".to_string(),
            SymExpr::BlockNumber => "block.number".to_string(),
            SymExpr::ChainId => "block.chainid".to_string(),
            SymExpr::SLoad(slot) => format!("sload({})", slot.format_short()),
            SymExpr::TLoad(slot) => format!("tload({})", slot.format_short()),
            SymExpr::MLoad(off) => format!("mload({})", off.format_short()),
            SymExpr::Keccak256 { offset, size } => {
                format!(
                    "keccak256({}, {})",
                    offset.format_short(),
                    size.format_short()
                )
            }
            SymExpr::MappingSlot { base_slot, key } => {
                format!("mapping[slot=0x{base_slot:x}][{}]", key.format_short())
            }
            SymExpr::BinOp { op, lhs, rhs } => {
                format!("({} {} {})", lhs.format_short(), op, rhs.format_short())
            }
            SymExpr::UnaryOp { op, arg } => format!("({op} {})", arg.format_short()),
            SymExpr::StackInput(i) => format!("arg_stack_{i}"),
            SymExpr::Unknown(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAccessKind {
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSlotSummary {
    /// Hex representation of static slot (e.g. `0x0`) or `mapping(slot=0x2)`.
    pub slot: String,
    pub is_mapping: bool,
    pub access: StorageAccessKind,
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
}

/// Run a per-block symbolic stack & scratch-memory lifter across all basic blocks
/// to recover static storage slots, Solidity `keccak256(key || slot)` mappings,
/// and calldata argument offsets.
pub fn analyze_symbolic(insns: &[Instruction], cfg: &ControlFlowGraph) -> SymbolicSummary {
    let mut slot_reads: BTreeSet<(String, bool)> = BTreeSet::new();
    let mut slot_writes: BTreeSet<(String, bool)> = BTreeSet::new();
    let mut calldata_offsets: BTreeSet<u64> = BTreeSet::new();
    let mut external_call_count = 0usize;
    let mut staticcall_count = 0usize;
    let mut delegatecall_count = 0usize;
    let mut create_count = 0usize;
    let mut selfdestruct_count = 0usize;

    for blk in cfg.blocks.values() {
        let mut stack: Vec<SymExpr> = Vec::with_capacity(32);
        let mut mem: BTreeMap<u64, SymExpr> = BTreeMap::new();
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
                        stack.push(SymExpr::BinOp {
                            op: insn.opcode.name,
                            lhs: Box::new(a),
                            rhs: Box::new(c),
                        });
                    }
                }
                0x15 | 0x19 => {
                    let a = pop(&mut stack, &mut next_input);
                    stack.push(SymExpr::UnaryOp {
                        op: insn.opcode.name,
                        arg: Box::new(a),
                    });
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
                    stack.push(SymExpr::CalldataLoad(Box::new(off)));
                }
                0x36 => stack.push(SymExpr::CalldataSize),
                0x42 => stack.push(SymExpr::Timestamp),
                0x43 => stack.push(SymExpr::BlockNumber),
                0x46 => stack.push(SymExpr::ChainId),

                // Scratch memory (0x00 / 0x20 used by Solidity for mapping keccak256(key || slot))
                0x52 => {
                    // MSTORE(offset, value)
                    let off = pop(&mut stack, &mut next_input);
                    let val = pop(&mut stack, &mut next_input);
                    if let Some(o) = off.as_u64() {
                        mem.insert(o, val);
                    }
                }
                0x51 => {
                    // MLOAD(offset)
                    let off = pop(&mut stack, &mut next_input);
                    if let Some(o) = off.as_u64()
                        && let Some(v) = mem.get(&o)
                    {
                        stack.push(v.clone());
                    } else {
                        stack.push(SymExpr::MLoad(Box::new(off)));
                    }
                }
                // KECCAK256(offset, size)
                0x20 => {
                    let off = pop(&mut stack, &mut next_input);
                    let size = pop(&mut stack, &mut next_input);
                    // Solidity mapping layout: MSTORE(0x00, key); MSTORE(0x20, base_slot); KECCAK256(0x00, 0x40)
                    if off.as_u64() == Some(0)
                        && size.as_u64() == Some(0x40)
                        && let Some(base) = mem.get(&0x20).and_then(SymExpr::as_u64)
                    {
                        let key = mem
                            .get(&0x00)
                            .cloned()
                            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
                        stack.push(SymExpr::MappingSlot {
                            base_slot: base,
                            key: Box::new(key),
                        });
                    } else {
                        stack.push(SymExpr::Keccak256 {
                            offset: Box::new(off),
                            size: Box::new(size),
                        });
                    }
                }
                // SLOAD(slot)
                0x54 => {
                    let slot = pop(&mut stack, &mut next_input);
                    record_slot(&slot, &mut slot_reads);
                    stack.push(SymExpr::SLoad(Box::new(slot)));
                }
                // SSTORE(slot, value)
                0x55 => {
                    let slot = pop(&mut stack, &mut next_input);
                    let _val = pop(&mut stack, &mut next_input);
                    record_slot(&slot, &mut slot_writes);
                }
                // TLOAD / TSTORE
                0x5c => {
                    let slot = pop(&mut stack, &mut next_input);
                    stack.push(SymExpr::TLoad(Box::new(slot)));
                }
                0x5d => {
                    let _slot = pop(&mut stack, &mut next_input);
                    let _val = pop(&mut stack, &mut next_input);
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

    // Merge read/write sets into StorageSlotSummary
    let mut merged: BTreeMap<(String, bool), StorageAccessKind> = BTreeMap::new();
    for key in slot_reads {
        merged.insert(key, StorageAccessKind::Read);
    }
    for key in slot_writes {
        merged
            .entry(key)
            .and_modify(|k| *k = StorageAccessKind::ReadWrite)
            .or_insert(StorageAccessKind::Write);
    }

    let storage_slots = merged
        .into_iter()
        .map(|((slot, is_mapping), access)| StorageSlotSummary {
            slot,
            is_mapping,
            access,
        })
        .collect();

    SymbolicSummary {
        storage_slots,
        calldata_offsets: calldata_offsets.into_iter().collect(),
        external_call_count,
        staticcall_count,
        delegatecall_count,
        create_count,
        selfdestruct_count,
    }
}

fn record_slot(expr: &SymExpr, target: &mut BTreeSet<(String, bool)>) {
    match expr {
        SymExpr::ConstU64(v) => {
            target.insert((format!("0x{v:x}"), false));
        }
        SymExpr::Const(h) => {
            target.insert((h.clone(), false));
        }
        SymExpr::MappingSlot { base_slot, .. } => {
            target.insert((format!("0x{base_slot:x}"), true));
        }
        SymExpr::BinOp {
            op: "ADD",
            lhs,
            rhs,
        } => {
            // Struct field inside mapping: `keccak256(key || base_slot) + field_offset`
            if let SymExpr::MappingSlot { base_slot, .. } = lhs.as_ref() {
                target.insert((format!("0x{base_slot:x}"), true));
            } else if let SymExpr::MappingSlot { base_slot, .. } = rhs.as_ref() {
                target.insert((format!("0x{base_slot:x}"), true));
            }
        }
        _ => {}
    }
}

fn fold_binop(op: u8, lhs: &SymExpr, rhs: &SymExpr) -> Option<SymExpr> {
    let (SymExpr::ConstU64(a), SymExpr::ConstU64(b)) = (lhs, rhs) else {
        return None;
    };
    let res = match op {
        0x01 => a.wrapping_add(*b),
        0x02 => a.wrapping_mul(*b),
        0x03 => a.wrapping_sub(*b),
        0x04 if *b != 0 => a / b,
        0x06 if *b != 0 => a % b,
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x1b if *a < 64 => b.wrapping_shl(*a as u32),
        0x1c if *a < 64 => b.wrapping_shr(*a as u32),
        _ => return None,
    };
    Some(SymExpr::ConstU64(res))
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
