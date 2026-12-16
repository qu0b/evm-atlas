//! Storage slot, mapping layout, and ERC-7201 namespace recovery.

use super::ScratchMemory;
use super::expr::{SymExpr, is_bounded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

/// Returns true when a `SymExpr::Const` payload looks like an ERC-7201 namespace slot.
///
/// ERC-7201 storage slots are computed as
/// `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`,
/// so genuine namespace bases are full 256-bit, high-entropy words whose low byte is
/// cleared. Requiring those properties keeps ordinary 32-byte constants (padded
/// addresses, masks, sentinels, and non-ERC-7201 proxy slots) out of the list.
pub(crate) fn is_namespaced_base_const(hex_word: &str) -> bool {
    let Some(digits) = hex_word.strip_prefix("0x") else {
        return false;
    };
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(bytes) = hex::decode(digits) else {
        return false;
    };
    if bytes.len() != 32 || bytes[0] == 0 || bytes[31] != 0 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &b in &bytes {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    distinct >= 8
}

/// Classify a `KECCAK256(offset, 0x40)` memory read as a mapping slot.
///
/// Supports both compiler layouts:
/// - Solidity: `MSTORE(off, key); MSTORE(off + 0x20, base_slot)` (`keccak256(key || slot)`)
/// - Vyper: `MSTORE(off, base_slot); MSTORE(off + 0x20, key)` (`keccak256(slot || key)`)
///
/// Any scratch offset `off` is supported, not just `0x00`.
pub(crate) fn mapping_slot_from_memory(
    mem: &ScratchMemory,
    offset: &SymExpr,
    size: &SymExpr,
) -> Option<SymExpr> {
    if size.as_u64() != Some(0x40) {
        return None;
    }
    let first_off = offset.as_u64()?;
    let second_off = first_off.checked_add(0x20)?;
    let first = mem.get_concrete(first_off);
    let second = mem.get_concrete(second_off);

    // Solidity nested mapping: outer key in the first word, inner mapping slot in the
    // second (`keccak256(key2 || keccak256(key1 || base))`).
    if let Some(SymExpr::MappingSlot { base_slot, .. }) = second {
        let base_slot = *base_slot;
        let key = first
            .cloned()
            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
        return Some(mapping_expr(base_slot, key));
    }

    // Vyper nested mapping: inner mapping slot in the first word, outer key in the
    // second (`keccak256(keccak256(base || key1) || key2)`). Checked before the flat
    // Solidity layout so a constant outer key is not mistaken for a base slot.
    if let Some(SymExpr::MappingSlot { base_slot, .. }) = first {
        let base_slot = *base_slot;
        let key = second
            .cloned()
            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
        return Some(mapping_expr(base_slot, key));
    }

    // Solidity layout: key in the first word, constant base slot in the second.
    if let Some(base_slot) = second.and_then(SymExpr::as_u64) {
        let key = first
            .cloned()
            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
        return Some(mapping_expr(base_slot, key));
    }

    // Vyper layout: constant base slot in the first word, key in the second.
    if let (Some(base_slot), Some(key)) = (first.and_then(SymExpr::as_u64), second) {
        return Some(mapping_expr(base_slot, key.clone()));
    }

    None
}

fn mapping_expr(base_slot: u64, key: SymExpr) -> SymExpr {
    let candidate = SymExpr::MappingSlot {
        base_slot,
        key: Box::new(key),
    };
    if is_bounded(&candidate) {
        candidate
    } else {
        SymExpr::MappingSlot {
            base_slot,
            key: Box::new(SymExpr::Unknown("key".into())),
        }
    }
}

/// Accumulates storage reads/writes plus ERC-7201 namespaced storage base slots.
pub(crate) struct StorageTracker {
    reads: BTreeSet<(String, bool)>,
    writes: BTreeSet<(String, bool)>,
    erc7201_slots: BTreeSet<String>,
}

impl StorageTracker {
    pub(crate) fn new() -> Self {
        Self {
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            erc7201_slots: BTreeSet::new(),
        }
    }

    pub(crate) fn record_read(&mut self, slot: &SymExpr) {
        self.record(slot, true);
    }

    pub(crate) fn record_write(&mut self, slot: &SymExpr) {
        self.record(slot, false);
    }

    fn record(&mut self, slot: &SymExpr, is_read: bool) {
        match slot {
            SymExpr::ConstU64(v) => self.insert(format!("0x{v:x}"), false, is_read),
            SymExpr::Const(h) => {
                if is_namespaced_base_const(h) {
                    self.erc7201_slots.insert(h.clone());
                }
                self.insert(h.clone(), false, is_read);
            }
            SymExpr::MappingSlot { base_slot, .. } => {
                self.insert(format!("0x{base_slot:x}"), true, is_read);
            }
            SymExpr::BinOp {
                op: "ADD",
                lhs,
                rhs,
            } => {
                self.record_add_base(lhs, is_read);
                self.record_add_base(rhs, is_read);
            }
            _ => {}
        }
    }

    /// Recover the base slot from an `ADD` chain such as `keccak256(...) + field_offset`
    /// (mapping structs) or `PUSH32 <namespace> + field_offset` (ERC-7201).
    fn record_add_base(&mut self, expr: &SymExpr, is_read: bool) {
        match expr {
            SymExpr::MappingSlot { base_slot, .. } => {
                self.insert(format!("0x{base_slot:x}"), true, is_read);
            }
            SymExpr::Const(h) => {
                if is_namespaced_base_const(h) {
                    self.erc7201_slots.insert(h.clone());
                }
                self.insert(h.clone(), false, is_read);
            }
            SymExpr::BinOp {
                op: "ADD",
                lhs,
                rhs,
            } => {
                self.record_add_base(lhs, is_read);
                self.record_add_base(rhs, is_read);
            }
            _ => {}
        }
    }

    fn insert(&mut self, slot: String, is_mapping: bool, is_read: bool) {
        if is_read {
            self.reads.insert((slot, is_mapping));
        } else {
            self.writes.insert((slot, is_mapping));
        }
    }

    pub(crate) fn finish(self) -> (Vec<StorageSlotSummary>, Vec<String>) {
        let mut merged: BTreeMap<(String, bool), StorageAccessKind> = BTreeMap::new();
        for key in self.reads {
            merged.insert(key, StorageAccessKind::Read);
        }
        for key in self.writes {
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
        (storage_slots, self.erc7201_slots.into_iter().collect())
    }
}
