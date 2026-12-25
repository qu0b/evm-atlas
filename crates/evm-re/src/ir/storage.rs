//! Storage slot, mapping layout, and ERC-7201 namespace recovery.

use crate::cfa::{StorageAccess, Word, fold_binary};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tiny_keccak::{Hasher, Keccak};

/// Hashes spent per contract on recognizing precomputed mapping slots.
const MAX_SLOT_HASHES: usize = 1 << 14;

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

/// Whether `word` looks like an ERC-7201 namespace slot.
///
/// ERC-7201 storage slots are computed as
/// `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`,
/// so genuine namespace bases are full 256-bit, high-entropy words whose low byte is
/// cleared. Requiring those properties keeps ordinary 32-byte constants (padded
/// addresses, masks, sentinels, and non-ERC-7201 proxy slots) out of the list.
fn is_namespace(word: &Word) -> bool {
    word[0] != 0 && word[31] == 0 && word.iter().collect::<BTreeSet<_>>().len() >= 8
}

/// Merge accesses per variable and find the ERC-7201 namespaces they belong to.
pub(super) fn summarize_storage(
    insns: &[Instruction],
    accesses: &BTreeSet<StorageAccess>,
) -> (Vec<StorageSlotSummary>, Vec<String>) {
    let literals: BTreeSet<Word> = insns
        .iter()
        .filter(|insn| matches!(insn.opcode.byte, 0x5f..=0x7f))
        .filter_map(Instruction::imm_as_word32)
        .collect();
    let accesses = resolve_precomputed(accesses, &literals);
    let mut merged: BTreeMap<(String, bool), StorageAccessKind> = BTreeMap::new();
    let mut namespaces: BTreeSet<String> = BTreeSet::new();
    let mut record = |slot: &Word, access: &StorageAccess| {
        let kind = if access.is_write {
            StorageAccessKind::Write
        } else {
            StorageAccessKind::Read
        };
        merged
            .entry((format_slot(slot), access.is_mapping))
            .and_modify(|seen| {
                if *seen != kind {
                    *seen = StorageAccessKind::ReadWrite;
                }
            })
            .or_insert(kind);
    };
    for access in &accesses {
        record(&access.slot, access);
        // The members of a namespaced struct follow its base, which must occur in the code.
        let mut base = access.slot;
        base[31] = 0;
        if is_namespace(&base) && (base == access.slot || literals.contains(&base)) {
            namespaces.insert(format_slot(&base));
            if base != access.slot && !access.is_mapping {
                record(&base, access);
            }
        }
    }
    let summary = |((slot, is_mapping), access)| StorageSlotSummary {
        slot,
        is_mapping,
        access,
    };
    let storage_slots = merged.into_iter().map(summary).collect();
    (storage_slots, namespaces.into_iter().collect())
}

/// Replace slots whose hash the compiler evaluated by the variable they belong to.
///
/// solc's optimizer turns `keccak256(slot)` and `keccak256(key . slot)` with a constant key into a
/// literal, plus the offset of an element or struct member. Hashing the slots accessed elsewhere,
/// with the literals as keys, reproduces it; a match on more than 192 bits is not a coincidence.
/// A key that occurs nowhere else in the code cannot be tried, so its slot stays a plain literal.
fn resolve_precomputed(
    accesses: &BTreeSet<StorageAccess>,
    literals: &BTreeSet<Word>,
) -> BTreeSet<StorageAccess> {
    if accesses.iter().all(|a| is_u64(&a.slot)) {
        return accesses.clone();
    }
    let mut hashes: BTreeMap<Word, (Word, bool)> = BTreeMap::new();
    let mappings = accesses.iter().filter(|a| a.is_mapping).map(|a| a.slot);
    let mappings: BTreeSet<Word> = mappings.collect();
    let zero = [[0; 32]];
    let keyed = mappings.iter().flat_map(|slot| {
        let keys = zero.iter().chain(literals);
        keys.map(move |key| (hash(&[key, slot]), (*slot, true)))
    });
    hashes.extend(keyed.take(MAX_SLOT_HASHES));
    let plain = accesses.iter().filter(|a| !a.is_mapping);
    hashes.extend(plain.map(|a| (hash(&[&a.slot]), (a.slot, false))));

    let resolve = |access: &StorageAccess| {
        let (base, &(slot, is_mapping)) = hashes.range(..=access.slot).next_back()?;
        let offset = fold_binary(0x03, &access.slot, base)?;
        is_u64(&offset).then_some(StorageAccess {
            slot,
            is_mapping,
            is_write: access.is_write,
        })
    };
    let resolved = accesses.iter().map(|a| resolve(a).unwrap_or(*a));
    resolved.collect()
}

fn hash(words: &[&Word]) -> Word {
    let mut keccak = Keccak::v256();
    words.iter().for_each(|word| keccak.update(*word));
    let mut out = [0; 32];
    keccak.finalize(&mut out);
    out
}

fn is_u64(word: &Word) -> bool {
    word[..24].iter().all(|&b| b == 0)
}

/// Declared slots print as short numbers, hashes at full width.
fn format_slot(slot: &Word) -> String {
    match slot.split_last_chunk::<8>() {
        Some((_, low)) if is_u64(slot) => format!("0x{:x}", u64::from_be_bytes(*low)),
        _ => format!("0x{}", hex::encode(slot)),
    }
}
