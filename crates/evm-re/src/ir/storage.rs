//! Storage slot, mapping layout, and ERC-7201 namespace recovery.

use crate::cfa::{ContractFacts, StorageAccess, Word, fold_binary, is_namespace, keccak};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Hashes spent per contract on recognizing precomputed mapping slots.
const MAX_SLOT_HASHES: usize = 1 << 14;
/// Mappings in each other whose keys are all constant.
const MAX_NESTING: usize = 8;
/// How far behind the last variable that was found others are looked for.
const UNSEEN_SLOTS: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAccessKind {
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSlotSummary {
    /// The slot of the variable in hex, such as `0x2`. For a mapping, that is what is hashed with each key. Hand-written code
    /// hashes a constant of its own there: `0x87a211a2` for the balances of Solady's tokens.
    pub slot: String,
    pub is_mapping: bool,
    /// What the code does with this variable. `Read` means that no write to it was found, and that is no proof for a slot
    /// whose number looks like a hash: its author can have chosen the hash of an element of a mapping that the contract
    /// writes, for a key that nobody else knows.
    pub access: StorageAccessKind,
}

/// Merge accesses per variable and find the ERC-7201 namespaces they belong to.
pub(super) fn summarize_storage(
    insns: &[Instruction],
    facts: &ContractFacts,
) -> (Vec<StorageSlotSummary>, Vec<String>) {
    // An address that is pushed only to jump there is no key. Close to half of the literals are.
    let next = insns.iter().skip(1).map(Some).chain([None]);
    let is_used = |next: Option<&Instruction>| !next.is_some_and(|next| next.opcode.is_jump());
    let literals: BTreeSet<Word> = (insns.iter().zip(next))
        .filter(|(insn, next)| matches!(insn.opcode.byte, 0x5f..=0x7f) && is_used(*next))
        .filter_map(|(insn, _)| insn.imm_as_word32())
        .chain(facts.data_words.iter().copied())
        .collect();
    let jump_targets = insns.iter().filter(|insn| insn.opcode.byte == 0x5b);
    let jump_targets: BTreeSet<Word> = jump_targets.map(|insn| number(insn.pc)).collect();
    let accesses = resolve_precomputed(&facts.storage, &literals, &jump_targets);
    let mut merged: BTreeMap<(String, bool), StorageAccessKind> = BTreeMap::new();
    let mut namespaces: BTreeSet<String> = BTreeSet::new();
    // Nothing is stored at the slot of a mapping, and code for a list reads its length there. So if the slot itself is
    // never accessed, what is behind its hash is an element of the mapping: the one whose key is an empty string. Up to
    // 0.7.6, solc hashes a `string` in storage on a path of its own if it is empty.
    let slots = |of: fn(&StorageAccess) -> bool| -> BTreeSet<Word> {
        accesses.iter().filter(|a| of(a)).map(|a| a.slot).collect()
    };
    let mappings = slots(|a| a.is_mapping);
    let in_place = slots(|a| !a.is_mapping && !a.is_element);
    let mut record = |slot: &Word, access: &StorageAccess| {
        let is_of_mapping =
            access.is_element && mappings.contains(slot) && !in_place.contains(slot);
        let is_mapping = access.is_mapping || is_of_mapping;
        let kind = if access.is_write {
            StorageAccessKind::Write
        } else {
            StorageAccessKind::Read
        };
        merged
            .entry((format_slot(slot), is_mapping))
            .and_modify(|seen| {
                if *seen != kind {
                    *seen = StorageAccessKind::ReadWrite;
                }
            })
            .or_insert(kind);
    };
    for access in &accesses {
        record(&access.slot, access);
        if let Some(base) = namespace_of(&access.slot, &literals) {
            namespaces.insert(format_slot(&base));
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
/// The optimizer turns `keccak256(slot)` and, with a constant key, the hash of a mapping's element into a
/// literal, plus the offset of a nested element or struct member. Hashing the slots accessed elsewhere,
/// with the literals as keys, reproduces it; a match on more than 192 bits is not a coincidence.
/// A key that occurs nowhere else in the code cannot be tried, so its slot stays a plain literal.
fn resolve_precomputed(
    accesses: &BTreeSet<StorageAccess>,
    literals: &BTreeSet<Word>,
    jump_targets: &BTreeSet<Word>,
) -> BTreeSet<StorageAccess> {
    // ERC-1967 takes the hash of a text for each of its slots, so none of them is the hash of a key.
    let of_proxy = ["implementation", "admin", "beacon", "rollback"].map(|name| {
        let hash = keccak(&[b"eip1967.proxy.", name.as_bytes()]);
        fold_binary(0x03, &hash, &number(1)).unwrap_or(hash)
    });
    let may_be_hash = |a: &StorageAccess| is_like_a_hash(&a.slot) && !of_proxy.contains(&a.slot);
    if !accesses.iter().any(may_be_hash) {
        return accesses.clone();
    }
    let plain = accesses.iter().filter(|a| !a.is_mapping).map(|a| a.slot);
    let plain: BTreeSet<Word> = plain.collect();
    let hash = |slot: &Word| (keccak(&[slot]), (*slot, false));
    let mut hashes: BTreeMap<Word, (Word, bool)> = plain.iter().map(hash).collect();
    // The start of an array can show the variable of every slot. The many hashes of elements add nothing then.
    let found = |a: &StorageAccess| resolve(a, &hashes).unwrap_or(*a);
    let resolved: BTreeSet<StorageAccess> = accesses.iter().map(found).collect();
    if !resolved.iter().any(may_be_hash) {
        return resolved;
    }

    let zero = [[0; 32]];
    let keys = || zero.iter().chain(literals);
    let mappings = accesses.iter().filter(|a| a.is_mapping).map(|a| a.slot);
    let mappings: BTreeSet<Word> = mappings.collect();
    let element = |slot: Word, key: &Word| (keccak(&[key, &slot]), (slot, true));
    let elements = mappings
        .iter()
        .flat_map(|slot| keys().map(|key| element(*slot, key)));
    hashes.extend(elements.take(MAX_SLOT_HASHES));

    let mut resolved = BTreeSet::new();
    let mut left = Vec::new();
    for access in accesses {
        match resolve(access, &hashes) {
            Some(access) => drop(resolved.insert(access)),
            None if !may_be_hash(access) || namespace_of(&access.slot, literals).is_some() => {
                resolved.insert(*access);
            }
            None => left.push(access),
        }
    }
    if left.is_empty() {
        return resolved;
    }

    // Every access to a mapping may have a constant key, and then nothing else shows its slot. Compilers
    // number variables without gaps, so it is close to the others, or else it was chosen by hand and is a
    // long literal. The key of such a slot is tried if it is a small number. The slot of a mapping itself
    // holds nothing, so one that is accessed belongs to something else.
    let words = literals.difference(jump_targets);
    let words = || zero.iter().chain(words.clone());
    let numbered = accesses.iter().filter_map(|a| short_slot(&a.slot));
    let last = numbered.max().unwrap_or(0).saturating_add(UNSEEN_SLOTS);
    let is_unused = |slot: &Word| !plain.contains(slot);
    let elements = (0..=last).flat_map(|number| {
        let short = self::number(usize::from(number));
        words().flat_map(move |word| {
            let numbered = is_unused(&short).then(|| element(short, word));
            let by_hand = (!is_u64(word) && is_unused(word)).then(|| element(*word, &short));
            numbered.into_iter().chain(by_hand)
        })
    });
    let hashes: BTreeMap<_, _> = elements.take(MAX_SLOT_HASHES).collect();
    resolved.extend(left.iter().map(|a| resolve(a, &hashes).unwrap_or(**a)));
    resolved
}

/// The same access to the variable whose hash, by `hashes`, is at its slot or shortly before it, or for an array right
/// behind it: its last element is at `(hash - 1) + length`, where a compiler folds the difference.
fn resolve(access: &StorageAccess, hashes: &BTreeMap<Word, (Word, bool)>) -> Option<StorageAccess> {
    let mut found = None;
    let mut access = *access;
    for _ in 0..MAX_NESTING {
        let Some(end) = fold_binary(0x01, &access.slot, &number(1)) else {
            break;
        };
        let Some((base, &(slot, is_mapping))) = hashes.range(..=end).next_back() else {
            break;
        };
        let is_in_front = is_mapping && *base == end;
        if is_in_front || !fold_binary(0x03, &end, base).is_some_and(|offset| is_u64(&offset)) {
            break;
        }
        // The slot may be an element of another mapping.
        access.slot = slot;
        access.is_mapping = is_mapping;
        access.is_element = !is_mapping;
        found = Some(access);
    }
    found
}

/// The base of the namespace that `slot` belongs to. The members of a struct follow its base, which must
/// occur in the code.
fn namespace_of(slot: &Word, literals: &BTreeSet<Word>) -> Option<Word> {
    let mut base = *slot;
    base[31] = 0;
    (is_namespace(&base) && (base == *slot || literals.contains(&base))).then_some(base)
}

fn number(n: usize) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&(n as u64).to_be_bytes());
    word
}

/// A slot as compilers number them, as opposed to one that was chosen by hand.
fn short_slot(slot: &Word) -> Option<u8> {
    let (last, rest) = slot.split_last()?;
    rest.iter().all(|&b| b == 0).then_some(*last)
}

/// Whether a hash, or a slot shortly before or behind one, can look like this. The first 8 bytes of a hash
/// are not all zeros or ones by chance, as they are in small numbers and in differences below zero.
fn is_like_a_hash(slot: &Word) -> bool {
    ![[0; 8], [0xff; 8]].contains(&std::array::from_fn(|at| slot[at]))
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
