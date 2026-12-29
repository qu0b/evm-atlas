use super::sanitize_line_comment;
use super::storage_types::{Field, StorageType, StorageTypes};
use crate::ContractAnalysis;
use crate::ir::StorageAccessKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

fn access_label(access: &StorageAccessKind) -> &'static str {
    match access {
        StorageAccessKind::Read => "read",
        StorageAccessKind::Write => "write",
        StorageAccessKind::ReadWrite => "read+write",
    }
}

fn access_rank(access: &StorageAccessKind) -> u8 {
    match access {
        StorageAccessKind::Read => 0,
        StorageAccessKind::Write => 1,
        StorageAccessKind::ReadWrite => 2,
    }
}

fn normalized_slot(slot: &str) -> String {
    let hex = slot
        .strip_prefix("0x")
        .or_else(|| slot.strip_prefix("0X"))
        .unwrap_or(slot);
    hex.trim_start_matches('0').to_ascii_lowercase()
}

fn slot_sort_key(slot: &str) -> (usize, String, String, String) {
    let norm = normalized_slot(slot);
    (
        norm.len(),
        norm,
        slot.to_ascii_lowercase(),
        slot.to_string(),
    )
}

fn sanitize_identifier(raw: &str) -> String {
    let ident: String = raw
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if ident.is_empty() {
        "0".to_string()
    } else {
        ident
    }
}

/// Hex digits of a slot number without leading zeros, or `None` if it is not a 256-bit number.
fn slot_digits(slot: &str) -> Option<String> {
    let digits = slot
        .strip_prefix("0x")
        .or_else(|| slot.strip_prefix("0X"))?;
    let is_hex = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = normalized_slot(slot);
    (is_hex && digits.len() <= 64).then_some(digits)
}

/// Names for declarations that are not used yet.
struct Names<'a> {
    taken: &'a BTreeSet<String>,
    used: BTreeSet<String>,
    /// How often each base was tried. A slot can hold a thousand structs, and all of them have the same one.
    tried: BTreeMap<String, usize>,
}

impl Names<'_> {
    fn unique(&mut self, base: String) -> String {
        let tried = self.tried.entry(base.clone()).or_default();
        loop {
            *tried += 1;
            let name = match *tried {
                1 => base.clone(),
                number => format!("{base}_{number}"),
            };
            if !self.taken.contains(&name) && self.used.insert(name.clone()) {
                return name;
            }
        }
    }
}

/// Where solc puts the next variable. A value goes behind the previous one if it fits into the same
/// slot, and everything else starts a new slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Cursor {
    slot: u128,
    byte: u8,
}

impl Cursor {
    fn placed(self, ty: &StorageType) -> Self {
        let fits = match ty {
            StorageType::Value(_, size) => self.byte + size <= 32,
            _ => self.byte == 0,
        };
        if fits { self } else { self.next_slot() }
    }

    fn next_slot(self) -> Self {
        Self {
            slot: self.slot + 1,
            byte: 0,
        }
    }

    /// Declare whatever is needed for a variable of type `ty` to be placed at `target`. `declare` takes
    /// the type, a name, and a comment. Returns whether it can be there: not if something was declared
    /// there before, or if it would reach into the next slot.
    fn advance(
        &mut self,
        target: Self,
        ty: &StorageType,
        mut declare: impl FnMut(String, String, String),
    ) -> bool {
        if target < *self || target.placed(ty) != target {
            return false;
        }
        while self.placed(ty) != target {
            let Self { slot, byte } = *self;
            // An array starts a new slot by itself.
            let first = if byte == 0 { slot } else { slot + 1 };
            if first < target.slot {
                declare(
                    format!("uint256[{}]", target.slot - first),
                    format!("__gap_{first:x}"),
                    format!("slots 0x{first:x} to 0x{:x} not recovered", target.slot - 1),
                );
                *self = Self {
                    slot: target.slot,
                    byte: 0,
                };
                continue;
            }
            let end = if slot == target.slot { target.byte } else { 32 };
            declare(
                format!("uint{}", 8 * u32::from(end - byte)),
                format!("__gap_{slot:x}_{byte}"),
                format!(
                    "bytes {byte} to {} of slot 0x{slot:x} not recovered",
                    end - 1
                ),
            );
            *self = if end == 32 {
                self.next_slot()
            } else {
                Self { slot, byte: end }
            };
        }
        *self = match ty {
            StorageType::Value(_, size) if target.byte + size < 32 => Self {
                byte: target.byte + size,
                ..target
            },
            _ => Self {
                slot: target.slot + u128::from(ty.slots()),
                byte: 0,
            },
        };
        true
    }
}

/// The Solidity spelling of `ty`. Structs are added to `structs` and named after `id`.
fn spell(ty: &StorageType, id: &str, names: &mut Names<'_>, structs: &mut String) -> String {
    match ty {
        StorageType::Value(name, _) => name.clone(),
        StorageType::Text => "string".to_string(),
        StorageType::Mapping(key, value) => {
            format!("mapping({key} => {})", spell(value, id, names, structs))
        }
        StorageType::Array(element) => spell(element, id, names, structs) + "[]",
        StorageType::Fixed(element, len) => {
            format!("{}[{len}]", spell(element, id, names, structs))
        }
        StorageType::Struct(fields) => {
            let mut members = String::new();
            let mut cursor = Cursor::default();
            for field in fields {
                let target = Cursor {
                    slot: field.word.into(),
                    byte: field.byte,
                };
                let is_free = cursor.advance(target, &field.ty, |ty, name, comment| {
                    let comment = comment.replace("slot", "word");
                    let _ = writeln!(members, "        {ty} {name}; // {comment}");
                });
                if !is_free {
                    continue;
                }
                let ty = spell(&field.ty, id, names, structs);
                let name = place_name(&format!("word_{:x}", field.word), field.byte);
                let _ = writeln!(members, "        {ty} {name};");
            }
            let name = names.unique(format!("Slot_{id}_Value"));
            let _ = writeln!(structs, "    struct {name} {{\n{members}    }}");
            name
        }
    }
}

/// The name of a variable that may not be the first in its slot.
pub(super) fn place_name(base: &str, byte: u8) -> String {
    match byte {
        0 => base.to_string(),
        _ => format!("{base}_byte_{byte}"),
    }
}

/// A variable that [`write_storage`] declared.
#[derive(Debug, Clone)]
pub(super) struct Variable {
    pub(super) slot: u64,
    pub(super) byte: u8,
    pub(super) name: String,
    pub(super) ty: StorageType,
}

/// Declare the recovered slots so that solc places each variable at its recovered slot and byte.
///
/// solc numbers state variables consecutively from 0, so unrecovered slots in between are filled
/// with gap arrays, and unrecovered bytes with numbers. Slots from 2^64 up are hashes in practice
/// (EIP-1967, ERC-7201) and no sequential layout reaches them, so they become constants, which take
/// no storage.
///
/// `taken` holds the contract-level identifiers already used by recovered declarations. Slots whose
/// type is not in `types` are declared as whole words. Returns the variables, without gaps.
pub(super) fn write_storage(
    out: &mut String,
    analysis: &ContractAnalysis,
    types: &StorageTypes,
    taken: &BTreeSet<String>,
) -> Vec<Variable> {
    let mut declared = Vec::new();
    let unknown_writes = analysis.symbolic.unresolved_storage_writes;
    if analysis.symbolic.storage_slots.is_empty() && unknown_writes == 0 {
        return declared;
    }

    let mut slots: Vec<_> = analysis.symbolic.storage_slots.iter().collect();
    slots.sort_by(|a, b| {
        slot_sort_key(&a.slot)
            .cmp(&slot_sort_key(&b.slot))
            .then_with(|| a.is_mapping.cmp(&b.is_mapping))
            .then_with(|| access_rank(&a.access).cmp(&access_rank(&b.access)))
    });

    let mut names = Names {
        taken,
        used: BTreeSet::new(),
        tried: BTreeMap::new(),
    };
    let mut structs = String::new();
    let mut lines = String::new();
    let mut cursor = Cursor::default();
    let mut last = None;
    for slot in slots {
        let id = sanitize_identifier(&slot.slot);
        let prefix = if slot.is_mapping {
            "mapping_slot_"
        } else {
            "slot_"
        };
        let base = format!("{prefix}{id}");
        let access = access_label(&slot.access);
        let safe_slot = sanitize_line_comment(&slot.slot);

        let Some(digits) = slot_digits(&slot.slot) else {
            let _ = writeln!(
                lines,
                "    // {base}: not a slot number (slot={safe_slot} access={access})"
            );
            continue;
        };
        // An empty string is slot 0; more than 16 digits is 2^64 or above.
        let index = match u64::from_str_radix(&digits, 16) {
            Ok(index) => index,
            Err(_) if digits.is_empty() => 0,
            Err(_) => {
                let kind = if slot.is_mapping { " mapping" } else { "" };
                let _ = writeln!(
                    lines,
                    "    bytes32 internal constant {} = 0x{digits:0>64}; // hashed{kind} slot access={access}",
                    names.unique(base)
                );
                continue;
            }
        };
        if last == Some(index) {
            let _ = writeln!(
                lines,
                "    // {base}: same slot as the variable above (slot={safe_slot} access={access})"
            );
            continue;
        }
        last = Some(index);
        if u128::from(index) < cursor.slot {
            let _ = writeln!(
                lines,
                "    // {base}: part of the array above (slot={safe_slot} access={access})"
            );
            continue;
        }
        let one = |ty| {
            vec![Field {
                word: 0,
                byte: 0,
                ty,
            }]
        };
        let word = || StorageType::Value("uint256".to_string(), 32);
        let variables = if slot.is_mapping {
            let ty = types.mappings.get(&index).cloned();
            one(ty.unwrap_or_else(|| StorageType::Mapping("uint256".to_string(), word().into())))
        } else {
            let known = types.values.get(&index).cloned();
            known.unwrap_or_else(|| one(word()))
        };
        for Field { byte, ty, .. } in variables {
            let target = Cursor {
                slot: index.into(),
                byte,
            };
            let is_free = cursor.advance(target, &ty, |ty, name, comment| {
                let name = names.unique(name);
                let _ = writeln!(lines, "    {ty} private {name}; // {comment}");
            });
            if !is_free {
                continue;
            }
            let spelled = spell(&ty, &id, &mut names, &mut structs);
            let name = names.unique(place_name(&base, byte));
            let _ = writeln!(
                lines,
                "    {spelled} internal {name}; // slot={safe_slot} access={access}"
            );
            declared.push(Variable {
                slot: index,
                byte,
                name,
                ty,
            });
        }
    }
    let _ = writeln!(out, "    // --- Recovered Storage Slots ---");
    if unknown_writes > 0 {
        let _ = writeln!(
            out,
            "    // Stores to a slot that is not known, such as one that the caller chooses: {unknown_writes}. They can hit any\n    \
             // variable, also one with `access=read`."
        );
    }
    let foreign_code = analysis.symbolic.delegatecall_count + analysis.symbolic.callcode_count;
    if foreign_code > 0 {
        let _ = writeln!(
            out,
            "    // Calls that run the code of another contract, such as a library, on this storage: {foreign_code}. It can write any\n    \
             // variable, also one with `access=read`."
        );
    }
    if !(types.values.is_empty() && types.mappings.is_empty()) {
        let _ = writeln!(
            out,
            "    // Types are read from how the code accesses the slots. Some look the same: `uint256` can be\n    \
             // `int256` or `bytes32`, `address` a contract, `string` can be `bytes`, and an enum is a `uint8`."
        );
    }
    out.push_str(&structs);
    out.push_str(&lines);
    let _ = writeln!(out);
    declared
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From every place to every place: either the variable gets there and what is declared fills
    /// exactly what is in between, or it cannot be there and nothing is declared.
    #[test]
    fn a_variable_is_placed_where_it_should_be_or_not_at_all() {
        let value = |size: u8| StorageType::Value(format!("uint{}", 8 * u32::from(size)), size);
        let two_words = StorageType::Fixed(value(32).into(), 2);
        let types = [value(1), value(20), value(32), StorageType::Text, two_words];
        let places = || (0..4).flat_map(|slot| (0..32).map(move |byte| Cursor { slot, byte }));
        let bytes = |from: Cursor, to: Cursor| {
            (32 * to.slot + u128::from(to.byte)) - (32 * from.slot + u128::from(from.byte))
        };
        for ty in &types {
            let size = match ty {
                StorageType::Value(_, size) => *size,
                _ => 32,
            };
            for (from, target) in places().flat_map(|from| places().map(move |to| (from, to))) {
                let mut cursor = from;
                let mut filled = 0;
                let mut gaps = 0;
                let is_there = cursor.advance(target, ty, |ty, _, _| {
                    gaps += 1;
                    assert!(gaps <= 3, "{from:?} {target:?}");
                    filled += match ty.strip_prefix("uint256[") {
                        Some(len) => 32 * len.trim_end_matches(']').parse::<u128>().unwrap(),
                        None => ty["uint".len()..].parse::<u128>().unwrap() / 8,
                    };
                });
                assert_eq!(is_there, from <= target && target.byte + size <= 32);
                if !is_there {
                    assert_eq!((cursor, gaps), (from, 0));
                    continue;
                }
                // solc itself leaves the rest of a slot empty if the next variable does not fit.
                let skipped = bytes(from, target) - filled;
                assert!(skipped < 32, "{from:?} {target:?} {ty:?}");
                assert!(skipped == 0 || from.byte > 0);
                assert!(cursor > target);
            }
        }
    }

    /// The walks should not find such members, but one that did made this declare gaps without an end.
    #[test]
    fn members_that_overlap_are_left_out() {
        let word = || StorageType::Value("uint256".to_string(), 32);
        let field = |word, byte, ty| Field { word, byte, ty };
        let inner = StorageType::Struct((0..3).map(|n| field(n, 0, word())).collect());
        let fields = vec![
            field(0, 0, word()),
            field(1, 0, inner),
            field(2, 0, word()),
            field(3, 8, word()),
            field(4, 0, word()),
        ];
        // Without this, a mistake would show as a test that takes all memory.
        let mut behind = Cursor { slot: 4, byte: 0 };
        let second = Cursor { slot: 2, byte: 0 };
        assert!(!behind.advance(second, &word(), |ty, _, _| panic!("{ty}")));
        let no_room = Cursor { slot: 4, byte: 8 };
        assert!(!behind.advance(no_room, &word(), |ty, _, _| panic!("{ty}")));
        let taken = BTreeSet::new();
        let mut names = Names {
            taken: &taken,
            used: BTreeSet::new(),
            tried: BTreeMap::new(),
        };
        let mut structs = String::new();
        spell(&StorageType::Struct(fields), "1", &mut names, &mut structs);
        let outer = "    struct Slot_1_Value_2 {\n        uint256 word_0;\n        \
                     Slot_1_Value word_1;\n        uint256 word_4;\n    }\n";
        assert!(structs.ends_with(outer), "{structs}");
    }

    /// The first name that is free, also if another base or declaration already has a number in its name.
    #[test]
    fn numbered_names_are_the_first_that_are_free() {
        let taken = BTreeSet::from(["a_2".to_string(), "b".to_string()]);
        let mut names = Names {
            taken: &taken,
            used: BTreeSet::new(),
            tried: BTreeMap::new(),
        };
        let found = ["a", "a", "b", "a_3", "a", "b"].map(|base| names.unique(base.to_string()));
        assert_eq!(found, ["a", "a_3", "b_2", "a_3_2", "a_4", "b_3"]);
    }
}
