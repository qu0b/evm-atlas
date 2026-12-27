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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

    /// Declare whatever is needed for a variable of type `ty` to be placed at `target`, which must
    /// not be before the cursor. `declare` takes the type, a name, and a comment.
    fn advance(
        &mut self,
        target: Self,
        ty: &StorageType,
        mut declare: impl FnMut(String, String, String),
    ) {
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
                cursor.advance(target, &field.ty, |ty, name, comment| {
                    let comment = comment.replace("slot", "word");
                    let _ = writeln!(members, "        {ty} {name}; // {comment}");
                });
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
fn place_name(base: &str, byte: u8) -> String {
    match byte {
        0 => base.to_string(),
        _ => format!("{base}_byte_{byte}"),
    }
}

/// Declare the recovered slots so that solc places each variable at its recovered slot and byte.
///
/// solc numbers state variables consecutively from 0, so unrecovered slots in between are filled
/// with gap arrays, and unrecovered bytes with numbers. Slots from 2^64 up are hashes in practice
/// (EIP-1967, ERC-7201) and no sequential layout reaches them, so they become constants, which take
/// no storage.
///
/// `taken` holds the contract-level identifiers already used by recovered declarations. Slots whose
/// type is not in `types` are declared as whole words.
pub(crate) fn write_storage(
    out: &mut String,
    analysis: &ContractAnalysis,
    types: &StorageTypes,
    taken: &BTreeSet<String>,
) {
    if analysis.symbolic.storage_slots.is_empty() {
        return;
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
            cursor.advance(target, &ty, |ty, name, comment| {
                let name = names.unique(name);
                let _ = writeln!(lines, "    {ty} private {name}; // {comment}");
            });
            let ty = spell(&ty, &id, &mut names, &mut structs);
            let name = names.unique(place_name(&base, byte));
            let _ = writeln!(
                lines,
                "    {ty} internal {name}; // slot={safe_slot} access={access}"
            );
        }
    }
    let _ = writeln!(out, "    // --- Recovered Storage Slots ---");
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
