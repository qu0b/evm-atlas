use super::sanitize_line_comment;
use crate::ContractAnalysis;
use crate::ir::StorageAccessKind;
use std::collections::BTreeSet;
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

/// Declare the recovered slots so that solc places each variable at its recovered slot.
///
/// solc numbers state variables consecutively from 0, so unrecovered slots in between are filled
/// with gap arrays. Slots from 2^64 up are hashes in practice (EIP-1967, ERC-7201) and no sequential
/// layout reaches them, so they become constants, which take no storage.
///
/// `taken` holds the contract-level identifiers already used by recovered declarations.
pub(crate) fn write_storage(
    out: &mut String,
    analysis: &ContractAnalysis,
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

    let _ = writeln!(out, "    // --- Recovered Storage Slots ---");
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut unique_name = |base: String| {
        let mut name = base.clone();
        let mut counter = 2usize;
        while taken.contains(&name) || !used_names.insert(name.clone()) {
            name = format!("{base}_{counter}");
            counter += 1;
        }
        name
    };
    // The slot solc gives the next declared variable.
    let mut next: u128 = 0;
    for slot in slots {
        let id = sanitize_identifier(&slot.slot);
        let (prefix, ty) = if slot.is_mapping {
            ("mapping_slot_", "mapping(uint256 => uint256)")
        } else {
            ("slot_", "uint256")
        };
        let base = format!("{prefix}{id}");
        let access = access_label(&slot.access);
        let safe_slot = sanitize_line_comment(&slot.slot);

        let Some(digits) = slot_digits(&slot.slot) else {
            let _ = writeln!(
                out,
                "    // {base}: not a slot number (slot={safe_slot} access={access})"
            );
            continue;
        };
        // An empty string is slot 0; more than 16 digits is 2^64 or above.
        let index = match u64::from_str_radix(&digits, 16) {
            Ok(index) => u128::from(index),
            Err(_) if digits.is_empty() => 0,
            Err(_) => {
                let kind = if slot.is_mapping { " mapping" } else { "" };
                let _ = writeln!(
                    out,
                    "    bytes32 internal constant {} = 0x{digits:0>64}; // hashed{kind} slot access={access}",
                    unique_name(base)
                );
                continue;
            }
        };
        if index < next {
            let _ = writeln!(
                out,
                "    // {base}: same slot as the variable above (slot={safe_slot} access={access})"
            );
            continue;
        }
        if index > next {
            let _ = writeln!(
                out,
                "    uint256[{}] private {}; // slots 0x{next:x} to 0x{:x} not recovered",
                index - next,
                unique_name(format!("__gap_{next:x}")),
                index - 1
            );
        }
        let _ = writeln!(
            out,
            "    {ty} internal {}; // slot={safe_slot} access={access}",
            unique_name(base)
        );
        next = index + 1;
    }
    let _ = writeln!(out);
}
