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
    for slot in slots {
        let id = sanitize_identifier(&slot.slot);
        let prefix = if slot.is_mapping {
            "mapping_slot_"
        } else {
            "slot_"
        };
        let mut name = format!("{prefix}{id}");
        let mut counter = 2usize;
        while taken.contains(&name) || !used_names.insert(name.clone()) {
            name = format!("{prefix}{id}_{counter}");
            counter += 1;
        }
        let access = access_label(&slot.access);
        let safe_slot = sanitize_line_comment(&slot.slot);
        if slot.is_mapping {
            let _ = writeln!(
                out,
                "    mapping(uint256 => uint256) internal {name}; // slot={safe_slot} access={access}"
            );
        } else {
            let _ = writeln!(
                out,
                "    uint256 internal {name}; // slot={safe_slot} access={access}"
            );
        }
    }
    let _ = writeln!(out);
}
