use crate::ContractAnalysis;
use crate::ir::StorageAccessKind;
use std::fmt::Write;

fn access_label(access: &StorageAccessKind) -> &'static str {
    match access {
        StorageAccessKind::Read => "read",
        StorageAccessKind::Write => "write",
        StorageAccessKind::ReadWrite => "read+write",
    }
}

fn normalized_slot(slot: &str) -> String {
    let hex = slot
        .strip_prefix("0x")
        .or_else(|| slot.strip_prefix("0X"))
        .unwrap_or(slot);
    hex.trim_start_matches('0').to_ascii_lowercase()
}

fn slot_sort_key(slot: &str) -> (usize, String, String) {
    let norm = normalized_slot(slot);
    (norm.len(), norm, slot.to_ascii_lowercase())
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

pub(crate) fn write_storage(out: &mut String, analysis: &ContractAnalysis) {
    if analysis.symbolic.storage_slots.is_empty() {
        return;
    }

    let mut slots: Vec<_> = analysis.symbolic.storage_slots.iter().collect();
    slots.sort_by(|a, b| {
        slot_sort_key(&a.slot)
            .cmp(&slot_sort_key(&b.slot))
            .then_with(|| a.is_mapping.cmp(&b.is_mapping))
    });

    let _ = writeln!(out, "    // --- Recovered Storage Slots ---");
    for slot in slots {
        let id = sanitize_identifier(&slot.slot);
        let access = access_label(&slot.access);
        if slot.is_mapping {
            let _ = writeln!(
                out,
                "    mapping(uint256 => uint256) internal mapping_slot_{id}; // slot={} access={access}",
                slot.slot
            );
        } else {
            let _ = writeln!(
                out,
                "    uint256 internal slot_{id}; // slot={} access={access}",
                slot.slot
            );
        }
    }
    let _ = writeln!(out);
}
