use super::{ParsedSig, SigKind, parse_signature, sanitize_block_comment};
use crate::ContractAnalysis;
use crate::selector::{FunctionEntry, Mutability};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

fn mutability_keyword(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => " pure",
        Mutability::View => " view",
        Mutability::Payable => " payable",
        Mutability::Nonpayable => "",
    }
}

fn mutability_label(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => "pure",
        Mutability::View => "view",
        Mutability::Payable => "payable",
        Mutability::Nonpayable => "nonpayable",
    }
}

fn mutability_rank(mutability: Mutability) -> u8 {
    match mutability {
        Mutability::Pure => 0,
        Mutability::View => 1,
        Mutability::Nonpayable => 2,
        Mutability::Payable => 3,
    }
}

fn selector_identifier(selector: &str) -> String {
    let ident: String = selector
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
        "unknown".to_string()
    } else {
        ident
    }
}

pub(crate) fn write_functions(
    out: &mut String,
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
) {
    if !analysis.dispatch.functions.is_empty() {
        let mut rows: Vec<(&FunctionEntry, Vec<(usize, ParsedSig)>)> = analysis
            .dispatch
            .functions
            .iter()
            .map(|func| {
                let candidates = fn_names
                    .get(&func.selector)
                    .map(|cands| {
                        cands
                            .iter()
                            .enumerate()
                            .filter_map(|(idx, raw)| {
                                parse_signature(raw, SigKind::Function).map(|sig| (idx, sig))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                (func, candidates)
            })
            .collect();
        rows.sort_by(|(a, a_sigs), (b, b_sigs)| {
            let a_key = a_sigs
                .first()
                .map(|(_, sig)| sig.canonical.as_str())
                .unwrap_or(a.selector.as_str());
            let b_key = b_sigs
                .first()
                .map(|(_, sig)| sig.canonical.as_str())
                .unwrap_or(b.selector.as_str());
            a_key
                .cmp(b_key)
                .then_with(|| a.selector.cmp(&b.selector))
                .then_with(|| a.entry_pc.cmp(&b.entry_pc))
                .then_with(|| mutability_rank(a.mutability).cmp(&mutability_rank(b.mutability)))
                .then_with(|| a.reachable_blocks.cmp(&b.reachable_blocks))
                .then_with(|| a.has_dynamic_jumps.cmp(&b.has_dynamic_jumps))
                .then_with(|| a.has_nonpayable_guard.cmp(&b.has_nonpayable_guard))
        });

        let _ = writeln!(out, "    // --- Recovered External Functions ---");
        let mut used_keys: BTreeSet<String> = BTreeSet::new();
        for (func, candidates) in rows {
            let mut_kw = mutability_keyword(func.mutability);
            let mut_label = mutability_label(func.mutability);
            let safe_selector = sanitize_block_comment(&func.selector);

            let chosen = candidates
                .iter()
                .find(|(_, sig)| !used_keys.contains(&sig.canonical));

            if let Some((chosen_idx, sig)) = chosen {
                used_keys.insert(sig.canonical.clone());
                let raw_candidates = fn_names
                    .get(&func.selector)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let mut alts: Vec<String> = Vec::new();
                for (idx, raw) in raw_candidates.iter().enumerate() {
                    if idx == *chosen_idx {
                        continue;
                    }
                    let Some(alt_sig) = parse_signature(raw, SigKind::Function) else {
                        continue;
                    };
                    if alt_sig.canonical == sig.canonical
                        || alts.iter().any(|a| a == &alt_sig.declaration)
                    {
                        continue;
                    }
                    alts.push(alt_sig.declaration);
                    if alts.len() >= 3 {
                        break;
                    }
                }
                let alt = if alts.is_empty() {
                    String::new()
                } else {
                    format!(" | alts: {}", alts.join(", "))
                };
                let _ = writeln!(
                    out,
                    "    function {} external{mut_kw} {{ /* selector={} mutability={mut_label} entry=0x{:x} blocks={}{} */ }}",
                    sig.declaration, safe_selector, func.entry_pc, func.reachable_blocks, alt
                );
            } else {
                let base_ident = format!("unresolved_{}", selector_identifier(&func.selector));
                let mut unique_name = base_ident.clone();
                let mut counter = 2usize;
                while !used_keys.insert(format!("{unique_name}()")) {
                    unique_name = format!("{base_ident}_{counter}");
                    counter += 1;
                }
                let _ = writeln!(
                    out,
                    "    function {unique_name}() external{mut_kw} {{ /* selector={} mutability={mut_label} entry=0x{:x} blocks={} */ }}",
                    safe_selector, func.entry_pc, func.reachable_blocks
                );
            }
        }
    }

    if analysis.dispatch.has_fallback_or_receive {
        let _ = writeln!(out, "    fallback() external payable {{ /* detected */ }}");
    }
}
