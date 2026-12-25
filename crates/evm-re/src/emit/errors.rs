use super::structs::StructRegistry;
use super::{ParsedSig, SigKind, parse_signature, sanitize_line_comment, selector_identifier};
use crate::ContractAnalysis;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Compiler built-ins that Solidity forbids redeclaring.
fn builtin_error(selector: &str) -> Option<&'static str> {
    match selector {
        "0x08c379a0" => Some("Error(string)"),
        "0x4e487b71" => Some("Panic(uint256)"),
        _ => None,
    }
}

/// Pick a declaration for each recovered revert selector and reserve its name. Unlike functions and
/// events, errors cannot be overloaded.
pub(crate) fn plan<'a>(
    analysis: &'a ContractAnalysis,
    names: &BTreeMap<String, Vec<String>>,
    taken: &mut BTreeSet<String>,
) -> Vec<(&'a str, Option<ParsedSig>)> {
    let selectors: BTreeSet<&str> = analysis
        .symbolic
        .revert_selectors
        .iter()
        .map(String::as_str)
        .collect();
    selectors
        .into_iter()
        .map(|selector| {
            let candidates = names.get(selector).map(Vec::as_slice).unwrap_or_default();
            let sig = candidates
                .iter()
                .filter(|_| builtin_error(selector).is_none())
                .filter_map(|raw| parse_signature(raw, SigKind::Error))
                .find(|sig| !taken.contains(&sig.name));
            if let Some(sig) = &sig {
                taken.insert(sig.name.clone());
            }
            (selector, sig)
        })
        .collect()
}

pub(crate) fn write_errors(
    out: &mut String,
    rows: &[(&str, Option<ParsedSig>)],
    structs: &mut StructRegistry,
) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "    // --- Recovered Custom Errors ---");
    for (selector, sig) in rows {
        let safe_selector = sanitize_line_comment(selector);
        let _ = if let Some(sig) = sig {
            let params = structs.render_list(&sig.params);
            writeln!(
                out,
                "    error {}({params}); // selector={safe_selector}",
                sig.name
            )
        } else if let Some(builtin) = builtin_error(selector) {
            writeln!(
                out,
                "    // built-in error {builtin} (selector={safe_selector})"
            )
        } else {
            let id = selector_identifier(selector);
            writeln!(
                out,
                "    // error UnknownError_{id} (selector={safe_selector})"
            )
        };
    }
    let _ = writeln!(out);
}
