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

/// Selectors that solc rejects for errors, though not for functions.
fn is_reserved(selector: &str) -> bool {
    matches!(selector, "0x00000000" | "0xffffffff")
}

pub(crate) enum ErrorDecl {
    Declared(ParsedSig),
    /// A resolved error that solc would reject, and why.
    Undeclarable(ParsedSig, &'static str),
    Unresolved,
}

impl ErrorDecl {
    pub(crate) fn declared(&self) -> Option<&ParsedSig> {
        match self {
            Self::Declared(sig) => Some(sig),
            _ => None,
        }
    }
}

/// Pick a declaration for each recovered revert selector and reserve its name. Unlike functions and
/// events, errors cannot be overloaded.
pub(crate) fn plan<'a>(
    analysis: &'a ContractAnalysis,
    names: &BTreeMap<String, Vec<String>>,
    taken: &mut BTreeSet<String>,
) -> Vec<(&'a str, ErrorDecl)> {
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
            let mut sigs = candidates
                .iter()
                .filter(|_| builtin_error(selector).is_none())
                .filter_map(|raw| parse_signature(raw, SigKind::Error))
                .peekable();
            let Some(first) = sigs.peek().cloned() else {
                return (selector, ErrorDecl::Unresolved);
            };
            let decl = if is_reserved(selector) {
                ErrorDecl::Undeclarable(first, "has a reserved selector")
            } else if let Some(sig) = sigs.find(|sig| !taken.contains(&sig.name)) {
                taken.insert(sig.name.clone());
                ErrorDecl::Declared(sig)
            } else {
                ErrorDecl::Undeclarable(first, "clashes with another name")
            };
            (selector, decl)
        })
        .collect()
}

pub(crate) fn write_errors(
    out: &mut String,
    rows: &[(&str, ErrorDecl)],
    structs: &mut StructRegistry,
) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "    // --- Recovered Custom Errors ---");
    for (selector, decl) in rows {
        let safe_selector = sanitize_line_comment(selector);
        let _ = match decl {
            ErrorDecl::Declared(sig) => {
                let params = structs.render_list(&sig.params);
                writeln!(
                    out,
                    "    error {}({params}); // selector={safe_selector}",
                    sig.name
                )
            }
            ErrorDecl::Undeclarable(sig, reason) => writeln!(
                out,
                "    // error {} {reason} (selector={safe_selector})",
                sanitize_line_comment(&sig.canonical)
            ),
            ErrorDecl::Unresolved => match builtin_error(selector) {
                Some(builtin) => writeln!(
                    out,
                    "    // built-in error {builtin} (selector={safe_selector})"
                ),
                None => writeln!(
                    out,
                    "    // error UnknownError_{} (selector={safe_selector})",
                    selector_identifier(selector)
                ),
            },
        };
    }
    let _ = writeln!(out);
}
