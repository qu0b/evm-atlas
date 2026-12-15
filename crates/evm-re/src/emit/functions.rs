use crate::ContractAnalysis;
use crate::selector::{FunctionEntry, Mutability};
use std::collections::BTreeMap;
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

fn sort_name<'a>(func: &'a FunctionEntry, fn_names: &'a BTreeMap<String, Vec<String>>) -> &'a str {
    fn_names
        .get(&func.selector)
        .and_then(|cands| cands.first())
        .map(String::as_str)
        .unwrap_or(func.selector.as_str())
}

pub(crate) fn write_functions(
    out: &mut String,
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
) {
    if !analysis.dispatch.functions.is_empty() {
        let mut functions: Vec<_> = analysis.dispatch.functions.iter().collect();
        functions.sort_by(|a, b| {
            sort_name(a, fn_names)
                .cmp(sort_name(b, fn_names))
                .then_with(|| a.selector.cmp(&b.selector))
                .then_with(|| a.entry_pc.cmp(&b.entry_pc))
        });

        let _ = writeln!(out, "    // --- Recovered External Functions ---");
        for func in functions {
            let mut_kw = mutability_keyword(func.mutability);
            let mut_label = mutability_label(func.mutability);
            if let Some(cands) = fn_names.get(&func.selector)
                && let Some(first) = cands.first()
            {
                let alt = if cands.len() > 1 {
                    format!(" | alts: {}", cands[1..cands.len().min(4)].join(", "))
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "    function {first} external{mut_kw} {{ /* selector={} mutability={mut_label} entry=0x{:x} blocks={}{} */ }}",
                    func.selector, func.entry_pc, func.reachable_blocks, alt
                );
            } else {
                let ident = selector_identifier(&func.selector);
                let _ = writeln!(
                    out,
                    "    function unresolved_{ident}() external{mut_kw} {{ /* selector={} mutability={mut_label} entry=0x{:x} blocks={} */ }}",
                    func.selector, func.entry_pc, func.reachable_blocks
                );
            }
        }
    }

    if analysis.dispatch.has_fallback_or_receive {
        let _ = writeln!(out, "    fallback() external payable {{ /* detected */ }}");
    }
}
