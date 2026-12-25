use super::structs::StructRegistry;
use super::{ParsedSig, SigKind, parse_signature, sanitize_line_comment};
use crate::ContractAnalysis;
use crate::selector::EventTopic;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

fn topic_fragment(topic0: &str) -> String {
    let hex = topic0
        .strip_prefix("0x")
        .or_else(|| topic0.strip_prefix("0X"))
        .unwrap_or(topic0);
    let frag: String = hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect();
    if frag.is_empty() {
        "unknown".to_string()
    } else {
        frag.to_ascii_lowercase()
    }
}

pub(crate) enum EventDecl {
    Declared(ParsedSig),
    /// A resolved event whose declaration would clash with an earlier one.
    Clash(ParsedSig),
    Unresolved,
}

/// Pick a declaration for each recovered topic0. Names in `taken` (functions and the contract)
/// cannot be events as well; the names of declared events are added to it.
pub(crate) fn plan<'a>(
    analysis: &'a ContractAnalysis,
    ev_names: &BTreeMap<String, Vec<String>>,
    taken: &mut BTreeSet<String>,
) -> Vec<(&'a EventTopic, EventDecl)> {
    let mut rows: Vec<(&EventTopic, Vec<ParsedSig>)> = analysis
        .dispatch
        .events
        .iter()
        .map(|ev| {
            let candidates = ev_names
                .get(&ev.topic0)
                .map(|cands| {
                    cands
                        .iter()
                        .filter_map(|raw| parse_signature(raw, SigKind::Event))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (ev, candidates)
        })
        .collect();
    rows.sort_by(|(a, a_sigs), (b, b_sigs)| {
        let a_key = a_sigs
            .first()
            .map(|sig| sig.canonical.as_str())
            .unwrap_or(a.topic0.as_str());
        let b_key = b_sigs
            .first()
            .map(|sig| sig.canonical.as_str())
            .unwrap_or(b.topic0.as_str());
        a_key
            .cmp(b_key)
            .then_with(|| a.topic0.cmp(&b.topic0))
            .then_with(|| a.log_arity.cmp(&b.log_arity))
            .then_with(|| a.pc.cmp(&b.pc))
    });

    let mut emitted: BTreeSet<String> = BTreeSet::new();
    let mut event_names: BTreeSet<String> = BTreeSet::new();
    let planned = rows
        .into_iter()
        .map(|(ev, candidates)| {
            let chosen = candidates
                .iter()
                .find(|sig| !emitted.contains(&sig.canonical) && !taken.contains(&sig.name));
            let decl = if let Some(sig) = chosen {
                emitted.insert(sig.canonical.clone());
                event_names.insert(sig.name.clone());
                EventDecl::Declared(sig.clone())
            } else if let Some(sig) = candidates.into_iter().next() {
                EventDecl::Clash(sig)
            } else {
                EventDecl::Unresolved
            };
            (ev, decl)
        })
        .collect();
    taken.append(&mut event_names);
    planned
}

pub(crate) fn write_events(
    out: &mut String,
    rows: &[(&EventTopic, EventDecl)],
    structs: &mut StructRegistry,
) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "    // --- Recovered Events ---");
    for (ev, decl) in rows {
        let safe_topic = sanitize_line_comment(&ev.topic0);
        let _ = match decl {
            EventDecl::Declared(sig) => writeln!(
                out,
                "    event {}({}); // topic0={safe_topic} log_arity={}",
                sig.name,
                structs.render_list(&sig.params),
                ev.log_arity
            ),
            EventDecl::Clash(sig) => writeln!(
                out,
                "    // duplicate event declaration {} (topic0={safe_topic} log_arity={})",
                sanitize_line_comment(&sig.canonical),
                ev.log_arity
            ),
            EventDecl::Unresolved => writeln!(
                out,
                "    // event UnknownEvent_{} (LOG{}, topic0={safe_topic})",
                topic_fragment(&ev.topic0),
                ev.log_arity
            ),
        };
    }
    let _ = writeln!(out);
}
