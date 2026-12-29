use super::structs::StructRegistry;
use super::{ParsedSig, SigKind, parse_signature, sanitize_line_comment};
use crate::ContractAnalysis;
use crate::selector::EventTopic;
use crate::selector::word::Word;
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
    /// A resolved event and which of its parameters are declared `indexed`.
    Declared(ParsedSig, IndexedParams),
    /// A resolved event whose declaration would clash with an earlier one.
    Clash(ParsedSig),
    /// A resolved event that cannot produce a LOG with this many topics.
    ArityMismatch(ParsedSig),
    Unresolved,
}

/// Most `indexed` parameters solc allows in one event.
const MAX_INDEXED: usize = 3;

pub(crate) struct IndexedParams {
    flags: Vec<bool>,
    /// The LOG fixes how many parameters are indexed. This is set when it does not fix which ones.
    assumed: bool,
}

impl IndexedParams {
    /// A LOG carries topic0 plus one topic per indexed parameter. `None` if `sig` cannot match.
    fn infer(sig: &ParsedSig, log_arity: u8) -> Option<Self> {
        let count = usize::from(log_arity).saturating_sub(1);
        let total = sig.params.len();
        if count > total.min(MAX_INDEXED) {
            return None;
        }
        if sig.indexed.iter().filter(|&&flag| flag).count() == count {
            return Some(Self {
                flags: sig.indexed.clone(),
                assumed: false,
            });
        }
        // By convention the indexed parameters come first.
        Some(Self {
            flags: (0..total).map(|idx| idx < count).collect(),
            assumed: count < total,
        })
    }
}

/// The declared events of `rows` by topic 0, and which of their parameters are indexed.
pub(super) fn declared<'a>(rows: &'a [(&EventTopic, EventDecl)]) -> super::bodies::Events<'a> {
    let declared = rows.iter().filter_map(|(ev, decl)| match decl {
        EventDecl::Declared(sig, indexed) => {
            let topic0 = hex::decode(ev.topic0.strip_prefix("0x")?).ok()?;
            let topic0 = Word::from_be_bytes(topic0.try_into().ok()?);
            Some((topic0, (sig, &indexed.flags[..])))
        }
        _ => None,
    });
    declared.collect()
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
            let mut fitting = candidates
                .iter()
                .filter_map(|sig| Some((sig, IndexedParams::infer(sig, ev.log_arity)?)))
                .peekable();
            let any_fits = fitting.peek().is_some();
            let chosen = fitting
                .find(|(sig, _)| !emitted.contains(&sig.canonical) && !taken.contains(&sig.name));
            let decl = if let Some((sig, indexed)) = chosen {
                emitted.insert(sig.canonical.clone());
                event_names.insert(sig.name.clone());
                EventDecl::Declared(sig.clone(), indexed)
            } else if let Some(sig) = candidates.into_iter().next() {
                if any_fits {
                    EventDecl::Clash(sig)
                } else {
                    EventDecl::ArityMismatch(sig)
                }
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
    unlisted_logs: usize,
    structs: &mut StructRegistry,
) {
    if rows.is_empty() && unlisted_logs == 0 {
        return;
    }
    let _ = writeln!(out, "    // --- Recovered Events ---");
    if unlisted_logs > 0 {
        let _ = writeln!(
            out,
            "    // Logs without an event here, because they have no first topic or it is not known: {unlisted_logs}."
        );
    }
    for (ev, decl) in rows {
        let safe_topic = sanitize_line_comment(&ev.topic0);
        let _ = match decl {
            EventDecl::Declared(sig, indexed) => {
                let params: Vec<String> = sig
                    .params
                    .iter()
                    .zip(&indexed.flags)
                    .map(|(ty, &flag)| structs.render(ty) + if flag { " indexed" } else { "" })
                    .collect();
                let note = if indexed.assumed {
                    " (indexed positions assumed)"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "    event {}({}); // topic0={safe_topic} log_arity={}{note}",
                    sig.name,
                    params.join(","),
                    ev.log_arity
                )
            }
            EventDecl::Clash(sig) => writeln!(
                out,
                "    // duplicate event declaration {} (topic0={safe_topic} log_arity={})",
                sanitize_line_comment(&sig.canonical),
                ev.log_arity
            ),
            EventDecl::ArityMismatch(sig) => writeln!(
                out,
                "    // event {} cannot have {} topics (topic0={safe_topic})",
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
