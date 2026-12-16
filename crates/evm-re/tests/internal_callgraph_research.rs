//! Stage-3 research prototype: internal subroutine recovery and inter-procedural call graph.
//!
//! This standalone integration test module reuses the public `evm_re` disassembler, CFG,
//! return-continuation CFA and dispatcher analysis without modifying library sources. It explores
//! classic Solidity-legacy style internal calls:
//!
//! ```text
//! PUSH <ret_pc>            ; continuation JUMPDEST
//! PUSH <args...>
//! PUSH <callee_pc>
//! JUMP
//! ...
//! callee:
//! JUMPDEST
//! ... body ...
//! JUMP                     ; dynamic return to <ret_pc> (matched via RC-CFA)
//! ```
//!
//! It recovers internal call sites, return-continuation matches, function boundaries, stack-delta
//! arity (`in_args`, `out_vals`), helper roles, Tarjan SCC recursion, call depth, shared helper
//! fan-in, dead helper reachability and deterministic DOT/JSON export.

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------------------------
// Recovered call-graph model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperRole {
    OnlyOwnerModifier,
    ReentrancyGuard,
    SafeMathOrCheckedArith,
    AbiDecoder,
    AbiEncoder,
    RevertHelper,
    SharedDispatcherHelper,
    SharedLogic,
    GenericInternal,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum GraphNode {
    PublicSelector(String),
    InternalFn(usize),
}

impl GraphNode {
    fn sort_key(&self) -> (u8, String) {
        match self {
            GraphNode::PublicSelector(sel) => (0, sel.clone()),
            GraphNode::InternalFn(pc) => (1, format!("{pc:08x}")),
        }
    }

    fn display_name(&self) -> String {
        match self {
            GraphNode::PublicSelector(sel) => format!("PublicSelector({sel})"),
            GraphNode::InternalFn(pc) => format!("InternalFn(0x{pc:04x})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InternalCallSite {
    /// PC of the call's `JUMP` instruction.
    pub site_pc: usize,
    /// Basic-block start PC containing the call sequence.
    pub caller_block_pc: usize,
    /// Continuation `JUMPDEST` pushed before the arguments.
    pub ret_pc: usize,
    /// Static `JUMPDEST` target of the call.
    pub callee_pc: usize,
    /// Estimated number of stack arguments above the return continuation.
    pub in_args: usize,
    /// PCs of callee return `JUMP` instructions matched to this continuation.
    pub matched_return_pcs: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TailCallKind {
    RevertHelper,
    TailCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TailCallSite {
    /// PC of the unconditional `JUMP`.
    pub site_pc: usize,
    pub caller_block_pc: usize,
    pub target_pc: usize,
    pub kind: TailCallKind,
    pub noreturn: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InternalFunction {
    pub entry_pc: usize,
    /// All block start PCs owned by this function (nested callees excluded).
    pub blocks: Vec<usize>,
    pub private_block_pcs: Vec<usize>,
    pub shared_block_pcs: Vec<usize>,
    pub in_args: usize,
    pub out_vals: usize,
    pub role: HelperRole,
    /// PCs of return `JUMP` instructions inside the function body.
    pub return_pcs: Vec<usize>,
    pub is_noreturn: bool,
    /// Distinct callers (public selectors + internal functions) in the call graph.
    pub fan_in: usize,
    pub direct_call_count: usize,
    pub tail_call_count: usize,
    pub callers: Vec<String>,
    pub call_depth: Option<usize>,
    pub dead: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicEntry {
    pub selector: String,
    pub entry_pc: usize,
    pub blocks: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallGraphEdge {
    pub from: GraphNode,
    pub to: GraphNode,
    pub direct_call_count: usize,
    pub tail_call_count: usize,
    pub sites: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecursionKind {
    Acyclic,
    DirectRecursion,
    MutualRecursion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StronglyConnectedComponent {
    pub members: Vec<usize>,
    pub kind: RecursionKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedHelperInfo {
    pub entry_pc: usize,
    pub role: HelperRole,
    pub fan_in: usize,
    pub incoming_site_count: usize,
    pub callers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResearchStats {
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub public_selector_count: usize,
    pub internal_function_count: usize,
    pub internal_call_site_count: usize,
    pub tail_call_site_count: usize,
    pub cfa_states_explored: usize,
    pub cfa_state_cap_hit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InternalCallGraph {
    pub public_selectors: Vec<PublicEntry>,
    pub internal_functions: Vec<InternalFunction>,
    pub call_sites: Vec<InternalCallSite>,
    pub tail_calls: Vec<TailCallSite>,
    pub edges: Vec<CallGraphEdge>,
    pub sccs: Vec<StronglyConnectedComponent>,
    pub direct_recursion: Vec<usize>,
    pub mutual_recursion: Vec<Vec<usize>>,
    pub shared_helpers: Vec<SharedHelperInfo>,
    pub dead_helpers: Vec<usize>,
    pub max_call_depth: usize,
    pub stats: ResearchStats,
}

impl InternalCallGraph {
    /// Canonical deterministic Graphviz DOT rendering of the recovered call graph.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        out.push_str("digraph evm_callgraph {\n");
        out.push_str("  rankdir=LR;\n");
        out.push_str("  node [shape=box, fontname=\"monospace\"];\n");

        let mut nodes: Vec<(GraphNode, String)> = Vec::new();
        for entry in &self.public_selectors {
            nodes.push((
                GraphNode::PublicSelector(entry.selector.clone()),
                format!(
                    "PublicSelector({})\nentry=0x{:04x}",
                    entry.selector, entry.entry_pc
                ),
            ));
        }
        for func in &self.internal_functions {
            let depth = match func.call_depth {
                Some(d) => d.to_string(),
                None => "dead".to_string(),
            };
            nodes.push((
                GraphNode::InternalFn(func.entry_pc),
                format!(
                    "InternalFn(0x{:04x})\nrole={:?}\nin={} out={}\ndepth={}\nfan_in={}",
                    func.entry_pc, func.role, func.in_args, func.out_vals, depth, func.fan_in
                ),
            ));
        }
        nodes.sort_by_key(|(node, _)| node.sort_key());
        for (node, label) in &nodes {
            out.push_str(&format!(
                "  \"{}\" [label=\"{}\"];\n",
                escape_dot(&node_id(node)),
                escape_dot(label)
            ));
        }

        let mut edges = self.edges.clone();
        edges.sort_by_key(|e| (e.from.sort_key(), e.to.sort_key()));
        for edge in &edges {
            let mut label_parts = Vec::new();
            if edge.direct_call_count > 0 {
                label_parts.push(format!("calls={}", edge.direct_call_count));
            }
            if edge.tail_call_count > 0 {
                label_parts.push(format!("tails={}", edge.tail_call_count));
            }
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
                escape_dot(&node_id(&edge.from)),
                escape_dot(&node_id(&edge.to)),
                escape_dot(&label_parts.join(" "))
            ));
        }
        out.push_str("}\n");
        out
    }

    /// Canonical deterministic pretty-printed JSON summary.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

fn node_id(node: &GraphNode) -> String {
    match node {
        GraphNode::PublicSelector(sel) => format!("pub_{}", sel.trim_start_matches("0x")),
        GraphNode::InternalFn(pc) => format!("fn_{pc:04x}"),
    }
}

fn escape_dot(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Analysis implementation
// ---------------------------------------------------------------------------------------------

const MAX_BODY_VISITS: usize = 250_000;
const MAX_CFA_ROOTS: usize = 8_192;

#[derive(Debug, Clone)]
struct RawJumpSite {
    site_pc: usize,
    block_pc: usize,
    target_pc: usize,
    ret_candidates: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockAction {
    Call { ret_pc: usize, callee_pc: usize },
    Tail { target_pc: usize },
}

#[derive(Debug, Clone)]
struct Header {
    site_pc: usize,
    ret_push_pc: usize,
    ret_pc: usize,
    callee_pc: usize,
    matched_return_pcs: Vec<usize>,
}

/// Analyze raw runtime EVM bytecode and recover internal subroutines plus a call graph.
pub fn analyze_internal_call_graph(raw_bytecode: &[u8]) -> InternalCallGraph {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    if cfg.blocks.is_empty() {
        return empty_call_graph(
            raw_bytecode.len(),
            exec_slice.len(),
            &insns,
            &cfg,
            &dispatch,
        );
    }

    let raw_sites = collect_raw_jump_sites(&insns, &cfg);
    let selector_entries: BTreeMap<usize, String> = dispatch
        .functions
        .iter()
        .map(|f| (f.entry_pc, f.selector.clone()))
        .collect();
    let selector_entry_pcs: BTreeSet<usize> = selector_entries.keys().copied().collect();

    // Seed RC-CFA with external entries and every candidate call block (for unreachable/dead
    // helpers) so dynamic return jumps resolve back to concrete continuation JUMPDESTs.
    let mut roots: BTreeSet<usize> = selector_entry_pcs.clone();
    for site in &raw_sites {
        if !site.ret_candidates.is_empty() && roots.len() < MAX_CFA_ROOTS {
            roots.insert(site.block_pc);
        }
    }
    let root_vec: Vec<usize> = roots.into_iter().collect();
    let cfa = run_rc_cfa(&insns, &cfg, &root_vec);

    // Pass 1: bootstrap tentative internal call actions, then validate return-continuation
    // matching against each callee's boundary-aware body.
    let mut tentative_actions: BTreeMap<usize, BlockAction> = BTreeMap::new();
    let mut tentative_targets: BTreeSet<usize> = BTreeSet::new();
    for site in &raw_sites {
        if site.ret_candidates.is_empty()
            || selector_entry_pcs.contains(&site.target_pc)
            || target_is_noreturn_revert(site.target_pc, &insns, &cfg)
        {
            continue;
        }
        // Solidity pushes the continuation before arguments and callee, so the earliest valid
        // JUMPDEST PUSH in the block is the tentative continuation.
        let Some(&(_, ret_pc)) = site.ret_candidates.first() else {
            continue;
        };
        tentative_actions.insert(
            site.block_pc,
            BlockAction::Call {
                ret_pc,
                callee_pc: site.target_pc,
            },
        );
        tentative_targets.insert(site.target_pc);
    }

    let mut tentative_return_sites: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    for &target_pc in &tentative_targets {
        let body = compute_body_blocks(target_pc, &cfg, &insns, &tentative_actions);
        let mut returns = Vec::new();
        for block_pc in body {
            if tentative_actions.contains_key(&block_pc) {
                continue;
            }
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };
            let Some(b_insns) = insn_slice(&insns, blk) else {
                continue;
            };
            let Some(last) = b_insns.last() else {
                continue;
            };
            if last.opcode.byte == 0x56 {
                returns.push((block_pc, last.pc));
            }
        }
        returns.sort_unstable();
        returns.dedup();
        tentative_return_sites.insert(target_pc, returns);
    }

    let mut headers: Vec<Header> = Vec::new();
    let mut call_block_actions: BTreeMap<usize, BlockAction> = BTreeMap::new();
    let mut internal_entries: BTreeSet<usize> = BTreeSet::new();

    for site in &raw_sites {
        if site.ret_candidates.is_empty()
            || selector_entry_pcs.contains(&site.target_pc)
            || target_is_noreturn_revert(site.target_pc, &insns, &cfg)
        {
            continue;
        }
        let return_sites = tentative_return_sites
            .get(&site.target_pc)
            .cloned()
            .unwrap_or_default();
        if return_sites.is_empty() {
            continue;
        }
        let mut all_return_pcs: Vec<usize> =
            return_sites.iter().map(|&(_, jump_pc)| jump_pc).collect();
        all_return_pcs.sort_unstable();
        all_return_pcs.dedup();
        let mut best: Option<(usize, Header)> = None;
        let mut fallback: Option<(usize, Header)> = None;
        for &(push_pc, ret_pc) in &site.ret_candidates {
            let matched = match_returns(&return_sites, ret_pc, &cfa, &cfg);
            if !matched.confirmed.is_empty() {
                let replace = match &best {
                    None => true,
                    Some((best_push, _)) => push_pc < *best_push,
                };
                if replace {
                    best = Some((
                        push_pc,
                        Header {
                            site_pc: site.site_pc,
                            ret_push_pc: push_pc,
                            ret_pc,
                            callee_pc: site.target_pc,
                            matched_return_pcs: matched.confirmed,
                        },
                    ));
                }
            } else if !matched.unresolved.is_empty() || matched.resolved_sites > 0 {
                let replace = match &fallback {
                    None => true,
                    Some((best_push, _)) => push_pc < *best_push,
                };
                if replace {
                    fallback = Some((
                        push_pc,
                        Header {
                            site_pc: site.site_pc,
                            ret_push_pc: push_pc,
                            ret_pc,
                            callee_pc: site.target_pc,
                            matched_return_pcs: all_return_pcs.clone(),
                        },
                    ));
                }
            }
        }
        // RC-CFA aggregates dynamic targets per return block and bounds per-context visits, so a
        // deep call graph can leave one caller's continuation unresolved even when other callers
        // resolved. Structural fallback is therefore only trusted when the block has exactly one
        // valid JUMPDEST PUSH candidate. With multiple candidates (e.g. an integer argument that
        // happens to equal a JUMPDEST offset alongside a real continuation), an unconfirmed
        // candidate must not be picked as the return continuation.
        let best = if best.is_some() {
            best
        } else if site.ret_candidates.len() == 1 {
            match fallback {
                Some((push_pc, _))
                    if candidate_returns_via_jump(
                        site.block_pc,
                        push_pc,
                        site.target_pc,
                        &tentative_actions,
                        &insns,
                        &cfg,
                    ) == ReturnVerification::No =>
                {
                    None
                }
                other => other,
            }
        } else {
            None
        };
        let Some((_, mut header)) = best else {
            continue;
        };
        header.matched_return_pcs.sort_unstable();
        header.matched_return_pcs.dedup();
        call_block_actions.insert(
            site.block_pc,
            BlockAction::Call {
                ret_pc: header.ret_pc,
                callee_pc: header.callee_pc,
            },
        );
        internal_entries.insert(header.callee_pc);
        headers.push(header);
    }

    // Pass 2: classify tail-calls to noreturn revert helpers, known internal functions, and
    // previously undiscovered returning subroutines. A tail call is an unconditional static
    // `PUSH <target>; JUMP` that forwards the caller's continuation frame to `target`.
    let mut tail_calls: Vec<TailCallSite> = Vec::new();
    let mut all_tail_actions: BTreeMap<usize, BlockAction> = BTreeMap::new();
    let mut actions_for_discovery = call_block_actions.clone();
    let continuations: BTreeSet<usize> = headers.iter().map(|h| h.ret_pc).collect();
    for site in &raw_sites {
        if call_block_actions.contains_key(&site.block_pc) {
            continue;
        }
        let target = site.target_pc;
        if selector_entry_pcs.contains(&target) {
            continue;
        }
        let classified = if target_is_noreturn_revert(target, &insns, &cfg) {
            Some((TailCallKind::RevertHelper, true))
        } else if internal_entries.contains(&target) {
            // A tail-call to an already recovered returning internal function shares the caller's
            // continuation implicitly; it never has a local `PUSH <ret_pc>` pair.
            Some((TailCallKind::TailCall, false))
        } else if looks_like_returning_subroutine(
            target,
            &insns,
            &cfg,
            &actions_for_discovery,
            &selector_entry_pcs,
            &continuations,
        ) {
            Some((TailCallKind::TailCall, false))
        } else {
            None
        };
        if let Some((kind, noreturn)) = classified {
            tail_calls.push(TailCallSite {
                site_pc: site.site_pc,
                caller_block_pc: site.block_pc,
                target_pc: target,
                kind,
                noreturn,
            });
            let action = BlockAction::Tail { target_pc: target };
            all_tail_actions.insert(site.block_pc, action);
            actions_for_discovery.insert(site.block_pc, action);
            internal_entries.insert(target);
        }
    }

    let mut actions = call_block_actions.clone();
    actions.extend(all_tail_actions.clone());

    // Compute bodies for public selectors and known internal entries, then look for orphan dead
    // subroutine entries (valid JUMPDEST prologues returning through a dynamic JUMP).
    let mut public_bodies: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &entry_pc in &selector_entry_pcs {
        let body = compute_body_blocks(entry_pc, &cfg, &insns, &actions);
        public_bodies.insert(entry_pc, body);
    }
    let mut internal_bodies: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &entry_pc in &internal_entries {
        internal_bodies.insert(
            entry_pc,
            compute_body_blocks(entry_pc, &cfg, &insns, &actions),
        );
    }

    discover_orphan_entries(
        &insns,
        &cfg,
        &actions,
        &selector_entry_pcs,
        &mut public_bodies,
        &mut internal_entries,
        &mut internal_bodies,
        &headers,
    );

    // Recompute bodies with the finalized entry set and action map.
    internal_bodies.clear();
    for &entry_pc in &internal_entries {
        internal_bodies.insert(
            entry_pc,
            compute_body_blocks(entry_pc, &cfg, &insns, &actions),
        );
    }

    headers.sort_by_key(|h| h.site_pc);
    tail_calls.sort_by_key(|t| t.site_pc);
    let internal_entries_sorted: Vec<usize> = internal_entries.iter().copied().collect();

    // Estimate per-call in_args from the local symbolic stack frame and per-function out_vals from
    // bounded stack-height dataflow over each recovered body.
    let mut call_sites: Vec<InternalCallSite> = Vec::with_capacity(headers.len());
    for header in &headers {
        let Some(blk) = block_containing_pc(&cfg, header.site_pc) else {
            continue;
        };
        let b_insns = &insns[blk.insn_start..blk.insn_end];
        let callee_push_idx = b_insns.len().saturating_sub(2);
        let in_args = estimate_in_args(b_insns, header.ret_push_pc, callee_push_idx);
        call_sites.push(InternalCallSite {
            site_pc: header.site_pc,
            caller_block_pc: blk.start_pc,
            ret_pc: header.ret_pc,
            callee_pc: header.callee_pc,
            in_args,
            matched_return_pcs: header.matched_return_pcs.clone(),
        });
    }

    // Map each tail-call target to the internal functions whose body contains its call site, so
    // frame arity/outputs can be forwarded across tail calls (A -> B -> A's caller).
    let mut tail_callers: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for tail in &tail_calls {
        for (&entry_pc, body) in &internal_bodies {
            if entry_pc != tail.target_pc && body.contains(&tail.caller_block_pc) {
                tail_callers
                    .entry(tail.target_pc)
                    .or_default()
                    .insert(entry_pc);
            }
        }
    }

    let mut direct_in_args: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &entry_pc in &internal_entries_sorted {
        let vals: Vec<usize> = call_sites
            .iter()
            .filter(|c| c.callee_pc == entry_pc)
            .map(|c| c.in_args)
            .collect();
        direct_in_args.insert(entry_pc, vals);
    }
    let mut fn_in_args: BTreeMap<usize, usize> = BTreeMap::new();
    for &entry_pc in &internal_entries_sorted {
        let vals = direct_in_args.get(&entry_pc).cloned().unwrap_or_default();
        fn_in_args.insert(entry_pc, mode_usize(&vals));
    }
    let propagate_rounds = internal_entries_sorted.len().clamp(1, 256);
    for _ in 0..propagate_rounds {
        let mut changed = false;
        for &entry_pc in &internal_entries_sorted {
            let mut vals = direct_in_args.get(&entry_pc).cloned().unwrap_or_default();
            if let Some(callers) = tail_callers.get(&entry_pc) {
                for &caller in callers {
                    if let Some(&v) = fn_in_args.get(&caller) {
                        vals.push(v);
                    }
                }
            }
            let new_in = mode_usize(&vals);
            if fn_in_args.get(&entry_pc).copied() != Some(new_in) {
                fn_in_args.insert(entry_pc, new_in);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut arities: BTreeMap<usize, (usize, usize)> = internal_entries_sorted
        .iter()
        .map(|&entry_pc| {
            (
                entry_pc,
                (fn_in_args.get(&entry_pc).copied().unwrap_or(0), 0),
            )
        })
        .collect();
    for _ in 0..12 {
        let snapshot = arities.clone();
        let mut changed = false;
        for &entry_pc in &internal_entries_sorted {
            let (in_a, _) = snapshot.get(&entry_pc).copied().unwrap_or((0, 0));
            let Some(body) = internal_bodies.get(&entry_pc) else {
                continue;
            };
            let new_out =
                estimate_out_vals(entry_pc, in_a, body, &actions, &snapshot, &insns, &cfg);
            if let Some(slot) = arities.get_mut(&entry_pc)
                && (slot.1 != new_out || slot.0 != in_a)
            {
                slot.1 = new_out;
                slot.0 = in_a;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Compute return JUMP PCs inside each recovered function body, then forward them through
    // tail-call-only bodies (a forwarding helper returns wherever its tail target returns).
    let mut fn_return_pcs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut fn_has_terminal: BTreeMap<usize, bool> = BTreeMap::new();
    let mut fn_has_revert: BTreeMap<usize, bool> = BTreeMap::new();
    for &entry_pc in &internal_entries_sorted {
        let body = internal_bodies.get(&entry_pc).cloned().unwrap_or_default();
        let mut returns = Vec::new();
        let mut has_normal_terminal = false;
        let mut has_revert = false;
        for &block_pc in &body {
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };
            let Some(insns_slice) = insn_slice(&insns, blk) else {
                continue;
            };
            let Some(last) = insns_slice.last() else {
                continue;
            };
            if last.opcode.byte == 0x56 && blk.has_dynamic_jump && !actions.contains_key(&block_pc)
            {
                returns.push(last.pc);
            }
            if matches!(last.opcode.byte, 0x00 | 0xf3 | 0xff) {
                has_normal_terminal = true;
            }
            if blk.ends_with_revert {
                has_revert = true;
            }
        }
        returns.sort_unstable();
        returns.dedup();
        fn_has_terminal.insert(entry_pc, has_normal_terminal);
        fn_has_revert.insert(entry_pc, has_revert);
        fn_return_pcs.insert(entry_pc, returns);
    }
    // A tail-calling helper produces the same outputs as the returning tail target it forwards to.
    for _ in 0..propagate_rounds {
        let mut changed = false;
        for &entry_pc in &internal_entries_sorted {
            if fn_return_pcs.get(&entry_pc).is_some_and(|r| !r.is_empty()) {
                continue;
            }
            let Some(body) = internal_bodies.get(&entry_pc) else {
                continue;
            };
            let mut vals = Vec::new();
            for tail in &tail_calls {
                if body.contains(&tail.caller_block_pc)
                    && let Some(&(_, target_out)) = arities.get(&tail.target_pc)
                {
                    vals.push(target_out);
                }
            }
            if vals.is_empty() {
                continue;
            }
            let new_out = mode_usize(&vals);
            if let Some(slot) = arities.get_mut(&entry_pc)
                && slot.1 != new_out
            {
                slot.1 = new_out;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for _ in 0..propagate_rounds {
        let mut changed = false;
        let snapshot = fn_return_pcs.clone();
        for &entry_pc in &internal_entries_sorted {
            if snapshot.get(&entry_pc).is_some_and(|r| !r.is_empty()) {
                continue;
            }
            let Some(body) = internal_bodies.get(&entry_pc) else {
                continue;
            };
            let mut inherited = BTreeSet::new();
            for tail in &tail_calls {
                if body.contains(&tail.caller_block_pc)
                    && let Some(target_returns) = snapshot.get(&tail.target_pc)
                {
                    inherited.extend(target_returns.iter().copied());
                }
            }
            if !inherited.is_empty() {
                let next: Vec<usize> = inherited.into_iter().collect();
                if fn_return_pcs.get(&entry_pc) != Some(&next) {
                    fn_return_pcs.insert(entry_pc, next);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut fn_noreturn: BTreeMap<usize, bool> = BTreeMap::new();
    for &entry_pc in &internal_entries_sorted {
        let returns_empty = fn_return_pcs.get(&entry_pc).is_none_or(Vec::is_empty);
        let has_normal_terminal = fn_has_terminal.get(&entry_pc).copied().unwrap_or(false);
        let has_revert = fn_has_revert.get(&entry_pc).copied().unwrap_or(false);
        fn_noreturn.insert(
            entry_pc,
            returns_empty && !has_normal_terminal && has_revert,
        );
    }

    // Build public entries.
    let mut public_selectors: Vec<PublicEntry> = dispatch
        .functions
        .iter()
        .map(|f| PublicEntry {
            selector: f.selector.clone(),
            entry_pc: f.entry_pc,
            blocks: public_bodies
                .get(&f.entry_pc)
                .map(|b| b.iter().copied().collect())
                .unwrap_or_default(),
        })
        .collect();
    public_selectors.sort_by(|a, b| a.selector.cmp(&b.selector));

    // Build aggregated call-graph edges.
    let mut edge_acc: BTreeMap<(GraphNode, GraphNode), (usize, usize, BTreeSet<usize>)> =
        BTreeMap::new();
    let mut add_sites = |owner: &GraphNode, body: &BTreeSet<usize>| {
        for call in &call_sites {
            if body.contains(&call.caller_block_pc) {
                let key = (owner.clone(), GraphNode::InternalFn(call.callee_pc));
                let entry = edge_acc.entry(key).or_insert((0, 0, BTreeSet::new()));
                entry.0 += 1;
                entry.2.insert(call.site_pc);
            }
        }
        for tail in &tail_calls {
            if body.contains(&tail.caller_block_pc) {
                let key = (owner.clone(), GraphNode::InternalFn(tail.target_pc));
                let entry = edge_acc.entry(key).or_insert((0, 0, BTreeSet::new()));
                entry.1 += 1;
                entry.2.insert(tail.site_pc);
            }
        }
    };
    for selector in &public_selectors {
        let node = GraphNode::PublicSelector(selector.selector.clone());
        let body = public_bodies
            .get(&selector.entry_pc)
            .cloned()
            .unwrap_or_default();
        add_sites(&node, &body);
    }
    for &entry_pc in &internal_entries_sorted {
        let node = GraphNode::InternalFn(entry_pc);
        let body = internal_bodies.get(&entry_pc).cloned().unwrap_or_default();
        add_sites(&node, &body);
    }

    let mut edges: Vec<CallGraphEdge> = edge_acc
        .into_iter()
        .map(|((from, to), (direct, tail, sites))| CallGraphEdge {
            from,
            to,
            direct_call_count: direct,
            tail_call_count: tail,
            sites: sites.into_iter().collect(),
        })
        .collect();
    edges.sort_by_key(|e| (e.from.sort_key(), e.to.sort_key()));

    // Incoming fan-in / callers per internal function.
    let mut fn_incoming: BTreeMap<usize, (BTreeSet<GraphNode>, usize, usize)> = BTreeMap::new();
    for edge in &edges {
        if let GraphNode::InternalFn(target) = edge.to {
            let entry = fn_incoming
                .entry(target)
                .or_insert_with(|| (BTreeSet::new(), 0usize, 0usize));
            entry.0.insert(edge.from.clone());
            entry.1 += edge.direct_call_count;
            entry.2 += edge.tail_call_count;
        }
    }

    // Reachability from public selectors and dead-helper detection.
    let mut reachable: BTreeSet<usize> = BTreeSet::new();
    let mut live_queue: VecDeque<usize> = VecDeque::new();
    for edge in &edges {
        if matches!(edge.from, GraphNode::PublicSelector(_))
            && let GraphNode::InternalFn(target) = edge.to
            && reachable.insert(target)
        {
            live_queue.push_back(target);
        }
    }
    while let Some(cur) = live_queue.pop_front() {
        for edge in &edges {
            if edge.from == GraphNode::InternalFn(cur)
                && let GraphNode::InternalFn(next) = edge.to
                && reachable.insert(next)
            {
                live_queue.push_back(next);
            }
        }
    }

    // Tarjan SCCs on the internal-function graph (direct + mutual recursion detection).
    let mut adjacency: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &entry_pc in &internal_entries_sorted {
        adjacency.entry(entry_pc).or_default();
    }
    for edge in &edges {
        if let (GraphNode::InternalFn(from), GraphNode::InternalFn(to)) = (&edge.from, &edge.to) {
            adjacency.entry(*from).or_default().insert(*to);
        }
    }
    let components = tarjan_scc(&internal_entries_sorted, &adjacency);

    let mut node_to_comp: BTreeMap<usize, usize> = BTreeMap::new();
    for (idx, comp) in components.iter().enumerate() {
        for &node in comp {
            node_to_comp.insert(node, idx);
        }
    }

    // Condensation DAG longest path from public selectors -> deterministic call depth.
    let mut comp_adj: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut indegree: Vec<usize> = vec![0; components.len()];
    let mut comp_depth: Vec<Option<usize>> = vec![None; components.len()];
    // Public selector seeds depth 1.
    for edge in &edges {
        if matches!(edge.from, GraphNode::PublicSelector(_))
            && let GraphNode::InternalFn(target) = edge.to
            && let Some(&comp) = node_to_comp.get(&target)
        {
            comp_depth[comp] = Some(match comp_depth[comp] {
                Some(prev) => prev.max(1),
                None => 1,
            });
        }
    }
    for edge in &edges {
        if let (GraphNode::InternalFn(from), GraphNode::InternalFn(to)) = (&edge.from, &edge.to) {
            let (Some(&cf), Some(&ct)) = (node_to_comp.get(from), node_to_comp.get(to)) else {
                continue;
            };
            if cf != ct && comp_adj.entry(cf).or_default().insert(ct) {
                indegree[ct] += 1;
            }
        }
    }
    let mut zero_ready: BTreeSet<usize> = (0..components.len())
        .filter(|&i| indegree[i] == 0)
        .collect();
    while let Some(comp) = zero_ready.pop_first() {
        let succs: Vec<usize> = comp_adj
            .get(&comp)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        for succ in succs {
            if let Some(d) = comp_depth[comp] {
                let next = d + 1;
                comp_depth[succ] = Some(match comp_depth[succ] {
                    Some(prev) => prev.max(next),
                    None => next,
                });
            }
            if indegree[succ] > 0 {
                indegree[succ] -= 1;
                if indegree[succ] == 0 {
                    zero_ready.insert(succ);
                }
            }
        }
    }
    let max_call_depth = comp_depth.iter().filter_map(|d| *d).max().unwrap_or(0);

    // Global block membership for private vs shared body classification.
    let mut block_owners: BTreeMap<usize, usize> = BTreeMap::new();
    for selector in &public_selectors {
        for &block_pc in &selector.blocks {
            *block_owners.entry(block_pc).or_insert(0) += 1;
        }
    }
    for &entry_pc in &internal_entries_sorted {
        if let Some(body) = internal_bodies.get(&entry_pc) {
            for &block_pc in body {
                *block_owners.entry(block_pc).or_insert(0) += 1;
            }
        }
    }

    // Assemble InternalFunction records and classify helper roles.
    let mut internal_functions: Vec<InternalFunction> = Vec::new();
    for &entry_pc in &internal_entries_sorted {
        let body_set = internal_bodies.get(&entry_pc).cloned().unwrap_or_default();
        let blocks: Vec<usize> = body_set.iter().copied().collect();
        let private_block_pcs: Vec<usize> = blocks
            .iter()
            .copied()
            .filter(|pc| block_owners.get(pc).copied().unwrap_or(0) == 1)
            .collect();
        let shared_block_pcs: Vec<usize> = blocks
            .iter()
            .copied()
            .filter(|pc| block_owners.get(pc).copied().unwrap_or(0) > 1)
            .collect();
        let (in_a, out_v) = arities.get(&entry_pc).copied().unwrap_or((0, 0));
        let (incoming_nodes, direct_count, tail_count) =
            fn_incoming.get(&entry_pc).cloned().unwrap_or_default();
        let fan_in = incoming_nodes.len();
        let callers: Vec<String> = incoming_nodes.iter().map(GraphNode::display_name).collect();
        let call_depth = node_to_comp
            .get(&entry_pc)
            .and_then(|&comp| comp_depth[comp]);
        let dead = !reachable.contains(&entry_pc);
        let is_noreturn = fn_noreturn.get(&entry_pc).copied().unwrap_or(false);
        let returns = fn_return_pcs.get(&entry_pc).cloned().unwrap_or_default();
        let has_revert_tail = tail_calls
            .iter()
            .any(|t| body_set.contains(&t.caller_block_pc) && t.kind == TailCallKind::RevertHelper);
        let role = classify_role(
            entry_pc,
            &blocks,
            &insns,
            &cfg,
            fan_in,
            is_noreturn,
            has_revert_tail,
        );
        internal_functions.push(InternalFunction {
            entry_pc,
            blocks,
            private_block_pcs,
            shared_block_pcs,
            in_args: in_a,
            out_vals: out_v,
            role,
            return_pcs: returns,
            is_noreturn,
            fan_in,
            direct_call_count: direct_count,
            tail_call_count: tail_count,
            callers,
            call_depth,
            dead,
        });
    }

    let shared_helpers: Vec<SharedHelperInfo> = internal_functions
        .iter()
        .filter(|f| f.fan_in >= 2)
        .map(|f| SharedHelperInfo {
            entry_pc: f.entry_pc,
            role: f.role.clone(),
            fan_in: f.fan_in,
            incoming_site_count: f.direct_call_count + f.tail_call_count,
            callers: f.callers.clone(),
        })
        .collect();
    let dead_helpers: Vec<usize> = internal_functions
        .iter()
        .filter(|f| f.dead)
        .map(|f| f.entry_pc)
        .collect();

    let mut sccs: Vec<StronglyConnectedComponent> = Vec::with_capacity(components.len());
    let mut direct_recursion: Vec<usize> = Vec::new();
    let mut mutual_recursion: Vec<Vec<usize>> = Vec::new();
    for comp in &components {
        let kind = if comp.len() > 1 {
            mutual_recursion.push(comp.clone());
            RecursionKind::MutualRecursion
        } else if comp.len() == 1
            && adjacency
                .get(&comp[0])
                .is_some_and(|s| s.contains(&comp[0]))
        {
            direct_recursion.push(comp[0]);
            RecursionKind::DirectRecursion
        } else {
            RecursionKind::Acyclic
        };
        sccs.push(StronglyConnectedComponent {
            members: comp.clone(),
            kind,
        });
    }
    sccs.sort_by(|a, b| a.members.cmp(&b.members));
    direct_recursion.sort_unstable();
    mutual_recursion.sort();

    let stats = ResearchStats {
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        public_selector_count: public_selectors.len(),
        internal_function_count: internal_functions.len(),
        internal_call_site_count: call_sites.len(),
        tail_call_site_count: tail_calls.len(),
        cfa_states_explored: cfa.states_explored,
        cfa_state_cap_hit: cfa.hit_state_cap,
    };

    InternalCallGraph {
        public_selectors,
        internal_functions,
        call_sites,
        tail_calls,
        edges,
        sccs,
        direct_recursion,
        mutual_recursion,
        shared_helpers,
        dead_helpers,
        max_call_depth,
        stats,
    }
}

fn empty_call_graph(
    raw_len: usize,
    exec_len: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatch: &DispatchAnalysis,
) -> InternalCallGraph {
    InternalCallGraph {
        public_selectors: Vec::new(),
        internal_functions: Vec::new(),
        call_sites: Vec::new(),
        tail_calls: Vec::new(),
        edges: Vec::new(),
        sccs: Vec::new(),
        direct_recursion: Vec::new(),
        mutual_recursion: Vec::new(),
        shared_helpers: Vec::new(),
        dead_helpers: Vec::new(),
        max_call_depth: 0,
        stats: ResearchStats {
            raw_len,
            exec_len,
            instruction_count: insns.len(),
            block_count: cfg.blocks.len(),
            public_selector_count: dispatch.functions.len(),
            internal_function_count: 0,
            internal_call_site_count: 0,
            tail_call_site_count: 0,
            cfa_states_explored: 0,
            cfa_state_cap_hit: false,
        },
    }
}

fn collect_raw_jump_sites(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<RawJumpSite> {
    let mut sites = Vec::new();
    for blk in cfg.blocks.values() {
        if blk.insn_end <= blk.insn_start + 1 {
            continue;
        }
        let b_insns = &insns[blk.insn_start..blk.insn_end];
        let Some(last) = b_insns.last() else {
            continue;
        };
        if last.opcode.byte != 0x56 {
            continue;
        }
        let Some(prev) = b_insns.get(b_insns.len() - 2) else {
            continue;
        };
        if !prev.opcode.is_push() {
            continue;
        }
        let Some(target_u64) = prev.imm_as_u64() else {
            continue;
        };
        let Ok(target_pc) = usize::try_from(target_u64) else {
            continue;
        };
        if !cfg.valid_jumpdests.contains(&target_pc) {
            continue;
        }
        let mut ret_candidates = Vec::new();
        let mut seen = BTreeSet::new();
        for insn in &b_insns[..b_insns.len() - 2] {
            if !insn.opcode.is_push() {
                continue;
            }
            let Some(v) = insn.imm_as_u64() else {
                continue;
            };
            let Ok(pc) = usize::try_from(v) else {
                continue;
            };
            if pc == target_pc || !cfg.valid_jumpdests.contains(&pc) {
                continue;
            }
            if seen.insert((insn.pc, pc)) {
                ret_candidates.push((insn.pc, pc));
            }
        }
        sites.push(RawJumpSite {
            site_pc: last.pc,
            block_pc: blk.start_pc,
            target_pc,
            ret_candidates,
        });
    }
    sites.sort_by_key(|s| s.site_pc);
    sites
}

fn block_containing_pc(cfg: &ControlFlowGraph, pc: usize) -> Option<&evm_re::cfg::BasicBlock> {
    cfg.blocks
        .values()
        .find(|b| pc >= b.start_pc && pc < b.end_pc)
}

fn insn_slice<'a>(
    insns: &'a [Instruction],
    blk: &evm_re::cfg::BasicBlock,
) -> Option<&'a [Instruction]> {
    insns.get(blk.insn_start..blk.insn_end)
}

struct ReturnMatch {
    /// Return JUMP PCs that actually resolve to `ret_pc` (CFA or static edge).
    confirmed: Vec<usize>,
    /// Dynamic return JUMP PCs whose target could not be resolved by RC-CFA.
    unresolved: Vec<usize>,
    /// Number of callee return sites that produced a concrete target set/static target.
    resolved_sites: usize,
}

fn match_returns(
    return_sites: &[(usize, usize)],
    ret_pc: usize,
    cfa: &CfaResult,
    cfg: &ControlFlowGraph,
) -> ReturnMatch {
    let mut confirmed = Vec::new();
    let mut unresolved = Vec::new();
    let mut resolved_sites = 0usize;
    for &(block_pc, jump_pc) in return_sites {
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        if blk.has_dynamic_jump {
            match cfa.resolved_dynamic_edges.get(&block_pc) {
                Some(targets) => {
                    resolved_sites += 1;
                    if targets.contains(&ret_pc) {
                        confirmed.push(jump_pc);
                    }
                }
                None => unresolved.push(jump_pc),
            }
        } else {
            resolved_sites += 1;
            if blk
                .edges
                .iter()
                .any(|e| e.kind == EdgeKind::Jump && e.target_pc == ret_pc)
            {
                confirmed.push(jump_pc);
            }
        }
    }
    confirmed.sort_unstable();
    confirmed.dedup();
    unresolved.sort_unstable();
    unresolved.dedup();
    ReturnMatch {
        confirmed,
        unresolved,
        resolved_sites,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnVerification {
    Yes,
    No,
    Unknown,
}

const MAX_LOCAL_VERIFY_STATES: usize = 4_096;

/// Local abstract-stack verification that a specific candidate continuation value can survive to a
/// dynamic return `JUMP` inside `callee_pc`. This is used only as a structural fallback when the
/// global RC-CFA result is inconclusive/incomplete for a single-candidate call block; it prevents
/// mistaking an integer constant that happens to be a `JUMPDEST` offset for the return continuation.
fn candidate_returns_via_jump(
    call_block_pc: usize,
    ret_push_pc: usize,
    callee_pc: usize,
    actions: &BTreeMap<usize, BlockAction>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> ReturnVerification {
    let Some(blk) = cfg.blocks.get(&call_block_pc) else {
        return ReturnVerification::Unknown;
    };
    let Some(b_insns) = insn_slice(insns, blk) else {
        return ReturnVerification::Unknown;
    };
    let callee_push_idx = b_insns.len().saturating_sub(2);
    let mut stack: Vec<Marker> = Vec::new();
    for insn in b_insns.iter().take(callee_push_idx) {
        if insn.pc == ret_push_pc {
            stack.push(Marker::Ret);
            continue;
        }
        step_marker_stack(&mut stack, insn);
    }
    if !stack.iter().any(|m| matches!(m, Marker::Ret)) {
        return ReturnVerification::No;
    }

    let body = compute_body_blocks(callee_pc, cfg, insns, actions);
    if body.is_empty() {
        return ReturnVerification::Unknown;
    }

    let mut queue: VecDeque<(usize, Vec<Marker>, bool)> = VecDeque::new();
    let mut seen: BTreeSet<(usize, Vec<u8>, bool)> = BTreeSet::new();
    queue.push_back((callee_pc, stack, false));
    let mut any_yes = false;
    let mut any_no = false;
    let mut any_unknown = false;

    while let Some((block_pc, stack_in, saw_nested_in)) = queue.pop_front() {
        if !body.contains(&block_pc) {
            continue;
        }
        if seen.len() > MAX_LOCAL_VERIFY_STATES {
            any_unknown = true;
            break;
        }
        let key_stack: Vec<u8> = stack_in
            .iter()
            .map(|m| u8::from(matches!(m, Marker::Ret)))
            .collect();
        if !seen.insert((block_pc, key_stack, saw_nested_in)) {
            continue;
        }
        let mut saw_nested = saw_nested_in;
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(b_insns) = insn_slice(insns, blk) else {
            continue;
        };
        let Some(last) = b_insns.last() else {
            continue;
        };
        let action = actions.get(&block_pc).copied();

        let step_block = |insns_slice: &[Instruction], stack: &mut Vec<Marker>| {
            for insn in insns_slice {
                if insn.pc == ret_push_pc {
                    stack.push(Marker::Ret);
                } else {
                    step_marker_stack(stack, insn);
                }
            }
        };

        match last.opcode.byte {
            0x56 => {
                if let Some(action) = action {
                    match action {
                        BlockAction::Call { ret_pc, .. } => {
                            let mut stack = stack_in.clone();
                            step_block(b_insns, &mut stack);
                            let nested_ret_push_pc = b_insns
                                .iter()
                                .take(callee_push_idx)
                                .find(|i| {
                                    i.opcode.is_push()
                                        && i.imm_as_u64().and_then(|v| usize::try_from(v).ok())
                                            == Some(ret_pc)
                                })
                                .map(|i| i.pc)
                                .unwrap_or(usize::MAX);
                            let nested_in =
                                estimate_in_args(b_insns, nested_ret_push_pc, callee_push_idx);
                            for _ in 0..(1 + nested_in) {
                                stack.pop();
                            }
                            if body.contains(&ret_pc) {
                                saw_nested = true;
                                queue.push_back((ret_pc, stack, saw_nested));
                            } else {
                                any_unknown = true;
                            }
                        }
                        BlockAction::Tail { .. } => {
                            any_unknown = true;
                        }
                    }
                    continue;
                }
                if blk.has_dynamic_jump {
                    let mut stack = stack_in.clone();
                    step_block(&b_insns[..b_insns.len() - 1], &mut stack);
                    let top_is_candidate = matches!(stack.last(), Some(Marker::Ret));
                    let has_candidate = stack.iter().any(|m| matches!(m, Marker::Ret));
                    if top_is_candidate {
                        any_yes = true;
                    } else if !has_candidate {
                        any_no = true;
                    } else if saw_nested {
                        // Nested call output modeling is approximate; be conservative.
                        any_unknown = true;
                    } else {
                        // Remaining candidate value is not on top of the return JUMP.
                        any_no = true;
                    }
                } else {
                    let mut stack = stack_in.clone();
                    step_block(b_insns, &mut stack);
                    let mut advanced = false;
                    for edge in &blk.edges {
                        if edge.kind == EdgeKind::Jump && body.contains(&edge.target_pc) {
                            queue.push_back((edge.target_pc, stack.clone(), saw_nested));
                            advanced = true;
                        }
                    }
                    if !advanced {
                        any_unknown = true;
                    }
                }
            }
            0x57 => {
                let mut stack = stack_in.clone();
                step_block(b_insns, &mut stack);
                let mut advanced = false;
                for edge in &blk.edges {
                    if body.contains(&edge.target_pc) {
                        queue.push_back((edge.target_pc, stack.clone(), saw_nested));
                        advanced = true;
                    }
                }
                if !advanced {
                    any_unknown = true;
                }
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                let mut stack = stack_in.clone();
                step_block(b_insns, &mut stack);
                let mut advanced = false;
                for edge in &blk.edges {
                    if body.contains(&edge.target_pc) {
                        queue.push_back((edge.target_pc, stack.clone(), saw_nested));
                        advanced = true;
                    }
                }
                if !advanced {
                    any_unknown = true;
                }
            }
        }
    }

    if any_yes {
        ReturnVerification::Yes
    } else if any_no && !any_unknown {
        ReturnVerification::No
    } else {
        ReturnVerification::Unknown
    }
}

fn target_is_noreturn_revert(
    target_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> bool {
    if !cfg.blocks.contains_key(&target_pc) {
        return false;
    }
    let reach = cfg.reachable_from(target_pc, cfg.blocks.len().clamp(1, 100_000));
    if reach.is_empty() {
        return false;
    }
    let mut has_revert = false;
    let mut has_continue = false;
    for block_pc in reach {
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(b_insns) = insn_slice(insns, blk) else {
            continue;
        };
        let Some(last) = b_insns.last() else {
            continue;
        };
        match last.opcode.byte {
            0xfd | 0xfe => has_revert = true,
            0xf3 | 0x00 | 0xff => has_continue = true,
            0x56 if blk.has_dynamic_jump => has_continue = true,
            _ => {}
        }
    }
    has_revert && !has_continue
}

fn compute_body_blocks(
    entry_pc: usize,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    actions: &BTreeMap<usize, BlockAction>,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    if !cfg.blocks.contains_key(&entry_pc) {
        return visited;
    }
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back(entry_pc);
    while let Some(block_pc) = queue.pop_front() {
        if visited.len() > MAX_BODY_VISITS {
            break;
        }
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let last_byte = last_opcode_byte_with_insns(cfg, insns, block_pc);
        if last_byte == Some(0x56) {
            if let Some(action) = actions.get(&block_pc) {
                match action {
                    BlockAction::Call { ret_pc, .. } => {
                        if cfg.blocks.contains_key(ret_pc) && visited.insert(*ret_pc) {
                            queue.push_back(*ret_pc);
                        }
                    }
                    BlockAction::Tail { .. } => {}
                }
                continue;
            }
            for edge in &blk.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
            continue;
        }
        if matches!(last_byte, Some(0x00 | 0xf3 | 0xfd | 0xfe | 0xff)) {
            continue;
        }
        for edge in &blk.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    visited
}

fn last_opcode_byte_with_insns(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    block_pc: usize,
) -> Option<u8> {
    let blk = cfg.blocks.get(&block_pc)?;
    insns
        .get(blk.insn_end.checked_sub(1)?)
        .map(|i| i.opcode.byte)
}

fn looks_like_returning_subroutine(
    target_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    actions: &BTreeMap<usize, BlockAction>,
    selector_entry_pcs: &BTreeSet<usize>,
    continuations: &BTreeSet<usize>,
) -> bool {
    if target_pc == 0
        || selector_entry_pcs.contains(&target_pc)
        || continuations.contains(&target_pc)
        || !cfg.valid_jumpdests.contains(&target_pc)
        || !cfg.blocks.contains_key(&target_pc)
    {
        return false;
    }
    // A tail-call subroutine entry is entered only through unconditional static JUMPs; a merge
    // block reached by a conditional branch or fallthrough is intra-function control flow.
    let only_unconditional_entries = cfg.blocks.values().all(|blk| {
        blk.edges
            .iter()
            .all(|e| e.target_pc != target_pc || e.kind == EdgeKind::Jump)
    });
    if !only_unconditional_entries {
        return false;
    }
    let body = compute_body_blocks(target_pc, cfg, insns, actions);
    if body.is_empty() || body.iter().any(|pc| selector_entry_pcs.contains(pc)) {
        return false;
    }
    body.iter().any(|pc| {
        let Some(blk) = cfg.blocks.get(pc) else {
            return false;
        };
        let Some(last) = insn_slice(insns, blk).and_then(|s| s.last()) else {
            return false;
        };
        last.opcode.byte == 0x56 && blk.has_dynamic_jump && !actions.contains_key(pc)
    })
}

#[allow(clippy::too_many_arguments)]
fn discover_orphan_entries(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    actions: &BTreeMap<usize, BlockAction>,
    selector_entry_pcs: &BTreeSet<usize>,
    public_bodies: &mut BTreeMap<usize, BTreeSet<usize>>,
    internal_entries: &mut BTreeSet<usize>,
    internal_bodies: &mut BTreeMap<usize, BTreeSet<usize>>,
    headers: &[Header],
) {
    let mut covered: BTreeSet<usize> = BTreeSet::new();
    for body in public_bodies.values() {
        covered.extend(body.iter().copied());
    }
    for body in internal_bodies.values() {
        covered.extend(body.iter().copied());
    }
    let continuations: BTreeSet<usize> = headers.iter().map(|h| h.ret_pc).collect();
    let public_block_union: BTreeSet<usize> = public_bodies
        .values()
        .flat_map(|b| b.iter().copied())
        .collect();

    for block_pc in cfg.blocks.keys().copied().collect::<Vec<_>>() {
        if block_pc == 0
            || !cfg.valid_jumpdests.contains(&block_pc)
            || selector_entry_pcs.contains(&block_pc)
            || internal_entries.contains(&block_pc)
            || continuations.contains(&block_pc)
            || covered.contains(&block_pc)
        {
            continue;
        }
        let body = compute_body_blocks(block_pc, cfg, insns, actions);
        if body.is_empty() || body.iter().any(|pc| public_block_union.contains(pc)) {
            continue;
        }
        let has_return_jump = body.iter().any(|pc| {
            last_opcode_byte_with_insns(cfg, insns, *pc) == Some(0x56)
                && cfg.blocks.get(pc).is_some_and(|blk| blk.has_dynamic_jump)
                && !actions.contains_key(pc)
        });
        if !has_return_jump {
            continue;
        }
        // Skip bodies that are already part of another recovered body.
        if body.iter().any(|pc| covered.contains(pc)) {
            continue;
        }
        internal_entries.insert(block_pc);
        covered.extend(body.iter().copied());
        internal_bodies.insert(block_pc, body);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Marker {
    Ret,
    Other,
}

/// Estimate the number of user arguments passed at a call site by tracking the local operand
/// stack up to the callee `PUSH`. Both Solidity call conventions are supported: legacy pushes
/// arguments before the continuation (`PUSH arg... PUSH ret PUSH callee JUMP`) while via-IR/Yul
/// commonly pushes the continuation first (`PUSH ret PUSH arg... PUSH callee JUMP`). The return
/// address marker itself is never counted as a user argument.
fn estimate_in_args(b_insns: &[Instruction], ret_push_pc: usize, callee_push_idx: usize) -> usize {
    let mut stack: Vec<Marker> = Vec::new();
    for insn in b_insns.iter().take(callee_push_idx) {
        if insn.pc == ret_push_pc {
            stack.push(Marker::Ret);
            continue;
        }
        step_marker_stack(&mut stack, insn);
    }
    stack.iter().filter(|m| matches!(m, Marker::Other)).count()
}

fn step_marker_stack(stack: &mut Vec<Marker>, insn: &Instruction) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f..=0x7f => stack.push(Marker::Other),
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            if stack.len() > depth {
                let v = stack[stack.len() - 1 - depth].clone();
                stack.push(v);
            } else {
                stack.push(Marker::Other);
            }
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if stack.len() > depth {
                let top = stack.len() - 1;
                stack.swap(top, top - depth);
            }
        }
        0x50 => {
            stack.pop();
        }
        _ => {
            let inputs = insn.opcode.inputs as usize;
            for _ in 0..inputs {
                stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                stack.push(Marker::Other);
            }
        }
    }
    if stack.len() > 256 {
        let drop_n = stack.len() - 256;
        stack.drain(0..drop_n);
    }
}

#[allow(clippy::too_many_arguments)]
fn estimate_out_vals(
    entry_pc: usize,
    in_args: usize,
    body: &BTreeSet<usize>,
    actions: &BTreeMap<usize, BlockAction>,
    arities: &BTreeMap<usize, (usize, usize)>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> usize {
    let mut queue = VecDeque::new();
    let mut seen: BTreeSet<(usize, i64)> = BTreeSet::new();
    let mut return_heights: BTreeMap<i64, usize> = BTreeMap::new();
    queue.push_back((entry_pc, 1i64 + in_args as i64));
    let expansion_cap = body.len().saturating_mul(6).max(32);

    while let Some((block_pc, raw_height)) = queue.pop_front() {
        if seen.len() > expansion_cap || !body.contains(&block_pc) {
            continue;
        }
        let height = raw_height.max(0);
        if !seen.insert((block_pc, height)) {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(b_insns) = insn_slice(insns, blk) else {
            continue;
        };
        let Some(last) = b_insns.last() else {
            continue;
        };
        let action = actions.get(&block_pc).copied();

        if last.opcode.byte == 0x56 {
            match action {
                Some(BlockAction::Call { ret_pc, callee_pc }) => {
                    let mut h = height;
                    for insn in b_insns {
                        h = apply_height_delta(h, insn);
                    }
                    let (nested_in, nested_out) =
                        arities.get(&callee_pc).copied().unwrap_or((0, 0));
                    let next = h
                        .saturating_sub(1)
                        .saturating_sub(nested_in as i64)
                        .saturating_add(nested_out as i64)
                        .max(0);
                    queue.push_back((ret_pc, next));
                }
                Some(BlockAction::Tail { .. }) => {}
                None => {
                    if blk.has_dynamic_jump {
                        let mut h = height;
                        for insn in b_insns.iter().take(b_insns.len() - 1) {
                            h = apply_height_delta(h, insn);
                        }
                        let out = (h - 1).max(0);
                        *return_heights.entry(out).or_insert(0) += 1;
                    } else {
                        let mut h = height;
                        for insn in b_insns {
                            h = apply_height_delta(h, insn);
                        }
                        for edge in &blk.edges {
                            if body.contains(&edge.target_pc) {
                                queue.push_back((edge.target_pc, h));
                            }
                        }
                    }
                }
            }
            continue;
        }

        if matches!(last.opcode.byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) {
            continue;
        }

        let mut h = height;
        for insn in b_insns {
            h = apply_height_delta(h, insn);
        }
        for edge in &blk.edges {
            if body.contains(&edge.target_pc) {
                queue.push_back((edge.target_pc, h));
            }
        }
    }

    return_heights
        .into_iter()
        .max_by(|(v1, c1), (v2, c2)| c1.cmp(c2).then(v1.cmp(v2)))
        .map(|(v, _)| v.clamp(0, 16) as usize)
        .unwrap_or(0)
}

fn apply_height_delta(height: i64, insn: &Instruction) -> i64 {
    let byte = insn.opcode.byte;
    match byte {
        0x5f..=0x7f => height + 1,
        0x80..=0x8f => height + 1,
        0x90..=0x9f => height,
        0x50 => height - 1,
        _ => height - insn.opcode.inputs as i64 + insn.opcode.outputs as i64,
    }
}

fn mode_usize(values: &[usize]) -> usize {
    if values.is_empty() {
        return 0;
    }
    let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
    for &v in values {
        *counts.entry(v).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|(v1, c1), (v2, c2)| c1.cmp(c2).then(v2.cmp(v1)))
        .map(|(v, _)| v)
        .unwrap_or(0)
}

fn classify_role(
    _entry_pc: usize,
    body: &[usize],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    fan_in: usize,
    is_noreturn: bool,
    has_revert_tail: bool,
) -> HelperRole {
    let mut has_caller = false;
    let mut has_sload = false;
    let mut has_sstore = false;
    let mut has_arithmetic = false;
    let mut has_comparison = false;
    let mut has_calldata = false;
    let mut has_memory = false;
    let mut has_return = false;
    let mut has_keccak = false;
    let mut has_storage_write_like = false;
    let mut has_revert = false;
    let mut has_selector_extract = false;
    let mut eq_count = 0usize;
    let mut mstore_count = 0usize;

    for &block_pc in body {
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(b_insns) = insn_slice(insns, blk) else {
            continue;
        };
        if blk.ends_with_revert {
            has_revert = true;
        }
        if blk.ends_with_return {
            has_return = true;
        }
        for insn in b_insns {
            match insn.opcode.byte {
                0x33 => has_caller = true,
                0x54 => has_sload = true,
                0x55 => {
                    has_sstore = true;
                    has_storage_write_like = true;
                }
                0x01..=0x0b => has_arithmetic = true,
                0x14 => {
                    has_comparison = true;
                    eq_count += 1;
                }
                0x10..=0x13 | 0x15 => has_comparison = true,
                0x35..=0x37 => has_calldata = true,
                0x51..=0x53 | 0x5e => {
                    has_memory = true;
                    if matches!(insn.opcode.byte, 0x52 | 0x53 | 0x5e) {
                        mstore_count += 1;
                    }
                }
                0x20 => has_keccak = true,
                0xa0..=0xa4 => has_storage_write_like = true,
                0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa => has_storage_write_like = true,
                0x63 => {
                    // PUSH4 inside a helper is commonly a selector comparison.
                    eq_count += 1;
                }
                _ => {}
            }
        }
    }
    // Better selector extraction proxy: CALLDATALOAD + SHR (0x1c) or multiple selector compares.
    let has_selector_extract_sig = has_calldata && eq_count >= 2;
    if has_selector_extract_sig {
        has_selector_extract = true;
    }
    let has_revert_path = has_revert || has_revert_tail;

    if is_noreturn && has_revert && !has_return {
        return HelperRole::RevertHelper;
    }
    if has_caller && has_sload && has_comparison && has_revert_path {
        return HelperRole::OnlyOwnerModifier;
    }
    if has_sload && has_sstore && has_comparison && has_revert_path {
        return HelperRole::ReentrancyGuard;
    }
    if has_selector_extract && fan_in >= 2 {
        return HelperRole::SharedDispatcherHelper;
    }
    if has_calldata && has_memory && !has_sstore && !has_sload {
        return HelperRole::AbiDecoder;
    }
    if has_memory
        && (mstore_count >= 2 || has_keccak)
        && !has_sstore
        && !has_sload
        && !has_calldata
        && !has_caller
    {
        return HelperRole::AbiEncoder;
    }
    if has_arithmetic && has_comparison && has_revert_path && !has_sload && !has_sstore {
        return HelperRole::SafeMathOrCheckedArith;
    }
    if fan_in >= 2 && (has_storage_write_like || has_sstore || has_log_like(insns, body, cfg)) {
        return HelperRole::SharedLogic;
    }
    HelperRole::GenericInternal
}

fn has_log_like(insns: &[Instruction], body: &[usize], cfg: &ControlFlowGraph) -> bool {
    body.iter().any(|pc| {
        cfg.blocks.get(pc).is_some_and(|blk| {
            insns
                .get(blk.insn_start..blk.insn_end)
                .is_some_and(|s| s.iter().any(|i| i.opcode.is_log()))
        })
    })
}

/// Iterative Tarjan strongly-connected-component search over sorted node ids.
fn tarjan_scc(nodes: &[usize], adj: &BTreeMap<usize, BTreeSet<usize>>) -> Vec<Vec<usize>> {
    struct Frame {
        node: usize,
        nbrs: Vec<usize>,
        next: usize,
    }

    let mut index_counter = 0usize;
    let mut indices: BTreeMap<usize, usize> = BTreeMap::new();
    let mut lowlink: BTreeMap<usize, usize> = BTreeMap::new();
    let mut on_stack: BTreeSet<usize> = BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut components: Vec<Vec<usize>> = Vec::new();

    for &root in nodes {
        if indices.contains_key(&root) {
            continue;
        }
        indices.insert(root, index_counter);
        lowlink.insert(root, index_counter);
        index_counter += 1;
        stack.push(root);
        on_stack.insert(root);
        let root_nbrs: Vec<usize> = adj
            .get(&root)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        let mut frames: Vec<Frame> = vec![Frame {
            node: root,
            nbrs: root_nbrs,
            next: 0,
        }];

        while !frames.is_empty() {
            let action = {
                let frame = frames.last_mut().expect("non-empty frame stack");
                if frame.next < frame.nbrs.len() {
                    let w = frame.nbrs[frame.next];
                    frame.next += 1;
                    Some((frame.node, w))
                } else {
                    None
                }
            };

            if let Some((v, w)) = action {
                if let std::collections::btree_map::Entry::Vacant(vacant) = indices.entry(w) {
                    vacant.insert(index_counter);
                    lowlink.insert(w, index_counter);
                    index_counter += 1;
                    stack.push(w);
                    on_stack.insert(w);
                    let nbrs: Vec<usize> = adj
                        .get(&w)
                        .map(|s| s.iter().copied().collect())
                        .unwrap_or_default();
                    frames.push(Frame {
                        node: w,
                        nbrs,
                        next: 0,
                    });
                } else if on_stack.contains(&w) {
                    let idx_w = indices.get(&w).copied().unwrap_or(usize::MAX);
                    if let Some(lw) = lowlink.get_mut(&v)
                        && idx_w < *lw
                    {
                        *lw = idx_w;
                    }
                }
                continue;
            }

            let frame = frames.pop().expect("non-empty frame stack");
            let v = frame.node;
            if let Some(parent) = frames.last() {
                let parent_node = parent.node;
                let lv = lowlink.get(&v).copied().unwrap_or(usize::MAX);
                if let Some(lp) = lowlink.get_mut(&parent_node)
                    && lv < *lp
                {
                    *lp = lv;
                }
            }
            if lowlink.get(&v).copied() == indices.get(&v).copied() {
                let mut comp = Vec::new();
                while let Some(w) = stack.pop() {
                    on_stack.remove(&w);
                    comp.push(w);
                    if w == v {
                        break;
                    }
                }
                comp.sort_unstable();
                components.push(comp);
            }
        }
    }

    components.sort();
    components
}

// ---------------------------------------------------------------------------------------------
// Tiny two-pass test assembler
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum AsmVal {
    Imm(Vec<u8>),
    Label(String),
}

#[derive(Debug, Clone)]
enum AsmItem {
    Op(u8),
    Push(AsmVal),
    Label(String),
}

#[derive(Debug, Default)]
struct Assembler {
    items: Vec<AsmItem>,
}

struct BuiltProgram {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
}

impl Assembler {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.items.push(AsmItem::Op(byte));
    }

    fn label(&mut self, name: &str) {
        self.items.push(AsmItem::Label(name.to_string()));
    }

    fn push_u64(&mut self, value: u64) {
        let bytes = minimal_be_bytes(value);
        self.items.push(AsmItem::Push(AsmVal::Imm(bytes)));
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let bytes = bytes.to_vec();
        self.items.push(AsmItem::Push(AsmVal::Imm(bytes)));
    }

    fn push_label(&mut self, name: &str) {
        self.items
            .push(AsmItem::Push(AsmVal::Label(name.to_string())));
    }

    fn build(&self) -> BuiltProgram {
        let mut labels = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Op(_) => pc += 1,
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                    pc += 1; // JUMPDEST
                }
                AsmItem::Push(AsmVal::Imm(bytes)) => {
                    pc += 1 + bytes.len();
                }
                AsmItem::Push(AsmVal::Label(_)) => {
                    pc += 3; // fixed PUSH2 placeholder
                }
            }
        }

        let mut code = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                AsmItem::Op(byte) => code.push(*byte),
                AsmItem::Label(_) => code.push(0x5b),
                AsmItem::Push(AsmVal::Imm(bytes)) => {
                    let len = bytes.len().clamp(1, 32);
                    code.push(0x5f + len as u8);
                    code.extend_from_slice(bytes);
                }
                AsmItem::Push(AsmVal::Label(name)) => {
                    let target = labels.get(name).copied().unwrap_or(0);
                    code.push(0x61); // PUSH2
                    code.push(((target >> 8) & 0xff) as u8);
                    code.push((target & 0xff) as u8);
                }
            }
        }
        BuiltProgram { code, labels }
    }
}

fn minimal_be_bytes(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let bytes = value.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    bytes[first_nz..].to_vec()
}

fn emit_dispatcher(asm: &mut Assembler, entries: &[([u8; 4], &str)]) {
    // CALLDATALOAD(0) >> 0xe0 selector extraction.
    asm.op(0x5f); // PUSH0
    asm.op(0x35); // CALLDATALOAD
    asm.push_u64(0xe0);
    asm.op(0x1c); // SHR
    for (selector, body_label) in entries {
        asm.op(0x80); // DUP1
        asm.push_bytes(selector);
        asm.op(0x14); // EQ
        asm.push_label(body_label);
        asm.op(0x57); // JUMPI
    }
    // Inline fallback revert block (no static tail jump -> no spurious revert helper).
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
}

fn emit_internal_call(asm: &mut Assembler, ret_label: &str, args: usize, callee_label: &str) {
    asm.push_label(ret_label);
    for _ in 0..args {
        // 0xfeed is larger than every synthetic test program, so it is never a valid JUMPDEST.
        asm.push_u64(0xfeed);
    }
    asm.push_label(callee_label);
    asm.op(0x56); // JUMP
}

fn emit_simple_return_epilogue(asm: &mut Assembler, in_args: usize, out_vals: usize) {
    for _ in 0..in_args {
        asm.op(0x50); // POP incoming argument
    }
    for _ in 0..out_vals {
        asm.push_u64(0x42);
    }
    if out_vals > 0 {
        asm.op(0x8f + out_vals as u8); // SWAP<out_vals>: bring return PC to top
    }
}

fn selector(hex_str: &str) -> [u8; 4] {
    let bytes = evm_re::decode_hex_bytecode(hex_str).expect("valid 4-byte selector hex");
    let mut out = [0u8; 4];
    out.copy_from_slice(&bytes);
    out
}

fn fn_by_entry(graph: &InternalCallGraph, entry_pc: usize) -> &InternalFunction {
    graph
        .internal_functions
        .iter()
        .find(|f| f.entry_pc == entry_pc)
        .expect("recovered internal function at entry pc")
}

fn has_edge(graph: &InternalCallGraph, from: &GraphNode, to: usize) -> bool {
    graph
        .edges
        .iter()
        .any(|e| &e.from == from && e.to == GraphNode::InternalFn(to))
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn erc20_shared_transfer_fan_in_and_return_matching() {
    let mut asm = Assembler::new();
    emit_dispatcher(
        &mut asm,
        &[
            (selector("0xa9059cbb"), "transfer"),
            (selector("0x23b872dd"), "transferFrom"),
        ],
    );

    asm.label("transfer");
    emit_internal_call(&mut asm, "transfer_ret", 3, "_transfer");
    asm.label("transfer_ret");
    asm.op(0x50); // POP returned bool
    asm.op(0x00); // STOP

    asm.label("transferFrom");
    emit_internal_call(&mut asm, "transfer_from_ret", 3, "_transfer");
    asm.label("transfer_from_ret");
    asm.op(0x50);
    asm.op(0x00);

    asm.label("_transfer");
    for _ in 0..3 {
        asm.op(0x50); // POP incoming from/to/amount
    }
    // Net-zero shared storage logic so role classification sees SLOAD/SSTORE.
    asm.push_u64(0x00);
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
    asm.push_u64(0x00);
    asm.push_u64(0x01);
    asm.op(0x55); // SSTORE
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1 (return PC to top)
    asm.op(0x56); // JUMP return

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let transfer_pc = built.labels["_transfer"];

    assert_eq!(graph.public_selectors.len(), 2);
    assert!(
        graph
            .public_selectors
            .iter()
            .any(|p| p.selector == "0xa9059cbb")
    );
    assert!(
        graph
            .public_selectors
            .iter()
            .any(|p| p.selector == "0x23b872dd")
    );

    let func = fn_by_entry(&graph, transfer_pc);
    assert_eq!(func.in_args, 3);
    assert_eq!(func.out_vals, 1);
    assert_eq!(func.role, HelperRole::SharedLogic);
    assert_eq!(func.return_pcs.len(), 1);
    assert_eq!(func.fan_in, 2);
    assert_eq!(func.direct_call_count, 2);
    assert_eq!(func.call_depth, Some(1));
    assert!(!func.dead);
    assert!(!func.private_block_pcs.is_empty());

    assert_eq!(graph.call_sites.len(), 2);
    let ret_a = built.labels["transfer_ret"];
    let ret_b = built.labels["transfer_from_ret"];
    assert_ne!(ret_a, ret_b);
    let mut ret_pcs: Vec<usize> = graph.call_sites.iter().map(|c| c.ret_pc).collect();
    ret_pcs.sort_unstable();
    let mut expected_rets = vec![ret_a, ret_b];
    expected_rets.sort_unstable();
    assert_eq!(ret_pcs, expected_rets);
    for site in &graph.call_sites {
        assert_eq!(site.callee_pc, transfer_pc);
        assert_eq!(site.in_args, 3);
        assert_eq!(site.matched_return_pcs, func.return_pcs);
    }

    let shared = graph
        .shared_helpers
        .iter()
        .find(|h| h.entry_pc == transfer_pc)
        .expect("shared _transfer helper report");
    assert_eq!(shared.fan_in, 2);
    assert_eq!(shared.incoming_site_count, 2);
    assert!(has_edge(
        &graph,
        &GraphNode::PublicSelector("0xa9059cbb".to_string()),
        transfer_pc
    ));
    assert!(has_edge(
        &graph,
        &GraphNode::PublicSelector("0x23b872dd".to_string()),
        transfer_pc
    ));
}

#[test]
fn multi_level_call_chain_depth_and_arity() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x11111111"), "foo")]);

    asm.label("foo");
    emit_internal_call(&mut asm, "foo_check_ret", 0, "_checkOwner");
    asm.label("foo_check_ret");
    emit_internal_call(&mut asm, "foo_mint_ret", 1, "_mint");
    asm.label("foo_mint_ret");
    asm.op(0x00); // STOP

    asm.label("_checkOwner");
    asm.op(0x33); // CALLER
    asm.push_u64(0x00);
    asm.op(0x54); // SLOAD owner
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("owner_fail");
    asm.op(0x57); // JUMPI
    asm.op(0x56); // dynamic return (authorized)
    asm.label("owner_fail");
    asm.push_label("_revertUnauthorized");
    asm.op(0x56); // tail jump revert helper

    asm.label("_revertUnauthorized");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd); // REVERT

    asm.label("_mint");
    asm.op(0x50); // POP arg
    emit_internal_call(&mut asm, "ret_update", 2, "_update");
    asm.label("ret_update");
    asm.op(0x56); // dynamic return

    asm.label("_update");
    asm.op(0x50); // POP arg1
    asm.op(0x50); // POP arg2
    asm.push_u64(0x00);
    asm.push_u64(0x01);
    asm.op(0x55); // SSTORE
    asm.op(0x56); // dynamic return

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let check_pc = built.labels["_checkOwner"];
    let revert_pc = built.labels["_revertUnauthorized"];
    let mint_pc = built.labels["_mint"];
    let update_pc = built.labels["_update"];
    let foo_pc = built.labels["foo"];

    assert_eq!(graph.internal_functions.len(), 4);
    assert_eq!(fn_by_entry(&graph, check_pc).call_depth, Some(1));
    assert_eq!(fn_by_entry(&graph, revert_pc).call_depth, Some(2));
    assert_eq!(fn_by_entry(&graph, mint_pc).call_depth, Some(1));
    assert_eq!(fn_by_entry(&graph, update_pc).call_depth, Some(2));
    assert_eq!(graph.max_call_depth, 2);

    let check_fn = fn_by_entry(&graph, check_pc);
    assert_eq!(check_fn.in_args, 0);
    assert_eq!(check_fn.out_vals, 0);
    assert_eq!(check_fn.role, HelperRole::OnlyOwnerModifier);
    assert_eq!(check_fn.direct_call_count, 1);
    assert_eq!(check_fn.tail_call_count, 0);
    let owner_to_revert = graph
        .edges
        .iter()
        .find(|e| {
            e.from == GraphNode::InternalFn(check_pc) && e.to == GraphNode::InternalFn(revert_pc)
        })
        .expect("_checkOwner tail edge to revert helper");
    assert_eq!(owner_to_revert.direct_call_count, 0);
    assert_eq!(owner_to_revert.tail_call_count, 1);

    let revert_fn = fn_by_entry(&graph, revert_pc);
    assert_eq!(revert_fn.role, HelperRole::RevertHelper);
    assert!(revert_fn.is_noreturn);
    assert!(revert_fn.return_pcs.is_empty());

    let mint_fn = fn_by_entry(&graph, mint_pc);
    assert_eq!(mint_fn.in_args, 1);
    assert_eq!(mint_fn.out_vals, 0);
    assert_eq!(mint_fn.role, HelperRole::GenericInternal);

    let update_fn = fn_by_entry(&graph, update_pc);
    assert_eq!(update_fn.in_args, 2);
    assert_eq!(update_fn.out_vals, 0);

    assert_eq!(graph.call_sites.len(), 3);
    assert_eq!(graph.tail_calls.len(), 1);
    let tail = &graph.tail_calls[0];
    assert_eq!(tail.caller_block_pc, built.labels["owner_fail"]);
    assert_eq!(tail.target_pc, revert_pc);
    assert_eq!(tail.kind, TailCallKind::RevertHelper);
    assert!(tail.noreturn);

    let foo_node = GraphNode::PublicSelector("0x11111111".to_string());
    assert!(has_edge(&graph, &foo_node, check_pc));
    assert!(has_edge(&graph, &foo_node, mint_pc));
    assert!(has_edge(
        &graph,
        &GraphNode::InternalFn(check_pc),
        revert_pc
    ));
    assert!(has_edge(&graph, &GraphNode::InternalFn(mint_pc), update_pc));

    // Every true call target is distinct from the public selector entry.
    assert_ne!(foo_pc, check_pc);
}

#[test]
fn only_owner_modifier_role_classification() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xaaaa0001"), "guarded")]);
    asm.label("guarded");
    emit_internal_call(&mut asm, "guarded_ret", 0, "onlyOwner");
    asm.label("guarded_ret");
    asm.op(0x00);
    asm.label("onlyOwner");
    asm.op(0x33); // CALLER
    asm.push_u64(0x00);
    asm.op(0x54); // SLOAD
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("unauthorized");
    asm.op(0x57);
    asm.op(0x56); // return
    asm.label("unauthorized");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let f = fn_by_entry(&graph, built.labels["onlyOwner"]);
    assert_eq!(f.role, HelperRole::OnlyOwnerModifier);
    assert_eq!(f.in_args, 0);
    assert_eq!(f.out_vals, 0);
}

#[test]
fn ordinary_diamond_not_misclassified_as_internal_calls() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x22222222"), "diamond")]);
    asm.label("diamond");
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x15); // ISZERO
    asm.push_label("then_branch");
    asm.op(0x57); // JUMPI
    asm.push_label("merge");
    asm.op(0x56); // ordinary jump
    asm.label("then_branch");
    asm.push_u64(0x01);
    asm.op(0x50);
    asm.push_label("merge");
    asm.op(0x56);
    asm.label("merge");
    asm.op(0x00); // STOP

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    assert_eq!(graph.public_selectors.len(), 1);
    assert!(graph.call_sites.is_empty());
    assert!(graph.tail_calls.is_empty());
    assert!(graph.internal_functions.is_empty());
    assert!(graph.edges.is_empty());
}

#[test]
fn direct_recursion_detected_via_tarjan_scc() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x33333333"), "start")]);
    asm.label("start");
    emit_internal_call(&mut asm, "start_ret", 0, "rec_self");
    asm.label("start_ret");
    asm.op(0x00);
    asm.label("rec_self");
    asm.op(0x36); // CALLDATASIZE
    asm.push_label("base_case");
    asm.op(0x57); // JUMPI
    asm.push_label("after_rec");
    asm.push_label("rec_self");
    asm.op(0x56); // recursive JUMP
    asm.label("after_rec");
    asm.op(0x56); // dynamic return
    asm.label("base_case");
    asm.op(0x56); // dynamic return

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let rec_pc = built.labels["rec_self"];
    assert!(graph.direct_recursion.contains(&rec_pc));
    assert_eq!(fn_by_entry(&graph, rec_pc).call_depth, Some(1));
    assert_eq!(fn_by_entry(&graph, rec_pc).fan_in, 2); // public start + self recursion
    let cyclic: Vec<&StronglyConnectedComponent> = graph
        .sccs
        .iter()
        .filter(|s| s.kind == RecursionKind::DirectRecursion)
        .collect();
    assert_eq!(cyclic.len(), 1);
    assert_eq!(cyclic[0].members, vec![rec_pc]);
    assert!(!graph.call_sites.is_empty());
}

#[test]
fn mutual_recursion_detected_via_tarjan_scc() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x44444444"), "entry")]);
    asm.label("entry");
    emit_internal_call(&mut asm, "entry_ret", 0, "a");
    asm.label("entry_ret");
    asm.op(0x00);

    asm.label("a");
    emit_internal_call(&mut asm, "a_after_b", 0, "b");
    asm.label("a_after_b");
    asm.op(0x56); // return

    asm.label("b");
    emit_internal_call(&mut asm, "b_after_a", 0, "a");
    asm.label("b_after_a");
    asm.op(0x56); // return

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let a_pc = built.labels["a"];
    let b_pc = built.labels["b"];
    assert_eq!(graph.mutual_recursion.len(), 1);
    assert_eq!(graph.mutual_recursion[0], {
        let mut v = vec![a_pc, b_pc];
        v.sort_unstable();
        v
    });
    let cyclic: Vec<&StronglyConnectedComponent> = graph
        .sccs
        .iter()
        .filter(|s| s.kind == RecursionKind::MutualRecursion)
        .collect();
    assert_eq!(cyclic.len(), 1);
    assert_eq!(fn_by_entry(&graph, a_pc).call_depth, Some(1));
    assert_eq!(fn_by_entry(&graph, b_pc).call_depth, Some(1));
    assert!(has_edge(&graph, &GraphNode::InternalFn(a_pc), b_pc));
    assert!(has_edge(&graph, &GraphNode::InternalFn(b_pc), a_pc));
}

#[test]
fn noreturn_revert_helper_tail_jumps() {
    let mut asm = Assembler::new();
    emit_dispatcher(
        &mut asm,
        &[
            (selector("0x55550001"), "check_one"),
            (selector("0x55550002"), "check_two"),
        ],
    );
    asm.label("check_one");
    asm.op(0x36);
    asm.push_label("fail_one");
    asm.op(0x57); // JUMPI
    asm.op(0x00);
    asm.label("fail_one");
    asm.push_label("shared_revert");
    asm.op(0x56); // PUSH <revert_pc>; JUMP (no continuation)

    asm.label("check_two");
    asm.op(0x36);
    asm.push_label("fail_two");
    asm.op(0x57);
    asm.op(0x00);
    asm.label("fail_two");
    asm.push_label("shared_revert");
    asm.op(0x56);

    asm.label("shared_revert");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let revert_pc = built.labels["shared_revert"];

    assert!(graph.call_sites.is_empty());
    assert_eq!(graph.tail_calls.len(), 2);
    assert!(
        graph
            .tail_calls
            .iter()
            .all(|t| t.kind == TailCallKind::RevertHelper
                && t.noreturn
                && t.target_pc == revert_pc)
    );
    let f = fn_by_entry(&graph, revert_pc);
    assert_eq!(f.role, HelperRole::RevertHelper);
    assert!(f.is_noreturn);
    assert_eq!(f.fan_in, 2);
    assert_eq!(f.tail_call_count, 2);
    assert_eq!(f.direct_call_count, 0);
    assert!(has_edge(
        &graph,
        &GraphNode::PublicSelector("0x55550001".to_string()),
        revert_pc
    ));
    assert!(has_edge(
        &graph,
        &GraphNode::PublicSelector("0x55550002".to_string()),
        revert_pc
    ));
}

#[test]
fn reentrancy_guard_role_classification() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x66660001"), "enter")]);
    asm.label("enter");
    emit_internal_call(&mut asm, "enter_ret", 0, "nonReentrant");
    asm.label("enter_ret");
    asm.op(0x00);
    asm.label("nonReentrant");
    asm.push_u64(0x00);
    asm.op(0x54); // SLOAD lock
    asm.push_u64(0x02);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("reentrant_fail");
    asm.op(0x57);
    asm.push_u64(0x02);
    asm.push_u64(0x00);
    asm.op(0x55); // SSTORE lock
    asm.op(0x56); // return
    asm.label("reentrant_fail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let f = fn_by_entry(&graph, built.labels["nonReentrant"]);
    assert_eq!(f.role, HelperRole::ReentrancyGuard);
}

#[test]
fn checked_arith_abi_decoder_and_abi_encoder_roles() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x77770001"), "main")]);
    asm.label("main");
    emit_internal_call(&mut asm, "ret_arith", 2, "checkedAdd");
    asm.label("ret_arith");
    asm.op(0x50);
    emit_internal_call(&mut asm, "ret_decode", 0, "decodeUint");
    asm.label("ret_decode");
    asm.op(0x50);
    emit_internal_call(&mut asm, "ret_encode", 1, "encodeUint");
    asm.label("ret_encode");
    asm.op(0x50);
    asm.op(0x00);

    // checkedAdd(uint,uint) -> uint: ADD then overflow guard (LT) + revert.
    asm.label("checkedAdd");
    asm.op(0x50); // pop a
    asm.op(0x50); // pop b
    asm.push_u64(0x01);
    asm.push_u64(0x02);
    asm.op(0x01); // ADD
    asm.op(0x10); // LT (comparison)
    asm.push_label("arith_fail");
    asm.op(0x57);
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1
    asm.op(0x56);
    asm.label("arith_fail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    // decodeUint() -> uint: CALLDATALOAD + memory store.
    asm.label("decodeUint");
    asm.push_u64(0x04);
    asm.op(0x35); // CALLDATALOAD
    asm.push_u64(0x00);
    asm.op(0x52); // MSTORE
    asm.push_u64(0x42);
    asm.op(0x90);
    asm.op(0x56);

    // encodeUint(uint) -> uint: MSTORE + RETURN path.
    asm.label("encodeUint");
    asm.op(0x50);
    asm.push_u64(0x42);
    asm.push_u64(0x00);
    asm.op(0x52); // MSTORE
    asm.push_u64(0x42);
    asm.op(0x90);
    asm.op(0x56);
    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);

    assert_eq!(
        fn_by_entry(&graph, built.labels["checkedAdd"]).role,
        HelperRole::SafeMathOrCheckedArith
    );
    assert_eq!(
        fn_by_entry(&graph, built.labels["decodeUint"]).role,
        HelperRole::AbiDecoder
    );
    // encodeUint does not itself end in RETURN (caller-facing), so it stays generic unless it has
    // a RETURN terminal. Add a separate encoder helper with an explicit RETURN terminal below.
    assert_eq!(
        fn_by_entry(&graph, built.labels["encodeUint"]).role,
        HelperRole::GenericInternal
    );

    // Explicit ABI encoder helper: multiple memory stores then internal return JUMP.
    let mut asm2 = Assembler::new();
    emit_dispatcher(&mut asm2, &[(selector("0x77770002"), "main2")]);
    asm2.label("main2");
    emit_internal_call(&mut asm2, "ret_enc2", 1, "encodeWord");
    asm2.label("ret_enc2");
    asm2.op(0x50);
    asm2.op(0x00);
    asm2.label("encodeWord");
    asm2.op(0x50); // POP arg
    asm2.push_u64(0x42);
    asm2.push_u64(0x00);
    asm2.op(0x52); // MSTORE
    asm2.push_u64(0x43);
    asm2.push_u64(0x20);
    asm2.op(0x52); // MSTORE
    asm2.push_u64(0x42);
    asm2.op(0x90);
    asm2.op(0x56); // internal return
    let built2 = asm2.build();
    let graph2 = analyze_internal_call_graph(&built2.code);
    assert_eq!(
        fn_by_entry(&graph2, built2.labels["encodeWord"]).role,
        HelperRole::AbiEncoder
    );
}

#[test]
fn dead_helper_detection_keeps_live_helper() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x88880001"), "live_public")]);
    asm.label("live_public");
    emit_internal_call(&mut asm, "live_ret", 0, "live_helper");
    asm.label("live_ret");
    asm.op(0x00);

    asm.label("live_helper");
    asm.push_u64(0x42);
    asm.op(0x50);
    asm.op(0x56); // dynamic return

    // Unreachable dead chain: dead_caller -> dead_helper (not referenced by any selector).
    asm.label("dead_caller");
    emit_internal_call(&mut asm, "dead_ret", 0, "dead_helper");
    asm.label("dead_ret");
    asm.op(0x00);
    asm.label("dead_helper");
    asm.push_u64(0x7a);
    asm.op(0x50);
    asm.op(0x56);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let live_pc = built.labels["live_helper"];
    let dead_pc = built.labels["dead_helper"];
    assert!(!fn_by_entry(&graph, live_pc).dead);
    assert!(fn_by_entry(&graph, dead_pc).dead);
    assert!(graph.dead_helpers.contains(&dead_pc));
    assert!(!graph.dead_helpers.contains(&live_pc));
    assert_eq!(fn_by_entry(&graph, live_pc).call_depth, Some(1));
    assert_eq!(fn_by_entry(&graph, dead_pc).call_depth, None);
}

#[test]
fn orphan_dead_helper_without_any_caller_is_recovered() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0x99990001"), "live_public")]);
    asm.label("live_public");
    emit_internal_call(&mut asm, "live_ret", 0, "live_helper");
    asm.label("live_ret");
    asm.op(0x00);
    asm.label("live_helper");
    asm.op(0x56);

    // Standalone unreferenced subroutine: JUMPDEST prologue and dynamic return JUMP.
    asm.label("orphan_dead");
    asm.push_u64(0x01);
    asm.op(0x50);
    asm.op(0x56);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let orphan_pc = built.labels["orphan_dead"];
    let f = fn_by_entry(&graph, orphan_pc);
    assert!(f.dead);
    assert_eq!(f.fan_in, 0);
    assert!(graph.dead_helpers.contains(&orphan_pc));
}

#[test]
fn dot_and_json_export_are_deterministic() {
    let mut asm = Assembler::new();
    emit_dispatcher(
        &mut asm,
        &[
            (selector("0xa9059cbb"), "transfer"),
            (selector("0x23b872dd"), "transferFrom"),
        ],
    );
    asm.label("transfer");
    emit_internal_call(&mut asm, "t_ret", 2, "shared");
    asm.label("t_ret");
    asm.op(0x00);
    asm.label("transferFrom");
    emit_internal_call(&mut asm, "tf_ret", 2, "shared");
    asm.label("tf_ret");
    asm.op(0x00);
    asm.label("shared");
    emit_simple_return_epilogue(&mut asm, 2, 0);
    asm.push_u64(0x00);
    asm.push_u64(0x01);
    asm.op(0x55); // SSTORE
    asm.op(0x56);

    let built = asm.build();
    let g1 = analyze_internal_call_graph(&built.code);
    let g2 = analyze_internal_call_graph(&built.code);
    let dot1 = g1.to_dot();
    let dot2 = g2.to_dot();
    let json1 = g1.to_json();
    let json2 = g2.to_json();

    assert_eq!(dot1, dot2);
    assert_eq!(json1, json2);
    assert!(dot1.starts_with("digraph evm_callgraph {\n"));
    assert!(dot1.contains("PublicSelector(0xa9059cbb)"));
    assert!(dot1.contains("InternalFn(0x"));
    assert!(dot1.contains("->"));

    let parsed: serde_json::Value = serde_json::from_str(&json1).expect("valid JSON export");
    assert!(parsed.get("public_selectors").is_some());
    assert!(parsed.get("internal_functions").is_some());
    assert!(parsed.get("edges").is_some());
    assert!(parsed.get("shared_helpers").is_some());
    // Node ordering in DOT is sorted by kind then id.
    let pos_selector = dot1.find("pub_a9059cbb").expect("selector node id");
    let pos_other = dot1.find("pub_23b872dd").expect("second selector node id");
    assert!(pos_other < pos_selector);
}

#[test]
fn empty_and_truncated_bytecode_are_safe() {
    let empty = analyze_internal_call_graph(&[]);
    assert_eq!(empty.stats.raw_len, 0);
    assert!(empty.internal_functions.is_empty());
    assert!(empty.call_sites.is_empty());
    assert!(empty.edges.is_empty());
    assert!(empty.to_dot().starts_with("digraph evm_callgraph"));
    let parsed: serde_json::Value =
        serde_json::from_str(&empty.to_json()).expect("empty JSON valid");
    assert_eq!(parsed["stats"]["raw_len"], 0);

    // Truncated PUSH32 and an unresolvable JUMP should not panic.
    let truncated = analyze_internal_call_graph(&[0x7f, 0xde, 0xad]);
    assert_eq!(truncated.stats.raw_len, 3);
    assert!(truncated.internal_functions.is_empty());

    // Malformed control flow: jump to invalid target / non-JUMPDEST.
    let malformed = analyze_internal_call_graph(&[0x60, 0x02, 0x56, 0x00]);
    assert!(malformed.internal_functions.is_empty());
}

#[test]
fn adversarial_24k_high_fan_in_is_bounded() {
    let mut asm = Assembler::new();
    let mut dispatcher_entries: Vec<([u8; 4], String)> = Vec::new();
    let selector_count = 128usize;
    for i in 0..selector_count {
        let mut sel = [0u8; 4];
        sel[0] = 0xab;
        sel[1] = (i >> 8) as u8;
        sel[2] = (i & 0xff) as u8;
        sel[3] = 0x42;
        dispatcher_entries.push((sel, format!("pub_{i}")));
    }
    let entry_refs: Vec<([u8; 4], &str)> = dispatcher_entries
        .iter()
        .map(|(sel, name)| (*sel, name.as_str()))
        .collect();
    emit_dispatcher(&mut asm, &entry_refs);

    for i in 0..selector_count {
        let body = format!("pub_{i}");
        let ret = format!("pub_ret_{i}");
        asm.label(&body);
        emit_internal_call(&mut asm, &ret, 1, "hot_helper");
        asm.label(&ret);
        asm.op(0x50); // POP result
        asm.op(0x00);
    }

    asm.label("hot_helper");
    emit_simple_return_epilogue(&mut asm, 1, 0);
    asm.push_u64(0x00);
    asm.push_u64(0x01);
    asm.op(0x55); // SSTORE
    asm.op(0x56);

    // Pad with unreachable revert blocks until the program reaches at least 24 KiB. Each block is
    // JUMPDEST (1) + PUSH1 0 (2) + PUSH1 0 (2) + REVERT (1) = 6 bytes.
    let baseline_len = asm.build().code.len();
    let pad_block_len = 6usize;
    let needed = (24usize * 1024).saturating_sub(baseline_len);
    let pad_count = needed.div_ceil(pad_block_len) + 1;
    for pad_idx in 0..pad_count {
        let label = format!("pad_{pad_idx}");
        asm.label(&label);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.op(0xfd); // REVERT
    }

    let built = asm.build();
    assert!(built.code.len() >= 24 * 1024);
    let graph = analyze_internal_call_graph(&built.code);
    let helper_pc = built.labels["hot_helper"];
    let helper = fn_by_entry(&graph, helper_pc);
    assert_eq!(helper.fan_in, selector_count);
    assert_eq!(helper.direct_call_count, selector_count);
    assert_eq!(helper.call_depth, Some(1));
    assert!(helper.role == HelperRole::SharedLogic);
    assert_eq!(graph.public_selectors.len(), selector_count);
    assert_eq!(
        graph
            .shared_helpers
            .iter()
            .find(|h| h.entry_pc == helper_pc)
            .map(|h| h.fan_in),
        Some(selector_count)
    );
    // Deterministic and bounded exports on the stress input.
    assert_eq!(
        graph.to_dot(),
        analyze_internal_call_graph(&built.code).to_dot()
    );
    assert!(!graph.to_json().is_empty());
}

#[test]
fn self_recursion_scc_detects_singleton_self_loop() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000001"), "self_entry")]);
    asm.label("self_entry");
    emit_internal_call(&mut asm, "self_entry_ret", 0, "self_rec");
    asm.label("self_entry_ret");
    asm.op(0x00);

    asm.label("self_rec");
    asm.op(0x36); // CALLDATASIZE
    asm.push_label("self_base");
    asm.op(0x57); // JUMPI
    asm.push_label("self_after");
    asm.push_label("self_rec");
    asm.op(0x56); // recursive call back to self
    asm.label("self_after");
    asm.op(0x56); // dynamic return
    asm.label("self_base");
    asm.op(0x56); // dynamic return

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let rec_pc = built.labels["self_rec"];

    // f -> f is a size-1 SCC with a self-loop, not an acyclic singleton.
    assert!(has_edge(&graph, &GraphNode::InternalFn(rec_pc), rec_pc));
    let scc = graph
        .sccs
        .iter()
        .find(|s| s.members == vec![rec_pc])
        .expect("self-recursive SCC");
    assert_eq!(scc.kind, RecursionKind::DirectRecursion);
    assert_eq!(graph.direct_recursion, vec![rec_pc]);
    assert!(graph.mutual_recursion.is_empty());
    assert_eq!(fn_by_entry(&graph, rec_pc).fan_in, 2);
    assert_eq!(fn_by_entry(&graph, rec_pc).call_depth, Some(1));
}

#[test]
fn via_ir_ret_pc_before_args_recovers_user_arity() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000002"), "via_main")]);
    asm.label("via_main");
    // via-IR/Yul convention: PUSH ret_pc, then push arg1, arg2, then callee.
    emit_internal_call(&mut asm, "via_ret", 2, "via_callee");
    asm.label("via_ret");
    asm.op(0x50); // POP returned value
    asm.op(0x00);

    asm.label("via_callee");
    asm.op(0x50); // POP arg2
    asm.op(0x50); // POP arg1
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1 (return PC to top)
    asm.op(0x56);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let callee_pc = built.labels["via_callee"];
    let ret_pc = built.labels["via_ret"];

    assert_eq!(graph.call_sites.len(), 1);
    let site = &graph.call_sites[0];
    assert_eq!(site.ret_pc, ret_pc);
    assert_eq!(site.callee_pc, callee_pc);
    // The return address itself must never be counted as an argument.
    assert_eq!(site.in_args, 2);

    let func = fn_by_entry(&graph, callee_pc);
    assert_eq!(func.in_args, 2);
    assert_eq!(func.out_vals, 1);
    assert_eq!(func.return_pcs.len(), 1);
    assert_eq!(site.matched_return_pcs, func.return_pcs);
}

#[test]
fn legacy_args_before_ret_pc_recovers_user_arity() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000003"), "legacy_main")]);
    asm.label("legacy_main");
    // Legacy Solidity convention: push arguments first, then the continuation, then callee.
    asm.push_u64(0xfeed);
    asm.push_u64(0xfeed);
    asm.push_label("legacy_ret");
    asm.push_label("legacy_callee");
    asm.op(0x56);
    asm.label("legacy_ret");
    asm.op(0x50); // POP returned value
    asm.op(0x00);

    asm.label("legacy_callee");
    // Entry stack: [arg1, arg2, ret] (ret on top).
    asm.op(0x90); // SWAP1 -> [arg1, ret, arg2]
    asm.op(0x50); // POP arg2
    asm.op(0x90); // SWAP1 -> [ret, arg1]
    asm.op(0x50); // POP arg1
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1 -> [out, ret]
    asm.op(0x56);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let callee_pc = built.labels["legacy_callee"];
    let ret_pc = built.labels["legacy_ret"];

    assert_eq!(graph.call_sites.len(), 1);
    let site = &graph.call_sites[0];
    assert_eq!(site.ret_pc, ret_pc);
    assert_eq!(site.callee_pc, callee_pc);
    assert_eq!(site.in_args, 2);

    let func = fn_by_entry(&graph, callee_pc);
    assert_eq!(func.in_args, 2);
    assert_eq!(func.out_vals, 1);
    assert_eq!(site.matched_return_pcs, func.return_pcs);
}

#[test]
fn push_int_coinciding_with_jumpdest_is_not_a_false_return_pc() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000004"), "decoy_main")]);
    asm.label("decoy_main");
    // First PUSH is an integer argument whose value happens to be a valid JUMPDEST offset.
    asm.push_label("decoy_dest");
    asm.push_label("decoy_true_ret");
    asm.push_label("decoy_callee");
    asm.op(0x56);

    asm.label("decoy_true_ret");
    asm.op(0x50); // POP returned value
    asm.op(0x00);

    asm.label("decoy_callee");
    // Two return paths: one resolves through RC-CFA to decoy_true_ret, the other is an
    // intentionally unresolved dynamic JUMP (empty stack underflow).
    asm.op(0x36); // CALLDATASIZE
    asm.push_label("decoy_resolved_path");
    asm.op(0x57); // JUMPI
    asm.op(0x5f);
    asm.op(0x50);
    asm.op(0x50);
    asm.op(0x50); // pop both incoming values
    asm.op(0x56); // unresolved dynamic return jump
    asm.label("decoy_resolved_path");
    asm.op(0x90); // SWAP1 -> [ret, arg]
    asm.op(0x50); // POP arg
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1 -> [out, ret]
    asm.op(0x56); // resolved return to decoy_true_ret

    asm.label("decoy_dest");
    asm.op(0x00); // unreachable JUMPDEST that merely shares the argument's numeric value

    let built = asm.build();
    let decoy_pc = built.labels["decoy_dest"];
    assert!(decoy_pc > 0);
    let graph = analyze_internal_call_graph(&built.code);
    let true_ret = built.labels["decoy_true_ret"];
    let callee_pc = built.labels["decoy_callee"];

    assert_eq!(graph.call_sites.len(), 1);
    let site = &graph.call_sites[0];
    assert_ne!(site.ret_pc, decoy_pc);
    assert_eq!(site.ret_pc, true_ret);
    assert_eq!(site.callee_pc, callee_pc);
    assert_eq!(site.in_args, 1);
    assert_eq!(fn_by_entry(&graph, callee_pc).in_args, 1);
    assert_eq!(fn_by_entry(&graph, callee_pc).out_vals, 1);
    assert!(graph.tail_calls.is_empty());
}

#[test]
fn tail_call_forwarder_shares_callers_continuation() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000005"), "tail_main")]);
    asm.label("tail_main");
    emit_internal_call(&mut asm, "tail_main_ret", 2, "tail_forwarder");
    asm.label("tail_main_ret");
    asm.op(0x50);
    asm.op(0x00);

    asm.label("tail_forwarder");
    asm.push_label("tail_target");
    asm.op(0x56); // tail call: no new return address pushed

    asm.label("tail_target");
    asm.op(0x50); // POP arg2
    asm.op(0x50); // POP arg1
    asm.push_u64(0x42);
    asm.op(0x90); // SWAP1: return PC to top (belongs to tail_main's caller)
    asm.op(0x56);

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let forwarder_pc = built.labels["tail_forwarder"];
    let target_pc = built.labels["tail_target"];
    let main_ret = built.labels["tail_main_ret"];
    let main_node = GraphNode::PublicSelector("0xca000005".to_string());

    assert_eq!(graph.internal_functions.len(), 2);
    assert!(has_edge(&graph, &main_node, forwarder_pc));
    let tail_edge = graph
        .edges
        .iter()
        .find(|e| {
            e.from == GraphNode::InternalFn(forwarder_pc)
                && e.to == GraphNode::InternalFn(target_pc)
        })
        .expect("tail-call edge A -> B");
    assert_eq!(tail_edge.direct_call_count, 0);
    assert_eq!(tail_edge.tail_call_count, 1);
    assert_eq!(graph.tail_calls.len(), 1);
    let tail = &graph.tail_calls[0];
    assert_eq!(tail.kind, TailCallKind::TailCall);
    assert!(!tail.noreturn);
    assert_eq!(tail.target_pc, target_pc);
    assert_eq!(tail.caller_block_pc, forwarder_pc);

    let forwarder = fn_by_entry(&graph, forwarder_pc);
    let target = fn_by_entry(&graph, target_pc);
    assert_eq!(forwarder.call_depth, Some(1));
    assert_eq!(target.call_depth, Some(2));
    assert_eq!(forwarder.in_args, 2);
    assert_eq!(target.in_args, 2);
    assert_eq!(forwarder.out_vals, 1);
    assert_eq!(target.out_vals, 1);
    assert_eq!(forwarder.return_pcs, target.return_pcs);
    assert_eq!(graph.call_sites.len(), 1);
    assert_eq!(graph.call_sites[0].ret_pc, main_ret);
    assert_eq!(graph.call_sites[0].matched_return_pcs, target.return_pcs);
    assert!(!forwarder.dead);
    assert!(!target.dead);
}

#[test]
fn deep_40_level_diamond_call_depth_is_exact() {
    const LEVELS: usize = 40;
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000006"), "diamond_main")]);
    asm.label("diamond_main");
    emit_internal_call(&mut asm, "diamond_main_ret_a", 0, "d_a_0");
    asm.label("diamond_main_ret_a");
    emit_internal_call(&mut asm, "diamond_main_ret_b", 0, "d_b_0");
    asm.label("diamond_main_ret_b");
    asm.op(0x00);

    for level in 0..LEVELS {
        for side in ["a", "b"] {
            let name = format!("d_{side}_{level}");
            asm.label(&name);
            if level + 1 < LEVELS {
                let ret_a = format!("{name}_ra");
                let ret_b = format!("{name}_rb");
                let next_a = format!("d_a_{}", level + 1);
                let next_b = format!("d_b_{}", level + 1);
                emit_internal_call(&mut asm, &ret_a, 0, &next_a);
                asm.label(&ret_a);
                emit_internal_call(&mut asm, &ret_b, 0, &next_b);
                asm.label(&ret_b);
                asm.op(0x56); // dynamic return
            } else {
                asm.op(0x56); // leaf dynamic return
            }
        }
    }

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    assert_eq!(graph.internal_functions.len(), LEVELS * 2);
    for level in 0..LEVELS {
        for side in ["a", "b"] {
            let name = format!("d_{side}_{level}");
            let func = fn_by_entry(&graph, built.labels[&name]);
            assert_eq!(func.call_depth, Some(level + 1), "{name}");
            assert!(!func.dead, "{name} should be live");
        }
    }
    assert_eq!(graph.max_call_depth, LEVELS);
    assert!(has_edge(
        &graph,
        &GraphNode::InternalFn(built.labels["d_a_0"]),
        built.labels["d_a_1"]
    ));
    assert!(has_edge(
        &graph,
        &GraphNode::InternalFn(built.labels["d_a_0"]),
        built.labels["d_b_1"]
    ));

    // Canonical ordering keeps the 80-node export deterministic too.
    let dot = graph.to_dot();
    assert_eq!(dot, analyze_internal_call_graph(&built.code).to_dot());
}

#[test]
fn multi_return_paths_and_stack_underflow_arity_are_safe() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000007"), "underflow_main")]);
    asm.label("underflow_main");
    asm.op(0x90); // SWAP1 with an empty marker stack
    asm.op(0x8f); // DUP16 with an empty marker stack
    asm.op(0x50); // POP placeholder
    emit_internal_call(&mut asm, "underflow_ret", 1, "branchy");
    asm.label("underflow_ret");
    asm.op(0x50);
    asm.op(0x00);

    asm.label("branchy");
    asm.op(0x36); // CALLDATASIZE
    asm.push_label("branchy_alt");
    asm.op(0x57); // JUMPI
    asm.op(0x50); // POP arg
    asm.push_u64(0x42);
    asm.op(0x90);
    asm.op(0x56); // return path 1
    asm.label("branchy_alt");
    asm.op(0x50); // POP arg
    asm.push_u64(0x43);
    asm.op(0x90);
    asm.op(0x56); // return path 2

    let built = asm.build();
    let graph = analyze_internal_call_graph(&built.code);
    let branchy = fn_by_entry(&graph, built.labels["branchy"]);
    assert_eq!(branchy.in_args, 1);
    assert_eq!(branchy.out_vals, 1);
    assert_eq!(branchy.return_pcs.len(), 2);
    assert_eq!(graph.call_sites.len(), 1);
    assert_eq!(graph.call_sites[0].in_args, 1);

    // Pathological stack ops with no calls must not panic.
    let junk = analyze_internal_call_graph(&[0x90, 0x8f, 0x50, 0x56]);
    assert!(junk.call_sites.is_empty());
    assert!(!junk.to_dot().is_empty());
}

#[test]
fn dot_json_canonical_order_and_escaping_are_deterministic() {
    let mut asm = Assembler::new();
    // Deliberately list the larger selector first; export must sort canonically.
    emit_dispatcher(
        &mut asm,
        &[
            (selector("0xbbbb0001"), "sel_b"),
            (selector("0xaaaa0001"), "sel_a"),
        ],
    );
    asm.label("sel_a");
    emit_internal_call(&mut asm, "sel_a_ret", 1, "shared_det");
    asm.label("sel_a_ret");
    asm.op(0x50);
    asm.op(0x00);
    asm.label("sel_b");
    emit_internal_call(&mut asm, "sel_b_ret", 1, "shared_det");
    asm.label("sel_b_ret");
    asm.op(0x50);
    asm.op(0x00);
    asm.label("shared_det");
    asm.op(0x50); // POP arg
    asm.push_u64(0x00);
    asm.push_u64(0x01);
    asm.op(0x55); // SSTORE
    asm.op(0x56);

    let built = asm.build();
    let g1 = analyze_internal_call_graph(&built.code);
    let g2 = analyze_internal_call_graph(&built.code);
    let g3 = analyze_internal_call_graph(&built.code);
    let dot = g1.to_dot();
    assert_eq!(dot, g2.to_dot());
    assert_eq!(dot, g3.to_dot());
    assert_eq!(g1.to_json(), g2.to_json());
    assert_eq!(g2.to_json(), g3.to_json());

    // Node order: public selectors sorted, then internal functions sorted by entry PC.
    let shared_pc = built.labels["shared_det"];
    let fn_id = format!("fn_{shared_pc:04x}");
    let pos_a = dot.find("pub_aaaa0001").expect("selector a node");
    let pos_b = dot.find("pub_bbbb0001").expect("selector b node");
    let pos_fn = dot.find(&fn_id).expect("shared helper node");
    assert!(pos_a < pos_b);
    assert!(pos_b < pos_fn);

    // Edge order matches node sort order (public selector edges before internal ones).
    let edge_a = dot.find("\"pub_aaaa0001\" ->").expect("edge a");
    let edge_b = dot.find("\"pub_bbbb0001\" ->").expect("edge b");
    assert!(edge_a < edge_b);

    // Labels use real DOT newline escapes, not doubled backslashes.
    assert!(dot.contains("PublicSelector(0xaaaa0001)\\nentry="));
    assert!(!dot.contains("\\\\nentry="));

    assert_eq!(escape_dot("q\"b\\n\nt\tc\u{1}"), "q\\\"b\\\\n\\nt\\tc\\x01");
}

#[test]
fn single_push_const_jumpdest_arg_is_not_return_pc() {
    let mut asm = Assembler::new();
    emit_dispatcher(&mut asm, &[(selector("0xca000008"), "const_main")]);
    asm.label("const_main");
    // Only one PUSH before the callee, and it is an integer argument that happens to equal a
    // valid JUMPDEST offset. The callee consumes it with POP before its return JUMP, so it is not
    // a return continuation.
    asm.push_label("const_decoy_dest");
    asm.push_label("const_arg_callee");
    asm.op(0x56);

    asm.label("const_arg_callee");
    asm.op(0x50); // POP the integer argument (not a return address)
    asm.op(0x56); // dynamic JUMP with no continuation on the stack

    asm.label("const_decoy_dest");
    asm.op(0x00);

    let built = asm.build();
    let decoy_pc = built.labels["const_decoy_dest"];
    let callee_pc = built.labels["const_arg_callee"];
    let graph = analyze_internal_call_graph(&built.code);

    assert!(graph.call_sites.is_empty());
    assert!(
        graph.call_sites.iter().all(|site| site.ret_pc != decoy_pc),
        "integer argument equal to a JUMPDEST offset must not be reported as a return PC"
    );
    assert_eq!(graph.tail_calls.len(), 1);
    assert_eq!(graph.tail_calls[0].kind, TailCallKind::TailCall);
    assert_eq!(graph.tail_calls[0].target_pc, callee_pc);
}
