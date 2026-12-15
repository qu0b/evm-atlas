//! Research prototype: deterministic per-`entry_pc` memoization for RC-CFA queries.
//!
//! `evm_re::selector::analyze_dispatch_and_events` runs a single global `run_rc_cfa` pass,
//! then performs two RC-CFA-backed queries for every recovered selector:
//!   1. a dominating `CALLVALUE == 0` guard check from the global `CfaResult`, and
//!   2. `CfaResult::reachable_from_context_sensitive(entry_pc, 2_048)` for mutability.
//!
//! When thousands of selectors share the same dispatcher target (`entry_pc`), query 2 reruns
//! the same bounded graph exploration thousands of times (the quadratic shared-`body_pc` DoS
//! reproduced on the 24 KiB adversarial dispatcher). This file prototypes a `BTreeMap`-backed
//! `MemoizedCfaCache` keyed by `entry_pc`, proves byte-for-byte equivalence with uncached
//! `evm_re::cfa` APIs across a 54-contract corpus, and benchmarks the 24 KiB reproducer.

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Cached result of `CfaResult::reachable_from_context_sensitive` for one `entry_pc`.
#[derive(Debug, Clone)]
struct ReachableCacheEntry {
    max_states: usize,
    value: (BTreeSet<usize>, bool),
}

/// Deterministic per-`entry_pc` memoization wrapper around `evm_re::cfa` queries.
///
/// `run_rc_cfa` is executed once at construction so per-selector dominating-`CALLVALUE` guard
/// checks remain an O(log n) `BTreeSet` lookup, while the expensive context-sensitive
/// reachability query is memoized in a `BTreeMap<usize, _>` keyed by `entry_pc`.
#[derive(Debug)]
struct MemoizedCfaCache<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    cfa: CfaResult,
    reachable: BTreeMap<usize, ReachableCacheEntry>,
    hits: usize,
    misses: usize,
}

impl<'a> MemoizedCfaCache<'a> {
    /// Run the single global `run_rc_cfa` pass and initialize an empty per-entry cache.
    fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph, extra_roots: &[usize]) -> Self {
        Self {
            insns,
            cfg,
            cfa: run_rc_cfa(insns, cfg, extra_roots),
            reachable: BTreeMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Memoized `CfaResult::reachable_from_context_sensitive`.
    ///
    /// Results are keyed by `entry_pc`. If a caller requests a different `max_states` bound for
    /// the same `entry_pc`, the entry is recomputed and counted as a miss so correctness never
    /// depends on a fixed exploration cap.
    fn reachable_from_context_sensitive(
        &mut self,
        entry_pc: usize,
        max_states: usize,
    ) -> &(BTreeSet<usize>, bool) {
        let is_hit = self
            .reachable
            .get(&entry_pc)
            .is_some_and(|entry| entry.max_states == max_states);
        if is_hit {
            self.hits += 1;
            return &self.reachable[&entry_pc].value;
        }

        self.misses += 1;
        let value =
            CfaResult::reachable_from_context_sensitive(self.insns, self.cfg, entry_pc, max_states);
        self.reachable
            .insert(entry_pc, ReachableCacheEntry { max_states, value });
        &self.reachable[&entry_pc].value
    }

    /// Cached dominating `CALLVALUE == 0` guard check from the single global `CfaResult`.
    fn is_callvalue_guarded(&self, entry_pc: usize) -> bool {
        self.cfa.callvalue_guarded_blocks.contains(&entry_pc)
    }

    fn cfa(&self) -> &CfaResult {
        &self.cfa
    }

    fn hits(&self) -> usize {
        self.hits
    }

    fn misses(&self) -> usize {
        self.misses
    }
}

/// Tiny two-pass bytecode assembler for deterministic synthetic dispatchers.
#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.code.extend_from_slice(&[0x60, value]);
        self
    }

    fn push4(&mut self, value: [u8; 4]) -> &mut Self {
        self.code.push(0x63);
        self.code.extend_from_slice(&value);
        self
    }

    fn push32(&mut self, value: [u8; 32]) -> &mut Self {
        self.code.push(0x7f);
        self.code.extend_from_slice(&value);
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.code.len();
        let previous = self.labels.insert(name.to_string(), pc);
        assert!(previous.is_none(), "duplicate label: {name}");
        self.code.push(0x5b);
        self
    }

    fn push_label(&mut self, label: &str) -> &mut Self {
        let immediate_start = self.code.len() + 1;
        self.code.extend_from_slice(&[0x61, 0x00, 0x00]);
        self.fixups.push((immediate_start, label.to_string()));
        self
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label: {label}"));
            let address = u16::try_from(target).expect("label address must fit in PUSH2");
            self.code[pos] = (address >> 8) as u8;
            self.code[pos + 1] = address as u8;
        }
        self.code
    }
}

fn selector_for(index: usize, salt: usize) -> [u8; 4] {
    let mixed = (index as u32).wrapping_mul(0x9e37_79b9)
        ^ (salt as u32).wrapping_mul(0x85eb_ca6b)
        ^ 0x0101_0101;
    mixed.to_be_bytes()
}

fn topic_for(seed: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut state = (seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5a5a_a5a5_1234_5678;
    for byte in &mut out {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // Keep values away from long runs of 0x00/0xff so topic extraction never filters them as bitmasks.
        *byte = ((state & 0xff) as u8).wrapping_add(1);
    }
    out
}

fn emit_solidity_prologue(asm: &mut Asm, fallback_label: &str) {
    asm.raw(&[0x36])
        .push1(0x04)
        .op(0x10)
        .push_label(fallback_label)
        .op(0x57);
    asm.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
}

fn build_solidity_dispatcher(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    let with_global_guard = variant.is_multiple_of(3);
    let with_events = variant.is_multiple_of(2);
    let alias_bodies = variant % 4 == 1;
    let internal_calls = variant % 5 == 2;

    emit_solidity_prologue(&mut asm, "fallback");
    if with_global_guard {
        asm.raw(&[0x34, 0x15])
            .push_label("guard_ok")
            .op(0x57)
            .raw(&[0x5f, 0x5f, 0xfd]);
        asm.label("guard_ok");
    }

    let mut body_labels = Vec::with_capacity(selector_count);
    for i in 0..selector_count {
        let label = if alias_bodies && i > 0 && i.is_multiple_of(3) {
            format!("body_{}", i - 1)
        } else {
            format!("body_{i}")
        };
        asm.raw(&[0x80])
            .push4(selector_for(i, variant))
            .op(0x14)
            .push_label(&label)
            .op(0x57);
        body_labels.push(label);
    }
    asm.push_label("fallback").op(0x56);

    let mut emitted = BTreeSet::new();
    for (i, label) in body_labels.iter().enumerate() {
        if !emitted.insert(label.clone()) {
            continue;
        }
        asm.label(label);
        if (i + variant).is_multiple_of(2) {
            let ok_label = format!("ok_{i}");
            asm.raw(&[0x34, 0x15])
                .push_label(&ok_label)
                .op(0x57)
                .raw(&[0x5f, 0x5f, 0xfd]);
            asm.label(&ok_label);
        }
        if internal_calls && i.is_multiple_of(2) {
            let ret_label = format!("ret_{i}");
            asm.push_label(&ret_label).push_label("helper").op(0x56);
            asm.label(&ret_label);
        } else {
            asm.raw(&[0x5f, 0x54, 0x50]);
        }
        if with_events && i % 3 != 2 {
            asm.push32(topic_for(i + variant * 7))
                .raw(&[0x5f, 0x5f, 0xa1]);
        }
        asm.op(0x00);
    }
    if internal_calls {
        asm.label("helper");
        asm.raw(&[0x5f, 0x54, 0x50, 0x56]);
    }
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish()
}

fn build_shared_handler_router(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");
    if variant.is_multiple_of(2) {
        asm.raw(&[0x34, 0x15])
            .push_label("guard_ok")
            .op(0x57)
            .raw(&[0x5f, 0x5f, 0xfd]);
        asm.label("guard_ok");
    }

    let mut unique_bodies = Vec::new();
    for i in 0..selector_count {
        let target = match i % 4 {
            0 => "shared_revert".to_string(),
            1 => "shared_ok".to_string(),
            2 => "fallback".to_string(),
            _ => {
                let label = format!("body_{i}");
                unique_bodies.push((i, label.clone()));
                label
            }
        };
        asm.raw(&[0x80])
            .push4(selector_for(i, variant + 1))
            .op(0x14)
            .push_label(&target)
            .op(0x57);
    }
    asm.push_label("fallback").op(0x56);

    for (i, label) in unique_bodies {
        asm.label(&label);
        let ok_label = format!("body_ok_{i}");
        asm.raw(&[0x34, 0x15])
            .push_label(&ok_label)
            .op(0x57)
            .raw(&[0x5f, 0x5f, 0xfd]);
        asm.label(&ok_label);
        asm.push32(topic_for(i + variant + 30))
            .raw(&[0x5f, 0x5f, 0xa1, 0x5f, 0x54, 0x50, 0x00]);
    }
    asm.label("shared_revert");
    asm.push32(topic_for(100 + variant))
        .raw(&[0x5f, 0x5f, 0xa1, 0x5f, 0x5f, 0xfd]);
    asm.label("shared_ok");
    asm.raw(&[0x5f, 0x54, 0x50, 0x00]);
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish()
}

fn build_diamond_router(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback_delegate");
    if variant.is_multiple_of(2) {
        asm.raw(&[0x34, 0x15])
            .push_label("guard_ok")
            .op(0x57)
            .raw(&[0x5f, 0x5f, 0xfd]);
        asm.label("guard_ok");
    }

    let mut bodies = Vec::with_capacity(selector_count);
    for i in 0..selector_count {
        let label = if i > 0 && i.is_multiple_of(5) && variant.is_multiple_of(3) {
            format!("facet_{}", i - 1)
        } else {
            format!("facet_{i}")
        };
        asm.raw(&[0x80])
            .push4(selector_for(i, variant + 2))
            .op(0x14)
            .push_label(&label)
            .op(0x57);
        bodies.push((i, label));
    }
    asm.push_label("fallback_delegate").op(0x56);

    let mut emitted = BTreeSet::new();
    for (i, label) in &bodies {
        if !emitted.insert(label.clone()) {
            continue;
        }
        asm.label(label);
        if i.is_multiple_of(3) {
            // DELEGATECALL forwarding stub: push six zero operands, DELEGATECALL, RETURN empty.
            asm.raw(&[
                0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x50, 0x5f, 0x5f, 0xf3,
            ]);
        } else if i % 3 == 1 && variant % 2 == 1 {
            let ret_label = format!("facet_ret_{i}");
            asm.push_label(&ret_label)
                .push_label("facet_helper")
                .op(0x56);
            asm.label(&ret_label);
            asm.push32(topic_for(i + variant + 40))
                .raw(&[0x5f, 0x5f, 0xa1, 0x00]);
        } else {
            // Diamond storage mutation path.
            asm.raw(&[0x5f, 0x35, 0x5f, 0x55, 0x00]);
        }
    }
    if variant % 2 == 1 {
        asm.label("facet_helper");
        asm.raw(&[0x5f, 0x54, 0x50, 0x56]);
    }
    asm.label("fallback_delegate");
    asm.raw(&[
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x50, 0x5f, 0x5f, 0xf3,
    ]);
    asm.finish()
}

fn build_internal_callvalue_contract(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");

    let mut entries = Vec::with_capacity(selector_count);
    for i in 0..selector_count {
        let body = format!("body_{i}");
        asm.raw(&[0x80])
            .push4(selector_for(i, variant + 3))
            .op(0x14)
            .push_label(&body)
            .op(0x57);
        entries.push((i, body, format!("ret_{i}")));
    }
    asm.push_label("fallback").op(0x56);

    for (i, body, ret_label) in entries {
        asm.label(&body);
        asm.push_label(&ret_label)
            .push_label("shared_callvalue_helper")
            .op(0x56);
        asm.label(&ret_label);
        if i.is_multiple_of(2) {
            asm.push32(topic_for(i + variant + 50))
                .raw(&[0x5f, 0x5f, 0xa1]);
        }
        if i.is_multiple_of(3) {
            asm.raw(&[0x5f, 0x35, 0x5f, 0x55]);
        } else {
            asm.raw(&[0x5f, 0x54, 0x50]);
        }
        asm.op(0x00);
    }

    asm.label("shared_callvalue_helper");
    asm.raw(&[0x34, 0x15])
        .push_label("helper_ok")
        .op(0x57)
        .push_label("shared_revert")
        .op(0x56);
    asm.label("helper_ok");
    asm.op(0x56);
    asm.label("shared_revert");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish()
}

fn build_vyper_dispatcher(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");
    // Constant-true Vyper skip jump over internal helpers: PUSH0; ISZERO; PUSH2 dispatch; JUMPI.
    asm.raw(&[0x5f, 0x15]).push_label("dispatch").op(0x57);
    asm.label("vyper_helper");
    asm.raw(&[0x5f, 0x54, 0x50, 0x56]);
    asm.label("dispatch");

    let mut bodies = Vec::with_capacity(selector_count);
    for i in 0..selector_count {
        let body = format!("vy_body_{i}");
        let selector = selector_for(i, variant + 4);
        if i.is_multiple_of(2) {
            asm.raw(&[0x80])
                .push4(selector)
                .op(0x14)
                .push_label(&body)
                .op(0x57);
        } else {
            asm.raw(&[0x80])
                .push4(selector)
                .op(0x18)
                .op(0x15)
                .push_label(&body)
                .op(0x57);
        }
        bodies.push((i, body));
    }
    asm.push_label("fallback").op(0x56);

    for (i, body) in bodies {
        asm.label(&body);
        // Vyper CALLVALUE guard style: CALLVALUE; PUSH revert; JUMPI (fallthrough is guarded).
        asm.raw(&[0x34]).push_label("shared_revert").op(0x57);
        if i.is_multiple_of(3) {
            // Vyper PC-relative return PC: PUSH1 0x06; PC; ADD; PUSH2 helper; JUMP.
            asm.push1(0x06)
                .op(0x58)
                .op(0x01)
                .push_label("vyper_helper")
                .op(0x56);
            asm.label(&format!("vy_ret_{i}"));
        } else {
            asm.raw(&[0x5f, 0x54, 0x50]);
        }
        asm.push32(topic_for(i + variant + 60))
            .raw(&[0x5f, 0x5f, 0xa1, 0x00]);
    }
    asm.label("shared_revert");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish()
}

fn build_cyclic_cfg_contract(variant: usize, selector_count: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");

    let mut bodies = Vec::with_capacity(selector_count);
    for i in 0..selector_count {
        let body = if i > 0 && i.is_multiple_of(4) && variant.is_multiple_of(2) {
            format!("cycle_body_{}", i - 1)
        } else {
            format!("cycle_body_{i}")
        };
        asm.raw(&[0x80])
            .push4(selector_for(i, variant + 5))
            .op(0x14)
            .push_label(&body)
            .op(0x57);
        bodies.push((i, body));
    }
    asm.push_label("fallback").op(0x56);

    let mut emitted = BTreeSet::new();
    for (i, body) in bodies {
        if !emitted.insert(body.clone()) {
            continue;
        }
        asm.label(&body);
        if i.is_multiple_of(2) {
            let ok_label = format!("cycle_ok_{i}");
            asm.raw(&[0x34, 0x15])
                .push_label(&ok_label)
                .op(0x57)
                .raw(&[0x5f, 0x5f, 0xfd]);
            asm.label(&ok_label);
        }
        let cycle_len = 2 + (i % 3);
        for step in 0..cycle_len {
            asm.label(&format!("cycle_{i}_{step}"));
            if step.is_multiple_of(2) {
                asm.raw(&[0x5f, 0x54, 0x50]);
            } else {
                asm.push32(topic_for(i * 10 + step + variant + 70))
                    .raw(&[0x5f, 0x5f, 0xa1]);
            }
            let next = if step + 1 == cycle_len {
                format!("cycle_{i}_0")
            } else {
                format!("cycle_{i}_{}", step + 1)
            };
            asm.push_label(&next).op(0x56);
        }
    }
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish()
}

fn build_corpus() -> Vec<(String, Vec<u8>)> {
    let mut corpus = Vec::new();
    for variant in 0..9 {
        corpus.push((
            format!("solidity-dispatcher-{variant}"),
            build_solidity_dispatcher(variant, 4 + variant * 2),
        ));
        corpus.push((
            format!("shared-handler-router-{variant}"),
            build_shared_handler_router(variant, 8 + variant * 2),
        ));
        corpus.push((
            format!("diamond-router-{variant}"),
            build_diamond_router(variant, 6 + variant),
        ));
        corpus.push((
            format!("internal-callvalue-helper-{variant}"),
            build_internal_callvalue_contract(variant, 5 + variant),
        ));
        corpus.push((
            format!("vyper-dispatcher-{variant}"),
            build_vyper_dispatcher(variant, 4 + variant),
        ));
        corpus.push((
            format!("cyclic-cfg-{variant}"),
            build_cyclic_cfg_contract(variant, 4 + variant % 4),
        ));
    }
    corpus
}

fn assert_cfa_equivalent(label: &str, actual: &CfaResult, expected: &CfaResult) {
    assert_eq!(
        actual.resolved_dynamic_edges, expected.resolved_dynamic_edges,
        "{label}: resolved dynamic edges differ"
    );
    assert_eq!(
        actual.callvalue_guarded_blocks, expected.callvalue_guarded_blocks,
        "{label}: callvalue-guarded blocks differ"
    );
    assert_eq!(
        actual.resolved_log_topics, expected.resolved_log_topics,
        "{label}: resolved log topics differ"
    );
    assert_eq!(
        actual.states_explored, expected.states_explored,
        "{label}: states explored differ"
    );
    assert_eq!(
        actual.hit_state_cap, expected.hit_state_cap,
        "{label}: hit_state_cap flag differs"
    );
}

#[test]
fn memoized_cache_matches_uncached_cfa_across_corpus() {
    let corpus = build_corpus();
    assert!(corpus.len() >= 50, "corpus must cover 50+ contracts");
    assert_eq!(corpus.len(), 54);

    let mut total_queries = 0usize;
    let mut total_first_pass_misses = 0usize;
    let mut total_hits = 0usize;
    let mut contracts_with_events = 0usize;
    let mut contracts_with_dynamic_edges = 0usize;
    let mut contracts_with_guards = 0usize;

    for (name, code) in &corpus {
        assert!(!code.is_empty(), "{name}: empty bytecode");
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        assert!(!insns.is_empty(), "{name}: no instructions");

        let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
        let uncached_cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);
        let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);
        assert_cfa_equivalent(name, cache.cfa(), &uncached_cfa);

        if !uncached_cfa.resolved_log_topics.is_empty() {
            contracts_with_events += 1;
        }
        if !uncached_cfa.resolved_dynamic_edges.is_empty() {
            contracts_with_dynamic_edges += 1;
        }
        if !uncached_cfa.callvalue_guarded_blocks.is_empty() {
            contracts_with_guards += 1;
        }

        let mut query_pcs: Vec<usize> = cfg.blocks.keys().copied().collect();
        query_pcs.push(usize::MAX);
        total_queries += query_pcs.len();
        total_first_pass_misses += query_pcs.len();

        for pass in 0..2 {
            for &entry_pc in &query_pcs {
                let expected =
                    CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, 2_048);
                let actual = cache.reachable_from_context_sensitive(entry_pc, 2_048);
                assert_eq!(
                    actual, &expected,
                    "{name}: pass {pass} entry_pc {entry_pc} reachability differs"
                );
                assert_eq!(
                    cache.is_callvalue_guarded(entry_pc),
                    uncached_cfa.callvalue_guarded_blocks.contains(&entry_pc),
                    "{name}: entry_pc {entry_pc} callvalue guard differs"
                );
            }
        }

        assert_eq!(
            cache.misses(),
            query_pcs.len(),
            "{name}: expected one miss per unique entry_pc"
        );
        assert_eq!(
            cache.hits(),
            query_pcs.len(),
            "{name}: expected one hit per repeated entry_pc"
        );
        total_hits += cache.hits();
    }

    assert_eq!(total_hits, total_queries);
    assert_eq!(total_first_pass_misses, total_queries);
    // The synthetic corpus must actually exercise all recovered RC-CFA result kinds.
    assert!(contracts_with_events >= 20, "events coverage too thin");
    assert!(
        contracts_with_dynamic_edges >= 20,
        "dynamic edge coverage too thin"
    );
    assert!(contracts_with_guards >= 20, "guard coverage too thin");

    println!(
        "corpus equivalence: contracts={} queries={} hits={} misses={} events_contracts={} dynamic_edge_contracts={} guard_contracts={}",
        corpus.len(),
        total_queries,
        total_hits,
        total_first_pass_misses,
        contracts_with_events,
        contracts_with_dynamic_edges,
        contracts_with_guards
    );
}

#[test]
fn cached_reachability_respects_max_states_bound() {
    let code = build_solidity_dispatcher(2, 6);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);

    for max_states in [1usize, 8, 2_048] {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, max_states);
        let actual = cache.reachable_from_context_sensitive(0, max_states);
        assert_eq!(actual, &expected, "max_states={max_states} mismatch");
    }
    assert_eq!(cache.misses(), 3);
    assert_eq!(cache.hits(), 0);

    let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 2_048);
    let actual = cache.reachable_from_context_sensitive(0, 2_048);
    assert_eq!(actual, &expected);
    assert_eq!(cache.misses(), 3);
    assert_eq!(cache.hits(), 1);
}

/// Exact PR #54 reproducer: `JUMPDEST` at pc 0 followed by 2,457
/// `PUSH4 <selector> EQ PUSH2 0x0000 JUMPI` entries, padded to 24,576 bytes.
fn shared_pc0_dispatcher(target_len: usize) -> (Vec<u8>, Vec<usize>) {
    let mut code = vec![0x5b];
    let mut entries = Vec::new();
    let mut index = 0u16;
    while code.len() + 10 <= target_len {
        let selector = (index as u32).to_be_bytes();
        code.extend_from_slice(&[
            0x63,
            selector[0],
            selector[1],
            selector[2],
            selector[3],
            0x14,
            0x61,
            0x00,
            0x00,
            0x57,
        ]);
        entries.push(0usize);
        index = index.wrapping_add(1);
    }
    while code.len() < target_len {
        code.push(0x5b);
    }
    assert_eq!(code.len(), target_len);
    (code, entries)
}

/// 10 distinct shared targets (~245 selectors each) in a 24,576-byte dispatcher.
fn shared_fanout_dispatcher(target_len: usize, target_count: usize) -> (Vec<u8>, Vec<usize>) {
    assert_eq!(target_count, 10);
    let stub_len = 5usize; // JUMPDEST PUSH2 shared_body JUMP
    let shared_body_pc = target_count * stub_len;
    let ok_pc = shared_body_pc + 10;

    let mut code = Vec::with_capacity(target_len);
    let mut targets = Vec::with_capacity(target_count);
    for _ in 0..target_count {
        let target = code.len();
        targets.push(target);
        code.extend_from_slice(&[
            0x5b,
            0x61,
            (shared_body_pc >> 8) as u8,
            shared_body_pc as u8,
            0x56,
        ]);
    }
    assert_eq!(code.len(), shared_body_pc);

    // Shared guarded body at shared_body_pc:
    // JUMPDEST CALLVALUE ISZERO PUSH2 ok JUMPI PUSH0 PUSH0 REVERT
    // ok: JUMPDEST PUSH0 SLOAD POP STOP
    code.extend_from_slice(&[
        0x5b,
        0x34,
        0x15,
        0x61,
        (ok_pc >> 8) as u8,
        ok_pc as u8,
        0x57,
        0x5f,
        0x5f,
        0xfd,
        0x5b,
        0x5f,
        0x54,
        0x50,
        0x00,
    ]);

    let mut entries = Vec::new();
    let mut index = 0usize;
    while code.len() + 10 <= target_len {
        let target = targets[index % target_count];
        let selector = (index as u32).to_be_bytes();
        code.extend_from_slice(&[
            0x63,
            selector[0],
            selector[1],
            selector[2],
            selector[3],
            0x14,
            0x61,
            (target >> 8) as u8,
            target as u8,
            0x57,
        ]);
        entries.push(target);
        index += 1;
    }
    while code.len() < target_len {
        code.push(0x5b);
    }
    assert_eq!(code.len(), target_len);
    (code, entries)
}

#[test]
fn adversarial_24kb_shared_pc0_memoization_benchmark() {
    const TARGET_LEN: usize = 24_576;
    let (code, entries) = shared_pc0_dispatcher(TARGET_LEN);
    assert_eq!(code.len(), TARGET_LEN);
    assert_eq!(entries.len(), 2_457);
    assert!(entries.iter().all(|&pc| pc == 0));

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);

    let start = Instant::now();
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &[]);
    let mut total_blocks = 0usize;
    for &entry_pc in &entries {
        let (blocks, has_unresolved_dynamic) =
            cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert!(!has_unresolved_dynamic);
        total_blocks += blocks.len();
    }
    let elapsed = start.elapsed();

    let hits = cache.hits();
    let misses = cache.misses();
    let hit_rate = (hits as f64 / entries.len() as f64) * 100.0;
    assert!(total_blocks > 0);
    assert_eq!(misses, 1, "all selectors must share a single RC-CFA run");
    assert_eq!(hits, entries.len() - 1);
    assert!(hits >= 2_400);
    assert!(
        elapsed < Duration::from_secs(2),
        "memoized 24 KiB shared-pc0 pass took {elapsed:?} (budget 2 s)"
    );

    println!(
        "adversarial 24KiB shared-pc0: entries={} hits={} misses={} hit_rate={:.2}% elapsed_ms={:.2} total_blocks={}",
        entries.len(),
        hits,
        misses,
        hit_rate,
        elapsed.as_secs_f64() * 1_000.0,
        total_blocks
    );
}

#[test]
fn adversarial_24kb_ten_target_fanout_benchmark() {
    const TARGET_LEN: usize = 24_576;
    let (code, entries) = shared_fanout_dispatcher(TARGET_LEN, 10);
    assert_eq!(code.len(), TARGET_LEN);
    assert!(entries.len() >= 2_400, "expected ~245 selectors per target");
    assert!(entries.len() >= 2_450);
    let unique_targets: BTreeSet<usize> = entries.iter().copied().collect();
    assert_eq!(unique_targets.len(), 10);
    for target in &unique_targets {
        let count = entries.iter().filter(|&&pc| pc == *target).count();
        assert!((244..=247).contains(&count), "unbalanced fanout: {count}");
    }

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);

    let start = Instant::now();
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &[]);
    let mut total_blocks = 0usize;
    for &entry_pc in &entries {
        let (blocks, has_unresolved_dynamic) =
            cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert!(!has_unresolved_dynamic);
        total_blocks += blocks.len();
    }
    let elapsed = start.elapsed();

    let hits = cache.hits();
    let misses = cache.misses();
    let hit_rate = (hits as f64 / entries.len() as f64) * 100.0;
    assert!(total_blocks > 0);
    assert_eq!(misses, unique_targets.len());
    assert_eq!(hits, entries.len() - unique_targets.len());
    assert!(hits >= 2_400);
    assert!(
        elapsed < Duration::from_secs(2),
        "memoized 24 KiB ten-target pass took {elapsed:?} (budget 2 s)"
    );

    println!(
        "adversarial 24KiB ten-target: entries={} targets={} hits={} misses={} hit_rate={:.2}% elapsed_ms={:.2} total_blocks={}",
        entries.len(),
        unique_targets.len(),
        hits,
        misses,
        hit_rate,
        elapsed.as_secs_f64() * 1_000.0,
        total_blocks
    );
}
