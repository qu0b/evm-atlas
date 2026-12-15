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

/// Maximum number of memoized reachability entries retained per cache instance.
///
/// Each cached value may contain up to `max_states` block PCs, so bounding the entry count
/// bounds peak memory even when an adversarial contract supplies thousands of distinct
/// `entry_pc` values with a 0% hit rate.
const MAX_REACHABLE_CACHE_ENTRIES: usize = 256;

/// Complete key for a memoized `CfaResult::reachable_from_context_sensitive` query.
///
/// `insns` and `cfg` are fixed for the lifetime of a `MemoizedCfaCache`, so the only remaining
/// inputs are `entry_pc` and the state budget `max_states`. Keying by both prevents a changed
/// exploration budget from observing a stale cached result (or repeatedly clobbering one slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReachableCacheKey {
    entry_pc: usize,
    max_states: usize,
}

type ReachabilityResult = (BTreeSet<usize>, bool);

/// Deterministic per-query memoization wrapper around `evm_re::cfa` APIs.
///
/// `run_rc_cfa` is executed once at construction so per-selector dominating-`CALLVALUE` guard
/// checks remain an O(log n) `BTreeSet` lookup, while the expensive context-sensitive
/// reachability query is memoized in a `BTreeMap` keyed by `(entry_pc, max_states)`. The cache
/// is deterministically bounded to `MAX_REACHABLE_CACHE_ENTRIES` entries by evicting the lowest
/// key on overflow so untrusted bytecode cannot grow memory without bound.
#[derive(Debug)]
struct MemoizedCfaCache<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    cfa: CfaResult,
    reachable: BTreeMap<ReachableCacheKey, ReachabilityResult>,
    hits: usize,
    misses: usize,
    evictions: usize,
}

impl<'a> MemoizedCfaCache<'a> {
    /// Run the single global `run_rc_cfa` pass and initialize an empty per-query cache.
    fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph, extra_roots: &[usize]) -> Self {
        Self {
            insns,
            cfg,
            cfa: run_rc_cfa(insns, cfg, extra_roots),
            reachable: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Memoized `CfaResult::reachable_from_context_sensitive`.
    ///
    /// The cache key includes both `entry_pc` and `max_states`, matching every variable input of
    /// the underlying query for this fixed bytecode/CFG pair. Cache hits return the exact stored
    /// `(BTreeSet<usize>, bool)` value produced by the uncached API.
    fn reachable_from_context_sensitive(
        &mut self,
        entry_pc: usize,
        max_states: usize,
    ) -> &ReachabilityResult {
        let key = ReachableCacheKey {
            entry_pc,
            max_states,
        };
        if self.reachable.contains_key(&key) {
            self.hits += 1;
            return &self.reachable[&key];
        }

        self.misses += 1;
        let value =
            CfaResult::reachable_from_context_sensitive(self.insns, self.cfg, entry_pc, max_states);
        if self.reachable.len() >= MAX_REACHABLE_CACHE_ENTRIES
            && let Some(evicted_key) = self.reachable.keys().next().copied()
        {
            self.reachable.remove(&evicted_key);
            self.evictions += 1;
        }
        self.reachable.insert(key, value);
        &self.reachable[&key]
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

    fn cached_entry_count(&self) -> usize {
        self.reachable.len()
    }

    fn cached_block_count(&self) -> usize {
        self.reachable
            .values()
            .map(|(blocks, _)| blocks.len())
            .sum()
    }

    fn eviction_count(&self) -> usize {
        self.evictions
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

    fn finish_with_labels(mut self) -> (Vec<u8>, BTreeMap<String, usize>) {
        for (pos, label) in std::mem::take(&mut self.fixups) {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label: {label}"));
            let address = u16::try_from(target).expect("label address must fit in PUSH2");
            self.code[pos] = (address >> 8) as u8;
            self.code[pos + 1] = address as u8;
        }
        (self.code, self.labels)
    }

    fn finish(self) -> Vec<u8> {
        self.finish_with_labels().0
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

/// Build `target_count` isolated `JUMPDEST; STOP` pairs: every even byte offset is an
/// independent `entry_pc` whose context-sensitive reachability is `{entry_pc}`.
fn isolated_target_dispatcher(target_count: usize) -> (Vec<u8>, Vec<usize>) {
    let mut code = Vec::with_capacity(target_count * 2);
    let mut targets = Vec::with_capacity(target_count);
    for _ in 0..target_count {
        targets.push(code.len());
        code.extend_from_slice(&[0x5b, 0x00]);
    }
    (code, targets)
}

/// Exact 24 KiB flood contract with 8,192 distinct isolated JUMPDEST entry targets, padded by
/// immediate-data-only PUSH instructions so padding adds no extra queryable blocks.
fn flood_24kb_dispatcher() -> (Vec<u8>, Vec<usize>) {
    const TARGET_LEN: usize = 24_576;
    const TARGET_COUNT: usize = 8_192;
    let (mut code, targets) = isolated_target_dispatcher(TARGET_COUNT);
    while code.len() < TARGET_LEN {
        let remaining = TARGET_LEN - code.len();
        if remaining >= 33 {
            code.push(0x7f);
            code.extend_from_slice(&[0xaa; 32]);
        } else {
            assert!(remaining >= 2, "padding remainder must fit PUSH1..PUSH31");
            code.push(0x60 + (remaining as u8 - 2));
            code.extend(std::iter::repeat_n(0xbb, remaining - 1));
        }
    }
    assert_eq!(code.len(), TARGET_LEN);
    (code, targets)
}

/// Multiple selectors calling one internal helper through distinct stack return PCs.
fn build_multicaller_stack_helper(selector_count: usize) -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");
    for i in 0..selector_count {
        let body = format!("body_{i}");
        asm.raw(&[0x80])
            .push4(selector_for(i, 111))
            .op(0x14)
            .push_label(&body)
            .op(0x57);
    }
    asm.push_label("fallback").op(0x56);

    for i in 0..selector_count {
        let body = format!("body_{i}");
        let ret = format!("ret_{i}");
        asm.label(&body);
        asm.push_label(&ret).push_label("shared_helper").op(0x56);
        asm.label(&ret);
        if i.is_multiple_of(2) {
            asm.push32(topic_for(i + 400)).raw(&[0x5f, 0x5f, 0xa1]);
        }
        if i.is_multiple_of(3) {
            asm.raw(&[0x5f, 0x35, 0x5f, 0x55]);
        } else {
            asm.raw(&[0x5f, 0x54, 0x50]);
        }
        asm.op(0x00);
    }

    asm.label("shared_helper");
    asm.raw(&[0x5f, 0x54, 0x50, 0x56]);
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish_with_labels()
}

/// Diamond CFG using two nested static-memory (`MSTORE`/`MLOAD`) return slots so a shared
/// helper pair returns to many distinct caller continuations without cross-function bleeding.
fn build_diamond_const_mem_router(selector_count: usize) -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");
    for i in 0..selector_count {
        let body = format!("body_{i}");
        asm.raw(&[0x80])
            .push4(selector_for(i, 121))
            .op(0x14)
            .push_label(&body)
            .op(0x57);
    }
    asm.push_label("fallback").op(0x56);

    for i in 0..selector_count {
        let body = format!("body_{i}");
        let ret = format!("ret_{i}");
        asm.label(&body);
        asm.push_label(&ret)
            .push1(0x00)
            .op(0x52)
            .push_label("helper_outer")
            .op(0x56);
        asm.label(&ret);
        asm.push32(topic_for(i + 500)).raw(&[0x5f, 0x5f, 0xa1]);
        if i.is_multiple_of(2) {
            asm.raw(&[0x5f, 0x54, 0x50]);
        } else {
            asm.raw(&[0x5f, 0x35, 0x5f, 0x55]);
        }
        asm.op(0x00);
    }

    asm.label("helper_outer");
    asm.push_label("helper_inner_ret")
        .push1(0x20)
        .op(0x52)
        .push_label("helper_inner")
        .op(0x56);
    asm.label("helper_inner_ret");
    asm.raw(&[0x60, 0x00, 0x51, 0x56]);
    asm.label("helper_inner");
    asm.raw(&[0x60, 0x20, 0x51, 0x56]);
    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish_with_labels()
}

/// Mutually recursive helpers (`mut_a <-> mut_b`) with symbolic CALLVALUE base cases.
fn build_mutually_recursive_helpers(selector_count: usize) -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut asm = Asm::new();
    emit_solidity_prologue(&mut asm, "fallback");
    for i in 0..selector_count {
        let body = format!("body_{i}");
        asm.raw(&[0x80])
            .push4(selector_for(i, 131))
            .op(0x14)
            .push_label(&body)
            .op(0x57);
    }
    asm.push_label("fallback").op(0x56);

    for i in 0..selector_count {
        let body = format!("body_{i}");
        let ret = format!("ret_{i}");
        asm.label(&body);
        asm.push_label(&ret).push_label("mut_a").op(0x56);
        asm.label(&ret);
        asm.push32(topic_for(i + 600))
            .raw(&[0x5f, 0x5f, 0xa1, 0x00]);
    }

    asm.label("mut_a");
    asm.raw(&[0x34, 0x15]).push_label("mut_a_base").op(0x57);
    asm.label("mut_a_recurse");
    asm.push_label("mut_a_ret").push_label("mut_b").op(0x56);
    asm.label("mut_a_ret");
    asm.op(0x56);
    asm.label("mut_a_base");
    asm.op(0x56);

    asm.label("mut_b");
    asm.raw(&[0x34, 0x15]).push_label("mut_b_base").op(0x57);
    asm.label("mut_b_recurse");
    asm.push_label("mut_b_ret").push_label("mut_a").op(0x56);
    asm.label("mut_b_ret");
    asm.op(0x56);
    asm.label("mut_b_base");
    asm.op(0x56);

    asm.label("fallback");
    asm.raw(&[0x5f, 0x5f, 0xfd]);
    asm.finish_with_labels()
}

fn next_rand(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    value
}

fn rand_index(state: &mut u64, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        (next_rand(state) as usize) % len
    }
}

fn shuffle_in_place<T>(values: &mut [T], state: &mut u64) {
    for i in (1..values.len()).rev() {
        let j = rand_index(state, i + 1);
        values.swap(i, j);
    }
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

#[test]
fn shuffled_query_order_matches_uncached_and_repeated_runs() {
    let cases = vec![
        ("solidity-shuffled", build_solidity_dispatcher(8, 6)),
        ("shared-shuffled", build_shared_handler_router(7, 8)),
        ("diamond-shuffled", build_diamond_router(8, 7)),
        ("internal-shuffled", build_internal_callvalue_contract(6, 7)),
        ("vyper-shuffled", build_vyper_dispatcher(7, 6)),
        ("cyclic-shuffled", build_cyclic_cfg_contract(7, 6)),
    ];

    let mut seed = 0x243f_6a88_85a3_08d3u64;
    for (name, code) in cases {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let mut extra_roots: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();

        let uncached_cfa = run_rc_cfa(&insns, &cfg, &extra_roots);
        let repeated_cfa = run_rc_cfa(&insns, &cfg, &extra_roots);
        assert_cfa_equivalent(
            &format!("{name} repeated run"),
            &repeated_cfa,
            &uncached_cfa,
        );

        let mut entry_pcs: Vec<usize> = cfg.blocks.keys().copied().collect();
        entry_pcs.push(usize::MAX);
        entry_pcs.push(code.len());
        entry_pcs.push(code.len() + 3);

        let bounds = [0usize, 1, 7, 64, 2_048];
        let mut queries = Vec::new();
        for (idx, &pc) in entry_pcs.iter().enumerate() {
            queries.push((pc, bounds[idx % bounds.len()]));
            queries.push((pc, 2_048));
        }

        let mut baseline: Option<BTreeMap<(usize, usize), ReachabilityResult>> = None;
        for round in 0..4 {
            let mut shuffled = queries.clone();
            if round > 0 {
                shuffle_in_place(&mut shuffled, &mut seed);
            }
            let mut cache = MemoizedCfaCache::new(&insns, &cfg, &extra_roots);
            assert_cfa_equivalent(name, cache.cfa(), &uncached_cfa);

            let mut observed = BTreeMap::new();
            for &(entry_pc, max_states) in &shuffled {
                let expected =
                    CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, max_states);
                let actual = cache
                    .reachable_from_context_sensitive(entry_pc, max_states)
                    .clone();
                assert_eq!(
                    actual, expected,
                    "{name}: round {round} entry_pc {entry_pc} max_states {max_states} differs"
                );
                if let Some(previous) = observed.insert((entry_pc, max_states), actual.clone()) {
                    assert_eq!(
                        previous, actual,
                        "{name}: repeated duplicate query returned a different result"
                    );
                }
                assert_eq!(
                    cache.is_callvalue_guarded(entry_pc),
                    uncached_cfa.callvalue_guarded_blocks.contains(&entry_pc),
                    "{name}: guard lookup differs for entry_pc {entry_pc}"
                );
            }

            if let Some(previous) = &baseline {
                assert_eq!(
                    &observed, previous,
                    "{name}: shuffled query order changed cached results"
                );
            } else {
                baseline = Some(observed);
            }
        }

        // Shuffling extra roots must remain equivalent between cached and uncached run_rc_cfa.
        shuffle_in_place(&mut extra_roots, &mut seed);
        let uncached_shuffled = run_rc_cfa(&insns, &cfg, &extra_roots);
        let cache_shuffled = MemoizedCfaCache::new(&insns, &cfg, &extra_roots);
        assert_cfa_equivalent(
            &format!("{name} shuffled extra roots"),
            cache_shuffled.cfa(),
            &uncached_shuffled,
        );
    }
}

#[test]
fn shared_helper_distinct_return_pcs_isolated_per_caller() {
    let selector_count = 9;
    let (code, labels) = build_multicaller_stack_helper(selector_count);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
    let uncached_cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);
    assert_cfa_equivalent("multicaller", cache.cfa(), &uncached_cfa);

    let helper_pc = labels["shared_helper"];
    let ret_pcs: Vec<usize> = (0..selector_count)
        .map(|i| labels[&format!("ret_{i}")])
        .collect();
    assert_eq!(
        ret_pcs.iter().copied().collect::<BTreeSet<_>>().len(),
        selector_count,
        "every caller must have a distinct return PC"
    );

    for i in 0..selector_count {
        let body_pc = labels[&format!("body_{i}")];
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, body_pc, 2_048);
        let (blocks, unresolved) = cache.reachable_from_context_sensitive(body_pc, 2_048);
        assert_eq!(blocks, &expected.0, "caller {i} reachability differs");
        assert_eq!(*unresolved, expected.1);
        assert!(!*unresolved, "caller {i} has unresolved dynamic jumps");
        assert!(blocks.contains(&body_pc));
        assert!(blocks.contains(&helper_pc));
        assert!(blocks.contains(&ret_pcs[i]));
        for (j, &other_ret) in ret_pcs.iter().enumerate() {
            if j != i {
                assert!(
                    !blocks.contains(&other_ret),
                    "caller {i} bled into caller {j}'s return continuation"
                );
            }
        }
        assert_eq!(
            cache.is_callvalue_guarded(body_pc),
            uncached_cfa.callvalue_guarded_blocks.contains(&body_pc)
        );
    }

    let expected_helper =
        CfaResult::reachable_from_context_sensitive(&insns, &cfg, helper_pc, 2_048);
    let (blocks, unresolved) = cache.reachable_from_context_sensitive(helper_pc, 2_048);
    assert_eq!(blocks, &expected_helper.0);
    assert_eq!(*unresolved, expected_helper.1);

    for &pc in cfg.blocks.keys() {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, pc, 2_048);
        let actual = cache.reachable_from_context_sensitive(pc, 2_048);
        assert_eq!(actual, &expected, "entry_pc {pc} differs");
    }
}

#[test]
fn diamond_const_mem_return_addresses_match_uncached() {
    let selector_count = 7;
    let (code, labels) = build_diamond_const_mem_router(selector_count);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
    let uncached_cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);
    assert_cfa_equivalent("diamond-const-mem", cache.cfa(), &uncached_cfa);

    let helper_outer = labels["helper_outer"];
    let helper_inner = labels["helper_inner"];
    let helper_inner_ret = labels["helper_inner_ret"];
    let ret_pcs: Vec<usize> = (0..selector_count)
        .map(|i| labels[&format!("ret_{i}")])
        .collect();
    assert_eq!(
        ret_pcs.iter().copied().collect::<BTreeSet<_>>().len(),
        selector_count
    );

    for i in 0..selector_count {
        let body_pc = labels[&format!("body_{i}")];
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, body_pc, 2_048);
        let (blocks, unresolved) = cache.reachable_from_context_sensitive(body_pc, 2_048);
        assert_eq!(blocks, &expected.0, "diamond caller {i} differs");
        assert_eq!(*unresolved, expected.1);
        assert!(!*unresolved, "const_mem returns should resolve dynamically");
        assert!(blocks.contains(&body_pc));
        assert!(blocks.contains(&helper_outer));
        assert!(blocks.contains(&helper_inner));
        assert!(blocks.contains(&helper_inner_ret));
        assert!(blocks.contains(&ret_pcs[i]));
        for (j, &other_ret) in ret_pcs.iter().enumerate() {
            if j != i {
                assert!(
                    !blocks.contains(&other_ret),
                    "const_mem caller {i} bled into caller {j}"
                );
            }
        }
    }

    // Helper entries queried directly with empty memory frames must also match uncached.
    for &pc in cfg.blocks.keys() {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, pc, 2_048);
        let actual = cache.reachable_from_context_sensitive(pc, 2_048);
        assert_eq!(actual, &expected, "diamond entry_pc {pc} differs");
    }
}

#[test]
fn mutually_recursive_helper_cycles_match_uncached_and_terminate() {
    let selector_count = 5;
    let (code, labels) = build_mutually_recursive_helpers(selector_count);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let mut query_pcs: Vec<usize> = cfg.blocks.keys().copied().collect();
    query_pcs.extend(cfg.valid_jumpdests.iter().copied());
    query_pcs.push(usize::MAX);
    query_pcs.sort_unstable();
    query_pcs.dedup();

    let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
    let uncached_cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);
    assert_cfa_equivalent("mutual-recursion", cache.cfa(), &uncached_cfa);

    for &pc in &query_pcs {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, pc, 2_048);
        let actual = cache.reachable_from_context_sensitive(pc, 2_048);
        assert_eq!(actual, &expected, "recursive entry_pc {pc} differs");
        assert!(cache.cached_entry_count() <= MAX_REACHABLE_CACHE_ENTRIES);
    }

    let mut_a = labels["mut_a"];
    let mut_b = labels["mut_b"];
    let ret_pcs: Vec<usize> = (0..selector_count)
        .map(|i| labels[&format!("ret_{i}")])
        .collect();
    for i in 0..selector_count {
        let body_pc = labels[&format!("body_{i}")];
        let (blocks, unresolved) = cache.reachable_from_context_sensitive(body_pc, 2_048);
        assert!(!*unresolved, "recursive caller {i} left unresolved jumps");
        assert!(blocks.contains(&body_pc));
        assert!(blocks.contains(&mut_a));
        assert!(blocks.contains(&mut_b));
        assert!(blocks.contains(&ret_pcs[i]));
        for (j, &other_ret) in ret_pcs.iter().enumerate() {
            if j != i {
                assert!(
                    !blocks.contains(&other_ret),
                    "recursive caller {i} bled into caller {j}"
                );
            }
        }
    }
}

#[test]
fn non_jumpdest_out_of_bounds_and_malformed_entry_pcs_match_uncached() {
    let malformed_cases: Vec<(&str, Vec<u8>)> = vec![
        ("zero-byte", Vec::new()),
        ("invalid-opcode-only", vec![0xfe]),
        ("unknown-opcode-and-truncated-push", vec![0x0c, 0x5b, 0x60]),
        ("trailing-jumpdest", vec![0x5b]),
    ];

    for (name, code) in malformed_cases {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let uncached_cfa = run_rc_cfa(&insns, &cfg, &[]);
        let mut cache = MemoizedCfaCache::new(&insns, &cfg, &[]);
        assert_cfa_equivalent(name, cache.cfa(), &uncached_cfa);

        let mut query_pcs: Vec<usize> = cfg.blocks.keys().copied().collect();
        if let Some(non_block) = (0..code.len()).find(|pc| !cfg.blocks.contains_key(pc)) {
            query_pcs.push(non_block);
        }
        query_pcs.push(code.len());
        query_pcs.push(code.len() + 5);
        query_pcs.push(usize::MAX - 1);
        query_pcs.push(usize::MAX);

        for entry_pc in query_pcs {
            let expected =
                CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, 2_048);
            let actual = cache
                .reachable_from_context_sensitive(entry_pc, 2_048)
                .clone();
            assert_eq!(actual, expected, "{name}: entry_pc {entry_pc} differs");
            let again = cache.reachable_from_context_sensitive(entry_pc, 2_048);
            assert_eq!(
                again, &expected,
                "{name}: repeated entry_pc {entry_pc} differs"
            );
            if !cfg.blocks.contains_key(&entry_pc) {
                assert_eq!(actual, (BTreeSet::new(), false));
            }
            assert_eq!(
                cache.is_callvalue_guarded(entry_pc),
                uncached_cfa.callvalue_guarded_blocks.contains(&entry_pc)
            );
        }
    }

    let code = build_shared_handler_router(1, 8);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let entry_pcs: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
    let uncached_cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &entry_pcs);

    let non_jumpdest_block = cfg
        .blocks
        .keys()
        .copied()
        .find(|pc| !cfg.valid_jumpdests.contains(pc))
        .expect("dispatcher must have at least one non-JUMPDEST block start");
    let non_block_pc = (0..code.len())
        .find(|pc| !cfg.blocks.contains_key(pc))
        .expect("dispatcher must contain at least one non-block pc");
    for entry_pc in [
        non_jumpdest_block,
        non_block_pc,
        code.len(),
        code.len() + 1,
        usize::MAX,
    ] {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, 2_048);
        let actual = cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert_eq!(actual, &expected, "entry_pc {entry_pc} differs");
        if !cfg.blocks.contains_key(&entry_pc) {
            assert_eq!(actual, &(BTreeSet::new(), false));
        }
    }
    let expected_guard = uncached_cfa
        .callvalue_guarded_blocks
        .contains(&non_jumpdest_block);
    assert_eq!(
        cache.is_callvalue_guarded(non_jumpdest_block),
        expected_guard
    );
}

#[test]
fn strict_cache_entry_cap_enforced_with_eviction_recompute() {
    let cap = MAX_REACHABLE_CACHE_ENTRIES;
    let target_count = cap + 64;
    let (code, targets) = isolated_target_dispatcher(target_count);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &[]);

    for (index, &entry_pc) in targets.iter().enumerate() {
        let (blocks, unresolved) = cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert_eq!(blocks, &BTreeSet::from([entry_pc]));
        assert!(!unresolved);
        let expected_entries = (index + 1).min(cap);
        assert_eq!(cache.cached_entry_count(), expected_entries);
        assert!(cache.cached_entry_count() <= cap);
        assert_eq!(cache.cached_block_count(), expected_entries);
        assert_eq!(cache.eviction_count(), (index + 1).saturating_sub(cap));
    }
    assert_eq!(cache.misses(), target_count);
    assert_eq!(cache.hits(), 0);
    assert_eq!(cache.cached_entry_count(), cap);
    assert_eq!(cache.eviction_count(), target_count - cap);

    // Re-querying the evicted oldest target must miss, compute correctly, and evict again.
    let oldest = targets[0];
    let misses_before = cache.misses();
    let evictions_before = cache.eviction_count();
    let (blocks, unresolved) = cache.reachable_from_context_sensitive(oldest, 2_048);
    assert_eq!(blocks, &BTreeSet::from([oldest]));
    assert!(!unresolved);
    assert_eq!(cache.misses(), misses_before + 1);
    assert_eq!(cache.eviction_count(), evictions_before + 1);
    assert_eq!(cache.cached_entry_count(), cap);

    // The newest entry remains a hit after the cap churn.
    let newest = *targets.last().expect("target list is non-empty");
    let hits_before = cache.hits();
    let (blocks, unresolved) = cache.reachable_from_context_sensitive(newest, 2_048);
    assert_eq!(blocks, &BTreeSet::from([newest]));
    assert!(!unresolved);
    assert_eq!(cache.hits(), hits_before + 1);
    assert_eq!(cache.cached_entry_count(), cap);

    // Different max_states values are distinct keys and still obey the same global entry cap.
    for max_states in [0usize, 1, 8, 2_048, 4_096] {
        let expected =
            CfaResult::reachable_from_context_sensitive(&insns, &cfg, oldest, max_states);
        let actual = cache.reachable_from_context_sensitive(oldest, max_states);
        assert_eq!(actual, &expected);
        assert!(cache.cached_entry_count() <= cap);
        assert!(cache.cached_block_count() <= cap * 4_096);
    }
}

#[test]
fn cache_flooding_24kb_distinct_targets_bounded_latency_and_memory() {
    let (code, targets) = flood_24kb_dispatcher();
    assert_eq!(code.len(), 24_576);
    assert_eq!(targets.len(), 8_192);
    assert!(targets.len() >= 8_000);
    let unique_targets: BTreeSet<usize> = targets.iter().copied().collect();
    assert_eq!(unique_targets.len(), targets.len());

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert!(targets.iter().all(|pc| cfg.blocks.contains_key(pc)));

    let start = Instant::now();
    let mut cache = MemoizedCfaCache::new(&insns, &cfg, &[]);
    let mut max_cached_entries = 0usize;
    for &entry_pc in &targets {
        let (blocks, has_unresolved_dynamic) =
            cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert!(!has_unresolved_dynamic);
        assert_eq!(blocks.len(), 1);
        assert!(blocks.contains(&entry_pc));
        max_cached_entries = max_cached_entries.max(cache.cached_entry_count());
    }
    let elapsed = start.elapsed();
    let flood_hits = cache.hits();
    let flood_misses = cache.misses();
    let flood_evictions = cache.eviction_count();
    let flood_final_entries = cache.cached_entry_count();

    assert_eq!(max_cached_entries, MAX_REACHABLE_CACHE_ENTRIES);
    assert_eq!(flood_final_entries, MAX_REACHABLE_CACHE_ENTRIES);
    assert_eq!(cache.cached_block_count(), MAX_REACHABLE_CACHE_ENTRIES);
    assert_eq!(flood_misses, targets.len());
    assert_eq!(flood_hits, 0, "unique query flood must have 0% hit rate");
    assert_eq!(flood_evictions, targets.len() - MAX_REACHABLE_CACHE_ENTRIES);
    assert!(
        elapsed < Duration::from_millis(500),
        "24 KiB 0%-hit-rate cache flood took {elapsed:?} (budget 500 ms)"
    );

    // Spot-check evicted and retained entries against the uncached API after the timed pass.
    let mut differential_checked = 0usize;
    for &entry_pc in targets.iter().step_by(127) {
        let expected = CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, 2_048);
        let (blocks, unresolved) = cache.reachable_from_context_sensitive(entry_pc, 2_048);
        assert_eq!(blocks, &expected.0);
        assert_eq!(*unresolved, expected.1);
        differential_checked += 1;
    }
    assert!(differential_checked >= 60);

    println!(
        "cache flood 24KiB distinct targets: code_bytes={} targets={} hits={} misses={} evictions={} final_entries={} elapsed_ms={:.2}",
        code.len(),
        targets.len(),
        flood_hits,
        flood_misses,
        flood_evictions,
        flood_final_entries,
        elapsed.as_secs_f64() * 1_000.0
    );
}

#[test]
fn fuzz_differential_random_queries_and_max_states() {
    let mut cases = build_corpus();
    cases.push((
        "diamond-const-mem-fuzz".to_string(),
        build_diamond_const_mem_router(5).0,
    ));
    cases.push((
        "multicaller-stack-fuzz".to_string(),
        build_multicaller_stack_helper(6).0,
    ));
    cases.push((
        "mutual-recursion-fuzz".to_string(),
        build_mutually_recursive_helpers(4).0,
    ));
    cases.push(("invalid-only-fuzz".to_string(), vec![0xfe]));
    cases.push(("unknown-truncated-fuzz".to_string(), vec![0x0c, 0x5b, 0x60]));

    let mut seed = 0x1319_8a2e_0370_7344u64;
    let bounds = [0usize, 1, 8, 64, 256, 1_024, 2_048];
    let mut total_queries = 0usize;

    for (name, code) in &cases {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        let roots: Vec<usize> = cfg.valid_jumpdests.iter().copied().collect();
        let uncached_cfa = run_rc_cfa(&insns, &cfg, &roots);
        let mut cache = MemoizedCfaCache::new(&insns, &cfg, &roots);
        assert_cfa_equivalent(name, cache.cfa(), &uncached_cfa);

        let block_pcs: Vec<usize> = cfg.blocks.keys().copied().collect();
        for query_index in 0..64 {
            let mode = rand_index(&mut seed, 5);
            let entry_pc = match mode {
                0 => block_pcs
                    .get(rand_index(&mut seed, block_pcs.len()))
                    .copied()
                    .unwrap_or(0),
                1 => roots
                    .get(rand_index(&mut seed, roots.len()))
                    .copied()
                    .unwrap_or(0),
                2 => rand_index(&mut seed, code.len() + 16),
                3 => code.len() + rand_index(&mut seed, 8),
                _ => usize::MAX - rand_index(&mut seed, 4),
            };
            let max_states = bounds[rand_index(&mut seed, bounds.len())];

            let expected =
                CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry_pc, max_states);
            let actual = cache.reachable_from_context_sensitive(entry_pc, max_states);
            assert_eq!(
                actual, &expected,
                "{name}: fuzz query {query_index} entry_pc {entry_pc} max_states {max_states} differs"
            );
            assert_eq!(
                cache.is_callvalue_guarded(entry_pc),
                uncached_cfa.callvalue_guarded_blocks.contains(&entry_pc),
                "{name}: guard mismatch for entry_pc {entry_pc}"
            );
            assert!(cache.cached_entry_count() <= MAX_REACHABLE_CACHE_ENTRIES);
            total_queries += 1;
        }
    }

    assert!(total_queries >= 3_000);
    println!(
        "fuzz differential: cases={} queries={} max_cache_entries={}",
        cases.len(),
        total_queries,
        MAX_REACHABLE_CACHE_ENTRIES
    );
}
