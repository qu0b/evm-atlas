//! Stage-3 research prototype: weak on-chain PRNG, expired `BLOCKHASH`, and
//! commit-reveal / Chainlink VRF security analyzer.
//!
//! This file is intentionally self-contained and lives entirely under
//! `crates/evm-re/tests/` so the research prototype can evolve without touching
//! the production pipeline. It reuses `evm_re::analyze_bytecode` (which strips
//! CBOR metadata and returns disassembly + CFG), and adds a bounded, reachable,
//! polarity-aware abstract stack/dataflow pass for four detectors:
//!
//! 1. `WeakPredictableOnchainPrng`
//! 2. `UncheckedExpiredBlockhashZero`
//! 3. `UnprotectedVrfFulfillmentCallback`
//! 4. `SameBlockCommitRevealBypass`
//!
//! All 4-byte selectors are verified from their signatures with Keccak-256 in
//! the tests below.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------
// Verified selectors
// ---------------------------------------------------------------------------

const SEL_RAW_FULFILL_RANDOM_WORDS: [u8; 4] = [0x1f, 0xe5, 0x43, 0xe3];
const SEL_RAW_FULFILL_RANDOMNESS: [u8; 4] = [0x94, 0x98, 0x5d, 0xdd];

fn keccak_selector4(signature: &str) -> [u8; 4] {
    let hex = evm_re::keccak256_hex(signature.as_bytes());
    let bytes = evm_re::decode_hex_bytecode(&hex).expect("keccak hex decodes");
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn is_vrf_selector(sel: [u8; 4]) -> bool {
    sel == SEL_RAW_FULFILL_RANDOM_WORDS
        || sel == SEL_RAW_FULFILL_RANDOMNESS
        || sel == keccak_selector4("fulfillRandomWords(uint256,uint256[])")
}

// ---------------------------------------------------------------------------
// Public report types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub detector: String,
    pub severity: String,
    pub pc: usize,
    pub selector: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RandomnessReport {
    pub codehash: String,
    pub metadata_stripped: bool,
    pub exec_len: usize,
    pub findings: Vec<Finding>,
    pub detector_counts: BTreeMap<String, usize>,
}

/// Run the Stage-3 randomness research analyzer on runtime bytecode.
pub fn analyze_onchain_randomness(raw_bytecode: &[u8]) -> RandomnessReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw_bytecode);
    let mut findings = Vec::new();

    let function_entries = discover_functions(&insns, &cfg);

    if function_entries.is_empty() {
        let facts = analyze_function(&insns, &cfg, 0, &BTreeSet::new(), None);
        emit_findings(&facts, None, &mut findings);
    } else {
        let entry_blocks: BTreeSet<usize> = function_entries.keys().copied().collect();
        for (&entry_pc, &selector) in &function_entries {
            let facts = analyze_function(&insns, &cfg, entry_pc, &entry_blocks, Some(selector));
            emit_findings(&facts, Some(selector), &mut findings);
        }
        // Fallback (unselectored) entry path, if it can reach code outside the
        // selector bodies. This catches contracts that mix a dispatcher with
        // direct entry logic without scanning unreachable bytes.
        if !entry_blocks.contains(&0) {
            let fallback_reach = cfg.reachable_from(0, 4096);
            let reaches_any = fallback_reach.iter().any(|pc| entry_blocks.contains(pc));
            if !reaches_any && !fallback_reach.is_empty() {
                let facts = analyze_function(&insns, &cfg, 0, &entry_blocks, None);
                emit_findings(&facts, None, &mut findings);
            }
        }
    }

    findings.sort_by(|a, b| {
        a.pc.cmp(&b.pc)
            .then_with(|| a.detector.cmp(&b.detector))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    findings.dedup();

    let mut detector_counts = BTreeMap::new();
    for f in &findings {
        *detector_counts.entry(f.detector.clone()).or_insert(0) += 1;
    }

    RandomnessReport {
        codehash: analysis.codehash,
        metadata_stripped: analysis.metadata.is_some(),
        exec_len: analysis.exec_len,
        findings,
        detector_counts,
    }
}

pub fn report_json(raw_bytecode: &[u8]) -> String {
    serde_json::to_string_pretty(&analyze_onchain_randomness(raw_bytecode))
        .expect("randomness report serializes")
}

// ---------------------------------------------------------------------------
// Bounded abstract values
// ---------------------------------------------------------------------------

const T_TIMESTAMP: u16 = 1 << 0;
const T_PREVRANDAO: u16 = 1 << 1;
const T_BLOCKHASH: u16 = 1 << 2;
const T_NUMBER: u16 = 1 << 3;
const T_COINBASE: u16 = 1 << 4;
const T_GASLIMIT: u16 = 1 << 5;
const T_BASEFEE: u16 = 1 << 6;

const T_ENTROPY: u16 =
    T_TIMESTAMP | T_PREVRANDAO | T_BLOCKHASH | T_NUMBER | T_COINBASE | T_GASLIMIT | T_BASEFEE;

const MAX_EXPR_DEPTH: u8 = 12;
const MAX_STACK: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Unknown,
    Const([u8; 32], u8),
    Caller,
    Origin,
    Number,
    Timestamp,
    Prevrandao,
    Coinbase,
    GasLimit,
    BaseFee,
    CalldataLoad(Box<Val>),
    Selector,
    SLoad(Box<Val>),
    IsZero(Box<Val>),
    Sub(Box<Val>, Box<Val>),
    Arith(&'static str, Box<Val>, Box<Val>),
    Cmp(CmpOp, Box<Val>, Box<Val>),
    BlockHash(Box<Val>),
    Keccak(Box<Val>, Box<Val>),
    Mod(Box<Val>, Box<Val>),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Val {
    kind: Kind,
    taint: u16,
    prng: bool,
    depth: u8,
}

impl Val {
    fn unknown() -> Self {
        Self {
            kind: Kind::Unknown,
            taint: 0,
            prng: false,
            depth: 0,
        }
    }

    fn constant(word: [u8; 32], imm_len: u8) -> Self {
        Self {
            kind: Kind::Const(word, imm_len),
            taint: 0,
            prng: false,
            depth: 0,
        }
    }

    fn simple(kind: Kind, taint: u16) -> Self {
        Self {
            kind,
            taint,
            prng: false,
            depth: 1,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            Kind::Const(word, _) => {
                if word[..24].iter().any(|&b| b != 0) {
                    return None;
                }
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&word[24..32]);
                Some(u64::from_be_bytes(buf))
            }
            _ => None,
        }
    }

    fn is_zero_const(&self) -> bool {
        matches!(&self.kind, Kind::Const(word, _) if word.iter().all(|&b| b == 0))
    }

    fn wrap(kind: Kind, taint: u16, prng: bool, depth: u8) -> Self {
        if depth > MAX_EXPR_DEPTH {
            Self {
                kind: Kind::Other,
                taint,
                prng,
                depth: MAX_EXPR_DEPTH,
            }
        } else {
            Self {
                kind,
                taint,
                prng,
                depth,
            }
        }
    }

    fn bin(kind: Kind, a: &Val, b: &Val, taint: u16, prng: bool, depth: u8) -> Self {
        Self::wrap(
            kind,
            taint | a.taint | b.taint,
            prng || a.prng || b.prng,
            depth,
        )
    }
}

fn word_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn word_from_imm(imm: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let len = imm.len().min(32);
    out[32 - len..].copy_from_slice(&imm[imm.len() - len..]);
    out
}

// ---------------------------------------------------------------------------
// Function discovery + CFG helpers
// ---------------------------------------------------------------------------

/// Discover `PUSH4 selector` dispatch targets reachable from the contract entry.
fn discover_functions(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeMap<usize, [u8; 4]> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DVal {
        Imm(u64),
        Calldata,
        Selector,
        CondSel([u8; 4]),
        Other,
    }

    let reachable = cfg.reachable_from(0, 4096);
    let mut out = BTreeMap::new();
    let mut entries: BTreeMap<usize, Vec<DVal>> = BTreeMap::new();
    entries.insert(0, Vec::new());
    let mut queue: VecDeque<usize> = VecDeque::new();
    queue.push_back(0);
    let mut budget = 4096usize;

    while let Some(block_pc) = queue.pop_front() {
        if budget == 0 {
            break;
        }
        budget -= 1;
        if !reachable.contains(&block_pc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(mut stack) = entries.get(&block_pc).cloned() else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            let b = insn.opcode.byte;
            match b {
                0x5f => stack.push(DVal::Imm(0)),
                0x60..=0x7f => {
                    stack.push(insn.imm_as_u64().map(DVal::Imm).unwrap_or(DVal::Other));
                }
                0x80..=0x8f => {
                    let n = (b - 0x80 + 1) as usize;
                    let v = if stack.len() >= n {
                        stack[stack.len() - n]
                    } else {
                        DVal::Other
                    };
                    stack.push(v);
                }
                0x90..=0x9f => {
                    let n = (b - 0x90 + 1) as usize;
                    let len = stack.len();
                    if len > n {
                        stack.swap(len - 1, len - 1 - n);
                    }
                }
                0x35 => {
                    // CALLDATALOAD
                    stack.pop();
                    stack.push(DVal::Calldata);
                }
                0x1c => {
                    // SHR: top = shift, second = value
                    let shift = stack.pop().unwrap_or(DVal::Other);
                    let value = stack.pop().unwrap_or(DVal::Other);
                    let sel = match (shift, value) {
                        (DVal::Imm(224), DVal::Calldata) => DVal::Selector,
                        _ => DVal::Other,
                    };
                    stack.push(sel);
                }
                0x14 => {
                    // EQ
                    let a = stack.pop().unwrap_or(DVal::Other);
                    let c = stack.pop().unwrap_or(DVal::Other);
                    let cond = match (a, c) {
                        (DVal::Selector, DVal::Imm(v)) | (DVal::Imm(v), DVal::Selector) => {
                            DVal::CondSel((v as u32).to_be_bytes())
                        }
                        _ => DVal::Other,
                    };
                    stack.push(cond);
                }
                0x57 => {
                    // JUMPI: top = dest, second = condition
                    let dest = stack.pop().unwrap_or(DVal::Other);
                    let cond = stack.pop().unwrap_or(DVal::Other);
                    if let (DVal::CondSel(sel), DVal::Imm(target_pc)) = (cond, dest)
                        && let Ok(target) = usize::try_from(target_pc)
                    {
                        for edge in &block.edges {
                            if matches!(edge.kind, EdgeKind::ConditionalJumpTrue)
                                && edge.target_pc == target
                            {
                                out.entry(target).or_insert(sel);
                            }
                        }
                    }
                }
                _ => {
                    let pops = insn.opcode.inputs as usize;
                    let outs = insn.opcode.outputs as usize;
                    for _ in 0..pops {
                        stack.pop();
                    }
                    for _ in 0..outs {
                        stack.push(DVal::Other);
                    }
                }
            }
            if stack.len() > MAX_STACK {
                stack.remove(0);
            }
        }
        for edge in &block.edges {
            let target = edge.target_pc;
            if target == 0 || !cfg.blocks.contains_key(&target) {
                continue;
            }
            match entries.get_mut(&target) {
                None => {
                    entries.insert(target, stack.clone());
                    queue.push_back(target);
                }
                Some(existing) => {
                    if existing.len() != stack.len() {
                        continue;
                    }
                    let mut changed = false;
                    for (a, b) in existing.iter_mut().zip(stack.iter()) {
                        if a != b && *a != DVal::Other {
                            *a = DVal::Other;
                            changed = true;
                        }
                    }
                    if changed {
                        queue.push_back(target);
                    }
                }
            }
        }
    }
    out
}

fn reachable_function_blocks(
    cfg: &ControlFlowGraph,
    entry: usize,
    stop_entries: &BTreeSet<usize>,
    max_blocks: usize,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if !cfg.blocks.contains_key(&entry) {
        return visited;
    }
    visited.insert(entry);
    queue.push_back(entry);
    while let Some(pc) = queue.pop_front() {
        if visited.len() >= max_blocks {
            break;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if edge.target_pc == 0 {
                    continue;
                }
                if stop_entries.contains(&edge.target_pc) && edge.target_pc != entry {
                    continue;
                }
                if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    visited
}

fn is_revert_block(cfg: &ControlFlowGraph, pc: usize) -> bool {
    is_revert_block_depth(cfg, pc, 0)
}

fn is_revert_block_depth(cfg: &ControlFlowGraph, pc: usize, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    // Follow a single unconditional jump thunk (bounded).
    if block.edges.len() == 1
        && matches!(block.edges[0].kind, EdgeKind::Jump)
        && block.edges[0].target_pc != pc
    {
        return is_revert_block_depth(cfg, block.edges[0].target_pc, depth + 1);
    }
    false
}

// ---------------------------------------------------------------------------
// Abstract interpretation events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PredKind {
    NonZero,
    Zero,
}

#[derive(Debug, Clone)]
struct Guard {
    block_pc: usize,
    insn_idx: usize,
    cond: Val,
    requires: PredKind,
}

#[derive(Debug, Clone)]
struct SStoreEvent {
    block_pc: usize,
    insn_idx: usize,
    pc: usize,
    operands: [Val; 2],
    control_prng: bool,
}

#[derive(Debug, Clone)]
struct CallEvent {
    block_pc: usize,
    insn_idx: usize,
    pc: usize,
    value: Val,
    operands: Vec<Val>,
    control_prng: bool,
}

#[derive(Debug, Clone)]
struct BlockHashEvent {
    block_pc: usize,
    insn_idx: usize,
    pc: usize,
    target: Val,
    result: Val,
}

#[derive(Debug, Clone)]
struct RandomnessUse {
    block_pc: usize,
    insn_idx: usize,
    pc: usize,
}

#[derive(Debug, Clone)]
struct ConsumerEvent {
    block_pc: usize,
    insn_idx: usize,
    pc: usize,
    kind: &'static str,
}

const MAX_MEM_CELLS: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MemoryState {
    taint: u16,
    prng: bool,
}

impl MemoryState {
    fn empty() -> Self {
        Self {
            taint: 0,
            prng: false,
        }
    }
    fn is_empty(&self) -> bool {
        self.taint == 0 && !self.prng
    }
    fn merge(&mut self, other: &Self) -> bool {
        let old_taint = self.taint;
        let old_prng = self.prng;
        self.taint |= other.taint;
        self.prng |= other.prng;
        self.taint != old_taint || self.prng != old_prng
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemoryCell {
    len: u64,
    state: MemoryState,
}

/// Offset-aware memory provenance. Storing `block.timestamp` at one offset
/// must not taint an unrelated mapping `KECCAK256` over a different offset.
#[derive(Debug, Clone, Default)]
struct Memory {
    cells: BTreeMap<u64, MemoryCell>,
    shared: MemoryState,
}

impl Memory {
    fn empty() -> Self {
        Self::default()
    }

    fn collapse(&mut self) {
        let cells = std::mem::take(&mut self.cells);
        for (_, cell) in cells {
            self.shared.merge(&cell.state);
        }
    }

    fn merge_from(&mut self, other: &Self) -> bool {
        let mut changed = self.shared.merge(&other.shared);
        for (&off, cell) in &other.cells {
            match self.cells.get_mut(&off) {
                Some(existing) => {
                    if cell.len > existing.len {
                        existing.len = cell.len;
                        changed = true;
                    }
                    changed |= existing.state.merge(&cell.state);
                }
                None => {
                    self.cells.insert(off, cell.clone());
                    changed = true;
                }
            }
        }
        if self.cells.len() > MAX_MEM_CELLS {
            self.collapse();
            changed = true;
        }
        changed
    }

    fn store(&mut self, offset: Option<u64>, len: u64, state: &MemoryState) {
        if len == 0 {
            return;
        }
        let Some(off) = offset else {
            self.shared.merge(state);
            return;
        };
        let end = off.saturating_add(len);
        let overlapping: Vec<u64> = self
            .cells
            .iter()
            .filter(|(o, cell)| {
                let o = **o;
                let ce = o.saturating_add(cell.len);
                o < end && off < ce
            })
            .map(|(&o, _)| o)
            .collect();
        for o in overlapping {
            if let Some(old) = self.cells.remove(&o) {
                let old_end = o.saturating_add(old.len);
                // Fully overwritten bytes drop their old provenance; partial
                // overwrites conservatively keep old taint in `shared`.
                if !(o >= off && old_end <= end) {
                    self.shared.merge(&old.state);
                }
            }
        }
        if !state.is_empty() {
            self.cells.insert(
                off,
                MemoryCell {
                    len,
                    state: state.clone(),
                },
            );
        }
        if self.cells.len() > MAX_MEM_CELLS {
            self.collapse();
        }
    }

    fn load(&self, offset: Option<u64>, len: Option<u64>) -> MemoryState {
        let mut out = MemoryState::empty();
        let Some(len) = len else {
            out.merge(&self.shared);
            for cell in self.cells.values() {
                out.merge(&cell.state);
            }
            return out;
        };
        if len == 0 {
            return out;
        }
        out.merge(&self.shared);
        let Some(off) = offset else {
            for cell in self.cells.values() {
                out.merge(&cell.state);
            }
            return out;
        };
        let end = off.saturating_add(len);
        for (&co, cell) in &self.cells {
            let ce = co.saturating_add(cell.len);
            if co < end && off < ce {
                out.merge(&cell.state);
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
struct State {
    stack: Vec<Val>,
    memory: Memory,
    control_prng: bool,
}

impl State {
    fn empty() -> Self {
        Self {
            stack: Vec::new(),
            memory: Memory::empty(),
            control_prng: false,
        }
    }

    fn push(&mut self, v: Val) {
        self.stack.push(v);
        if self.stack.len() > MAX_STACK {
            let drain = self.stack.len() - MAX_STACK;
            self.stack.drain(0..drain);
        }
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or_else(Val::unknown)
    }

    fn dup(&mut self, n: usize) {
        let len = self.stack.len();
        let v = if len >= n {
            self.stack[len - n].clone()
        } else {
            Val::unknown()
        };
        self.push(v);
    }

    fn swap(&mut self, n: usize) {
        let len = self.stack.len();
        if len > n {
            self.stack.swap(len - 1, len - 1 - n);
        }
    }

    fn merge_from(&mut self, other: &State) -> bool {
        let mut changed = false;
        if other.stack.len() > self.stack.len() {
            let diff = other.stack.len() - self.stack.len();
            let mut prefix = vec![Val::unknown(); diff];
            prefix.append(&mut self.stack);
            self.stack = prefix;
            changed = true;
        }
        let self_off = self.stack.len() - other.stack.len();
        for (i, ov) in other.stack.iter().enumerate() {
            let sv = &mut self.stack[self_off + i];
            if sv.taint != (sv.taint | ov.taint) || ov.prng && !sv.prng {
                sv.taint |= ov.taint;
                sv.prng |= ov.prng;
                changed = true;
            }
        }
        if self.memory.merge_from(&other.memory) {
            changed = true;
        }
        if other.control_prng && !self.control_prng {
            self.control_prng = true;
            changed = true;
        }
        changed
    }
}

#[derive(Debug, Default)]
struct FunctionFacts {
    entry: usize,
    selector: Option<[u8; 4]>,
    dom_tin: BTreeMap<usize, usize>,
    dom_tout: BTreeMap<usize, usize>,
    guards: Vec<Guard>,
    sstores: Vec<SStoreEvent>,
    calls: Vec<CallEvent>,
    blockhashes: Vec<BlockHashEvent>,
    randomness_uses: Vec<RandomnessUse>,
    consumers: Vec<ConsumerEvent>,
    successors: BTreeMap<usize, Vec<usize>>,
    sload_blocks: BTreeSet<usize>,
    has_blockhash_or_prevrandao: bool,
    has_state_mutation: bool,
    has_value_call: bool,
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: usize,
    stop_entries: &BTreeSet<usize>,
    selector: Option<[u8; 4]>,
) -> FunctionFacts {
    let subset = reachable_function_blocks(cfg, entry, stop_entries, 2048);
    let mut facts = FunctionFacts {
        entry,
        selector,
        ..Default::default()
    };
    for &pc in &subset {
        if let Some(block) = cfg.blocks.get(&pc) {
            let succs: Vec<usize> = block
                .edges
                .iter()
                .filter(|e| subset.contains(&e.target_pc))
                .map(|e| e.target_pc)
                .collect();
            facts.successors.insert(pc, succs);
        }
    }
    if subset.is_empty() {
        return facts;
    }

    let mut entries: BTreeMap<usize, State> = BTreeMap::new();
    entries.insert(entry, State::empty());
    let mut work: VecDeque<usize> = VecDeque::new();
    work.push_back(entry);
    let mut iter_budget = (subset.len() * 3 + 32).min(4096);
    let mut guard_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut sstore_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut call_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut bh_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut use_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut consumer_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();
    queued.insert(entry);

    while let Some(block_pc) = work.pop_front() {
        queued.remove(&block_pc);
        if iter_budget == 0 {
            break;
        }
        iter_budget -= 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(mut state) = entries.get(&block_pc).cloned() else {
            continue;
        };

        for (local_idx, insn) in insns[block.insn_start..block.insn_end].iter().enumerate() {
            step_instruction(
                insn,
                cfg,
                local_idx,
                block_pc,
                &mut state,
                &mut facts,
                &mut guard_seen,
                &mut sstore_seen,
                &mut call_seen,
                &mut bh_seen,
                &mut use_seen,
                &mut consumer_seen,
            );
        }

        for edge in &block.edges {
            let target = edge.target_pc;
            if !subset.contains(&target) {
                continue;
            }
            let changed = match entries.get_mut(&target) {
                Some(existing) => existing.merge_from(&state),
                None => {
                    entries.insert(target, state.clone());
                    true
                }
            };
            if changed && queued.insert(target) {
                work.push_back(target);
            }
        }
    }

    // Compute a dominator tree only when guards exist. Large guard-free
    // contracts stay linear-time, while dominance queries remain O(1).
    if !facts.guards.is_empty() {
        let (tin, tout) = compute_dominator_intervals(entry, &subset, &facts.successors);
        facts.dom_tin = tin;
        facts.dom_tout = tout;
    }
    facts
}

fn compute_dominator_intervals(
    entry: usize,
    subset: &BTreeSet<usize>,
    successors: &BTreeMap<usize, Vec<usize>>,
) -> (BTreeMap<usize, usize>, BTreeMap<usize, usize>) {
    // Reverse postorder via bounded iterative DFS.
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::with_capacity(subset.len());
    let mut stack: Vec<(usize, bool)> = vec![(entry, false)];
    while let Some((pc, expanded)) = stack.pop() {
        if expanded {
            postorder.push(pc);
            continue;
        }
        if !visited.insert(pc) {
            continue;
        }
        stack.push((pc, true));
        if let Some(nexts) = successors.get(&pc) {
            for &next in nexts.iter().rev() {
                if subset.contains(&next) && !visited.contains(&next) {
                    stack.push((next, false));
                }
            }
        }
    }
    postorder.reverse();
    let rpo_idx: BTreeMap<usize, usize> = postorder
        .iter()
        .enumerate()
        .map(|(i, &pc)| (pc, i))
        .collect();

    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in subset {
        preds.entry(pc).or_default();
    }
    for (&pc, nexts) in successors {
        for &next in nexts {
            if subset.contains(&pc) && subset.contains(&next) {
                preds.entry(next).or_default().push(pc);
            }
        }
    }

    let mut idom: BTreeMap<usize, usize> = BTreeMap::new();
    idom.insert(entry, entry);
    let max_rounds = (subset.len() * 2 + 8).min(4096);
    for _ in 0..max_rounds {
        let mut changed = false;
        for &b in &postorder {
            if b == entry {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            for &p in preds.get(&b).into_iter().flatten() {
                if !idom.contains_key(&p) {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => p,
                    Some(cur) => dom_intersect(p, cur, &idom, &rpo_idx),
                });
            }
            if let Some(new_idom) = new_idom
                && idom.get(&b) != Some(&new_idom)
            {
                idom.insert(b, new_idom);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (&node, &parent) in &idom {
        if node != entry {
            children.entry(parent).or_default().push(node);
        }
    }

    // Euler intervals over the dominator tree: guard dominates sink iff
    // tin[guard] <= tin[sink] && tout[sink] <= tout[guard].
    let mut tin = BTreeMap::new();
    let mut tout = BTreeMap::new();
    let mut timer = 0usize;
    let mut dfs: Vec<(usize, bool)> = vec![(entry, false)];
    while let Some((pc, exit)) = dfs.pop() {
        if exit {
            tout.insert(pc, timer);
            timer += 1;
            continue;
        }
        tin.insert(pc, timer);
        timer += 1;
        dfs.push((pc, true));
        if let Some(kids) = children.get(&pc) {
            for &kid in kids.iter().rev() {
                dfs.push((kid, false));
            }
        }
    }
    (tin, tout)
}

fn dom_intersect(
    mut a: usize,
    mut b: usize,
    idom: &BTreeMap<usize, usize>,
    rpo_idx: &BTreeMap<usize, usize>,
) -> usize {
    let mut steps = 0usize;
    while a != b && steps < 8192 {
        steps += 1;
        let ia = rpo_idx.get(&a).copied().unwrap_or(usize::MAX);
        let ib = rpo_idx.get(&b).copied().unwrap_or(usize::MAX);
        if ia > ib {
            if let Some(&p) = idom.get(&a) {
                if p == a {
                    return a;
                }
                a = p;
            } else {
                return b;
            }
        } else if let Some(&p) = idom.get(&b) {
            if p == b {
                return b;
            }
            b = p;
        } else {
            return a;
        }
    }
    a
}

#[allow(clippy::too_many_arguments)]
fn step_instruction(
    insn: &Instruction,
    cfg: &ControlFlowGraph,
    local_idx: usize,
    block_pc: usize,
    state: &mut State,
    facts: &mut FunctionFacts,
    guard_seen: &mut BTreeSet<(usize, usize)>,
    sstore_seen: &mut BTreeSet<(usize, usize)>,
    call_seen: &mut BTreeSet<(usize, usize)>,
    bh_seen: &mut BTreeSet<(usize, usize)>,
    use_seen: &mut BTreeSet<(usize, usize)>,
    consumer_seen: &mut BTreeSet<(usize, usize)>,
) {
    let b = insn.opcode.byte;
    let pc = insn.pc;
    match b {
        0x5f => state.push(Val::constant(word_from_u64(0), 0)),
        0x60..=0x7f => {
            let imm = &insn.immediate;
            let word = word_from_imm(imm);
            let len = imm.len().min(32) as u8;
            state.push(Val::constant(word, len));
        }
        0x80..=0x8f => {
            let n = (b - 0x80 + 1) as usize;
            state.dup(n);
        }
        0x90..=0x9f => {
            let n = (b - 0x90 + 1) as usize;
            state.swap(n);
        }
        0x50 => {
            state.pop();
        }
        // Arithmetic, comparison, bitwise
        0x01..=0x0b | 0x10..=0x1e => {
            step_arith(insn, state);
        }
        0x20 => {
            // KECCAK256
            let offset = state.pop();
            let size = state.pop();
            let mem = state.memory.load(offset.as_u64(), size.as_u64());
            let mem_taint = mem.taint;
            let mem_prng = mem.prng;
            let taint = offset.taint | size.taint | mem_taint;
            let entropy_taint = taint & T_ENTROPY;
            let prng = offset.prng || size.prng || mem_prng || (entropy_taint != 0);
            let depth = offset.depth.max(size.depth).saturating_add(1);
            let extra = if entropy_taint != 0 { T_ENTROPY } else { 0 };
            let key = (block_pc, local_idx);
            if consumer_seen.insert(key) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "KECCAK256",
                });
            }
            state.push(Val::wrap(
                Kind::Keccak(Box::new(offset), Box::new(size)),
                taint | extra,
                prng,
                depth,
            ));
        }
        0x30 => state.push(Val::simple(Kind::Other, 0)), // ADDRESS
        0x31 => {
            state.pop();
            state.push(Val::simple(Kind::Other, 0));
        }
        0x32 => state.push(Val::simple(Kind::Origin, 0)),
        0x33 => state.push(Val::simple(Kind::Caller, 0)),
        0x34 => state.push(Val::simple(Kind::Other, 0)), // CALLVALUE
        0x35 => {
            // CALLDATALOAD
            let off = state.pop();
            state.push(Val::wrap(Kind::CalldataLoad(Box::new(off)), 0, false, 1));
        }
        0x36 => state.push(Val::simple(Kind::Other, 0)), // CALLDATASIZE
        0x37 => {
            // CALLDATACOPY
            state.pop();
            state.pop();
            state.pop();
        }
        0x38 => state.push(Val::simple(Kind::Other, 0)), // CODESIZE
        0x39 => {
            // CODECOPY
            state.pop();
            state.pop();
            state.pop();
        }
        0x3a => state.push(Val::simple(Kind::Other, 0)), // GASPRICE
        0x3b | 0x3f => {
            state.pop();
            state.push(Val::simple(Kind::Other, 0));
        }
        0x3c => {
            state.pop();
            state.pop();
            state.pop();
            state.pop();
        }
        0x3d => state.push(Val::simple(Kind::Other, 0)), // RETURNDATASIZE
        0x3e => {
            // RETURNDATACOPY
            state.pop();
            state.pop();
            state.pop();
        }
        0x40 => {
            // BLOCKHASH
            let target = state.pop();
            let depth = target.depth.saturating_add(1);
            let result = Val::wrap(
                Kind::BlockHash(Box::new(target.clone())),
                T_BLOCKHASH | (target.taint & T_NUMBER),
                false,
                depth,
            );
            let key = (block_pc, local_idx);
            if bh_seen.insert(key) {
                facts.blockhashes.push(BlockHashEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    target,
                    result: result.clone(),
                });
                facts.has_blockhash_or_prevrandao = true;
            }
            state.push(result);
        }
        0x41 => state.push(Val::simple(Kind::Coinbase, T_COINBASE)),
        0x42 => state.push(Val::simple(Kind::Timestamp, T_TIMESTAMP)),
        0x43 => state.push(Val::simple(Kind::Number, T_NUMBER)),
        0x44 => {
            let key = (block_pc, local_idx);
            if use_seen.insert(key) {
                facts.randomness_uses.push(RandomnessUse {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                });
                facts.has_blockhash_or_prevrandao = true;
            }
            state.push(Val::simple(Kind::Prevrandao, T_PREVRANDAO));
        }
        0x45 => state.push(Val::simple(Kind::GasLimit, T_GASLIMIT)),
        0x46 => state.push(Val::simple(Kind::Other, 0)), // CHAINID
        0x47 => state.push(Val::simple(Kind::Other, 0)), // SELFBALANCE
        0x48 => state.push(Val::simple(Kind::BaseFee, T_BASEFEE)),
        0x49 => {
            state.pop();
            state.push(Val::simple(Kind::Other, 0));
        }
        0x4a => state.push(Val::simple(Kind::Other, 0)),
        0x51 => {
            // MLOAD
            let off = state.pop();
            let mem = state.memory.load(off.as_u64(), Some(32));
            let mem_taint = mem.taint;
            let mem_prng = mem.prng;
            let depth = 1;
            state.push(Val::wrap(Kind::Other, mem_taint, mem_prng, depth));
        }
        0x52 | 0x53 => {
            // MSTORE / MSTORE8
            let off = state.pop();
            let value = state.pop();
            let len = if b == 0x52 { 32 } else { 1 };
            state.memory.store(
                off.as_u64(),
                len,
                &MemoryState {
                    taint: value.taint,
                    prng: value.prng,
                },
            );
            let key = (block_pc, local_idx);
            if consumer_seen.insert(key) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "MSTORE",
                });
            }
        }
        0x54 => {
            // SLOAD
            let slot = state.pop();
            facts.sload_blocks.insert(block_pc);
            let depth = slot.depth.saturating_add(1);
            state.push(Val::wrap(Kind::SLoad(Box::new(slot)), 0, false, depth));
        }
        0x55 => {
            // SSTORE
            let key = state.pop();
            let value = state.pop();
            facts.has_state_mutation = true;
            let k = (block_pc, local_idx);
            if sstore_seen.insert(k) {
                facts.sstores.push(SStoreEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    operands: [key, value],
                    control_prng: state.control_prng,
                });
            }
            if consumer_seen.insert(k) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "SSTORE",
                });
            }
        }
        0x56 => {
            state.pop();
        }
        0x57 => {
            // JUMPI: dest = top, condition = second
            let _dest = state.pop();
            let cond = state.pop();
            if cond.prng {
                state.control_prng = true;
            }
            let key = (block_pc, local_idx);
            if guard_seen.insert(key)
                && let Some(block) = cfg.blocks.get(&block_pc)
            {
                let true_target = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpTrue))
                    .map(|e| e.target_pc);
                let false_target = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpFalse))
                    .map(|e| e.target_pc);
                let true_revert = true_target.is_some_and(|t| is_revert_block(cfg, t));
                let false_revert = false_target.is_some_and(|t| is_revert_block(cfg, t));
                let requires = if true_revert && !false_revert {
                    Some(PredKind::Zero)
                } else if false_revert && !true_revert {
                    Some(PredKind::NonZero)
                } else {
                    None
                };
                if let Some(requires) = requires {
                    facts.guards.push(Guard {
                        block_pc,
                        insn_idx: local_idx,
                        cond,
                        requires,
                    });
                }
            }
        }
        0x58 => state.push(Val::simple(Kind::Other, 0)), // PC
        0x59 => state.push(Val::simple(Kind::Other, 0)), // MSIZE
        0x5a => state.push(Val::simple(Kind::Other, 0)), // GAS
        0x5b => {}
        0x5e => {
            // MCOPY
            state.pop();
            state.pop();
            state.pop();
        }
        0xa0..=0xa4 => {
            // LOGn
            let n = (b - 0xa0) as usize;
            state.pop();
            state.pop();
            for _ in 0..n {
                state.pop();
            }
            let key = (block_pc, local_idx);
            if consumer_seen.insert(key) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "LOG",
                });
            }
        }
        0xf0 | 0xf5 => {
            // CREATE / CREATE2
            let n = if b == 0xf5 { 4 } else { 3 };
            for _ in 0..n {
                state.pop();
            }
            state.push(Val::simple(Kind::Other, 0));
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            // CALL / CALLCODE / DELEGATECALL / STATICCALL
            let pops = if b == 0xf1 || b == 0xf2 { 7 } else { 6 };
            let mut popped = Vec::with_capacity(pops);
            for _ in 0..pops {
                popped.push(state.pop());
            }
            // popped[0] = gas, [1] = to, [2] = value (for CALL/CALLCODE)
            let value = if b == 0xf1 || b == 0xf2 {
                popped.get(2).cloned().unwrap_or_else(Val::unknown)
            } else {
                Val::constant(word_from_u64(0), 0)
            };
            if b == 0xf1 && !value.is_zero_const() {
                facts.has_value_call = true;
                facts.has_state_mutation = true;
            }
            let key = (block_pc, local_idx);
            if (b == 0xf1 || b == 0xf2) && call_seen.insert(key) {
                facts.calls.push(CallEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    value,
                    operands: popped,
                    control_prng: state.control_prng,
                });
            }
            if (b == 0xf1 || b == 0xf2) && consumer_seen.insert(key) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "CALL",
                });
            }
            state.push(Val::simple(Kind::Other, 0));
        }
        0xf3 | 0xfd | 0xfe => {
            // RETURN / REVERT / INVALID: terminator.
            if b == 0xf3 {
                let key = (block_pc, local_idx);
                if consumer_seen.insert(key) {
                    facts.consumers.push(ConsumerEvent {
                        block_pc,
                        insn_idx: local_idx,
                        pc,
                        kind: "RETURN",
                    });
                }
            }
        }
        0xff => {
            // SELFDESTRUCT
            state.pop();
            facts.has_state_mutation = true;
            let key = (block_pc, local_idx);
            if consumer_seen.insert(key) {
                facts.consumers.push(ConsumerEvent {
                    block_pc,
                    insn_idx: local_idx,
                    pc,
                    kind: "SELFDESTRUCT",
                });
            }
        }
        _ => {
            let pops = insn.opcode.inputs as usize;
            for _ in 0..pops {
                state.pop();
            }
            let outs = insn.opcode.outputs as usize;
            for _ in 0..outs {
                state.push(Val::unknown());
            }
        }
    }
}

fn step_arith(insn: &Instruction, state: &mut State) {
    let b = insn.opcode.byte;
    match b {
        0x01 => {
            // ADD (kept distinct from other binary ops so strict
            // commitBlock + k block-number guards can be recognized).
            let a = state.pop();
            let c = state.pop();
            let depth = a.depth.max(c.depth).saturating_add(1);
            state.push(Val::bin(
                Kind::Arith("ADD", Box::new(a.clone()), Box::new(c.clone())),
                &a,
                &c,
                0,
                false,
                depth,
            ));
        }
        0x15 => {
            // ISZERO
            let a = state.pop();
            let depth = a.depth.saturating_add(1);
            let prng = a.prng;
            state.push(Val::wrap(Kind::IsZero(Box::new(a)), 0, prng, depth));
        }
        0x19 => {
            // NOT
            let a = state.pop();
            let depth = a.depth.saturating_add(1);
            let prng = a.prng;
            state.push(Val::wrap(
                Kind::Arith("NOT", Box::new(a.clone()), Box::new(a)),
                0,
                prng,
                depth,
            ));
        }
        0x1b..=0x1d => {
            // SHL / SHR / SAR: top = shift, second = value
            let shift = state.pop();
            let value = state.pop();
            let taint = shift.taint | value.taint;
            let prng = shift.prng || value.prng;
            if b == 0x1c && shift.as_u64() == Some(224) {
                // calldataload(0) >> 224 is the 4-byte selector.
                if matches!(value.kind, Kind::CalldataLoad(_)) {
                    state.push(Val::simple(Kind::Selector, 0));
                    return;
                }
            }
            let depth = shift.depth.max(value.depth).saturating_add(1);
            state.push(Val::wrap(
                Kind::Arith("SHIFT", Box::new(shift), Box::new(value)),
                taint,
                prng,
                depth,
            ));
        }
        0x0a => {
            // EXP
            let a = state.pop();
            let c = state.pop();
            let depth = a.depth.max(c.depth).saturating_add(1);
            state.push(Val::bin(
                Kind::Arith("EXP", Box::new(a.clone()), Box::new(c.clone())),
                &a,
                &c,
                0,
                false,
                depth,
            ));
        }
        0x08 | 0x09 => {
            // ADDMOD / MULMOD
            let a = state.pop();
            let c = state.pop();
            let d = state.pop();
            let taint = a.taint | c.taint | d.taint;
            let entropy = taint & T_ENTROPY;
            let prng = a.prng || c.prng || d.prng || entropy != 0;
            let depth = a.depth.max(c.depth).max(d.depth).saturating_add(1);
            let name = if b == 0x08 { "ADDMOD" } else { "MULMOD" };
            state.push(Val::wrap(
                Kind::Arith(name, Box::new(a), Box::new(c)),
                taint,
                prng,
                depth,
            ));
        }
        0x03 | 0x06 | 0x07 => {
            // SUB / MOD / SMOD. SUB is ordinary arithmetic and must not turn
            // block-environment taint into a PRNG (block-delta rewards are a
            // documented clean control). MOD/SMOD are modulo PRNG primitives.
            let a = state.pop();
            let c = state.pop();
            let depth = a.depth.max(c.depth).saturating_add(1);
            let taint = a.taint | c.taint;
            let entropy = taint & T_ENTROPY;
            let prng = if b == 0x03 {
                a.prng || c.prng
            } else {
                a.prng || c.prng || entropy != 0
            };
            let kind = match b {
                0x03 => Kind::Sub(Box::new(a.clone()), Box::new(c.clone())),
                0x06 => Kind::Mod(Box::new(a.clone()), Box::new(c.clone())),
                _ => Kind::Mod(Box::new(a.clone()), Box::new(c.clone())),
            };
            state.push(Val::wrap(kind, taint, prng, depth));
        }
        0x10 | 0x11 | 0x14 => {
            // LT / GT / EQ
            let a = state.pop();
            let c = state.pop();
            let depth = a.depth.max(c.depth).saturating_add(1);
            let op = match b {
                0x10 => CmpOp::Lt,
                0x11 => CmpOp::Gt,
                _ => CmpOp::Eq,
            };
            let prng = a.prng || c.prng;
            state.push(Val::wrap(
                Kind::Cmp(op, Box::new(a), Box::new(c)),
                0,
                prng,
                depth,
            ));
        }
        0x12 | 0x13 => {
            // SLT / SGT (treat as comparison)
            let a = state.pop();
            let c = state.pop();
            let depth = a.depth.max(c.depth).saturating_add(1);
            let op = if b == 0x12 { CmpOp::Lt } else { CmpOp::Gt };
            let prng = a.prng || c.prng;
            state.push(Val::wrap(
                Kind::Cmp(op, Box::new(a), Box::new(c)),
                0,
                prng,
                depth,
            ));
        }
        _ => {
            // Generic binary / unary arithmetic and bitwise operations.
            let unary = matches!(b, 0x1d | 0x1e);
            if unary {
                let a = state.pop();
                let depth = a.depth.saturating_add(1);
                state.push(Val::wrap(
                    Kind::Arith("UNARY", Box::new(a.clone()), Box::new(a.clone())),
                    a.taint,
                    a.prng,
                    depth,
                ));
            } else {
                let a = state.pop();
                let c = state.pop();
                let depth = a.depth.max(c.depth).saturating_add(1);
                state.push(Val::bin(
                    Kind::Arith("BIN", Box::new(a.clone()), Box::new(c.clone())),
                    &a,
                    &c,
                    0,
                    false,
                    depth,
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Polarity-aware guard matching
// ---------------------------------------------------------------------------

fn flip(pred: PredKind) -> PredKind {
    match pred {
        PredKind::NonZero => PredKind::Zero,
        PredKind::Zero => PredKind::NonZero,
    }
}

fn is_number_val(v: &Val) -> bool {
    matches!(v.kind, Kind::Number)
}

fn is_sload_val(v: &Val) -> bool {
    matches!(v.kind, Kind::SLoad(_))
}

fn is_caller_val(v: &Val) -> bool {
    matches!(v.kind, Kind::Caller)
}

fn is_coordinator_val(v: &Val) -> bool {
    match &v.kind {
        // Solidity optimizes leading-zero 20-byte addresses down to PUSH15..PUSH20
        // (or PUSH32 in unoptimized/data contexts), so any nonzero constant works.
        Kind::Const(word, _) => word.iter().any(|&b| b != 0),
        Kind::SLoad(_) => true,
        _ => false,
    }
}

/// Does continuation predicate `(pred, expr)` imply `target != 0`?
fn predicate_implies_nonzero(pred: PredKind, expr: &Val, target: &Val) -> bool {
    match &expr.kind {
        Kind::IsZero(inner) => predicate_implies_nonzero(flip(pred), inner, target),
        Kind::Cmp(CmpOp::Eq, a, b) if a.is_zero_const() => {
            predicate_implies_nonzero(flip(pred), b, target)
        }
        Kind::Cmp(CmpOp::Eq, a, b) if b.is_zero_const() => {
            predicate_implies_nonzero(flip(pred), a, target)
        }
        _ => pred == PredKind::NonZero && expr == target,
    }
}

/// Does continuation predicate imply `msg.sender == vrfCoordinator`?
fn predicate_implies_caller_eq_coordinator(pred: PredKind, expr: &Val) -> bool {
    match &expr.kind {
        Kind::IsZero(inner) => predicate_implies_caller_eq_coordinator(flip(pred), inner),
        Kind::Cmp(CmpOp::Eq, a, b) if a.is_zero_const() || b.is_zero_const() => false,
        Kind::Cmp(CmpOp::Eq, a, b) => {
            if pred != PredKind::NonZero {
                return false;
            }
            (is_caller_val(a) && is_coordinator_val(b))
                || (is_caller_val(b) && is_coordinator_val(a))
        }
        _ => false,
    }
}

/// Match `SLOAD(...) + k` for a constant `k` (either ADD operand order).
fn add_sload_const(v: &Val) -> Option<(Val, u64)> {
    match &v.kind {
        Kind::Arith("ADD", a, b) => {
            if let Some(k) = a.as_u64()
                && is_sload_val(b)
            {
                return Some(((**b).clone(), k));
            }
            if let Some(k) = b.as_u64()
                && is_sload_val(a)
            {
                return Some(((**a).clone(), k));
            }
            None
        }
        _ => None,
    }
}

fn strict_commit_from_gt(pred: PredKind, a: &Val, b: &Val) -> Option<Val> {
    match pred {
        PredKind::NonZero => {
            // condition `a > b` holds
            if is_number_val(a) {
                if is_sload_val(b) {
                    return Some(b.clone());
                }
                if let Some((commit, _k)) = add_sload_const(b) {
                    return Some(commit);
                }
            }
            None
        }
        PredKind::Zero => {
            // condition `a > b` is false: `a <= b`
            if is_number_val(b)
                && let Some((commit, k)) = add_sload_const(a)
                && k >= 1
            {
                return Some(commit);
            }
            None
        }
    }
}

fn strict_commit_from_lt(pred: PredKind, a: &Val, b: &Val) -> Option<Val> {
    match pred {
        PredKind::NonZero => {
            // condition `a < b` holds
            if is_number_val(b) {
                if is_sload_val(a) {
                    return Some(a.clone());
                }
                if let Some((commit, _k)) = add_sload_const(a) {
                    return Some(commit);
                }
            }
            None
        }
        PredKind::Zero => {
            // condition `a < b` is false: `a >= b`
            if is_number_val(a)
                && let Some((commit, k)) = add_sload_const(b)
                && k >= 1
            {
                return Some(commit);
            }
            None
        }
    }
}

/// If the continuation predicate enforces strict `block.number > commitBlock`,
/// return the `commitBlock` expression (an `SLOAD` value).
fn number_gt_commit_guard(pred: PredKind, expr: &Val) -> Option<Val> {
    match &expr.kind {
        Kind::IsZero(inner) => number_gt_commit_guard(flip(pred), inner),
        Kind::Cmp(CmpOp::Eq, a, b) if a.is_zero_const() => number_gt_commit_guard(flip(pred), b),
        Kind::Cmp(CmpOp::Eq, a, b) if b.is_zero_const() => number_gt_commit_guard(flip(pred), a),
        Kind::Cmp(CmpOp::Gt, a, b) => strict_commit_from_gt(pred, a, b),
        Kind::Cmp(CmpOp::Lt, a, b) => strict_commit_from_lt(pred, a, b),
        _ => None,
    }
}

fn is_age_of(v: &Val, target: &Val) -> bool {
    matches!(&v.kind, Kind::Sub(a, b) if is_number_val(a) && b.as_ref() == target)
}

/// Does the continuation predicate upper-bound `SUB(NUMBER, target)` by 256?
fn freshness_implies_le_256(pred: PredKind, expr: &Val, target: &Val) -> bool {
    match &expr.kind {
        Kind::IsZero(inner) => freshness_implies_le_256(flip(pred), inner, target),
        Kind::Cmp(CmpOp::Eq, a, b) if a.is_zero_const() => {
            freshness_implies_le_256(flip(pred), b, target)
        }
        Kind::Cmp(CmpOp::Eq, a, b) if b.is_zero_const() => {
            freshness_implies_le_256(flip(pred), a, target)
        }
        Kind::Cmp(CmpOp::Gt, a, b) => {
            // a > b
            if is_age_of(a, target) {
                if let Some(c) = b.as_u64() {
                    return pred == PredKind::Zero && c <= 256;
                }
            } else if is_age_of(b, target)
                && let Some(c) = a.as_u64()
            {
                return pred == PredKind::NonZero && c <= 257;
            }
            false
        }
        Kind::Cmp(CmpOp::Lt, a, b) => {
            // a < b
            if is_age_of(a, target) {
                if let Some(c) = b.as_u64() {
                    return pred == PredKind::NonZero && c <= 257;
                }
            } else if is_age_of(b, target)
                && let Some(c) = a.as_u64()
            {
                return pred == PredKind::Zero && c <= 256;
            }
            false
        }
        _ => false,
    }
}

fn prev_block_safe(target: &Val) -> bool {
    match &target.kind {
        Kind::Sub(a, b) if is_number_val(a) => {
            matches!(b.as_u64(), Some(k) if (1..=256).contains(&k))
        }
        _ => false,
    }
}

fn guard_dominates(
    facts: &FunctionFacts,
    guard: &Guard,
    sink_block: usize,
    sink_insn_idx: usize,
) -> bool {
    let (Some(&gtin), Some(&gtout)) = (
        facts.dom_tin.get(&guard.block_pc),
        facts.dom_tout.get(&guard.block_pc),
    ) else {
        return false;
    };
    let (Some(&stin), Some(&stout)) = (
        facts.dom_tin.get(&sink_block),
        facts.dom_tout.get(&sink_block),
    ) else {
        return false;
    };
    if !(gtin <= stin && stout <= gtout) {
        return false;
    }
    guard.block_pc != sink_block || guard.insn_idx < sink_insn_idx
}

fn reachable_blocks_from(
    successors: &BTreeMap<usize, Vec<usize>>,
    start: usize,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if visited.len() >= 2048 {
            break;
        }
        if let Some(nexts) = successors.get(&pc) {
            for &n in nexts {
                if visited.insert(n) {
                    queue.push_back(n);
                }
            }
        }
    }
    visited
}

fn zero_guard_covers_blockhash(facts: &FunctionFacts, guard: &Guard, bh: &BlockHashEvent) -> bool {
    if !predicate_implies_nonzero(guard.requires, &guard.cond, &bh.result) {
        return false;
    }
    let reach = reachable_blocks_from(&facts.successors, bh.block_pc);
    let mut saw_consumer = false;
    for c in &facts.consumers {
        let after = if c.block_pc == bh.block_pc {
            c.insn_idx > bh.insn_idx
        } else {
            reach.contains(&c.block_pc)
        };
        if !after {
            continue;
        }
        saw_consumer = true;
        if !guard_dominates(facts, guard, c.block_pc, c.insn_idx) {
            return false;
        }
    }
    saw_consumer
}

// ---------------------------------------------------------------------------
// Finding emission
// ---------------------------------------------------------------------------

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

fn emit_findings(facts: &FunctionFacts, selector: Option<[u8; 4]>, out: &mut Vec<Finding>) {
    let sel_string = selector.map(selector_hex);

    // 1. UnprotectedVrfFulfillmentCallback (Critical).
    if let Some(sel) = selector
        && is_vrf_selector(sel)
        && (facts.has_state_mutation || facts.has_value_call)
    {
        let mut sink_pcs: Vec<usize> = facts.sstores.iter().map(|s| s.pc).collect();
        for call in &facts.calls {
            if !call.value.is_zero_const() {
                sink_pcs.push(call.pc);
            }
        }
        for c in &facts.consumers {
            if c.kind == "SELFDESTRUCT" || c.kind == "CALL" {
                sink_pcs.push(c.pc);
            }
        }
        sink_pcs.sort_unstable();
        let mut has_protected_sink = false;
        let protected: Vec<&Guard> = facts
            .guards
            .iter()
            .filter(|g| predicate_implies_caller_eq_coordinator(g.requires, &g.cond))
            .collect();
        if !protected.is_empty() {
            let mut all_dominated = true;
            for s in &facts.sstores {
                if !protected
                    .iter()
                    .any(|g| guard_dominates(facts, g, s.block_pc, s.insn_idx))
                {
                    all_dominated = false;
                    break;
                }
            }
            if all_dominated {
                for call in &facts.calls {
                    if call.value.is_zero_const() {
                        continue;
                    }
                    if !protected
                        .iter()
                        .any(|g| guard_dominates(facts, g, call.block_pc, call.insn_idx))
                    {
                        all_dominated = false;
                        break;
                    }
                }
            }
            if all_dominated {
                for c in &facts.consumers {
                    if c.kind == "SELFDESTRUCT"
                        && !protected
                            .iter()
                            .any(|g| guard_dominates(facts, g, c.block_pc, c.insn_idx))
                    {
                        all_dominated = false;
                        break;
                    }
                }
            }
            has_protected_sink = all_dominated;
        }
        if !has_protected_sink {
            out.push(Finding {
                detector: "UnprotectedVrfFulfillmentCallback".to_string(),
                severity: "Critical".to_string(),
                pc: sink_pcs.first().copied().unwrap_or(facts.entry),
                selector: sel_string.clone(),
                detail: "VRF fulfillment callback mutates state/pays out without a dominating CALLER == vrfCoordinator guard".to_string(),
            });
        }
    }

    // 2. UncheckedExpiredBlockhashZero (High).
    for bh in &facts.blockhashes {
        if prev_block_safe(&bh.target) {
            continue;
        }
        let zero_guard_ok = facts
            .guards
            .iter()
            .any(|g| zero_guard_covers_blockhash(facts, g, bh));
        let freshness_ok = facts.guards.iter().any(|g| {
            guard_dominates(facts, g, bh.block_pc, bh.insn_idx)
                && freshness_implies_le_256(g.requires, &g.cond, &bh.target)
        });
        if !zero_guard_ok && !freshness_ok {
            out.push(Finding {
                detector: "UncheckedExpiredBlockhashZero".to_string(),
                severity: "High".to_string(),
                pc: bh.pc,
                selector: sel_string.clone(),
                detail: "BLOCKHASH target can exceed 256 blocks without a dominating nonzero-hash check or <=256 freshness bound".to_string(),
            });
        }
    }

    // 3. SameBlockCommitRevealBypass (High).
    if facts.has_blockhash_or_prevrandao && !facts.sload_blocks.is_empty() {
        let strict_guards: Vec<&Guard> = facts
            .guards
            .iter()
            .filter(|g| number_gt_commit_guard(g.requires, &g.cond).is_some())
            .collect();
        let all_randomness_guarded = !strict_guards.is_empty()
            && facts.randomness_uses.iter().all(|u| {
                strict_guards
                    .iter()
                    .any(|g| guard_dominates(facts, g, u.block_pc, u.insn_idx))
            })
            && facts.blockhashes.iter().all(|bh| {
                strict_guards
                    .iter()
                    .any(|g| guard_dominates(facts, g, bh.block_pc, bh.insn_idx))
            });
        if !all_randomness_guarded {
            let pc = facts
                .randomness_uses
                .iter()
                .map(|u| u.pc)
                .chain(facts.blockhashes.iter().map(|b| b.pc))
                .min()
                .unwrap_or(facts.entry);
            out.push(Finding {
                detector: "SameBlockCommitRevealBypass".to_string(),
                severity: "High".to_string(),
                pc,
                selector: sel_string.clone(),
                detail: "commit-reveal reveal uses SLOAD(commitBlock) with BLOCKHASH/PREVRANDAO without a dominating strict block.number > commitBlock guard".to_string(),
            });
        }
    }

    // 4. WeakPredictableOnchainPrng (High; Critical for value-bearing CALL).
    let vrf_exempt = facts.selector.is_some_and(is_vrf_selector);

    let commit_guard_dominates = |block_pc: usize, insn_idx: usize| {
        facts.guards.iter().any(|g| {
            number_gt_commit_guard(g.requires, &g.cond).is_some()
                && guard_dominates(facts, g, block_pc, insn_idx)
        })
    };

    for s in &facts.sstores {
        if vrf_exempt {
            continue;
        }
        let prng_driven = s.operands.iter().any(|v| v.prng) || s.control_prng;
        if prng_driven && !commit_guard_dominates(s.block_pc, s.insn_idx) {
            out.push(Finding {
                detector: "WeakPredictableOnchainPrng".to_string(),
                severity: "High".to_string(),
                pc: s.pc,
                selector: sel_string.clone(),
                detail: "single-transaction block entropy drives KECCAK/MOD result into SSTORE (winner/payout state)".to_string(),
            });
        }
    }
    for call in &facts.calls {
        if vrf_exempt {
            continue;
        }
        let prng_driven =
            call.value.prng || call.operands.iter().any(|v| v.prng) || call.control_prng;
        if !call.value.is_zero_const()
            && prng_driven
            && !commit_guard_dominates(call.block_pc, call.insn_idx)
        {
            out.push(Finding {
                detector: "WeakPredictableOnchainPrng".to_string(),
                severity: "Critical".to_string(),
                pc: call.pc,
                selector: sel_string.clone(),
                detail: "single-transaction block entropy drives KECCAK/MOD result into value-bearing CALL".to_string(),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Tests + tiny assembler/helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct Asm {
        code: Vec<u8>,
        labels: BTreeMap<String, usize>,
        fixups: Vec<(usize, String)>,
    }

    impl Asm {
        fn new() -> Self {
            Self {
                code: Vec::new(),
                labels: BTreeMap::new(),
                fixups: Vec::new(),
            }
        }

        fn op(&mut self, b: u8) {
            self.code.push(b);
        }

        fn push1(&mut self, v: u8) {
            self.op(0x60);
            self.code.push(v);
        }

        fn push2(&mut self, v: u16) {
            self.op(0x61);
            self.code.extend_from_slice(&v.to_be_bytes());
        }

        fn push4(&mut self, sel: [u8; 4]) {
            self.op(0x63);
            self.code.extend_from_slice(&sel);
        }

        fn push20(&mut self, addr: [u8; 20]) {
            self.op(0x73);
            self.code.extend_from_slice(&addr);
        }

        fn push_imm(&mut self, imm: &[u8]) {
            assert!(!imm.is_empty() && imm.len() <= 32);
            self.op(0x5f + imm.len() as u8);
            self.code.extend_from_slice(imm);
        }

        fn push_label(&mut self, label: &str) {
            let pos = self.code.len() + 1;
            self.op(0x61);
            self.code.extend_from_slice(&[0, 0]);
            self.fixups.push((pos, label.to_string()));
        }

        fn label(&mut self, name: &str) {
            self.labels.insert(name.to_string(), self.code.len());
            self.op(0x5b);
        }

        fn finish(mut self) -> Vec<u8> {
            for (pos, label) in self.fixups {
                let target = *self
                    .labels
                    .get(&label)
                    .unwrap_or_else(|| panic!("unresolved test label {label}"));
                assert!(target <= u16::MAX as usize);
                self.code[pos..pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
            }
            self.code
        }
    }

    fn sel(sig: &str) -> [u8; 4] {
        keccak_selector4(sig)
    }

    fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], &str)]) {
        asm.push1(0);
        asm.op(0x35); // CALLDATALOAD
        asm.push1(0xe0);
        asm.op(0x1c); // SHR -> selector
        for (selector, label) in entries {
            asm.op(0x80); // DUP1
            asm.push4(*selector);
            asm.op(0x14); // EQ
            asm.push_label(label);
            asm.op(0x57); // JUMPI
        }
        asm.push1(0);
        asm.push1(0);
        asm.op(0xfd); // REVERT
    }

    fn emit_revert_label(asm: &mut Asm) {
        asm.label("revert");
        asm.push1(0);
        asm.push1(0);
        asm.op(0xfd);
    }

    fn single_function_body(selector: [u8; 4], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[(selector, "fn")]);
        asm.label("fn");
        body(&mut asm);
        asm.op(0x00); // STOP
        emit_revert_label(&mut asm);
        asm.finish()
    }

    fn has_detector(report: &RandomnessReport, name: &str) -> bool {
        report.findings.iter().any(|f| f.detector == name)
    }

    fn count_detector(report: &RandomnessReport, name: &str) -> usize {
        report
            .findings
            .iter()
            .filter(|f| f.detector == name)
            .count()
    }

    fn assert_no_findings(report: &RandomnessReport) {
        assert!(
            report.findings.is_empty(),
            "expected no findings, got {:?}",
            report.findings
        );
    }

    // -----------------------------------------------------------------------
    // Selector verification (self-contained Keccak-256)
    // -----------------------------------------------------------------------

    #[test]
    fn verified_vrf_and_commit_reveal_selectors_keccak() {
        // Values are the first 4 bytes of Keccak-256(signature), not SHA3-256.
        assert_eq!(
            keccak_selector4("rawFulfillRandomWords(uint256,uint256[])"),
            [0x1f, 0xe5, 0x43, 0xe3]
        );
        assert_eq!(
            keccak_selector4("rawFulfillRandomness(bytes32,uint256)"),
            [0x94, 0x98, 0x5d, 0xdd]
        );
        assert_eq!(
            SEL_RAW_FULFILL_RANDOM_WORDS,
            keccak_selector4("rawFulfillRandomWords(uint256,uint256[])")
        );
        assert_eq!(
            SEL_RAW_FULFILL_RANDOMNESS,
            keccak_selector4("rawFulfillRandomness(bytes32,uint256)")
        );
        assert!(is_vrf_selector(keccak_selector4(
            "fulfillRandomWords(uint256,uint256[])"
        )));
        // Every non-VRF selector used in the synthetic fixtures is derived
        // from Keccak-256 of its canonical signature.
        assert_eq!(
            keccak_selector4("fulfillRandomWords(uint256,uint256[])"),
            [0x38, 0xba, 0x46, 0x14]
        );
        assert_eq!(
            keccak_selector4("commit(bytes32)"),
            [0xf1, 0x4f, 0xcb, 0xc8]
        );
        assert_eq!(
            keccak_selector4("reveal(bytes32)"),
            [0x70, 0x1f, 0xd0, 0xf1]
        );
        assert_eq!(
            keccak_selector4("reveal(bytes32,uint256)"),
            [0xa2, 0xd6, 0x61, 0x37]
        );
        assert_eq!(keccak_selector4("play()"), [0x93, 0xe8, 0x4c, 0xd9]);
        assert_eq!(keccak_selector4("spin()"), [0xf0, 0xac, 0xd7, 0xd5]);
        assert_eq!(keccak_selector4("draw()"), [0x0e, 0xec, 0xae, 0x21]);
        for signature in [
            "commit(bytes32)",
            "reveal(bytes32)",
            "reveal(bytes32,uint256)",
            "play()",
            "spin()",
            "draw()",
        ] {
            let s = keccak_selector4(signature);
            assert_ne!(s, [0, 0, 0, 0], "selector for {signature}");
            assert!(!is_vrf_selector(s));
        }
    }

    // -----------------------------------------------------------------------
    // WeakPredictableOnchainPrng
    // -----------------------------------------------------------------------

    #[test]
    fn weak_timestamp_mod_sstore_is_high() {
        let code = single_function_body(sel("spin()"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push1(10);
            a.op(0x06); // MOD
            a.push1(0);
            a.op(0x55); // SSTORE
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "WeakPredictableOnchainPrng")
            .unwrap();
        assert_eq!(f.severity, "High");
    }

    #[test]
    fn weak_timestamp_keccak_via_mstore_is_high() {
        let code = single_function_body(sel("draw()"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push1(0);
            a.op(0x52); // MSTORE(0, timestamp)
            a.push1(0x20);
            a.push1(0);
            a.op(0x20); // KECCAK256(0, 32)
            a.push1(0);
            a.op(0x55); // SSTORE
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
    }

    #[test]
    fn weak_blockhash_prev_mod_is_high_and_not_expired() {
        let code = single_function_body(sel("play()"), |a| {
            a.push1(1);
            a.op(0x43); // NUMBER
            a.op(0x03); // SUB -> NUMBER - 1
            a.op(0x40); // BLOCKHASH
            a.push1(10);
            a.op(0x06); // MOD
            a.push1(0);
            a.op(0x55); // SSTORE
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
        assert_eq!(count_detector(&report, "UncheckedExpiredBlockhashZero"), 0);
    }

    #[test]
    fn weak_prevrandao_mod_sstore_is_high() {
        let code = single_function_body(sel("spin()"), |a| {
            a.op(0x44); // PREVRANDAO / DIFFICULTY
            a.push1(255);
            a.op(0x06); // MOD
            a.push1(0);
            a.op(0x55); // SSTORE
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
    }

    #[test]
    fn weak_prng_value_call_is_critical() {
        let code = single_function_body(sel("draw()"), |a| {
            a.push1(0);
            a.push1(0);
            a.push1(0);
            a.push1(0); // out_size, out_off, in_size, in_off
            a.op(0x42); // TIMESTAMP
            a.push1(10);
            a.op(0x06); // MOD -> prng value
            a.push20([0x22; 20]); // to
            a.push2(50000); // gas
            a.op(0xf1); // CALL
        });
        let report = analyze_onchain_randomness(&code);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "WeakPredictableOnchainPrng")
            .expect("weak prng finding");
        assert_eq!(f.severity, "Critical");
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
    }

    #[test]
    fn weak_prng_branch_control_flow_sstore_is_high() {
        let code = single_function_body(sel("play()"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push1(10);
            a.op(0x06); // MOD -> prng
            a.push1(5);
            a.op(0x11); // GT
            a.push_label("win");
            a.op(0x57); // JUMPI
            a.push1(0);
            a.push1(0);
            a.op(0xfd); // REVERT
            a.label("win");
            a.push1(1);
            a.push1(0);
            a.op(0x55); // SSTORE winner
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "WeakPredictableOnchainPrng"), 1);
    }

    #[test]
    fn clean_timestamp_timelock_deadline_no_finding() {
        let code = single_function_body(sel("commit(bytes32)"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push2(0x0100);
            a.op(0x10); // LT (comparison only)
            a.op(0x15); // ISZERO
            a.push_label("revert");
            a.op(0x57); // JUMPI
            a.push1(1);
            a.push1(0);
            a.op(0x55); // SSTORE timelock state
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_number_block_delta_reward_no_finding() {
        let code = single_function_body(sel("draw()"), |a| {
            a.push1(5);
            a.op(0x54); // SLOAD lastBlock
            a.op(0x43); // NUMBER
            a.op(0x03); // SUB block delta
            a.push2(1000);
            a.op(0x02); // MUL reward
            a.push1(0);
            a.op(0x55); // SSTORE accrued reward
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_log_only_prng_no_finding() {
        let code = single_function_body(sel("spin()"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push1(10);
            a.op(0x06); // MOD
            a.push1(0);
            a.push1(0);
            a.push1(0);
            a.op(0xa1); // LOG1
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    // -----------------------------------------------------------------------
    // UnprotectedVrfFulfillmentCallback
    // -----------------------------------------------------------------------

    fn vrf_contract(selector: [u8; 4], guard: Option<&str>, payout: bool) -> Vec<u8> {
        single_function_body(selector, |a| {
            match guard {
                Some("push20") => {
                    a.op(0x33); // CALLER
                    a.push20([0xaa; 20]);
                    a.op(0x14); // EQ
                    a.op(0x15); // ISZERO
                    a.push_label("revert");
                    a.op(0x57); // JUMPI
                }
                Some("sload") => {
                    a.op(0x33); // CALLER
                    a.push1(7);
                    a.op(0x54); // SLOAD coordinator
                    a.op(0x14); // EQ
                    a.op(0x15); // ISZERO
                    a.push_label("revert");
                    a.op(0x57); // JUMPI
                }
                Some("origin") => {
                    a.op(0x32); // ORIGIN
                    a.push20([0xaa; 20]);
                    a.op(0x14);
                    a.op(0x15);
                    a.push_label("revert");
                    a.op(0x57);
                }
                Some("inverted") => {
                    // require(msg.sender != coordinator)
                    a.op(0x33);
                    a.push20([0xaa; 20]);
                    a.op(0x14); // EQ
                    a.op(0x15); // ISZERO -> !=
                    a.op(0x15); // require -> revert when EQ
                    a.push_label("revert");
                    a.op(0x57);
                }
                _ => {}
            }
            if payout {
                a.push1(0);
                a.push1(0);
                a.push1(0);
                a.push1(0);
                a.push1(1); // value
                a.push20([0xbb; 20]);
                a.push2(50000);
                a.op(0xf1); // CALL
            } else {
                a.push1(1);
                a.push1(0);
                a.op(0x55); // SSTORE winner
            }
            if guard == Some("after_sink") {
                a.op(0x33);
                a.push20([0xaa; 20]);
                a.op(0x14);
                a.op(0x15);
                a.push_label("revert");
                a.op(0x57);
            }
        })
    }

    #[test]
    fn vrf_unprotected_raw_fulfill_random_words_is_critical() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, None, false);
        let report = analyze_onchain_randomness(&code);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "UnprotectedVrfFulfillmentCallback")
            .expect("vrf finding");
        assert_eq!(f.severity, "Critical");
        assert_eq!(f.selector.as_deref(), Some("0x1fe543e3"));
    }

    #[test]
    fn vrf_unprotected_raw_fulfill_randomness_payout_is_critical() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOMNESS, None, true);
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UnprotectedVrfFulfillmentCallback"));
    }

    #[test]
    fn vrf_unprotected_fulfill_random_words_selector_is_critical() {
        let code = vrf_contract(sel("fulfillRandomWords(uint256,uint256[])"), None, false);
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UnprotectedVrfFulfillmentCallback"));
    }

    #[test]
    fn vrf_origin_guard_is_rejected() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, Some("origin"), false);
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UnprotectedVrfFulfillmentCallback"));
    }

    #[test]
    fn vrf_inverted_polarity_guard_is_rejected() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, Some("inverted"), false);
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UnprotectedVrfFulfillmentCallback"));
    }

    #[test]
    fn vrf_after_sink_non_dominating_guard_is_rejected() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, Some("after_sink"), false);
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UnprotectedVrfFulfillmentCallback"));
    }

    #[test]
    fn clean_vrf_consumer_push20_guard_no_finding() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, Some("push20"), false);
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_vrf_consumer_sload_guard_no_finding() {
        let code = vrf_contract(SEL_RAW_FULFILL_RANDOM_WORDS, Some("sload"), true);
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_vrf_callback_without_state_mutation_no_finding() {
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[(SEL_RAW_FULFILL_RANDOM_WORDS, "fn")]);
        asm.label("fn");
        asm.push1(0);
        asm.push1(0);
        asm.op(0xf3); // RETURN constant, no state mutation
        emit_revert_label(&mut asm);
        let report = analyze_onchain_randomness(&asm.finish());
        assert_no_findings(&report);
    }

    // -----------------------------------------------------------------------
    // UncheckedExpiredBlockhashZero
    // -----------------------------------------------------------------------

    #[test]
    fn expired_blockhash_calldata_target_no_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35); // CALLDATALOAD target
            a.op(0x40); // BLOCKHASH
            a.push1(0);
            a.op(0x55); // SSTORE seed
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "UncheckedExpiredBlockhashZero"), 1);
    }

    #[test]
    fn expired_blockhash_sload_target_no_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // SLOAD commitBlock
            a.op(0x40);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UncheckedExpiredBlockhashZero"));
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    #[test]
    fn clean_blockhash_iszero_guard_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x40);
            a.op(0x80); // DUP1
            a.op(0x15); // ISZERO
            a.push_label("revert");
            a.op(0x57);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_blockhash_eq_zero_guard_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x40);
            a.op(0x80); // DUP1
            a.push1(0);
            a.op(0x14); // EQ(hash, 0)
            a.push_label("revert");
            a.op(0x57);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn clean_blockhash_jumpi_ok_then_revert_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x40);
            a.op(0x80); // DUP1
            a.push_label("ok");
            a.op(0x57); // JUMPI(ok) when hash != 0
            a.push1(0);
            a.push1(0);
            a.op(0xfd); // REVERT
            a.label("ok");
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn expired_inverted_zero_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x40);
            a.op(0x80); // DUP1
            a.push_label("revert");
            a.op(0x57); // reverts when hash != 0; allows hash == 0
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UncheckedExpiredBlockhashZero"));
    }

    #[test]
    fn expired_non_dominating_zero_guard_after_sink_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x40);
            a.op(0x80); // DUP1 for sink
            a.push1(0);
            a.op(0x55); // SSTORE before guard
            a.op(0x15); // ISZERO of remaining hash
            a.push_label("revert");
            a.op(0x57);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UncheckedExpiredBlockhashZero"));
    }

    #[test]
    fn clean_blockhash_freshness_bound_le_256_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35); // target
            a.op(0x80); // DUP1
            a.op(0x43); // NUMBER
            a.op(0x03); // SUB -> NUMBER - target
            a.push2(0x0100);
            a.op(0x90); // SWAP1
            a.op(0x11); // GT -> (NUMBER - target) > 256
            a.push_label("revert");
            a.op(0x57); // revert when > 256
            a.op(0x40); // BLOCKHASH
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn expired_freshness_wrong_polarity_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35);
            a.op(0x80);
            a.op(0x43);
            a.op(0x03); // NUMBER - target on top
            a.push2(0x0100);
            a.op(0x11); // GT -> 256 > age (wrong polarity: allows large age)
            a.push_label("revert");
            a.op(0x57);
            a.op(0x40);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "UncheckedExpiredBlockhashZero"));
    }

    #[test]
    fn prev_block_blockhash_is_never_expired() {
        let code = single_function_body(sel("play()"), |a| {
            a.push1(1);
            a.op(0x43);
            a.op(0x03);
            a.op(0x40); // BLOCKHASH(NUMBER - 1)
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "UncheckedExpiredBlockhashZero"), 0);
    }

    // -----------------------------------------------------------------------
    // SameBlockCommitRevealBypass
    // -----------------------------------------------------------------------

    #[test]
    fn sameblock_missing_strict_gt_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // SLOAD commitBlock
            a.op(0x40); // BLOCKHASH
            a.op(0x80);
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57); // zero guard only, no block.number > commitBlock
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "SameBlockCommitRevealBypass"), 1);
        assert_eq!(count_detector(&report, "UncheckedExpiredBlockhashZero"), 0);
    }

    #[test]
    fn sameblock_non_strict_ge_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // commitBlock
            a.op(0x80);
            a.op(0x43);
            a.op(0x10); // LT -> block.number < commitBlock
            a.push_label("revert");
            a.op(0x57); // revert if number < commit => allows number == commit
            a.op(0x40);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    #[test]
    fn sameblock_inverted_polarity_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // commitBlock
            a.op(0x80);
            a.op(0x43);
            a.op(0x90); // SWAP1 -> [commit, number, commit]
            a.op(0x11); // GT -> commitBlock > block.number
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.op(0x40);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    #[test]
    fn sameblock_non_dominating_guard_after_use_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54);
            a.op(0x40); // BLOCKHASH used
            a.push1(0);
            a.op(0x55); // SSTORE before guard
            a.push1(1);
            a.op(0x54);
            a.op(0x43);
            a.op(0x11); // GT(number, commit)
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    #[test]
    fn sameblock_prevrandao_reveal_without_guard_is_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // SLOAD commitBlock
            a.op(0x50); // POP (value ignored)
            a.op(0x44); // PREVRANDAO seed
            a.push1(0);
            a.op(0x55); // SSTORE
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    #[test]
    fn clean_two_step_commit_reveal_no_finding() {
        let mut asm = Asm::new();
        let commit_sel = sel("commit(bytes32)");
        let reveal_sel = sel("reveal(bytes32)");
        emit_dispatcher(&mut asm, &[(commit_sel, "commit"), (reveal_sel, "reveal")]);
        asm.label("commit");
        asm.op(0x43); // NUMBER
        asm.push1(1);
        asm.op(0x55); // SSTORE commitBlock = block.number
        asm.op(0x00);

        asm.label("reveal");
        asm.push1(1);
        asm.op(0x54); // [commit]
        asm.op(0x80); // [commit, commit]
        asm.op(0x43); // [commit, commit, number]
        asm.op(0x11); // GT(number, commit)
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57); // require strict number > commit
        // freshness bound: number - commit <= 256
        asm.op(0x80); // [commit, commit]
        asm.op(0x43); // [commit, commit, number]
        asm.op(0x03); // [commit, age]
        asm.push2(0x0100);
        asm.op(0x90); // SWAP1 -> [commit, 256, age]
        asm.op(0x11); // GT(age, 256)
        asm.push_label("revert");
        asm.op(0x57);
        asm.op(0x40); // BLOCKHASH(commit)
        asm.op(0x80); // DUP1
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57); // require hash != 0
        asm.push1(2);
        asm.op(0x55); // SSTORE seed
        asm.op(0x00);
        emit_revert_label(&mut asm);
        let report = analyze_onchain_randomness(&asm.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn clean_commit_reveal_freshness_only_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80);
            a.op(0x43);
            a.op(0x11); // GT(number, commit)
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.op(0x80);
            a.op(0x43);
            a.op(0x03); // [commit, age]
            a.push2(0x0100);
            a.op(0x90);
            a.op(0x11); // age > 256
            a.push_label("revert");
            a.op(0x57);
            a.op(0x40); // BLOCKHASH (freshness checked, no zero guard)
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    // -----------------------------------------------------------------------
    // Red-team provenance / precision regression tests
    // -----------------------------------------------------------------------

    #[test]
    fn clean_defi_timestamp_deadline_mapping_keccak_calldata_mod_no_finding() {
        let code = single_function_body(sel("deposit()"), |a| {
            // require(block.timestamp <= deadline)
            a.push2(0x0200);
            a.op(0x42); // TIMESTAMP
            a.op(0x11); // GT: timestamp > deadline
            a.op(0x15); // ISZERO
            a.push_label("revert");
            a.op(0x57);
            // balances[msg.sender] = val -> KECCAK256(caller @ 0, slot 5 @ 32)
            a.op(0x33); // CALLER
            a.push1(0);
            a.op(0x52); // MSTORE(0, caller)
            a.push1(5);
            a.push1(0x20);
            a.op(0x52); // MSTORE(0x20, slot)
            a.push1(0x40);
            a.push1(0);
            a.op(0x20); // KECCAK256(0, 64)
            a.push1(4);
            a.op(0x35); // CALLDATALOAD(4)
            a.op(0x90); // SWAP1 -> [value, key]
            a.op(0x55); // SSTORE(key, value)
            // fee = amount % 100 on calldata, never timestamp
            a.push1(100);
            a.push1(4);
            a.op(0x35);
            a.op(0x06); // MOD
            a.push1(1);
            a.op(0x55); // SSTORE(1, fee)
        });
        assert_no_findings(&analyze_onchain_randomness(&code));
    }

    #[test]
    fn clean_timestamp_mstore_unrelated_offset_mapping_keccak_no_finding() {
        let code = single_function_body(sel("deposit()"), |a| {
            // Store timestamp at an unrelated memory offset (0x80).
            a.op(0x42); // TIMESTAMP
            a.push1(0x80);
            a.op(0x52); // MSTORE(0x80, timestamp)
            // Mapping slot hash only reads mem[0..64] (caller + slot).
            a.op(0x33); // CALLER
            a.push1(0);
            a.op(0x52); // MSTORE(0, caller)
            a.push1(5);
            a.push1(0x20);
            a.op(0x52); // MSTORE(0x20, slot)
            a.push1(0x40);
            a.push1(0);
            a.op(0x20); // KECCAK256(0, 64)
            a.push1(0);
            a.op(0x55); // SSTORE(0, mapping_slot)
        });
        assert_no_findings(&analyze_onchain_randomness(&code));
    }

    #[test]
    fn clean_timestamp_div_86400_epoch_no_finding() {
        let code = single_function_body(sel("day()"), |a| {
            a.push_imm(&[0x01, 0x51, 0x80]); // 86400
            a.op(0x42); // TIMESTAMP
            a.op(0x04); // DIV -> timestamp / 86400 (arithmetic epoch, not PRNG)
            a.push1(0);
            a.op(0x55); // SSTORE(0, epoch)
        });
        assert_no_findings(&analyze_onchain_randomness(&code));
    }

    #[test]
    fn clean_expired_freshness_bound_lt_256_ok_no_finding() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80); // [commit, commit]
            a.op(0x43); // NUMBER
            a.op(0x11); // GT(number, commit)
            a.op(0x15); // ISZERO
            a.push_label("revert");
            a.op(0x57); // require strict number > commit
            a.op(0x80);
            a.op(0x43);
            a.op(0x03); // SUB -> age = number - commit
            a.push2(0x0100);
            a.op(0x90); // SWAP1 -> [commit, 256, age]
            a.op(0x10); // LT(age, 256)
            a.push_label("ok");
            a.op(0x57); // jump to ok when age < 256
            a.push1(0);
            a.push1(0);
            a.op(0xfd); // revert when age >= 256
            a.label("ok");
            a.op(0x40); // BLOCKHASH(commit)
            a.push1(0);
            a.op(0x55); // SSTORE(0, hash)
        });
        assert_no_findings(&analyze_onchain_randomness(&code));
    }

    #[test]
    fn expired_freshness_bound_500_too_loose_still_high() {
        // GT(age, 500) -> REVERT only enforces age <= 500, but BLOCKHASH
        // expires above 256, so this must still flag.
        let code_gt = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80);
            a.op(0x43);
            a.op(0x03); // [commit, age]
            a.push2(500);
            a.op(0x90); // [commit, 500, age]
            a.op(0x11); // GT(age, 500)
            a.push_label("revert");
            a.op(0x57); // revert when age > 500
            a.op(0x40); // BLOCKHASH(commit)
            a.push1(0);
            a.op(0x55);
        });
        assert!(has_detector(
            &analyze_onchain_randomness(&code_gt),
            "UncheckedExpiredBlockhashZero"
        ));

        // LT(age, 501) -> OK only enforces age <= 500. Also must flag.
        let code_lt = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(4);
            a.op(0x35); // calldata target
            a.op(0x80);
            a.op(0x43);
            a.op(0x03); // [target, age]
            a.push2(501);
            a.op(0x90); // [target, 501, age]
            a.op(0x10); // LT(age, 501)
            a.push_label("ok");
            a.op(0x57);
            a.push1(0);
            a.push1(0);
            a.op(0xfd);
            a.label("ok");
            a.op(0x40); // BLOCKHASH target
            a.push1(0);
            a.op(0x55);
        });
        assert!(has_detector(
            &analyze_onchain_randomness(&code_lt),
            "UncheckedExpiredBlockhashZero"
        ));
    }

    #[test]
    fn blockhash_prev_256_not_expired_257_expired() {
        let with_distance = |distance: u16| {
            single_function_body(sel("play()"), |a| {
                a.push2(distance);
                a.op(0x43); // NUMBER
                a.op(0x03); // SUB -> NUMBER - distance
                a.op(0x40); // BLOCKHASH
                a.push1(0);
                a.op(0x55); // SSTORE
            })
        };
        let report_256 = analyze_onchain_randomness(&with_distance(256));
        assert_eq!(
            count_detector(&report_256, "UncheckedExpiredBlockhashZero"),
            0
        );
        let report_257 = analyze_onchain_randomness(&with_distance(257));
        assert_eq!(
            count_detector(&report_257, "UncheckedExpiredBlockhashZero"),
            1
        );
    }

    #[test]
    fn clean_sameblock_strict_gt_and_lt_commit_number_guards_no_finding() {
        // Variant 1: GT(NUMBER, commitBlock) -> JUMPI ok.
        let code_gt_ok = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80);
            a.op(0x43);
            a.op(0x11); // GT(number, commit)
            a.push_label("ok");
            a.op(0x57);
            a.push1(0);
            a.push1(0);
            a.op(0xfd);
            a.label("ok");
            a.op(0x40); // BLOCKHASH(commit)
            a.op(0x80);
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.push1(0);
            a.op(0x55);
        });
        assert_no_findings(&analyze_onchain_randomness(&code_gt_ok));

        // Variant 2: LT(commitBlock, NUMBER) -> JUMPI ok.
        let code_lt_ok = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80); // [commit, commit]
            a.op(0x43); // [commit, commit, number]
            a.op(0x90); // [commit, number, commit]
            a.op(0x10); // LT(commit, number)
            a.push_label("ok");
            a.op(0x57);
            a.push1(0);
            a.push1(0);
            a.op(0xfd);
            a.label("ok");
            a.op(0x40); // BLOCKHASH(commit)
            a.op(0x80);
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.push1(0);
            a.op(0x55);
        });
        assert_no_findings(&analyze_onchain_randomness(&code_lt_ok));
    }

    #[test]
    fn clean_sameblock_lt_number_commit_plus_k_revert_no_finding() {
        // require(block.number >= commitBlock + k) for k = 1 and 2 is strict.
        for k in [1u8, 2u8] {
            let code = single_function_body(sel("reveal(bytes32)"), |a| {
                a.push1(1);
                a.op(0x54); // [commit]
                a.op(0x80); // [commit, commit]
                a.push1(k);
                a.op(0x01); // ADD -> commitBlock + k
                a.op(0x43); // NUMBER
                a.op(0x10); // LT(NUMBER, commitBlock + k)
                a.push_label("revert");
                a.op(0x57); // revert when number < commitBlock + k
                a.op(0x40); // BLOCKHASH(commitBlock)
                a.op(0x80);
                a.op(0x15);
                a.push_label("revert");
                a.op(0x57);
                a.push1(0);
                a.op(0x55);
            });
            let report = analyze_onchain_randomness(&code);
            assert_eq!(
                count_detector(&report, "SameBlockCommitRevealBypass"),
                0,
                "k={k}: {:?}",
                report.findings
            );
            assert_no_findings(&report);
        }
    }

    #[test]
    fn sameblock_lt_number_commit_only_ge_guard_still_high() {
        // require(block.number >= commitBlock) allows same-block reveal.
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80); // [commit, commit]
            a.op(0x43); // [commit, commit, number]
            a.op(0x10); // LT(number, commit)
            a.push_label("revert");
            a.op(0x57); // revert when number < commit; allows number == commit
            a.op(0x40); // BLOCKHASH(commit)
            a.op(0x80);
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.push1(0);
            a.op(0x55);
        });
        let report = analyze_onchain_randomness(&code);
        assert_eq!(count_detector(&report, "SameBlockCommitRevealBypass"), 1);
        assert_eq!(count_detector(&report, "UncheckedExpiredBlockhashZero"), 0);
    }

    #[test]
    fn sameblock_strict_guard_after_blockhash_still_high() {
        let code = single_function_body(sel("reveal(bytes32)"), |a| {
            a.push1(1);
            a.op(0x54); // [commit]
            a.op(0x80); // [commit, commit]
            a.op(0x40); // BLOCKHASH(commit) -> [commit, hash]
            a.op(0x90); // SWAP1 -> [hash, commit]
            a.op(0x80); // [hash, commit, commit]
            a.op(0x43); // NUMBER
            a.op(0x11); // GT(number, commit)
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57); // strict guard placed AFTER BLOCKHASH in same block
            a.op(0x50); // POP commit
            a.push1(0);
            a.op(0x55); // SSTORE(0, hash)
        });
        let report = analyze_onchain_randomness(&code);
        assert!(has_detector(&report, "SameBlockCommitRevealBypass"));
    }

    fn guarded_vrf_with_push_imm(imm: &[u8], reverse: bool, jump_ok: bool) -> Vec<u8> {
        single_function_body(SEL_RAW_FULFILL_RANDOM_WORDS, |a| {
            if reverse {
                a.push_imm(imm);
                a.op(0x33); // CALLER
            } else {
                a.op(0x33); // CALLER
                a.push_imm(imm);
            }
            a.op(0x14); // EQ
            if jump_ok {
                a.push_label("ok");
                a.op(0x57); // jump to ok when caller == coordinator
                a.push1(0);
                a.push1(0);
                a.op(0xfd);
                a.label("ok");
            } else {
                a.op(0x15); // ISZERO
                a.push_label("revert");
                a.op(0x57);
            }
            a.push1(1);
            a.push1(0);
            a.op(0x55);
        })
    }

    fn guarded_vrf_with_sload(reverse: bool, jump_ok: bool) -> Vec<u8> {
        single_function_body(SEL_RAW_FULFILL_RANDOM_WORDS, |a| {
            if reverse {
                a.push1(7);
                a.op(0x54); // SLOAD coordinator
                a.op(0x33); // CALLER
            } else {
                a.op(0x33); // CALLER
                a.push1(7);
                a.op(0x54); // SLOAD coordinator
            }
            a.op(0x14); // EQ
            if jump_ok {
                a.push_label("ok");
                a.op(0x57);
                a.push1(0);
                a.push1(0);
                a.op(0xfd);
                a.label("ok");
            } else {
                a.op(0x15);
                a.push_label("revert");
                a.op(0x57);
            }
            a.push1(1);
            a.push1(0);
            a.op(0x55);
        })
    }

    #[test]
    fn clean_vrf_push15_to_push20_and_leading_zero_coordinators_no_finding() {
        for n in 15usize..=20 {
            let imm = vec![0xab; n];
            let code = guarded_vrf_with_push_imm(&imm, false, false);
            let report = analyze_onchain_randomness(&code);
            assert_no_findings(&report);
        }
        // PUSH20 address with four leading zero bytes.
        let mut leading_zero = vec![0u8; 4];
        leading_zero.extend_from_slice(&[0xaa; 16]);
        let report =
            analyze_onchain_randomness(&guarded_vrf_with_push_imm(&leading_zero, false, false));
        assert_no_findings(&report);
    }

    #[test]
    fn clean_vrf_operand_order_and_jump_ok_polarity_no_finding() {
        let imm = [0xaa; 16]; // PUSH16 leading-zero coordinator
        for reverse in [false, true] {
            for jump_ok in [false, true] {
                let code = guarded_vrf_with_push_imm(&imm, reverse, jump_ok);
                let report = analyze_onchain_randomness(&code);
                assert_no_findings(&report);
            }
            for jump_ok in [false, true] {
                let code = guarded_vrf_with_sload(reverse, jump_ok);
                let report = analyze_onchain_randomness(&code);
                assert_no_findings(&report);
            }
        }
    }

    #[test]
    fn clean_vrf_guarded_raw_fulfill_mod_calldata_word_no_finding() {
        let code = single_function_body(SEL_RAW_FULFILL_RANDOM_WORDS, |a| {
            a.op(0x33); // CALLER
            a.push_imm(&[0xaa; 16]); // PUSH16 leading-zero coordinator
            a.op(0x14); // EQ
            a.op(0x15); // ISZERO
            a.push_label("revert");
            a.op(0x57);
            // MOD(calldataRandomWord, N) is not on-chain entropy.
            a.push1(100);
            a.push1(4);
            a.op(0x35); // CALLDATALOAD random word
            a.op(0x06); // MOD
            a.push1(0);
            a.op(0x55); // SSTORE winner
        });
        assert_no_findings(&analyze_onchain_randomness(&code));
    }

    #[test]
    fn cbor_and_unreachable_blockhash_prevrandao_bytes_never_fire() {
        let mut code = clean_timelock_code();
        // Unreachable bytes after the terminating STOP containing 0x40, 0x44 and a VRF selector.
        code.extend_from_slice(&[0x5b, 0x40, 0x44, 0x1f, 0xe5, 0x43, 0xe3, 0x60, 0x00, 0x55]);
        let payload = [
            0x40, 0x44, 0x1f, 0xe5, 0x43, 0xe3, 0x42, 0x60, 0x0a, 0x06, 0x60, 0x00, 0x55,
        ];
        code.extend_from_slice(&cbor_ipfs_tail(&payload));
        let report = analyze_onchain_randomness(&code);
        assert!(report.metadata_stripped);
        assert_no_findings(&report);
    }

    // -----------------------------------------------------------------------
    // Anti-spoof, determinism, adversarial latency
    // -----------------------------------------------------------------------

    fn cbor_ipfs_tail(payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= 23);
        let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's'];
        cbor.push(0x40 + payload.len() as u8);
        cbor.extend_from_slice(payload);
        let len = cbor.len() as u16;
        let mut tail = cbor;
        tail.extend_from_slice(&len.to_be_bytes());
        tail
    }

    fn clean_timelock_code() -> Vec<u8> {
        single_function_body(sel("commit(bytes32)"), |a| {
            a.op(0x42); // TIMESTAMP
            a.push2(0x0100);
            a.op(0x10);
            a.op(0x15);
            a.push_label("revert");
            a.op(0x57);
            a.push1(1);
            a.push1(0);
            a.op(0x55);
        })
    }

    #[test]
    fn cbor_metadata_payload_anti_spoof_no_finding() {
        let mut code = clean_timelock_code();
        // Malicious-looking opcodes/selectors hidden in CBOR metadata bytes.
        let payload = [
            0x42, 0x60, 0x0a, 0x06, 0x60, 0x00, 0x55, // TIMESTAMP MOD SSTORE
            0x1f, 0xe5, 0x43, 0xe3,
        ];
        code.extend_from_slice(&cbor_ipfs_tail(&payload));
        let report = analyze_onchain_randomness(&code);
        assert!(report.metadata_stripped);
        assert_no_findings(&report);
    }

    #[test]
    fn unreachable_data_section_anti_spoof_no_finding() {
        let mut code = clean_timelock_code();
        // Executable-looking malicious bytes after a terminating STOP block.
        code.extend_from_slice(&[
            0x5b, 0x42, 0x60, 0x0a, 0x06, 0x60, 0x00, 0x55, // weak PRNG
            0x1f, 0xe5, 0x43, 0xe3, 0x60, 0x00, 0x55, // fake VRF body
        ]);
        let report = analyze_onchain_randomness(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn push_immediate_data_anti_spoof_no_finding() {
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[(sel("spin()"), "fn")]);
        asm.label("fn");
        // Malicious opcodes embedded inside a PUSH32 immediate, then POP.
        asm.push_imm(&[
            0x42, 0x60, 0x0a, 0x06, 0x60, 0x00, 0x55, 0x40, 0x1f, 0xe5, 0x43, 0xe3, 0x44, 0x00,
            0xff, 0xfe, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb,
        ]);
        asm.op(0x50); // POP
        asm.op(0x00);
        emit_revert_label(&mut asm);
        let report = analyze_onchain_randomness(&asm.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn deterministic_json_report_is_stable() {
        let code = single_function_body(sel("spin()"), |a| {
            a.op(0x42);
            a.push1(10);
            a.op(0x06);
            a.push1(0);
            a.op(0x55);
            a.push1(2);
            a.op(0x40);
            a.push1(1);
            a.op(0x55);
        });
        let j1 = report_json(&code);
        let j2 = report_json(&code);
        assert_eq!(j1, j2);
        let v: serde_json::Value = serde_json::from_str(&j1).unwrap();
        assert!(v["findings"].is_array());
        assert!(
            v["detector_counts"]
                .get("WeakPredictableOnchainPrng")
                .is_some()
        );
        assert!(v["codehash"].as_str().unwrap().starts_with("0x"));
    }

    #[test]
    fn adversarial_24k_latency_bounded_under_one_second() {
        let mut code = Vec::with_capacity(24 * 1024);
        code.push(0x5b); // entry JUMPDEST
        let block = [
            0x5b, 0x60, 0x00, 0x50, 0x60, 0x00, 0x50, 0x60, 0x00, 0x50, 0x60, 0x00, 0x50,
        ];
        while code.len() + block.len() + 8 <= 24 * 1024 {
            // ~1900 reachable basic blocks (below the per-function block cap)
            // with a final PRNG sink, exercising the bounded pass at 24 KiB.
            code.extend_from_slice(&block);
        }
        while code.len() + 8 < 24 * 1024 {
            code.push(0x5b);
        }
        code.extend_from_slice(&[
            0x42, 0x60, 0x0a, 0x06, 0x60, 0x00, 0x55, // TIMESTAMP MOD SSTORE
            0x00, // STOP
        ]);
        assert_eq!(code.len(), 24 * 1024);
        let start = std::time::Instant::now();
        let report = analyze_onchain_randomness(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "24 KiB adversarial analysis took {elapsed:?}"
        );
        assert!(has_detector(&report, "WeakPredictableOnchainPrng"));
    }
}
