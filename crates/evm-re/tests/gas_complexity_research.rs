//! Stage-3 research prototype: static gas lower bounds, natural-loop / OOG-risk analysis,
//! and per-selector cyclomatic-complexity summaries for EVM bytecode.
//!
//! This module is intentionally self-contained inside the integration-test target so it can be
//! evaluated without modifying `crates/evm-re/src/` (zero-conflict research spike for Wave 1).

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::opcode::decode_opcode;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

/// Maximum number of reachable blocks included in one function/CFG analysis.
pub const MAX_REACHABLE_BLOCKS: usize = 4096;
/// Safety cap on dominator fixed-point iterations for adversarial CFGs.
const MAX_DOM_ITERATIONS: usize = 512;
/// Safety cap on reverse-reachability expansion for a single natural loop.
const MAX_LOOP_NODES: usize = 4096;
/// Report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Name of the base-gas schedule used by this prototype.
pub const GAS_SCHEDULE_NAME: &str = "cancun-shanghai";

// ---------------------------------------------------------------------------
// 1. Static opcode gas table + dynamic-cost tags
// ---------------------------------------------------------------------------

/// Dynamic / variable gas components that cannot be bounded by the static base table alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicCostTag {
    StorageRead,
    StorageWrite,
    ExternalCall,
    ContractCreation,
    Hashing,
    Logging,
    Exponent,
    MemoryExpansion,
    Copy,
}

const TAGS_NONE: &[DynamicCostTag] = &[];
const TAGS_SLOAD: &[DynamicCostTag] = &[DynamicCostTag::StorageRead];
const TAGS_SSTORE: &[DynamicCostTag] = &[DynamicCostTag::StorageWrite];
const TAGS_EXP: &[DynamicCostTag] = &[DynamicCostTag::Exponent];
const TAGS_KECCAK: &[DynamicCostTag] = &[DynamicCostTag::Hashing, DynamicCostTag::MemoryExpansion];
const TAGS_LOG: &[DynamicCostTag] = &[DynamicCostTag::Logging, DynamicCostTag::MemoryExpansion];
const TAGS_CREATE: &[DynamicCostTag] = &[
    DynamicCostTag::ContractCreation,
    DynamicCostTag::MemoryExpansion,
];
const TAGS_CALL: &[DynamicCostTag] = &[
    DynamicCostTag::ExternalCall,
    DynamicCostTag::MemoryExpansion,
];
const TAGS_MEMORY: &[DynamicCostTag] = &[DynamicCostTag::MemoryExpansion];
const TAGS_COPY: &[DynamicCostTag] = &[DynamicCostTag::Copy, DynamicCostTag::MemoryExpansion];
const TAGS_RETURN: &[DynamicCostTag] = &[DynamicCostTag::MemoryExpansion];

/// Static base gas cost for a single opcode byte under the Shanghai/Cancun schedule.
///
/// Dynamic components (warm/cold account/storage access, copy words, memory expansion, log
/// topics/data, exponent bytes, call stipend/value transfer, etc.) are exposed through
/// [`dynamic_cost_tags`] instead of being folded into this conservative base cost.
pub fn base_gas(opcode_byte: u8) -> u64 {
    match opcode_byte {
        // 0x00: Stop and arithmetic
        0x00 => 0,
        0x01 => 3,  // ADD
        0x02 => 5,  // MUL
        0x03 => 3,  // SUB
        0x04 => 5,  // DIV
        0x05 => 5,  // SDIV
        0x06 => 5,  // MOD
        0x07 => 5,  // SMOD
        0x08 => 8,  // ADDMOD
        0x09 => 8,  // MULMOD
        0x0a => 10, // EXP (base; dynamic per exponent byte)
        0x0b => 5,  // SIGNEXTEND

        // 0x10: Comparison & bitwise logic (LT..SAR); 0x1e is the post-Cancun CLZ
        // extension present in the repo opcode table (EIP-7939, gas 5).
        0x10..=0x1d => 3,
        0x1e => 5,

        // 0x20: Keccak256 (base; dynamic data words + memory)
        0x20 => 30,

        // 0x30: Environmental information
        0x30 => 2,   // ADDRESS
        0x31 => 100, // BALANCE (warm base)
        0x32 => 2,   // ORIGIN
        0x33 => 2,   // CALLER
        0x34 => 2,   // CALLVALUE
        0x35 => 3,   // CALLDATALOAD
        0x36 => 2,   // CALLDATASIZE
        0x37 => 3,   // CALLDATACOPY
        0x38 => 2,   // CODESIZE
        0x39 => 3,   // CODECOPY
        0x3a => 2,   // GASPRICE
        0x3b => 100, // EXTCODESIZE
        0x3c => 100, // EXTCODECOPY
        0x3d => 2,   // RETURNDATASIZE
        0x3e => 3,   // RETURNDATACOPY
        0x3f => 100, // EXTCODEHASH

        // 0x40: Block information
        0x40 => 20, // BLOCKHASH
        0x41 => 2,  // COINBASE
        0x42 => 2,  // TIMESTAMP
        0x43 => 2,  // NUMBER
        0x44 => 2,  // PREVRANDAO
        0x45 => 2,  // GASLIMIT
        0x46 => 2,  // CHAINID
        0x47 => 5,  // SELFBALANCE
        0x48 => 2,  // BASEFEE
        0x49 => 3,  // BLOBHASH
        0x4a => 2,  // BLOBBASEFEE

        // 0x50: Stack, memory, storage, flow
        0x50 => 2,   // POP
        0x51 => 3,   // MLOAD
        0x52 => 3,   // MSTORE
        0x53 => 3,   // MSTORE8
        0x54 => 100, // SLOAD (warm base)
        0x55 => 100, // SSTORE (base; EIP-2200/2929 dynamic)
        0x56 => 8,   // JUMP
        0x57 => 10,  // JUMPI
        0x58 => 2,   // PC
        0x59 => 2,   // MSIZE
        0x5a => 2,   // GAS
        0x5b => 1,   // JUMPDEST
        0x5c => 100, // TLOAD
        0x5d => 100, // TSTORE
        0x5e => 3,   // MCOPY
        0x5f => 2,   // PUSH0

        // 0x60..0x9f: PUSH1..PUSH32, DUP1..DUP16, SWAP1..SWAP16
        0x60..=0x9f => 3,

        // 0xa0..0xa4: LOG0..LOG4 (375 base + 375 per topic)
        0xa0..=0xa4 => 375 + 375 * u64::from(opcode_byte - 0xa0),

        // 0xf0: System operations
        0xf0 => 32000, // CREATE
        0xf1 => 700,   // CALL
        0xf2 => 700,   // CALLCODE
        0xf3 => 0,     // RETURN
        0xf4 => 700,   // DELEGATECALL
        0xf5 => 32000, // CREATE2
        0xfa => 700,   // STATICCALL
        0xfd => 0,     // REVERT
        0xfe => 0,     // INVALID
        0xff => 5000,  // SELFDESTRUCT (base)

        _ => 0,
    }
}

/// Dynamic-cost tags associated with an opcode byte.
pub fn dynamic_cost_tags(opcode_byte: u8) -> &'static [DynamicCostTag] {
    match opcode_byte {
        0x54 | 0x5c => TAGS_SLOAD,
        0x55 | 0x5d => TAGS_SSTORE,
        0x0a => TAGS_EXP,
        0x20 => TAGS_KECCAK,
        0xa0..=0xa4 => TAGS_LOG,
        0xf0 | 0xf5 => TAGS_CREATE,
        0xf1 | 0xf2 | 0xf4 | 0xfa => TAGS_CALL,
        0x51..=0x53 => TAGS_MEMORY,
        0x37 | 0x39 | 0x3c | 0x3e | 0x5e => TAGS_COPY,
        0xf3 | 0xfd => TAGS_RETURN,
        _ => TAGS_NONE,
    }
}

/// True when the opcode carries at least one dynamic-cost tag.
pub fn has_dynamic_cost(opcode_byte: u8) -> bool {
    !dynamic_cost_tags(opcode_byte).is_empty()
}

/// Deterministic base-gas cost of a basic block's instruction slice.
pub fn block_base_gas(insns: &[Instruction], block: &evm_re::cfg::BasicBlock) -> u64 {
    insns
        .get(block.insn_start..block.insn_end)
        .unwrap_or(&[])
        .iter()
        .fold(0u64, |acc, insn| {
            acc.saturating_add(base_gas(insn.opcode.byte))
        })
}

// ---------------------------------------------------------------------------
// 2. Report data structures
// ---------------------------------------------------------------------------

/// Static classification of a natural loop's iteration bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LoopBound {
    /// Loop condition compares against a constant pushed in the loop condition block.
    ConstantBounded,
    /// Loop condition derives from `CALLDATASIZE` / `CALLDATALOAD`.
    CalldataBounded,
    /// Loop condition derives from `SLOAD` (unbounded storage array / mapping growth risk).
    StorageBounded,
    /// No static bound source could be proven (including irreducible CFG cycles).
    UnknownUnbounded,
}

/// Severity of an OOG / gas-griefing finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskSeverity {
    High,
    Medium,
    Low,
}

/// Per-loop summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopInfo {
    /// Back-edge target (natural-loop header). For irreducible SCCs, the minimum PC in the SCC.
    pub header_pc: usize,
    /// Sorted PCs of all basic blocks that belong to this loop.
    pub loop_pcs: Vec<usize>,
    /// Sorted PCs of latch blocks (back-edge sources). Empty for irreducible SCCs.
    pub latch_pcs: Vec<usize>,
    /// Bound classification.
    pub bound: LoopBound,
    /// Constant limit extracted from the condition block, when recognized.
    pub constant_bound: Option<u64>,
    /// True when this loop came from an irreducible SCC rather than a dominator back edge.
    pub irreducible: bool,
    /// Nesting depth (1 = outermost).
    pub nesting_depth: usize,
    /// Header PC of the immediately enclosing loop, when nested.
    pub parent_header: Option<usize>,
    /// Counts of expensive/stateful opcodes appearing anywhere in the loop body.
    pub expensive_opcodes: BTreeMap<String, usize>,
}

/// OOG / gas-griefing risk finding for a loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OogRiskFinding {
    pub loop_header_pc: usize,
    pub bound: LoopBound,
    pub severity: RiskSeverity,
    /// Risk-triggering opcodes (`SSTORE`, CALL-family, LOG-family) found in the loop.
    pub opcodes: Vec<String>,
    pub reason: String,
}

/// Per-selector (or fallback) CFG/gas/complexity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionGasSummary {
    /// Recovered 4-byte selector (`0x` + 8 hex chars), if any.
    pub selector: Option<String>,
    /// Stable label: the selector string, `"fallback"`, or `"entry"`.
    pub label: String,
    pub entry_pc: usize,
    pub reachable_blocks: usize,
    /// Unique reachable block-to-block CFG edges.
    pub reachable_edges: usize,
    /// McCabe cyclomatic complexity: `E - N + 2` (0 for an empty function graph).
    pub cyclomatic_complexity: usize,
    /// Longest path depth measured in nodes of the SCC condensation DAG.
    pub max_cfg_depth: usize,
    /// True when the reachable CFG has no cycles.
    pub is_acyclic: bool,
    /// Shortest-path gas lower bound from entry to a non-revert terminal block (falls back to
    /// revert terminals only when no normal exit is reachable).
    pub min_gas_lower_bound: Option<u64>,
    /// Exact worst-case acyclic path gas; `None` when the reachable CFG contains a cycle.
    pub max_acyclic_gas: Option<u64>,
    /// Base gas of each reachable block, keyed by block start PC.
    pub block_gas: BTreeMap<usize, u64>,
    /// Natural loops (plus irreducible SCC cycles) reachable from the entry point.
    pub loops: Vec<LoopInfo>,
    /// OOG / gas-griefing findings in this function.
    pub oog_findings: Vec<OogRiskFinding>,
    /// True when reachable-block analysis hit [`MAX_REACHABLE_BLOCKS`].
    pub truncated: bool,
}

/// Complete deterministic report for one runtime bytecode blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasComplexityReport {
    pub schema_version: u32,
    pub gas_schedule: String,
    pub bytecode_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub total_cfg_blocks: usize,
    pub functions: Vec<FunctionGasSummary>,
    pub truncated: bool,
}

impl GasComplexityReport {
    /// Deterministic pretty-printed JSON report.
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("report contains only serializable primitives")
    }
}

// ---------------------------------------------------------------------------
// 3. Reachable subgraph, dominators, SCCs, natural loops
// ---------------------------------------------------------------------------

struct Subgraph {
    nodes: Vec<usize>,
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
    edge_count: usize,
    entry_idx: Option<usize>,
    truncated: bool,
}

impl Subgraph {
    fn from_cfg(cfg: &ControlFlowGraph, entry_pc: usize) -> Self {
        let mut nodes = Vec::new();
        let mut truncated = false;
        if cfg.blocks.contains_key(&entry_pc) {
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            visited.insert(entry_pc);
            queue.push_back(entry_pc);
            while let Some(pc) = queue.pop_front() {
                if nodes.len() >= MAX_REACHABLE_BLOCKS {
                    truncated = true;
                    break;
                }
                nodes.push(pc);
                if let Some(block) = cfg.blocks.get(&pc) {
                    let mut targets: Vec<usize> = block
                        .edges
                        .iter()
                        .map(|edge| edge.target_pc)
                        .filter(|target| cfg.blocks.contains_key(target))
                        .collect();
                    targets.sort_unstable();
                    targets.dedup();
                    for target in targets {
                        if visited.insert(target) {
                            queue.push_back(target);
                        }
                    }
                }
            }
            if !truncated && visited.len() > nodes.len() {
                truncated = true;
            }
        }
        nodes.sort_unstable();
        let index: BTreeMap<usize, usize> = nodes
            .iter()
            .enumerate()
            .map(|(idx, &pc)| (pc, idx))
            .collect();
        let mut succ = vec![Vec::new(); nodes.len()];
        let mut pred = vec![Vec::new(); nodes.len()];
        let mut edge_count = 0usize;
        for (u, &pc) in nodes.iter().enumerate() {
            if let Some(block) = cfg.blocks.get(&pc) {
                let mut targets = BTreeSet::new();
                for edge in &block.edges {
                    if let Some(&v) = index.get(&edge.target_pc) {
                        targets.insert(v);
                    }
                }
                for v in targets {
                    succ[u].push(v);
                    pred[v].push(u);
                    edge_count += 1;
                }
            }
        }
        let entry_idx = index.get(&entry_pc).copied();
        Self {
            nodes,
            succ,
            pred,
            edge_count,
            entry_idx,
            truncated,
        }
    }
}

fn bitset_init_all(n: usize) -> Vec<u64> {
    let words = n.div_ceil(64);
    let mut bits = vec![u64::MAX; words];
    if words > 0 && !n.is_multiple_of(64) {
        let rem = n % 64;
        bits[words - 1] = (1u64 << rem) - 1;
    }
    bits
}

fn bitset_test(bits: &[u64], idx: usize) -> bool {
    bits.get(idx / 64)
        .is_some_and(|word| (word >> (idx % 64)) & 1 != 0)
}

fn bitset_set(bits: &mut [u64], idx: usize) {
    if let Some(word) = bits.get_mut(idx / 64) {
        *word |= 1u64 << (idx % 64);
    }
}

fn bitset_intersect_into(dst: &mut [u64], src: &[u64]) {
    for (a, b) in dst.iter_mut().zip(src.iter()) {
        *a &= *b;
    }
}

fn bitset_copy_into(dst: &mut [u64], src: &[u64]) {
    dst.copy_from_slice(src);
}

/// Iterative dominator sets over the reachable subgraph (entry dominates all reachable nodes).
fn compute_dominators(sg: &Subgraph) -> Vec<Vec<u64>> {
    let n = sg.nodes.len();
    if n == 0 || sg.entry_idx.is_none() {
        return Vec::new();
    }
    let entry = sg.entry_idx.unwrap_or(0);
    let words = n.div_ceil(64);
    let mut dom = vec![bitset_init_all(n); n];
    // RPO ordering for fast convergence.
    let mut order = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    let mut stack: Vec<(usize, usize)> = vec![(entry, 0)];
    visited[entry] = true;
    while let Some((u, next_child)) = stack.last_mut() {
        if *next_child < sg.succ[*u].len() {
            let v = sg.succ[*u][*next_child];
            *next_child += 1;
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            order.push(*u);
            stack.pop();
        }
    }
    order.reverse(); // reverse postorder

    for d in &mut dom {
        d.fill(0);
    }
    // Entry starts as {entry}; every other node starts as "all" before the first pass.
    let all = bitset_init_all(n);
    for (idx, d) in dom.iter_mut().enumerate() {
        if idx == entry {
            bitset_set(d, entry);
        } else {
            bitset_copy_into(d, &all);
        }
    }

    for _ in 0..MAX_DOM_ITERATIONS {
        let mut changed = false;
        for &v in &order {
            if v == entry {
                continue;
            }
            let mut new_dom = vec![u64::MAX; words];
            if sg.pred[v].is_empty() {
                new_dom.fill(0);
            } else {
                bitset_copy_into(&mut new_dom, &dom[sg.pred[v][0]]);
                for &p in &sg.pred[v][1..] {
                    bitset_intersect_into(&mut new_dom, &dom[p]);
                }
            }
            bitset_set(&mut new_dom, v);
            if new_dom != dom[v] {
                dom[v] = new_dom;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}

/// Kosaraju SCCs over the reachable subgraph. Returns components sorted by minimum PC.
fn compute_sccs(sg: &Subgraph) -> Vec<Vec<usize>> {
    let n = sg.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    // First pass: finishing order on succ.
    let mut visited = vec![false; n];
    let mut finish = Vec::with_capacity(n);
    for start in 0..n {
        if visited[start] {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        visited[start] = true;
        while let Some((u, next_child)) = stack.last_mut() {
            if *next_child < sg.succ[*u].len() {
                let v = sg.succ[*u][*next_child];
                *next_child += 1;
                if !visited[v] {
                    visited[v] = true;
                    stack.push((v, 0));
                }
            } else {
                finish.push(*u);
                stack.pop();
            }
        }
    }
    // Second pass: reverse DFS on pred in decreasing finish order.
    let mut component_of = vec![usize::MAX; n];
    let mut comps: Vec<Vec<usize>> = Vec::new();
    for &start in finish.iter().rev() {
        if component_of[start] != usize::MAX {
            continue;
        }
        let comp_id = comps.len();
        let mut comp = Vec::new();
        let mut stack = vec![start];
        component_of[start] = comp_id;
        while let Some(u) = stack.pop() {
            comp.push(u);
            for &p in &sg.pred[u] {
                if component_of[p] == usize::MAX {
                    component_of[p] = comp_id;
                    stack.push(p);
                }
            }
        }
        comp.sort_unstable();
        comps.push(comp);
    }
    comps.sort_by_key(|comp| comp.iter().map(|&i| sg.nodes[i]).min().unwrap_or(0));
    comps
}

/// Longest path depth in the SCC condensation DAG (depth counted in supernodes).
fn max_dag_depth(sg: &Subgraph, comps: &[Vec<usize>], component_of: &[usize]) -> usize {
    if sg.nodes.is_empty() {
        return 0;
    }
    let entry = match sg.entry_idx {
        Some(e) => e,
        None => return 0,
    };
    let comp_count = comps.len();
    let mut dag_succ: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); comp_count];
    let mut indegree = vec![0usize; comp_count];
    for (u, targets) in sg.succ.iter().enumerate() {
        let cu = component_of[u];
        for &v in targets {
            let cv = component_of[v];
            if cu != cv && dag_succ[cu].insert(cv) {
                indegree[cv] += 1;
            }
        }
    }
    let mut queue: VecDeque<usize> = (0..comp_count).filter(|&c| indegree[c] == 0).collect();
    let mut topo = Vec::with_capacity(comp_count);
    while let Some(c) = queue.pop_front() {
        topo.push(c);
        let next: Vec<usize> = dag_succ[c].iter().copied().collect();
        for n in next {
            indegree[n] -= 1;
            if indegree[n] == 0 {
                queue.push_back(n);
            }
        }
    }
    let entry_comp = component_of[entry];
    let mut depth = vec![0usize; comp_count];
    depth[entry_comp] = 1;
    for c in topo {
        if depth[c] == 0 {
            continue;
        }
        for &n in &dag_succ[c] {
            depth[n] = depth[n].max(depth[c] + 1);
        }
    }
    depth.into_iter().max().unwrap_or(0)
}

/// Natural loop node sets keyed by header index, from dominator back edges.
fn natural_loops(
    sg: &Subgraph,
    dom: &[Vec<u64>],
) -> BTreeMap<usize, (BTreeSet<usize>, BTreeSet<usize>)> {
    // First group all latches by back-edge target (header).
    let mut latches_by_header: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (u, targets) in sg.succ.iter().enumerate() {
        for &v in targets {
            // Back edge u -> v when v dominates u.
            if bitset_test(&dom[u], v) {
                latches_by_header.entry(v).or_default().insert(u);
            }
        }
    }
    // One reverse-reachability expansion per header (linear in loop size).
    let mut grouped: BTreeMap<usize, (BTreeSet<usize>, BTreeSet<usize>)> = BTreeMap::new();
    for (header, latches) in latches_by_header {
        let mut pcs = BTreeSet::new();
        pcs.insert(header);
        let mut seen = BTreeSet::new();
        let mut reverse_stack: Vec<usize> = Vec::new();
        for &latch in &latches {
            if seen.insert(latch) {
                reverse_stack.push(latch);
            }
        }
        while let Some(x) = reverse_stack.pop() {
            if x != header {
                if pcs.len() >= MAX_LOOP_NODES {
                    break;
                }
                pcs.insert(x);
                for &p in &sg.pred[x] {
                    if p != header && seen.insert(p) {
                        reverse_stack.push(p);
                    }
                }
            }
        }
        grouped.insert(header, (pcs, latches));
    }
    grouped
}

// ---------------------------------------------------------------------------
// 4. Loop bound classification + OOG-risk detection
// ---------------------------------------------------------------------------

struct ConditionSignals {
    has_sload: bool,
    has_calldata: bool,
    constant_bound: Option<u64>,
}

fn condition_block_signals(
    insns: &[Instruction],
    block: &evm_re::cfg::BasicBlock,
) -> ConditionSignals {
    let slice = &insns[block.insn_start..block.insn_end];
    let core_end = if slice.last().is_some_and(|i| i.opcode.byte == 0x57) {
        let mut end = slice.len() - 1;
        if end > 0 && slice[end - 1].opcode.is_push() {
            end -= 1; // exclude static JUMPI destination push
        }
        end
    } else {
        slice.len()
    };
    let mut core = &slice[..core_end];
    if core.is_empty()
        && slice.len() > core_end
        && slice.last().is_some_and(|i| i.opcode.byte == 0x57)
    {
        // Condition may use a PUSH destination only; fall back to full block excluding JUMPI.
        core = &slice[..slice.len() - 1];
    }
    let has_sload = core.iter().any(|i| i.opcode.byte == 0x54);
    let has_calldata = core.iter().any(|i| matches!(i.opcode.byte, 0x35 | 0x36));
    let has_compare = core.iter().any(|i| matches!(i.opcode.byte, 0x10..=0x14));
    let mut constant_bound = None;
    if has_compare {
        let mut max_push: Option<u64> = None;
        for insn in core {
            if insn.opcode.is_push()
                && let Some(value) = insn.imm_as_u64()
            {
                max_push = Some(max_push.map_or(value, |cur| cur.max(value)));
            }
        }
        constant_bound = max_push;
    }
    ConditionSignals {
        has_sload,
        has_calldata,
        constant_bound,
    }
}

fn classify_loop_bound(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    loop_pcs: &BTreeSet<usize>,
    header_pc: usize,
    latches: &BTreeSet<usize>,
) -> (LoopBound, Option<u64>) {
    // The loop's own condition lives in the header block or a latch block. Do not let nested
    // inner-loop condition blocks override the outer loop's bound.
    let mut condition_pcs: Vec<usize> = Vec::new();
    if loop_pcs.contains(&header_pc) {
        condition_pcs.push(header_pc);
    }
    for &latch in latches {
        if loop_pcs.contains(&latch) && !condition_pcs.contains(&latch) {
            condition_pcs.push(latch);
        }
    }

    let mut any_sload = false;
    let mut any_calldata = false;
    let mut constant_bound: Option<u64> = None;
    for &pc in &condition_pcs {
        if let Some(block) = cfg.blocks.get(&pc) {
            let sig = condition_block_signals(insns, block);
            any_sload |= sig.has_sload;
            any_calldata |= sig.has_calldata;
            if let Some(value) = sig.constant_bound {
                constant_bound = Some(constant_bound.map_or(value, |cur| cur.max(value)));
            }
        }
    }
    if any_sload {
        return (LoopBound::StorageBounded, None);
    }
    if any_calldata {
        return (LoopBound::CalldataBounded, None);
    }
    if let Some(value) = constant_bound {
        return (LoopBound::ConstantBounded, Some(value));
    }

    // Fallback: inspect every loop block (e.g., condition split across fallthrough blocks).
    for &pc in loop_pcs {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let sig = condition_block_signals(insns, block);
        if sig.has_sload {
            return (LoopBound::StorageBounded, None);
        }
        if sig.has_calldata {
            return (LoopBound::CalldataBounded, None);
        }
        if let Some(value) = sig.constant_bound {
            constant_bound = Some(constant_bound.map_or(value, |cur| cur.max(value)));
        }
    }
    if let Some(value) = constant_bound {
        return (LoopBound::ConstantBounded, Some(value));
    }
    (LoopBound::UnknownUnbounded, None)
}

fn expensive_loop_opcode(byte: u8) -> bool {
    matches!(
        byte,
        0x0a | 0x20 | 0x54 | 0x55 | 0x5a | 0x5c | 0x5d | 0xa0
            ..=0xa4 | 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa | 0xff
    )
}

fn risky_opcode_category(byte: u8) -> Option<&'static str> {
    match byte {
        0x55 => Some("SSTORE"),
        0xf1 | 0xf2 | 0xf4 | 0xfa => Some("CALL"),
        0xa0..=0xa4 => Some("LOG"),
        0xf0 | 0xf5 => Some("CREATE"),
        0xff => Some("SELFDESTRUCT"),
        _ => None,
    }
}

fn severity_for(bound: LoopBound, categories: &BTreeSet<&'static str>) -> Option<RiskSeverity> {
    if categories.is_empty() {
        return match bound {
            LoopBound::UnknownUnbounded => Some(RiskSeverity::Medium),
            _ => None,
        };
    }
    let has_state_mutation = categories
        .iter()
        .any(|category| matches!(*category, "SSTORE" | "CALL" | "CREATE" | "SELFDESTRUCT"));
    match bound {
        LoopBound::ConstantBounded => Some(RiskSeverity::Low),
        LoopBound::StorageBounded => Some(RiskSeverity::High),
        LoopBound::CalldataBounded | LoopBound::UnknownUnbounded => {
            if has_state_mutation {
                Some(RiskSeverity::High)
            } else {
                Some(RiskSeverity::Medium)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Per-function analysis
// ---------------------------------------------------------------------------

/// Analyze one entry point (selector body, fallback, or standalone code) on already-decoded code.
pub fn analyze_function_entry(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    selector: Option<String>,
    label: impl Into<String>,
) -> Option<FunctionGasSummary> {
    if !cfg.blocks.contains_key(&entry_pc) {
        return None;
    }
    let label = label.into();
    let sg = Subgraph::from_cfg(cfg, entry_pc);
    if sg.nodes.is_empty() {
        return None;
    }
    let cyclomatic_complexity = (sg.edge_count + 2).saturating_sub(sg.nodes.len()).max(1);
    let block_gas: BTreeMap<usize, u64> = sg
        .nodes
        .iter()
        .filter_map(|&pc| {
            cfg.blocks
                .get(&pc)
                .map(|block| (pc, block_base_gas(insns, block)))
        })
        .collect();

    // SCCs first: reused for both cycle detection and condensation DAG depth.
    let comps = compute_sccs(&sg);
    let mut component_of = vec![usize::MAX; sg.nodes.len()];
    for (cid, comp) in comps.iter().enumerate() {
        for &idx in comp {
            component_of[idx] = cid;
        }
    }
    let cyclic = comps
        .iter()
        .any(|comp| comp.len() > 1 || comp.iter().any(|&idx| sg.succ[idx].contains(&idx)));

    // Gas path bounds.
    let entry_idx = sg.entry_idx.unwrap_or(0);
    let min_gas_lower_bound = shortest_exit_gas(&sg, entry_idx, &block_gas, cfg);
    let max_acyclic_gas = if cyclic {
        None
    } else {
        longest_dag_path_gas(&sg, entry_idx, &block_gas)
    };
    let max_cfg_depth = max_dag_depth(&sg, &comps, &component_of);

    // Natural loops via dominators.
    let dom = compute_dominators(&sg);
    let grouped = natural_loops(&sg, &dom);

    struct RawLoop {
        header_idx: usize,
        pcs: BTreeSet<usize>,
        latches: BTreeSet<usize>,
        irreducible: bool,
    }
    let mut raw_loops: Vec<RawLoop> = Vec::new();
    let mut covered: BTreeSet<usize> = BTreeSet::new();
    for (header_idx, (pcs_idx, latch_idx)) in grouped {
        let pcs: BTreeSet<usize> = pcs_idx.iter().map(|&i| sg.nodes[i]).collect();
        let latches: BTreeSet<usize> = latch_idx.iter().map(|&i| sg.nodes[i]).collect();
        covered.extend(pcs_idx);
        raw_loops.push(RawLoop {
            header_idx,
            pcs,
            latches,
            irreducible: false,
        });
    }

    // Detect irreducible SCC cycles not covered by any natural loop.
    for comp in &comps {
        let comp_cyclic = comp.len() > 1 || comp.iter().any(|&idx| sg.succ[idx].contains(&idx));
        if !comp_cyclic {
            continue;
        }
        let all_covered = comp.iter().all(|idx| covered.contains(idx));
        if all_covered {
            continue;
        }
        let header_idx = *comp.iter().min().unwrap_or(&0);
        let pcs: BTreeSet<usize> = comp.iter().map(|&i| sg.nodes[i]).collect();
        raw_loops.push(RawLoop {
            header_idx,
            pcs,
            latches: BTreeSet::new(),
            irreducible: true,
        });
    }

    raw_loops.sort_by_key(|l| {
        l.pcs
            .iter()
            .next()
            .copied()
            .unwrap_or(sg.nodes[l.header_idx])
    });

    // Compute nesting depths from proper superset relations.
    let mut loops: Vec<LoopInfo> = Vec::with_capacity(raw_loops.len());
    for (i, raw) in raw_loops.iter().enumerate() {
        let mut parent: Option<(usize, usize)> = None; // (pc_count, header_pc)
        let mut depth = 1usize;
        for (j, other) in raw_loops.iter().enumerate() {
            if i == j || other.pcs.len() <= raw.pcs.len() {
                continue;
            }
            if raw.pcs.is_subset(&other.pcs) {
                depth += 1;
                let other_header = sg.nodes[other.header_idx];
                if parent.is_none_or(|(len, _)| other.pcs.len() < len) {
                    parent = Some((other.pcs.len(), other_header));
                }
            }
        }
        let header_pc = sg.nodes[raw.header_idx];
        let (bound, constant_bound) = if raw.irreducible {
            (LoopBound::UnknownUnbounded, None)
        } else {
            classify_loop_bound(insns, cfg, &raw.pcs, header_pc, &raw.latches)
        };

        let mut expensive_opcodes: BTreeMap<String, usize> = BTreeMap::new();
        for &pc in &raw.pcs {
            let Some(block) = cfg.blocks.get(&pc) else {
                continue;
            };
            for insn in &insns[block.insn_start..block.insn_end] {
                let byte = insn.opcode.byte;
                if expensive_loop_opcode(byte) {
                    let name = decode_opcode(byte).name.to_string();
                    *expensive_opcodes.entry(name).or_insert(0) += 1;
                }
            }
        }
        loops.push(LoopInfo {
            header_pc,
            loop_pcs: raw.pcs.iter().copied().collect(),
            latch_pcs: raw.latches.iter().copied().collect(),
            bound,
            constant_bound,
            irreducible: raw.irreducible,
            nesting_depth: depth,
            parent_header: parent.map(|(_, header)| header),
            expensive_opcodes,
        });
    }

    let mut oog_findings = Vec::new();
    for info in &loops {
        let mut categories: BTreeSet<&'static str> = BTreeSet::new();
        let mut opcodes: BTreeSet<String> = BTreeSet::new();
        for &pc in &info.loop_pcs {
            let Some(block) = cfg.blocks.get(&pc) else {
                continue;
            };
            for insn in &insns[block.insn_start..block.insn_end] {
                if let Some(category) = risky_opcode_category(insn.opcode.byte) {
                    categories.insert(category);
                    opcodes.insert(decode_opcode(insn.opcode.byte).name.to_string());
                }
            }
        }
        let has_nested_unbounded = loops.iter().any(|other| {
            other.header_pc != info.header_pc
                && other.loop_pcs.len() < info.loop_pcs.len()
                && other.loop_pcs.iter().all(|pc| info.loop_pcs.contains(pc))
                && matches!(
                    other.bound,
                    LoopBound::CalldataBounded
                        | LoopBound::StorageBounded
                        | LoopBound::UnknownUnbounded
                )
        });
        let mut severity = severity_for(info.bound, &categories);
        let mut nested_escalated = false;
        if info.bound == LoopBound::StorageBounded
            && has_nested_unbounded
            && severity.is_none_or(|s| s != RiskSeverity::High)
        {
            severity = Some(RiskSeverity::High);
            nested_escalated = true;
        }
        if let Some(severity) = severity {
            let opcode_list = opcodes.iter().cloned().collect::<Vec<_>>().join(", ");
            let mut reason = if opcodes.is_empty() {
                if nested_escalated {
                    "nested unbounded loops inside a storage-bounded loop may exhaust gas"
                        .to_string()
                } else {
                    "loop bound is not statically proven; execution may exhaust gas".to_string()
                }
            } else {
                match info.bound {
                    LoopBound::ConstantBounded => {
                        format!("constant-bounded loop contains {opcode_list}")
                    }
                    LoopBound::CalldataBounded => {
                        format!("calldata-bounded loop contains {opcode_list} (gas griefing risk)")
                    }
                    LoopBound::StorageBounded => format!(
                        "storage-bounded loop contains {opcode_list} (unbounded storage iteration risk)"
                    ),
                    LoopBound::UnknownUnbounded => format!("unbounded loop contains {opcode_list}"),
                }
            };
            if nested_escalated && !opcodes.is_empty() {
                reason.push_str(" (nested unbounded loop escalation)");
            }
            oog_findings.push(OogRiskFinding {
                loop_header_pc: info.header_pc,
                bound: info.bound,
                severity,
                opcodes: opcodes.into_iter().collect(),
                reason,
            });
        }
    }
    oog_findings.sort_by_key(|f| (f.loop_header_pc, f.severity_rank()));

    Some(FunctionGasSummary {
        selector,
        label,
        entry_pc,
        reachable_blocks: sg.nodes.len(),
        reachable_edges: sg.edge_count,
        cyclomatic_complexity,
        max_cfg_depth,
        is_acyclic: !cyclic,
        min_gas_lower_bound,
        max_acyclic_gas,
        block_gas,
        loops,
        oog_findings,
        truncated: sg.truncated,
    })
}

impl OogRiskFinding {
    fn severity_rank(&self) -> u8 {
        match self.severity {
            RiskSeverity::High => 0,
            RiskSeverity::Medium => 1,
            RiskSeverity::Low => 2,
        }
    }
}

/// Dijkstra shortest path from entry to a terminal (zero-outdegree) block.
///
/// Normal exits take precedence over reverting terminals: an early `CALLVALUE -> REVERT`
/// guard must not hide the cheaper success path and skew the static gas lower bound. Only when
/// every reachable exit reverts do we fall back to revert terminals.
fn shortest_exit_gas(
    sg: &Subgraph,
    entry: usize,
    block_gas: &BTreeMap<usize, u64>,
    cfg: &ControlFlowGraph,
) -> Option<u64> {
    let n = sg.nodes.len();
    if n == 0 {
        return None;
    }
    let mut dist = vec![u64::MAX; n];
    let gas_of = |idx: usize| -> u64 { block_gas.get(&sg.nodes[idx]).copied().unwrap_or(0) };
    dist[entry] = gas_of(entry);
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    heap.push(Reverse((dist[entry], entry)));
    while let Some(Reverse((du, u))) = heap.pop() {
        if du != dist[u] {
            continue;
        }
        for &v in &sg.succ[u] {
            let cand = du.saturating_add(gas_of(v));
            if cand < dist[v] {
                dist[v] = cand;
                heap.push(Reverse((cand, v)));
            }
        }
    }
    let mut min_success: Option<u64> = None;
    let mut min_revert: Option<u64> = None;
    for (i, &d) in dist.iter().enumerate() {
        if !sg.succ[i].is_empty() || d == u64::MAX {
            continue;
        }
        let reverts = cfg
            .blocks
            .get(&sg.nodes[i])
            .is_some_and(|block| block.ends_with_revert);
        if reverts {
            min_revert = Some(min_revert.map_or(d, |cur| cur.min(d)));
        } else {
            min_success = Some(min_success.map_or(d, |cur| cur.min(d)));
        }
    }
    min_success.or(min_revert)
}

/// Longest path gas in an acyclic reachable subgraph (entry to any terminal block).
fn longest_dag_path_gas(
    sg: &Subgraph,
    entry: usize,
    block_gas: &BTreeMap<usize, u64>,
) -> Option<u64> {
    let n = sg.nodes.len();
    if n == 0 {
        return None;
    }
    let gas_of = |idx: usize| -> u64 { block_gas.get(&sg.nodes[idx]).copied().unwrap_or(0) };
    let mut indegree = vec![0usize; n];
    for targets in &sg.succ {
        for &v in targets {
            indegree[v] += 1;
        }
    }
    let mut queue: VecDeque<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
    let mut topo = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        topo.push(u);
        for &v in &sg.succ[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    if topo.len() != n {
        return None;
    }
    let mut dist = vec![None::<u64>; n];
    dist[entry] = Some(gas_of(entry));
    for u in topo {
        if let Some(du) = dist[u] {
            for &v in &sg.succ[u] {
                let cand = du.saturating_add(gas_of(v));
                dist[v] = Some(dist[v].map_or(cand, |cur| cur.max(cand)));
            }
        }
    }
    let mut max_exit: Option<u64> = None;
    for (i, &d) in dist.iter().enumerate() {
        if sg.succ[i].is_empty()
            && let Some(d) = d
        {
            max_exit = Some(max_exit.map_or(d, |cur| cur.max(d)));
        }
    }
    max_exit
}

// ---------------------------------------------------------------------------
// 6. Contract-level analysis: selectors + fallback
// ---------------------------------------------------------------------------

/// Detect a fallback/receive entry PC from dispatcher `CALLDATASIZE < 4` style guards.
fn detect_fallback_entry(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatcher_blocks: &[usize],
    function_entries: &BTreeSet<usize>,
) -> Option<usize> {
    for &pc in dispatcher_blocks {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let has_calldatasize = slice.iter().any(|i| i.opcode.byte == 0x36);
        let has_compare = slice.iter().any(|i| matches!(i.opcode.byte, 0x10..=0x14));
        if !has_calldatasize || !has_compare {
            continue;
        }
        for edge in &block.edges {
            if edge.kind == EdgeKind::ConditionalJumpTrue
                && !function_entries.contains(&edge.target_pc)
                && let Some(target) = cfg.blocks.get(&edge.target_pc)
                && !target.ends_with_revert
            {
                return Some(edge.target_pc);
            }
        }
    }
    None
}

/// Analyze raw runtime bytecode, producing per-selector and fallback summaries.
pub fn analyze_contract(raw_bytecode: &[u8]) -> GasComplexityReport {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let function_entries: BTreeSet<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
    let fallback_pc = if dispatch.functions.is_empty() {
        cfg.blocks.contains_key(&0).then_some(0)
    } else if dispatch.has_fallback_or_receive {
        detect_fallback_entry(&insns, &cfg, &dispatch.dispatcher_blocks, &function_entries)
    } else {
        None
    };

    let mut functions = Vec::new();
    let mut seen_entries = BTreeSet::new();
    for entry in &dispatch.functions {
        if !seen_entries.insert(entry.entry_pc) {
            continue;
        }
        if let Some(summary) = analyze_function_entry(
            &insns,
            &cfg,
            entry.entry_pc,
            Some(entry.selector.clone()),
            entry.selector.clone(),
        ) {
            functions.push(summary);
        }
    }
    if let Some(pc) = fallback_pc
        && seen_entries.insert(pc)
        && let Some(summary) = analyze_function_entry(&insns, &cfg, pc, None, "fallback")
    {
        functions.push(summary);
    }
    if functions.is_empty()
        && cfg.blocks.contains_key(&0)
        && seen_entries.insert(0)
        && let Some(summary) = analyze_function_entry(&insns, &cfg, 0, None, "entry")
    {
        functions.push(summary);
    }

    functions.sort_by_key(|f| (f.entry_pc, f.label.clone()));
    let truncated = functions.iter().any(|f| f.truncated);
    GasComplexityReport {
        schema_version: REPORT_SCHEMA_VERSION,
        gas_schedule: GAS_SCHEDULE_NAME.to_string(),
        bytecode_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        total_cfg_blocks: cfg.blocks.len(),
        functions,
        truncated,
    }
}

/// Convenience helper for standalone code starting at PC 0.
pub fn analyze_entry(raw_bytecode: &[u8], entry_pc: usize) -> Option<FunctionGasSummary> {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_function_entry(&insns, &cfg, entry_pc, None, "entry")
}

// ---------------------------------------------------------------------------
// 7. Offline tests
// ---------------------------------------------------------------------------

/// Small two-pass assembler used by tests to build readable bytecode fixtures.
struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.bytes.push(byte);
        self
    }

    fn push_u8(&mut self, value: u8) -> &mut Self {
        self.bytes.push(0x60);
        self.bytes.push(value);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.bytes.push(0x5f);
        self
    }

    fn push_u32(&mut self, value: u32) -> &mut Self {
        self.bytes.push(0x63);
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.bytes.len();
        self.labels.insert(name.to_string(), pc);
        self.bytes.push(0x5b); // JUMPDEST
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        let pos = self.bytes.len();
        self.bytes.push(0x61); // PUSH2
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
        self
    }

    fn finish(mut self) -> (Vec<u8>, BTreeMap<String, usize>) {
        for (pos, name) in &self.fixups {
            let target = self.labels.get(name).copied().unwrap_or(0) as u16;
            self.bytes[*pos + 1] = (target >> 8) as u8;
            self.bytes[*pos + 2] = target as u8;
        }
        (self.bytes, self.labels)
    }
}

fn build(code: impl FnOnce(&mut Asm)) -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut asm = Asm::new();
    code(&mut asm);
    asm.finish()
}

#[test]
fn gas_table_constants_and_dynamic_tags() {
    assert_eq!(base_gas(0x00), 0); // STOP
    assert_eq!(base_gas(0x01), 3); // ADD
    assert_eq!(base_gas(0x02), 5); // MUL
    assert_eq!(base_gas(0x0a), 10); // EXP
    assert_eq!(base_gas(0x20), 30); // KECCAK256
    assert_eq!(base_gas(0x54), 100); // SLOAD
    assert_eq!(base_gas(0x55), 100); // SSTORE
    assert_eq!(base_gas(0x56), 8); // JUMP
    assert_eq!(base_gas(0x57), 10); // JUMPI
    assert_eq!(base_gas(0x5b), 1); // JUMPDEST
    assert_eq!(base_gas(0x5f), 2); // PUSH0
    assert_eq!(base_gas(0x60), 3); // PUSH1
    assert_eq!(base_gas(0x7f), 3); // PUSH32
    assert_eq!(base_gas(0xa0), 375); // LOG0
    assert_eq!(base_gas(0xa4), 375 + 4 * 375); // LOG4
    assert_eq!(base_gas(0xf0), 32000); // CREATE
    assert_eq!(base_gas(0xf1), 700); // CALL
    assert_eq!(base_gas(0xf5), 32000); // CREATE2
    assert_eq!(base_gas(0xfa), 700); // STATICCALL

    assert!(dynamic_cost_tags(0x55).contains(&DynamicCostTag::StorageWrite));
    assert!(dynamic_cost_tags(0x54).contains(&DynamicCostTag::StorageRead));
    assert!(dynamic_cost_tags(0xf1).contains(&DynamicCostTag::ExternalCall));
    assert!(dynamic_cost_tags(0x20).contains(&DynamicCostTag::Hashing));
    assert!(dynamic_cost_tags(0xa3).contains(&DynamicCostTag::Logging));
    assert!(dynamic_cost_tags(0xf0).contains(&DynamicCostTag::ContractCreation));
    assert!(dynamic_cost_tags(0xf5).contains(&DynamicCostTag::ContractCreation));
    assert!(dynamic_cost_tags(0x0a).contains(&DynamicCostTag::Exponent));
    assert!(dynamic_cost_tags(0x52).contains(&DynamicCostTag::MemoryExpansion));
    assert!(dynamic_cost_tags(0x37).contains(&DynamicCostTag::Copy));
    assert!(!has_dynamic_cost(0x01));
    assert!(!has_dynamic_cost(0x00));
}

#[test]
fn pure_view_straight_line_has_tight_gas_lower_bound() {
    // PUSH1 0x2a; PUSH0; MSTORE; PUSH1 0x20; PUSH0; RETURN
    let code = [0x60, 0x2a, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3];
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.label, "entry");
    assert_eq!(summary.reachable_blocks, 1);
    assert_eq!(summary.reachable_edges, 0);
    assert_eq!(summary.cyclomatic_complexity, 1);
    assert_eq!(summary.max_cfg_depth, 1);
    assert!(summary.is_acyclic);
    assert!(summary.loops.is_empty());
    assert!(summary.oog_findings.is_empty());
    assert!(!summary.truncated);

    let expected_gas: u64 = code.iter().map(|&b| base_gas(b)).sum();
    // The manual sum must account for PUSH immediates as data, not opcodes.
    let expected_gas = expected_gas
        - base_gas(0x2a) // immediate byte of PUSH1 0x2a
        - base_gas(0x20); // immediate byte of PUSH1 0x20
    assert_eq!(summary.min_gas_lower_bound, Some(expected_gas));
    assert_eq!(summary.max_acyclic_gas, Some(expected_gas));
    assert_eq!(summary.block_gas.get(&0), Some(&expected_gas));
}

#[test]
fn branching_diamond_complexity_and_gas_bounds() {
    let (code, labels) = build(|a| {
        a.push_u8(1); // condition
        a.push_label("left");
        a.op(0x57); // JUMPI -> left
        // false fallthrough block
        a.push_u8(0x11);
        a.op(0x50); // POP
        a.push_label("join");
        a.op(0x56); // JUMP join
        a.label("left");
        a.push_u8(0x22);
        a.push_u8(0x33);
        a.op(0x01); // ADD (more expensive path)
        a.push_u8(0x44);
        a.op(0x01);
        a.push_u8(0x55);
        a.op(0x01);
        a.op(0x50); // POP
        a.label("join");
        a.op(0x00); // STOP
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.reachable_blocks, 4);
    assert_eq!(summary.reachable_edges, 4);
    assert_eq!(summary.cyclomatic_complexity, 2);
    assert_eq!(summary.max_cfg_depth, 3);
    assert!(summary.is_acyclic);
    assert!(summary.loops.is_empty());

    let min_gas = summary.min_gas_lower_bound.expect("acyclic exit exists");
    let max_gas = summary.max_acyclic_gas.expect("acyclic graph");
    assert!(min_gas < max_gas, "min={min_gas} max={max_gas}");
    let entry_gas = summary.block_gas[&0];
    let left_gas = summary.block_gas[&labels["left"]];
    let join_gas = summary.block_gas[&labels["join"]];
    let false_pc = summary
        .block_gas
        .keys()
        .copied()
        .find(|pc| *pc != 0 && *pc != labels["left"] && *pc != labels["join"])
        .expect("false fallthrough block");
    let false_gas = summary.block_gas[&false_pc];
    assert!(left_gas > false_gas);
    assert_eq!(min_gas, entry_gas + false_gas + join_gas);
    assert_eq!(max_gas, entry_gas + left_gas + join_gas);
}

#[test]
fn constant_bounded_loop_classification_and_no_stateful_finding() {
    let (code, labels) = build(|a| {
        a.push_u8(0); // counter for runtime shape
        a.push_label("header");
        a.op(0x56); // JUMP header
        a.label("header");
        a.op(0x80); // DUP1
        a.push_u8(5); // constant loop limit
        a.op(0x10); // LT
        a.push_label("body");
        a.op(0x57); // JUMPI body
        a.push_label("exit");
        a.op(0x56); // JUMP exit
        a.label("body");
        a.push_u8(1);
        a.op(0x01); // ADD
        a.push_label("header");
        a.op(0x56); // JUMP header
        a.label("exit");
        a.op(0x00); // STOP
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 1);
    let loop_info = &summary.loops[0];
    assert_eq!(loop_info.bound, LoopBound::ConstantBounded);
    assert_eq!(loop_info.constant_bound, Some(5));
    assert_eq!(loop_info.header_pc, labels["header"]);
    assert_eq!(loop_info.nesting_depth, 1);
    assert_eq!(loop_info.parent_header, None);
    assert!(!loop_info.irreducible);
    assert!(summary.oog_findings.is_empty());
    assert!(!summary.is_acyclic);
    assert_eq!(summary.max_acyclic_gas, None);
    assert!(summary.min_gas_lower_bound.is_some());
}

#[test]
fn calldata_bounded_loop_with_external_call_flags_high_oog() {
    let (code, labels) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        a.label("header");
        a.op(0x80); // DUP1
        a.op(0x36); // CALLDATASIZE
        a.op(0x10); // LT
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        // CALL with dummy operands, then cleanup.
        for _ in 0..7 {
            a.push0();
        }
        a.op(0xf1); // CALL
        a.op(0x50); // POP success flag
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 1);
    let loop_info = &summary.loops[0];
    assert_eq!(loop_info.bound, LoopBound::CalldataBounded);
    assert_eq!(loop_info.header_pc, labels["header"]);
    assert_eq!(loop_info.expensive_opcodes.get("CALL"), Some(&1));
    assert_eq!(summary.oog_findings.len(), 1);
    let finding = &summary.oog_findings[0];
    assert_eq!(finding.bound, LoopBound::CalldataBounded);
    assert_eq!(finding.severity, RiskSeverity::High);
    assert_eq!(finding.opcodes, vec!["CALL".to_string()]);
    assert!(finding.reason.contains("gas griefing"));
}

#[test]
fn storage_bounded_loop_with_sstore_flags_high_oog() {
    let (code, labels) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        a.label("header");
        a.op(0x80); // DUP1
        a.push0();
        a.op(0x54); // SLOAD (storage-backed length)
        a.op(0x10); // LT
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        a.push0();
        a.push0();
        a.op(0x55); // SSTORE
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 1);
    let loop_info = &summary.loops[0];
    assert_eq!(loop_info.bound, LoopBound::StorageBounded);
    assert_eq!(loop_info.header_pc, labels["header"]);
    assert_eq!(loop_info.expensive_opcodes.get("SSTORE"), Some(&1));
    assert_eq!(loop_info.expensive_opcodes.get("SLOAD"), Some(&1));
    assert_eq!(summary.oog_findings.len(), 1);
    let finding = &summary.oog_findings[0];
    assert_eq!(finding.bound, LoopBound::StorageBounded);
    assert_eq!(finding.severity, RiskSeverity::High);
    assert_eq!(finding.opcodes, vec!["SSTORE".to_string()]);
    assert!(finding.reason.contains("unbounded storage"));
}

#[test]
fn storage_bounded_loop_with_log_is_high_risk() {
    let (code, _) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        a.label("header");
        a.op(0x80);
        a.push0();
        a.op(0x54); // SLOAD
        a.op(0x10); // LT
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        a.push0();
        a.push0();
        a.op(0xa1); // LOG1
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 1);
    assert_eq!(summary.loops[0].bound, LoopBound::StorageBounded);
    assert_eq!(summary.oog_findings.len(), 1);
    let finding = &summary.oog_findings[0];
    assert_eq!(finding.severity, RiskSeverity::High);
    assert_eq!(finding.opcodes, vec!["LOG1".to_string()]);
}

#[test]
fn constant_bounded_loop_with_call_is_only_low_risk() {
    let (code, _) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        a.label("header");
        a.op(0x80);
        a.push_u8(3);
        a.op(0x10); // LT constant bound
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        for _ in 0..7 {
            a.push0();
        }
        a.op(0xf1); // CALL
        a.op(0x50);
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 1);
    assert_eq!(summary.loops[0].bound, LoopBound::ConstantBounded);
    assert_eq!(summary.oog_findings.len(), 1);
    assert_eq!(summary.oog_findings[0].severity, RiskSeverity::Low);
}

#[test]
fn nested_loops_are_reported_with_depths() {
    let (code, labels) = build(|a| {
        a.push_u8(0);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("outer_header");
        a.op(0x80);
        a.push_u8(2);
        a.op(0x10); // outer constant bound 2
        a.push_label("outer_body");
        a.op(0x57);
        a.push_label("outer_exit");
        a.op(0x56);
        a.label("outer_body");
        a.push_u8(0);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_header");
        a.op(0x80);
        a.op(0x36); // CALLDATASIZE inner bound
        a.op(0x10);
        a.push_label("inner_body");
        a.op(0x57);
        a.push_label("inner_exit");
        a.op(0x56);
        a.label("inner_body");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_exit");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("outer_exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 2);
    let outer = summary
        .loops
        .iter()
        .find(|l| l.header_pc == labels["outer_header"])
        .expect("outer loop");
    let inner = summary
        .loops
        .iter()
        .find(|l| l.header_pc == labels["inner_header"])
        .expect("inner loop");
    assert_eq!(outer.bound, LoopBound::ConstantBounded);
    assert_eq!(outer.nesting_depth, 1);
    assert_eq!(outer.parent_header, None);
    assert_eq!(inner.bound, LoopBound::CalldataBounded);
    assert_eq!(inner.nesting_depth, 2);
    assert_eq!(inner.parent_header, Some(labels["outer_header"]));
    assert!(outer.loop_pcs.len() > inner.loop_pcs.len());
    assert!(inner.loop_pcs.iter().all(|pc| outer.loop_pcs.contains(pc)));
}

#[test]
fn irreducible_cfg_is_detected_without_hanging() {
    let (code, labels) = build(|a| {
        a.push_u8(1);
        a.push_label("a");
        a.op(0x57); // conditional -> a
        a.push_label("b");
        a.op(0x56); // false -> b
        a.label("a");
        a.push_label("b");
        a.op(0x56); // a -> b
        a.label("b");
        a.push_u8(0);
        a.push_label("a");
        a.op(0x57); // conditional back to a, fallthrough to exit
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    let irreducible: Vec<&LoopInfo> = summary.loops.iter().filter(|l| l.irreducible).collect();
    assert_eq!(irreducible.len(), 1);
    assert_eq!(irreducible[0].bound, LoopBound::UnknownUnbounded);
    assert_eq!(irreducible[0].latch_pcs.len(), 0);
    assert!(irreducible[0].loop_pcs.contains(&labels["a"]));
    assert!(irreducible[0].loop_pcs.contains(&labels["b"]));
    assert_eq!(summary.max_acyclic_gas, None);
    assert!(summary.min_gas_lower_bound.is_some());
    assert!(!summary.oog_findings.is_empty());
}

#[test]
fn unreachable_dead_loop_is_excluded_from_function_metrics() {
    let (code, _) = build(|a| {
        a.op(0x00); // STOP at PC 0: everything after is dead code
        a.label("dead_header");
        a.op(0x80);
        a.push_u8(7);
        a.op(0x10);
        a.push_label("dead_body");
        a.op(0x57);
        a.push0();
        a.op(0x56);
        a.label("dead_body");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("dead_header");
        a.op(0x56);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.reachable_blocks, 1);
    assert_eq!(summary.reachable_edges, 0);
    assert_eq!(summary.cyclomatic_complexity, 1);
    assert!(summary.loops.is_empty());
    assert!(summary.is_acyclic);
    assert_eq!(summary.min_gas_lower_bound, Some(0));
    let report = analyze_contract(&code);
    assert!(report.total_cfg_blocks > 1);
}

#[test]
fn empty_bytecode_and_single_stop_edge_cases() {
    let empty = analyze_contract(&[]);
    assert!(empty.functions.is_empty());
    assert_eq!(empty.total_cfg_blocks, 0);
    assert_eq!(empty.instruction_count, 0);
    assert_eq!(empty.schema_version, REPORT_SCHEMA_VERSION);
    assert!(!empty.truncated);
    assert!(analyze_entry(&[], 0).is_none());

    let report = analyze_contract(&[0x00]);
    assert_eq!(report.functions.len(), 1);
    let summary = &report.functions[0];
    assert_eq!(summary.label, "fallback");
    assert_eq!(summary.reachable_blocks, 1);
    assert_eq!(summary.cyclomatic_complexity, 1);
    assert_eq!(summary.min_gas_lower_bound, Some(0));
    assert_eq!(summary.max_acyclic_gas, Some(0));
    assert!(summary.loops.is_empty());
}

#[test]
fn per_selector_report_recovers_selector_and_fallback() {
    let (code, labels) = build(|a| {
        a.op(0x36); // CALLDATASIZE
        a.push_u8(4);
        a.op(0x10); // LT
        a.push_label("fallback");
        a.op(0x57); // JUMPI fallback
        a.push0();
        a.op(0x35); // CALLDATALOAD
        a.push_u8(0xe0);
        a.op(0x1c); // SHR -> selector
        a.op(0x80); // DUP1
        a.push_u32(0x1816_0ddd);
        a.op(0x14); // EQ
        a.push_label("body");
        a.op(0x57); // JUMPI body
        a.push_label("revert");
        a.op(0x56); // JUMP revert
        a.label("body");
        a.push0();
        a.op(0x54); // SLOAD
        a.op(0x50);
        a.op(0x00); // STOP
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT
        a.label("fallback");
        a.op(0x00); // STOP
    });
    let report = analyze_contract(&code);
    assert_eq!(report.bytecode_len, code.len());
    let selector_summary = report
        .functions
        .iter()
        .find(|f| f.selector.as_deref() == Some("0x18160ddd"))
        .expect("selector body recovered");
    assert_eq!(selector_summary.label, "0x18160ddd");
    assert_eq!(selector_summary.entry_pc, labels["body"]);
    assert_eq!(selector_summary.cyclomatic_complexity, 1);
    assert!(selector_summary.loops.is_empty());

    let fallback_summary = report
        .functions
        .iter()
        .find(|f| f.selector.is_none())
        .expect("fallback recovered");
    assert_eq!(fallback_summary.label, "fallback");
    assert_eq!(fallback_summary.entry_pc, labels["fallback"]);
    assert_eq!(fallback_summary.cyclomatic_complexity, 1);
}

#[test]
fn adversarial_24kb_bytecode_has_bounded_latency() {
    use std::time::Instant;

    // 1) Maximum-size code made of 24576 JUMPDEST/fallthrough blocks: must hit the block cap
    //    deterministically and return promptly.
    let dense_chain = vec![0x5bu8; 24_576];
    let start = Instant::now();
    let report = analyze_contract(&dense_chain);
    let elapsed = start.elapsed();
    assert_eq!(report.bytecode_len, 24_576);
    assert_eq!(report.total_cfg_blocks, 24_576);
    assert!(report.truncated);
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].reachable_blocks <= MAX_REACHABLE_BLOCKS);
    assert!(report.functions[0].truncated);
    assert!(
        elapsed.as_secs() < 10,
        "dense 24KB analysis took too long: {elapsed:?}"
    );

    // 2) Dense many-back-edge loop pattern close to the block cap: dominator/loop analysis
    //    must converge in bounded time.
    let mut cyclic = Vec::with_capacity(24_576);
    // JUMPDEST; PUSH0; CALLDATASIZE; LT; PUSH1 0x00; JUMPI  (7 bytes, many back edges to 0)
    let pattern = [0x5b, 0x5f, 0x36, 0x10, 0x60, 0x00, 0x57];
    while cyclic.len() + pattern.len() <= 24_576 {
        cyclic.extend_from_slice(&pattern);
    }
    cyclic.resize(24_576, 0x00);
    let start_cyclic = Instant::now();
    let cyclic_report = analyze_contract(&cyclic);
    let elapsed_cyclic = start_cyclic.elapsed();
    assert_eq!(cyclic_report.bytecode_len, 24_576);
    assert!(!cyclic_report.functions.is_empty());
    assert!(
        elapsed_cyclic.as_secs() < 10,
        "cyclic 24KB analysis took too long: {elapsed_cyclic:?}"
    );
}

#[test]
fn deterministic_json_report_identical_across_runs() {
    let (code, _) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        a.label("header");
        a.op(0x80);
        a.push0();
        a.op(0x54); // SLOAD-bounded
        a.op(0x10);
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        a.push0();
        a.push0();
        a.op(0x55); // SSTORE
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let report_a = analyze_contract(&code);
    let report_b = analyze_contract(&code);
    assert_eq!(report_a, report_b);
    let json_a = report_a.to_json_pretty();
    let json_b = report_b.to_json_pretty();
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\"schema_version\": 1"));
    assert!(json_a.contains("\"gas_schedule\": \"cancun-shanghai\""));
    assert!(json_a.contains("\"bound\": \"StorageBounded\""));
    assert!(json_a.contains("\"severity\": \"High\""));
}

#[test]
fn cancun_opcode_gas_constants_are_exact() {
    assert_eq!(base_gas(0x00), 0); // STOP
    assert_eq!(base_gas(0xf3), 0); // RETURN
    assert_eq!(base_gas(0xfd), 0); // REVERT
    assert_eq!(base_gas(0x5b), 1); // JUMPDEST
    assert_eq!(base_gas(0x5f), 2); // PUSH0

    assert_eq!(base_gas(0x01), 3); // ADD
    assert_eq!(base_gas(0x03), 3); // SUB
    assert_eq!(base_gas(0x02), 5); // MUL
    for byte in [0x04, 0x05, 0x06, 0x07, 0x0b] {
        assert_eq!(base_gas(byte), 5, "opcode 0x{byte:02x}");
    }
    assert_eq!(base_gas(0x08), 8); // ADDMOD
    assert_eq!(base_gas(0x09), 8); // MULMOD
    assert_eq!(base_gas(0x0a), 10); // EXP base
    for byte in 0x10..=0x1d {
        assert_eq!(base_gas(byte), 3, "bitwise/comparison opcode 0x{byte:02x}");
    }
    assert_eq!(base_gas(0x1e), 5); // CLZ post-Cancun extension
    assert_eq!(base_gas(0x20), 30); // KECCAK256 base

    for byte in 0x60..=0x9f {
        assert_eq!(base_gas(byte), 3, "push/dup/swap opcode 0x{byte:02x}");
    }
    for byte in [0x51, 0x52, 0x53, 0x5e] {
        assert_eq!(base_gas(byte), 3, "memory/mcopy opcode 0x{byte:02x}");
    }
    assert_eq!(base_gas(0x54), 100); // SLOAD warm
    assert_eq!(base_gas(0x55), 100); // SSTORE base
    assert_eq!(base_gas(0x56), 8); // JUMP
    assert_eq!(base_gas(0x57), 10); // JUMPI
    assert_eq!(base_gas(0x5c), 100); // TLOAD
    assert_eq!(base_gas(0x5d), 100); // TSTORE

    assert_eq!(base_gas(0x31), 100); // BALANCE warm
    assert_eq!(base_gas(0x3b), 100); // EXTCODESIZE warm
    assert_eq!(base_gas(0x3c), 100); // EXTCODECOPY warm
    assert_eq!(base_gas(0x3f), 100); // EXTCODEHASH warm
    assert_eq!(base_gas(0x40), 20); // BLOCKHASH
    assert_eq!(base_gas(0x47), 5); // SELFBALANCE
    assert_eq!(base_gas(0x49), 3); // BLOBHASH
    assert_eq!(base_gas(0x4a), 2); // BLOBBASEFEE

    for k in 0..=4u8 {
        assert_eq!(base_gas(0xa0 + k), 375 + 375 * u64::from(k));
    }
    assert_eq!(base_gas(0xf0), 32_000); // CREATE
    assert_eq!(base_gas(0xf5), 32_000); // CREATE2
    for byte in [0xf1, 0xf2, 0xf4, 0xfa] {
        assert_eq!(base_gas(byte), 700, "call opcode 0x{byte:02x}");
    }
    assert_eq!(base_gas(0xff), 5_000); // SELFDESTRUCT

    assert!(dynamic_cost_tags(0x5c).contains(&DynamicCostTag::StorageRead));
    assert!(dynamic_cost_tags(0x5d).contains(&DynamicCostTag::StorageWrite));
    assert!(dynamic_cost_tags(0x5e).contains(&DynamicCostTag::Copy));
    assert!(dynamic_cost_tags(0xf5).contains(&DynamicCostTag::ContractCreation));
    for byte in 0xa0..=0xa4 {
        assert!(dynamic_cost_tags(byte).contains(&DynamicCostTag::Logging));
    }

    // PUSH0 TLOAD POP PUSH0 PUSH0 TSTORE PUSH0 PUSH0 PUSH0 MCOPY LOG2 CREATE2 STOP
    let code = [
        0x5f, 0x5c, 0x50, 0x5f, 0x5f, 0x5d, 0x5f, 0x5f, 0x5f, 0x5e, 0xa2, 0xf5, 0x00,
    ];
    let summary = analyze_entry(&code, 0).expect("single block");
    let expected = 2 + 100 + 2 + 2 + 2 + 100 + 2 + 2 + 2 + 3 + (375 + 2 * 375) + 32_000;
    assert_eq!(summary.min_gas_lower_bound, Some(expected));
    assert_eq!(summary.max_acyclic_gas, Some(expected));
}

#[test]
fn dead_predecessor_cannot_poison_natural_loop_membership() {
    let (code, labels) = build(|a| {
        a.push_u8(0);
        a.push_label("header");
        a.op(0x56);
        // Unreachable block with a static edge into the loop body and an SLOAD condition.
        // If dead predecessors leak into predecessor maps, this poisons loop membership and
        // turns the constant-bounded loop into StorageBounded.
        a.label("dead");
        a.push0();
        a.op(0x54); // SLOAD
        a.push_u8(5);
        a.op(0x10); // LT
        a.push0();
        a.op(0x50); // POP
        a.push_label("body");
        a.op(0x56); // JUMP body
        a.label("header");
        a.op(0x80); // DUP1
        a.push_u8(5);
        a.op(0x10); // LT
        a.push_label("body");
        a.op(0x57);
        a.push_label("exit");
        a.op(0x56);
        a.label("body");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("header");
        a.op(0x56);
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.reachable_blocks, 5);
    assert_eq!(summary.loops.len(), 1);
    let loop_info = &summary.loops[0];
    assert_eq!(loop_info.bound, LoopBound::ConstantBounded);
    assert_eq!(loop_info.constant_bound, Some(5));
    assert_eq!(loop_info.header_pc, labels["header"]);
    assert!(!loop_info.loop_pcs.contains(&labels["dead"]));
    assert!(loop_info.loop_pcs.contains(&labels["header"]));
    assert!(loop_info.loop_pcs.contains(&labels["body"]));
    assert!(!loop_info.loop_pcs.contains(&labels["exit"]));
    assert!(summary.oog_findings.is_empty());
}

#[test]
fn revert_guard_branch_does_not_skew_min_gas_lower_bound() {
    let (code, labels) = build(|a| {
        a.op(0x34); // CALLVALUE
        a.push_label("revert");
        a.op(0x57); // JUMPI revert when non-zero
        a.push_u8(0x2a);
        a.push0();
        a.op(0x52); // MSTORE
        a.push_u8(0x20);
        a.push0();
        a.op(0xf3); // RETURN
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.reachable_blocks, 3);
    let entry_gas = summary.block_gas[&0];
    let revert_gas = summary.block_gas[&labels["revert"]];
    let success_pc = summary
        .block_gas
        .keys()
        .copied()
        .find(|pc| *pc != 0 && *pc != labels["revert"])
        .expect("success block");
    let success_gas = summary.block_gas[&success_pc];
    assert!(success_gas > revert_gas);
    // The revert guard path is cheaper, but must not define the function's lower bound.
    assert_eq!(summary.min_gas_lower_bound, Some(entry_gas + success_gas));
    assert!(summary.min_gas_lower_bound.unwrap() > entry_gas + revert_gas);
    assert_eq!(
        summary.max_acyclic_gas,
        Some(entry_gas + success_gas.max(revert_gas))
    );

    let revert_only = [0x5f, 0x5f, 0xfd];
    let r = analyze_entry(&revert_only, 0).expect("revert-only entry");
    assert_eq!(r.min_gas_lower_bound, Some(4));
}

#[test]
fn nested_storage_and_calldata_loops_escalate_oog_risk() {
    let (code, labels) = build(|a| {
        a.push_u8(0);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("outer_header");
        a.op(0x80);
        a.push0();
        a.op(0x54); // SLOAD outer bound
        a.op(0x10);
        a.push_label("outer_body");
        a.op(0x57);
        a.push_label("outer_exit");
        a.op(0x56);
        a.label("outer_body");
        a.push_u8(0);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_header");
        a.op(0x80);
        a.op(0x36); // CALLDATASIZE inner bound
        a.op(0x10);
        a.push_label("inner_body");
        a.op(0x57);
        a.push_label("inner_exit");
        a.op(0x56);
        a.label("inner_body");
        a.push0();
        a.push0();
        a.op(0x55); // SSTORE inside nested loop
        a.push_u8(1);
        a.op(0x01);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_exit");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("outer_exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    assert_eq!(summary.loops.len(), 2);
    let outer = summary
        .loops
        .iter()
        .find(|l| l.header_pc == labels["outer_header"])
        .expect("outer loop");
    let inner = summary
        .loops
        .iter()
        .find(|l| l.header_pc == labels["inner_header"])
        .expect("inner loop");
    assert_eq!(outer.bound, LoopBound::StorageBounded);
    assert_eq!(inner.bound, LoopBound::CalldataBounded);
    assert_eq!(outer.nesting_depth, 1);
    assert_eq!(inner.nesting_depth, 2);
    assert_eq!(inner.parent_header, Some(labels["outer_header"]));
    assert!(inner.loop_pcs.iter().all(|pc| outer.loop_pcs.contains(pc)));
    let outer_finding = summary
        .oog_findings
        .iter()
        .find(|f| f.loop_header_pc == outer.header_pc)
        .expect("outer finding");
    assert_eq!(outer_finding.bound, LoopBound::StorageBounded);
    assert_eq!(outer_finding.severity, RiskSeverity::High);
    assert!(outer_finding.opcodes.contains(&"SSTORE".to_string()));
    let inner_finding = summary
        .oog_findings
        .iter()
        .find(|f| f.loop_header_pc == inner.header_pc)
        .expect("inner finding");
    assert_eq!(inner_finding.bound, LoopBound::CalldataBounded);
    assert_eq!(inner_finding.severity, RiskSeverity::High);
    assert!(inner_finding.opcodes.contains(&"SSTORE".to_string()));
}

#[test]
fn irreducible_two_entry_loop_terminates_and_reports_risk() {
    let (code, labels) = build(|a| {
        a.push_u8(1);
        a.push_label("a");
        a.op(0x57); // entry -> a
        a.push_label("b");
        a.op(0x56); // entry -> b
        a.label("a");
        a.push_u8(0);
        a.push_label("b");
        a.op(0x57); // a -> b
        a.push_label("exit");
        a.op(0x56); // a -> exit
        a.label("b");
        a.push0();
        a.push0();
        a.op(0x55); // SSTORE inside the irreducible SCC
        a.push_label("a");
        a.op(0x56); // b -> a
        a.label("exit");
        a.op(0x00);
    });
    let summary = analyze_entry(&code, 0).expect("entry block exists");
    let irreducible: Vec<&LoopInfo> = summary.loops.iter().filter(|l| l.irreducible).collect();
    assert_eq!(irreducible.len(), 1);
    let loop_info = irreducible[0];
    assert_eq!(loop_info.bound, LoopBound::UnknownUnbounded);
    assert_eq!(loop_info.latch_pcs.len(), 0);
    assert_eq!(loop_info.nesting_depth, 1);
    assert_eq!(
        loop_info.header_pc,
        labels["a"].min(labels["b"]),
        "irreducible header must be the minimum PC in the SCC, not a node index"
    );
    assert!(loop_info.loop_pcs.contains(&labels["a"]));
    assert!(loop_info.loop_pcs.contains(&labels["b"]));
    assert!(!summary.is_acyclic);
    assert_eq!(summary.max_acyclic_gas, None);
    assert!(summary.min_gas_lower_bound.is_some());
    let finding = summary
        .oog_findings
        .iter()
        .find(|f| f.loop_header_pc == loop_info.header_pc)
        .expect("irreducible finding");
    assert_eq!(finding.bound, LoopBound::UnknownUnbounded);
    assert_eq!(finding.severity, RiskSeverity::High);
    assert_eq!(finding.opcodes, vec!["SSTORE".to_string()]);
}

#[test]
fn adversarial_24kb_diamond_nested_loop_and_backedges() {
    use std::time::{Duration, Instant};

    const DIAMONDS: usize = 370;
    const BACKEDGES: usize = 1000;
    let (code, _labels) = build(|a| {
        // Nested storage/calldata loops.
        a.push_u8(0);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("outer_header");
        a.op(0x80);
        a.push0();
        a.op(0x54);
        a.op(0x10);
        a.push_label("outer_body");
        a.op(0x57);
        a.push_label("after_loops");
        a.op(0x56);
        a.label("outer_body");
        a.push_u8(0);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_header");
        a.op(0x80);
        a.op(0x36);
        a.op(0x10);
        a.push_label("inner_body");
        a.op(0x57);
        a.push_label("inner_exit");
        a.op(0x56);
        a.label("inner_body");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("inner_header");
        a.op(0x56);
        a.label("inner_exit");
        a.push_u8(1);
        a.op(0x01);
        a.push_label("outer_header");
        a.op(0x56);
        a.label("after_loops");

        // Deep diamond chain.
        for i in 0..DIAMONDS {
            let join = format!("join_{i}");
            a.push_u8(1);
            a.push_label(&join);
            a.op(0x57);
            for _ in 0..10 {
                a.push_u8(0x11);
                a.op(0x50);
            }
            a.push_label(&join);
            a.op(0x56);
            a.label(&join);
        }

        // 1000 conditional back-edges sharing one dominated header.
        a.label("loop_header");
        for _ in 0..BACKEDGES {
            a.op(0x5b); // JUMPDEST
            a.push0();
            a.push_u8(5);
            a.op(0x10); // LT constant bound
            a.push_label("loop_header");
            a.op(0x57); // JUMPI back to header, fallthrough otherwise
        }

        // Reachable filler to make the contract exactly 24 KiB.
        while a.bytes.len() + 1 < 24_576 {
            let remaining = 24_576 - 1 - a.bytes.len();
            if remaining >= 3 {
                a.push_u8(0);
                a.op(0x50);
            } else {
                a.op(0x50);
            }
        }
        a.op(0x00);
    });
    assert_eq!(code.len(), 24_576);

    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert_eq!(report.bytecode_len, 24_576);
    assert!(!report.functions.is_empty());
    let summary = report
        .functions
        .iter()
        .max_by_key(|f| f.reachable_blocks)
        .expect("summary");
    assert_eq!(summary.entry_pc, 0);
    assert!(summary.reachable_blocks <= MAX_REACHABLE_BLOCKS);
    assert!(!summary.truncated);
    assert!(summary.max_cfg_depth > 100);
    assert!(summary.loops.len() >= 3);
    assert!(
        summary
            .loops
            .iter()
            .any(|l| { l.bound == LoopBound::ConstantBounded && l.latch_pcs.len() >= BACKEDGES })
    );
    let json_a = report.to_json_pretty();
    let start_second = Instant::now();
    let report_b = analyze_contract(&code);
    let elapsed_second = start_second.elapsed();
    assert_eq!(json_a, report_b.to_json_pretty());
    assert!(
        elapsed < Duration::from_millis(750),
        "24KiB adversarial analysis took too long: {elapsed:?}"
    );
    assert!(
        elapsed_second < Duration::from_millis(750),
        "second 24KiB adversarial analysis took too long: {elapsed_second:?}"
    );
}
