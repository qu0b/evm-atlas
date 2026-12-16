//! Stage-3 research: static stack-height abstract interpreter and hazard verifier.
//!
//! Everything in this file is a standalone offline research harness built directly on
//! `evm_re::{disasm, cfg, metadata}`. It intentionally does not modify the engine.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_STACK_DEPTH: usize = 1024;
const WIDEN_AFTER_UPDATES: u32 = 4;
const MAX_BELLMAN_RELAXATIONS: usize = 2_000_000;

// ---------------------------------------------------------------------------
// 1. Complete Frontier -> Cancun opcode stack-effect table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StackEffect {
    /// Minimum number of stack items that must be present before executing the opcode.
    min_required_depth: u8,
    /// Number of stack items consumed (semantic pop count, not including DUP/SWAP peeks).
    pops: u8,
    /// Number of stack items produced.
    pushes: u8,
}

impl StackEffect {
    const fn new(min_required_depth: u8, pops: u8, pushes: u8) -> Self {
        Self {
            min_required_depth,
            pops,
            pushes,
        }
    }

    fn net_delta(self) -> i64 {
        self.pushes as i64 - self.pops as i64
    }
}

/// Exact stack effect for every opcode byte `0x00..=0xff`.
///
/// Unknown/invalid bytes are modeled as aborting no-ops (`min_required=0`, `pops=0`,
/// `pushes=0`). `DUPn` requires depth `n` and duplicates one item (`pops=0`, `pushes=1`,
/// net `+1`). `SWAPn` requires depth `n + 1` and leaves height unchanged (`pops=0`,
/// `pushes=0`, net `0`).
fn stack_effect(byte: u8) -> StackEffect {
    match byte {
        // 0x00: Stop and arithmetic
        0x00 => StackEffect::new(0, 0, 0),
        0x01..=0x07 => StackEffect::new(2, 2, 1),
        0x08..=0x09 => StackEffect::new(3, 3, 1),
        0x0a..=0x0b => StackEffect::new(2, 2, 1),

        // 0x10: Comparison & bitwise logic
        0x10..=0x14 => StackEffect::new(2, 2, 1),
        0x15 => StackEffect::new(1, 1, 1),
        0x16..=0x18 => StackEffect::new(2, 2, 1),
        0x19 => StackEffect::new(1, 1, 1),
        0x1a..=0x1d => StackEffect::new(2, 2, 1),
        0x1e => StackEffect::new(1, 1, 1),

        // 0x20: Keccak256
        0x20 => StackEffect::new(2, 2, 1),

        // 0x30: Environmental information
        0x30 => StackEffect::new(0, 0, 1),
        0x31 => StackEffect::new(1, 1, 1),
        0x32 => StackEffect::new(0, 0, 1),
        0x33 => StackEffect::new(0, 0, 1),
        0x34 => StackEffect::new(0, 0, 1),
        0x35 => StackEffect::new(1, 1, 1),
        0x36 => StackEffect::new(0, 0, 1),
        0x37 => StackEffect::new(3, 3, 0),
        0x38 => StackEffect::new(0, 0, 1),
        0x39 => StackEffect::new(3, 3, 0),
        0x3a => StackEffect::new(0, 0, 1),
        0x3b => StackEffect::new(1, 1, 1),
        0x3c => StackEffect::new(4, 4, 0),
        0x3d => StackEffect::new(0, 0, 1),
        0x3e => StackEffect::new(3, 3, 0),
        0x3f => StackEffect::new(1, 1, 1),

        // 0x40: Block information (Cancun includes BLOBHASH/BLOBBASEFEE)
        0x40 => StackEffect::new(1, 1, 1),
        0x41..=0x48 => StackEffect::new(0, 0, 1),
        0x49 => StackEffect::new(1, 1, 1),
        0x4a => StackEffect::new(0, 0, 1),

        // 0x50: Stack, memory, storage, flow
        0x50 => StackEffect::new(1, 1, 0),
        0x51 => StackEffect::new(1, 1, 1),
        0x52 | 0x53 => StackEffect::new(2, 2, 0),
        0x54 => StackEffect::new(1, 1, 1),
        0x55 => StackEffect::new(2, 2, 0),
        0x56 => StackEffect::new(1, 1, 0),
        0x57 => StackEffect::new(2, 2, 0),
        0x58..=0x5a => StackEffect::new(0, 0, 1),
        0x5b => StackEffect::new(0, 0, 0),
        0x5c => StackEffect::new(1, 1, 1),
        0x5d => StackEffect::new(2, 2, 0),
        0x5e => StackEffect::new(3, 3, 0),
        0x5f => StackEffect::new(0, 0, 1),

        // 0x60..=0x7f: PUSH1..PUSH32
        0x60..=0x7f => StackEffect::new(0, 0, 1),

        // 0x80..=0x8f: DUP1..DUP16
        0x80..=0x8f => {
            let n = byte - 0x7f;
            StackEffect::new(n, 0, 1)
        }

        // 0x90..=0x9f: SWAP1..SWAP16
        0x90..=0x9f => {
            let n = byte - 0x8f;
            StackEffect::new(n + 1, 0, 0)
        }

        // 0xa0..=0xa4: LOG0..LOG4
        0xa0..=0xa4 => {
            let k = byte - 0xa0;
            let required = 2 + k;
            StackEffect::new(required, required, 0)
        }

        // 0xf0..=0xff: System operations
        0xf0 => StackEffect::new(3, 3, 1),
        0xf1 | 0xf2 => StackEffect::new(7, 7, 1),
        0xf3 => StackEffect::new(2, 2, 0),
        0xf4 => StackEffect::new(6, 6, 1),
        0xf5 => StackEffect::new(4, 4, 1),
        0xfa => StackEffect::new(6, 6, 1),
        0xfd => StackEffect::new(2, 2, 0),
        0xfe => StackEffect::new(0, 0, 0),
        0xff => StackEffect::new(1, 1, 0),

        // All unassigned bytes are INVALID-like aborting opcodes.
        _ => StackEffect::new(0, 0, 0),
    }
}

// ---------------------------------------------------------------------------
// 2. Report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum HazardKind {
    GuaranteedStackUnderflow,
    LoopStackGrowthLeakOverflow,
    UnbalancedCfgJoinStackHeight,
    ExcessiveUnreachableDeadCode,
}

impl HazardKind {
    fn rank(self) -> u8 {
        match self {
            HazardKind::GuaranteedStackUnderflow => 0,
            HazardKind::LoopStackGrowthLeakOverflow => 1,
            HazardKind::UnbalancedCfgJoinStackHeight => 2,
            HazardKind::ExcessiveUnreachableDeadCode => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HazardFinding {
    kind: HazardKind,
    severity: Severity,
    pc: usize,
    block_start_pc: usize,
    opcode: Option<String>,
    required_depth: Option<usize>,
    max_depth: Option<usize>,
    cycle_net_delta: Option<i64>,
    cycle_blocks: Vec<usize>,
    incoming_heights: Vec<usize>,
    unreachable_bytes: Option<usize>,
    non_metadata_bytes: Option<usize>,
    detail: String,
}

impl HazardFinding {
    fn new(
        kind: HazardKind,
        severity: Severity,
        pc: usize,
        block_start_pc: usize,
        detail: String,
    ) -> Self {
        Self {
            kind,
            severity,
            pc,
            block_start_pc,
            opcode: None,
            required_depth: None,
            max_depth: None,
            cycle_net_delta: None,
            cycle_blocks: Vec::new(),
            incoming_heights: Vec::new(),
            unreachable_bytes: None,
            non_metadata_bytes: None,
            detail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BlockReport {
    start_pc: usize,
    end_pc: usize,
    reachable: bool,
    min_in: Option<usize>,
    max_in: Option<usize>,
    min_required: usize,
    net_delta: i64,
    peak_depth: Option<usize>,
    out_min: Option<usize>,
    out_max: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StackHazardReport {
    code_len: usize,
    metadata_offset: Option<usize>,
    metadata_tail_len: usize,
    non_metadata_bytes: usize,
    reachable_bytes: usize,
    unreachable_bytes: usize,
    reachable_block_count: usize,
    block_count: usize,
    fixpoint_steps: usize,
    fixpoint_truncated: bool,
    blocks: Vec<BlockReport>,
    findings: Vec<HazardFinding>,
}

impl StackHazardReport {
    fn findings_for(&self, kind: HazardKind) -> Vec<&HazardFinding> {
        self.findings.iter().filter(|f| f.kind == kind).collect()
    }
}

// ---------------------------------------------------------------------------
// 3. Static stack-height abstract interpreter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct BlockFlow {
    min_required_entry: usize,
    net_delta: i64,
    peak_delta: i64,
}

fn summarize_block(insns: &[Instruction], insn_start: usize, insn_end: usize) -> BlockFlow {
    let mut relative: i64 = 0;
    let mut min_required_entry: i64 = 0;
    let mut peak_delta: i64 = 0;

    for insn in &insns[insn_start..insn_end] {
        let effect = stack_effect(insn.opcode.byte);
        let required_here = effect.min_required_depth as i64 - relative;
        if required_here > min_required_entry {
            min_required_entry = required_here;
        }
        relative += effect.net_delta();
        if relative > peak_delta {
            peak_delta = relative;
        }
    }

    BlockFlow {
        min_required_entry: min_required_entry.max(0) as usize,
        net_delta: relative,
        peak_delta,
    }
}

fn clamp_depth(depth: i64) -> usize {
    depth.clamp(0, MAX_STACK_DEPTH as i64) as usize
}

fn instruction_span(insn: &Instruction, code_len: usize) -> usize {
    let start = insn.pc.min(code_len);
    let end = insn
        .pc
        .saturating_add(insn.byte_len())
        .min(code_len)
        .max(start);
    end - start
}

fn structural_reachable_blocks(cfg: &ControlFlowGraph) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    if !cfg.blocks.contains_key(&0) {
        return visited;
    }
    let mut queue = VecDeque::new();
    visited.insert(0);
    queue.push_back(0);
    while let Some(pc) = queue.pop_front() {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    visited
}

fn analyze_stack_hazards(raw_bytecode: &[u8]) -> StackHazardReport {
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let metadata_offset = metadata.as_ref().map(|m| m.offset);
    let metadata_tail_len = metadata.as_ref().map(|m| m.tail_len).unwrap_or(0);
    let non_metadata_bytes = exec_slice.len();

    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let flows: BTreeMap<usize, BlockFlow> = cfg
        .blocks
        .iter()
        .map(|(&pc, block)| {
            (
                pc,
                summarize_block(&insns, block.insn_start, block.insn_end),
            )
        })
        .collect();

    let mut states: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut update_counts: BTreeMap<usize, u32> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();

    if cfg.blocks.contains_key(&0) {
        states.insert(0, (0, 0));
        update_counts.insert(0, 0);
        queue.push_back(0);
        queued.insert(0);
    }

    let max_fixpoint_steps = (cfg.blocks.len().saturating_mul(16)).clamp(4096, 250_000);
    let mut fixpoint_steps = 0usize;
    let mut fixpoint_truncated = false;

    while let Some(pc) = queue.pop_front() {
        queued.remove(&pc);
        if fixpoint_steps >= max_fixpoint_steps {
            fixpoint_truncated = true;
            break;
        }
        fixpoint_steps += 1;

        let Some(&(in_min, in_max)) = states.get(&pc) else {
            continue;
        };
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let Some(flow) = flows.get(&pc).copied() else {
            continue;
        };

        // A block whose maximum possible entry depth is below its minimum required
        // depth aborts on every path. Do not propagate its outgoing edges: successors
        // are dynamically unreachable and must not be blamed for downstream errors.
        // Because `in_max` only grows during the fixpoint, a block that becomes
        // non-aborting on a later update is requeued and its edges are propagated then.
        if in_max < flow.min_required_entry {
            continue;
        }

        let out_min = clamp_depth(in_min as i64 + flow.net_delta);
        let out_max = clamp_depth(in_max as i64 + flow.net_delta);

        for edge in &block.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            match states.get(&target).copied() {
                None => {
                    states.insert(target, (out_min, out_max));
                    update_counts.insert(target, 1);
                    if queued.insert(target) {
                        queue.push_back(target);
                    }
                }
                Some((old_min, old_max)) => {
                    let mut new_min = old_min.min(out_min);
                    let mut new_max = old_max.max(out_max);
                    if new_min != old_min || new_max != old_max {
                        let count = update_counts.entry(target).or_insert(0);
                        *count += 1;
                        if *count >= WIDEN_AFTER_UPDATES {
                            if new_min < old_min {
                                new_min = 0;
                            }
                            if new_max > old_max {
                                new_max = MAX_STACK_DEPTH;
                            }
                        }
                        if new_min != old_min || new_max != old_max {
                            states.insert(target, (new_min, new_max));
                            if queued.insert(target) {
                                queue.push_back(target);
                            }
                        }
                    }
                }
            }
        }
    }

    // Per-block reports.
    let mut block_reports = Vec::with_capacity(cfg.blocks.len());
    let mut block_out: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for (&pc, block) in &cfg.blocks {
        let flow = flows[&pc];
        if let Some(&(in_min, in_max)) = states.get(&pc) {
            let out_min = clamp_depth(in_min as i64 + flow.net_delta);
            let out_max = clamp_depth(in_max as i64 + flow.net_delta);
            let peak = clamp_depth(in_max as i64 + flow.peak_delta);
            block_out.insert(pc, (out_min, out_max));
            block_reports.push(BlockReport {
                start_pc: pc,
                end_pc: block.end_pc,
                reachable: true,
                min_in: Some(in_min),
                max_in: Some(in_max),
                min_required: flow.min_required_entry,
                net_delta: flow.net_delta,
                peak_depth: Some(peak),
                out_min: Some(out_min),
                out_max: Some(out_max),
            });
        } else {
            block_reports.push(BlockReport {
                start_pc: pc,
                end_pc: block.end_pc,
                reachable: false,
                min_in: None,
                max_in: None,
                min_required: flow.min_required_entry,
                net_delta: flow.net_delta,
                peak_depth: None,
                out_min: None,
                out_max: None,
            });
        }
    }

    let mut findings: Vec<HazardFinding> = Vec::new();
    let mut guaranteed_underflow_at: BTreeMap<usize, usize> = BTreeMap::new();

    // Detector 1: GuaranteedStackUnderflow.
    for (&pc, block) in &cfg.blocks {
        let Some(&(_, max_in)) = states.get(&pc) else {
            continue;
        };
        let mut relative: i64 = 0;
        for insn in &insns[block.insn_start..block.insn_end] {
            let effect = stack_effect(insn.opcode.byte);
            let max_before = max_in as i64 + relative;
            if max_before < effect.min_required_depth as i64 {
                let required = effect.min_required_depth as usize;
                let observed = max_before.max(0) as usize;
                let mut finding = HazardFinding::new(
                    HazardKind::GuaranteedStackUnderflow,
                    Severity::Critical,
                    insn.pc,
                    pc,
                    format!(
                        "{} requires depth {} but maximum reachable depth is {}",
                        insn.opcode.name, required, observed
                    ),
                );
                finding.opcode = Some(insn.opcode.name.to_string());
                finding.required_depth = Some(required);
                finding.max_depth = Some(observed);
                findings.push(finding);
                guaranteed_underflow_at.insert(pc, insn.pc);
                break;
            }
            relative += effect.net_delta();
        }
    }

    // Detector 2: LoopStackGrowthLeakOverflow.
    if !states.is_empty() {
        let reachable_nodes: Vec<usize> = states.keys().copied().collect();
        let index_of: BTreeMap<usize, usize> = reachable_nodes
            .iter()
            .enumerate()
            .map(|(i, &pc)| (pc, i))
            .collect();
        let node_weights: Vec<i64> = reachable_nodes
            .iter()
            .map(|pc| flows.get(pc).map(|f| f.net_delta).unwrap_or(0))
            .collect();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); reachable_nodes.len()];
        for (u, &pc) in reachable_nodes.iter().enumerate() {
            if let Some(block) = cfg.blocks.get(&pc) {
                let mut targets: Vec<usize> = block
                    .edges
                    .iter()
                    .filter_map(|edge| index_of.get(&edge.target_pc).copied())
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                adj[u] = targets;
            }
        }

        let mut components = strongly_connected_components(&adj);
        for comp in &mut components {
            comp.sort_unstable();
        }
        components.sort_by_key(|comp| comp.first().copied().unwrap_or(usize::MAX));

        let mut relax_budget = MAX_BELLMAN_RELAXATIONS;
        for comp in &components {
            let cyclic = comp.len() > 1 || adj[comp[0]].contains(&comp[0]);
            if !cyclic {
                continue;
            }
            if let Some((cycle_delta, cycle_nodes)) =
                detect_positive_cycle(comp, &adj, &node_weights, &mut relax_budget)
            {
                let cycle_pcs: Vec<usize> = cycle_nodes
                    .iter()
                    .map(|&idx| reachable_nodes[idx])
                    .collect();
                let first_pc = cycle_pcs.first().copied().unwrap_or(0);
                let mut finding = HazardFinding::new(
                    HazardKind::LoopStackGrowthLeakOverflow,
                    Severity::High,
                    first_pc,
                    first_pc,
                    format!(
                        "reachable loop cycle has positive net stack delta +{}",
                        cycle_delta
                    ),
                );
                finding.cycle_net_delta = Some(cycle_delta);
                finding.cycle_blocks = cycle_pcs;
                findings.push(finding);
            }
        }
    }

    // Detector 3: UnbalancedCfgJoinStackHeight.
    let mut incoming_live_heights: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (&src_pc, block) in &cfg.blocks {
        let Some(&(out_min, out_max)) = block_out.get(&src_pc) else {
            continue;
        };
        if out_min != out_max {
            continue;
        }
        if guaranteed_underflow_at.contains_key(&src_pc) || block.ends_with_revert {
            continue;
        }
        for edge in &block.edges {
            if !cfg.blocks.contains_key(&edge.target_pc) || !states.contains_key(&edge.target_pc) {
                continue;
            }
            incoming_live_heights
                .entry(edge.target_pc)
                .or_default()
                .push(out_min);
        }
    }
    for (&target_pc, heights) in &incoming_live_heights {
        if heights.len() < 2 {
            continue;
        }
        let mut unique: Vec<usize> = heights.clone();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() > 1 {
            let first = heights.first().copied().unwrap_or(0);
            let mut finding = HazardFinding::new(
                HazardKind::UnbalancedCfgJoinStackHeight,
                Severity::Medium,
                target_pc,
                target_pc,
                format!(
                    "CFG join receives {} live incoming stack heights {:?}",
                    heights.len(),
                    unique
                ),
            );
            finding.incoming_heights = unique;
            finding.max_depth = Some(first.max(heights.iter().copied().max().unwrap_or(first)));
            findings.push(finding);
        }
    }

    // Detector 4: ExcessiveUnreachableDeadCode.
    let reachable_blocks = structural_reachable_blocks(&cfg);
    let mut reachable_bytes = 0usize;
    let mut unreachable_bytes = 0usize;
    let mut first_unreachable_pc: Option<usize> = None;
    for (&pc, block) in &cfg.blocks {
        let block_bytes: usize = insns[block.insn_start..block.insn_end]
            .iter()
            .map(|insn| instruction_span(insn, non_metadata_bytes))
            .sum();
        if reachable_blocks.contains(&pc) {
            reachable_bytes += block_bytes;
        } else {
            unreachable_bytes += block_bytes;
            if first_unreachable_pc.is_none() {
                first_unreachable_pc = Some(pc);
            }
        }
    }
    if non_metadata_bytes > 0
        && unreachable_bytes >= 16
        && (unreachable_bytes as u128) * 100 >= (non_metadata_bytes as u128) * 30
    {
        let first_pc = first_unreachable_pc.unwrap_or(0);
        let mut finding = HazardFinding::new(
            HazardKind::ExcessiveUnreachableDeadCode,
            Severity::Low,
            first_pc,
            first_pc,
            format!(
                "{} of {} non-metadata bytes ({:.1}%) are unreachable",
                unreachable_bytes,
                non_metadata_bytes,
                if non_metadata_bytes == 0 {
                    0.0
                } else {
                    unreachable_bytes as f64 * 100.0 / non_metadata_bytes as f64
                }
            ),
        );
        finding.unreachable_bytes = Some(unreachable_bytes);
        finding.non_metadata_bytes = Some(non_metadata_bytes);
        findings.push(finding);
    }

    findings.sort_by_key(|f| {
        (
            f.severity.rank(),
            f.kind.rank(),
            f.pc,
            f.block_start_pc,
            f.detail.clone(),
        )
    });

    StackHazardReport {
        code_len: raw_bytecode.len(),
        metadata_offset,
        metadata_tail_len,
        non_metadata_bytes,
        reachable_bytes,
        unreachable_bytes,
        reachable_block_count: reachable_blocks.len(),
        block_count: cfg.blocks.len(),
        fixpoint_steps,
        fixpoint_truncated,
        blocks: block_reports,
        findings,
    }
}

fn strongly_connected_components(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);

    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&(u, next_edge)) = stack.last() {
            if next_edge < adj[u].len() {
                let v = adj[u][next_edge];
                stack.last_mut().expect("stack is non-empty").1 += 1;
                if !visited[v] {
                    visited[v] = true;
                    stack.push((v, 0));
                }
            } else {
                stack.pop();
                order.push(u);
            }
        }
    }

    let mut reverse = vec![Vec::new(); n];
    for (u, edges) in adj.iter().enumerate() {
        for &v in edges {
            reverse[v].push(u);
        }
    }
    for edges in &mut reverse {
        edges.sort_unstable();
    }

    let mut component_id = vec![usize::MAX; n];
    let mut components = Vec::new();
    for &start in order.iter().rev() {
        if component_id[start] != usize::MAX {
            continue;
        }
        let id = components.len();
        let mut component = Vec::new();
        let mut stack = vec![start];
        component_id[start] = id;
        while let Some(u) = stack.pop() {
            component.push(u);
            for &v in &reverse[u] {
                if component_id[v] == usize::MAX {
                    component_id[v] = id;
                    stack.push(v);
                }
            }
        }
        components.push(component);
    }
    components
}

fn detect_positive_cycle(
    comp: &[usize],
    adj: &[Vec<usize>],
    node_weights: &[i64],
    relax_budget: &mut usize,
) -> Option<(i64, Vec<usize>)> {
    let mut local_of: BTreeMap<usize, usize> = BTreeMap::new();
    for (local, &node) in comp.iter().enumerate() {
        local_of.insert(node, local);
    }
    let mut local_adj: Vec<Vec<usize>> = vec![Vec::new(); comp.len()];
    for (local, &node) in comp.iter().enumerate() {
        let mut targets: Vec<usize> = adj[node]
            .iter()
            .filter_map(|target| local_of.get(target).copied())
            .collect();
        targets.sort_unstable();
        targets.dedup();
        local_adj[local] = targets;
    }

    // Fast linear pass: all DFS back-edge fundamental cycles.
    let n = comp.len();
    let mut color = vec![0u8; n];
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut prefix = vec![0i64; n];
    let mut best: Option<(i64, Vec<usize>)> = None;

    for start in 0..n {
        if color[start] != 0 {
            continue;
        }
        color[start] = 1;
        prefix[start] = node_weights[comp[start]];
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&(u, next_edge)) = stack.last() {
            if next_edge < local_adj[u].len() {
                let v = local_adj[u][next_edge];
                stack.last_mut().expect("stack is non-empty").1 += 1;
                if color[v] == 0 {
                    color[v] = 1;
                    parent[v] = Some(u);
                    prefix[v] = prefix[u] + node_weights[comp[v]];
                    stack.push((v, 0));
                } else if color[v] == 1 {
                    let cycle_delta = prefix[u] - prefix[v] + node_weights[comp[v]];
                    if cycle_delta > 0 {
                        let mut cycle_local = vec![u];
                        let mut cur = u;
                        while cur != v {
                            let Some(p) = parent[cur] else {
                                break;
                            };
                            cur = p;
                            cycle_local.push(cur);
                        }
                        if cur == v {
                            cycle_local.sort_unstable();
                            cycle_local.dedup();
                            let mut cycle_nodes: Vec<usize> =
                                cycle_local.iter().map(|&li| comp[li]).collect();
                            cycle_nodes.sort_unstable();
                            cycle_nodes.dedup();
                            let better = best
                                .as_ref()
                                .map(|(delta, nodes)| {
                                    cycle_delta > *delta
                                        || (cycle_delta == *delta && cycle_nodes < *nodes)
                                })
                                .unwrap_or(true);
                            if better {
                                best = Some((cycle_delta, cycle_nodes));
                            }
                        }
                    }
                }
            } else {
                color[u] = 2;
                stack.pop();
            }
        }
    }

    if best.is_some() {
        return best;
    }

    // Exact Bellman-Ford max-relaxation pass for non-fundamental positive cycles,
    // bounded by a strict deterministic relaxation budget.
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for (u, targets) in local_adj.iter().enumerate() {
        for &v in targets {
            edges.push((u, v));
        }
    }
    let mut dist = vec![0i64; n];
    let mut pred: Vec<Option<usize>> = vec![None; n];
    let mut last_updated: Option<usize> = None;

    for iteration in 0..n {
        let mut updated = false;
        for &(u, v) in &edges {
            if *relax_budget == 0 {
                return None;
            }
            *relax_budget -= 1;
            let candidate = dist[u].saturating_add(node_weights[comp[u]]);
            if candidate > dist[v] {
                dist[v] = candidate;
                pred[v] = Some(u);
                updated = true;
                last_updated = Some(v);
            }
        }
        if !updated {
            return None;
        }
        if iteration + 1 == n {
            let mut x = last_updated?;
            for _ in 0..n {
                x = pred[x]?;
            }
            let mut cycle_local = Vec::new();
            let mut cur = x;
            loop {
                cycle_local.push(cur);
                cur = pred[cur]?;
                if cur == x {
                    break;
                }
                if cycle_local.len() > n {
                    return None;
                }
            }
            cycle_local.sort_unstable();
            cycle_local.dedup();
            let cycle_delta: i64 = cycle_local.iter().map(|&li| node_weights[comp[li]]).sum();
            if cycle_delta <= 0 {
                return None;
            }
            let mut cycle_nodes: Vec<usize> = cycle_local.iter().map(|&li| comp[li]).collect();
            cycle_nodes.sort_unstable();
            cycle_nodes.dedup();
            return Some((cycle_delta, cycle_nodes));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Bytecode assembly helpers
// ---------------------------------------------------------------------------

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

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(self.labels.insert(name.to_string(), pc).is_none());
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push2_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn finish(&mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let bytes = u16::try_from(target)
                .unwrap_or_else(|_| panic!("label out of PUSH2 range: {label}"))
                .to_be_bytes();
            self.code[*pos] = bytes[0];
            self.code[*pos + 1] = bytes[1];
        }
        self.code.clone()
    }
}

fn solc_metadata_tail() -> Vec<u8> {
    // solc-style CBOR map: {"ipfs": <34-byte digest>, "solc": <0.8.20 bytes>}
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[0x12; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = u16::try_from(cbor.len()).expect("small cbor");
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

// ---------------------------------------------------------------------------
// Tests: opcode table
// ---------------------------------------------------------------------------

#[test]
fn opcode_table_covers_all_256_bytes_with_consistent_invariants() {
    for byte in 0u8..=u8::MAX {
        let effect = stack_effect(byte);
        assert!(
            effect.min_required_depth >= effect.pops,
            "byte 0x{byte:02x}: min_required must cover pops"
        );
        let net = i64::from(effect.pushes) - i64::from(effect.pops);
        assert_eq!(effect.net_delta(), net);
        assert!(effect.min_required_depth <= 17);
        assert!(effect.pops <= 7);
        assert!(effect.pushes <= 1);
    }
}

#[test]
fn opcode_effects_dup_and_swap_require_exact_depth() {
    assert_eq!(stack_effect(0x80), StackEffect::new(1, 0, 1));
    assert_eq!(stack_effect(0x80).net_delta(), 1);
    assert_eq!(stack_effect(0x8f), StackEffect::new(16, 0, 1));
    assert_eq!(stack_effect(0x8f).net_delta(), 1);

    assert_eq!(stack_effect(0x90), StackEffect::new(2, 0, 0));
    assert_eq!(stack_effect(0x90).net_delta(), 0);
    assert_eq!(stack_effect(0x9f), StackEffect::new(17, 0, 0));
    assert_eq!(stack_effect(0x9f).net_delta(), 0);
}

#[test]
fn opcode_effects_call_family_and_create() {
    assert_eq!(stack_effect(0xf1), StackEffect::new(7, 7, 1));
    assert_eq!(stack_effect(0xf2), StackEffect::new(7, 7, 1));
    assert_eq!(stack_effect(0xf4), StackEffect::new(6, 6, 1));
    assert_eq!(stack_effect(0xfa), StackEffect::new(6, 6, 1));
    assert_eq!(stack_effect(0xf0), StackEffect::new(3, 3, 1));
    assert_eq!(stack_effect(0xf5), StackEffect::new(4, 4, 1));
}

#[test]
fn opcode_effects_log_family() {
    for k in 0u8..=4 {
        let effect = stack_effect(0xa0 + k);
        assert_eq!(effect, StackEffect::new(2 + k, 2 + k, 0));
        assert_eq!(effect.net_delta(), -i64::from(2 + k));
    }
}

#[test]
fn opcode_effects_push_family() {
    assert_eq!(stack_effect(0x5f), StackEffect::new(0, 0, 1));
    for push in 0x60u8..=0x7f {
        assert_eq!(stack_effect(push), StackEffect::new(0, 0, 1));
    }
}

#[test]
fn opcode_effects_cancun_extensions() {
    assert_eq!(stack_effect(0x5c), StackEffect::new(1, 1, 1)); // TLOAD
    assert_eq!(stack_effect(0x5d), StackEffect::new(2, 2, 0)); // TSTORE
    assert_eq!(stack_effect(0x5e), StackEffect::new(3, 3, 0)); // MCOPY
    assert_eq!(stack_effect(0x49), StackEffect::new(1, 1, 1)); // BLOBHASH
    assert_eq!(stack_effect(0x4a), StackEffect::new(0, 0, 1)); // BLOBBASEFEE
    assert_eq!(stack_effect(0x5f), StackEffect::new(0, 0, 1)); // PUSH0
}

#[test]
fn opcode_effects_unknown_bytes_are_inert_aborts() {
    for byte in [0x0cu8, 0x0f, 0x1f, 0x21, 0x4b, 0xa5, 0xef, 0xf6, 0xfb] {
        assert_eq!(stack_effect(byte), StackEffect::new(0, 0, 0));
    }
}

// ---------------------------------------------------------------------------
// Tests: clean controls
// ---------------------------------------------------------------------------

#[test]
fn clean_balanced_dispatcher_has_zero_findings() {
    let mut asm = Asm::new();
    asm.push0(); // 0x5f
    asm.op(0x35); // CALLDATALOAD
    asm.push1(0xe0);
    asm.op(0x1c); // SHR
    asm.op(0x63); // PUSH4
    asm.code.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    asm.op(0x14); // EQ
    asm.push2_label("transfer");
    asm.op(0x57); // JUMPI
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
    asm.label("transfer");
    asm.op(0x5b); // JUMPDEST
    asm.push0();
    asm.push0();
    asm.op(0xf3); // RETURN
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(report.unreachable_bytes, 0);
    assert_eq!(report.reachable_block_count, report.block_count);
}

#[test]
fn clean_diamond_if_else_same_height_has_zero_findings() {
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push2_label("then");
    asm.op(0x57); // JUMPI
    asm.push1(0xaa);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("then");
    asm.op(0x5b); // JUMPDEST
    asm.push1(0xbb);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("join");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let join = report
        .blocks
        .iter()
        .find(|b| b.start_pc == asm.labels["join"])
        .expect("join block report");
    assert_eq!(join.min_in, Some(1));
    assert_eq!(join.max_in, Some(1));
}

#[test]
fn clean_zero_delta_loop_is_not_stack_growth_leak() {
    let mut asm = Asm::new();
    asm.label("loop");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push2_label("loop");
    asm.op(0x57); // JUMPI
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let loop_block = report
        .blocks
        .iter()
        .find(|b| b.start_pc == 0)
        .expect("loop block");
    assert_eq!(loop_block.net_delta, 0);
}

#[test]
fn negative_delta_loop_is_not_flagged_as_stack_growth_leak() {
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push1(2);
    asm.push2_label("loop");
    asm.op(0x56); // JUMP
    asm.label("loop");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP
    asm.push2_label("loop");
    asm.op(0x56); // JUMP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report
            .findings_for(HazardKind::LoopStackGrowthLeakOverflow)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
    let loop_block = report
        .blocks
        .iter()
        .find(|b| b.start_pc == asm.labels["loop"])
        .expect("loop block");
    assert_eq!(loop_block.net_delta, -1);
}

#[test]
fn clean_short_contract_with_cbor_metadata_above_30_percent() {
    let mut code = vec![0x5f, 0x50, 0x00]; // PUSH0 POP STOP
    let metadata = solc_metadata_tail();
    code.extend_from_slice(&metadata);

    let report = analyze_stack_hazards(&code);
    assert!(report.metadata_offset.is_some());
    assert_eq!(report.metadata_tail_len, metadata.len());
    assert_eq!(report.non_metadata_bytes, 3);
    assert_eq!(report.unreachable_bytes, 0);
    assert!(
        metadata.len() * 100 > code.len() * 30,
        "fixture must exercise metadata > 30% of total bytes"
    );
    assert!(
        report
            .findings_for(HazardKind::ExcessiveUnreachableDeadCode)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests: guaranteed stack underflow
// ---------------------------------------------------------------------------

#[test]
fn guaranteed_underflow_push1_add() {
    let code = [0x60, 0x01, 0x01]; // PUSH1 1; ADD
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1);
    let finding = findings[0];
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.pc, 2);
    assert_eq!(finding.opcode.as_deref(), Some("ADD"));
    assert_eq!(finding.required_depth, Some(2));
    assert_eq!(finding.max_depth, Some(1));
}

#[test]
fn guaranteed_underflow_swap1_on_one_item() {
    let code = [0x60, 0x01, 0x90]; // PUSH1 1; SWAP1
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].pc, 2);
    assert_eq!(findings[0].required_depth, Some(2));
    assert_eq!(findings[0].max_depth, Some(1));
}

#[test]
fn guaranteed_underflow_dup2_on_one_item() {
    let code = [0x60, 0x01, 0x81]; // PUSH1 1; DUP2
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].opcode.as_deref(), Some("DUP2"));
    assert_eq!(findings[0].required_depth, Some(2));
    assert_eq!(findings[0].max_depth, Some(1));
}

#[test]
fn underflow_in_unreachable_block_is_not_reported() {
    let mut asm = Asm::new();
    asm.op(0x00); // STOP
    asm.op(0x5b); // unreachable JUMPDEST
    asm.op(0x01); // unreachable ADD underflow
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report
            .findings_for(HazardKind::GuaranteedStackUnderflow)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn sufficient_stack_height_avoids_underflow() {
    let code = [0x60, 0x01, 0x60, 0x02, 0x01, 0x00]; // PUSH1 1; PUSH1 2; ADD; STOP
    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests: loop stack growth leak
// ---------------------------------------------------------------------------

#[test]
fn loop_stack_growth_leak_positive_delta_detected() {
    // JUMPDEST; PUSH1 1; DUP1; PUSH1 <loop=0>; JUMPI  => cycle net delta +1
    let code = [0x5b, 0x60, 0x01, 0x80, 0x60, 0x00, 0x57];
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::LoopStackGrowthLeakOverflow);
    assert_eq!(findings.len(), 1);
    let finding = findings[0];
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.cycle_net_delta, Some(1));
    assert_eq!(finding.cycle_blocks, vec![0]);
}

#[test]
fn loop_stack_growth_leak_across_multiple_blocks() {
    let mut asm = Asm::new();
    asm.label("header");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("body");
    asm.op(0x56); // JUMP
    asm.label("body");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.op(0x80); // DUP1
    asm.push2_label("header");
    asm.op(0x57); // JUMPI
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::LoopStackGrowthLeakOverflow);
    assert_eq!(findings.len(), 1);
    let finding = findings[0];
    assert_eq!(finding.cycle_net_delta, Some(1));
    assert_eq!(
        finding.cycle_blocks,
        vec![asm.labels["header"], asm.labels["body"]]
    );
}

// ---------------------------------------------------------------------------
// Tests: unbalanced CFG join
// ---------------------------------------------------------------------------

#[test]
fn unbalanced_diamond_join_detected() {
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push2_label("then");
    asm.op(0x57); // JUMPI
    asm.push1(0xaa);
    asm.push1(0xbb);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("then");
    asm.op(0x5b); // JUMPDEST
    asm.push1(0xcc);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("join");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::UnbalancedCfgJoinStackHeight);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    let finding = findings[0];
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.block_start_pc, asm.labels["join"]);
    assert_eq!(finding.incoming_heights, vec![1, 2]);
}

#[test]
fn balanced_diamond_with_reverting_branch_is_not_unbalanced_join() {
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push2_label("then");
    asm.op(0x57); // JUMPI
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
    asm.label("then");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("join");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report
            .findings_for(HazardKind::UnbalancedCfgJoinStackHeight)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests: dead code
// ---------------------------------------------------------------------------

#[test]
fn excessive_unreachable_dead_code_decoy_detected() {
    let mut code = vec![0x00]; // STOP
    code.extend_from_slice(&[0x5b]); // JUMPDEST
    code.extend_from_slice(&[0x60, 0x01, 0x50]); // PUSH1 1; POP
    while code.len() < 32 {
        code.push(0x5b);
    }

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::ExcessiveUnreachableDeadCode);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    let finding = findings[0];
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(finding.unreachable_bytes, Some(31));
    assert_eq!(finding.non_metadata_bytes, Some(32));
    assert_eq!(report.reachable_bytes, 1);
    assert_eq!(report.unreachable_bytes, 31);
}

#[test]
fn dead_code_minimum_16_bytes_boundary() {
    let mut fifteen = vec![0x00];
    fifteen.extend(std::iter::repeat_n(0x5b, 15));
    let report = analyze_stack_hazards(&fifteen);
    assert!(
        report
            .findings_for(HazardKind::ExcessiveUnreachableDeadCode)
            .is_empty()
    );

    let mut sixteen = vec![0x00];
    sixteen.extend(std::iter::repeat_n(0x5b, 16));
    let report = analyze_stack_hazards(&sixteen);
    let findings = report.findings_for(HazardKind::ExcessiveUnreachableDeadCode);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].unreachable_bytes, Some(16));
}

#[test]
fn dead_code_below_30_percent_not_flagged() {
    let mut code = Vec::new();
    for _ in 0..17 {
        code.extend_from_slice(&[0x60, 0x00, 0x50]); // PUSH1 0; POP (51 reachable bytes)
    }
    code.push(0x00); // STOP
    code.extend(std::iter::repeat_n(0x5b, 16)); // 16 unreachable bytes
    let report = analyze_stack_hazards(&code);
    assert_eq!(report.unreachable_bytes, 16);
    assert!(report.non_metadata_bytes > 53);
    assert!(
        report
            .findings_for(HazardKind::ExcessiveUnreachableDeadCode)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn dead_code_excludes_large_cbor_metadata_from_denominator() {
    let mut code = vec![0x60, 0x01, 0x50, 0x00]; // PUSH1 1; POP; STOP
    let exec_len = code.len();
    code.extend_from_slice(&solc_metadata_tail());

    let report = analyze_stack_hazards(&code);
    assert_eq!(report.non_metadata_bytes, exec_len);
    assert_eq!(report.metadata_tail_len, code.len() - exec_len);
    assert_eq!(report.unreachable_bytes, 0);
    assert!(
        report
            .findings_for(HazardKind::ExcessiveUnreachableDeadCode)
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Tests: Cancun opcodes, malformed inputs, report determinism, latency
// ---------------------------------------------------------------------------

#[test]
fn cancun_opcodes_analysis_clean_and_peak_depth() {
    let code = [
        0x5f, // PUSH0
        0x4a, // BLOBBASEFEE
        0x49, // BLOBHASH
        0x5c, // TLOAD
        0x5d, // TSTORE
        0x5f, 0x5f, 0x5f, // PUSH0 x3
        0x5e, // MCOPY
        0x00, // STOP
    ];
    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let block = report.blocks.first().expect("entry block");
    assert_eq!(block.peak_depth, Some(3));
    assert_eq!(block.out_min, Some(0));
    assert_eq!(block.out_max, Some(0));
}

#[test]
fn empty_and_malformed_bytecode_do_not_panic() {
    for code in [
        vec![],
        vec![0x61],             // truncated PUSH2
        vec![0x61, 0x00],       // truncated PUSH2 with one byte
        vec![0xfe],             // INVALID
        vec![0x0c],             // unassigned opcode
        vec![0x56],             // dynamic JUMP without target
        vec![0x00, 0xff, 0x00], // bytes after STOP
    ] {
        let report = analyze_stack_hazards(&code);
        assert_eq!(report.code_len, code.len());
        assert_eq!(report.non_metadata_bytes, code.len());
    }
}

#[test]
fn report_tracks_block_min_required_net_delta_peak_out() {
    // PUSH1 1; PUSH1 2; ADD; STOP => peak 2, out 1
    let code = [0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
    let report = analyze_stack_hazards(&code);
    let block = report.blocks.first().expect("entry block");
    assert!(block.reachable);
    assert_eq!(block.min_in, Some(0));
    assert_eq!(block.max_in, Some(0));
    assert_eq!(block.min_required, 0);
    assert_eq!(block.net_delta, 1);
    assert_eq!(block.peak_depth, Some(2));
    assert_eq!(block.out_min, Some(1));
    assert_eq!(block.out_max, Some(1));
}

#[test]
fn deterministic_json_report_roundtrip() {
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push2_label("then");
    asm.op(0x57); // JUMPI
    asm.push1(0xaa);
    asm.push1(0xbb);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("then");
    asm.op(0x5b); // JUMPDEST
    asm.push1(0xcc);
    asm.push2_label("join");
    asm.op(0x56); // JUMP
    asm.label("join");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report_a = analyze_stack_hazards(&code);
    let report_b = analyze_stack_hazards(&code);
    assert_eq!(report_a, report_b);
    let json_a = serde_json::to_string(&report_a).expect("serialize report");
    let json_b = serde_json::to_string(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    let decoded: StackHazardReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(decoded, report_a);
    assert!(decoded.findings.iter().any(|f| {
        f.kind == HazardKind::UnbalancedCfgJoinStackHeight && f.incoming_heights == vec![1, 2]
    }));
}

#[test]
fn adversarial_24kib_latency_under_one_second() {
    // 3,072 packed positive-delta self-loop blocks (8 bytes each = 24 KiB).
    let mut code = Vec::with_capacity(24 * 1024);
    for start in (0usize..(24 * 1024)).step_by(8) {
        let target = u16::try_from(start).expect("fits in PUSH2");
        let bytes = target.to_be_bytes();
        code.extend_from_slice(&[0x5b, 0x60, 0x01, 0x80, 0x61, bytes[0], bytes[1], 0x57]);
    }
    assert_eq!(code.len(), 24 * 1024);

    let started = Instant::now();
    let report = analyze_stack_hazards(&code);
    let json = serde_json::to_string(&report).expect("serialize adversarial report");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {elapsed:?} (budget 1s)"
    );
    assert!(!report.fixpoint_truncated);
    assert_eq!(report.block_count, 3072);
    assert!(!report.findings.is_empty());
    assert!(!json.is_empty());
}

// ---------------------------------------------------------------------------
// Red-team audit regressions: opcode table, loop cycles, underflow isolation,
// malformed metadata, and adversarial CBOR/bytecode boundaries.
// ---------------------------------------------------------------------------

#[test]
fn opcode_effects_multi_pop_families_verified() {
    // ADDMOD / MULMOD: 3 pops, 1 push (net -2).
    for byte in [0x08u8, 0x09] {
        let effect = stack_effect(byte);
        assert_eq!(effect, StackEffect::new(3, 3, 1));
        assert_eq!(effect.net_delta(), -2);
    }

    // EXTCODECOPY: 4 pops, 0 pushes (net -4).
    let extcodecopy = stack_effect(0x3c);
    assert_eq!(extcodecopy, StackEffect::new(4, 4, 0));
    assert_eq!(extcodecopy.net_delta(), -4);

    // 3-pop copy/environment opcodes: 3 pops, 0 pushes (net -3).
    for byte in [0x37u8, 0x39, 0x3e, 0x5e] {
        let effect = stack_effect(byte);
        assert_eq!(effect, StackEffect::new(3, 3, 0));
        assert_eq!(effect.net_delta(), -3);
    }

    // CALL/CALLCODE: 7 pops, 1 push (net -6); DELEGATECALL/STATICCALL: 6 pops, 1 push (net -5).
    for byte in [0xf1u8, 0xf2] {
        let effect = stack_effect(byte);
        assert_eq!(effect, StackEffect::new(7, 7, 1));
        assert_eq!(effect.net_delta(), -6);
    }
    for byte in [0xf4u8, 0xfa] {
        let effect = stack_effect(byte);
        assert_eq!(effect, StackEffect::new(6, 6, 1));
        assert_eq!(effect.net_delta(), -5);
    }

    // CREATE: 3 pops, 1 push (net -2); CREATE2: 4 pops, 1 push (net -3).
    assert_eq!(stack_effect(0xf0), StackEffect::new(3, 3, 1));
    assert_eq!(stack_effect(0xf0).net_delta(), -2);
    assert_eq!(stack_effect(0xf5), StackEffect::new(4, 4, 1));
    assert_eq!(stack_effect(0xf5).net_delta(), -3);

    // RETURN/REVERT: 2 pops, 0 pushes; SELFDESTRUCT: 1 pop, 0 pushes.
    for byte in [0xf3u8, 0xfd] {
        let effect = stack_effect(byte);
        assert_eq!(effect, StackEffect::new(2, 2, 0));
        assert_eq!(effect.net_delta(), -2);
    }
    let selfdestruct = stack_effect(0xff);
    assert_eq!(selfdestruct, StackEffect::new(1, 1, 0));
    assert_eq!(selfdestruct.net_delta(), -1);

    // LOG4 specifically: 6 pops, 0 pushes (net -6).
    let log4 = stack_effect(0xa4);
    assert_eq!(log4, StackEffect::new(6, 6, 0));
    assert_eq!(log4.net_delta(), -6);
}

#[test]
fn opcode_underflow_boundaries_for_multi_pop_ops() {
    let push = |n: usize, buf: &mut Vec<u8>| {
        for _ in 0..n {
            buf.extend_from_slice(&[0x60, 0x01]); // PUSH1 1
        }
    };

    for (opcode, required) in [
        (0x08u8, 3usize), // ADDMOD
        (0x09, 3),        // MULMOD
        (0x3c, 4),        // EXTCODECOPY
        (0x37, 3),        // CALLDATACOPY
        (0x39, 3),        // CODECOPY
        (0x3e, 3),        // RETURNDATACOPY
        (0x5e, 3),        // MCOPY
        (0xf1, 7),        // CALL
        (0xf2, 7),        // CALLCODE
        (0xf4, 6),        // DELEGATECALL
        (0xfa, 6),        // STATICCALL
        (0xf0, 3),        // CREATE
        (0xf5, 4),        // CREATE2
        (0xa4, 6),        // LOG4
        (0xf3, 2),        // RETURN
        (0xfd, 2),        // REVERT
        (0xff, 1),        // SELFDESTRUCT
    ] {
        // One item short: must be flagged with exact required/observed depths.
        let mut under = Vec::new();
        push(required - 1, &mut under);
        let op_pc = under.len();
        under.push(opcode);
        let report = analyze_stack_hazards(&under);
        let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
        assert_eq!(
            findings.len(),
            1,
            "opcode 0x{opcode:02x} expected one underflow, got {:?}",
            report.findings
        );
        assert_eq!(findings[0].pc, op_pc);
        assert_eq!(findings[0].required_depth, Some(required));
        assert_eq!(findings[0].max_depth, Some(required - 1));

        // Exactly enough items: must not underflow.
        let mut exact = Vec::new();
        push(required, &mut exact);
        exact.push(opcode);
        let report = analyze_stack_hazards(&exact);
        assert!(
            report
                .findings_for(HazardKind::GuaranteedStackUnderflow)
                .is_empty(),
            "opcode 0x{opcode:02x} exact boundary unexpectedly underflowed: {:?}",
            report.findings
        );
    }
}

#[test]
fn two_block_positive_delta_loop_leak_detected() {
    // header: net -1 (POP), body: net +2 (two PUSH1s), cycle total +1.
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push1(2);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    asm.label("header");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP
    asm.push2_label("body");
    asm.op(0x56); // JUMP
    asm.label("body");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push1(2);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::LoopStackGrowthLeakOverflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    let finding = findings[0];
    assert_eq!(finding.cycle_net_delta, Some(1));
    let mut expected = vec![asm.labels["header"], asm.labels["body"]];
    expected.sort_unstable();
    assert_eq!(finding.cycle_blocks, expected);
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["header"])
            .unwrap()
            .net_delta,
        -1
    );
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["body"])
            .unwrap()
            .net_delta,
        2
    );
}

#[test]
fn balanced_two_block_loop_is_not_flagged() {
    // header: net -1 (POP), body: net +1 (PUSH1), cycle total 0.
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push1(2);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    asm.label("header");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP
    asm.push2_label("body");
    asm.op(0x56); // JUMP
    asm.label("body");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "balanced 2-block loop must not flag: {:?}",
        report.findings
    );
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["header"])
            .unwrap()
            .net_delta,
        -1
    );
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["body"])
            .unwrap()
            .net_delta,
        1
    );
}

#[test]
fn negative_delta_two_block_loop_is_not_flagged_as_growth() {
    // header: net -1 (POP), body: net 0 (jump back), cycle total -1.
    let mut asm = Asm::new();
    asm.push1(1);
    asm.push1(2);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    asm.label("header");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP
    asm.push2_label("body");
    asm.op(0x56); // JUMP
    asm.label("body");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report
            .findings_for(HazardKind::LoopStackGrowthLeakOverflow)
            .is_empty(),
        "draining loop must not be flagged as growth: {:?}",
        report.findings
    );
    assert!(
        report
            .findings_for(HazardKind::GuaranteedStackUnderflow)
            .is_empty(),
        "draining loop starts deep enough: {:?}",
        report.findings
    );
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["header"])
            .unwrap()
            .net_delta,
        -1
    );
    assert_eq!(
        report
            .blocks
            .iter()
            .find(|b| b.start_pc == asm.labels["body"])
            .unwrap()
            .net_delta,
        0
    );
}

#[test]
fn for_loop_jumpi_exit_at_header_same_height_is_balanced() {
    // Preheader enters header at depth 1; header JUMPI preserves depth 1 on
    // both exit fallthrough and loop fallthrough; body returns at depth 1.
    let mut asm = Asm::new();
    asm.push1(0);
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    asm.label("header");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push2_label("exit");
    asm.op(0x57); // JUMPI (net 0, depth unchanged)
    asm.label("body");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("header");
    asm.op(0x56); // JUMP
    asm.label("exit");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x00); // STOP
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    assert!(
        report.findings.is_empty(),
        "for-loop header JUMPI with equal entry/backedge depth must be balanced: {:?}",
        report.findings
    );
    let header = report
        .blocks
        .iter()
        .find(|b| b.start_pc == asm.labels["header"])
        .expect("header block");
    assert_eq!(header.min_in, Some(1));
    assert_eq!(header.max_in, Some(1));
    assert_eq!(header.out_min, Some(1));
    assert_eq!(header.out_max, Some(1));
}

#[test]
fn mid_block_underflow_with_positive_block_net_delta_detected() {
    // PUSH1 1; ADD (underflows!); PUSH1 2  => block net_delta = +1.
    let code = [0x60, 0x01, 0x01, 0x60, 0x02];
    let report = analyze_stack_hazards(&code);
    let block = report.blocks.first().expect("entry block");
    assert_eq!(block.net_delta, 1);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].pc, 2);
    assert_eq!(findings[0].opcode.as_deref(), Some("ADD"));
    assert_eq!(findings[0].required_depth, Some(2));
    assert_eq!(findings[0].max_depth, Some(1));
}

#[test]
fn swap16_and_dup16_exact_depth_boundaries() {
    let pushes = |n: usize| -> Vec<u8> {
        let mut code = Vec::new();
        for _ in 0..n {
            code.extend_from_slice(&[0x60, 0x01]);
        }
        code
    };

    // SWAP16 requires 17 items; 16 items must underflow.
    let mut swap_under = pushes(16);
    let swap_pc = swap_under.len();
    swap_under.push(0x9f); // SWAP16
    let report = analyze_stack_hazards(&swap_under);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].pc, swap_pc);
    assert_eq!(findings[0].opcode.as_deref(), Some("SWAP16"));
    assert_eq!(findings[0].required_depth, Some(17));
    assert_eq!(findings[0].max_depth, Some(16));

    // SWAP16 on 17 items succeeds.
    let mut swap_ok = pushes(17);
    swap_ok.push(0x9f);
    swap_ok.push(0x00);
    let report = analyze_stack_hazards(&swap_ok);
    assert!(
        report.findings.is_empty(),
        "SWAP16 on 17 items must succeed: {:?}",
        report.findings
    );

    // DUP16 requires 16 items; 15 items must underflow, 16 succeeds.
    let mut dup_under = pushes(15);
    let dup_pc = dup_under.len();
    dup_under.push(0x8f); // DUP16
    let report = analyze_stack_hazards(&dup_under);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].pc, dup_pc);
    assert_eq!(findings[0].opcode.as_deref(), Some("DUP16"));
    assert_eq!(findings[0].required_depth, Some(16));
    assert_eq!(findings[0].max_depth, Some(15));

    let mut dup_ok = pushes(16);
    dup_ok.push(0x8f);
    dup_ok.push(0x00);
    let report = analyze_stack_hazards(&dup_ok);
    assert!(
        report.findings.is_empty(),
        "DUP16 on 16 items must succeed: {:?}",
        report.findings
    );
}

#[test]
fn unreachable_stop_then_add_is_not_guaranteed_underflow() {
    let code = [0x00, 0x01]; // STOP; ADD (ADD is unreachable)
    let report = analyze_stack_hazards(&code);
    assert!(
        report
            .findings_for(HazardKind::GuaranteedStackUnderflow)
            .is_empty(),
        "unreachable ADD must not be reported: {:?}",
        report.findings
    );
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(report.reachable_block_count, 1);
    assert_eq!(report.block_count, 2);
}

#[test]
fn revert_underflow_missing_second_pop_detected() {
    let code = [0x60, 0x00, 0xfd]; // PUSH1 0; REVERT (missing second pop)
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    let finding = findings[0];
    assert_eq!(finding.pc, 2);
    assert_eq!(finding.opcode.as_deref(), Some("REVERT"));
    assert_eq!(finding.required_depth, Some(2));
    assert_eq!(finding.max_depth, Some(1));

    // RETURN has the same 2-pop requirement.
    let code = [0x60, 0x00, 0xf3]; // PUSH1 0; RETURN
    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].opcode.as_deref(), Some("RETURN"));
    assert_eq!(findings[0].required_depth, Some(2));
}

#[test]
fn malformed_ffff_cbor_trailer_does_not_hide_dead_code() {
    let mut code = vec![0x00]; // STOP (reachable)
    code.extend_from_slice(&[0x5b; 20]); // unreachable JUMPDESTs
    code.extend_from_slice(&[0xff, 0xff]); // malformed CBOR length 0xffff
    let report = analyze_stack_hazards(&code);
    assert_eq!(report.code_len, code.len());
    assert_eq!(report.metadata_offset, None);
    assert_eq!(report.metadata_tail_len, 0);
    assert_eq!(report.non_metadata_bytes, code.len());
    let findings = report.findings_for(HazardKind::ExcessiveUnreachableDeadCode);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].unreachable_bytes, Some(code.len() - 1));
    assert_eq!(findings[0].non_metadata_bytes, Some(code.len()));
}

#[test]
fn valid_solidity_cbor_above_40_percent_of_tiny_contract_not_dead_code() {
    let mut code = vec![0x00]; // STOP
    let metadata = solc_metadata_tail();
    code.extend_from_slice(&metadata);

    let report = analyze_stack_hazards(&code);
    assert_eq!(report.metadata_offset, Some(1));
    assert_eq!(report.metadata_tail_len, metadata.len());
    assert_eq!(report.non_metadata_bytes, 1);
    assert_eq!(report.unreachable_bytes, 0);
    assert!(
        metadata.len() * 100 > code.len() * 40,
        "fixture must exercise metadata > 40% of total bytes"
    );
    assert!(
        report
            .findings_for(HazardKind::ExcessiveUnreachableDeadCode)
            .is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn empty_and_truncated_push32_do_not_panic() {
    for code in [
        vec![],
        vec![0x7f],             // truncated PUSH32 with zero immediate bytes
        vec![0x7f, 0x00, 0x01], // truncated PUSH32 with two immediate bytes
        vec![0x60],             // truncated PUSH1
        vec![0x7f; 10],         // multiple truncated PUSH32 starts
    ] {
        let report = analyze_stack_hazards(&code);
        assert_eq!(report.code_len, code.len());
        assert_eq!(report.non_metadata_bytes, code.len());
        assert!(!report.fixpoint_truncated);
    }
}

#[test]
fn non_fundamental_positive_cycle_found_by_bellman_ford_fallback() {
    // Graph: A->B, B->C, B->D, C->A, D->C. Weights: A=0, B=0, C=0, D=+1.
    // DFS tree order A->B->C gives fundamental cycle A-B-C-A with delta 0;
    // only the non-fundamental cycle A-B-D-C-A has positive delta +1.
    let mut asm = Asm::new();
    asm.label("a");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("b");
    asm.op(0x56); // JUMP (A net 0)
    asm.label("c");
    asm.op(0x5b); // JUMPDEST
    asm.push2_label("a");
    asm.op(0x56); // JUMP (C net 0)
    asm.label("b");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push2_label("c");
    asm.op(0x57); // JUMPI to C, fallthrough to D (B net 0)
    asm.label("d");
    asm.op(0x5b); // JUMPDEST
    asm.push1(1);
    asm.push2_label("c");
    asm.op(0x56); // JUMP (D net +1)
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::LoopStackGrowthLeakOverflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].cycle_net_delta, Some(1));
    let mut expected = vec![
        asm.labels["a"],
        asm.labels["b"],
        asm.labels["c"],
        asm.labels["d"],
    ];
    expected.sort_unstable();
    assert_eq!(findings[0].cycle_blocks, expected);
}

#[test]
fn guaranteed_underflow_aborts_successor_isolation() {
    // ADD at entry aborts on every path; the statically-jumped successor is
    // dynamically unreachable and its own ADD must not also be reported.
    let mut asm = Asm::new();
    asm.op(0x01); // ADD (guaranteed underflow at entry depth 0)
    asm.push2_label("after_abort");
    asm.op(0x56); // JUMP
    asm.label("after_abort");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x01); // ADD (dynamically unreachable)
    let code = asm.finish();

    let report = analyze_stack_hazards(&code);
    let findings = report.findings_for(HazardKind::GuaranteedStackUnderflow);
    assert_eq!(findings.len(), 1, "findings: {:?}", report.findings);
    assert_eq!(findings[0].pc, 0);
    assert_eq!(findings[0].opcode.as_deref(), Some("ADD"));
    let after = report
        .blocks
        .iter()
        .find(|b| b.start_pc == asm.labels["after_abort"])
        .expect("successor block report");
    assert!(!after.reachable);
}
