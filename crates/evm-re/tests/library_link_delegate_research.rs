//! Stage-3 research prototype: Solidity linked-library & static `PUSH20` external
//! dependency graph extraction.
//!
//! This module is intentionally self-contained in the integration-test crate so it
//! stays conflict-free with production `crates/evm-re/src/` changes.
//!
//! It covers:
//! 1. Solidity deployed-library self-guard detection (`PUSH20 <self>; ADDRESS; EQ`).
//! 2. Unlinked Solidity library placeholders (`PUSH20 0; ...; DELEGATECALL`).
//! 3. Static `PUSH20` external dependency extraction & role classification.
//! 4. Multi-contract dependency graphs with transitive closure, cycles, fan-in/fan-out,
//!    and deterministic DOT + JSON export.

use evm_re::cfa::run_rc_cfa;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::proxy::{ProxyKind, detect_proxy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

/// Classification of a statically embedded external 20-byte address dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyRole {
    LinkedLibrary,
    TokenOrPool,
    Oracle,
    DelegateImplementation,
    AdminOrRecipient,
    ReferencedOnly,
}

impl DependencyRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinkedLibrary => "linked_library",
            Self::TokenOrPool => "token_or_pool",
            Self::Oracle => "oracle",
            Self::DelegateImplementation => "delegate_implementation",
            Self::AdminOrRecipient => "admin_or_recipient",
            Self::ReferencedOnly => "referenced_only",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::LinkedLibrary => 6,
            Self::DelegateImplementation => 5,
            Self::Oracle => 4,
            Self::TokenOrPool => 3,
            Self::AdminOrRecipient => 2,
            Self::ReferencedOnly => 1,
        }
    }
}

/// Solidity deployed-library prologue self-guard (`PUSH20 <self>; ADDRESS; EQ [ISZERO]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarySelfGuard {
    pub address: String,
    pub pc: usize,
    pub has_iszero: bool,
}

/// Unlinked Solidity library placeholder: `PUSH20 0x00..00` reaching `DELEGATECALL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlinkedLibraryPlaceholder {
    pub pc: usize,
    pub delegatecall_pc: usize,
}

/// A single statically embedded external contract dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDependency {
    pub address: String,
    pub role: DependencyRole,
    pub pcs: Vec<usize>,
    pub selectors: Vec<String>,
}

/// Complete per-contract library-link & dependency analysis result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryLinkAnalysis {
    pub self_guard: Option<LibrarySelfGuard>,
    pub unlinked_placeholders: Vec<UnlinkedLibraryPlaceholder>,
    pub dependencies: Vec<ExternalDependency>,
}

/// A node in the multi-contract dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub address: String,
    pub has_bytecode: bool,
    pub fan_in: usize,
    pub fan_out: usize,
    pub self_guard: Option<String>,
    pub unlinked_placeholders: usize,
}

/// A directed edge between two contracts, labeled with role and call selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub role: DependencyRole,
    pub selectors: Vec<String>,
    pub pcs: Vec<usize>,
}

/// Multi-contract static dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    pub nodes: BTreeMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub cycles: Vec<Vec<String>>,
    pub transitive_dependencies: BTreeMap<String, Vec<String>>,
}

impl DependencyGraph {
    pub fn has_cycles(&self) -> bool {
        !self.cycles.is_empty()
    }

    pub fn transitive_of(&self, address: &str) -> Vec<String> {
        self.transitive_dependencies
            .get(address)
            .cloned()
            .unwrap_or_default()
    }

    /// Deterministic Graphviz DOT rendering (sorted nodes, sorted edges).
    pub fn export_dot(&self) -> String {
        let mut out = String::from("digraph evm_dependency_graph {\n");
        out.push_str("  rankdir=LR;\n");
        out.push_str("  node [shape=box];\n");
        for (address, node) in &self.nodes {
            let shape = if node.has_bytecode { "box" } else { "ellipse" };
            out.push_str(&format!(
                "  \"{address}\" [shape={shape}, label=\"{address}\\nfan_in={} fan_out={}\"];\n",
                node.fan_in, node.fan_out
            ));
        }
        for edge in &self.edges {
            let selectors = if edge.selectors.is_empty() {
                String::new()
            } else {
                format!("\\n{}", edge.selectors.join(","))
            };
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}{}\"];\n",
                edge.from,
                edge.to,
                edge.role.as_str(),
                selectors
            ));
        }
        out.push_str("}\n");
        out
    }

    /// Deterministic JSON rendering (BTreeMap ordering + sorted vectors).
    pub fn export_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Convenience entrypoint: run the library-link and dependency analysis on raw runtime bytecode.
pub fn analyze_library_and_dependencies(raw_bytecode: &[u8]) -> LibraryLinkAnalysis {
    analyze_internal(raw_bytecode)
}

/// Convenience entrypoint: detect the Solidity deployed-library self-guard only.
pub fn detect_library_self_guard(raw_bytecode: &[u8]) -> Option<LibrarySelfGuard> {
    analyze_internal(raw_bytecode).self_guard
}

/// Convenience entrypoint: detect unlinked library placeholders only.
pub fn detect_unlinked_library_placeholders(
    raw_bytecode: &[u8],
) -> Vec<UnlinkedLibraryPlaceholder> {
    analyze_internal(raw_bytecode).unlinked_placeholders
}

/// Convenience entrypoint: extract static external dependencies only.
pub fn extract_external_dependencies(raw_bytecode: &[u8]) -> Vec<ExternalDependency> {
    analyze_internal(raw_bytecode).dependencies
}

/// Build a deterministic multi-contract dependency graph from `address -> runtime bytecode`.
pub fn build_dependency_graph(corpus: &BTreeMap<String, Vec<u8>>) -> DependencyGraph {
    let mut normalized: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (raw_addr, code) in corpus {
        normalized.insert(normalize_address_key(raw_addr), code.clone());
    }

    let mut analyses: BTreeMap<String, LibraryLinkAnalysis> = BTreeMap::new();
    for (addr, code) in &normalized {
        analyses.insert(addr.clone(), analyze_internal(code));
    }

    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    for addr in normalized.keys() {
        let analysis = analyses.get(addr);
        nodes.insert(
            addr.clone(),
            GraphNode {
                address: addr.clone(),
                has_bytecode: true,
                fan_in: 0,
                fan_out: 0,
                self_guard: analysis.and_then(|a| a.self_guard.as_ref().map(|g| g.address.clone())),
                unlinked_placeholders: analysis.map_or(0, |a| a.unlinked_placeholders.len()),
            },
        );
    }

    let mut edges: Vec<GraphEdge> = Vec::new();
    for (addr, analysis) in &analyses {
        for dep in &analysis.dependencies {
            nodes
                .entry(dep.address.clone())
                .or_insert_with(|| GraphNode {
                    address: dep.address.clone(),
                    has_bytecode: false,
                    fan_in: 0,
                    fan_out: 0,
                    self_guard: None,
                    unlinked_placeholders: 0,
                });
            edges.push(GraphEdge {
                from: addr.clone(),
                to: dep.address.clone(),
                role: dep.role,
                selectors: dep.selectors.clone(),
                pcs: dep.pcs.clone(),
            });
        }
    }
    edges.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| a.role.cmp(&b.role))
            .then_with(|| a.pcs.cmp(&b.pcs))
    });

    for edge in &edges {
        if let Some(node) = nodes.get_mut(&edge.from) {
            node.fan_out += 1;
        }
        if let Some(node) = nodes.get_mut(&edge.to) {
            node.fan_in += 1;
        }
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in &edges {
        adjacency
            .entry(edge.from.clone())
            .or_default()
            .insert(edge.to.clone());
    }

    let cycles = detect_cycles(&nodes, &adjacency);
    let mut transitive_dependencies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node_addr in nodes.keys() {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        if let Some(neighbors) = adjacency.get(node_addr) {
            for neighbor in neighbors {
                if visited.insert(neighbor.clone()) {
                    queue.push_back(neighbor.clone());
                }
            }
        }
        while let Some(current) = queue.pop_front() {
            if let Some(neighbors) = adjacency.get(&current) {
                for neighbor in neighbors {
                    if visited.insert(neighbor.clone()) {
                        queue.push_back(neighbor.clone());
                    }
                }
            }
        }
        visited.remove(node_addr);
        transitive_dependencies.insert(node_addr.clone(), visited.into_iter().collect());
    }

    DependencyGraph {
        nodes,
        edges,
        cycles,
        transitive_dependencies,
    }
}

// ---------------------------------------------------------------------------
// Core analysis implementation
// ---------------------------------------------------------------------------

const MAX_CYCLES: usize = 1024;
const MAX_CYCLE_STEPS: usize = 500_000;

struct GuardScan {
    public: Option<LibrarySelfGuard>,
    addresses: BTreeSet<[u8; 20]>,
    push_pcs: BTreeSet<usize>,
}

fn analyze_internal(raw_bytecode: &[u8]) -> LibraryLinkAnalysis {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let code_len = exec_slice.len();
    let insns = disassemble(exec_slice);
    if insns.is_empty() {
        return LibraryLinkAnalysis {
            self_guard: None,
            unlinked_placeholders: Vec::new(),
            dependencies: Vec::new(),
        };
    }

    let cfg = ControlFlowGraph::build(&insns);
    let reachable = compute_reachable_insns(&insns, &cfg);
    let guard_scan = detect_self_guards(&insns, &reachable, code_len);
    let is_eip1167 = detect_proxy(raw_bytecode, &insns).kind == ProxyKind::Eip1167MinimalProxy;

    let mut tracker = Tracker::new(
        &insns,
        code_len,
        catalog(),
        is_eip1167,
        &guard_scan.push_pcs,
    );

    for block in cfg.blocks.values() {
        if block.insn_start >= insns.len() || !reachable[block.insn_start] {
            continue;
        }
        let end = block.insn_end.min(insns.len());
        tracker.process_block(block.insn_start, end);
    }

    let placeholders = tracker
        .placeholders
        .iter()
        .map(|&(pc, delegatecall_pc)| UnlinkedLibraryPlaceholder {
            pc,
            delegatecall_pc,
        })
        .collect();

    let dependencies = aggregate_dependencies(&mut tracker.candidates, &guard_scan.addresses);

    LibraryLinkAnalysis {
        self_guard: guard_scan.public,
        unlinked_placeholders: placeholders,
        dependencies,
    }
}

fn compute_reachable_insns(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<bool> {
    let mut reachable = vec![false; insns.len()];
    if !cfg.blocks.contains_key(&0) {
        return reachable;
    }

    let cfa = run_rc_cfa(insns, cfg, &[]);
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited.insert(0);
    queue.push_back(0);

    while let Some(block_pc) = queue.pop_front() {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let end = block.insn_end.min(insns.len());
        if block.insn_start < end {
            for slot in &mut reachable[block.insn_start..end] {
                *slot = true;
            }
        }
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
        if let Some(targets) = cfa.resolved_dynamic_edges.get(&block_pc) {
            for &target in targets {
                if cfg.blocks.contains_key(&target) && visited.insert(target) {
                    queue.push_back(target);
                }
            }
        }
    }
    reachable
}

fn detect_self_guards(insns: &[Instruction], reachable: &[bool], code_len: usize) -> GuardScan {
    let mut scan = GuardScan {
        public: None,
        addresses: BTreeSet::new(),
        push_pcs: BTreeSet::new(),
    };
    if insns.len() < 3 {
        return scan;
    }

    let record = |guard_idx: usize, push_idx: usize, scan: &mut GuardScan| {
        let Some(address) = address_from_push(&insns[push_idx], code_len) else {
            return;
        };
        if is_zero_address(&address)
            || is_all_ones_address(&address)
            || is_precompile_address(&address)
            || is_burn_address(&address)
        {
            return;
        }
        let has_iszero = insns.get(guard_idx + 3).is_some_and(|next| {
            next.opcode.byte == 0x15 && reachable.get(guard_idx + 3) == Some(&true)
        });
        scan.push_pcs.insert(insns[push_idx].pc);
        scan.addresses.insert(address);
        if scan.public.is_none() {
            scan.public = Some(LibrarySelfGuard {
                address: format_address(&address),
                pc: insns[push_idx].pc,
                has_iszero,
            });
        }
    };

    for i in 0..insns.len() - 2 {
        if !reachable[i] || !reachable[i + 1] || !reachable[i + 2] {
            continue;
        }
        // `PUSH20 <self>; ADDRESS; EQ`.
        if insns[i + 1].opcode.byte == 0x30 && insns[i + 2].opcode.byte == 0x14 {
            record(i, i, &mut scan);
        }
        // Symmetric operand order: `ADDRESS; PUSH20 <self>; EQ`.
        if insns[i].opcode.byte == 0x30 && insns[i + 2].opcode.byte == 0x14 {
            record(i, i + 1, &mut scan);
        }
    }
    scan
}

#[derive(Debug, Clone)]
struct CandidateState {
    addr: [u8; 20],
    push_pc: usize,
    is_zero_placeholder: bool,
    suppressed: bool,
    roles: BTreeSet<DependencyRole>,
    selectors: BTreeSet<String>,
    pcs: BTreeSet<usize>,
}

#[derive(Debug, Clone)]
enum Val {
    Candidate(usize),
    Caller,
    AddressThis,
    Other,
}

struct Tracker<'a> {
    insns: &'a [Instruction],
    code_len: usize,
    catalog: &'static SelectorCatalog,
    is_eip1167: bool,
    guard_pcs: &'a BTreeSet<usize>,
    candidates: BTreeMap<usize, CandidateState>,
    placeholders: BTreeSet<(usize, usize)>,
}

impl<'a> Tracker<'a> {
    fn new(
        insns: &'a [Instruction],
        code_len: usize,
        catalog: &'static SelectorCatalog,
        is_eip1167: bool,
        guard_pcs: &'a BTreeSet<usize>,
    ) -> Self {
        Self {
            insns,
            code_len,
            catalog,
            is_eip1167,
            guard_pcs,
            candidates: BTreeMap::new(),
            placeholders: BTreeSet::new(),
        }
    }

    fn process_block(&mut self, start_idx: usize, end_idx: usize) {
        let mut stack: Vec<Val> = Vec::new();
        for idx in start_idx..end_idx {
            let insn = &self.insns[idx];
            let byte = insn.opcode.byte;
            match byte {
                0x5f => stack.push(Val::Other),
                0x60..=0x7f => {
                    if self.guard_pcs.contains(&insn.pc) {
                        stack.push(Val::Other);
                    } else if let Some(address) = address_from_push(insn, self.code_len) {
                        let is_zero = is_zero_address(&address);
                        if !is_zero
                            && (is_all_ones_address(&address)
                                || is_precompile_address(&address)
                                || is_burn_address(&address))
                        {
                            stack.push(Val::Other);
                        } else {
                            let id = insn.pc;
                            let mut pcs = BTreeSet::new();
                            pcs.insert(insn.pc);
                            self.candidates.entry(id).or_insert_with(|| CandidateState {
                                addr: address,
                                push_pc: insn.pc,
                                is_zero_placeholder: is_zero,
                                suppressed: false,
                                roles: BTreeSet::new(),
                                selectors: BTreeSet::new(),
                                pcs,
                            });
                            stack.push(Val::Candidate(id));
                        }
                    } else {
                        stack.push(Val::Other);
                    }
                }
                0x30 => stack.push(Val::AddressThis),
                0x33 => stack.push(Val::Caller),
                0x80..=0x8f => {
                    let depth = (byte - 0x80) as usize;
                    let len = stack.len();
                    let value = if len > depth {
                        stack[len - 1 - depth].clone()
                    } else {
                        Val::Other
                    };
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = (byte - 0x90 + 1) as usize;
                    let len = stack.len();
                    if len > depth {
                        let top = len - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let value = pop_val(&mut stack);
                    self.mark_referenced(&value, insn.pc);
                }
                0x14 => {
                    let a = pop_val(&mut stack);
                    let b = pop_val(&mut stack);
                    self.handle_eq(&a, &b, insn.pc);
                    stack.push(Val::Other);
                }
                0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                    // AND / OR / XOR / SHL / SHR: a constant used only as a bitmask is
                    // not an address dependency.
                    let a = pop_val(&mut stack);
                    let b = pop_val(&mut stack);
                    if let Val::Candidate(id) = a {
                        self.suppress(id);
                    }
                    if let Val::Candidate(id) = b {
                        self.suppress(id);
                    }
                    stack.push(Val::Other);
                }
                0xf1 | 0xf2 | 0xf4 | 0xfa => {
                    self.handle_call(byte, idx, start_idx, insn.pc, &mut stack);
                }
                _ => {
                    let inputs = insn.opcode.inputs as usize;
                    for _ in 0..inputs {
                        let value = pop_val(&mut stack);
                        self.mark_referenced(&value, insn.pc);
                    }
                    for _ in 0..insn.opcode.outputs {
                        stack.push(Val::Other);
                    }
                }
            }
            if stack.len() > 1024 {
                let drop_n = stack.len() - 1024;
                stack.drain(0..drop_n);
            }
        }
    }

    fn handle_eq(&mut self, a: &Val, b: &Val, pc: usize) {
        for (candidate, other) in [(a, b), (b, a)] {
            if let Val::Candidate(id) = candidate {
                if matches!(other, Val::Caller) {
                    self.add_role(*id, DependencyRole::AdminOrRecipient, pc);
                } else {
                    self.mark_referenced_by_id(*id, pc);
                }
            }
        }
    }

    fn handle_call(
        &mut self,
        opcode: u8,
        insn_idx: usize,
        block_start: usize,
        pc: usize,
        stack: &mut Vec<Val>,
    ) {
        let arity = if matches!(opcode, 0xf1 | 0xf2) { 7 } else { 6 };
        let mut args = Vec::with_capacity(arity);
        for _ in 0..arity {
            args.push(pop_val(stack));
        }
        let target = args.get(1).cloned().unwrap_or(Val::Other);
        for (index, value) in args.iter().enumerate() {
            if index != 1 {
                self.mark_referenced(value, pc);
            }
        }
        stack.push(Val::Other);

        let Val::Candidate(id) = target else {
            return;
        };
        let Some((is_zero, push_pc)) = self
            .candidates
            .get(&id)
            .map(|candidate| (candidate.is_zero_placeholder, candidate.push_pc))
        else {
            return;
        };
        let hits = nearby_known_selectors(self.insns, insn_idx, block_start, self.catalog);

        if opcode == 0xf4 {
            if is_zero {
                self.placeholders.insert((push_pc, pc));
            } else {
                let proxy_site = self.is_eip1167
                    || is_proxy_delegatecall_site(self.insns, insn_idx, block_start);
                let role = if proxy_site {
                    DependencyRole::DelegateImplementation
                } else {
                    DependencyRole::LinkedLibrary
                };
                self.add_role(id, role, pc);
            }
        } else {
            let mut has_oracle = false;
            let mut has_token_or_pool = false;
            for hit in &hits {
                match hit.class {
                    SelectorClass::Oracle => has_oracle = true,
                    SelectorClass::TokenOrPool => has_token_or_pool = true,
                }
            }
            let role = if has_oracle {
                DependencyRole::Oracle
            } else if has_token_or_pool {
                DependencyRole::TokenOrPool
            } else if matches!(opcode, 0xf1 | 0xf2) {
                DependencyRole::AdminOrRecipient
            } else {
                DependencyRole::ReferencedOnly
            };
            self.add_role(id, role, pc);
            for hit in &hits {
                self.add_selector(id, hit.selector);
            }
        }
    }

    fn add_role(&mut self, id: usize, role: DependencyRole, pc: usize) {
        if let Some(candidate) = self.candidates.get_mut(&id) {
            if candidate.is_zero_placeholder {
                return;
            }
            // A behavioral call target is an address even if the same pushed value
            // was also consumed by a bitmask operation.
            if role != DependencyRole::ReferencedOnly {
                candidate.suppressed = false;
            }
            candidate.roles.insert(role);
            candidate.pcs.insert(pc);
        }
    }

    fn add_selector(&mut self, id: usize, selector: [u8; 4]) {
        if let Some(candidate) = self.candidates.get_mut(&id) {
            if candidate.is_zero_placeholder {
                return;
            }
            candidate
                .selectors
                .insert(format!("0x{}", hex::encode(selector)));
        }
    }

    fn mark_referenced(&mut self, value: &Val, pc: usize) {
        if let Val::Candidate(id) = value {
            self.mark_referenced_by_id(*id, pc);
        }
    }

    fn mark_referenced_by_id(&mut self, id: usize, pc: usize) {
        self.add_role(id, DependencyRole::ReferencedOnly, pc);
    }

    fn suppress(&mut self, id: usize) {
        if let Some(candidate) = self.candidates.get_mut(&id) {
            candidate.suppressed = true;
        }
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Other)
}

fn aggregate_dependencies(
    candidates: &mut BTreeMap<usize, CandidateState>,
    guard_addresses: &BTreeSet<[u8; 20]>,
) -> Vec<ExternalDependency> {
    struct Acc {
        role: DependencyRole,
        pcs: BTreeSet<usize>,
        selectors: BTreeSet<String>,
    }

    let mut by_address: BTreeMap<[u8; 20], Acc> = BTreeMap::new();
    for candidate in candidates.values_mut() {
        if candidate.is_zero_placeholder || candidate.suppressed {
            continue;
        }
        if guard_addresses.contains(&candidate.addr) {
            continue;
        }
        if is_zero_address(&candidate.addr)
            || is_all_ones_address(&candidate.addr)
            || is_precompile_address(&candidate.addr)
            || is_burn_address(&candidate.addr)
        {
            continue;
        }
        if candidate.roles.is_empty() {
            candidate.roles.insert(DependencyRole::ReferencedOnly);
            candidate.pcs.insert(candidate.push_pc);
        }
        let role = candidate
            .roles
            .iter()
            .copied()
            .max_by_key(|role| role.priority())
            .unwrap_or(DependencyRole::ReferencedOnly);

        match by_address.get_mut(&candidate.addr) {
            Some(acc) => {
                if role.priority() > acc.role.priority() {
                    acc.role = role;
                }
                acc.pcs.extend(candidate.pcs.iter().copied());
                acc.selectors.extend(candidate.selectors.iter().cloned());
            }
            None => {
                by_address.insert(
                    candidate.addr,
                    Acc {
                        role,
                        pcs: candidate.pcs.clone(),
                        selectors: candidate.selectors.clone(),
                    },
                );
            }
        }
    }

    by_address
        .into_iter()
        .map(|(address, acc)| ExternalDependency {
            address: format_address(&address),
            role: acc.role,
            pcs: acc.pcs.into_iter().collect(),
            selectors: acc.selectors.into_iter().collect(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Selector catalog & nearby-call scanning
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorClass {
    TokenOrPool,
    Oracle,
}

struct SelectorCatalog {
    by_selector: BTreeMap<[u8; 4], SelectorClass>,
}

impl SelectorCatalog {
    fn new() -> Self {
        const TOKEN_OR_POOL_SIGNATURES: &[&str] = &[
            "transfer(address,uint256)",
            "transferFrom(address,address,uint256)",
            "approve(address,uint256)",
            "balanceOf(address)",
            "totalSupply()",
            "allowance(address,address)",
            "decimals()",
            "symbol()",
            "name()",
            "swap(uint256,uint256,address,bytes)",
            "swap(address,bool,int256,uint160,bytes)",
            "getReserves()",
            "token0()",
            "token1()",
            "factory()",
            "mint(address)",
            "burn(address)",
        ];
        const ORACLE_SIGNATURES: &[&str] = &[
            "latestRoundData()",
            "latestAnswer()",
            "latestTimestamp()",
            "getRoundData(uint80)",
            "observe(uint32[])",
            "slot0()",
            "increaseObservationCardinalityNext(uint16)",
        ];

        let mut by_selector = BTreeMap::new();
        for signature in TOKEN_OR_POOL_SIGNATURES {
            if let Some(selector) = selector_of(signature) {
                by_selector.insert(selector, SelectorClass::TokenOrPool);
            }
        }
        for signature in ORACLE_SIGNATURES {
            if let Some(selector) = selector_of(signature) {
                by_selector.insert(selector, SelectorClass::Oracle);
            }
        }
        Self { by_selector }
    }
}

fn catalog() -> &'static SelectorCatalog {
    static CATALOG: OnceLock<SelectorCatalog> = OnceLock::new();
    CATALOG.get_or_init(SelectorCatalog::new)
}

fn selector_of(signature: &str) -> Option<[u8; 4]> {
    let hash = keccak256_hex(signature.as_bytes());
    let hex_part = hash.strip_prefix("0x")?;
    let bytes = hex::decode(hex_part.get(..8)?).ok()?;
    bytes.try_into().ok()
}

#[derive(Debug, Clone, Copy)]
struct SelectorHit {
    selector: [u8; 4],
    class: SelectorClass,
}

fn nearby_known_selectors(
    insns: &[Instruction],
    call_idx: usize,
    block_start: usize,
    catalog: &SelectorCatalog,
) -> Vec<SelectorHit> {
    let mut hits: Vec<SelectorHit> = Vec::new();
    let mut seen: BTreeSet<[u8; 4]> = BTreeSet::new();
    let start = block_start.max(call_idx.saturating_sub(48));
    for idx in (start..call_idx).rev() {
        let byte = insns[idx].opcode.byte;
        if matches!(byte, 0xf1 | 0xf2 | 0xf4 | 0xfa) {
            break;
        }
        let candidate = if byte == 0x63 && insns[idx].immediate.len() == 4 {
            let mut selector = [0u8; 4];
            selector.copy_from_slice(&insns[idx].immediate);
            Some(selector)
        } else if byte == 0x7f && insns[idx].immediate.len() == 32 {
            let mut selector = [0u8; 4];
            selector.copy_from_slice(&insns[idx].immediate[..4]);
            Some(selector)
        } else {
            None
        };
        if let Some(selector) = candidate
            && let Some(&class) = catalog.by_selector.get(&selector)
            && seen.insert(selector)
        {
            hits.push(SelectorHit { selector, class });
        }
    }
    hits
}

fn is_proxy_delegatecall_site(insns: &[Instruction], idx: usize, block_start: usize) -> bool {
    let start = block_start.max(idx.saturating_sub(24));
    let has_calldatacopy = insns[start..idx]
        .iter()
        .any(|insn| insn.opcode.byte == 0x37);
    let end = (idx + 24).min(insns.len());
    let has_returndatacopy = insns[(idx + 1)..end]
        .iter()
        .any(|insn| insn.opcode.byte == 0x3e);
    has_calldatacopy && has_returndatacopy
}

// ---------------------------------------------------------------------------
// Address filters & formatting
// ---------------------------------------------------------------------------

/// Minimum PUSH immediate length accepted as an address-bearing push.
///
/// Addresses with leading zero bytes are emitted as shorter PUSH opcodes
/// (e.g. `PUSH15` when five high bytes are zero, `PUSH16` for four).
const MIN_ADDRESS_PUSH_BYTES: usize = 15;

/// Decode a PUSH opcode immediate as a left-zero-padded 20-byte address.
///
/// Accepts `PUSH15..=PUSH20` (left-padded) and `PUSH21..=PUSH32` whose leading
/// prefix bytes are all zero (e.g. `--via-ir`/Vyper 32-byte address words).
fn address_from_push(insn: &Instruction, code_len: usize) -> Option<[u8; 20]> {
    let byte = insn.opcode.byte;
    if !(0x60..=0x7f).contains(&byte) {
        return None;
    }
    let imm_len = (byte - 0x5f) as usize;
    if insn.immediate.len() != imm_len || insn.pc + 1 + imm_len > code_len {
        return None;
    }
    if imm_len < MIN_ADDRESS_PUSH_BYTES {
        return None;
    }
    if imm_len < 20 {
        let mut out = [0u8; 20];
        out[20 - imm_len..].copy_from_slice(&insn.immediate);
        return Some(out);
    }
    if imm_len > 20 {
        let prefix_len = imm_len - 20;
        if !insn.immediate[..prefix_len].iter().all(|&b| b == 0) {
            return None;
        }
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&insn.immediate[imm_len - 20..]);
    Some(out)
}

fn is_zero_address(address: &[u8; 20]) -> bool {
    address.iter().all(|&byte| byte == 0)
}

fn is_all_ones_address(address: &[u8; 20]) -> bool {
    address.iter().all(|&byte| byte == 0xff)
}

fn is_precompile_address(address: &[u8; 20]) -> bool {
    if !address[..18].iter().all(|&byte| byte == 0) {
        return false;
    }
    let value = u16::from_be_bytes([address[18], address[19]]);
    (1..=0x0100).contains(&value)
}

fn is_burn_address(address: &[u8; 20]) -> bool {
    address[..18].iter().all(|&byte| byte == 0) && address[18] == 0xde && address[19] == 0xad
}

fn format_address(address: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(address))
}

fn normalize_address_key(input: &str) -> String {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.len() == 40 && stripped.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        format!("0x{}", stripped.to_ascii_lowercase())
    } else {
        trimmed.to_ascii_lowercase()
    }
}

// ---------------------------------------------------------------------------
// Deterministic cycle detection
// ---------------------------------------------------------------------------

fn detect_cycles(
    nodes: &BTreeMap<String, GraphNode>,
    adjacency: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Vec<String>> {
    let mut found: BTreeSet<Vec<String>> = BTreeSet::new();
    let starts: Vec<String> = nodes.keys().cloned().collect();
    let mut steps: usize = 0;

    for start in &starts {
        if found.len() >= MAX_CYCLES || steps >= MAX_CYCLE_STEPS {
            break;
        }
        let mut visited: BTreeSet<String> = BTreeSet::new();
        visited.insert(start.clone());
        let mut path: Vec<String> = vec![start.clone()];
        let mut frames: Vec<(String, Vec<String>, usize)> =
            vec![(start.clone(), neighbors_of(adjacency, start), 0)];

        while let Some((current, neighbors, next_index)) = frames.last_mut() {
            steps += 1;
            if found.len() >= MAX_CYCLES || steps >= MAX_CYCLE_STEPS {
                break;
            }
            if *next_index >= neighbors.len() {
                let popped = frames.pop().map(|frame| frame.0);
                if let Some(node) = popped {
                    visited.remove(&node);
                }
                path.pop();
                continue;
            }
            let neighbor = neighbors[*next_index].clone();
            *next_index += 1;
            if &neighbor == start {
                found.insert(path.clone());
            } else if neighbor.as_str() > start.as_str()
                && !visited.contains(&neighbor)
                && neighbor != *current
            {
                visited.insert(neighbor.clone());
                path.push(neighbor.clone());
                let next_neighbors = neighbors_of(adjacency, &neighbor);
                frames.push((neighbor, next_neighbors, 0));
            }
        }
    }

    found.into_iter().collect()
}

fn neighbors_of(adjacency: &BTreeMap<String, BTreeSet<String>>, node: &str) -> Vec<String> {
    adjacency
        .get(node)
        .map(|neighbors| neighbors.iter().cloned().collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Offline test suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn addr(seed: u8) -> [u8; 20] {
        [seed; 20]
    }

    fn addr_hex(address: &[u8; 20]) -> String {
        format_address(address)
    }

    fn selector(signature: &str) -> [u8; 4] {
        selector_of(signature).expect("known signature produces a selector")
    }

    fn push1(code: &mut Vec<u8>, value: u8) {
        code.push(0x60);
        code.push(value);
    }

    fn push20(code: &mut Vec<u8>, address: &[u8; 20]) {
        code.push(0x73);
        code.extend_from_slice(address);
    }

    fn push4(code: &mut Vec<u8>, selector: [u8; 4]) {
        code.push(0x63);
        code.extend_from_slice(&selector);
    }

    fn append_self_guard(code: &mut Vec<u8>, library: &[u8; 20], has_iszero: bool) {
        push20(code, library);
        code.push(0x30); // ADDRESS
        code.push(0x14); // EQ
        if has_iszero {
            code.push(0x15); // ISZERO
        }
        code.push(0x61); // PUSH2 jump target placeholder
        let target_pos = code.len();
        code.push(0x00);
        code.push(0x00);
        code.push(0x57); // JUMPI
        code.push(0x5f); // PUSH0
        code.push(0x5f); // PUSH0
        code.push(0xfd); // REVERT
        let target = code.len();
        code[target_pos] = (target >> 8) as u8;
        code[target_pos + 1] = target as u8;
        code.push(0x5b); // JUMPDEST
        code.push(0x00); // STOP
    }

    fn append_reversed_self_guard(code: &mut Vec<u8>, library: &[u8; 20], has_iszero: bool) {
        code.push(0x30); // ADDRESS
        push20(code, library);
        code.push(0x14); // EQ
        if has_iszero {
            code.push(0x15); // ISZERO
        }
        code.push(0x61); // PUSH2 jump target placeholder
        let target_pos = code.len();
        code.push(0x00);
        code.push(0x00);
        code.push(0x57); // JUMPI
        code.push(0x5f);
        code.push(0x5f);
        code.push(0xfd); // REVERT
        let target = code.len();
        code[target_pos] = (target >> 8) as u8;
        code[target_pos + 1] = target as u8;
        code.push(0x5b); // JUMPDEST
    }

    fn push_n(code: &mut Vec<u8>, n: usize, bytes: &[u8]) {
        assert!((1..=32).contains(&n));
        assert_eq!(bytes.len(), n);
        code.push(0x5f + n as u8);
        code.extend_from_slice(bytes);
    }

    fn push_left_padded_address(code: &mut Vec<u8>, address: &[u8; 20]) {
        let first_nz = address.iter().position(|&b| b != 0).unwrap_or(20);
        let len = (20 - first_nz).max(1);
        let start = 20 - len;
        push_n(code, len, &address[start..]);
    }

    fn parse_address_hex(input: &str) -> [u8; 20] {
        let bytes = hex::decode(input).expect("valid address hex");
        assert_eq!(bytes.len(), 20);
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes);
        out
    }

    fn append_delegatecall(code: &mut Vec<u8>, target: &[u8; 20]) {
        push1(code, 0x00); // retSize
        push1(code, 0x00); // retOffset
        push1(code, 0x00); // argsSize
        push1(code, 0x00); // argsOffset
        push20(code, target);
        code.push(0x5a); // GAS
        code.push(0xf4); // DELEGATECALL
        code.push(0x50); // POP success
    }

    fn append_staticcall_with_selector(code: &mut Vec<u8>, target: &[u8; 20], sel: [u8; 4]) {
        push4(code, sel);
        code.push(0x50); // POP selector marker
        push1(code, 0x20); // retSize
        push1(code, 0x00); // retOffset
        push1(code, 0x04); // argsSize
        push1(code, 0x00); // argsOffset
        push20(code, target);
        code.push(0x5a); // GAS
        code.push(0xfa); // STATICCALL
        code.push(0x50); // POP success
    }

    fn append_call_with_selector(code: &mut Vec<u8>, target: &[u8; 20], sel: [u8; 4]) {
        push4(code, sel);
        code.push(0x50); // POP selector marker
        push1(code, 0x20); // retSize
        push1(code, 0x00); // retOffset
        push1(code, 0x04); // argsSize
        push1(code, 0x00); // argsOffset
        push1(code, 0x00); // value
        push20(code, target);
        code.push(0x5a); // GAS
        code.push(0xf1); // CALL
        code.push(0x50); // POP success
    }

    fn append_eth_call(code: &mut Vec<u8>, target: &[u8; 20]) {
        push1(code, 0x00); // retSize
        push1(code, 0x00); // retOffset
        push1(code, 0x00); // argsSize
        push1(code, 0x00); // argsOffset
        push1(code, 0x01); // value
        push20(code, target);
        code.push(0x5a); // GAS
        code.push(0xf1); // CALL
        code.push(0x50); // POP success
    }

    fn append_caller_auth(code: &mut Vec<u8>, admin: &[u8; 20]) {
        code.push(0x33); // CALLER
        push20(code, admin);
        code.push(0x14); // EQ
        code.push(0x50); // POP boolean
    }

    fn address_nonce(seed: u8, salt: u32) -> [u8; 20] {
        let mut out = [seed; 20];
        out[16..20].copy_from_slice(&salt.to_be_bytes());
        out
    }

    #[test]
    fn detects_deployed_library_self_guard_with_iszero() {
        let library = addr(0xaa);
        let mut code = Vec::new();
        append_self_guard(&mut code, &library, true);

        let guard = detect_library_self_guard(&code).expect("self guard detected");
        assert_eq!(guard.address, addr_hex(&library));
        assert_eq!(guard.pc, 0);
        assert!(guard.has_iszero);

        let analysis = analyze_library_and_dependencies(&code);
        assert!(analysis.unlinked_placeholders.is_empty());
        assert!(
            analysis
                .dependencies
                .iter()
                .all(|dep| dep.address != addr_hex(&library)),
            "self-guard address must not be reported as an external dependency"
        );
    }

    #[test]
    fn detects_library_self_guard_without_iszero() {
        let library = addr(0xbb);
        let mut code = Vec::new();
        append_self_guard(&mut code, &library, false);

        let guard = detect_library_self_guard(&code).expect("self guard detected");
        assert_eq!(guard.address, addr_hex(&library));
        assert!(!guard.has_iszero);
    }

    #[test]
    fn detects_unlinked_library_placeholder() {
        let zero = [0u8; 20];
        let mut code = Vec::new();
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        let push_pc = code.len();
        push20(&mut code, &zero);
        code.push(0x5a); // GAS
        let delegatecall_pc = code.len();
        code.push(0xf4); // DELEGATECALL
        code.push(0x00); // STOP

        let placeholders = detect_unlinked_library_placeholders(&code);
        assert_eq!(placeholders.len(), 1);
        assert_eq!(placeholders[0].pc, push_pc);
        assert_eq!(placeholders[0].delegatecall_pc, delegatecall_pc);

        let analysis = analyze_library_and_dependencies(&code);
        assert!(analysis.dependencies.is_empty());
        assert!(analysis.self_guard.is_none());
    }

    #[test]
    fn zero_push20_without_delegatecall_is_not_placeholder() {
        let zero = [0u8; 20];
        let mut code = Vec::new();
        push20(&mut code, &zero);
        code.push(0x50); // POP
        code.push(0x00); // STOP

        let analysis = analyze_library_and_dependencies(&code);
        assert!(analysis.unlinked_placeholders.is_empty());
        assert!(analysis.dependencies.is_empty());
    }

    #[test]
    fn classifies_linked_library_delegatecall() {
        let library = addr(0x22);
        let mut code = Vec::new();
        append_delegatecall(&mut code, &library);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].address, addr_hex(&library));
        assert_eq!(deps[0].role, DependencyRole::LinkedLibrary);
    }

    #[test]
    fn classifies_eip1167_minimal_proxy_as_delegate_implementation() {
        let implementation = addr(0x33);
        let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
        code.extend_from_slice(&implementation);
        code.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);

        let analysis = analyze_library_and_dependencies(&code);
        assert!(analysis.self_guard.is_none());
        assert_eq!(analysis.dependencies.len(), 1);
        assert_eq!(analysis.dependencies[0].address, addr_hex(&implementation));
        assert_eq!(
            analysis.dependencies[0].role,
            DependencyRole::DelegateImplementation
        );
    }

    #[test]
    fn classifies_constant_delegatecall_proxy_stub() {
        let implementation = addr(0x44);
        let mut code = vec![0x36, 0x5f, 0x5f, 0x37]; // CALLDATASIZE; PUSH0; PUSH0; CALLDATACOPY
        push1(&mut code, 0x00); // retSize
        push1(&mut code, 0x00); // retOffset
        code.push(0x36); // argsSize = CALLDATASIZE
        push1(&mut code, 0x00); // argsOffset
        push20(&mut code, &implementation);
        code.push(0x5a); // GAS
        code.push(0xf4); // DELEGATECALL
        push1(&mut code, 0x00); // retSize
        push1(&mut code, 0x00); // retOffset
        push1(&mut code, 0x00); // destOffset
        code.push(0x3e); // RETURNDATACOPY
        code.push(0x00); // STOP

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].address, addr_hex(&implementation));
        assert_eq!(deps[0].role, DependencyRole::DelegateImplementation);
    }

    #[test]
    fn classifies_token_or_pool_staticcall_and_call_selectors() {
        let token = addr(0x55);
        let pool = addr(0x66);
        let router_token = addr(0x77);
        let mut code = Vec::new();
        append_staticcall_with_selector(&mut code, &token, selector("balanceOf(address)"));
        append_staticcall_with_selector(&mut code, &pool, selector("getReserves()"));
        append_call_with_selector(
            &mut code,
            &router_token,
            selector("transfer(address,uint256)"),
        );
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 3);
        for dep in &deps {
            assert_eq!(dep.role, DependencyRole::TokenOrPool);
            if dep.address == addr_hex(&token) {
                assert_eq!(dep.selectors, vec!["0x70a08231".to_string()]);
            }
            if dep.address == addr_hex(&pool) {
                assert_eq!(dep.selectors, vec!["0x0902f1ac".to_string()]);
            }
            if dep.address == addr_hex(&router_token) {
                assert_eq!(dep.selectors, vec!["0xa9059cbb".to_string()]);
            }
        }
    }

    #[test]
    fn classifies_oracle_staticcall_selectors() {
        let oracle_round = addr(0x81);
        let oracle_observe = addr(0x82);
        let oracle_slot0 = addr(0x83);
        let mut code = Vec::new();
        append_staticcall_with_selector(&mut code, &oracle_round, selector("latestRoundData()"));
        append_staticcall_with_selector(&mut code, &oracle_observe, selector("observe(uint32[])"));
        append_staticcall_with_selector(&mut code, &oracle_slot0, selector("slot0()"));
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 3);
        assert!(deps.iter().all(|dep| dep.role == DependencyRole::Oracle));
        assert_eq!(
            deps.iter()
                .find(|dep| dep.address == addr_hex(&oracle_round))
                .expect("round oracle")
                .selectors,
            vec!["0xfeaf968c".to_string()]
        );
        assert_eq!(
            deps.iter()
                .find(|dep| dep.address == addr_hex(&oracle_observe))
                .expect("observe oracle")
                .selectors,
            vec!["0x883bdbfd".to_string()]
        );
        assert_eq!(
            deps.iter()
                .find(|dep| dep.address == addr_hex(&oracle_slot0))
                .expect("slot0 oracle")
                .selectors,
            vec!["0x3850c7bd".to_string()]
        );
    }

    #[test]
    fn classifies_admin_or_recipient_auth_and_eth_call() {
        let admin = addr(0x91);
        let recipient = addr(0x92);
        let mut code = Vec::new();
        append_caller_auth(&mut code, &admin);
        append_eth_call(&mut code, &recipient);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 2);
        assert!(
            deps.iter()
                .all(|dep| dep.role == DependencyRole::AdminOrRecipient)
        );
        assert!(deps.iter().any(|dep| dep.address == addr_hex(&admin)));
        assert!(deps.iter().any(|dep| dep.address == addr_hex(&recipient)));
    }

    #[test]
    fn classifies_referenced_only_getter_and_emit() {
        let stored = addr(0xa1);
        let emitted = addr(0xa2);
        let unused = addr(0xa3);
        let mut code = Vec::new();
        // Emit `emitted` via LOG1.
        push20(&mut code, &emitted);
        code.push(0x5f); // size
        code.push(0x5f); // offset
        code.push(0xa1); // LOG1
        // Bare push that only appears as a constant.
        push20(&mut code, &unused);
        code.push(0x50); // POP
        // Store `stored` and return it from a getter-shaped block.
        push20(&mut code, &stored);
        code.push(0x5f); // PUSH0 offset
        code.push(0x52); // MSTORE
        push1(&mut code, 0x20);
        code.push(0x5f);
        code.push(0xf3); // RETURN

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 3);
        assert!(
            deps.iter()
                .all(|dep| dep.role == DependencyRole::ReferencedOnly)
        );
        for expected in [stored, emitted, unused] {
            assert!(deps.iter().any(|dep| dep.address == addr_hex(&expected)));
        }
    }

    #[test]
    fn filters_mask_precompile_and_burn_constants() {
        let real_token = addr(0xb1);
        let mut code = Vec::new();
        // 160-bit all-ones mask consumed by AND: classic non-dependency.
        code.push(0x5f); // PUSH0 value
        push20(&mut code, &[0xff; 20]);
        code.push(0x16); // AND
        code.push(0x50); // POP
        // Precompile 0x01 and burn 0x...dead targets.
        let mut precompile = [0u8; 20];
        precompile[19] = 0x01;
        let mut burn = [0u8; 20];
        burn[18] = 0xde;
        burn[19] = 0xad;
        append_staticcall_with_selector(&mut code, &precompile, selector("latestRoundData()"));
        append_eth_call(&mut code, &burn);
        // One real token dependency to prove extraction still works.
        append_staticcall_with_selector(&mut code, &real_token, selector("balanceOf(address)"));
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].address, addr_hex(&real_token));
        assert_eq!(deps[0].role, DependencyRole::TokenOrPool);
        assert!(deps.iter().all(|dep| dep.address != addr_hex(&[0xff; 20])));
    }

    #[test]
    fn non_ones_push20_consumed_by_and_is_suppressed() {
        let masked = addr(0xcc);
        let mut code = Vec::new();
        code.push(0x5f);
        push20(&mut code, &masked);
        code.push(0x16); // AND
        code.push(0x50); // POP
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert!(deps.is_empty());
    }

    #[test]
    fn data_section_push20_bytes_are_not_false_positives() {
        let fake = addr(0xdd);
        let mut code = vec![0x00]; // STOP terminates reachable code
        push20(&mut code, &fake);
        code.push(0x5a); // GAS
        code.push(0xf4); // DELEGATECALL
        code.push(0x00);

        let analysis = analyze_library_and_dependencies(&code);
        assert!(analysis.dependencies.is_empty());
        assert!(analysis.unlinked_placeholders.is_empty());
        assert!(analysis.self_guard.is_none());
    }

    #[test]
    fn empty_and_truncated_bytecode_are_safe() {
        let empty = analyze_library_and_dependencies(&[]);
        assert!(empty.self_guard.is_none());
        assert!(empty.unlinked_placeholders.is_empty());
        assert!(empty.dependencies.is_empty());

        let truncated = analyze_library_and_dependencies(&[0x73, 0x11, 0x22, 0x33]);
        assert!(truncated.dependencies.is_empty());

        let empty_corpus = BTreeMap::new();
        let graph = build_dependency_graph(&empty_corpus);
        assert!(graph.nodes.is_empty());
        assert!(graph.edges.is_empty());
        assert!(graph.cycles.is_empty());
        assert_eq!(
            graph.export_dot(),
            "digraph evm_dependency_graph {\n  rankdir=LR;\n  node [shape=box];\n}\n"
        );
        assert_eq!(
            graph.export_json(),
            "{\n  \"nodes\": {},\n  \"edges\": [],\n  \"cycles\": [],\n  \"transitive_dependencies\": {}\n}"
        );
    }

    #[test]
    fn multi_contract_graph_router_pool_token_library_oracle_with_cycles() {
        let router = addr(0x10);
        let pool = addr(0x20);
        let token = addr(0x30);
        let library = addr(0x40);
        let oracle = addr(0x50);
        let admin = addr(0x60);

        let mut router_code = Vec::new();
        append_call_with_selector(
            &mut router_code,
            &pool,
            selector("swap(uint256,uint256,address,bytes)"),
        );
        append_delegatecall(&mut router_code, &library);
        append_staticcall_with_selector(&mut router_code, &oracle, selector("latestRoundData()"));
        append_caller_auth(&mut router_code, &admin);
        router_code.push(0x00);

        let mut pool_code = Vec::new();
        append_staticcall_with_selector(&mut pool_code, &token, selector("balanceOf(address)"));
        append_delegatecall(&mut pool_code, &library);
        pool_code.push(0x00);

        let mut token_code = Vec::new();
        append_staticcall_with_selector(&mut token_code, &oracle, selector("latestRoundData()"));
        token_code.push(0x00);

        let mut library_code = Vec::new();
        append_delegatecall(&mut library_code, &router);
        library_code.push(0x00);

        let oracle_code = vec![0x00];

        let mut corpus = BTreeMap::new();
        corpus.insert(format!("0x{}", hex::encode(router)), router_code);
        corpus.insert(format!("0x{}", hex::encode(pool)), pool_code);
        corpus.insert(format!("0x{}", hex::encode(token)), token_code);
        corpus.insert(format!("0x{}", hex::encode(library)), library_code);
        corpus.insert(format!("0x{}", hex::encode(oracle)), oracle_code);

        let graph = build_dependency_graph(&corpus);

        // All corpus contracts are nodes; the externally referenced admin is a leaf node.
        assert_eq!(graph.nodes.len(), 6);
        assert_eq!(graph.nodes[&addr_hex(&router)].fan_out, 4);
        assert_eq!(graph.nodes[&addr_hex(&router)].fan_in, 1);
        assert_eq!(graph.nodes[&addr_hex(&pool)].fan_in, 1);
        assert_eq!(graph.nodes[&addr_hex(&pool)].fan_out, 2);
        assert_eq!(graph.nodes[&addr_hex(&token)].fan_in, 1);
        assert_eq!(graph.nodes[&addr_hex(&token)].fan_out, 1);
        assert_eq!(graph.nodes[&addr_hex(&library)].fan_in, 2);
        assert_eq!(graph.nodes[&addr_hex(&library)].fan_out, 1);
        assert_eq!(graph.nodes[&addr_hex(&oracle)].fan_in, 2);
        assert_eq!(graph.nodes[&addr_hex(&oracle)].fan_out, 0);
        assert!(!graph.nodes[&addr_hex(&admin)].has_bytecode);
        assert_eq!(graph.nodes[&addr_hex(&admin)].fan_in, 1);

        // Cycles: Router -> Pool -> Library -> Router and Router -> Library -> Router.
        assert!(graph.has_cycles());
        assert_eq!(
            graph.cycles,
            vec![
                vec![addr_hex(&router), addr_hex(&pool), addr_hex(&library)],
                vec![addr_hex(&router), addr_hex(&library)],
            ]
        );

        // Transitive closure: Router reaches Pool -> Token -> Oracle.
        let router_transitive = graph.transitive_of(&addr_hex(&router));
        for expected in [pool, token, oracle, library, admin] {
            assert!(
                router_transitive.contains(&addr_hex(&expected)),
                "expected transitive dependency {}",
                addr_hex(&expected)
            );
        }
        let token_transitive = graph.transitive_of(&addr_hex(&token));
        assert_eq!(token_transitive, vec![addr_hex(&oracle)]);

        // Edge roles and selectors.
        let router_to_pool = graph
            .edges
            .iter()
            .find(|edge| edge.from == addr_hex(&router) && edge.to == addr_hex(&pool))
            .expect("router -> pool edge");
        assert_eq!(router_to_pool.role, DependencyRole::TokenOrPool);
        assert_eq!(
            router_to_pool.selectors,
            vec![format!(
                "0x{}",
                hex::encode(selector("swap(uint256,uint256,address,bytes)"))
            )]
        );
        let pool_to_library = graph
            .edges
            .iter()
            .find(|edge| edge.from == addr_hex(&pool) && edge.to == addr_hex(&library))
            .expect("pool -> library edge");
        assert_eq!(pool_to_library.role, DependencyRole::LinkedLibrary);

        // Deterministic exports: repeated builds and exports are byte-identical.
        let graph_again = build_dependency_graph(&corpus);
        assert_eq!(graph, graph_again);
        assert_eq!(graph.export_dot(), graph_again.export_dot());
        assert_eq!(graph.export_json(), graph_again.export_json());
        assert!(!graph.export_dot().contains("router_placeholder"));
        assert!(graph.export_dot().contains("linked_library"));
        assert!(graph.export_dot().contains("token_or_pool"));
        assert!(graph.export_dot().contains("oracle"));
        assert!(graph.export_dot().contains("admin_or_recipient"));
        let parsed: serde_json::Value =
            serde_json::from_str(&graph.export_json()).expect("valid graph JSON");
        assert_eq!(parsed["cycles"].as_array().map(Vec::len), Some(2));
        let parsed_again: serde_json::Value =
            serde_json::from_str(&graph.export_json()).expect("valid graph JSON");
        assert_eq!(parsed, parsed_again);
    }

    #[test]
    fn graph_normalizes_mixed_case_and_0xless_keys() {
        let router = addr(0x71);
        let token = addr(0x72);
        let mut router_code = Vec::new();
        append_staticcall_with_selector(&mut router_code, &token, selector("balanceOf(address)"));
        router_code.push(0x00);

        let mut corpus = BTreeMap::new();
        corpus.insert(hex::encode(router), router_code);
        let graph = build_dependency_graph(&corpus);
        assert!(graph.nodes.contains_key(&addr_hex(&router)));
        assert!(graph.nodes.contains_key(&addr_hex(&token)));
        assert_eq!(graph.nodes[&addr_hex(&router)].fan_out, 1);
        assert_eq!(graph.nodes[&addr_hex(&token)].fan_in, 1);

        let mut upper = BTreeMap::new();
        upper.insert(
            addr_hex(&token).to_uppercase().replacen("0X", "0x", 1),
            vec![0x00],
        );
        let upper_graph = build_dependency_graph(&upper);
        assert!(upper_graph.nodes.contains_key(&addr_hex(&token)));
    }

    #[test]
    fn self_loop_cycle_is_detected() {
        let contract = addr(0x73);
        let mut code = Vec::new();
        append_delegatecall(&mut code, &contract);
        code.push(0x00);
        let mut corpus = BTreeMap::new();
        corpus.insert(addr_hex(&contract), code);
        let graph = build_dependency_graph(&corpus);
        assert!(graph.has_cycles());
        assert_eq!(graph.cycles, vec![vec![addr_hex(&contract)]]);
        // Self-cycle is excluded from transitive dependencies.
        assert!(graph.transitive_of(&addr_hex(&contract)).is_empty());
    }

    #[test]
    fn analysis_and_exports_are_deterministic() {
        let library = addr(0xe1);
        let token = addr(0xe2);
        let linked = addr(0xe3);
        let mut code = Vec::new();
        // Library prologue whose guard-pass branch reaches the contract body.
        push20(&mut code, &library);
        code.push(0x30); // ADDRESS
        code.push(0x14); // EQ
        code.push(0x15); // ISZERO
        code.push(0x61); // PUSH2 guard-pass target placeholder
        let target_pos = code.len();
        code.push(0x00);
        code.push(0x00);
        code.push(0x57); // JUMPI
        code.push(0x5f);
        code.push(0x5f);
        code.push(0xfd); // REVERT on direct call
        let target = code.len();
        code[target_pos] = (target >> 8) as u8;
        code[target_pos + 1] = target as u8;
        code.push(0x5b); // JUMPDEST
        append_delegatecall(&mut code, &linked);
        append_staticcall_with_selector(&mut code, &token, selector("getReserves()"));
        code.push(0x00);

        let first = analyze_library_and_dependencies(&code);
        let second = analyze_library_and_dependencies(&code);
        assert_eq!(first, second);
        assert!(first.self_guard.is_some());
        assert_eq!(first.dependencies.len(), 2);

        let mut corpus = BTreeMap::new();
        corpus.insert(addr_hex(&library), code);
        let graph_first = build_dependency_graph(&corpus);
        let graph_second = build_dependency_graph(&corpus);
        assert_eq!(graph_first.export_dot(), graph_second.export_dot());
        assert_eq!(graph_first.export_json(), graph_second.export_json());
    }

    #[test]
    fn detects_reversed_operand_library_self_guard_and_excludes_self_dependency() {
        let library = addr(0xab);
        let token = addr(0xac);
        for has_iszero in [false, true] {
            let mut code = Vec::new();
            append_reversed_self_guard(&mut code, &library, has_iszero);
            append_staticcall_with_selector(&mut code, &token, selector("balanceOf(address)"));
            code.push(0x00);

            let analysis = analyze_library_and_dependencies(&code);
            let guard = analysis.self_guard.as_ref().expect("self guard detected");
            assert_eq!(guard.address, addr_hex(&library));
            assert_eq!(guard.pc, 1);
            assert_eq!(guard.has_iszero, has_iszero);
            assert!(
                analysis
                    .dependencies
                    .iter()
                    .all(|dep| dep.address != addr_hex(&library)),
                "reversed self-guard address must not be an external dependency"
            );
            assert!(analysis.dependencies.iter().any(|dep| {
                dep.address == addr_hex(&token) && dep.role == DependencyRole::TokenOrPool
            }));
        }
    }

    #[test]
    fn extracts_permit2_and_entrypoint_leading_zero_pushes() {
        let permit2 = parse_address_hex("000000000022d473030f116ddee9f6b43ac78ba3");
        let entrypoint = parse_address_hex("0000000071727de22e5e9d8baf0edac6f37da032");
        assert_eq!(permit2.iter().position(|&b| b != 0), Some(5));
        assert_eq!(entrypoint.iter().position(|&b| b != 0), Some(4));

        let mut code = Vec::new();
        push4(&mut code, selector("balanceOf(address)"));
        code.push(0x50);
        push1(&mut code, 0x20);
        push1(&mut code, 0x00);
        push1(&mut code, 0x04);
        push1(&mut code, 0x00);
        push_left_padded_address(&mut code, &permit2);
        code.push(0x5a);
        code.push(0xfa);
        code.push(0x50);

        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push_left_padded_address(&mut code, &entrypoint);
        code.push(0x5a);
        code.push(0xf4);
        code.push(0x50);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 2);
        let permit2_dep = deps
            .iter()
            .find(|dep| dep.address == addr_hex(&permit2))
            .expect("permit2 dependency");
        assert_eq!(permit2_dep.role, DependencyRole::TokenOrPool);
        assert_eq!(permit2_dep.selectors, vec!["0x70a08231".to_string()]);
        let entrypoint_dep = deps
            .iter()
            .find(|dep| dep.address == addr_hex(&entrypoint))
            .expect("entrypoint dependency");
        assert_eq!(entrypoint_dep.role, DependencyRole::LinkedLibrary);
    }

    #[test]
    fn extracts_push16_push19_and_push32_left_padded_addresses() {
        let a19 = {
            let mut value = addr(0x5a);
            value[0] = 0;
            value
        };
        let a16 = {
            let mut value = addr(0x5b);
            value[..4].fill(0);
            value
        };
        let a32 = addr(0x5c);
        let mut word32 = [0u8; 32];
        word32[12..].copy_from_slice(&a32);

        let mut code = Vec::new();
        push_n(&mut code, 19, &a19[1..]);
        code.push(0x50);

        push4(&mut code, selector("getReserves()"));
        code.push(0x50);
        push1(&mut code, 0x20);
        push1(&mut code, 0x00);
        push1(&mut code, 0x04);
        push1(&mut code, 0x00);
        push_n(&mut code, 16, &a16[4..]);
        code.push(0x5a);
        code.push(0xfa);
        code.push(0x50);

        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push_n(&mut code, 32, &word32);
        code.push(0x5a);
        code.push(0xf4);
        code.push(0x50);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 3);
        assert!(deps.iter().any(|dep| {
            dep.address == addr_hex(&a19) && dep.role == DependencyRole::ReferencedOnly
        }));
        assert!(deps.iter().any(|dep| {
            dep.address == addr_hex(&a16) && dep.role == DependencyRole::TokenOrPool
        }));
        assert!(deps.iter().any(|dep| {
            dep.address == addr_hex(&a32) && dep.role == DependencyRole::LinkedLibrary
        }));
    }

    #[test]
    fn filters_all_bitwise_mask_operators_and_burn_sentinel() {
        let mut code = Vec::new();
        let masked = [addr(0xc1), addr(0xc2), addr(0xc3), addr(0xc4), addr(0xc5)];
        for (address, opcode) in masked.iter().zip([0x16u8, 0x17, 0x18, 0x1b, 0x1c]) {
            code.push(0x5f);
            push20(&mut code, address);
            code.push(opcode);
            code.push(0x50);
        }
        code.push(0x5f);
        push20(&mut code, &[0xff; 20]);
        code.push(0x16);
        code.push(0x50);
        let mut burn = [0u8; 20];
        burn[18] = 0xde;
        burn[19] = 0xad;
        append_eth_call(&mut code, &burn);
        let precompile_0100 = {
            let mut value = [0u8; 20];
            value[18] = 0x01;
            value[19] = 0x00;
            value
        };
        append_staticcall_with_selector(&mut code, &precompile_0100, selector("latestRoundData()"));
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert!(deps.is_empty(), "unexpected dependencies: {deps:?}");
    }

    #[test]
    fn bitmasked_constant_is_kept_when_also_a_call_target() {
        let target = addr(0xc9);
        let mut code = Vec::new();
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push1(&mut code, 0x00);
        push20(&mut code, &target);
        code.push(0x80); // DUP1
        code.push(0x5f); // PUSH0
        code.push(0x16); // AND consumes one copy and flags the candidate
        code.push(0x50); // POP result, keep original copy below
        code.push(0x5a); // GAS
        code.push(0xf4); // DELEGATECALL
        code.push(0x50);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].address, addr_hex(&target));
        assert_eq!(deps[0].role, DependencyRole::LinkedLibrary);
    }

    #[test]
    fn role_priority_oracle_beats_referenced_only_and_library_beats_oracle() {
        let oracle = addr(0xd1);
        let library = addr(0xd2);
        let mut code = Vec::new();
        push20(&mut code, &oracle);
        code.push(0x50); // POP -> ReferencedOnly first
        append_staticcall_with_selector(&mut code, &oracle, selector("latestRoundData()"));
        append_staticcall_with_selector(&mut code, &library, selector("latestRoundData()"));
        append_delegatecall(&mut code, &library);
        code.push(0x00);

        let deps = extract_external_dependencies(&code);
        assert_eq!(deps.len(), 2);
        let oracle_dep = deps
            .iter()
            .find(|dep| dep.address == addr_hex(&oracle))
            .expect("oracle dependency");
        assert_eq!(oracle_dep.role, DependencyRole::Oracle);
        let library_dep = deps
            .iter()
            .find(|dep| dep.address == addr_hex(&library))
            .expect("library dependency");
        assert_eq!(library_dep.role, DependencyRole::LinkedLibrary);
    }

    #[test]
    fn graph_reports_unresolved_external_nodes_and_three_node_cycle() {
        let a = addr(0x21);
        let b = addr(0x22);
        let c = addr(0x23);
        let external = addr(0xf0);

        let mut a_code = Vec::new();
        append_delegatecall(&mut a_code, &b);
        a_code.push(0x00);

        let mut b_code = Vec::new();
        append_staticcall_with_selector(&mut b_code, &c, selector("balanceOf(address)"));
        b_code.push(0x00);

        let mut c_code = Vec::new();
        append_call_with_selector(&mut c_code, &a, selector("getReserves()"));
        append_staticcall_with_selector(&mut c_code, &external, selector("latestRoundData()"));
        c_code.push(0x00);

        let mut corpus = BTreeMap::new();
        corpus.insert(addr_hex(&a), a_code);
        corpus.insert(addr_hex(&b), b_code);
        corpus.insert(addr_hex(&c), c_code);

        let graph = build_dependency_graph(&corpus);
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 4);
        assert!(graph.nodes[&addr_hex(&a)].has_bytecode);
        assert!(!graph.nodes[&addr_hex(&external)].has_bytecode);
        assert_eq!(graph.nodes[&addr_hex(&external)].fan_in, 1);
        assert_eq!(graph.nodes[&addr_hex(&external)].fan_out, 0);
        assert_eq!(graph.nodes[&addr_hex(&c)].fan_out, 2);
        assert_eq!(
            graph.cycles,
            vec![vec![addr_hex(&a), addr_hex(&b), addr_hex(&c)]]
        );
        let transitive = graph.transitive_of(&addr_hex(&a));
        for expected in [b, c, external] {
            assert!(transitive.contains(&addr_hex(&expected)));
        }
        assert!(!transitive.contains(&addr_hex(&a)));
        let dot = graph.export_dot();
        assert!(dot.contains("shape=ellipse"));
        let again = build_dependency_graph(&corpus);
        assert_eq!(graph, again);
        assert_eq!(dot, again.export_dot());
        assert_eq!(graph.export_json(), again.export_json());
    }

    #[test]
    fn stress_24k_with_500_push20_dependencies_is_bounded() {
        let mut code = Vec::with_capacity(24 * 1024);
        for i in 0..500u32 {
            let address = address_nonce(0x70, i);
            push20(&mut code, &address);
            code.push(0x50);
        }
        while code.len() < 24 * 1024 {
            code.push(0x5b); // Reachable JUMPDEST padding.
        }
        assert_eq!(code.len(), 24 * 1024);

        let start = Instant::now();
        let deps = extract_external_dependencies(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "500-PUSH20 24 KiB analysis took {elapsed:?}"
        );
        assert_eq!(deps.len(), 500);
        assert!(
            deps.iter()
                .all(|dep| dep.role == DependencyRole::ReferencedOnly)
        );
        assert_eq!(deps, extract_external_dependencies(&code));
    }

    #[test]
    fn stress_dense_100_contract_corpus_graph_is_bounded_and_deterministic() {
        let addresses: Vec<[u8; 20]> = (0..100u32).map(|i| address_nonce(0x50, i)).collect();
        let mut corpus = BTreeMap::new();
        for (i, from) in addresses.iter().enumerate() {
            let mut code = Vec::new();
            for (j, to) in addresses.iter().enumerate() {
                if i == j {
                    continue;
                }
                push20(&mut code, to);
                code.push(0x50);
            }
            code.push(0x00);
            corpus.insert(addr_hex(from), code);
        }

        let start = Instant::now();
        let graph = build_dependency_graph(&corpus);
        let dot = graph.export_dot();
        let json = graph.export_json();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "dense 100-contract graph took {elapsed:?}"
        );
        assert_eq!(graph.nodes.len(), 100);
        assert_eq!(graph.edges.len(), 100 * 99);
        assert!(graph.has_cycles());
        assert!(dot.starts_with("digraph evm_dependency_graph"));
        assert!(!json.is_empty());
        let again = build_dependency_graph(&corpus);
        assert_eq!(graph, again);
        assert_eq!(dot, again.export_dot());
        assert_eq!(json, again.export_json());
    }

    #[test]
    fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
        let mut code: Vec<u8> = Vec::with_capacity(24 * 1024);
        let mut state: u32 = 0x1234_5678;
        while code.len() < 24 * 1024 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            match state % 9 {
                0 => code.push(0x5b), // JUMPDEST
                1 => {
                    let bytes = address_nonce(0x61, state);
                    push20(&mut code, &bytes);
                }
                2 => {
                    code.push(0x5a); // GAS
                    code.push(0xf4); // DELEGATECALL
                }
                3 => {
                    code.push(0x5f); // PUSH0
                    code.push(0x56); // JUMP (dynamic-ish target)
                }
                4 => push1(&mut code, (state >> 24) as u8),
                5 => {
                    code.push(0x61);
                    code.push((state >> 8) as u8);
                    code.push(state as u8);
                    code.push(0x57); // JUMPI
                }
                6 => code.push(0x00), // STOP
                7 => {
                    code.push(0x73);
                    code.extend_from_slice(&address_nonce(0x62, state));
                }
                _ => code.push((state & 0xff) as u8),
            }
        }
        code.truncate(24 * 1024);

        let start = Instant::now();
        let analysis = analyze_library_and_dependencies(&code);
        let mut corpus = BTreeMap::new();
        corpus.insert(addr_hex(&addr(0x99)), code);
        let graph = build_dependency_graph(&corpus);
        let dot = graph.export_dot();
        let json = graph.export_json();
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(10),
            "adversarial 24 KiB analysis took {elapsed:?}"
        );
        assert!(dot.starts_with("digraph evm_dependency_graph"));
        assert!(!json.is_empty());
        // The analysis must not panic on arbitrary opcode soup.
        let _ = analysis.self_guard;
    }
}
