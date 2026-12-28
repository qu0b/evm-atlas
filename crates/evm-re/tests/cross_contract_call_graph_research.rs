//! Stage-3 research prototype: multi-contract static call-graph, delegate-graph and
//! trust-cycle synthesizer for bundles of EVM runtime bytecodes.
//!
//! This integration test intentionally lives entirely in `tests/` so the research
//! prototype can be evaluated without touching the production `evm-re` API surface.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Bounds (deterministic offline analysis limits)
// ---------------------------------------------------------------------------

const MAX_CONTRACTS: usize = 256;
const MAX_BYTECODE_BYTES: usize = 512 * 1024;
const MAX_REACHABLE_BLOCKS: usize = 8_192;
const MAX_EDGES_PER_CONTRACT: usize = 4_096;
const MAX_FUNCTIONS_PER_CONTRACT: usize = 512;

// Canonical EIP-1967 storage slots.
const EIP1967_IMPL_SLOT_HEX: &str =
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT_HEX: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

pub type Address = [u8; 20];
pub type Slot = [u8; 32];

// ---------------------------------------------------------------------------
// Public bundle / graph / finding model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct EcosystemBundle {
    pub contracts: Vec<EcosystemContract>,
}

impl EcosystemBundle {
    pub fn new(contracts: Vec<EcosystemContract>) -> Self {
        Self { contracts }
    }

    pub fn push(&mut self, contract: EcosystemContract) {
        self.contracts.push(contract);
    }

    pub fn analyze(&self) -> EcosystemReport {
        analyze_ecosystem(self)
    }
}

#[derive(Debug, Clone)]
pub struct EcosystemContract {
    pub label: String,
    pub address: Address,
    pub bytecode: Vec<u8>,
    pub storage_overrides: BTreeMap<Slot, Slot>,
}

impl EcosystemContract {
    pub fn new(label: impl Into<String>, address: Address, bytecode: Vec<u8>) -> Self {
        Self {
            label: label.into(),
            address,
            bytecode,
            storage_overrides: BTreeMap::new(),
        }
    }

    pub fn with_storage_word(mut self, slot: Slot, value: Slot) -> Self {
        self.storage_overrides.insert(slot, value);
        self
    }

    pub fn with_storage_address(mut self, slot: Slot, address: Address) -> Self {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&address);
        self.storage_overrides.insert(slot, word);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
}

impl CallKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CallKind::Call => "call",
            CallKind::StaticCall => "staticcall",
            CallKind::DelegateCall => "delegatecall",
            CallKind::CallCode => "callcode",
        }
    }

    pub fn opcode(self) -> u8 {
        match self {
            CallKind::Call => 0xf1,
            CallKind::StaticCall => 0xfa,
            CallKind::DelegateCall => 0xf4,
            CallKind::CallCode => 0xf2,
        }
    }

    pub fn is_delegate_family(self) -> bool {
        matches!(self, CallKind::DelegateCall | CallKind::CallCode)
    }

    pub fn is_call_family(self) -> bool {
        matches!(self, CallKind::Call | CallKind::StaticCall)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DynamicTarget {
    Calldata,
    Storage(Slot),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallTarget {
    Address(Address),
    Dynamic(DynamicTarget),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallEdge {
    pub from: Address,
    pub from_selector: Option<[u8; 4]>,
    pub kind: CallKind,
    pub target: CallTarget,
    pub to_selector: Option<[u8; 4]>,
    /// True only when a dominating `CALLER == owner` guard protects this delegate-family edge.
    pub owner_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractNode {
    pub label: String,
    pub address: Address,
    pub raw_len: usize,
    pub exec_len: usize,
    pub implemented_selectors: Vec<[u8; 4]>,
    pub has_fallback: bool,
    pub is_proxy: bool,
    pub has_owner_guard: bool,
    pub has_selfdestruct: bool,
    pub outbound: Vec<CallEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StronglyConnectedComponent {
    pub nodes: Vec<Address>,
    pub has_delegate_cycle: bool,
    pub has_callback_cycle: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    DelegatecallCycle,
    CrossContractCallbackCycle,
    TransitiveDelegatecallSelfdestruct,
    MissingTargetSelector,
    UnrestrictedExternalDelegateTarget,
}

impl FindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingKind::DelegatecallCycle => "DelegatecallCycle",
            FindingKind::CrossContractCallbackCycle => "CrossContractCallbackCycle",
            FindingKind::TransitiveDelegatecallSelfdestruct => "TransitiveDelegatecallSelfdestruct",
            FindingKind::MissingTargetSelector => "MissingTargetSelector",
            FindingKind::UnrestrictedExternalDelegateTarget => "UnrestrictedExternalDelegateTarget",
        }
    }

    pub fn default_severity(self) -> Severity {
        match self {
            FindingKind::DelegatecallCycle => Severity::Critical,
            FindingKind::CrossContractCallbackCycle => Severity::Medium,
            FindingKind::TransitiveDelegatecallSelfdestruct => Severity::Critical,
            FindingKind::MissingTargetSelector => Severity::High,
            FindingKind::UnrestrictedExternalDelegateTarget => Severity::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecurityFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    /// Ordered contract chain, e.g. `[A, B, C]` for transitive delegate exposure.
    pub chain: Vec<Address>,
    pub selector: Option<[u8; 4]>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemReport {
    /// Sorted by contract address (deterministic node order).
    pub nodes: Vec<ContractNode>,
    /// Sorted multigraph edge set.
    pub edges: Vec<CallEdge>,
    /// Non-trivial (cyclic) strongly connected components.
    pub sccs: Vec<StronglyConnectedComponent>,
    /// Sorted security findings.
    pub findings: Vec<SecurityFinding>,
}

impl EcosystemReport {
    pub fn node(&self, address: &Address) -> Option<&ContractNode> {
        self.nodes.iter().find(|n| &n.address == address)
    }

    pub fn label_of(&self, address: &Address) -> Option<&str> {
        self.node(address).map(|n| n.label.as_str())
    }

    pub fn findings_of_kind(&self, kind: FindingKind) -> Vec<&SecurityFinding> {
        self.findings.iter().filter(|f| f.kind == kind).collect()
    }

    /// Deterministic Graphviz DOT export with escaped labels/identifiers.
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph ecosystem {\n  rankdir=LR;\n");
        for node in &self.nodes {
            let id = address_hex(&node.address);
            let label = format!("{}\n{}", node.label, id);
            let _ = writeln!(
                out,
                "  \"{}\" [label=\"{}\", shape=box];",
                dot_escape(&id),
                dot_escape(&label)
            );
        }

        // Synthetic nodes for external addresses and dynamic targets.
        let mut extras: BTreeMap<String, String> = BTreeMap::new();
        for edge in &self.edges {
            match &edge.target {
                CallTarget::Address(addr) => {
                    if self.node(addr).is_none() {
                        let id = address_hex(addr);
                        extras.insert(id.clone(), id);
                    }
                }
                CallTarget::Dynamic(DynamicTarget::Calldata) => {
                    extras.insert(
                        "dynamic:calldata".to_string(),
                        "dynamic:calldata".to_string(),
                    );
                }
                CallTarget::Dynamic(DynamicTarget::Storage(slot)) => {
                    let id = format!("dynamic:storage:{}", slot_hex(slot));
                    extras.insert(id.clone(), id);
                }
            }
        }
        for (id, label) in &extras {
            let _ = writeln!(
                out,
                "  \"{}\" [label=\"{}\", shape=ellipse, style=dashed];",
                dot_escape(id),
                dot_escape(label)
            );
        }

        for edge in &self.edges {
            let from = address_hex(&edge.from);
            let (to_id, target_text) = match &edge.target {
                CallTarget::Address(addr) => (address_hex(addr), address_hex(addr)),
                CallTarget::Dynamic(DynamicTarget::Calldata) => {
                    ("dynamic:calldata".to_string(), "calldata".to_string())
                }
                CallTarget::Dynamic(DynamicTarget::Storage(slot)) => {
                    let id = format!("dynamic:storage:{}", slot_hex(slot));
                    (id, format!("storage({})", slot_hex(slot)))
                }
            };
            let from_sel = edge
                .from_selector
                .map(|s| selector_hex(&s))
                .unwrap_or_else(|| "*".to_string());
            let to_sel = edge
                .to_selector
                .map(|s| selector_hex(&s))
                .unwrap_or_else(|| "*".to_string());
            let label = format!(
                "{} [{}] -> {} [{}] ({})",
                edge.kind.as_str(),
                from_sel,
                target_text,
                to_sel,
                edge.kind.as_str()
            );
            let _ = writeln!(
                out,
                "  \"{}\" -> \"{}\" [label=\"{}\"];",
                dot_escape(&from),
                dot_escape(&to_id),
                dot_escape(&label)
            );
        }

        out.push_str("}\n");
        out
    }

    /// Deterministic, schema-versioned JSON report.
    pub fn to_json(&self) -> String {
        let labels: BTreeMap<Address, &str> = self
            .nodes
            .iter()
            .map(|n| (n.address, n.label.as_str()))
            .collect();

        let nodes: Vec<JsonNode> = self
            .nodes
            .iter()
            .map(|node| JsonNode {
                address: address_hex(&node.address),
                label: node.label.clone(),
                raw_len: node.raw_len,
                exec_len: node.exec_len,
                selectors: node
                    .implemented_selectors
                    .iter()
                    .map(selector_hex)
                    .collect(),
                has_fallback: node.has_fallback,
                has_owner_guard: node.has_owner_guard,
                has_selfdestruct: node.has_selfdestruct,
            })
            .collect();

        let edges: Vec<JsonEdge> = self
            .edges
            .iter()
            .map(|edge| {
                let (target, to_label) = match &edge.target {
                    CallTarget::Address(addr) => (
                        JsonTarget {
                            kind: "address",
                            address: Some(address_hex(addr)),
                            slot: None,
                        },
                        labels.get(addr).map(|s| (*s).to_string()),
                    ),
                    CallTarget::Dynamic(DynamicTarget::Calldata) => (
                        JsonTarget {
                            kind: "calldata",
                            address: None,
                            slot: None,
                        },
                        None,
                    ),
                    CallTarget::Dynamic(DynamicTarget::Storage(slot)) => (
                        JsonTarget {
                            kind: "storage",
                            address: None,
                            slot: Some(slot_hex(slot)),
                        },
                        None,
                    ),
                };
                JsonEdge {
                    from: address_hex(&edge.from),
                    from_label: labels
                        .get(&edge.from)
                        .map(|s| (*s).to_string())
                        .unwrap_or_default(),
                    from_selector: edge.from_selector.map(|s| selector_hex(&s)),
                    kind: edge.kind.as_str(),
                    target,
                    to_label,
                    to_selector: edge.to_selector.map(|s| selector_hex(&s)),
                }
            })
            .collect();

        let sccs: Vec<JsonScc> = self
            .sccs
            .iter()
            .map(|scc| JsonScc {
                nodes: scc.nodes.iter().map(address_hex).collect(),
                delegate_cycle: scc.has_delegate_cycle,
                callback_cycle: scc.has_callback_cycle,
            })
            .collect();

        let findings: Vec<JsonFinding> = self
            .findings
            .iter()
            .map(|f| JsonFinding {
                kind: f.kind.as_str(),
                severity: f.severity.as_str(),
                chain: f.chain.iter().map(address_hex).collect(),
                chain_labels: f
                    .chain
                    .iter()
                    .map(|a| labels.get(a).map(|s| (*s).to_string()).unwrap_or_default())
                    .collect(),
                selector: f.selector.map(|s| selector_hex(&s)),
                detail: f.detail.clone(),
            })
            .collect();

        let report = JsonReport {
            schema_version: 1,
            nodes,
            edges,
            sccs,
            findings,
        };
        serde_json::to_string_pretty(&report).expect("JSON serialization of report cannot fail")
    }
}

#[derive(Serialize)]
struct JsonReport {
    schema_version: u32,
    nodes: Vec<JsonNode>,
    edges: Vec<JsonEdge>,
    sccs: Vec<JsonScc>,
    findings: Vec<JsonFinding>,
}

#[derive(Serialize)]
struct JsonNode {
    address: String,
    label: String,
    raw_len: usize,
    exec_len: usize,
    selectors: Vec<String>,
    has_fallback: bool,
    has_owner_guard: bool,
    has_selfdestruct: bool,
}

#[derive(Serialize)]
struct JsonEdge {
    from: String,
    from_label: String,
    from_selector: Option<String>,
    kind: &'static str,
    target: JsonTarget,
    to_label: Option<String>,
    to_selector: Option<String>,
}

#[derive(Serialize)]
struct JsonTarget {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<String>,
}

#[derive(Serialize)]
struct JsonScc {
    nodes: Vec<String>,
    delegate_cycle: bool,
    callback_cycle: bool,
}

#[derive(Serialize)]
struct JsonFinding {
    kind: &'static str,
    severity: &'static str,
    chain: Vec<String>,
    chain_labels: Vec<String>,
    selector: Option<String>,
    detail: String,
}

// ---------------------------------------------------------------------------
// Hex / small formatting helpers
// ---------------------------------------------------------------------------

pub fn address_hex(address: &Address) -> String {
    format!("0x{}", hex::encode(address))
}

/// EVM precompile addresses `0x01..=0x11` (ecrecover through BLS12-381).
fn is_precompile_address(address: &Address) -> bool {
    address[..18].iter().all(|&b| b == 0) && address[18] == 0 && (1..=0x11).contains(&address[19])
}

pub fn selector_hex(selector: &[u8; 4]) -> String {
    format!("0x{}", hex::encode(selector))
}

pub fn slot_hex(slot: &Slot) -> String {
    format!("0x{}", hex::encode(slot))
}

pub fn parse_hex_32(input: &str) -> Slot {
    let bytes =
        hex::decode(input.strip_prefix("0x").unwrap_or(input)).expect("valid 32-byte hex constant");
    assert_eq!(bytes.len(), 32, "expected 32-byte hex constant");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

pub fn parse_hex_address(input: &str) -> Address {
    let bytes = hex::decode(input.strip_prefix("0x").unwrap_or(input))
        .expect("valid 20-byte address constant");
    assert_eq!(bytes.len(), 20, "expected 20-byte address constant");
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    out
}

fn parse_selector_hex(input: &str) -> Option<[u8; 4]> {
    let bytes = hex::decode(input.strip_prefix("0x").unwrap_or(input)).ok()?;
    if bytes.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Escape arbitrary UTF-8 text for a quoted Graphviz DOT string.
pub fn dot_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Per-contract extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Word {
    Const(Slot),
    Address(Address),
    Storage(Slot),
    Calldata,
    Caller,
    Unknown,
}

impl Word {
    fn as_word32(&self) -> Option<Slot> {
        match self {
            Word::Const(w) => Some(*w),
            Word::Address(addr) => {
                let mut w = [0u8; 32];
                w[12..].copy_from_slice(addr);
                Some(w)
            }
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        let w = self.as_word32()?;
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&w[24..]);
        usize::try_from(u64::from_be_bytes(tail)).ok()
    }

    fn as_target(&self) -> Option<CallTarget> {
        match self {
            Word::Address(addr) => Some(CallTarget::Address(*addr)),
            Word::Storage(slot) => Some(CallTarget::Dynamic(DynamicTarget::Storage(*slot))),
            Word::Calldata => Some(CallTarget::Dynamic(DynamicTarget::Calldata)),
            // Small constants (notably precompiles 0x01..0x11) and full words with 12
            // leading zero bytes are valid 160-bit call targets.
            Word::Const(word) if word[..12].iter().all(|&b| b == 0) => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&word[12..]);
                Some(CallTarget::Address(addr))
            }
            Word::Const(_) | Word::Caller | Word::Unknown => None,
        }
    }
}

#[derive(Debug, Default)]
struct AbstractMemory {
    bytes: BTreeMap<usize, u8>,
    symbolic: BTreeMap<usize, Word>,
}

impl AbstractMemory {
    fn store_word(&mut self, offset: usize, value: &Word) {
        if let Some(word) = value.as_word32() {
            self.symbolic.remove(&offset);
            for (i, byte) in word.iter().enumerate() {
                self.bytes.insert(offset.saturating_add(i), *byte);
            }
        } else {
            for i in 0..32 {
                self.bytes.remove(&offset.saturating_add(i));
            }
            self.symbolic.insert(offset, value.clone());
        }
    }

    fn store_byte(&mut self, offset: usize, value: &Word) {
        if let Some(word) = value.as_word32() {
            self.bytes.insert(offset, word[31]);
            self.symbolic.remove(&offset);
        }
    }

    fn load_word(&self, offset: usize) -> Word {
        if let Some(word) = self.symbolic.get(&offset) {
            return word.clone();
        }
        let mut word = [0u8; 32];
        for (i, byte) in word.iter_mut().enumerate() {
            let Some(&value) = self.bytes.get(&offset.saturating_add(i)) else {
                return Word::Unknown;
            };
            *byte = value;
        }
        Word::Const(word)
    }

    fn selector_at(&self, offset: usize) -> Option<[u8; 4]> {
        let mut selector = [0u8; 4];
        for (i, byte) in selector.iter_mut().enumerate() {
            *byte = *self.bytes.get(&offset.saturating_add(i))?;
        }
        Some(selector)
    }

    fn mark_calldata_copy(&mut self, dest: usize, size: usize) {
        let bounded = size.min(4_096);
        for i in 0..bounded {
            self.bytes.remove(&dest.saturating_add(i));
        }
        self.symbolic.insert(dest, Word::Calldata);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawCall {
    kind: CallKind,
    target: CallTarget,
    to_selector: Option<[u8; 4]>,
    block_pc: usize,
    call_pc: usize,
}

/// Extract reachable outbound call edges and selector info for a single contract.
pub fn analyze_contract(contract: &EcosystemContract) -> ContractNode {
    let code = if contract.bytecode.len() > MAX_BYTECODE_BYTES {
        &contract.bytecode[..MAX_BYTECODE_BYTES]
    } else {
        &contract.bytecode[..]
    };
    let (analysis, insns, cfg) = analyze_bytecode(code);
    let reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);

    let mut implemented_selectors: Vec<[u8; 4]> = analysis
        .dispatch
        .functions
        .iter()
        .take(MAX_FUNCTIONS_PER_CONTRACT)
        .filter_map(|f| parse_selector_hex(&f.selector))
        .collect();
    implemented_selectors.sort_unstable();
    implemented_selectors.dedup();

    let has_fallback = analysis.dispatch.has_fallback_or_receive;
    let guards = detect_owner_guards(&reachable, &cfg, &insns);

    let mut has_selfdestruct = false;
    let mut raw_calls: Vec<RawCall> = Vec::new();
    for &block_pc in &reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let block_insns = &insns[block.insn_start..block.insn_end];
        if block_insns.iter().any(|i| i.opcode.byte == 0xff) {
            has_selfdestruct = true;
        }
        simulate_block(block_insns, block_pc, contract, &mut raw_calls);
        if raw_calls.len() >= MAX_EDGES_PER_CONTRACT {
            raw_calls.truncate(MAX_EDGES_PER_CONTRACT);
            break;
        }
    }
    let is_proxy = analysis.proxy.kind != evm_re::proxy::ProxyKind::None
        && (analysis.proxy.kind == evm_re::proxy::ProxyKind::Eip7702Delegation
            || raw_calls.iter().any(|call| call.kind.is_delegate_family()));

    let function_reachability: Vec<([u8; 4], BTreeSet<usize>)> = analysis
        .dispatch
        .functions
        .iter()
        .take(MAX_FUNCTIONS_PER_CONTRACT)
        .filter_map(|f| {
            let selector = parse_selector_hex(&f.selector)?;
            let reach = cfg.reachable_from(f.entry_pc, MAX_REACHABLE_BLOCKS);
            Some((selector, reach))
        })
        .collect();

    type EdgeKey = (
        Address,
        Option<[u8; 4]>,
        CallKind,
        CallTarget,
        Option<[u8; 4]>,
    );
    let mut edge_map: BTreeMap<EdgeKey, bool> = BTreeMap::new();
    let mut has_owner_guard = false;
    for raw in raw_calls {
        let from_selector = function_reachability
            .iter()
            .filter(|(_, reach)| reach.contains(&raw.block_pc))
            .map(|(selector, _)| *selector)
            .min();
        let dominated = guards
            .iter()
            .any(|guard| guard_dominates_call(&cfg, guard, raw.block_pc, raw.call_pc));
        if dominated {
            has_owner_guard = true;
        }
        let owner_guarded = raw.kind.is_delegate_family() && dominated;
        let key = (
            contract.address,
            from_selector,
            raw.kind,
            raw.target,
            raw.to_selector,
        );
        edge_map
            .entry(key)
            .and_modify(|guarded| *guarded &= owner_guarded)
            .or_insert(owner_guarded);
    }
    let outbound: Vec<CallEdge> = edge_map
        .into_iter()
        .map(
            |((from, from_selector, kind, target, to_selector), owner_guarded)| CallEdge {
                from,
                from_selector,
                kind,
                target,
                to_selector,
                owner_guarded,
            },
        )
        .collect();

    ContractNode {
        label: contract.label.clone(),
        address: contract.address,
        raw_len: contract.bytecode.len(),
        exec_len: analysis.exec_len,
        implemented_selectors,
        has_fallback,
        is_proxy,
        has_owner_guard,
        has_selfdestruct,
        outbound,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OwnerGuardSite {
    block_pc: usize,
    jumpi_pc: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JumpCondition {
    CallerEq,
    CallerNeq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardVal {
    Caller,
    Origin,
    Const,
    Storage,
    Other,
    CallerEq,
    CallerNeq,
    OriginEq,
    OriginNeq,
}

trait PopGuardVal {
    fn pop_or_other(&mut self) -> GuardVal;
}

impl PopGuardVal for Vec<GuardVal> {
    fn pop_or_other(&mut self) -> GuardVal {
        self.pop().unwrap_or(GuardVal::Other)
    }
}

fn eval_guard_condition(block_insns: &[Instruction]) -> Option<JumpCondition> {
    let mut stack: Vec<GuardVal> = Vec::new();
    let mut condition = None;
    for insn in block_insns {
        let byte = insn.opcode.byte;
        match byte {
            0x5f..=0x7f => stack.push(GuardVal::Const),
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let value = stack[stack.len() - 1 - depth];
                    stack.push(value);
                } else {
                    stack.push(GuardVal::Other);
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
                stack.pop_or_other();
            }
            0x32 => stack.push(GuardVal::Origin),
            0x33 => stack.push(GuardVal::Caller),
            0x54 => {
                stack.pop_or_other();
                stack.push(GuardVal::Storage);
            }
            0x14 => {
                let a = stack.pop_or_other();
                let b = stack.pop_or_other();
                stack.push(match (a, b) {
                    (GuardVal::Caller, GuardVal::Const | GuardVal::Storage)
                    | (GuardVal::Const | GuardVal::Storage, GuardVal::Caller) => GuardVal::CallerEq,
                    (GuardVal::Origin, GuardVal::Const | GuardVal::Storage)
                    | (GuardVal::Const | GuardVal::Storage, GuardVal::Origin) => GuardVal::OriginEq,
                    _ => GuardVal::Other,
                });
            }
            0x15 => {
                let value = stack.pop_or_other();
                stack.push(match value {
                    GuardVal::CallerEq => GuardVal::CallerNeq,
                    GuardVal::CallerNeq => GuardVal::CallerEq,
                    GuardVal::OriginEq => GuardVal::OriginNeq,
                    GuardVal::OriginNeq => GuardVal::OriginEq,
                    _ => GuardVal::Other,
                });
            }
            0x18 | 0x03 => {
                let a = stack.pop_or_other();
                let b = stack.pop_or_other();
                stack.push(match (a, b) {
                    (GuardVal::Caller, GuardVal::Const | GuardVal::Storage)
                    | (GuardVal::Const | GuardVal::Storage, GuardVal::Caller) => {
                        GuardVal::CallerNeq
                    }
                    (GuardVal::Origin, GuardVal::Const | GuardVal::Storage)
                    | (GuardVal::Const | GuardVal::Storage, GuardVal::Origin) => {
                        GuardVal::OriginNeq
                    }
                    _ => GuardVal::Other,
                });
            }
            0x57 => {
                stack.pop_or_other(); // jump destination
                condition = Some(stack.pop_or_other());
                break;
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    stack.pop_or_other();
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(GuardVal::Other);
                }
            }
        }
    }
    match condition? {
        GuardVal::CallerEq => Some(JumpCondition::CallerEq),
        GuardVal::CallerNeq => Some(JumpCondition::CallerNeq),
        _ => None,
    }
}

fn detect_owner_guards(
    reachable: &BTreeSet<usize>,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> Vec<OwnerGuardSite> {
    let mut guards = Vec::new();
    for &block_pc in reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let block_insns = &insns[block.insn_start..block.insn_end];
        let Some(last) = block_insns.last() else {
            continue;
        };
        if last.opcode.byte != 0x57 {
            continue;
        }
        let Some(condition) = eval_guard_condition(block_insns) else {
            continue;
        };
        let true_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| e.target_pc);
        let false_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| e.target_pc);
        let (true_pc, false_pc) = match (true_pc, false_pc) {
            (Some(t), Some(f)) => (t, f),
            _ => continue,
        };
        let valid = match condition {
            // `CALLER != owner` taken => revert; fallthrough is the guarded continuation.
            JumpCondition::CallerNeq => {
                is_revert_sink(cfg, true_pc, 0) && !is_revert_sink(cfg, false_pc, 0)
            }
            // `CALLER == owner` taken => guarded continuation; fallthrough reverts.
            JumpCondition::CallerEq => {
                is_revert_sink(cfg, false_pc, 0) && !is_revert_sink(cfg, true_pc, 0)
            }
        };
        if valid {
            guards.push(OwnerGuardSite {
                block_pc,
                jumpi_pc: last.pc,
            });
        }
    }
    guards
}

fn is_revert_sink(cfg: &ControlFlowGraph, block_pc: usize, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let Some(block) = cfg.blocks.get(&block_pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1
        && matches!(block.edges[0].kind, EdgeKind::Jump | EdgeKind::Fallthrough)
    {
        return is_revert_sink(cfg, block.edges[0].target_pc, depth + 1);
    }
    false
}

fn guard_dominates_call(
    cfg: &ControlFlowGraph,
    guard: &OwnerGuardSite,
    call_block_pc: usize,
    call_pc: usize,
) -> bool {
    if guard.block_pc == call_block_pc {
        return guard.jumpi_pc < call_pc;
    }
    if guard.block_pc == 0 {
        return true;
    }
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited.insert(0);
    queue.push_back(0);
    while let Some(pc) = queue.pop_front() {
        if pc == call_block_pc {
            return false;
        }
        if visited.len() > MAX_REACHABLE_BLOCKS {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            if edge.target_pc == guard.block_pc {
                continue;
            }
            if visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    true
}

fn simulate_block(
    block_insns: &[Instruction],
    block_pc: usize,
    contract: &EcosystemContract,
    out: &mut Vec<RawCall>,
) {
    let mut stack: Vec<Word> = Vec::new();
    let mut memory = AbstractMemory::default();

    for insn in block_insns {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(Word::Const([0u8; 32])),
            0x60..=0x7f => {
                let imm_len = insn.immediate.len();
                if (15..=20).contains(&imm_len) {
                    let mut addr = [0u8; 20];
                    addr[20 - imm_len..].copy_from_slice(&insn.immediate);
                    stack.push(Word::Address(addr));
                } else {
                    let mut word = [0u8; 32];
                    let n = imm_len.min(32);
                    word[32 - n..].copy_from_slice(&insn.immediate[imm_len - n..]);
                    stack.push(Word::Const(word));
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let value = stack[stack.len() - 1 - depth].clone();
                    stack.push(value);
                } else {
                    stack.push(Word::Unknown);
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
                pop_word(&mut stack);
            }
            0x30 => stack.push(Word::Address(contract.address)),
            0x33 => stack.push(Word::Caller),
            0x35 => {
                pop_word(&mut stack);
                stack.push(Word::Calldata);
            }
            0x37 => {
                let dest = pop_word(&mut stack);
                let _src = pop_word(&mut stack);
                let size = pop_word(&mut stack);
                if let (Some(dest), Some(size)) = (dest.as_usize(), size.as_usize()) {
                    memory.mark_calldata_copy(dest, size);
                }
            }
            0x51 => {
                let offset = pop_word(&mut stack);
                if let Some(offset) = offset.as_usize() {
                    stack.push(memory.load_word(offset));
                } else {
                    stack.push(Word::Unknown);
                }
            }
            0x52 => {
                let offset = pop_word(&mut stack);
                let value = pop_word(&mut stack);
                if let Some(offset) = offset.as_usize() {
                    memory.store_word(offset, &value);
                }
            }
            0x53 => {
                let offset = pop_word(&mut stack);
                let value = pop_word(&mut stack);
                if let Some(offset) = offset.as_usize() {
                    memory.store_byte(offset, &value);
                }
            }
            0x54 => {
                let slot_word = pop_word(&mut stack);
                let resolved = slot_word.as_word32().map(|slot| {
                    if let Some(value) = contract.storage_overrides.get(&slot) {
                        let mut addr = [0u8; 20];
                        addr.copy_from_slice(&value[12..]);
                        Word::Address(addr)
                    } else {
                        Word::Storage(slot)
                    }
                });
                stack.push(resolved.unwrap_or(Word::Unknown));
            }
            0x01 | 0x02 | 0x03 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                let top = pop_word(&mut stack);
                let next = pop_word(&mut stack);
                stack.push(fold_binary(byte, &top, &next));
            }
            0x15 | 0x19 => {
                let top = pop_word(&mut stack);
                stack.push(fold_unary(byte, &top));
            }
            0xf1 => {
                // CALL: gas, to, value, argsOffset, argsSize, retOffset, retSize
                let _gas = pop_word(&mut stack);
                let to = pop_word(&mut stack);
                let _value = pop_word(&mut stack);
                let args_offset = pop_word(&mut stack);
                let args_size = pop_word(&mut stack);
                let _ret_offset = pop_word(&mut stack);
                let _ret_size = pop_word(&mut stack);
                record_call(
                    out,
                    CallKind::Call,
                    &to,
                    &args_offset,
                    &args_size,
                    &memory,
                    CallSite {
                        block_pc,
                        call_pc: insn.pc,
                    },
                );
                stack.push(Word::Unknown);
            }
            0xf2 => {
                // CALLCODE: same stack arity as CALL.
                let _gas = pop_word(&mut stack);
                let to = pop_word(&mut stack);
                let _value = pop_word(&mut stack);
                let args_offset = pop_word(&mut stack);
                let args_size = pop_word(&mut stack);
                let _ret_offset = pop_word(&mut stack);
                let _ret_size = pop_word(&mut stack);
                record_call(
                    out,
                    CallKind::CallCode,
                    &to,
                    &args_offset,
                    &args_size,
                    &memory,
                    CallSite {
                        block_pc,
                        call_pc: insn.pc,
                    },
                );
                stack.push(Word::Unknown);
            }
            0xf4 => {
                // DELEGATECALL: gas, to, argsOffset, argsSize, retOffset, retSize
                let _gas = pop_word(&mut stack);
                let to = pop_word(&mut stack);
                let args_offset = pop_word(&mut stack);
                let args_size = pop_word(&mut stack);
                let _ret_offset = pop_word(&mut stack);
                let _ret_size = pop_word(&mut stack);
                record_call(
                    out,
                    CallKind::DelegateCall,
                    &to,
                    &args_offset,
                    &args_size,
                    &memory,
                    CallSite {
                        block_pc,
                        call_pc: insn.pc,
                    },
                );
                stack.push(Word::Unknown);
            }
            0xfa => {
                // STATICCALL: same stack arity as DELEGATECALL.
                let _gas = pop_word(&mut stack);
                let to = pop_word(&mut stack);
                let args_offset = pop_word(&mut stack);
                let args_size = pop_word(&mut stack);
                let _ret_offset = pop_word(&mut stack);
                let _ret_size = pop_word(&mut stack);
                record_call(
                    out,
                    CallKind::StaticCall,
                    &to,
                    &args_offset,
                    &args_size,
                    &memory,
                    CallSite {
                        block_pc,
                        call_pc: insn.pc,
                    },
                );
                stack.push(Word::Unknown);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    pop_word(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Word::Unknown);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CallSite {
    block_pc: usize,
    call_pc: usize,
}

fn record_call(
    out: &mut Vec<RawCall>,
    kind: CallKind,
    to: &Word,
    args_offset: &Word,
    args_size: &Word,
    memory: &AbstractMemory,
    site: CallSite,
) {
    if out.len() >= MAX_EDGES_PER_CONTRACT {
        return;
    }
    let Some(target) = to.as_target() else {
        return;
    };
    // A calldata payload shorter than 4 bytes cannot carry a function selector.
    // In particular `CALL(..., argsSize = 0)` must not read stale scratch memory.
    let has_selector_space = args_size.as_usize().is_some_and(|size| size >= 4);
    let to_selector = if has_selector_space {
        args_offset
            .as_usize()
            .and_then(|offset| memory.selector_at(offset))
    } else {
        None
    };
    out.push(RawCall {
        kind,
        target,
        to_selector,
        block_pc: site.block_pc,
        call_pc: site.call_pc,
    });
}

fn pop_word(stack: &mut Vec<Word>) -> Word {
    stack.pop().unwrap_or(Word::Unknown)
}

fn fold_unary(op: u8, value: &Word) -> Word {
    let Some(word) = value.as_word32() else {
        return Word::Unknown;
    };
    match op {
        0x15 => {
            let mut out = [0u8; 32];
            out[31] = u8::from(word.iter().all(|&b| b == 0));
            Word::Const(out)
        }
        0x19 => {
            let mut out = [0u8; 32];
            for (i, byte) in word.iter().enumerate() {
                out[i] = !byte;
            }
            Word::Const(out)
        }
        _ => Word::Unknown,
    }
}

fn fold_binary(op: u8, top: &Word, next: &Word) -> Word {
    // Propagate calldata taint through masking/shifting.
    if (matches!(op, 0x16 | 0x1b | 0x1c) && matches!(top, Word::Calldata))
        || (matches!(op, 0x16) && matches!(next, Word::Calldata))
    {
        return Word::Calldata;
    }
    let (Some(a), Some(b)) = (top.as_word32(), next.as_word32()) else {
        return Word::Unknown;
    };
    let out = match op {
        0x01 => add_words(&a, &b),
        0x02 => mul_words(&a, &b),
        0x03 => sub_words(&a, &b),
        0x14 => {
            let mut out = [0u8; 32];
            out[31] = u8::from(a == b);
            out
        }
        0x16 => bitwise_words(&a, &b, |x, y| x & y),
        0x17 => bitwise_words(&a, &b, |x, y| x | y),
        0x18 => bitwise_words(&a, &b, |x, y| x ^ y),
        0x1b => shl_words(&b, shift_amount(&a)),
        0x1c => shr_words(&b, shift_amount(&a)),
        _ => return Word::Unknown,
    };
    Word::Const(out)
}

fn shift_amount(word: &Slot) -> usize {
    if word[..31].iter().any(|&b| b != 0) {
        return 256;
    }
    usize::from(word[31])
}

fn bitwise_words(a: &Slot, b: &Slot, f: impl Fn(u8, u8) -> u8) -> Slot {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = f(a[i], b[i]);
    }
    out
}

fn add_words(a: &Slot, b: &Slot) -> Slot {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn sub_words(a: &Slot, b: &Slot) -> Slot {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn mul_words(a: &Slot, b: &Slot) -> Slot {
    // Low-128-bit product is sufficient for selector/memory-offset arithmetic in this
    // prototype; high limbs are left zero.
    let mut out = [0u8; 32];
    let product = low_u128(a).wrapping_mul(low_u128(b));
    out[16..].copy_from_slice(&product.to_be_bytes());
    out
}

fn low_u128(word: &Slot) -> u128 {
    let mut tail = [0u8; 16];
    tail.copy_from_slice(&word[16..]);
    u128::from_be_bytes(tail)
}

fn shl_words(word: &Slot, shift: usize) -> Slot {
    let mut out = [0u8; 32];
    if shift >= 256 {
        return out;
    }
    for bit in 0..(256 - shift) {
        if get_bit(word, bit) {
            set_bit(&mut out, bit + shift);
        }
    }
    out
}

fn shr_words(word: &Slot, shift: usize) -> Slot {
    let mut out = [0u8; 32];
    if shift >= 256 {
        return out;
    }
    for bit in shift..256 {
        if get_bit(word, bit) {
            set_bit(&mut out, bit - shift);
        }
    }
    out
}

fn get_bit(word: &Slot, bit: usize) -> bool {
    let byte = 31 - bit / 8;
    let mask = 1u8 << (bit % 8);
    word[byte] & mask != 0
}

fn set_bit(word: &mut Slot, bit: usize) {
    let byte = 31 - bit / 8;
    let mask = 1u8 << (bit % 8);
    word[byte] |= mask;
}

// ---------------------------------------------------------------------------
// Ecosystem graph synthesis
// ---------------------------------------------------------------------------

pub fn analyze_ecosystem(bundle: &EcosystemBundle) -> EcosystemReport {
    let mut sorted_contracts: Vec<&EcosystemContract> = bundle.contracts.iter().collect();
    sorted_contracts.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.bytecode.cmp(&b.bytecode))
            .then_with(|| a.storage_overrides.cmp(&b.storage_overrides))
    });

    let mut seen_addresses: BTreeSet<Address> = BTreeSet::new();
    let mut nodes: Vec<ContractNode> = Vec::new();
    for contract in sorted_contracts {
        if !seen_addresses.insert(contract.address) {
            continue;
        }
        nodes.push(analyze_contract(contract));
        if nodes.len() >= MAX_CONTRACTS {
            break;
        }
    }
    nodes.sort_by_key(|a| a.address);

    let node_index: BTreeMap<Address, &ContractNode> =
        nodes.iter().map(|n| (n.address, n)).collect();

    let mut edges: Vec<CallEdge> = nodes
        .iter()
        .flat_map(|node| node.outbound.iter().cloned())
        .collect();
    edges.sort();
    edges.dedup();

    let mut findings: Vec<SecurityFinding> = Vec::new();

    // --- Tarjan SCC / trust-cycle detection over known ecosystem contracts ---------------
    let adjacency = build_known_adjacency(&nodes, &edges, &node_index);
    let mut tarjan = Tarjan::new(adjacency.clone());
    for node in &nodes {
        if !tarjan.indices.contains_key(&node.address) {
            tarjan.strong_connect(node.address);
        }
    }
    let mut raw_sccs = tarjan.sccs;
    raw_sccs.sort();
    let mut sccs: Vec<StronglyConnectedComponent> = Vec::new();
    for mut component in raw_sccs {
        component.sort_unstable();
        component.dedup();
        let cyclic = component.len() > 1
            || (component.len() == 1
                && adjacency
                    .get(&component[0])
                    .is_some_and(|neighbors| neighbors.contains(&component[0])));
        if !cyclic {
            continue;
        }
        let member_set: BTreeSet<Address> = component.iter().copied().collect();
        let mut has_delegate = false;
        let mut has_callback = false;
        for edge in &edges {
            let CallTarget::Address(to) = edge.target else {
                continue;
            };
            if member_set.contains(&edge.from) && member_set.contains(&to) {
                if edge.kind.is_delegate_family() {
                    has_delegate = true;
                }
                if edge.kind.is_call_family() {
                    has_callback = true;
                }
            }
        }
        let scc = StronglyConnectedComponent {
            nodes: component.clone(),
            has_delegate_cycle: has_delegate,
            has_callback_cycle: has_callback,
        };
        if has_delegate {
            findings.push(SecurityFinding {
                kind: FindingKind::DelegatecallCycle,
                severity: FindingKind::DelegatecallCycle.default_severity(),
                chain: component.clone(),
                selector: None,
                detail: format!(
                    "delegate/callcode cycle across {} contract(s)",
                    component.len()
                ),
            });
        }
        if has_callback {
            findings.push(SecurityFinding {
                kind: FindingKind::CrossContractCallbackCycle,
                severity: FindingKind::CrossContractCallbackCycle.default_severity(),
                chain: component.clone(),
                selector: None,
                detail: format!(
                    "external callback cycle across {} contract(s)",
                    component.len()
                ),
            });
        }
        sccs.push(scc);
    }
    sccs.sort_by(|a, b| a.nodes.cmp(&b.nodes));

    // --- Transitive DELEGATECALL/CALLCODE -> SELFDESTRUCT reachability -------------------
    let mut delegate_adj: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for edge in &edges {
        if !edge.kind.is_delegate_family() {
            continue;
        }
        let CallTarget::Address(to) = edge.target else {
            continue;
        };
        if node_index.contains_key(&to) {
            delegate_adj.entry(edge.from).or_default().insert(to);
        }
    }
    for node in &nodes {
        if node.has_selfdestruct {
            continue;
        }
        if let Some(chain) =
            shortest_delegate_path_to_selfdestruct(node.address, &delegate_adj, &node_index, &nodes)
        {
            let detail = format!(
                "delegated execution reaches SELFDESTRUCT via {} hop(s)",
                chain.len().saturating_sub(1)
            );
            findings.push(SecurityFinding {
                kind: FindingKind::TransitiveDelegatecallSelfdestruct,
                severity: FindingKind::TransitiveDelegatecallSelfdestruct.default_severity(),
                chain,
                selector: None,
                detail,
            });
        }
    }

    // --- Missing-selector interface mismatch --------------------------------------------
    for edge in &edges {
        let CallTarget::Address(to) = edge.target else {
            continue;
        };
        if is_precompile_address(&to) {
            continue;
        }
        let Some(target_node) = node_index.get(&to) else {
            continue;
        };
        let Some(to_selector) = edge.to_selector else {
            continue;
        };
        if target_node.has_fallback
            || target_node.is_proxy
            || target_node.implemented_selectors.contains(&to_selector)
        {
            continue;
        }
        let detail = format!(
            "caller {} invokes unimplemented selector {} on {} without fallback",
            address_hex(&edge.from),
            selector_hex(&to_selector),
            address_hex(&to)
        );
        findings.push(SecurityFinding {
            kind: FindingKind::MissingTargetSelector,
            severity: FindingKind::MissingTargetSelector.default_severity(),
            chain: vec![edge.from, to],
            selector: Some(to_selector),
            detail,
        });
    }

    // --- Unrestricted calldata-controlled DELEGATECALL ----------------------------------
    for node in &nodes {
        for edge in &edges {
            if edge.from != node.address || !edge.kind.is_delegate_family() {
                continue;
            }
            if edge.owner_guarded {
                continue;
            }
            if matches!(edge.target, CallTarget::Dynamic(DynamicTarget::Calldata)) {
                let detail = format!(
                    "{} DELEGATECALLs a calldata-controlled target without an owner guard",
                    address_hex(&node.address)
                );
                findings.push(SecurityFinding {
                    kind: FindingKind::UnrestrictedExternalDelegateTarget,
                    severity: FindingKind::UnrestrictedExternalDelegateTarget.default_severity(),
                    chain: vec![node.address],
                    selector: edge.to_selector,
                    detail,
                });
            }
        }
    }

    findings.sort();
    findings.dedup();

    EcosystemReport {
        nodes,
        edges,
        sccs,
        findings,
    }
}

fn build_known_adjacency(
    nodes: &[ContractNode],
    edges: &[CallEdge],
    node_index: &BTreeMap<Address, &ContractNode>,
) -> BTreeMap<Address, Vec<Address>> {
    let mut adjacency: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for node in nodes {
        adjacency.entry(node.address).or_default();
    }
    for edge in edges {
        let CallTarget::Address(to) = edge.target else {
            continue;
        };
        if node_index.contains_key(&to) {
            adjacency.entry(edge.from).or_default().insert(to);
        }
    }
    adjacency
        .into_iter()
        .map(|(from, tos)| (from, tos.into_iter().collect()))
        .collect()
}

fn shortest_delegate_path_to_selfdestruct(
    start: Address,
    delegate_adj: &BTreeMap<Address, BTreeSet<Address>>,
    node_index: &BTreeMap<Address, &ContractNode>,
    nodes: &[ContractNode],
) -> Option<Vec<Address>> {
    let selfdestructing: BTreeSet<Address> = nodes
        .iter()
        .filter(|n| n.has_selfdestruct)
        .map(|n| n.address)
        .collect();
    if selfdestructing.is_empty() {
        return None;
    }

    let mut parent: BTreeMap<Address, Address> = BTreeMap::new();
    let mut visited: BTreeSet<Address> = BTreeSet::new();
    let mut queue: VecDeque<Address> = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);

    let mut found: Option<Address> = None;
    let mut steps = 0usize;
    while let Some(current) = queue.pop_front() {
        steps += 1;
        if steps > MAX_REACHABLE_BLOCKS {
            break;
        }
        let Some(neighbors) = delegate_adj.get(&current) else {
            continue;
        };
        for &next in neighbors {
            if !node_index.contains_key(&next) {
                continue;
            }
            if next == start {
                if selfdestructing.contains(&next) {
                    return Some(vec![start, start]);
                }
                continue;
            }
            if !visited.insert(next) {
                continue;
            }
            parent.insert(next, current);
            if selfdestructing.contains(&next) {
                found = Some(next);
                break;
            }
            queue.push_back(next);
        }
        if found.is_some() {
            break;
        }
    }

    let mut end = found?;
    let mut chain = vec![end];
    while let Some(&prev) = parent.get(&end) {
        chain.push(prev);
        if prev == start {
            break;
        }
        end = prev;
    }
    chain.reverse();
    if chain.first() != Some(&start) {
        return None;
    }
    Some(chain)
}

struct Tarjan {
    adjacency: BTreeMap<Address, Vec<Address>>,
    next_index: usize,
    indices: BTreeMap<Address, usize>,
    lowlink: BTreeMap<Address, usize>,
    on_stack: BTreeSet<Address>,
    stack: Vec<Address>,
    sccs: Vec<Vec<Address>>,
}

impl Tarjan {
    fn new(adjacency: BTreeMap<Address, Vec<Address>>) -> Self {
        Self {
            adjacency,
            next_index: 0,
            indices: BTreeMap::new(),
            lowlink: BTreeMap::new(),
            on_stack: BTreeSet::new(),
            stack: Vec::new(),
            sccs: Vec::new(),
        }
    }

    fn strong_connect(&mut self, v: Address) {
        let index = self.next_index;
        self.next_index += 1;
        self.indices.insert(v, index);
        self.lowlink.insert(v, index);
        self.stack.push(v);
        self.on_stack.insert(v);

        let neighbors = self.adjacency.get(&v).cloned().unwrap_or_default();
        for w in neighbors {
            if !self.indices.contains_key(&w) {
                self.strong_connect(w);
                let w_low = *self.lowlink.get(&w).unwrap_or(&index);
                let v_low = *self.lowlink.get(&v).unwrap_or(&index);
                self.lowlink.insert(v, v_low.min(w_low));
            } else if self.on_stack.contains(&w) {
                let w_index = *self.indices.get(&w).unwrap_or(&index);
                let v_low = *self.lowlink.get(&v).unwrap_or(&index);
                self.lowlink.insert(v, v_low.min(w_index));
            }
        }

        let v_index = *self.indices.get(&v).unwrap_or(&index);
        let v_low = *self.lowlink.get(&v).unwrap_or(&index);
        if v_low == v_index {
            let mut component = Vec::new();
            while let Some(w) = self.stack.pop() {
                self.on_stack.remove(&w);
                component.push(w);
                if w == v {
                    break;
                }
            }
            component.sort_unstable();
            self.sccs.push(component);
        }
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler + helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_data(&mut self, data: &[u8]) {
        match data.len() {
            0 => self.op(0x5f),
            1..=32 => {
                self.op(0x5f + data.len() as u8);
                self.raw(data);
            }
            _ => panic!("push immediate too large"),
        }
    }

    fn push_word(&mut self, word: &Slot) {
        self.push_data(word);
    }

    fn push_address(&mut self, address: &Address) {
        self.push_data(address);
    }

    fn push_trimmed_address(&mut self, address: &Address, len: usize) {
        assert!((1..=20).contains(&len));
        self.push_data(&address[20 - len..]);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61); // PUSH2
        let pos = self.code.len();
        self.raw(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        assert!(
            self.labels
                .insert(name.to_string(), self.code.len())
                .is_none(),
            "duplicate label {name}"
        );
        self.op(0x5b); // JUMPDEST
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unresolved label {label}"));
            assert!(target <= usize::from(u16::MAX));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn selector_from_signature(signature: &str) -> [u8; 4] {
    let hash = evm_re::keccak256_hex(signature.as_bytes());
    hex::decode(&hash[2..10])
        .expect("valid selector hex")
        .try_into()
        .expect("4-byte selector")
}

fn test_address(n: u8) -> Address {
    let mut address = [0u8; 20];
    address[0] = 0x10;
    address[19] = n;
    address
}

#[derive(Debug, Clone, Copy)]
enum SelectorPattern {
    Push32Word,
    Shl224,
    MstoreMinus28,
}

fn write_outbound_selector(
    asm: &mut Asm,
    args_offset: u8,
    selector: [u8; 4],
    pattern: SelectorPattern,
) {
    match pattern {
        SelectorPattern::Push32Word => {
            let mut word = [0u8; 32];
            word[..4].copy_from_slice(&selector);
            asm.push_word(&word);
            asm.push_data(&[args_offset]);
            asm.op(0x52); // MSTORE
        }
        SelectorPattern::Shl224 => {
            asm.push_data(&selector);
            asm.push_data(&[0xe0]);
            asm.op(0x1b); // SHL
            asm.push_data(&[args_offset]);
            asm.op(0x52); // MSTORE
        }
        SelectorPattern::MstoreMinus28 => {
            assert!(args_offset >= 28);
            asm.push_data(&selector);
            asm.push_data(&[args_offset - 28]);
            asm.op(0x52); // MSTORE
        }
    }
}

fn emit_call(
    asm: &mut Asm,
    kind: CallKind,
    args_offset: u8,
    args_size: u8,
    outbound_selector: Option<([u8; 4], SelectorPattern)>,
    target: impl FnOnce(&mut Asm),
) {
    if let Some((selector, pattern)) = outbound_selector {
        write_outbound_selector(asm, args_offset, selector, pattern);
    }
    asm.push_data(&[0x00]); // retSize
    asm.push_data(&[0x00]); // retOffset
    asm.push_data(&[args_size]);
    asm.push_data(&[args_offset]);
    if matches!(kind, CallKind::Call | CallKind::CallCode) {
        asm.push_data(&[0x00]); // value
    }
    target(asm);
    asm.push_data(&[0xff, 0xff]); // gas
    asm.op(kind.opcode());
    asm.op(0x50); // POP success flag
}

fn emit_dispatcher(asm: &mut Asm, selectors: &[[u8; 4]], has_fallback: bool) {
    asm.op(0x36); // CALLDATASIZE
    asm.push_data(&[0x04]);
    asm.op(0x10); // LT
    if has_fallback {
        asm.push_label("fallback");
    } else {
        asm.push_label("revert");
    }
    asm.op(0x57); // JUMPI

    asm.op(0x5f); // PUSH0
    asm.op(0x35); // CALLDATALOAD
    asm.push_data(&[0xe0]);
    asm.op(0x1c); // SHR

    for (index, selector) in selectors.iter().enumerate() {
        asm.op(0x80); // DUP1
        asm.push_data(selector);
        asm.op(0x14); // EQ
        asm.push_label(&format!("sel_{index}"));
        asm.op(0x57); // JUMPI
    }

    if has_fallback {
        asm.push_label("fallback");
    } else {
        asm.push_label("revert");
    }
    asm.op(0x56); // JUMP
}

fn emit_revert_tail(asm: &mut Asm) {
    asm.label("revert");
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd); // REVERT
}

fn simple_dispatch_contract(
    bodies: &[([u8; 4], Vec<u8>)],
    fallback_body: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors: Vec<[u8; 4]> = bodies.iter().map(|(sel, _)| *sel).collect();
    emit_dispatcher(&mut asm, &selectors, fallback_body.is_some());
    for (index, (_, body)) in bodies.iter().enumerate() {
        asm.label(&format!("sel_{index}"));
        asm.raw(body);
    }
    emit_revert_tail(&mut asm);
    if let Some(body) = fallback_body {
        asm.label("fallback");
        asm.raw(&body);
    }
    asm.finish()
}

fn contract_with_dispatcher(
    label: &str,
    address: Address,
    bodies: &[([u8; 4], Vec<u8>)],
    fallback_body: Option<Vec<u8>>,
) -> EcosystemContract {
    EcosystemContract::new(
        label,
        address,
        simple_dispatch_contract(bodies, fallback_body),
    )
}

fn body_emit(f: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    f(&mut asm);
    asm.op(0x00); // STOP
    asm.finish()
}

fn single_call_body(
    kind: CallKind,
    target_addr: Address,
    args_offset: u8,
    selector: [u8; 4],
    pattern: SelectorPattern,
) -> Vec<u8> {
    body_emit(|asm| {
        emit_call(
            asm,
            kind,
            args_offset,
            0x24,
            Some((selector, pattern)),
            |asm| asm.push_address(&target_addr),
        );
    })
}

fn make_selector_node(
    label: &str,
    address: Address,
    selectors: &[[u8; 4]],
    has_fallback: bool,
) -> EcosystemContract {
    let bodies: Vec<([u8; 4], Vec<u8>)> = selectors
        .iter()
        .map(|&selector| (selector, body_emit(|_| {})))
        .collect();
    let fallback = has_fallback.then(|| body_emit(|_| {}));
    contract_with_dispatcher(label, address, &bodies, fallback)
}

fn minimal_selfdestruct_contract(label: &str, address: Address) -> EcosystemContract {
    let mut asm = Asm::new();
    asm.push_data(&[0x00]);
    asm.op(0xff); // SELFDESTRUCT
    EcosystemContract::new(label, address, asm.finish())
}

fn delegatecall_only_contract(
    label: &str,
    address: Address,
    target_address: Address,
) -> EcosystemContract {
    call_only_contract(label, address, CallKind::DelegateCall, target_address)
}

fn call_only_contract(
    label: &str,
    address: Address,
    kind: CallKind,
    target_address: Address,
) -> EcosystemContract {
    let mut asm = Asm::new();
    emit_call(&mut asm, kind, 0x80, 0x00, None, |asm| {
        asm.push_address(&target_address)
    });
    asm.op(0x00);
    EcosystemContract::new(label, address, asm.finish())
}

fn multi_delegate_contract(
    label: &str,
    address: Address,
    targets: &[Address],
) -> EcosystemContract {
    let mut asm = Asm::new();
    for target in targets {
        emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x00, None, |asm| {
            asm.push_address(target)
        });
    }
    asm.op(0x00);
    EcosystemContract::new(label, address, asm.finish())
}

fn emit_dynamic_delegate(asm: &mut Asm) {
    emit_call(asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_data(&[0x04]);
        asm.op(0x35); // CALLDATALOAD(4) -> arbitrary target
    });
}

// ---------------------------------------------------------------------------
// Offline tests (22+)
// ---------------------------------------------------------------------------

#[test]
fn extracts_push20_call_edge_and_shl_selector() {
    let a = test_address(1);
    let b = test_address(2);
    let selector = selector_from_signature("transfer(address,uint256)");
    let body = single_call_body(CallKind::Call, b, 0x80, selector, SelectorPattern::Shl224);
    let contract = contract_with_dispatcher("Caller", a, &[([1, 2, 3, 4], body)], None);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    let edge = &node.outbound[0];
    assert_eq!(edge.from, a);
    assert_eq!(edge.kind, CallKind::Call);
    assert_eq!(edge.target, CallTarget::Address(b));
    assert_eq!(edge.to_selector, Some(selector));
    assert_eq!(edge.from_selector, Some([1, 2, 3, 4]));
}

#[test]
fn extracts_staticcall_and_callcode_edges() {
    let a = test_address(3);
    let oracle = test_address(4);
    let library = test_address(5);
    let latest = selector_from_signature("latestRoundData()");
    let execute = selector_from_signature("execute(bytes)");
    let body = body_emit(|asm| {
        emit_call(
            asm,
            CallKind::StaticCall,
            0x80,
            0x04,
            Some((latest, SelectorPattern::Shl224)),
            |asm| asm.push_address(&oracle),
        );
        emit_call(
            asm,
            CallKind::CallCode,
            0xa0,
            0x04,
            Some((execute, SelectorPattern::Shl224)),
            |asm| asm.push_address(&library),
        );
    });
    let contract = contract_with_dispatcher("MixedCalls", a, &[([9, 9, 9, 9], body)], None);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 2);
    assert!(node.outbound.iter().any(|e| {
        e.kind == CallKind::StaticCall
            && e.target == CallTarget::Address(oracle)
            && e.to_selector == Some(latest)
    }));
    assert!(node.outbound.iter().any(|e| {
        e.kind == CallKind::CallCode
            && e.target == CallTarget::Address(library)
            && e.to_selector == Some(execute)
    }));
}

#[test]
fn extracts_delegatecall_edge_and_push32_word_selector() {
    let a = test_address(6);
    let impl_addr = test_address(7);
    let upgrade = selector_from_signature("upgradeTo(address)");
    let body = single_call_body(
        CallKind::DelegateCall,
        impl_addr,
        0x60,
        upgrade,
        SelectorPattern::Push32Word,
    );
    let contract = contract_with_dispatcher("Proxy", a, &[([0xaa, 0xbb, 0xcc, 0xdd], body)], None);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    let edge = &node.outbound[0];
    assert_eq!(edge.kind, CallKind::DelegateCall);
    assert_eq!(edge.target, CallTarget::Address(impl_addr));
    assert_eq!(edge.to_selector, Some(upgrade));
    assert_eq!(edge.from_selector, Some([0xaa, 0xbb, 0xcc, 0xdd]));
}

#[test]
fn extracts_selector_from_mstore_offset_minus_28() {
    let a = test_address(8);
    let b = test_address(9);
    let balance_of = selector_from_signature("balanceOf(address)");
    let body = single_call_body(
        CallKind::StaticCall,
        b,
        0x80,
        balance_of,
        SelectorPattern::MstoreMinus28,
    );
    let contract = contract_with_dispatcher("BalanceReader", a, &[([1, 1, 1, 1], body)], None);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    assert_eq!(node.outbound[0].to_selector, Some(balance_of));
}

#[test]
fn resolves_storage_override_eip1967_implementation_slot() {
    let proxy_addr = test_address(10);
    let impl_addr = test_address(11);
    let slot = parse_hex_32(EIP1967_IMPL_SLOT_HEX);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_word(&slot);
        asm.op(0x54); // SLOAD
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("Proxy", proxy_addr, asm.finish())
        .with_storage_address(slot, impl_addr);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    assert_eq!(node.outbound[0].kind, CallKind::DelegateCall);
    assert_eq!(node.outbound[0].target, CallTarget::Address(impl_addr));
}

#[test]
fn resolves_storage_override_eip1967_beacon_slot() {
    let proxy_addr = test_address(12);
    let beacon_addr = test_address(13);
    let slot = parse_hex_32(EIP1967_BEACON_SLOT_HEX);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::StaticCall, 0x80, 0x04, None, |asm| {
        asm.push_word(&slot);
        asm.op(0x54); // SLOAD
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("BeaconProxy", proxy_addr, asm.finish())
        .with_storage_address(slot, beacon_addr);
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    assert_eq!(node.outbound[0].target, CallTarget::Address(beacon_addr));
    assert_eq!(node.outbound[0].kind, CallKind::StaticCall);
}

#[test]
fn unresolved_storage_sload_yields_dynamic_storage_target() {
    let proxy_addr = test_address(14);
    let slot = parse_hex_32(EIP1967_IMPL_SLOT_HEX);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_word(&slot);
        asm.op(0x54);
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("OfflineProxy", proxy_addr, asm.finish());
    let node = analyze_contract(&contract);
    assert_eq!(
        node.outbound[0].target,
        CallTarget::Dynamic(DynamicTarget::Storage(slot))
    );
}

#[test]
fn resolves_leading_zero_push15_permit2_address() {
    // Canonical Permit2-style address with five leading zero bytes (PUSH15).
    let permit2 = parse_hex_address("000000000022d473030f116ddee9f6b43ac78ba3");
    assert!(permit2[..5].iter().all(|&b| b == 0));
    let a = test_address(15);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::Call, 0x80, 0x24, None, |asm| {
        asm.push_trimmed_address(&permit2, 15)
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("PermitCaller", a, asm.finish());
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    assert_eq!(node.outbound[0].target, CallTarget::Address(permit2));
}

#[test]
fn resolves_leading_zero_push16_entrypoint_address() {
    // Canonical EntryPoint-style address with four leading zero bytes (PUSH16).
    let entrypoint = parse_hex_address("0000000071727de22e5e9d8baf0edac6f37da032");
    assert!(entrypoint[..4].iter().all(|&b| b == 0));
    let a = test_address(16);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::Call, 0x80, 0x24, None, |asm| {
        asm.push_trimmed_address(&entrypoint, 16)
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("EntryPointCaller", a, asm.finish());
    let node = analyze_contract(&contract);
    assert_eq!(node.outbound.len(), 1);
    assert_eq!(node.outbound[0].target, CallTarget::Address(entrypoint));
}

#[test]
fn ignores_unreachable_data_section_after_stop() {
    let a = test_address(17);
    let spoof = test_address(18);
    let mut code = vec![0x00]; // STOP at entry
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_address(&spoof)
    });
    asm.op(0x00);
    code.extend_from_slice(&asm.finish());
    let contract = EcosystemContract::new("DataSection", a, code);
    let node = analyze_contract(&contract);
    assert!(node.outbound.is_empty());
}

#[test]
fn ignores_valid_cbor_metadata_tail_anti_spoof() {
    let a = test_address(19);
    let spoof = test_address(20);
    // Executable prefix: STOP only.
    let mut raw = vec![0x00];
    // Build CBOR map {"bzzr0": <bytes containing a fake PUSH20 address + CALL>}
    let mut fake = vec![0x73];
    fake.extend_from_slice(&spoof);
    fake.push(0xf1);
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x65); // text(5)
    cbor.extend_from_slice(b"bzzr0");
    assert!(fake.len() <= 23);
    cbor.push(0x40 + fake.len() as u8); // byte string short form
    cbor.extend_from_slice(&fake);
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&(cbor.len() as u16).to_be_bytes());

    let contract = EcosystemContract::new("MetadataSpoof", a, raw);
    let node = analyze_contract(&contract);
    assert!(node.outbound.is_empty());
    assert_eq!(node.exec_len, 1);
    let insns = evm_re::disasm::disassemble(&contract.bytecode[..node.exec_len]);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].opcode.byte, 0x00);
}

#[test]
fn realistic_six_contract_defi_ecosystem() {
    let router_addr = test_address(21);
    let proxy_addr = test_address(22);
    let vault_addr = test_address(23);
    let token_addr = test_address(24);
    let oracle_addr = test_address(25);
    let governance_addr = test_address(26);

    let execute = selector_from_signature("execute()");
    let swap = selector_from_signature("swap(address,uint256)");
    let transfer = selector_from_signature("transfer(address,uint256)");
    let latest = selector_from_signature("latestRoundData()");
    let propose = selector_from_signature("propose(bytes)");

    let router_body = single_call_body(
        CallKind::Call,
        proxy_addr,
        0x80,
        swap,
        SelectorPattern::Shl224,
    );
    let router = contract_with_dispatcher("Router", router_addr, &[(execute, router_body)], None);

    let impl_slot = parse_hex_32(EIP1967_IMPL_SLOT_HEX);
    let mut proxy_asm = Asm::new();
    emit_call(
        &mut proxy_asm,
        CallKind::DelegateCall,
        0x80,
        0x24,
        None,
        |asm| {
            asm.push_word(&impl_slot);
            asm.op(0x54);
        },
    );
    proxy_asm.op(0x00);
    let proxy_fallback = proxy_asm.finish();
    let proxy = contract_with_dispatcher("Proxy", proxy_addr, &[], Some(proxy_fallback))
        .with_storage_address(impl_slot, vault_addr);

    let vault_body = body_emit(|asm| {
        emit_call(
            asm,
            CallKind::Call,
            0x80,
            0x24,
            Some((transfer, SelectorPattern::Shl224)),
            |asm| asm.push_address(&token_addr),
        );
        emit_call(
            asm,
            CallKind::StaticCall,
            0xa0,
            0x04,
            Some((latest, SelectorPattern::MstoreMinus28)),
            |asm| asm.push_address(&oracle_addr),
        );
        emit_call(
            asm,
            CallKind::Call,
            0xc0,
            0x24,
            Some((propose, SelectorPattern::Push32Word)),
            |asm| asm.push_address(&governance_addr),
        );
    });
    let vault = contract_with_dispatcher("Vault", vault_addr, &[(swap, vault_body)], None);

    let token = make_selector_node("Token", token_addr, &[transfer], false);
    let oracle = make_selector_node("Oracle", oracle_addr, &[latest], false);
    let governance = make_selector_node("Governance", governance_addr, &[propose], false);

    let bundle = EcosystemBundle::new(vec![router, proxy, vault, token, oracle, governance]);
    let report = bundle.analyze();
    assert_eq!(report.nodes.len(), 6);
    assert!(report.node(&vault_addr).is_some());
    assert_eq!(report.label_of(&proxy_addr), Some("Proxy"));

    // Edges: Router -> Proxy (CALL swap), Proxy -> Vault (DELEGATECALL impl),
    // Vault -> Token (CALL transfer), Vault -> Oracle (STATICCALL latest),
    // Vault -> Governance (CALL propose).
    assert_eq!(report.edges.len(), 5);
    assert!(report.edges.iter().any(|e| {
        e.from == router_addr
            && e.kind == CallKind::Call
            && e.target == CallTarget::Address(proxy_addr)
            && e.to_selector == Some(swap)
            && e.from_selector == Some(execute)
    }));
    assert!(report.edges.iter().any(|e| {
        e.from == proxy_addr
            && e.kind == CallKind::DelegateCall
            && e.target == CallTarget::Address(vault_addr)
    }));
    assert!(report.edges.iter().any(|e| {
        e.from == vault_addr
            && e.kind == CallKind::Call
            && e.target == CallTarget::Address(token_addr)
            && e.to_selector == Some(transfer)
    }));
    assert!(report.edges.iter().any(|e| {
        e.from == vault_addr
            && e.kind == CallKind::StaticCall
            && e.target == CallTarget::Address(oracle_addr)
            && e.to_selector == Some(latest)
    }));
    assert!(report.edges.iter().any(|e| {
        e.from == vault_addr
            && e.kind == CallKind::Call
            && e.target == CallTarget::Address(governance_addr)
            && e.to_selector == Some(propose)
    }));

    // Proxy has a fallback handler, so its missing selector is not flagged.
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(report.sccs.is_empty());
}

#[test]
fn parity_style_three_hop_delegatecall_selfdestruct() {
    let a = test_address(31);
    let b = test_address(32);
    let c = test_address(33);
    let contract_a = delegatecall_only_contract("Entry", a, b);
    let contract_b = delegatecall_only_contract("Library", b, c);
    let contract_c = minimal_selfdestruct_contract("KillTarget", c);
    let report = EcosystemBundle::new(vec![contract_a, contract_b, contract_c]).analyze();

    let findings = report.findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct);
    assert_eq!(findings.len(), 2);
    let entry_finding = findings
        .iter()
        .find(|f| f.chain.first() == Some(&a))
        .expect("entry contract should be flagged");
    assert_eq!(entry_finding.severity, Severity::Critical);
    assert_eq!(entry_finding.chain, vec![a, b, c]);
    let lib_finding = findings
        .iter()
        .find(|f| f.chain.first() == Some(&b))
        .expect("intermediate library should be flagged");
    assert_eq!(lib_finding.chain, vec![b, c]);
    assert!(
        report
            .findings_of_kind(FindingKind::DelegatecallCycle)
            .is_empty()
    );
}

#[test]
fn direct_delegatecall_selfdestruct_chain_is_exposed() {
    let a = test_address(34);
    let b = test_address(35);
    let report = EcosystemBundle::new(vec![
        delegatecall_only_contract("Caller", a, b),
        minimal_selfdestruct_contract("Killer", b),
    ])
    .analyze();
    let findings = report.findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].chain, vec![a, b]);
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[test]
fn circular_proxy_delegatecall_cycle_detected() {
    let proxy_addr = test_address(36);
    let impl_addr = test_address(37);
    let proxy = delegatecall_only_contract("Proxy", proxy_addr, impl_addr);
    let implementation = delegatecall_only_contract("Implementation", impl_addr, proxy_addr);
    let report = EcosystemBundle::new(vec![proxy, implementation]).analyze();

    assert_eq!(report.sccs.len(), 1);
    assert_eq!(report.sccs[0].nodes, vec![proxy_addr, impl_addr]);
    assert!(report.sccs[0].has_delegate_cycle);
    assert!(!report.sccs[0].has_callback_cycle);

    let findings = report.findings_of_kind(FindingKind::DelegatecallCycle);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].chain, vec![proxy_addr, impl_addr]);
    assert!(
        report
            .findings_of_kind(FindingKind::CrossContractCallbackCycle)
            .is_empty()
    );
}

#[test]
fn delegatecall_self_loop_detected() {
    let a = test_address(38);
    let report = EcosystemBundle::new(vec![delegatecall_only_contract("SelfLoop", a, a)]).analyze();
    assert_eq!(report.sccs.len(), 1);
    assert_eq!(report.sccs[0].nodes, vec![a]);
    assert!(report.sccs[0].has_delegate_cycle);
    let findings = report.findings_of_kind(FindingKind::DelegatecallCycle);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].chain, vec![a]);
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[test]
fn pool_hook_callback_cycle_detected() {
    let pool_addr = test_address(39);
    let hook_addr = test_address(40);
    let swap = selector_from_signature("swap()");
    let on_swap = selector_from_signature("onSwap()");

    let pool_body = single_call_body(
        CallKind::Call,
        hook_addr,
        0x80,
        on_swap,
        SelectorPattern::Shl224,
    );
    let hook_body = single_call_body(
        CallKind::Call,
        pool_addr,
        0x80,
        swap,
        SelectorPattern::Shl224,
    );
    let pool = contract_with_dispatcher("Pool", pool_addr, &[(swap, pool_body)], None);
    let hook = contract_with_dispatcher("Hook", hook_addr, &[(on_swap, hook_body)], None);
    let report = EcosystemBundle::new(vec![pool, hook]).analyze();

    assert_eq!(report.sccs.len(), 1);
    assert_eq!(report.sccs[0].nodes, vec![pool_addr, hook_addr]);
    assert!(report.sccs[0].has_callback_cycle);
    assert!(!report.sccs[0].has_delegate_cycle);
    let findings = report.findings_of_kind(FindingKind::CrossContractCallbackCycle);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].chain, vec![pool_addr, hook_addr]);
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty()
    );
}

#[test]
fn missing_target_selector_flagged_high() {
    let a = test_address(41);
    let b = test_address(42);
    let expected = selector_from_signature("deposit()");
    let missing = selector_from_signature("withdraw(uint256)");
    let caller = contract_with_dispatcher(
        "Caller",
        a,
        &[(
            [1, 0, 0, 0],
            single_call_body(CallKind::Call, b, 0x80, missing, SelectorPattern::Shl224),
        )],
        None,
    );
    let target = make_selector_node("Target", b, &[expected], false);
    let report = EcosystemBundle::new(vec![caller, target]).analyze();

    let findings = report.findings_of_kind(FindingKind::MissingTargetSelector);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].chain, vec![a, b]);
    assert_eq!(findings[0].selector, Some(missing));
}

#[test]
fn fallback_suppresses_missing_target_selector() {
    let a = test_address(43);
    let b = test_address(44);
    let missing = selector_from_signature("withdraw(uint256)");
    let caller = contract_with_dispatcher(
        "Caller",
        a,
        &[(
            [1, 0, 0, 0],
            single_call_body(CallKind::Call, b, 0x80, missing, SelectorPattern::Shl224),
        )],
        None,
    );
    let target = make_selector_node("FallbackTarget", b, &[], true);
    let report = EcosystemBundle::new(vec![caller, target]).analyze();
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty()
    );
}

#[test]
fn unknown_external_target_not_flagged_missing_selector() {
    let a = test_address(45);
    let external = test_address(46);
    let missing = selector_from_signature("withdraw(uint256)");
    let caller = contract_with_dispatcher(
        "Caller",
        a,
        &[(
            [1, 0, 0, 0],
            single_call_body(
                CallKind::Call,
                external,
                0x80,
                missing,
                SelectorPattern::Shl224,
            ),
        )],
        None,
    );
    let report = EcosystemBundle::new(vec![caller]).analyze();
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(report.edges.len(), 1);
    assert!(report.findings.is_empty());
}

#[test]
fn unrestricted_calldata_delegatecall_flagged_critical() {
    let a = test_address(47);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_data(&[0x04]);
        asm.op(0x35); // CALLDATALOAD(4) -> arbitrary target
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("UnrestrictedProxy", a, asm.finish());
    let report = EcosystemBundle::new(vec![contract]).analyze();

    assert_eq!(report.edges.len(), 1);
    assert_eq!(
        report.edges[0].target,
        CallTarget::Dynamic(DynamicTarget::Calldata)
    );
    let findings = report.findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].chain, vec![a]);
}

#[test]
fn caller_owner_guard_suppresses_unrestricted_delegatecall() {
    let a = test_address(48);
    let owner = test_address(49);
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_address(&owner);
    asm.op(0x14); // EQ
    asm.push_label("guard_ok");
    asm.op(0x57); // JUMPI
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd); // REVERT
    asm.label("guard_ok");
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_data(&[0x04]);
        asm.op(0x35);
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("OwnerGated", a, asm.finish());
    let node = analyze_contract(&contract);
    assert!(node.has_owner_guard);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 1);
    assert!(
        report
            .findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget)
            .is_empty()
    );
}

#[test]
fn attributed_from_selector_and_multiple_functions() {
    let a = test_address(50);
    let b = test_address(51);
    let sel_a = selector_from_signature("alpha()");
    let sel_b = selector_from_signature("beta()");
    let out_a = selector_from_signature("one()");
    let out_b = selector_from_signature("two()");
    let body_a = single_call_body(CallKind::Call, b, 0x80, out_a, SelectorPattern::Shl224);
    let body_b = single_call_body(CallKind::Call, b, 0x80, out_b, SelectorPattern::Shl224);
    let caller = contract_with_dispatcher("Multi", a, &[(sel_a, body_a), (sel_b, body_b)], None);
    let node = analyze_contract(&caller);
    assert_eq!(node.outbound.len(), 2);
    assert!(
        node.outbound
            .iter()
            .any(|e| e.from_selector == Some(sel_a) && e.to_selector == Some(out_a))
    );
    assert!(
        node.outbound
            .iter()
            .any(|e| e.from_selector == Some(sel_b) && e.to_selector == Some(out_b))
    );
}

#[test]
fn dot_escapes_quotes_backslashes_newlines_and_control_chars() {
    let a = test_address(52);
    let weird_label = "Evil \"Quote\" \\ Backslash\nLine\rTab\tEnd\u{0001}";
    let mut asm = Asm::new();
    asm.op(0x00);
    let contract = EcosystemContract::new(weird_label, a, asm.finish());
    let report = EcosystemBundle::new(vec![contract]).analyze();
    let dot = report.to_dot();

    assert!(dot.contains("Evil \\\"Quote\\\""));
    assert!(dot.contains("\\\\ Backslash"));
    assert!(dot.contains("\\nLine\\rTab\\tEnd\\x01"));
    assert!(!dot.contains('\u{0001}'));
    assert!(!dot.contains("\"Evil \"")); // raw unescaped quote sequence must not occur
    assert!(dot.starts_with("digraph ecosystem {"));
    assert!(dot.ends_with("}\n"));
}

#[test]
fn shuffled_input_produces_identical_dot_and_json() {
    let a = test_address(53);
    let b = test_address(54);
    let c = test_address(55);
    let s1 = selector_from_signature("a()");
    let s2 = selector_from_signature("b()");
    let s3 = selector_from_signature("c()");
    let ca = contract_with_dispatcher(
        "A",
        a,
        &[(
            [1, 1, 1, 1],
            single_call_body(CallKind::Call, b, 0x80, s2, SelectorPattern::Shl224),
        )],
        None,
    );
    let cb = contract_with_dispatcher(
        "B",
        b,
        &[(
            [2, 2, 2, 2],
            single_call_body(
                CallKind::StaticCall,
                c,
                0x80,
                s3,
                SelectorPattern::MstoreMinus28,
            ),
        )],
        None,
    );
    let cc = make_selector_node("C", c, &[s2, s3, s1], false);

    let report1 = EcosystemBundle::new(vec![ca.clone(), cb.clone(), cc.clone()]).analyze();
    let report2 = EcosystemBundle::new(vec![cc.clone(), ca.clone(), cb.clone()]).analyze();
    let report3 = EcosystemBundle::new(vec![cb, cc, ca]).analyze();
    assert_eq!(report1.to_dot(), report2.to_dot());
    assert_eq!(report1.to_dot(), report3.to_dot());
    assert_eq!(report1.to_json(), report2.to_json());
    assert_eq!(report1.to_json(), report3.to_json());
    assert_eq!(report1.edges, report2.edges);
    assert_eq!(report1.findings, report2.findings);
}

#[test]
fn json_export_is_valid_and_contains_expected_fields() {
    let a = test_address(56);
    let b = test_address(57);
    let sel = selector_from_signature("ping()");
    let caller = contract_with_dispatcher(
        "Caller",
        a,
        &[(
            [7, 7, 7, 7],
            single_call_body(CallKind::Call, b, 0x80, sel, SelectorPattern::Shl224),
        )],
        None,
    );
    let target = make_selector_node("Target", b, &[sel], false);
    let report = EcosystemBundle::new(vec![caller, target]).analyze();
    let json = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["edges"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["edges"][0]["kind"], "call");
    assert_eq!(parsed["edges"][0]["target"]["type"], "address");
    assert_eq!(parsed["edges"][0]["to_selector"], selector_hex(&sel));
    assert!(parsed["findings"].as_array().unwrap().is_empty());
    assert!(json.contains("Caller"));
}

#[test]
fn dynamic_targets_serialize_to_json_and_dot() {
    let a = test_address(58);
    let slot = parse_hex_32(EIP1967_IMPL_SLOT_HEX);
    let mut asm = Asm::new();
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_data(&[0x04]);
        asm.op(0x35); // calldata target
    });
    emit_call(&mut asm, CallKind::DelegateCall, 0x80, 0x24, None, |asm| {
        asm.push_word(&slot);
        asm.op(0x54); // unresolved storage target
    });
    asm.op(0x00);
    let contract = EcosystemContract::new("DynamicCalls", a, asm.finish());
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 2);
    let json = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let edges = parsed["edges"].as_array().unwrap();
    assert!(edges.iter().any(|e| e["target"]["type"] == "calldata"));
    assert!(
        edges.iter().any(|e| {
            e["target"]["type"] == "storage" && e["target"]["slot"] == slot_hex(&slot)
        })
    );
    let dot = report.to_dot();
    assert!(dot.contains("dynamic:calldata"));
    assert!(dot.contains(&format!("dynamic:storage:{}", slot_hex(&slot))));
}

#[test]
fn multiple_disjoint_sccs_are_deterministic() {
    let a1 = test_address(59);
    let a2 = test_address(60);
    let b1 = test_address(61);
    let b2 = test_address(62);
    let c1 = delegatecall_only_contract("CycleA1", a1, a2);
    let c2 = delegatecall_only_contract("CycleA2", a2, a1);
    let c3 = delegatecall_only_contract("CycleB1", b1, b2);
    let c4 = delegatecall_only_contract("CycleB2", b2, b1);
    let report = EcosystemBundle::new(vec![c4, c2, c3, c1]).analyze();
    assert_eq!(report.sccs.len(), 2);
    assert_eq!(report.sccs[0].nodes, vec![a1, a2]);
    assert_eq!(report.sccs[1].nodes, vec![b1, b2]);
    assert_eq!(
        report
            .findings_of_kind(FindingKind::DelegatecallCycle)
            .len(),
        2
    );
}

#[test]
fn thirty_contract_24kib_stress_under_one_second() {
    let selector = selector_from_signature("ping()");
    let mut contracts = Vec::new();
    let mut total_bytes = 0usize;
    for i in 0..30u8 {
        let address = test_address(100 + i);
        let next = test_address(100 + ((i + 1) % 30));
        let mut asm = Asm::new();
        emit_call(
            &mut asm,
            if i % 3 == 0 {
                CallKind::DelegateCall
            } else {
                CallKind::Call
            },
            0x80,
            0x24,
            Some((selector, SelectorPattern::Shl224)),
            |asm| asm.push_address(&next),
        );
        // Reachable padding to bring each contract near 820 bytes (30 * ~820 > 24 KiB).
        for _ in 0..390 {
            asm.op(0x5f); // PUSH0
            asm.op(0x50); // POP
        }
        asm.op(0x00);
        let bytecode = asm.finish();
        total_bytes += bytecode.len();
        contracts.push(EcosystemContract::new(
            format!("Stress{i}"),
            address,
            bytecode,
        ));
    }
    assert!(total_bytes >= 24 * 1024, "total bytes was {total_bytes}");
    let bundle = EcosystemBundle::new(contracts);
    let start = Instant::now();
    let report = bundle.analyze();
    let elapsed = start.elapsed();
    assert_eq!(report.nodes.len(), 30);
    assert_eq!(report.edges.len(), 30);
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
}

#[test]
fn mixed_delegate_and_callback_cycle_flags_both() {
    let a = test_address(63);
    let b = test_address(64);
    let sel_a = selector_from_signature("a()");
    let sel_b = selector_from_signature("b()");
    // A --DELEGATECALL--> B and B --CALL--> A.
    let ca = contract_with_dispatcher(
        "A",
        a,
        &[(
            sel_a,
            single_call_body(
                CallKind::DelegateCall,
                b,
                0x80,
                sel_b,
                SelectorPattern::Shl224,
            ),
        )],
        None,
    );
    let cb = contract_with_dispatcher(
        "B",
        b,
        &[(
            sel_b,
            single_call_body(CallKind::Call, a, 0x80, sel_a, SelectorPattern::Shl224),
        )],
        None,
    );
    let report = EcosystemBundle::new(vec![ca, cb]).analyze();
    assert_eq!(report.sccs.len(), 1);
    assert!(report.sccs[0].has_delegate_cycle);
    assert!(report.sccs[0].has_callback_cycle);
    assert_eq!(
        report
            .findings_of_kind(FindingKind::DelegatecallCycle)
            .len(),
        1
    );
    assert_eq!(
        report
            .findings_of_kind(FindingKind::CrossContractCallbackCycle)
            .len(),
        1
    );
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty()
    );
}

#[test]
fn indirect_delegate_cycle_with_three_contracts_is_flagged() {
    let a = test_address(65);
    let b = test_address(66);
    let c = test_address(67);
    let ca = delegatecall_only_contract("A", a, b);
    let cb = delegatecall_only_contract("B", b, c);
    let cc = delegatecall_only_contract("C", c, a);
    let report = EcosystemBundle::new(vec![ca, cb, cc]).analyze();
    assert_eq!(report.sccs.len(), 1);
    assert_eq!(report.sccs[0].nodes, vec![a, b, c]);
    let findings = report.findings_of_kind(FindingKind::DelegatecallCycle);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].chain, vec![a, b, c]);
}

#[test]
fn call_arity_and_args_size_gate_outbound_selector_extraction() {
    let a = test_address(70);
    let b = test_address(71);
    let c = test_address(72);
    let implemented = selector_from_signature("implemented()");
    let missing = selector_from_signature("missing()");

    let body = body_emit(|asm| {
        // CALL with argsSize == 0: stale scratch memory must not be read as a selector.
        write_outbound_selector(asm, 0x80, missing, SelectorPattern::Shl224);
        emit_call(asm, CallKind::Call, 0x80, 0x00, None, |asm| {
            asm.push_address(&b)
        });
        // STATICCALL with argsSize < 4: still too short to carry a selector.
        write_outbound_selector(asm, 0x80, missing, SelectorPattern::Shl224);
        emit_call(asm, CallKind::StaticCall, 0x80, 0x03, None, |asm| {
            asm.push_address(&c)
        });
        // Positive control: 4-byte argsSize at a distinct argsOffset is extracted exactly.
        emit_call(
            asm,
            CallKind::Call,
            0xa0,
            0x04,
            Some((implemented, SelectorPattern::Shl224)),
            |asm| asm.push_address(&b),
        );
    });
    let caller = contract_with_dispatcher("Caller", a, &[([1, 2, 3, 4], body)], None);
    let target_b = make_selector_node("TargetB", b, &[implemented], false);
    let target_c = make_selector_node("TargetC", c, &[selector_from_signature("other()")], false);

    let node = analyze_contract(&caller);
    assert!(node.outbound.iter().any(|e| {
        e.kind == CallKind::Call && e.target == CallTarget::Address(b) && e.to_selector.is_none()
    }));
    assert!(node.outbound.iter().any(|e| {
        e.kind == CallKind::StaticCall
            && e.target == CallTarget::Address(c)
            && e.to_selector.is_none()
    }));
    assert!(node.outbound.iter().any(|e| {
        e.kind == CallKind::Call
            && e.target == CallTarget::Address(b)
            && e.to_selector == Some(implemented)
    }));

    let report = EcosystemBundle::new(vec![caller, target_b, target_c]).analyze();
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty(),
        "stale memory below argsSize 4 produced a phantom selector: {:?}",
        report.findings
    );
}

#[test]
fn regular_call_and_staticcall_to_selfdestruct_are_not_delegate_fp() {
    let a = test_address(73);
    let b = test_address(74);
    let c = test_address(75);
    let killer = minimal_selfdestruct_contract("Killer", b);
    let caller = call_only_contract("Caller", a, CallKind::Call, b);
    let static_caller = call_only_contract("StaticCaller", c, CallKind::StaticCall, b);
    let report = EcosystemBundle::new(vec![caller, static_caller, killer]).analyze();

    assert!(report.edges.iter().any(|e| {
        e.from == a && e.kind == CallKind::Call && e.target == CallTarget::Address(b)
    }));
    assert!(report.edges.iter().any(|e| {
        e.from == c && e.kind == CallKind::StaticCall && e.target == CallTarget::Address(b)
    }));
    assert!(report.node(&b).unwrap().has_selfdestruct);
    assert!(
        report
            .findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct)
            .is_empty(),
        "regular CALL/STATICCALL to a selfdestructing contract must not be transitive delegate FPs"
    );
}

#[test]
fn callcode_delegate_family_chain_to_selfdestruct_is_flagged() {
    let x = test_address(76);
    let y = test_address(77);
    let z = test_address(78);
    let cx = delegatecall_only_contract("X", x, y);
    let cy = call_only_contract("Y", y, CallKind::CallCode, z);
    let cz = minimal_selfdestruct_contract("Z", z);
    let report = EcosystemBundle::new(vec![cx, cy, cz]).analyze();
    let findings = report.findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct);
    assert_eq!(findings.len(), 2);
    assert_eq!(
        findings
            .iter()
            .find(|f| f.chain.first() == Some(&x))
            .unwrap()
            .chain,
        vec![x, y, z]
    );
    assert_eq!(
        findings
            .iter()
            .find(|f| f.chain.first() == Some(&y))
            .unwrap()
            .chain,
        vec![y, z]
    );
}

#[test]
fn cyclic_delegate_chain_to_selfdestruct_is_bounded_and_shortest() {
    let a = test_address(80);
    let b = test_address(81);
    let c = test_address(82);
    let d = test_address(83);
    let e = test_address(84);
    let ca = multi_delegate_contract("A", a, &[b, d]);
    let cb = multi_delegate_contract("B", b, &[a, c]);
    let cc = minimal_selfdestruct_contract("C", c);
    let cd = multi_delegate_contract("D", d, &[e]);
    let ce = multi_delegate_contract("E", e, &[c]);
    let report = EcosystemBundle::new(vec![ca, cb, cc, cd, ce]).analyze();

    let findings = report.findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct);
    assert_eq!(findings.len(), 4);
    let chain_of = |start: Address| {
        findings
            .iter()
            .find(|f| f.chain.first() == Some(&start))
            .unwrap_or_else(|| panic!("missing finding for {start:?}"))
            .chain
            .clone()
    };
    // BFS picks the 2-hop A -> B -> C witness over the longer A -> D -> E -> C branch.
    assert_eq!(chain_of(a), vec![a, b, c]);
    assert_eq!(chain_of(b), vec![b, c]);
    assert_eq!(chain_of(d), vec![d, e, c]);
    assert_eq!(chain_of(e), vec![e, c]);

    let cycles = report.findings_of_kind(FindingKind::DelegatecallCycle);
    assert_eq!(cycles.len(), 1);
    assert_eq!(cycles[0].chain, vec![a, b]);

    // Different input orderings must keep the same shortest witness chains and output bytes.
    let ca = multi_delegate_contract("A", a, &[b, d]);
    let cb = multi_delegate_contract("B", b, &[a, c]);
    let cc = minimal_selfdestruct_contract("C", c);
    let cd = multi_delegate_contract("D", d, &[e]);
    let ce = multi_delegate_contract("E", e, &[c]);
    let shuffled = EcosystemBundle::new(vec![ce, cc, cb, ca, cd]).analyze();
    assert_eq!(report.findings, shuffled.findings);
    assert_eq!(report.to_dot(), shuffled.to_dot());
    assert_eq!(report.to_json(), shuffled.to_json());
}

#[test]
fn eip1967_proxy_delegatecall_target_not_missing_selector_fp() {
    let caller_addr = test_address(85);
    let proxy_addr = test_address(86);
    let impl_addr = test_address(87);
    let missing = selector_from_signature("proxiedMissing()");
    let caller_body = single_call_body(
        CallKind::Call,
        proxy_addr,
        0x80,
        missing,
        SelectorPattern::Shl224,
    );
    let caller =
        contract_with_dispatcher("Caller", caller_addr, &[([9, 9, 9, 9], caller_body)], None);

    // EIP-1967 proxy that forwards every call via an unconditional DELEGATECALL
    // (no CALLDATASIZE<4 branch, so has_fallback stays false).
    let impl_slot = parse_hex_32(EIP1967_IMPL_SLOT_HEX);
    let mut proxy_asm = Asm::new();
    emit_call(
        &mut proxy_asm,
        CallKind::DelegateCall,
        0x80,
        0x24,
        None,
        |asm| {
            asm.push_word(&impl_slot);
            asm.op(0x54);
        },
    );
    proxy_asm.op(0x00);
    let proxy = EcosystemContract::new("Proxy", proxy_addr, proxy_asm.finish())
        .with_storage_address(impl_slot, impl_addr);
    let implementation = make_selector_node("Impl", impl_addr, &[missing], false);

    let report = EcosystemBundle::new(vec![caller, proxy, implementation]).analyze();
    let proxy_node = report.node(&proxy_addr).unwrap();
    assert!(proxy_node.is_proxy);
    assert!(!proxy_node.has_fallback);
    assert!(report.edges.iter().any(|e| {
        e.from == caller_addr
            && e.kind == CallKind::Call
            && e.target == CallTarget::Address(proxy_addr)
            && e.to_selector == Some(missing)
    }));
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty(),
        "delegatecall proxy should not be flagged as missing selector: {:?}",
        report.findings
    );
}

#[test]
fn precompile_calls_do_not_flag_missing_target_selector() {
    let caller_addr = test_address(88);
    let ecrecover_addr = parse_hex_address("0000000000000000000000000000000000000001");
    let kzg_addr = parse_hex_address("000000000000000000000000000000000000000a");
    let ecrecover_sel = selector_from_signature("ecrecover(bytes32,uint8,bytes32,bytes32)");
    let kzg_sel = selector_from_signature("verifyKzgProof()");
    let body = body_emit(|asm| {
        emit_call(
            asm,
            CallKind::StaticCall,
            0x80,
            0x24,
            Some((ecrecover_sel, SelectorPattern::Shl224)),
            |asm| asm.push_address(&ecrecover_addr),
        );
        // Precompile 0x0a is a small constant pushed as PUSH1 0x0a.
        emit_call(
            asm,
            CallKind::StaticCall,
            0xa0,
            0x24,
            Some((kzg_sel, SelectorPattern::Shl224)),
            |asm| asm.push_data(&[0x0a]),
        );
    });
    let caller = contract_with_dispatcher(
        "PrecompileCaller",
        caller_addr,
        &[([1, 2, 3, 4], body)],
        None,
    );
    let ecrecover = EcosystemContract::new("Ecrecover", ecrecover_addr, Vec::new());
    let kzg = EcosystemContract::new("KZG", kzg_addr, Vec::new());
    let report = EcosystemBundle::new(vec![caller, ecrecover, kzg]).analyze();

    assert_eq!(report.edges.len(), 2);
    assert!(report.edges.iter().any(|e| {
        e.kind == CallKind::StaticCall
            && e.target == CallTarget::Address(ecrecover_addr)
            && e.to_selector == Some(ecrecover_sel)
    }));
    assert!(report.edges.iter().any(|e| {
        e.kind == CallKind::StaticCall
            && e.target == CallTarget::Address(kzg_addr)
            && e.to_selector == Some(kzg_sel)
    }));
    assert!(
        report
            .findings_of_kind(FindingKind::MissingTargetSelector)
            .is_empty(),
        "precompile calls must not flag MissingTargetSelector: {:?}",
        report.findings
    );
}

#[test]
fn origin_equality_guard_does_not_suppress_delegatecall_finding() {
    let a = test_address(89);
    let owner = test_address(90);
    let mut asm = Asm::new();
    asm.op(0x32); // ORIGIN
    asm.push_address(&owner);
    asm.op(0x14); // EQ
    asm.push_label("guard_ok");
    asm.op(0x57); // JUMPI
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd); // REVERT
    asm.label("guard_ok");
    emit_dynamic_delegate(&mut asm);
    asm.op(0x00);
    let contract = EcosystemContract::new("OriginGated", a, asm.finish());
    let node = analyze_contract(&contract);
    assert!(!node.has_owner_guard);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 1);
    assert_eq!(
        report
            .findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget)
            .len(),
        1
    );
}

#[test]
fn inverted_caller_neq_owner_guard_is_rejected() {
    let a = test_address(91);
    let owner = test_address(92);
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_address(&owner);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO => CALLER != owner
    asm.push_label("allow_non_owner");
    asm.op(0x57); // jump to delegatecall when CALLER != owner (inverted)
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd); // owner reverts
    asm.label("allow_non_owner");
    emit_dynamic_delegate(&mut asm);
    asm.op(0x00);
    let contract = EcosystemContract::new("InvertedGuard", a, asm.finish());
    let node = analyze_contract(&contract);
    assert!(!node.has_owner_guard);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 1);
    assert_eq!(
        report
            .findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget)
            .len(),
        1
    );
}

#[test]
fn non_dominating_guard_after_delegatecall_does_not_suppress_finding() {
    let a = test_address(93);
    let owner = test_address(94);
    let mut asm = Asm::new();
    emit_dynamic_delegate(&mut asm);
    asm.op(0x33); // CALLER
    asm.push_address(&owner);
    asm.op(0x14); // EQ
    asm.push_label("guard_ok");
    asm.op(0x57); // guard only checked AFTER the delegatecall
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd);
    asm.label("guard_ok");
    asm.op(0x00);
    let contract = EcosystemContract::new("PostCallGuard", a, asm.finish());
    let node = analyze_contract(&contract);
    assert!(!node.has_owner_guard);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 1);
    assert!(!report.edges[0].owner_guarded);
    assert_eq!(
        report
            .findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget)
            .len(),
        1
    );
}

#[test]
fn dominating_iszero_owner_guard_suppresses_delegatecall_finding() {
    let a = test_address(95);
    let owner = test_address(96);
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_address(&owner);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO => CALLER != owner
    asm.push_label("revert_branch");
    asm.op(0x57); // if CALLER != owner -> revert
    emit_dynamic_delegate(&mut asm);
    asm.op(0x00);
    asm.label("revert_branch");
    asm.push_data(&[0x00]);
    asm.push_data(&[0x00]);
    asm.op(0xfd);
    let contract = EcosystemContract::new("SolidityStyleOwnerGuard", a, asm.finish());
    let node = analyze_contract(&contract);
    assert!(node.has_owner_guard);
    assert!(node.outbound[0].owner_guarded);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    assert_eq!(report.edges.len(), 1);
    assert!(
        report
            .findings_of_kind(FindingKind::UnrestrictedExternalDelegateTarget)
            .is_empty()
    );
}

#[test]
fn adversarial_dot_labels_escape_quotes_backslashes_semicolons_and_brackets() {
    fn unescaped_quote_count(line: &str) -> usize {
        let mut count = 0usize;
        let mut chars = line.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    chars.next();
                }
                '"' => count += 1,
                _ => {}
            }
        }
        count
    }

    let a = test_address(97);
    let external = test_address(98);
    let evil = "Evil\"];\n  rankdir=TB; [bold]; \\ }\n\"x\" <> { }";
    let body = body_emit(|asm| {
        emit_call(asm, CallKind::Call, 0x80, 0x00, None, |asm| {
            asm.push_address(&external)
        });
    });
    let contract = contract_with_dispatcher(evil, a, &[([5, 5, 5, 5], body)], None);
    let report = EcosystemBundle::new(vec![contract]).analyze();
    let dot = report.to_dot();

    assert!(!dot.lines().any(|line| line.trim() == "rankdir=TB;"));
    assert!(dot.contains("\\\""));
    assert!(dot.contains("\\\\"));
    assert!(dot.contains("\\n  rankdir=TB; [bold]; \\\\"));
    assert!(!dot.contains('\u{0000}'));

    let lines: Vec<&str> = dot.lines().collect();
    assert_eq!(lines.len(), 6, "label escaped into extra DOT lines:\n{dot}");
    assert_eq!(lines[0], "digraph ecosystem {");
    assert_eq!(lines[1], "  rankdir=LR;");
    assert_eq!(lines[5], "}");
    let mut saw_edge = false;
    for line in &lines[2..5] {
        let quotes = unescaped_quote_count(line);
        assert!(
            quotes == 4 || quotes == 6,
            "malformed quoted strings ({quotes} quotes): {line}"
        );
        assert!(line.ends_with("];"), "unterminated DOT statement: {line}");
        if line.contains("->") {
            saw_edge = true;
        }
    }
    assert!(saw_edge);
}

#[test]
fn cbor_and_unreachable_data_spoof_no_phantom_edges_or_selfdestruct() {
    let a = test_address(130);
    let b = test_address(131);
    let c = test_address(132);
    let spoof_target = test_address(133);
    let killer = minimal_selfdestruct_contract("Killer", b);

    // Valid CBOR metadata tail whose bzzr0 bytes contain PUSH20 + GAS + DELEGATECALL + STOP + SELFDESTRUCT.
    let mut fake = vec![0x73];
    fake.extend_from_slice(&spoof_target);
    fake.extend_from_slice(&[0x5a, 0xf4, 0x00, 0xff]);
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x65); // text(5)
    cbor.extend_from_slice(b"bzzr0");
    cbor.push(0x58); // byte string, 1-byte length follows
    cbor.push(fake.len() as u8);
    cbor.extend_from_slice(&fake);
    let mut cbor_code = vec![0x00]; // executable STOP only
    cbor_code.extend_from_slice(&cbor);
    cbor_code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    let cbor_spoof = EcosystemContract::new("CborSpoof", a, cbor_code);

    // Unrecognized unreachable data-section bytes after STOP (no valid metadata tail).
    let mut data_code = vec![0x00, 0x73];
    data_code.extend_from_slice(&spoof_target);
    data_code.extend_from_slice(&[0x5a, 0xf4, 0x00, 0xff]);
    let data_spoof = EcosystemContract::new("DataSpoof", c, data_code);

    let report = EcosystemBundle::new(vec![cbor_spoof, data_spoof, killer]).analyze();
    assert!(
        report.edges.is_empty(),
        "unreachable bytes produced phantom edges: {:?}",
        report.edges
    );
    let cbor_node = report.node(&a).unwrap();
    assert_eq!(cbor_node.exec_len, 1);
    assert!(!cbor_node.has_selfdestruct);
    assert!(!cbor_node.is_proxy);
    let data_node = report.node(&c).unwrap();
    assert!(data_node.outbound.is_empty());
    assert!(!data_node.has_selfdestruct);
    assert!(!data_node.is_proxy);
    assert!(report.node(&b).unwrap().has_selfdestruct);
    assert!(
        report
            .findings_of_kind(FindingKind::TransitiveDelegatecallSelfdestruct)
            .is_empty()
    );
}
