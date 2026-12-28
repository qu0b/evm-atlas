//! Stage-3 research: deterministic deployment (CREATE2 / ERC-2470 / CREATE3)
//! salt-frontrun and initcode-hash auditing.
//!
//! This file is intentionally self-contained so it can live as a standalone
//! test target without touching `crates/evm-re/src/`.

#![allow(dead_code)]

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Exact Keccak-256 and deterministic deployment derivation
// ---------------------------------------------------------------------------

const CREATE3_PROXY_INITCODE: [u8; 16] = [
    0x67, 0x36, 0x3d, 0x3d, 0x37, 0x36, 0x3d, 0x34, 0xf0, 0x3d, 0x52, 0x60, 0x08, 0x60, 0x18, 0xf3,
];

const ERC2470_DEPLOYER: [u8; 20] = [
    0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f, 0xbf, 0x26,
    0xc0, 0xb4, 0x95, 0x6c,
];

const UNKNOWN_SIZE: u64 = 1 << 20;
const MAX_STEPS: usize = 200_000;
const MAX_VISITS_PER_PC: usize = 48;
const MAX_MEM_WRITES: usize = 64;
const MAX_EXTRACT_INITCODE: usize = 65_536;

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn create2_address(deployer: &[u8; 20], salt: &[u8; 32], initcode: &[u8]) -> [u8; 20] {
    let initcode_hash = keccak256(initcode);
    let mut preimage = [0u8; 1 + 20 + 32 + 32];
    preimage[0] = 0xff;
    preimage[1..21].copy_from_slice(deployer);
    preimage[21..53].copy_from_slice(salt);
    preimage[53..85].copy_from_slice(&initcode_hash);
    let hash = keccak256(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..32]);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Create3Addresses {
    proxy: [u8; 20],
    final_address: [u8; 20],
}

/// Exact CREATE3 two-step derivation: CREATE2 proxy using the Solmate/Solady
/// proxy initcode, then RLP `CREATE(proxy, nonce=1)`.
fn derive_create3(factory: &[u8; 20], salt: &[u8; 32]) -> Create3Addresses {
    let proxy = create2_address(factory, salt, &CREATE3_PROXY_INITCODE);
    // RLP([proxy, 1]) = 0xd6 || 0x94 || proxy(20) || 0x01
    let mut rlp = [0u8; 23];
    rlp[0] = 0xd6;
    rlp[1] = 0x94;
    rlp[2..22].copy_from_slice(&proxy);
    rlp[22] = 0x01;
    let hash = keccak256(&rlp);
    let mut final_address = [0u8; 20];
    final_address.copy_from_slice(&hash[12..32]);
    Create3Addresses {
        proxy,
        final_address,
    }
}

fn parse_fixed_hex<const N: usize>(s: &str) -> [u8; N] {
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("valid hex");
    assert_eq!(bytes.len(), N, "expected {N} bytes");
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

// ---------------------------------------------------------------------------
// Analyzer data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Rule {
    #[serde(rename = "FrontrunnableCreate2Salt")]
    FrontrunnableCreate2Salt,
    #[serde(rename = "UnboundInitcodeCreate2Deploy")]
    UnboundInitcodeCreate2Deploy,
    #[serde(rename = "UncheckedCreate2ZeroAddressReturn")]
    UncheckedCreate2ZeroAddressReturn,
    #[serde(rename = "MetamorphicCreate2FactoryRisk")]
    MetamorphicCreate2FactoryRisk,
}

impl Rule {
    fn severity(self) -> Severity {
        match self {
            Rule::FrontrunnableCreate2Salt
            | Rule::UnboundInitcodeCreate2Deploy
            | Rule::UncheckedCreate2ZeroAddressReturn
            | Rule::MetamorphicCreate2FactoryRisk => Severity::High,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Rule::FrontrunnableCreate2Salt => "FrontrunnableCreate2Salt",
            Rule::UnboundInitcodeCreate2Deploy => "UnboundInitcodeCreate2Deploy",
            Rule::UncheckedCreate2ZeroAddressReturn => "UncheckedCreate2ZeroAddressReturn",
            Rule::MetamorphicCreate2FactoryRisk => "MetamorphicCreate2FactoryRisk",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    rule: Rule,
    severity: Severity,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CanonicalDeployerFlags {
    erc2470_deterministic_deployment_proxy: bool,
    create3_proxy_initcode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CreateSiteReport {
    pc: usize,
    opcode: String,
    salt_caller_bound: bool,
    initcode_pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditReport {
    codehash: String,
    exec_len: usize,
    reachable_instruction_count: usize,
    create_sites: Vec<CreateSiteReport>,
    canonical_deployers: CanonicalDeployerFlags,
    findings: Vec<Finding>,
    bounded: bool,
}

// ---------------------------------------------------------------------------
// Abstract values, memory writes and guards
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValKind {
    Const(Vec<u8>),
    Caller,
    Storage(Option<u64>),
    Calldata(Option<u64>),
    CalldataSize,
    Hash {
        includes_caller: bool,
        includes_calldata: bool,
        includes_code: bool,
        offset: Option<u64>,
        size: Option<u64>,
    },
    Deployed(usize),
    Pred(Pred),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pred {
    /// True iff CALLER == authorization target when `authorized_when_true`,
    /// otherwise true iff CALLER != authorization target.
    CallerAuthorized { authorized_when_true: bool },
    /// When `negated` is false, true iff deployed == 0; when true, true iff
    /// deployed != 0.
    DeployedZero { site: usize, negated: bool },
    /// When `negated` is false, true iff hash == allowed target; when true,
    /// true iff hash != allowed target. `offset`/`size` track the exact
    /// memory region whose keccak digest was checked so an unrelated
    /// comparison cannot pin a different initcode buffer.
    HashEq {
        negated: bool,
        offset: Option<u64>,
        size: Option<u64>,
    },
}

impl Pred {
    fn negate(&self) -> Pred {
        match self {
            Pred::CallerAuthorized {
                authorized_when_true,
            } => Pred::CallerAuthorized {
                authorized_when_true: !authorized_when_true,
            },
            Pred::DeployedZero { site, negated } => Pred::DeployedZero {
                site: *site,
                negated: !negated,
            },
            Pred::HashEq {
                negated,
                offset,
                size,
            } => Pred::HashEq {
                negated: !negated,
                offset: *offset,
                size: *size,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Val {
    kind: ValKind,
    caller_dep: bool,
    calldata_dep: bool,
}

impl Val {
    fn unknown() -> Self {
        Self {
            kind: ValKind::Unknown,
            caller_dep: false,
            calldata_dep: false,
        }
    }

    fn unknown_deps(caller_dep: bool, calldata_dep: bool) -> Self {
        Self {
            kind: ValKind::Unknown,
            caller_dep,
            calldata_dep,
        }
    }

    fn const_bytes(bytes: Vec<u8>) -> Self {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let normalized = bytes[first..].to_vec();
        Self {
            kind: ValKind::Const(normalized),
            caller_dep: false,
            calldata_dep: false,
        }
    }

    fn const_u64(value: u64) -> Self {
        if value == 0 {
            return Self::const_bytes(Vec::new());
        }
        Self::const_bytes(value.to_be_bytes().to_vec())
    }

    fn pred(pred: Pred) -> Self {
        Self {
            kind: ValKind::Pred(pred),
            caller_dep: false,
            calldata_dep: false,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            ValKind::Const(bytes) if bytes.len() <= 8 => {
                let mut buf = [0u8; 8];
                buf[8 - bytes.len()..].copy_from_slice(bytes);
                Some(u64::from_be_bytes(buf))
            }
            _ => None,
        }
    }

    fn is_zero_const(&self) -> bool {
        matches!(&self.kind, ValKind::Const(bytes) if bytes.is_empty())
    }

    fn is_caller_bound_salt(&self) -> bool {
        // Any salt operand that depends on CALLER (raw CALLER, CALLER inside a
        // KECCAK256 preimage, or arithmetic such as XOR/ADD/SUB mixing CALLER
        // with calldata) cannot be reproduced by a frontrunner.
        self.caller_dep
    }

    fn deps(&self) -> (bool, bool) {
        (self.caller_dep, self.calldata_dep)
    }
}

fn join_val(a: &Val, b: &Val) -> Val {
    if a == b {
        return a.clone();
    }
    Val::unknown_deps(
        a.caller_dep || b.caller_dep,
        a.calldata_dep || b.calldata_dep,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemWrite {
    offset: u64,
    size: u64,
    caller: bool,
    calldata: bool,
    code: bool,
    data: Option<Vec<u8>>,
    val: Option<Val>,
}

#[derive(Debug, Clone, Copy, Default)]
struct MemTags {
    caller: bool,
    calldata: bool,
    code: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Guards {
    caller_authorized: bool,
    hash_allowlist_ranges: BTreeSet<(Option<u64>, Option<u64>)>,
    salt_registry: bool,
}

impl Guards {
    fn hash_allowlist_covers(&self, offset: Option<u64>, size: Option<u64>) -> bool {
        self.hash_allowlist_ranges
            .iter()
            .any(|&(ho, hs)| allowlist_range_covers((ho, hs), (offset, size)))
    }
}

fn allowlist_range_covers(
    hashed: (Option<u64>, Option<u64>),
    target: (Option<u64>, Option<u64>),
) -> bool {
    match (hashed.0, hashed.1, target.0, target.1) {
        (Some(ho), Some(hs), Some(to), Some(ts)) => {
            let Some(he) = ho.checked_add(hs) else {
                return false;
            };
            let Some(te) = to.checked_add(ts) else {
                return false;
            };
            ho <= to && te <= he
        }
        // Unknown dynamic ranges preserve the conservative allowlist binding.
        _ => true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    stack: Vec<Val>,
    mem: Vec<MemWrite>,
    guards: Guards,
    unchecked_deploys: BTreeSet<usize>,
}

impl State {
    fn initial() -> Self {
        Self {
            stack: Vec::new(),
            mem: Vec::new(),
            guards: Guards::default(),
            unchecked_deploys: BTreeSet::new(),
        }
    }
}

fn join_state(a: &State, b: &State) -> State {
    let stack = if a.stack.len() == b.stack.len() {
        a.stack
            .iter()
            .zip(b.stack.iter())
            .map(|(x, y)| join_val(x, y))
            .collect()
    } else {
        Vec::new()
    };
    let mem = join_mem(&a.mem, &b.mem);
    let mut unchecked = a.unchecked_deploys.clone();
    unchecked.extend(b.unchecked_deploys.iter().copied());
    State {
        stack,
        mem,
        guards: Guards {
            caller_authorized: a.guards.caller_authorized && b.guards.caller_authorized,
            hash_allowlist_ranges: a
                .guards
                .hash_allowlist_ranges
                .intersection(&b.guards.hash_allowlist_ranges)
                .copied()
                .collect(),
            salt_registry: a.guards.salt_registry && b.guards.salt_registry,
        },
        unchecked_deploys: unchecked,
    }
}

fn join_mem(a: &[MemWrite], b: &[MemWrite]) -> Vec<MemWrite> {
    if a == b {
        return a.to_vec();
    }
    let mut by_offset: BTreeMap<u64, MemWrite> = BTreeMap::new();
    for write in a.iter().chain(b.iter()) {
        if let Some(existing) = by_offset.get_mut(&write.offset) {
            existing.size = existing.size.max(write.size);
            existing.caller |= write.caller;
            existing.calldata |= write.calldata;
            existing.code |= write.code;
            if existing.data != write.data {
                existing.data = None;
            }
            if existing.val != write.val {
                existing.val = None;
            }
        } else {
            by_offset.insert(write.offset, write.clone());
        }
    }
    let mut out: Vec<MemWrite> = by_offset.into_values().collect();
    if out.len() > MAX_MEM_WRITES {
        out.drain(0..out.len() - MAX_MEM_WRITES);
    }
    out
}

fn push_stack(state: &mut State, value: Val) -> bool {
    if state.stack.len() >= 1024 {
        return false;
    }
    state.stack.push(value);
    true
}

fn pop_stack(state: &mut State) -> Option<Val> {
    state.stack.pop()
}

fn pop_n(state: &mut State, n: usize) -> Option<Vec<Val>> {
    if state.stack.len() < n {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(state.stack.pop().expect("stack checked above"));
    }
    Some(out)
}

fn write_memory(state: &mut State, write: MemWrite) {
    let start = write.offset;
    let end = start.saturating_add(write.size);
    // Modifying an allowlist-checked memory range after the check invalidates
    // it: the bytes that will be deployed are no longer the checked bytes.
    state
        .guards
        .hash_allowlist_ranges
        .retain(|(o, s)| match (o, s) {
            (Some(o), Some(s)) => {
                let wend = o.saturating_add(*s);
                !(*o < end && start < wend)
            }
            _ => false,
        });
    state.mem.retain(|w| {
        let wend = w.offset.saturating_add(w.size);
        !(w.offset < end && start < wend)
    });
    state.mem.push(write);
    state.mem.sort_by_key(|w| w.offset);
    if state.mem.len() > MAX_MEM_WRITES {
        state.mem.drain(0..state.mem.len() - MAX_MEM_WRITES);
    }
}

fn tags_in_range(mem: &[MemWrite], offset: Option<u64>, size: Option<u64>) -> MemTags {
    let mut tags = MemTags::default();
    let (Some(offset), Some(size)) = (offset, size) else {
        for write in mem {
            tags.caller |= write.caller;
            tags.calldata |= write.calldata;
            tags.code |= write.code;
        }
        return tags;
    };
    let end = offset.saturating_add(size);
    for write in mem {
        let wend = write.offset.saturating_add(write.size);
        if write.offset < end && offset < wend {
            tags.caller |= write.caller;
            tags.calldata |= write.calldata;
            tags.code |= write.code;
        }
    }
    tags
}

fn mem_overlaps_calldata(mem: &[MemWrite], offset: Option<u64>, size: Option<u64>) -> bool {
    match (offset, size) {
        (Some(o), Some(s)) => {
            let end = o.saturating_add(s);
            mem.iter().any(|w| {
                w.calldata && {
                    let wend = w.offset.saturating_add(w.size);
                    w.offset < end && o < wend
                }
            })
        }
        (Some(o), None) => {
            let end = o.saturating_add(UNKNOWN_SIZE);
            mem.iter()
                .any(|w| w.calldata && w.offset < end && o < w.offset.saturating_add(w.size))
        }
        _ => mem.iter().any(|w| w.calldata),
    }
}

fn read_memory_bytes(mem: &[MemWrite], offset: u64, size: usize) -> Option<Vec<u8>> {
    if size > MAX_EXTRACT_INITCODE {
        return None;
    }
    let end = offset.saturating_add(size as u64);
    let mut out: Vec<Option<u8>> = vec![None; size];
    for write in mem {
        let Some(data) = &write.data else {
            continue;
        };
        let write_start = write.offset;
        let write_end = write_start.saturating_add(data.len() as u64);
        let copy_start = write_start.max(offset);
        let copy_end = write_end.min(end);
        if copy_start >= copy_end {
            continue;
        }
        let src_start = (copy_start - write_start) as usize;
        let dst_start = (copy_start - offset) as usize;
        let len = (copy_end - copy_start) as usize;
        for i in 0..len {
            out[dst_start + i] = Some(data[src_start + i]);
        }
    }
    out.into_iter().collect()
}

fn word32_from_const(bytes: &[u8]) -> Vec<u8> {
    let mut word = vec![0u8; 32];
    if bytes.len() >= 32 {
        word.copy_from_slice(&bytes[bytes.len() - 32..]);
    } else {
        word[32 - bytes.len()..].copy_from_slice(bytes);
    }
    word
}

fn val_mem_tags(value: &Val) -> (bool, bool) {
    value.deps()
}

fn make_eq(a: Val, b: Val) -> Val {
    let a_is_caller = matches!(a.kind, ValKind::Caller);
    let b_is_caller = matches!(b.kind, ValKind::Caller);
    let is_auth_target = |v: &Val| {
        matches!(v.kind, ValKind::Storage(_))
            || matches!(&v.kind, ValKind::Const(bytes) if !bytes.is_empty())
    };
    if (a_is_caller && is_auth_target(&b)) || (b_is_caller && is_auth_target(&a)) {
        return Val::pred(Pred::CallerAuthorized {
            authorized_when_true: true,
        });
    }

    let deployed_zero = |deployed: &Val, other: &Val| {
        if let ValKind::Deployed(site) = deployed.kind
            && other.is_zero_const()
        {
            return Some(site);
        }
        None
    };
    if let Some(site) = deployed_zero(&a, &b).or_else(|| deployed_zero(&b, &a)) {
        return Val::pred(Pred::DeployedZero {
            site,
            negated: false,
        });
    }

    let is_hash_target = |v: &Val| {
        matches!(v.kind, ValKind::Storage(_))
            || matches!(&v.kind, ValKind::Const(bytes) if !bytes.is_empty())
    };
    let hash_prov = |v: &Val| match &v.kind {
        ValKind::Hash { offset, size, .. } => Some((*offset, *size)),
        _ => None,
    };
    if let Some((offset, size)) = hash_prov(&a)
        && is_hash_target(&b)
    {
        return Val::pred(Pred::HashEq {
            negated: false,
            offset,
            size,
        });
    }
    if let Some((offset, size)) = hash_prov(&b)
        && is_hash_target(&a)
    {
        return Val::pred(Pred::HashEq {
            negated: false,
            offset,
            size,
        });
    }

    if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
        return Val::const_u64(u64::from(x == y));
    }
    let (ac, ad) = a.deps();
    let (bc, bd) = b.deps();
    Val::unknown_deps(ac || bc, ad || bd)
}

fn apply_branch_pred(mut state: State, pred: &Pred, condition_true: bool) -> State {
    match pred {
        Pred::CallerAuthorized {
            authorized_when_true,
        } => {
            if condition_true == *authorized_when_true {
                state.guards.caller_authorized = true;
            }
        }
        Pred::DeployedZero { site, negated } => {
            let means_nonzero = if *negated {
                condition_true
            } else {
                !condition_true
            };
            if means_nonzero {
                state.unchecked_deploys.remove(site);
            }
        }
        Pred::HashEq {
            negated,
            offset,
            size,
        } => {
            let means_equal = if *negated {
                !condition_true
            } else {
                condition_true
            };
            if means_equal {
                state.guards.hash_allowlist_ranges.insert((*offset, *size));
            }
        }
    }
    state
}

// ---------------------------------------------------------------------------
// Abstract interpreter / detector engine
// ---------------------------------------------------------------------------

struct Engine<'a> {
    raw: &'a [u8],
    insns: &'a [Instruction],
    pc_to_idx: HashMap<usize, usize>,
    valid_jumpdests: &'a BTreeSet<usize>,
    findings: BTreeMap<(Rule, usize), BTreeSet<String>>,
    create_sites: BTreeMap<usize, CreateSiteReport>,
    used_erc2470: bool,
    used_create3_proxy: bool,
    steps: usize,
    bounded: bool,
}

impl<'a> Engine<'a> {
    fn new(raw: &'a [u8], insns: &'a [Instruction], valid_jumpdests: &'a BTreeSet<usize>) -> Self {
        let mut pc_to_idx = HashMap::new();
        for (idx, insn) in insns.iter().enumerate() {
            pc_to_idx.insert(insn.pc, idx);
        }
        Self {
            raw,
            insns,
            pc_to_idx,
            valid_jumpdests,
            findings: BTreeMap::new(),
            create_sites: BTreeMap::new(),
            used_erc2470: false,
            used_create3_proxy: false,
            steps: 0,
            bounded: false,
        }
    }

    fn add_finding(&mut self, rule: Rule, pc: usize, detail: &str) {
        self.findings
            .entry((rule, pc))
            .or_default()
            .insert(detail.to_string());
    }

    fn note_bytes_reachability(&mut self, bytes: &[u8]) {
        if contains_subslice(bytes, &ERC2470_DEPLOYER) {
            self.used_erc2470 = true;
        }
        if contains_subslice(bytes, &CREATE3_PROXY_INITCODE) {
            self.used_create3_proxy = true;
        }
    }

    fn mark_dangerous_op(&mut self, state: &State, opcode_name: &str, pc: usize) {
        if state.unchecked_deploys.is_empty() {
            return;
        }
        let sites: Vec<usize> = state.unchecked_deploys.iter().copied().collect();
        for site in sites {
            self.add_finding(
                Rule::UncheckedCreate2ZeroAddressReturn,
                site,
                &format!(
                    "CREATE/CREATE2 generated address is not checked non-zero before {opcode_name} at pc 0x{pc:x}"
                ),
            );
        }
    }

    fn resolve_jump_target(&self, state: &mut State) -> Option<usize> {
        let dest = pop_stack(state)?;
        let target = dest.as_u64()?;
        let target = usize::try_from(target).ok()?;
        if !self.valid_jumpdests.contains(&target) {
            return None;
        }
        self.pc_to_idx.get(&target).copied()
    }

    fn extract_initcode(&self, state: &State, offset: &Val, size: &Val) -> Option<Vec<u8>> {
        let offset = offset.as_u64()?;
        let size = usize::try_from(size.as_u64()?).ok()?;
        if size == 0 || size > MAX_EXTRACT_INITCODE {
            return None;
        }
        read_memory_bytes(&state.mem, offset, size)
    }

    fn record_create_site(
        &mut self,
        pc: usize,
        opcode: &str,
        salt_caller_bound: bool,
        initcode_pinned: bool,
    ) {
        self.create_sites
            .entry(pc)
            .and_modify(|site| {
                site.salt_caller_bound &= salt_caller_bound;
                site.initcode_pinned &= initcode_pinned;
            })
            .or_insert_with(|| CreateSiteReport {
                pc,
                opcode: opcode.to_string(),
                salt_caller_bound,
                initcode_pinned,
            });
    }

    fn handle_create2(&mut self, pc: usize, mut state: State) -> Option<State> {
        let args = pop_n(&mut state, 4)?;
        // CREATE2 pops (value, offset, size, salt), value is TOP of stack.
        let value = args[0].clone();
        let offset = args[1].clone();
        let size = args[2].clone();
        let salt = args[3].clone();
        let _ = value;

        let guard = state.guards.clone();
        let salt_caller_bound = salt.is_caller_bound_salt();
        let salt_calldata_dep = salt.calldata_dep;
        if salt_calldata_dep && !salt_caller_bound && !guard.caller_authorized {
            self.add_finding(
                Rule::FrontrunnableCreate2Salt,
                pc,
                "CREATE2 uses calldata-derived salt without CALLER-in-KECCAK256 binding or dominating CALLER authorization",
            );
        }

        let offset_u64 = offset.as_u64();
        let size_u64 = size.as_u64();
        let allowlist_covers = guard.hash_allowlist_covers(offset_u64, size_u64);
        let initcode_calldata = mem_overlaps_calldata(&state.mem, offset_u64, size_u64);
        if initcode_calldata && !guard.caller_authorized && !allowlist_covers {
            self.add_finding(
                Rule::UnboundInitcodeCreate2Deploy,
                pc,
                "CREATE2 executes calldata-copied initcode without CALLER authorization or KECCAK256(initcode) allowlist check",
            );
        }

        let extracted = self.extract_initcode(&state, &offset, &size);
        let mut is_create3_proxy = false;
        let mut embedded_selfdestruct = false;
        if let Some(bytes) = &extracted {
            if bytes.as_slice() == CREATE3_PROXY_INITCODE
                || contains_subslice(bytes, &CREATE3_PROXY_INITCODE)
            {
                is_create3_proxy = true;
            }
            if contains_reachable_selfdestruct(bytes) {
                embedded_selfdestruct = true;
            }
            self.note_bytes_reachability(bytes);
        }

        if is_create3_proxy
            && !guard.salt_registry
            && !guard.caller_authorized
            && !salt_caller_bound
        {
            self.add_finding(
                Rule::MetamorphicCreate2FactoryRisk,
                pc,
                "CREATE3 proxy initcode deployed without salt-consumption SSTORE registry or CALLER-bound salt",
            );
        }
        if embedded_selfdestruct {
            self.add_finding(
                Rule::MetamorphicCreate2FactoryRisk,
                pc,
                "CREATE2 embedded initcode/sub-bytecode contains reachable SELFDESTRUCT",
            );
        }
        if initcode_calldata
            && !allowlist_covers
            && !guard.caller_authorized
            && !guard.salt_registry
        {
            self.add_finding(
                Rule::MetamorphicCreate2FactoryRisk,
                pc,
                "CREATE2 deploys unpinned calldata initcode without hash allowlist or salt registry",
            );
        }

        let initcode_pinned = !initcode_calldata || allowlist_covers;
        self.record_create_site(pc, "CREATE2", salt_caller_bound, initcode_pinned);

        state.unchecked_deploys.insert(pc);
        if !push_stack(
            &mut state,
            Val {
                kind: ValKind::Deployed(pc),
                caller_dep: false,
                calldata_dep: false,
            },
        ) {
            return None;
        }
        Some(state)
    }

    fn handle_create(&mut self, pc: usize, mut state: State) -> Option<State> {
        let args = pop_n(&mut state, 3)?;
        // CREATE pops (value, offset, size), value is TOP of stack.
        let offset = args[1].clone();
        let size = args[2].clone();
        let offset_u64 = offset.as_u64();
        let size_u64 = size.as_u64();
        let allowlist_covers = state.guards.hash_allowlist_covers(offset_u64, size_u64);
        let initcode_calldata = mem_overlaps_calldata(&state.mem, offset_u64, size_u64);
        let initcode_pinned = !initcode_calldata || allowlist_covers;
        self.record_create_site(pc, "CREATE", true, initcode_pinned);
        state.unchecked_deploys.insert(pc);
        if !push_stack(
            &mut state,
            Val {
                kind: ValKind::Deployed(pc),
                caller_dep: false,
                calldata_dep: false,
            },
        ) {
            return None;
        }
        Some(state)
    }

    fn handle_codecopy(&mut self, mut state: State) -> Option<State> {
        let args = pop_n(&mut state, 3)?;
        // CODECOPY pops (destOffset, offset, size).
        let dest = args[0].as_u64();
        let src = args[1].as_u64();
        let size = args[2].as_u64();
        let mut data = None;
        let mut write_size = size.unwrap_or(UNKNOWN_SIZE);
        if let (Some(src), Some(size)) = (src, size) {
            let src_u = usize::try_from(src).ok()?;
            let size_u = usize::try_from(size).ok()?;
            if size_u <= MAX_EXTRACT_INITCODE
                && src_u
                    .checked_add(size_u)
                    .is_some_and(|end| end <= self.raw.len())
            {
                let slice = self.raw[src_u..src_u + size_u].to_vec();
                self.note_bytes_reachability(&slice);
                data = Some(slice);
            }
        } else if size.is_none() {
            write_size = UNKNOWN_SIZE;
        }
        let offset = dest.unwrap_or(0);
        write_memory(
            &mut state,
            MemWrite {
                offset,
                size: write_size,
                caller: false,
                calldata: false,
                code: true,
                data,
                val: None,
            },
        );
        Some(state)
    }

    fn handle_calldatacopy(&mut self, mut state: State) -> Option<State> {
        let args = pop_n(&mut state, 3)?;
        // CALLDATACOPY pops (destOffset, offset, size).
        let dest = args[0].as_u64();
        let size = args[2].as_u64();
        let offset = dest.unwrap_or(0);
        let write_size = size.unwrap_or(UNKNOWN_SIZE);
        write_memory(
            &mut state,
            MemWrite {
                offset,
                size: write_size,
                caller: false,
                calldata: true,
                code: false,
                data: None,
                val: None,
            },
        );
        Some(state)
    }

    fn handle_mcopy(&mut self, mut state: State) -> Option<State> {
        let args = pop_n(&mut state, 3)?;
        let dest = args[0].as_u64();
        let src = args[1].as_u64();
        let size = args[2].as_u64().unwrap_or(UNKNOWN_SIZE);
        let write_offset = dest.unwrap_or(0);
        if let (Some(src), Some(size_val)) = (src, args[2].as_u64()) {
            let tags = tags_in_range(&state.mem, Some(src), Some(size_val));
            if let Ok(size_usize) = usize::try_from(size_val) {
                let data = read_memory_bytes(&state.mem, src, size_usize);
                write_memory(
                    &mut state,
                    MemWrite {
                        offset: write_offset,
                        size: size_val,
                        caller: tags.caller,
                        calldata: tags.calldata,
                        code: tags.code,
                        data,
                        val: None,
                    },
                );
            } else {
                write_memory(
                    &mut state,
                    MemWrite {
                        offset: write_offset,
                        size: UNKNOWN_SIZE,
                        caller: tags.caller,
                        calldata: tags.calldata,
                        code: tags.code,
                        data: None,
                        val: None,
                    },
                );
            }
        } else {
            let tags = tags_in_range(&state.mem, src, args[2].as_u64());
            write_memory(
                &mut state,
                MemWrite {
                    offset: write_offset,
                    size,
                    caller: tags.caller,
                    calldata: tags.calldata,
                    code: tags.code,
                    data: None,
                    val: None,
                },
            );
        }
        Some(state)
    }

    fn handle_keccak(&mut self, mut state: State) -> Option<State> {
        let offset = pop_stack(&mut state)?;
        let size = pop_stack(&mut state)?;
        let offset_u64 = offset.as_u64();
        let size_u64 = size.as_u64();
        let tags = tags_in_range(&state.mem, offset_u64, size_u64);
        let val = Val {
            kind: ValKind::Hash {
                includes_caller: tags.caller,
                includes_calldata: tags.calldata,
                includes_code: tags.code,
                offset: offset_u64,
                size: size_u64,
            },
            caller_dep: tags.caller,
            calldata_dep: tags.calldata,
        };
        if !push_stack(&mut state, val) {
            return None;
        }
        Some(state)
    }

    fn handle_mstore(&mut self, mut state: State) -> Option<State> {
        let offset = pop_stack(&mut state)?;
        let value = pop_stack(&mut state)?;
        if let Some(offset) = offset.as_u64() {
            let (caller, calldata) = val_mem_tags(&value);
            let data = match &value.kind {
                ValKind::Const(bytes) => Some(word32_from_const(bytes)),
                _ => None,
            };
            write_memory(
                &mut state,
                MemWrite {
                    offset,
                    size: 32,
                    caller,
                    calldata,
                    code: false,
                    data,
                    val: Some(value),
                },
            );
        }
        Some(state)
    }

    fn handle_mstore8(&mut self, mut state: State) -> Option<State> {
        let offset = pop_stack(&mut state)?;
        let value = pop_stack(&mut state)?;
        if let Some(offset) = offset.as_u64() {
            let (caller, calldata) = val_mem_tags(&value);
            let data = match &value.kind {
                ValKind::Const(bytes) => Some(vec![bytes.last().copied().unwrap_or(0)]),
                _ => None,
            };
            write_memory(
                &mut state,
                MemWrite {
                    offset,
                    size: 1,
                    caller,
                    calldata,
                    code: false,
                    data,
                    val: None,
                },
            );
        }
        Some(state)
    }

    fn handle_mload(&mut self, mut state: State) -> Option<State> {
        let offset = pop_stack(&mut state)?;
        let value = if let Some(offset_u64) = offset.as_u64() {
            if let Some(write) = state
                .mem
                .iter()
                .find(|w| w.offset == offset_u64 && w.size >= 32)
                && let Some(val) = &write.val
            {
                val.clone()
            } else if let Some(bytes) = read_memory_bytes(&state.mem, offset_u64, 32) {
                Val::const_bytes(bytes)
            } else {
                let tags = tags_in_range(&state.mem, Some(offset_u64), Some(32));
                Val::unknown_deps(tags.caller, tags.calldata)
            }
        } else {
            let tags = tags_in_range(&state.mem, None, None);
            Val::unknown_deps(tags.caller, tags.calldata)
        };
        if !push_stack(&mut state, value) {
            return None;
        }
        Some(state)
    }

    fn handle_arithmetic(&self, byte: u8, mut state: State) -> Option<State> {
        let values = pop_n(&mut state, 2)?;
        let a = &values[0];
        let b = &values[1];
        let (ac, ad) = a.deps();
        let (bc, bd) = b.deps();
        let unknown = Val::unknown_deps(ac || bc, ad || bd);
        let result = match (a.as_u64(), b.as_u64()) {
            (Some(x), Some(y)) => Some(match byte {
                0x01 => Val::const_u64(x.wrapping_add(y)),
                0x02 => Val::const_u64(x.wrapping_mul(y)),
                0x03 => Val::const_u64(x.wrapping_sub(y)),
                0x04 if y != 0 => Val::const_u64(x / y),
                0x06 if y != 0 => Val::const_u64(x % y),
                0x10 => Val::const_u64(u64::from(x < y)),
                0x11 => Val::const_u64(u64::from(x > y)),
                0x16 => Val::const_u64(x & y),
                0x17 => Val::const_u64(x | y),
                0x18 => Val::const_u64(x ^ y),
                0x1b => Val::const_u64(x.wrapping_shl((y & 63) as u32)),
                0x1c => Val::const_u64(x.wrapping_shr((y & 63) as u32)),
                _ => unknown.clone(),
            }),
            _ => None,
        };
        if !push_stack(&mut state, result.unwrap_or(unknown)) {
            return None;
        }
        Some(state)
    }

    fn handle_eq(&self, mut state: State) -> Option<State> {
        let a = pop_stack(&mut state)?;
        let b = pop_stack(&mut state)?;
        let result = make_eq(a, b);
        if !push_stack(&mut state, result) {
            return None;
        }
        Some(state)
    }

    fn handle_iszero(&self, mut state: State) -> Option<State> {
        let value = pop_stack(&mut state)?;
        let result = match value.kind {
            ValKind::Pred(pred) => Val::pred(pred.negate()),
            ValKind::Deployed(site) => Val::pred(Pred::DeployedZero {
                site,
                negated: false,
            }),
            ValKind::Const(bytes) => Val::const_u64(u64::from(bytes.is_empty())),
            _ => {
                let (c, d) = value.deps();
                Val::unknown_deps(c, d)
            }
        };
        if !push_stack(&mut state, result) {
            return None;
        }
        Some(state)
    }

    fn handle_conditional_jump(&self, idx: usize, mut state: State) -> Vec<(Option<usize>, State)> {
        let Some(dest) = pop_stack(&mut state) else {
            return Vec::new();
        };
        let Some(cond) = pop_stack(&mut state) else {
            return Vec::new();
        };

        let target = dest
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .filter(|pc| self.valid_jumpdests.contains(pc))
            .and_then(|pc| self.pc_to_idx.get(&pc).copied());
        let fallthrough = if idx + 1 < self.insns.len() {
            Some(idx + 1)
        } else {
            None
        };

        if let ValKind::Const(bytes) = &cond.kind {
            if bytes.is_empty() {
                return fallthrough
                    .map(|next| vec![(Some(next), state)])
                    .unwrap_or_default();
            }
            return target
                .map(|next| vec![(Some(next), state)])
                .unwrap_or_default();
        }

        let pred = match cond.kind {
            ValKind::Pred(pred) => Some(pred),
            ValKind::Deployed(site) => Some(Pred::DeployedZero {
                site,
                negated: true,
            }),
            _ => None,
        };

        let mut out = Vec::new();
        let true_state = match &pred {
            Some(p) => apply_branch_pred(state.clone(), p, true),
            None => state.clone(),
        };
        if let Some(next) = target {
            out.push((Some(next), true_state));
        }
        let false_state = match &pred {
            Some(p) => apply_branch_pred(state, p, false),
            None => state,
        };
        if let Some(next) = fallthrough {
            out.push((Some(next), false_state));
        }
        out
    }

    fn step(&mut self, idx: usize, state: State) -> Vec<(Option<usize>, State)> {
        let insn = &self.insns[idx];
        let pc = insn.pc;
        let byte = insn.opcode.byte;
        self.note_bytes_reachability(&insn.immediate);

        let fallthrough = |state: State| -> Vec<(Option<usize>, State)> {
            if idx + 1 < self.insns.len() && !insn.opcode.is_terminator {
                vec![(Some(idx + 1), state)]
            } else {
                Vec::new()
            }
        };

        // PUSH0..PUSH32
        if byte == 0x5f || (0x60..=0x7f).contains(&byte) {
            let mut state = state;
            let val = if byte == 0x5f {
                Val::const_u64(0)
            } else {
                Val::const_bytes(insn.immediate.clone())
            };
            if !push_stack(&mut state, val) {
                return Vec::new();
            }
            return fallthrough(state);
        }

        // DUP1..DUP16
        if (0x80..=0x8f).contains(&byte) {
            let mut state = state;
            let n = (byte - 0x7f) as usize;
            if state.stack.len() < n {
                return Vec::new();
            }
            let val = state.stack[state.stack.len() - n].clone();
            if !push_stack(&mut state, val) {
                return Vec::new();
            }
            return fallthrough(state);
        }

        // SWAP1..SWAP16
        if (0x90..=0x9f).contains(&byte) {
            let mut state = state;
            let n = (byte - 0x8f) as usize;
            if state.stack.len() <= n {
                return Vec::new();
            }
            let top = state.stack.len() - 1;
            let other = top - n;
            state.stack.swap(top, other);
            return fallthrough(state);
        }

        match byte {
            0x00 => {
                self.mark_dangerous_op(&state, "STOP", pc);
                Vec::new()
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                match self.handle_arithmetic(byte, state) {
                    Some(state) => fallthrough(state),
                    None => Vec::new(),
                }
            }
            0x05 | 0x07 | 0x0a | 0x0b | 0x12 | 0x13 | 0x1a | 0x1d => {
                let mut state = state;
                let required = insn.opcode.inputs as usize;
                let Some(values) = pop_n(&mut state, required) else {
                    return Vec::new();
                };
                let caller = values.iter().any(|v| v.caller_dep);
                let calldata = values.iter().any(|v| v.calldata_dep);
                if !push_stack(&mut state, Val::unknown_deps(caller, calldata)) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x08 | 0x09 => {
                let mut state = state;
                let Some(values) = pop_n(&mut state, 3) else {
                    return Vec::new();
                };
                let caller = values.iter().any(|v| v.caller_dep);
                let calldata = values.iter().any(|v| v.calldata_dep);
                if !push_stack(&mut state, Val::unknown_deps(caller, calldata)) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x14 => match self.handle_eq(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x15 => match self.handle_iszero(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x19 => {
                let mut state = state;
                let Some(value) = pop_stack(&mut state) else {
                    return Vec::new();
                };
                let result = match value.kind {
                    ValKind::Const(bytes) => {
                        let negated = bytes.iter().map(|b| !b).collect::<Vec<u8>>();
                        Val::const_bytes(negated)
                    }
                    _ => {
                        let (c, d) = value.deps();
                        Val::unknown_deps(c, d)
                    }
                };
                if !push_stack(&mut state, result) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x20 => match self.handle_keccak(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x30 | 0x32 | 0x34 | 0x3a | 0x3d | 0x43 | 0x46 | 0x47 | 0x48 | 0x4a => {
                let mut state = state;
                if !push_stack(&mut state, Val::unknown()) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x33 => {
                let mut state = state;
                if !push_stack(
                    &mut state,
                    Val {
                        kind: ValKind::Caller,
                        caller_dep: true,
                        calldata_dep: false,
                    },
                ) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x35 => {
                let mut state = state;
                let Some(offset) = pop_stack(&mut state) else {
                    return Vec::new();
                };
                let val = Val {
                    kind: ValKind::Calldata(offset.as_u64()),
                    caller_dep: false,
                    calldata_dep: true,
                };
                if !push_stack(&mut state, val) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x36 => {
                let mut state = state;
                if !push_stack(
                    &mut state,
                    Val {
                        kind: ValKind::CalldataSize,
                        caller_dep: false,
                        calldata_dep: true,
                    },
                ) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x37 => match self.handle_calldatacopy(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x38 => {
                let mut state = state;
                if !push_stack(&mut state, Val::const_u64(self.raw.len() as u64)) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x39 => match self.handle_codecopy(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            _ => {
                // Remaining instructions handled explicitly below.
                self.step_remaining(idx, insn, state)
            }
        }
    }

    fn step_remaining(
        &mut self,
        idx: usize,
        insn: &Instruction,
        mut state: State,
    ) -> Vec<(Option<usize>, State)> {
        let pc = insn.pc;
        let byte = insn.opcode.byte;
        let fallthrough = |state: State| -> Vec<(Option<usize>, State)> {
            if idx + 1 < self.insns.len() && !insn.opcode.is_terminator {
                vec![(Some(idx + 1), state)]
            } else {
                Vec::new()
            }
        };

        match byte {
            0x50 => {
                if pop_stack(&mut state).is_none() {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x51 => match self.handle_mload(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x52 => match self.handle_mstore(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x53 => match self.handle_mstore8(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0x54 => {
                let Some(slot) = pop_stack(&mut state) else {
                    return Vec::new();
                };
                let val = Val {
                    kind: ValKind::Storage(slot.as_u64()),
                    caller_dep: false,
                    calldata_dep: false,
                };
                if !push_stack(&mut state, val) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x55 => {
                // SSTORE key is top, value second.
                let Some(key) = pop_stack(&mut state) else {
                    return Vec::new();
                };
                let Some(value) = pop_stack(&mut state) else {
                    return Vec::new();
                };
                self.mark_dangerous_op(&state, "SSTORE", pc);
                let key_uses = key.caller_dep
                    || key.calldata_dep
                    || matches!(key.kind, ValKind::Hash { .. } | ValKind::Deployed(_));
                let value_uses = value.caller_dep
                    || value.calldata_dep
                    || matches!(value.kind, ValKind::Hash { .. } | ValKind::Deployed(_));
                if key_uses || value_uses {
                    state.guards.salt_registry = true;
                }
                fallthrough(state)
            }
            0x56 => {
                let Some(next) = self.resolve_jump_target(&mut state) else {
                    return Vec::new();
                };
                vec![(Some(next), state)]
            }
            0x57 => self.handle_conditional_jump(idx, state),
            0x58 => {
                if !push_stack(&mut state, Val::const_u64(pc as u64)) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x59 | 0x5a => {
                if !push_stack(&mut state, Val::unknown()) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x5b => fallthrough(state),
            0x5c => {
                if pop_stack(&mut state).is_none() || !push_stack(&mut state, Val::unknown()) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x5d => {
                if pop_n(&mut state, 2).is_none() {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0x5e => match self.handle_mcopy(state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0xa0..=0xa4 => {
                let count = 2 + (byte - 0xa0) as usize;
                if pop_n(&mut state, count).is_none() {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0xf0 => match self.handle_create(pc, state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0xf5 => match self.handle_create2(pc, state) {
                Some(state) => fallthrough(state),
                None => Vec::new(),
            },
            0xf1 | 0xf2 | 0xfa => {
                // CALL / CALLCODE / STATICCALL: 7 or 6 inputs, one output.
                let required = insn.opcode.inputs as usize;
                if pop_n(&mut state, required).is_none() {
                    return Vec::new();
                }
                self.mark_dangerous_op(&state, "CALL", pc);
                if !push_stack(&mut state, Val::unknown()) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0xf4 => {
                if pop_n(&mut state, 6).is_none() {
                    return Vec::new();
                }
                self.mark_dangerous_op(&state, "DELEGATECALL", pc);
                if !push_stack(&mut state, Val::unknown()) {
                    return Vec::new();
                }
                fallthrough(state)
            }
            0xf3 => {
                if pop_n(&mut state, 2).is_none() {
                    return Vec::new();
                }
                self.mark_dangerous_op(&state, "RETURN", pc);
                Vec::new()
            }
            0xfd | 0xfe => {
                if byte == 0xfd {
                    let _ = pop_n(&mut state, 2);
                }
                Vec::new()
            }
            0xff => {
                if pop_stack(&mut state).is_none() {
                    return Vec::new();
                }
                self.mark_dangerous_op(&state, "SELFDESTRUCT", pc);
                Vec::new()
            }
            _ => {
                let required = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                if pop_n(&mut state, required).is_none() {
                    return Vec::new();
                }
                for _ in 0..outputs {
                    if !push_stack(&mut state, Val::unknown()) {
                        return Vec::new();
                    }
                }
                if insn.opcode.is_terminator {
                    Vec::new()
                } else {
                    fallthrough(state)
                }
            }
        }
    }

    fn run(mut self) -> AuditReport {
        let mut worklist: VecDeque<(usize, State)> = VecDeque::new();
        if !self.insns.is_empty() {
            worklist.push_back((0, State::initial()));
        }
        let mut incoming: BTreeMap<usize, State> = BTreeMap::new();
        let mut visits: BTreeMap<usize, usize> = BTreeMap::new();

        while let Some((idx, state)) = worklist.pop_front() {
            if self.steps >= MAX_STEPS {
                self.bounded = true;
                break;
            }
            let merged = if let Some(previous) = incoming.get(&idx) {
                let joined = join_state(previous, &state);
                if &joined == previous {
                    continue;
                }
                joined
            } else {
                state
            };
            let visit_count = visits.entry(idx).or_insert(0);
            *visit_count += 1;
            if *visit_count > MAX_VISITS_PER_PC {
                self.bounded = true;
                continue;
            }
            incoming.insert(idx, merged.clone());
            self.steps += 1;
            let successors = self.step(idx, merged);
            for (next_idx, next_state) in successors {
                let Some(next_idx) = next_idx else {
                    continue;
                };
                if let Some(previous) = incoming.get(&next_idx) {
                    let joined = join_state(previous, &next_state);
                    if &joined == previous {
                        continue;
                    }
                }
                worklist.push_back((next_idx, next_state));
            }
        }

        self.finish_report(incoming.len())
    }

    fn finish_report(self, reachable_instruction_count: usize) -> AuditReport {
        let findings = self
            .findings
            .into_iter()
            .map(|((rule, pc), details)| Finding {
                rule,
                severity: rule.severity(),
                pc,
                detail: details.into_iter().collect::<Vec<_>>().join("; "),
            })
            .collect();
        let create_sites = self.create_sites.into_values().collect();
        AuditReport {
            codehash: evm_re::keccak256_hex(self.raw),
            exec_len: self.raw.len(),
            reachable_instruction_count,
            create_sites,
            canonical_deployers: CanonicalDeployerFlags {
                erc2470_deterministic_deployment_proxy: self.used_erc2470,
                create3_proxy_initcode: self.used_create3_proxy,
            },
            findings,
            bounded: self.bounded,
        }
    }
}

// remove unused helper methods cleanly via dead_code allow

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_reachable_selfdestruct(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let insns = disassemble(bytes);
    let cfg = ControlFlowGraph::build(&insns);
    let reachable = cfg.reachable_from(0, 4096);
    for block_start in reachable {
        if let Some(block) = cfg.blocks.get(&block_start) {
            for insn in &insns[block.insn_start..block.insn_end] {
                if insn.opcode.byte == 0xff {
                    return true;
                }
            }
        }
    }
    false
}

fn audit_create2_factory(raw: &[u8]) -> AuditReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw);
    let exec_len = analysis.exec_len.min(raw.len());
    let engine = Engine::new(raw, &insns, &cfg.valid_jumpdests);
    let mut report = engine.run();
    report.codehash = analysis.codehash;
    report.exec_len = exec_len;
    report
}

fn rules(report: &AuditReport) -> Vec<Rule> {
    report.findings.iter().map(|f| f.rule).collect()
}

// ---------------------------------------------------------------------------
// Test bytecode assembler helpers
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.push0();
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        let significant = &bytes[first..];
        self.code.push(0x5f + significant.len() as u8);
        self.code.extend_from_slice(significant);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!((1..=32).contains(&bytes.len()));
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_word32(&mut self, bytes: &[u8]) {
        let mut word = [0u8; 32];
        assert!(bytes.len() <= 32);
        word[32 - bytes.len()..].copy_from_slice(bytes);
        self.push_bytes(&word);
    }

    fn push_address(&mut self, address: &[u8; 20]) {
        self.push_bytes(address);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self.labels.get(&name).expect("label defined") as u16;
            self.code[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }
}

fn emit_mstore_const_word(asm: &mut Asm, mem_offset: u64, word: &[u8]) {
    // MSTORE pops offset (top), value (second).
    asm.push_word32(word);
    asm.push_u64(mem_offset);
    asm.op(0x52);
}

fn emit_pinned_initcode(asm: &mut Asm, initcode: &[u8]) -> (u64, u64) {
    assert!(!initcode.is_empty() && initcode.len() <= 32);
    let mem_base = 0x80u64;
    let mut word = [0u8; 32];
    word[32 - initcode.len()..].copy_from_slice(initcode);
    emit_mstore_const_word(asm, mem_base, &word);
    (
        mem_base + (32 - initcode.len()) as u64,
        initcode.len() as u64,
    )
}

fn emit_caller_bound_salt(asm: &mut Asm, calldata_salt_offset: u64) {
    // mstore(0x00, CALLER)
    asm.op(0x33);
    asm.push_u64(0x00);
    asm.op(0x52);
    // mstore(0x20, calldataload(offset))
    asm.push_u64(calldata_salt_offset);
    asm.op(0x35);
    asm.push_u64(0x20);
    asm.op(0x52);
    // keccak256(mem[0..0x40]): push size then offset, top is offset.
    asm.push_u64(0x40);
    asm.push_u64(0x00);
    asm.op(0x20);
}

fn emit_create2_from_salt_on_stack(asm: &mut Asm, offset: u64, size: u64, value: u64) {
    // Current stack has [salt]. CREATE2 needs bottom..top [salt, size, offset, value].
    asm.push_u64(size);
    asm.push_u64(offset);
    asm.push_u64(value);
    asm.op(0xf5);
}

fn emit_create2_with_const_salt(asm: &mut Asm, salt: u64, offset: u64, size: u64, value: u64) {
    asm.push_u64(salt);
    emit_create2_from_salt_on_stack(asm, offset, size, value);
}

fn emit_calldatacopy(asm: &mut Asm, dest: u64, src: u64, size: u64) {
    // CALLDATACOPY pops destOffset (top), offset, size.
    asm.push_u64(size);
    asm.push_u64(src);
    asm.push_u64(dest);
    asm.op(0x37);
}

fn emit_keccak_range(asm: &mut Asm, offset: u64, size: u64) {
    // KECCAK256 pops offset (top), size (second).
    asm.push_u64(size);
    asm.push_u64(offset);
    asm.op(0x20);
}

fn emit_iszero_revert_check(asm: &mut Asm, revert_label: &str) {
    // Expects deployed address on top. ISZERO(deployed) true -> jump to revert.
    asm.op(0x15);
    asm.push_label(revert_label);
    asm.op(0x57);
}

fn emit_nonzero_dup_check(asm: &mut Asm, ok_label: &str) {
    // Expects deployed address on top. DUP1; JUMPI(ok) true iff non-zero.
    asm.op(0x80);
    asm.push_label(ok_label);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label(ok_label);
    asm.op(0x50); // POP original deployed
}

fn emit_revert_target(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
}

fn simple_runtime_initcode() -> [u8; 5] {
    // PUSH1 0x01; PUSH1 0x00; RETURN
    [0x60, 0x01, 0x60, 0x00, 0xf3]
}

// ---------------------------------------------------------------------------
// Tests: EIP-1014 / CREATE3 derivation vectors
// ---------------------------------------------------------------------------

#[test]
fn eip1014_vector_zero_deployer_zero_salt_one_byte_initcode() {
    let deployer = [0u8; 20];
    let salt = [0u8; 32];
    let addr = create2_address(&deployer, &salt, &[0x00]);
    assert_eq!(hex0x(&addr), "0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38");
}

#[test]
fn eip1014_vector_deadbeef_deployer_zero_byte_initcode() {
    let deployer = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let salt = [0u8; 32];
    let addr = create2_address(&deployer, &salt, &[0x00]);
    assert_eq!(hex0x(&addr), "0xb928f69bb1d91cd65274e3c79d8986362984fda3");
}

#[test]
fn eip1014_vector_feed_salt_zero_byte_initcode() {
    let deployer = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let salt =
        parse_fixed_hex::<32>("000000000000000000000000feed000000000000000000000000000000000000");
    let addr = create2_address(&deployer, &salt, &[0x00]);
    assert_eq!(hex0x(&addr), "0xd04116cdd17bebe565eb2422f2497e06cc1c9833");
}

#[test]
fn eip1014_vector_empty_initcode() {
    let deployer = [0u8; 20];
    let salt = [0u8; 32];
    let addr = create2_address(&deployer, &salt, &[]);
    assert_eq!(hex0x(&addr), "0xe33c0c7f7df4809055c3eba6c09cfe4baf1bd9e0");
}

#[test]
fn eip1014_vector_zero_deployer_deadbeef_initcode() {
    let zero_deployer = [0u8; 20];
    let zero_salt = [0u8; 32];
    assert_eq!(
        hex0x(&create2_address(
            &zero_deployer,
            &zero_salt,
            &[0xde, 0xad, 0xbe, 0xef]
        )),
        "0x70f2b2914a2a4b783faefb75f459a580616fcb5e"
    );
}

#[test]
fn create2_salt_and_deployer_sensitivity() {
    let deployer_a = parse_fixed_hex::<20>("1122334455667788990011223344556677889900");
    let deployer_b = parse_fixed_hex::<20>("1122334455667788990011223344556677889901");
    let salt_a =
        parse_fixed_hex::<32>("000000000000000000000000feed000000000000000000000000000000000000");
    let salt_b =
        parse_fixed_hex::<32>("000000000000000000000001feed000000000000000000000000000000000000");
    let initcode = simple_runtime_initcode();
    let base = create2_address(&deployer_a, &salt_a, &initcode);
    assert_ne!(base, create2_address(&deployer_b, &salt_a, &initcode));
    assert_ne!(base, create2_address(&deployer_a, &salt_b, &initcode));
}

#[test]
fn eip1014_initcode_hash_mutation_changes_address() {
    let deployer = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let salt = [7u8; 32];
    let a = create2_address(&deployer, &salt, &[0x60, 0x00]);
    let b = create2_address(&deployer, &salt, &[0x60, 0x01]);
    assert_ne!(a, b);
}

#[test]
fn create3_rlp_nonce_one_derivation_is_exact() {
    let factory = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let salt =
        parse_fixed_hex::<32>("000000000000000000000000feed000000000000000000000000000000000000");
    let expected_proxy = create2_address(&factory, &salt, &CREATE3_PROXY_INITCODE);
    let mut rlp = Vec::new();
    rlp.push(0xd6);
    rlp.push(0x94);
    rlp.extend_from_slice(&expected_proxy);
    rlp.push(0x01);
    let hash = keccak256(&rlp);
    let mut expected_final = [0u8; 20];
    expected_final.copy_from_slice(&hash[12..32]);

    let derived = derive_create3(&factory, &salt);
    assert_eq!(derived.proxy, expected_proxy);
    assert_eq!(derived.final_address, expected_final);
    assert_ne!(derived.proxy, derived.final_address);
}

#[test]
fn create3_address_is_independent_of_final_initcode() {
    let factory = parse_fixed_hex::<20>("1122334455667788990011223344556677889900");
    let salt = [0x42u8; 32];
    let derived = derive_create3(&factory, &salt);
    let expected_proxy = create2_address(&factory, &salt, &CREATE3_PROXY_INITCODE);
    assert_eq!(derived.proxy, expected_proxy);
    assert_eq!(derived.final_address.len(), 20);
}

// ---------------------------------------------------------------------------
// Tests: canonical deployment recognition and anti-spoof
// ---------------------------------------------------------------------------

#[test]
fn recognizes_erc2470_canonical_deployer_in_reachable_code() {
    let mut asm = Asm::new();
    asm.push_address(&ERC2470_DEPLOYER);
    asm.push0();
    asm.push0();
    asm.push0();
    asm.op(0xf1); // CALL
    asm.op(0x00);
    let report = audit_create2_factory(&asm.finish());
    assert!(
        report
            .canonical_deployers
            .erc2470_deterministic_deployment_proxy
    );
    assert!(report.findings.is_empty());
}

#[test]
fn recognizes_create3_proxy_initcode_in_reachable_code() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &CREATE3_PROXY_INITCODE);
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");
    let report = audit_create2_factory(&asm.finish());
    assert!(report.canonical_deployers.create3_proxy_initcode);
    assert!(report.findings.is_empty());
}

#[test]
fn cbor_metadata_anti_spoof_ignores_fake_create2_and_canonical_bytes() {
    let mut payload = Vec::new();
    payload.push(0x73);
    payload.extend_from_slice(&ERC2470_DEPLOYER);
    payload.push(0x7f);
    payload.extend_from_slice(&[0x11; 32]);
    payload.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf5, 0xff]);

    // Valid CBOR map: {"solc": h'00081a', "zz": h'payload'}
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.push(0x64);
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43);
    cbor.extend_from_slice(&[0x00, 0x08, 0x1a]);
    cbor.push(0x62);
    cbor.extend_from_slice(b"zz");
    cbor.push(0x58);
    cbor.push(payload.len() as u8);
    cbor.extend_from_slice(&payload);

    let mut raw = vec![0x00];
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&(cbor.len() as u16).to_be_bytes());

    let report = audit_create2_factory(&raw);
    assert_eq!(report.exec_len, 1);
    assert!(!report.canonical_deployers.create3_proxy_initcode);
    assert!(
        !report
            .canonical_deployers
            .erc2470_deterministic_deployment_proxy
    );
    assert!(report.findings.is_empty());
    assert_eq!(report.reachable_instruction_count, 1);
}

#[test]
fn unreachable_data_section_create2_is_not_reported() {
    let mut code = vec![
        0x5f, 0x60, 0x05, 0x57, // PUSH0; PUSH1 0x05; JUMPI (condition constant false)
        0x00, // STOP
    ];
    // Unreachable trailing bytes shaped like a vulnerable CREATE2 factory.
    code.push(0x73);
    code.extend_from_slice(&ERC2470_DEPLOYER);
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf5, 0xff]);
    let report = audit_create2_factory(&code);
    assert!(
        !report
            .canonical_deployers
            .erc2470_deterministic_deployment_proxy
    );
    assert!(report.findings.is_empty());
    assert!(report.create_sites.is_empty());
}

#[test]
fn malformed_truncated_push_does_not_panic() {
    let raw = [0x7f, 0x01, 0x02, 0x03];
    let report = audit_create2_factory(&raw);
    assert!(report.findings.is_empty());
    assert!(!report.bounded);
}

// ---------------------------------------------------------------------------
// Tests: vulnerability detectors
// ---------------------------------------------------------------------------

#[test]
fn frontrunnable_raw_calldata_salt_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    asm.push_u64(0);
    asm.op(0x35); // CALLDATALOAD(0) -> raw calldata salt
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(rules(&report), vec![Rule::FrontrunnableCreate2Salt]);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn caller_hashed_salt_factory_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
    assert_eq!(report.create_sites.len(), 1);
    assert!(report.create_sites[0].salt_caller_bound);
    assert!(report.create_sites[0].initcode_pinned);
}

#[test]
fn onlyowner_gated_create2_factory_is_clean() {
    let owner = parse_fixed_hex::<20>("1122334455667788990011223344556677889900");
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    // CALLER == owner; ISZERO; JUMPI(revert)
    asm.op(0x33);
    asm.push_address(&owner);
    asm.op(0x14);
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    // Body uses calldata-derived salt and calldata initcode; onlyOwner authorizes both.
    emit_calldatacopy(&mut asm, 0x100, 0, 0x20);
    asm.push_u64(0);
    asm.op(0x35);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn unbound_calldata_initcode_create2_is_detected() {
    let mut asm = Asm::new();
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20);
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    let found = rules(&report);
    assert!(found.contains(&Rule::UnboundInitcodeCreate2Deploy));
    assert!(found.contains(&Rule::MetamorphicCreate2FactoryRisk));
    assert!(!found.contains(&Rule::FrontrunnableCreate2Salt));
    assert!(!found.contains(&Rule::UncheckedCreate2ZeroAddressReturn));
}

#[test]
fn unbound_initcode_with_hash_allowlist_is_clean() {
    let allowed_hash = [0xa5u8; 32];
    let mut asm = Asm::new();
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20);
    emit_keccak_range(&mut asm, 0x80, 0x20);
    asm.push_bytes(&allowed_hash);
    asm.op(0x14); // EQ -> hash allowlist predicate
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57);
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn unchecked_create2_before_stop_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.op(0x00); // STOP without checking deployed address

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn unchecked_create2_before_sstore_and_return_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.op(0x50); // POP deployed
    asm.push_u64(1);
    asm.push_u64(0);
    asm.op(0x55); // SSTORE
    asm.push0();
    asm.push0();
    asm.op(0xf3); // RETURN
    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn iszero_jumpi_revert_check_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn dup1_jumpi_ok_check_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_nonzero_dup_check(&mut asm, "ok");
    asm.op(0x00);
    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn inverted_iszero_polarity_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    // Inverted: ISZERO(deployed) true (zero) jumps to the "ok" continuation.
    asm.op(0x80); // DUP1
    asm.op(0x15); // ISZERO
    asm.push_label("ok");
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label("ok");
    asm.op(0x50); // POP
    asm.op(0x00); // STOP on the zero-address branch

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn metamorphic_embedded_selfdestruct_initcode_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &[0x5b, 0xff]);
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(rules(&report), vec![Rule::MetamorphicCreate2FactoryRisk]);
}

#[test]
fn metamorphic_create3_proxy_without_registry_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &CREATE3_PROXY_INITCODE);
    emit_create2_with_const_salt(&mut asm, 0x1234, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(rules(&report), vec![Rule::MetamorphicCreate2FactoryRisk]);
    assert!(report.canonical_deployers.create3_proxy_initcode);
}

#[test]
fn metamorphic_create3_with_salt_registry_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &CREATE3_PROXY_INITCODE);
    // Sstore a calldata-derived salt key before deployment (registry).
    asm.push_u64(1);
    asm.push_u64(0);
    asm.op(0x35);
    asm.op(0x55); // SSTORE(key=CALLDATALOAD(0), value=1)
    emit_create2_with_const_salt(&mut asm, 0x1234, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    // SSTORE with calldata-derived salt key satisfies the salt registry.
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn clean_create3_factory_with_caller_bound_salt_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &CREATE3_PROXY_INITCODE);
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_nonzero_dup_check(&mut asm, "ok");
    asm.op(0x00);
    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
    assert!(report.canonical_deployers.create3_proxy_initcode);
}

#[test]
fn create3_proxy_with_caller_auth_is_clean() {
    let owner = parse_fixed_hex::<20>("1122334455667788990011223344556677889900");
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &CREATE3_PROXY_INITCODE);
    asm.op(0x33);
    asm.push_address(&owner);
    asm.op(0x14);
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_create2_with_const_salt(&mut asm, 0xbeef, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");
    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

// ---------------------------------------------------------------------------
// Tests: deterministic JSON report and adversarial latency bounds
// ---------------------------------------------------------------------------

#[test]
fn deterministic_json_report_is_stable() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    asm.push_u64(0);
    asm.op(0x35);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.op(0x00);
    let code = asm.finish();

    let first = audit_create2_factory(&code);
    let second = audit_create2_factory(&code);
    let first_json = serde_json::to_string_pretty(&first).unwrap();
    let second_json = serde_json::to_string_pretty(&second).unwrap();
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("FrontrunnableCreate2Salt"));
    assert!(first_json.contains("UncheckedCreate2ZeroAddressReturn"));
    assert!(!first_json.contains("local"));
}

#[test]
fn adversarial_24kib_latency_is_bounded() {
    let target_len = 24 * 1024;
    let mut asm = Asm::new();
    // A small unknown-condition loop plus linear PUSH0/POP work filling >= 24 KiB.
    asm.label("loop_head");
    asm.op(0x36); // CALLDATASIZE (unknown condition)
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x57); // JUMPI to pc 0 loops on unknown calldata; joins at block head
    while asm.code.len() + 2 < target_len {
        asm.push0();
        asm.op(0x50); // POP
    }
    while asm.code.len() < target_len - 1 {
        asm.op(0x5b); // JUMPDEST fill byte
    }
    asm.op(0x00); // STOP
    let code = asm.finish();
    assert!(code.len() >= target_len);

    let started = Instant::now();
    let report = audit_create2_factory(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "analysis took too long: {elapsed:?}"
    );
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_unreachable_selfdestruct_latency_is_bounded() {
    let mut raw = vec![0x00];
    let mut spam = Vec::new();
    while spam.len() < 24 * 1024 {
        spam.extend_from_slice(&[0x73]);
        spam.extend_from_slice(&ERC2470_DEPLOYER);
        spam.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf5, 0xff]);
    }
    raw.extend_from_slice(&spam);
    let started = Instant::now();
    let report = audit_create2_factory(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "analysis took too long: {elapsed:?}"
    );
    assert!(report.findings.is_empty());
    assert!(
        !report
            .canonical_deployers
            .erc2470_deterministic_deployment_proxy
    );
}

#[test]
fn reachable_and_unreachable_branch_guards_require_dominance() {
    // A conditional branch where only one side is owner-authorized must still
    // flag the unguarded path.
    let owner = parse_fixed_hex::<20>("1122334455667788990011223344556677889900");
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    asm.op(0x33);
    asm.push_address(&owner);
    asm.op(0x14);
    asm.push_label("authorized");
    asm.op(0x57);
    // Unauthorized path reaches CREATE2 directly.
    asm.push_u64(0);
    asm.op(0x35);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    asm.label("authorized");
    asm.push_u64(0);
    asm.op(0x35);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    let found = rules(&report);
    assert!(found.contains(&Rule::FrontrunnableCreate2Salt));
}

#[test]
fn create_instruction_unchecked_return_is_detected() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    // CREATE pops (value, offset, size); no salt.
    asm.push_u64(size);
    asm.push_u64(offset);
    asm.push0();
    asm.op(0xf0);
    asm.op(0x00);
    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

// ---------------------------------------------------------------------------
// Red-team regression tests: provenance precision, disassembly traps,
// branch dominance, allowlist scoping and complete EIP-1014 / CREATE3 vectors
// ---------------------------------------------------------------------------

#[test]
fn decoy_unrelated_keccak_caller_does_not_silence_raw_calldata_salt() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    // Unrelated balances[msg.sender] mapping key: mstore(0, CALLER);
    // keccak256(mem[0..32]); SSTORE(key, 1).
    asm.op(0x33);
    asm.push_u64(0);
    asm.op(0x52);
    emit_keccak_range(&mut asm, 0, 0x20);
    asm.push_u64(1);
    asm.op(0x90); // SWAP1: key on top
    asm.op(0x55); // SSTORE(key, 1)
    // CREATE2 still uses raw CALLDATALOAD(4) as its salt operand.
    asm.push_u64(4);
    asm.op(0x35);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(rules(&report), vec![Rule::FrontrunnableCreate2Salt]);
    assert_eq!(report.create_sites.len(), 1);
    assert!(report.create_sites[0].opcode == "CREATE2");
    assert!(!report.create_sites[0].salt_caller_bound);
}

#[test]
fn push1_0xff_eip1014_prefix_is_not_a_selfdestruct() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    // EIP-1014 address preimage prefix byte written with PUSH1 0xff + MSTORE8.
    asm.push_u64(0xff);
    asm.push_u64(0);
    asm.op(0x53); // MSTORE8
    emit_keccak_range(&mut asm, 0, 1);
    asm.op(0x50); // discard hash
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn push1_0xff_inside_initcode_is_not_embedded_selfdestruct() {
    let initcode = [0x60, 0xff, 0x00]; // PUSH1 0xff; STOP
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &initcode);
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn create_opcode_never_reports_frontrunnable_salt_and_catches_unchecked_zero() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    // Calldata-derived value in the instruction stream must not be confused
    // with a CREATE2 salt operand.
    asm.push_u64(0);
    asm.op(0x35);
    asm.op(0x50);
    asm.push_u64(size);
    asm.push_u64(offset);
    asm.push0();
    asm.op(0xf0); // CREATE
    asm.op(0x00); // STOP without checking the returned address

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
    assert!(!rules(&report).contains(&Rule::FrontrunnableCreate2Salt));
    assert_eq!(report.create_sites.len(), 1);
    assert_eq!(report.create_sites[0].opcode, "CREATE");
}

#[test]
fn checked_create_zero_return_is_clean() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    asm.push_u64(0);
    asm.op(0x35);
    asm.op(0x50);
    asm.push_u64(size);
    asm.push_u64(offset);
    asm.push0();
    asm.op(0xf0); // CREATE
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
    assert_eq!(report.create_sites.len(), 1);
    assert_eq!(report.create_sites[0].opcode, "CREATE");
}

#[test]
fn caller_mixed_calldata_salt_via_xor_or_add_is_clean() {
    for op in [0x18u8, 0x01u8] {
        // XOR or ADD of CALLER with calldata salt.
        let mut asm = Asm::new();
        let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
        asm.op(0x33); // CALLER
        asm.push_u64(0);
        asm.op(0x35); // CALLDATALOAD(0)
        asm.op(op);
        emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
        emit_iszero_revert_check(&mut asm, "revert");
        asm.op(0x00);
        emit_revert_target(&mut asm, "revert");

        let report = audit_create2_factory(&asm.finish());
        assert!(
            report.findings.is_empty(),
            "unexpected findings for opcode 0x{op:02x}: {report:?}"
        );
        assert_eq!(report.create_sites.len(), 1);
        assert!(report.create_sites[0].salt_caller_bound);
    }
}

#[test]
fn inverted_hash_allowlist_polarity_without_onlyowner_is_flagged() {
    let allowed_hash = [0xa5u8; 32];
    let mut asm = Asm::new();
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20);
    emit_keccak_range(&mut asm, 0x80, 0x20);
    asm.push_bytes(&allowed_hash);
    asm.op(0x14); // EQ -> hash == allowed
    asm.op(0x15); // ISZERO -> hash != allowed
    asm.push_label("deploy");
    asm.op(0x57); // jumps to deploy when hash != allowed (inverted)
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT when hash == allowed
    asm.label("deploy");
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    let found = rules(&report);
    assert!(found.contains(&Rule::UnboundInitcodeCreate2Deploy));
    assert!(found.contains(&Rule::MetamorphicCreate2FactoryRisk));
}

#[test]
fn hash_allowlist_for_unrelated_memory_does_not_pin_initcode() {
    let allowed_hash = [0xa5u8; 32];
    let mut asm = Asm::new();
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20); // actual initcode buffer
    emit_calldatacopy(&mut asm, 0x100, 0x20, 0x20); // unrelated buffer
    emit_keccak_range(&mut asm, 0x100, 0x20); // checks the unrelated buffer
    asm.push_bytes(&allowed_hash);
    asm.op(0x14);
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    let found = rules(&report);
    assert!(found.contains(&Rule::UnboundInitcodeCreate2Deploy));
    assert!(found.contains(&Rule::MetamorphicCreate2FactoryRisk));
}

#[test]
fn hash_allowlist_check_before_calldatacopy_is_invalidated() {
    let allowed_hash = [0xa5u8; 32];
    let mut asm = Asm::new();
    // Check a zeroed buffer before the attacker-controlled initcode is copied
    // into that same memory range.
    emit_keccak_range(&mut asm, 0x80, 0x20);
    asm.push_bytes(&allowed_hash);
    asm.op(0x14);
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20);
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    let found = rules(&report);
    assert!(found.contains(&Rule::UnboundInitcodeCreate2Deploy));
    assert!(found.contains(&Rule::MetamorphicCreate2FactoryRisk));
}

#[test]
fn hash_allowlist_against_storage_slot_is_clean() {
    let mut asm = Asm::new();
    emit_calldatacopy(&mut asm, 0x80, 0, 0x20);
    emit_keccak_range(&mut asm, 0x80, 0x20);
    asm.push_u64(0);
    asm.op(0x54); // SLOAD(0) -> allowed hash from storage
    asm.op(0x14); // EQ
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_create2_with_const_salt(&mut asm, 0x42, 0x80, 0x20, 0);
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {report:?}"
    );
}

#[test]
fn zero_address_check_after_sstore_does_not_dominate() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.push_u64(1);
    asm.push_u64(0);
    asm.op(0x55); // SSTORE before the zero check
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn zero_address_check_after_return_does_not_dominate() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.push0();
    asm.push0();
    asm.op(0xf3); // RETURN before any zero check
    emit_iszero_revert_check(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn zero_check_on_only_one_branch_does_not_dominate() {
    let mut asm = Asm::new();
    let (offset, size) = emit_pinned_initcode(&mut asm, &simple_runtime_initcode());
    emit_caller_bound_salt(&mut asm, 0);
    emit_create2_from_salt_on_stack(&mut asm, offset, size, 0);
    asm.op(0x36); // CALLDATASIZE as unknown branch condition
    asm.push_label("after_check");
    asm.op(0x57); // one path skips the zero check
    emit_iszero_revert_check(&mut asm, "revert");
    asm.label("after_check");
    asm.push_u64(1);
    asm.push_u64(0);
    asm.op(0x55); // SSTORE on both paths
    asm.op(0x00);
    emit_revert_target(&mut asm, "revert");

    let report = audit_create2_factory(&asm.finish());
    assert_eq!(
        rules(&report),
        vec![Rule::UncheckedCreate2ZeroAddressReturn]
    );
}

#[test]
fn eip1014_official_vectors_complete() {
    let zero = [0u8; 20];
    let zero_salt = [0u8; 32];
    let deadbeef_deployer = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let feed_salt =
        parse_fixed_hex::<32>("000000000000000000000000feed000000000000000000000000000000000000");
    let cafebabe_deployer = parse_fixed_hex::<20>("00000000000000000000000000000000deadbeef");
    let cafebabe_salt =
        parse_fixed_hex::<32>("00000000000000000000000000000000000000000000000000000000cafebabe");
    let deadbeef_initcode = [0xde, 0xad, 0xbe, 0xef];
    let long_initcode = deadbeef_initcode.repeat(11);

    assert_eq!(
        hex0x(&create2_address(&zero, &zero_salt, &[0x00])),
        "0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38"
    );
    assert_eq!(
        hex0x(&create2_address(&deadbeef_deployer, &zero_salt, &[0x00])),
        "0xb928f69bb1d91cd65274e3c79d8986362984fda3"
    );
    assert_eq!(
        hex0x(&create2_address(&deadbeef_deployer, &feed_salt, &[0x00])),
        "0xd04116cdd17bebe565eb2422f2497e06cc1c9833"
    );
    assert_eq!(
        hex0x(&create2_address(&zero, &zero_salt, &deadbeef_initcode)),
        "0x70f2b2914a2a4b783faefb75f459a580616fcb5e"
    );
    assert_eq!(
        hex0x(&create2_address(
            &cafebabe_deployer,
            &cafebabe_salt,
            &deadbeef_initcode
        )),
        "0x60f3f640a8508fc6a86d45df051962668e1e8ac7"
    );
    assert_eq!(
        hex0x(&create2_address(
            &cafebabe_deployer,
            &cafebabe_salt,
            &long_initcode
        )),
        "0x1d8bfdc5d46dc4f61d6b6115972536ebe6a8854c"
    );
    assert_eq!(
        hex0x(&create2_address(&zero, &zero_salt, &[])),
        "0xe33c0c7f7df4809055c3eba6c09cfe4baf1bd9e0"
    );
}

#[test]
fn canonical_erc2470_address_and_create3_rlp_nonce_one_are_exact() {
    assert_eq!(
        hex0x(&ERC2470_DEPLOYER),
        "0x4e59b44847b379578588920ca78fbf26c0b4956c"
    );
    assert_eq!(
        CREATE3_PROXY_INITCODE,
        [
            0x67, 0x36, 0x3d, 0x3d, 0x37, 0x36, 0x3d, 0x34, 0xf0, 0x3d, 0x52, 0x60, 0x08, 0x60,
            0x18, 0xf3
        ]
    );
    let factory = parse_fixed_hex::<20>("deadbeef00000000000000000000000000000000");
    let salt =
        parse_fixed_hex::<32>("000000000000000000000000feed000000000000000000000000000000000000");
    let derived = derive_create3(&factory, &salt);
    assert_eq!(
        hex0x(&derived.proxy),
        "0xf944f8902a7d54737321198f4e1bba3eea29b9a4"
    );
    // RLP([proxy, nonce=1]) = 0xd6 || 0x94 || proxy || 0x01
    let mut rlp = [0u8; 23];
    rlp[0] = 0xd6;
    rlp[1] = 0x94;
    rlp[2..22].copy_from_slice(&derived.proxy);
    rlp[22] = 0x01;
    let hash = keccak256(&rlp);
    assert_eq!(&derived.final_address[..], &hash[12..]);
    assert_eq!(
        hex0x(&derived.final_address),
        "0x086e087a621828d86916fa89d0ad0dd4f0585545"
    );
}
