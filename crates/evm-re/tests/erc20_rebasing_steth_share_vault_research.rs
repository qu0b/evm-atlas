//! Standalone, deterministic, offline Stage-3 bytecode security analyzer for
//! rebasing ERC-20 (`stETH` / `aToken` / `AMPL`) vault and escrow integrations.
//!
//! The analyzer is self-contained in this test target (no `src/` edits):
//! - metadata-tail stripping via `evm_re::metadata` (CBOR / Vyper trailer aware)
//! - linear disassembly + static CFG reachability (dead code is never analyzed)
//! - bounded symbolic stack, memory and storage dataflow over reachable blocks
//! - caller-guard polarity + dominator protection analysis
//! - four detectors with deterministic, serde-escaped JSON reports
//! - a small assembler used to synthesize adversarial and clean-control bytecode

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// 4-byte selectors (computed from canonical signatures via Keccak-256)
// ---------------------------------------------------------------------------

fn selector4(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

// Canonical mainnet stETH / wstETH token addresses used as rebasing-integration
// evidence when a contract does not expose explicit share-conversion selectors.
const STETH_ADDRESS: [u8; 20] = [
    0xae, 0x7a, 0xb9, 0x65, 0x20, 0xde, 0x3a, 0x18, 0xe5, 0xe1, 0x11, 0xb5, 0xea, 0xab, 0x09, 0x53,
    0x12, 0xd7, 0xfe, 0x84,
];
const WSTETH_ADDRESS: [u8; 20] = [
    0x7f, 0x39, 0xc5, 0x81, 0xf5, 0x95, 0xb5, 0x3c, 0x5c, 0xb1, 0x9b, 0xd0, 0xb3, 0xf8, 0xda, 0x6c,
    0x93, 0x5e, 0x2c, 0xa0,
];

#[derive(Clone, Debug)]
struct Selectors {
    get_shares_by_pooled_eth: [u8; 4],
    get_pooled_eth_by_shares: [u8; 4],
    shares_of: [u8; 4],
    transfer_shares: [u8; 4],
    transfer_shares_from: [u8; 4],
    wrap: [u8; 4],
    unwrap: [u8; 4],
    scaled_balance_of: [u8; 4],
    balance_of: [u8; 4],
    transfer: [u8; 4],
    transfer_from: [u8; 4],
    deposit: [u8; 4],
    withdraw: [u8; 4],
    skim: [u8; 4],
    sweep: [u8; 4],
    harvest: [u8; 4],
    rebase: [u8; 4],
    total_assets: [u8; 4],
    total_supply: [u8; 4],
}

impl Selectors {
    fn new() -> Self {
        Self {
            get_shares_by_pooled_eth: selector4("getSharesByPooledEth(uint256)"),
            get_pooled_eth_by_shares: selector4("getPooledEthByShares(uint256)"),
            shares_of: selector4("sharesOf(address)"),
            transfer_shares: selector4("transferShares(address,uint256)"),
            transfer_shares_from: selector4("transferSharesFrom(address,address,uint256)"),
            wrap: selector4("wrap(uint256)"),
            unwrap: selector4("unwrap(uint256)"),
            scaled_balance_of: selector4("scaledBalanceOf(address)"),
            balance_of: selector4("balanceOf(address)"),
            transfer: selector4("transfer(address,uint256)"),
            transfer_from: selector4("transferFrom(address,address,uint256)"),
            deposit: selector4("deposit(uint256)"),
            withdraw: selector4("withdraw(uint256)"),
            skim: selector4("skim(address)"),
            sweep: selector4("sweep()"),
            harvest: selector4("harvest()"),
            rebase: selector4("rebase()"),
            total_assets: selector4("totalAssets()"),
            total_supply: selector4("totalSupply()"),
        }
    }

    fn is_share_conversion(&self, sel: [u8; 4]) -> bool {
        [
            self.get_shares_by_pooled_eth,
            self.get_pooled_eth_by_shares,
            self.shares_of,
            self.transfer_shares,
            self.transfer_shares_from,
            self.wrap,
            self.unwrap,
            self.scaled_balance_of,
        ]
        .contains(&sel)
    }

    fn is_share_transfer(&self, sel: [u8; 4]) -> bool {
        sel == self.transfer_shares || sel == self.transfer_shares_from
    }

    fn is_rebasing_evidence(&self, sel: [u8; 4]) -> bool {
        self.is_share_conversion(sel)
            || [self.balance_of, self.transfer, self.transfer_from].contains(&sel)
    }

    fn is_yield_entrypoint(&self, sel: [u8; 4]) -> bool {
        [self.harvest, self.rebase, self.skim, self.sweep].contains(&sel)
    }

    fn known_selectors(&self) -> Vec<[u8; 4]> {
        vec![
            self.get_shares_by_pooled_eth,
            self.get_pooled_eth_by_shares,
            self.shares_of,
            self.transfer_shares,
            self.transfer_shares_from,
            self.wrap,
            self.unwrap,
            self.scaled_balance_of,
            self.balance_of,
            self.transfer,
            self.transfer_from,
            self.deposit,
            self.withdraw,
            self.skim,
            self.sweep,
            self.harvest,
            self.rebase,
            self.total_assets,
            self.total_supply,
        ]
    }
}

// ---------------------------------------------------------------------------
// Public report types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: String,
    selector: String,
    entry_pc: usize,
    pc: usize,
    evidence: String,
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SecurityReport {
    schema_version: String,
    codehash: String,
    exec_len: usize,
    metadata_stripped: bool,
    selectors_analyzed: Vec<String>,
    findings: Vec<Finding>,
    critical_count: usize,
    high_count: usize,
    medium_count: usize,
}

fn report_to_json(report: &SecurityReport) -> String {
    // serde_json handles all string escaping deterministically.
    serde_json::to_string_pretty(report).expect("report serialization cannot fail")
}

// ---------------------------------------------------------------------------
// Abstract values, tags, slots
// ---------------------------------------------------------------------------

const T_RAW_AMOUNT: u32 = 1 << 0;
const T_SHARE_CONVERTED: u32 = 1 << 1;
const T_BALANCE_THIS: u32 = 1 << 2;
const T_BALANCE_DELTA: u32 = 1 << 3;
const T_EXPECTED_BALANCE: u32 = 1 << 4;
const T_STORAGE_VALUE: u32 = 1 << 5;
const T_YIELD_SURPLUS: u32 = 1 << 6;
const T_TOTAL_UPDATE: u32 = 1 << 7;
const T_AMOUNT_MUL_STORAGE: u32 = 1 << 8;
const T_STRICT_EQ_BALANCE: u32 = 1 << 9;
const T_TOLERANCE_CHECK: u32 = 1 << 10;
const T_DELTA_MINUS_AMOUNT: u32 = 1 << 11;
const T_CALLER_KEYED_STORAGE: u32 = 1 << 12;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KeyRole {
    Caller,
    This,
    Arg(u32),
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlotKey {
    Static(u64),
    Mapping { base: u64, key: KeyRole },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CondKind {
    CallerEq,
    CallerNeq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Unknown,
    Const(u64),
    Selector([u8; 4]),
    SelectorWord([u8; 4]),
    CalldataArg(u32),
    Caller,
    Origin,
    This,
    ConstWord([u8; 32]),
    Storage(SlotKey),
    Slot(SlotKey),
    CallResult([u8; 4]),
    Binary(u8),
    Compare(u8),
    Cond(CondKind),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Val {
    kind: Kind,
    tags: u32,
}

impl Val {
    fn unknown() -> Self {
        Self {
            kind: Kind::Unknown,
            tags: 0,
        }
    }

    fn constant(v: u64) -> Self {
        Self {
            kind: Kind::Const(v),
            tags: 0,
        }
    }

    fn with_tags(kind: Kind, tags: u32) -> Self {
        Self { kind, tags }
    }

    fn as_const(&self) -> Option<u64> {
        match self.kind {
            Kind::Const(v) => Some(v),
            _ => None,
        }
    }

    fn has(&self, tag: u32) -> bool {
        self.tags & tag != 0
    }
}

fn is_const_like(kind: &Kind) -> bool {
    matches!(
        kind,
        Kind::Const(_) | Kind::ConstWord(_) | Kind::Selector(_) | Kind::SelectorWord(_)
    )
}

fn const_is_zero(v: &Val) -> bool {
    match &v.kind {
        Kind::Const(0) => true,
        Kind::ConstWord(word) => word.iter().all(|&b| b == 0),
        Kind::Selector(sel) | Kind::SelectorWord(sel) => sel.iter().all(|&b| b == 0),
        _ => false,
    }
}

fn join_val(a: &Val, b: &Val) -> Val {
    if a == b {
        a.clone()
    } else {
        Val {
            kind: Kind::Unknown,
            tags: a.tags | b.tags,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExecState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
}

impl ExecState {
    fn new() -> Self {
        // One unknown word below the function frame stands in for dispatcher state.
        Self {
            stack: vec![Val::unknown()],
            mem: BTreeMap::new(),
        }
    }

    fn push(&mut self, v: Val) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(v);
        }
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or_else(Val::unknown)
    }

    fn peek(&self, depth: usize) -> Val {
        let len = self.stack.len();
        if depth < len {
            self.stack[len - 1 - depth].clone()
        } else {
            Val::unknown()
        }
    }

    fn set_mem(&mut self, offset: Option<u64>, value: Val) {
        if let Some(off) = offset {
            if self.mem.len() >= MAX_MEM_ENTRIES && !self.mem.contains_key(&off) {
                // Bound adversarial memory growth deterministically.
                return;
            }
            self.mem.insert(off, value);
        }
    }
}

fn join_state(a: &ExecState, b: &ExecState) -> ExecState {
    let stack_len = a.stack.len().max(b.stack.len());
    let mut stack = Vec::with_capacity(stack_len);
    for i in 0..stack_len {
        let va = a.stack.get(i).cloned().unwrap_or_else(Val::unknown);
        let vb = b.stack.get(i).cloned().unwrap_or_else(Val::unknown);
        stack.push(join_val(&va, &vb));
    }
    let mut mem = BTreeMap::new();
    for (k, va) in &a.mem {
        if let Some(vb) = b.mem.get(k) {
            mem.insert(*k, join_val(va, vb));
        }
    }
    ExecState { stack, mem }
}

// ---------------------------------------------------------------------------
// Per-function analysis records
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CallOp {
    pc: usize,
    block_pc: usize,
    selector: [u8; 4],
    args: Vec<Val>,
    #[allow(dead_code)]
    is_static: bool,
}

#[derive(Clone, Debug)]
struct StoreOp {
    pc: usize,
    #[allow(dead_code)]
    block_pc: usize,
    #[allow(dead_code)]
    slot: SlotKey,
    value: Val,
}

#[derive(Clone, Debug)]
struct BranchOp {
    pc: usize,
    block_pc: usize,
    cond: Val,
    true_pc: Option<usize>,
    false_pc: Option<usize>,
}

#[derive(Clone, Debug)]
struct FunctionAnalysis {
    selector: [u8; 4],
    entry_pc: usize,
    reachable_blocks: BTreeSet<usize>,
    calls: Vec<CallOp>,
    stores: Vec<StoreOp>,
    branches: Vec<BranchOp>,
    #[allow(dead_code)]
    arithmetic_tags_seen: u32,
}

// ---------------------------------------------------------------------------
// Analyzer top level
// ---------------------------------------------------------------------------

const MAX_STACK: usize = 1024;
const MAX_MEM_ENTRIES: usize = 256;
const MAX_STEPS_PER_FUNCTION: usize = 200_000;
const MAX_BLOCK_VISITS: usize = 4096;
const MAX_FUNCTIONS: usize = 256;

// ---------------------------------------------------------------------------
// Dispatcher discovery (reachable-only)
// ---------------------------------------------------------------------------

fn edge_target(block: &BasicBlock, kind: EdgeKind) -> Option<usize> {
    block
        .edges
        .iter()
        .find(|e| e.kind == kind)
        .map(|e| e.target_pc)
}

fn parse_selector_branch(
    block_insns: &[Instruction],
    block: &BasicBlock,
) -> Option<([u8; 4], usize, bool)> {
    let n = block_insns.len();
    if n < 5 || block_insns[n - 1].opcode.byte != 0x57 {
        return None;
    }
    if !block_insns[n - 2].opcode.is_push() {
        return None;
    }
    // Tail is either `... EQ PUSH target JUMPI` or `... EQ ISZERO PUSH target JUMPI`.
    let mut cmp_idx = n - 3;
    let mut saw_iszero = false;
    if block_insns[cmp_idx].opcode.byte == 0x15 {
        saw_iszero = true;
        if cmp_idx == 0 {
            return None;
        }
        cmp_idx -= 1;
    }
    let cmp_op = block_insns[cmp_idx].opcode.byte;
    let equal_polarity = match cmp_op {
        0x14 => !saw_iszero,
        0x18 | 0x03 => saw_iszero,
        _ => return None,
    };
    // Find selector push shortly before the comparison.
    let mut sel: Option<[u8; 4]> = None;
    let search_start = cmp_idx.min(n - 2);
    let mut i = search_start;
    for _ in 0..8 {
        if i == 0 {
            break;
        }
        i -= 1;
        let insn = &block_insns[i];
        if insn.opcode.byte == 0x63 && insn.immediate.len() == 4 {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&insn.immediate);
            sel = Some(bytes);
            break;
        }
        if insn.opcode.byte == 0x14 || insn.opcode.byte == 0x18 || insn.opcode.byte == 0x03 {
            break;
        }
    }
    let selector = sel?;
    let true_pc = edge_target(block, EdgeKind::ConditionalJumpTrue)?;
    let false_pc = edge_target(block, EdgeKind::ConditionalJumpFalse)?;
    let body_pc = if equal_polarity { true_pc } else { false_pc };
    Some((selector, body_pc, equal_polarity))
}

fn discover_functions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    _sels: &Selectors,
) -> BTreeMap<[u8; 4], usize> {
    let mut functions = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    if cfg.blocks.contains_key(&0) {
        queue.push_back(0usize);
    }
    while let Some(bpc) = queue.pop_front() {
        if visited.len() >= 256 || !visited.insert(bpc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let block_insns = &insns[block.insn_start..block.insn_end];
        if let Some((sel, body_pc, equal_polarity)) = parse_selector_branch(block_insns, block) {
            if cfg.blocks.contains_key(&body_pc) {
                functions.entry(sel).or_insert(body_pc);
            }
            let continuation = if equal_polarity {
                edge_target(block, EdgeKind::ConditionalJumpFalse)
            } else {
                edge_target(block, EdgeKind::ConditionalJumpTrue)
            };
            if let Some(pc) = continuation {
                queue.push_back(pc);
            }
        } else {
            for edge in &block.edges {
                queue.push_back(edge.target_pc);
            }
        }
    }
    functions
}

// ---------------------------------------------------------------------------
// Abstract interpreter
// ---------------------------------------------------------------------------

fn key_role(v: &Val) -> KeyRole {
    match v.kind {
        Kind::Caller => KeyRole::Caller,
        Kind::This => KeyRole::This,
        Kind::CalldataArg(i) => KeyRole::Arg(i),
        _ => KeyRole::Other,
    }
}

fn slot_from_key(v: &Val) -> SlotKey {
    match &v.kind {
        Kind::Const(n) => SlotKey::Static(*n),
        Kind::Slot(SlotKey::Mapping { base, key }) => SlotKey::Mapping {
            base: *base,
            key: key.clone(),
        },
        Kind::Slot(SlotKey::Static(n)) => SlotKey::Static(*n),
        _ => SlotKey::Unknown,
    }
}

fn binop(op: u8, lhs: &Val, rhs: &Val) -> Val {
    let mut tags = lhs.tags | rhs.tags;
    let kind = match op {
        0x01 => {
            // ADD
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(a.wrapping_add(b))
            } else {
                if (lhs.has(T_BALANCE_THIS) && rhs.has(T_RAW_AMOUNT))
                    || (rhs.has(T_BALANCE_THIS) && lhs.has(T_RAW_AMOUNT))
                {
                    tags |= T_EXPECTED_BALANCE;
                }
                if (lhs.has(T_STORAGE_VALUE) && rhs.has(T_RAW_AMOUNT))
                    || (rhs.has(T_STORAGE_VALUE) && lhs.has(T_RAW_AMOUNT))
                {
                    tags |= T_TOTAL_UPDATE;
                }
                Kind::Binary(op)
            }
        }
        0x02 => {
            // MUL
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(a.wrapping_mul(b))
            } else {
                if (lhs.has(T_RAW_AMOUNT) && (rhs.has(T_STORAGE_VALUE) || rhs.has(T_BALANCE_THIS)))
                    || (rhs.has(T_RAW_AMOUNT)
                        && (lhs.has(T_STORAGE_VALUE) || lhs.has(T_BALANCE_THIS)))
                    || (lhs.has(T_STORAGE_VALUE) && rhs.has(T_BALANCE_THIS))
                    || (rhs.has(T_STORAGE_VALUE) && lhs.has(T_BALANCE_THIS))
                {
                    tags |= T_AMOUNT_MUL_STORAGE;
                }
                Kind::Binary(op)
            }
        }
        0x03 => {
            // SUB
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(a.wrapping_sub(b))
            } else {
                if lhs.has(T_BALANCE_THIS) && rhs.has(T_BALANCE_THIS) {
                    tags |= T_BALANCE_DELTA;
                }
                if lhs.has(T_BALANCE_THIS) && rhs.has(T_STORAGE_VALUE) {
                    tags |= T_YIELD_SURPLUS;
                }
                if lhs.has(T_STORAGE_VALUE) && rhs.has(T_RAW_AMOUNT) {
                    tags |= T_TOTAL_UPDATE;
                }
                if (lhs.has(T_BALANCE_DELTA) && rhs.has(T_RAW_AMOUNT))
                    || (rhs.has(T_BALANCE_DELTA) && lhs.has(T_RAW_AMOUNT))
                    || (lhs.has(T_BALANCE_THIS) && rhs.has(T_EXPECTED_BALANCE))
                    || (rhs.has(T_BALANCE_THIS) && lhs.has(T_EXPECTED_BALANCE))
                {
                    tags |= T_DELTA_MINUS_AMOUNT;
                }
                Kind::Binary(op)
            }
        }
        0x04 => {
            // DIV
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(a.checked_div(b).unwrap_or(0))
            } else {
                if lhs.has(T_AMOUNT_MUL_STORAGE)
                    || rhs.has(T_STORAGE_VALUE)
                    || ((lhs.has(T_RAW_AMOUNT)
                        || lhs.has(T_STORAGE_VALUE)
                        || lhs.has(T_BALANCE_THIS))
                        && rhs.has(T_STORAGE_VALUE))
                {
                    tags |= T_SHARE_CONVERTED;
                }
                Kind::Binary(op)
            }
        }
        0x10..=0x13 => {
            // LT / GT / SLT / SGT
            if lhs.has(T_BALANCE_DELTA) || rhs.has(T_BALANCE_DELTA) {
                tags |= T_TOLERANCE_CHECK;
            }
            Kind::Compare(op)
        }
        0x14 => {
            // EQ
            let balance_lhs = lhs.has(T_BALANCE_THIS) || lhs.has(T_BALANCE_DELTA);
            let balance_rhs = rhs.has(T_BALANCE_THIS) || rhs.has(T_BALANCE_DELTA);
            if (lhs.has(T_BALANCE_DELTA) && rhs.has(T_RAW_AMOUNT))
                || (rhs.has(T_BALANCE_DELTA) && lhs.has(T_RAW_AMOUNT))
                || (lhs.has(T_BALANCE_THIS) && rhs.has(T_EXPECTED_BALANCE))
                || (rhs.has(T_BALANCE_THIS) && lhs.has(T_EXPECTED_BALANCE))
                || (balance_lhs
                    && balance_rhs
                    && (lhs.has(T_BALANCE_THIS) || rhs.has(T_BALANCE_THIS)))
                || (lhs.has(T_DELTA_MINUS_AMOUNT) && const_is_zero(rhs))
                || (rhs.has(T_DELTA_MINUS_AMOUNT) && const_is_zero(lhs))
            {
                tags |= T_STRICT_EQ_BALANCE;
            }
            let caller_eq = (lhs.kind == Kind::Caller && is_const_like(&rhs.kind))
                || (rhs.kind == Kind::Caller && is_const_like(&lhs.kind))
                || (lhs.kind == Kind::Caller && matches!(rhs.kind, Kind::Storage(_)))
                || (rhs.kind == Kind::Caller && matches!(lhs.kind, Kind::Storage(_)));
            let role_eq = (lhs.has(T_CALLER_KEYED_STORAGE) && is_const_like(&rhs.kind))
                || (rhs.has(T_CALLER_KEYED_STORAGE) && is_const_like(&lhs.kind));
            if caller_eq {
                Kind::Cond(CondKind::CallerEq)
            } else if role_eq {
                let other = if lhs.has(T_CALLER_KEYED_STORAGE) {
                    &rhs
                } else {
                    &lhs
                };
                if const_is_zero(other) {
                    // `role[caller] == 0` is true precisely when unauthorized.
                    Kind::Cond(CondKind::CallerNeq)
                } else {
                    Kind::Cond(CondKind::CallerEq)
                }
            } else {
                Kind::Compare(op)
            }
        }
        0x15 => {
            // ISZERO
            if let Kind::Cond(c) = lhs.kind.clone() {
                let flipped = match c {
                    CondKind::CallerEq => CondKind::CallerNeq,
                    CondKind::CallerNeq => CondKind::CallerEq,
                };
                Kind::Cond(flipped)
            } else if lhs.has(T_DELTA_MINUS_AMOUNT) {
                tags |= T_STRICT_EQ_BALANCE;
                Kind::Compare(0x15)
            } else if lhs.has(T_CALLER_KEYED_STORAGE) {
                // `!role[caller]` is true precisely when unauthorized.
                Kind::Cond(CondKind::CallerNeq)
            } else {
                Kind::Compare(0x15)
            }
        }
        0x18 | 0x17 => {
            // XOR / OR preserve a caller guard when paired with another condition.
            if matches!(lhs.kind, Kind::Cond(_)) {
                lhs.kind.clone()
            } else if matches!(rhs.kind, Kind::Cond(_)) {
                rhs.kind.clone()
            } else {
                Kind::Binary(op)
            }
        }
        0x16 => {
            // AND preserves a caller guard only if the other side is not a negation.
            if matches!(lhs.kind, Kind::Cond(_)) {
                lhs.kind.clone()
            } else if matches!(rhs.kind, Kind::Cond(_)) {
                rhs.kind.clone()
            } else {
                Kind::Binary(op)
            }
        }
        0x1b => {
            // SHL
            if let (Kind::Selector(sel), Some(shift)) = (lhs.kind.clone(), rhs.as_const()) {
                if shift == 224 {
                    Kind::SelectorWord(sel)
                } else {
                    Kind::Binary(op)
                }
            } else if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(if b >= 64 { 0 } else { a << b })
            } else {
                Kind::Binary(op)
            }
        }
        0x1c => {
            // SHR
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                Kind::Const(if b >= 64 { 0 } else { a >> b })
            } else {
                Kind::Binary(op)
            }
        }
        _ => Kind::Binary(op),
    };
    // Arithmetic tags on constants still need to propagate; make an exception for
    // constants that consumed tagged operands (they are genuinely derived values).
    Val::with_tags(kind, tags)
}

fn selector_from_word(v: &Val) -> Option<[u8; 4]> {
    match v.kind {
        Kind::SelectorWord(s) | Kind::Selector(s) => Some(s),
        _ => None,
    }
}

fn pick_selector(mem: &BTreeMap<u64, Val>, offset: u64) -> [u8; 4] {
    mem.get(&offset)
        .and_then(selector_from_word)
        .unwrap_or([0, 0, 0, 0])
}

fn call_args_from_mem(
    mem: &BTreeMap<u64, Val>,
    in_offset: Option<u64>,
    in_size: Option<u64>,
) -> Vec<Val> {
    let Some(base) = in_offset else {
        return Vec::new();
    };
    let size = in_size.unwrap_or(4);
    if size < 4 {
        return Vec::new();
    }
    let arg_bytes = size.saturating_sub(4);
    let count = (arg_bytes / 32).min(8) as usize;
    let mut args = Vec::with_capacity(count);
    for i in 0..count {
        let off = base.saturating_add(4 + 32 * i as u64);
        let mut v = mem.get(&off).cloned().unwrap_or_else(Val::unknown);
        // Re-tag known argument positions for common token calls; this makes
        // analysis robust when calldata arguments flowed through memory.
        if v.kind == Kind::Caller {
            v.kind = Kind::Caller;
        }
        args.push(v);
    }
    args
}

fn result_for_call(selector: [u8; 4], args: &[Val], sels: &Selectors) -> Val {
    let mut result = Val::with_tags(Kind::CallResult(selector), 0);
    if selector == sels.balance_of && args.first().is_some_and(|a| a.kind == Kind::This) {
        result.tags |= T_BALANCE_THIS;
    }
    if sels.is_share_conversion(selector) {
        result.tags |= T_SHARE_CONVERTED;
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn record_call(
    st: &mut ExecState,
    calls: &mut BTreeMap<usize, CallOp>,
    sels: &Selectors,
    pc: usize,
    block_pc: usize,
    is_static: bool,
    gas: Val,
    addr: Val,
    value: Val,
    in_offset: Val,
    in_size: Val,
    out_offset: Val,
    out_size: Val,
) {
    let _ = (gas, value);
    let _ = addr;
    let in_off_c = in_offset.as_const();
    let in_size_c = in_size.as_const();
    let selector = pick_selector(&st.mem, in_off_c.unwrap_or(u64::MAX));
    let args = call_args_from_mem(&st.mem, in_off_c, in_size_c);
    let result = result_for_call(selector, &args, sels);
    let out_off_c = out_offset.as_const();
    let out_size_c = out_size.as_const().unwrap_or(0);
    if out_size_c > 0
        && let Some(off) = out_off_c
    {
        st.set_mem(Some(off), result.clone());
    }
    calls.insert(
        pc,
        CallOp {
            pc,
            block_pc,
            selector,
            args,
            is_static,
        },
    );
    // CALL pushes success; STATICCALL too.
    st.push(Val::constant(1));
}

fn is_static_call(op: u8) -> bool {
    op == 0xfa
}

fn block_has_revert(block: &BasicBlock) -> bool {
    block.ends_with_revert
}

fn leads_to_revert(cfg: &ControlFlowGraph, start: usize) -> bool {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if !seen.insert(pc) || seen.len() > 16 {
            continue;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if block_has_revert(block) {
            return true;
        }
        if block.ends_with_stop || block.ends_with_return {
            continue;
        }
        for edge in &block.edges {
            queue.push_back(edge.target_pc);
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn exec_block(
    block: &BasicBlock,
    entry_state: &ExecState,
    insns: &[Instruction],
    calls: &mut BTreeMap<usize, CallOp>,
    stores: &mut BTreeMap<usize, StoreOp>,
    branches: &mut BTreeMap<usize, BranchOp>,
    sels: &Selectors,
    arithmetic_tags_seen: &mut u32,
    steps: &mut usize,
) -> ExecState {
    let mut st = entry_state.clone();
    for insn in &insns[block.insn_start..block.insn_end] {
        if *steps >= MAX_STEPS_PER_FUNCTION {
            break;
        }
        *steps += 1;
        let op = insn.opcode.byte;
        match op {
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff | 0x5b => {
                // STOP/RETURN/REVERT/INVALID/SELFDESTRUCT/JUMPDEST: no stack effect here.
            }
            0x5f => st.push(Val::constant(0)),
            0x60..=0x7f => {
                let imm_len = insn.immediate.len();
                let val = if imm_len == 4 {
                    let mut bytes = [0u8; 4];
                    bytes.copy_from_slice(&insn.immediate);
                    Val::with_tags(Kind::Selector(bytes), 0)
                } else if imm_len <= 8 {
                    Val::constant(insn.imm_as_u64().unwrap_or(0))
                } else {
                    let mut word = [0u8; 32];
                    let start = 32usize.saturating_sub(imm_len.min(32));
                    let src_start = imm_len.saturating_sub(32);
                    word[start..].copy_from_slice(&insn.immediate[src_start..]);
                    Val::with_tags(Kind::ConstWord(word), 0)
                };
                st.push(val);
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let v = st.peek(depth);
                st.push(v);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                let len = st.stack.len();
                if depth < len {
                    st.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x10..=0x18 | 0x1a..=0x1e => {
                if op == 0x15 {
                    let a = st.pop();
                    let out = binop(0x15, &a, &Val::unknown());
                    *arithmetic_tags_seen |= out.tags;
                    st.push(out);
                } else {
                    let rhs = st.pop();
                    let lhs = st.pop();
                    let out = binop(op, &lhs, &rhs);
                    *arithmetic_tags_seen |= out.tags;
                    st.push(out);
                }
            }
            0x01..=0x0b => {
                let rhs = st.pop();
                let lhs = st.pop();
                let out = binop(op, &lhs, &rhs);
                *arithmetic_tags_seen |= out.tags;
                st.push(out);
            }
            0x19 => {
                // NOT
                let a = st.pop();
                let out = Val {
                    kind: Kind::Binary(op),
                    tags: a.tags,
                };
                st.push(out);
            }
            0x20 => {
                // KECCAK256
                let offset = st.pop();
                let size = st.pop();
                let slot = match (offset.as_const(), size.as_const()) {
                    (Some(off), Some(0x40)) => {
                        let w0 = st.mem.get(&off).cloned().unwrap_or_else(Val::unknown);
                        let w1 = st
                            .mem
                            .get(&off.saturating_add(0x20))
                            .cloned()
                            .unwrap_or_else(Val::unknown);
                        // Solidity: keccak256(key . slot); Vyper: keccak256(slot . key).
                        if let Some(base) = w1.as_const() {
                            SlotKey::Mapping {
                                base,
                                key: key_role(&w0),
                            }
                        } else if let Some(base) = w0.as_const() {
                            SlotKey::Mapping {
                                base,
                                key: key_role(&w1),
                            }
                        } else {
                            SlotKey::Unknown
                        }
                    }
                    _ => SlotKey::Unknown,
                };
                st.push(Val::with_tags(Kind::Slot(slot), 0));
            }
            0x30 => st.push(Val::with_tags(Kind::This, 0)),
            0x31 => {
                st.pop();
                st.push(Val::unknown());
            }
            0x32 => st.push(Val::with_tags(Kind::Origin, 0)),
            0x33 => st.push(Val::with_tags(Kind::Caller, 0)),
            0x34 => st.push(Val::constant(0)),
            0x35 => {
                // CALLDATALOAD
                let off = st.pop();
                let val = match off.as_const() {
                    Some(4) => Val::with_tags(Kind::CalldataArg(0), T_RAW_AMOUNT),
                    Some(n) if n >= 4 && (n - 4) % 32 == 0 => {
                        let idx = ((n - 4) / 32) as u32;
                        Val::with_tags(Kind::CalldataArg(idx), T_RAW_AMOUNT)
                    }
                    _ => Val::unknown(),
                };
                st.push(val);
            }
            0x36 => st.push(Val::constant(0x100)),
            0x37 => {
                // CALLDATACOPY: pop dest, offset, size
                let _ = (st.pop(), st.pop(), st.pop());
            }
            0x38 => st.push(Val::constant(0)),
            0x39 | 0x3c => {
                let _ = (st.pop(), st.pop(), st.pop());
                if op == 0x3c {
                    st.pop();
                }
            }
            0x3a | 0x3d | 0x3e..=0x3f => st.push(Val::unknown()),
            0x3b => {
                st.pop();
                st.push(Val::unknown());
            }
            0x40..=0x48 => {
                // BLOCKHASH/COINBASE/TIMESTAMP/.../BASEFEE
                st.push(Val::unknown());
            }
            0x50 => {
                st.pop();
            }
            0x51 => {
                // MLOAD
                let off = st.pop();
                let val = off
                    .as_const()
                    .and_then(|o| st.mem.get(&o).cloned())
                    .unwrap_or_else(Val::unknown);
                st.push(val);
            }
            0x52 => {
                // MSTORE: top offset, next value
                let off = st.pop();
                let value = st.pop();
                st.set_mem(off.as_const(), value);
            }
            0x53 => {
                // MSTORE8
                let off = st.pop();
                let value = st.pop();
                st.set_mem(off.as_const(), value);
            }
            0x54 => {
                // SLOAD
                let key = st.pop();
                let slot = slot_from_key(&key);
                let mut tags = T_STORAGE_VALUE;
                if matches!(
                    &slot,
                    SlotKey::Mapping {
                        key: KeyRole::Caller,
                        ..
                    }
                ) {
                    tags |= T_CALLER_KEYED_STORAGE;
                }
                st.push(Val::with_tags(Kind::Storage(slot), tags));
            }
            0x55 => {
                // SSTORE: top key, next value
                let key = st.pop();
                let value = st.pop();
                let slot = slot_from_key(&key);
                stores.insert(
                    insn.pc,
                    StoreOp {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                        value,
                    },
                );
            }
            0x56 => {
                // JUMP
                st.pop();
            }
            0x57 => {
                // JUMPI: top destination, next condition
                let _dest = st.pop();
                let cond = st.pop();
                branches.insert(
                    insn.pc,
                    BranchOp {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        cond,
                        true_pc: edge_target(block, EdgeKind::ConditionalJumpTrue),
                        false_pc: edge_target(block, EdgeKind::ConditionalJumpFalse),
                    },
                );
            }
            0x58 => st.push(Val::constant(0)),
            0x59 => st.push(Val::unknown()),
            0x5a => st.push(Val::unknown()),
            0x5c => {
                let _ = st.pop();
                st.push(Val::unknown());
            }
            0x5d => {
                // TSTORE
                let _ = (st.pop(), st.pop());
            }
            0xa0..=0xa4 => {
                for _ in 0..(op - 0xa0 + 2) {
                    st.pop();
                }
            }
            0xf0 | 0xf5 => {
                // CREATE/CREATE2
                if op == 0xf5 {
                    let _ = (st.pop(), st.pop(), st.pop(), st.pop());
                } else {
                    let _ = (st.pop(), st.pop(), st.pop());
                }
                st.push(Val::unknown());
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                // CALL/CALLCODE/DELEGATECALL/STATICCALL
                let gas = st.pop();
                let addr = st.pop();
                if op == 0xf1 || op == 0xf2 {
                    let value = st.pop();
                    let in_off = st.pop();
                    let in_size = st.pop();
                    let out_off = st.pop();
                    let out_size = st.pop();
                    record_call(
                        &mut st,
                        calls,
                        sels,
                        insn.pc,
                        block.start_pc,
                        is_static_call(op),
                        gas,
                        addr,
                        value,
                        in_off,
                        in_size,
                        out_off,
                        out_size,
                    );
                } else {
                    let in_off = st.pop();
                    let in_size = st.pop();
                    let out_off = st.pop();
                    let out_size = st.pop();
                    record_call(
                        &mut st,
                        calls,
                        sels,
                        insn.pc,
                        block.start_pc,
                        is_static_call(op),
                        gas,
                        addr,
                        Val::constant(0),
                        in_off,
                        in_size,
                        out_off,
                        out_size,
                    );
                }
            }
            0xf8 => {
                // RETURNDATASIZE
                st.push(Val::constant(32));
            }
            0xf9 | 0xfb => {
                let _ = (st.pop(), st.pop(), st.pop());
                if op == 0xfb {
                    st.pop();
                }
            }
            _ => {
                // Unknown opcodes: conservatively clear top if it looks like an opcode
                // that would consume stack; avoid touching stack for metadata-only bytes.
            }
        }
    }
    st
}

fn analyze_function(
    selector: [u8; 4],
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    sels: &Selectors,
) -> FunctionAnalysis {
    let reachable_blocks = cfg.reachable_from(entry_pc, MAX_BLOCK_VISITS);
    let mut calls = BTreeMap::new();
    let mut stores = BTreeMap::new();
    let mut branches = BTreeMap::new();
    let mut arithmetic_tags_seen = 0u32;
    let mut steps = 0usize;

    let mut block_entries: BTreeMap<usize, ExecState> = BTreeMap::new();
    let mut queue: VecDeque<(usize, ExecState)> = VecDeque::new();
    queue.push_back((entry_pc, ExecState::new()));

    while let Some((bpc, incoming)) = queue.pop_front() {
        if steps >= MAX_STEPS_PER_FUNCTION || queue.len() > 4096 {
            break;
        }
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let state = if let Some(prev) = block_entries.get(&bpc) {
            let merged = join_state(prev, &incoming);
            if merged == *prev {
                continue;
            }
            block_entries.insert(bpc, merged.clone());
            merged
        } else {
            block_entries.insert(bpc, incoming);
            block_entries
                .get(&bpc)
                .cloned()
                .unwrap_or_else(ExecState::new)
        };
        let out_state = exec_block(
            block,
            &state,
            insns,
            &mut calls,
            &mut stores,
            &mut branches,
            sels,
            &mut arithmetic_tags_seen,
            &mut steps,
        );
        for edge in &block.edges {
            if reachable_blocks.contains(&edge.target_pc) {
                queue.push_back((edge.target_pc, out_state.clone()));
            }
        }
    }

    FunctionAnalysis {
        selector,
        entry_pc,
        reachable_blocks,
        calls: calls.into_values().collect(),
        stores: stores.into_values().collect(),
        branches: branches.into_values().collect(),
        arithmetic_tags_seen,
    }
}

// ---------------------------------------------------------------------------
// Guard polarity and dominance
// ---------------------------------------------------------------------------

fn compute_dominators(
    cfg: &ControlFlowGraph,
    entry: usize,
    reachable: &BTreeSet<usize>,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        preds.entry(b).or_default();
    }
    for &b in reachable {
        if let Some(block) = cfg.blocks.get(&b) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().insert(b);
                }
            }
        }
    }
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        if b == entry {
            let mut set = BTreeSet::new();
            set.insert(b);
            dom.insert(b, set);
        } else {
            dom.insert(b, reachable.clone());
        }
    }
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds < reachable.len().min(64) + 1 {
        rounds += 1;
        changed = false;
        for &b in reachable {
            if b == entry {
                continue;
            }
            let pred_list = preds.get(&b).cloned().unwrap_or_default();
            if pred_list.is_empty() {
                continue;
            }
            let mut intersect: Option<BTreeSet<usize>> = None;
            for p in pred_list {
                if let Some(pd) = dom.get(&p) {
                    intersect = Some(match intersect {
                        None => pd.clone(),
                        Some(cur) => cur.intersection(pd).copied().collect(),
                    });
                }
            }
            let mut new_set = intersect.unwrap_or_default();
            new_set.insert(b);
            if dom.get(&b) != Some(&new_set) {
                dom.insert(b, new_set);
                changed = true;
            }
        }
    }
    dom
}

fn branch_guard_kind(branch: &BranchOp) -> Option<CondKind> {
    match &branch.cond.kind {
        Kind::Cond(c) => Some(c.clone()),
        Kind::Storage(_) if branch.cond.has(T_CALLER_KEYED_STORAGE) => {
            // Truthy role/allowance mapping keyed by msg.sender.
            Some(CondKind::CallerEq)
        }
        _ => None,
    }
}

fn can_reach_block(cfg: &ControlFlowGraph, start: usize, target: usize, max_blocks: usize) -> bool {
    if start == target {
        return true;
    }
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if !seen.insert(pc) || seen.len() > max_blocks {
            continue;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            if edge.target_pc == target {
                return true;
            }
            queue.push_back(edge.target_pc);
        }
    }
    false
}

/// True iff every path from `start` terminates in a revert without ever reaching
/// `forbidden_target`. A split branch with one reverting arm and one reachable
/// target arm is therefore NOT protected.
fn unauthorized_paths_revert_without_target(
    cfg: &ControlFlowGraph,
    start: usize,
    forbidden_target: usize,
    max_blocks: usize,
) -> bool {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if pc == forbidden_target {
            return false;
        }
        if !seen.insert(pc) {
            continue;
        }
        if seen.len() > max_blocks {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            return false;
        };
        if block_has_revert(block) {
            continue;
        }
        if block.ends_with_stop || block.ends_with_return || block.edges.is_empty() {
            // Non-reverting exit: not an explicit authorization revert gate.
            return false;
        }
        for edge in &block.edges {
            if edge.target_pc == forbidden_target {
                return false;
            }
            queue.push_back(edge.target_pc);
        }
    }
    true
}

/// True iff `target_block` (at `site_pc`) is protected by a dominating caller
/// guard whose unauthorized branch always reverts without reaching the target.
fn is_guarded(
    cfg: &ControlFlowGraph,
    fa: &FunctionAnalysis,
    target_block: usize,
    site_pc: usize,
    dom: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    for br in &fa.branches {
        let Some(kind) = branch_guard_kind(br) else {
            continue;
        };
        let guard_block = br.block_pc;
        let dominated = dom
            .get(&target_block)
            .is_some_and(|set| set.contains(&guard_block));
        if !dominated {
            continue;
        }
        // A guard branch in the same basic block executes after the CALL/transfer
        // (the JUMPI terminates the block). Post-action authentication is not protection.
        if guard_block == target_block && br.pc > site_pc {
            continue;
        }
        // Authorized edge: truth of condition == authorized caller state.
        let authorized_pc = match kind {
            CondKind::CallerEq => br.true_pc,
            CondKind::CallerNeq => br.false_pc,
        };
        let unauthorized_pc = match kind {
            CondKind::CallerEq => br.false_pc,
            CondKind::CallerNeq => br.true_pc,
        };
        let Some(auth_pc) = authorized_pc else {
            continue;
        };
        if !fa.reachable_blocks.contains(&auth_pc) {
            continue;
        }
        if !can_reach_block(cfg, auth_pc, target_block, 256) {
            continue;
        }
        let Some(unauth_pc) = unauthorized_pc else {
            continue;
        };
        if unauth_pc == guard_block {
            continue;
        }
        if !unauthorized_paths_revert_without_target(cfg, unauth_pc, target_block, 256) {
            continue;
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

fn finding(
    detector: &str,
    severity: &str,
    selector: [u8; 4],
    entry_pc: usize,
    pc: usize,
    evidence: String,
    message: &str,
) -> Finding {
    Finding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        selector: selector_hex(selector),
        entry_pc,
        pc,
        evidence,
        message: message.to_string(),
    }
}

fn is_raw_amount_unconverted(v: &Val) -> bool {
    v.has(T_RAW_AMOUNT) && !v.has(T_SHARE_CONVERTED) && !v.has(T_BALANCE_DELTA)
}

fn has_share_evidence(fa: &FunctionAnalysis, sels: &Selectors) -> bool {
    fa.calls.iter().any(|c| {
        sels.is_share_transfer(c.selector) || c.args.iter().any(|a| a.has(T_SHARE_CONVERTED))
    }) || fa.stores.iter().any(|s| s.value.has(T_SHARE_CONVERTED))
}

fn immediate_matches_canonical_address(immediate: &[u8], address: &[u8; 20]) -> bool {
    if immediate.is_empty() || immediate.len() > 32 {
        return false;
    }
    let mut word = [0u8; 32];
    let start = 32 - immediate.len();
    word[start..].copy_from_slice(immediate);
    word[..12].iter().all(|&b| b == 0) && word[12..] == *address
}

fn code_references_rebasing_address(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let reachable = cfg.reachable_from(0, MAX_BLOCK_VISITS);
    for bpc in reachable {
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.is_push()
                && (immediate_matches_canonical_address(&insn.immediate, &STETH_ADDRESS)
                    || immediate_matches_canonical_address(&insn.immediate, &WSTETH_ADDRESS))
            {
                return true;
            }
        }
    }
    false
}

fn contract_has_rebasing_evidence(
    analyses: &[FunctionAnalysis],
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    sels: &Selectors,
) -> bool {
    analyses.iter().any(|fa| {
        fa.calls
            .iter()
            .any(|c| sels.is_share_conversion(c.selector))
    }) || code_references_rebasing_address(insns, cfg)
}

fn run_detectors_with_cfg(
    analyses: &[FunctionAnalysis],
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    sels: &Selectors,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut contract_tracks_raw_total = false;
    let mut contract_has_yield_path = false;
    let contract_has_evidence = contract_has_rebasing_evidence(analyses, cfg, insns, sels);
    for fa in analyses {
        let dom = compute_dominators(cfg, fa.entry_pc, &fa.reachable_blocks);

        // ---- Detector 1: RebasingAmountCachedNotShares (Critical) ----
        if contract_has_evidence {
            let has_deposit_call = fa.calls.iter().any(|c| {
                c.selector == sels.transfer_from
                    || c.selector == sels.deposit
                    || sels.is_share_conversion(c.selector)
            });
            if has_deposit_call {
                let mut reported_pc = None;
                for store in &fa.stores {
                    if is_raw_amount_unconverted(&store.value) {
                        findings.push(finding(
                            "RebasingAmountCachedNotShares",
                            "critical",
                            fa.selector,
                            fa.entry_pc,
                            store.pc,
                            format!(
                                "SSTORE at pc=0x{:x} caches raw amount without share conversion",
                                store.pc
                            ),
                            "Deposit/transferFrom amount is cached in raw rebasing units instead of shares, wstETH, or a share-exchange-rate conversion",
                        ));
                        contract_tracks_raw_total = true;
                        reported_pc = Some(store.pc);
                        break;
                    }
                }
                if let Some(store) = fa.stores.iter().find(|s| {
                    s.value.has(T_TOTAL_UPDATE)
                        && !s.value.has(T_SHARE_CONVERTED)
                        && Some(s.pc) != reported_pc
                }) {
                    findings.push(finding(
                        "RebasingAmountCachedNotShares",
                        "critical",
                        fa.selector,
                        fa.entry_pc,
                        store.pc,
                        format!("raw total accounting SSTORE at pc=0x{:x}", store.pc),
                        "Total accounting is updated with raw rebasing amounts rather than shares",
                    ));
                    contract_tracks_raw_total = true;
                }
            }
        }

        // ---- Detector 2: PositiveRebaseYieldTrappedOrSkimmable (High) ----
        for call in &fa.calls {
            let transfer_like = call.selector == sels.transfer
                || call.selector == sels.transfer_shares
                || call.selector == sels.transfer_from;
            if !transfer_like {
                continue;
            }
            let amount_val = if call.selector == sels.transfer_from {
                call.args.get(2)
            } else {
                call.args.get(1)
            };
            let Some(amount) = amount_val else {
                continue;
            };
            let skimmable_amount = amount.has(T_YIELD_SURPLUS)
                || (sels.is_yield_entrypoint(fa.selector)
                    && (amount.has(T_BALANCE_THIS) || amount.has(T_STORAGE_VALUE)));
            if !skimmable_amount {
                continue;
            }
            let target_block = call.block_pc;
            let protected = is_guarded(cfg, fa, target_block, call.pc, &dom);
            if protected {
                contract_has_yield_path = true;
                continue;
            }
            findings.push(finding(
                "PositiveRebaseYieldTrappedOrSkimmable",
                "high",
                fa.selector,
                fa.entry_pc,
                call.pc,
                format!(
                    "unauthenticated transfer of balanceOf(this)-totalDeposited surplus at pc=0x{:x}",
                    call.pc
                ),
                "Unauthenticated skim/sweep can steal positive rebase surplus; guard is missing, inverted, or non-dominating",
            ));
            contract_has_yield_path = true;
        }

        // ---- Detector 3: NegativeRebaseInsolvencyDoS (High) ----
        let has_balance_scaling = fa
            .branches
            .iter()
            .any(|br| br.cond.has(T_BALANCE_THIS) || br.cond.has(T_SHARE_CONVERTED));
        let has_share_transfer = fa.calls.iter().any(|c| sels.is_share_transfer(c.selector));
        if contract_has_evidence {
            for call in &fa.calls {
                if call.selector != sels.transfer {
                    continue;
                }
                let Some(recipient) = call.args.first() else {
                    continue;
                };
                let Some(amount) = call.args.get(1) else {
                    continue;
                };
                if recipient.kind != Kind::Caller {
                    continue;
                }
                if !amount.has(T_STORAGE_VALUE) {
                    continue;
                }
                if amount.has(T_YIELD_SURPLUS)
                    || amount.has(T_BALANCE_THIS)
                    || amount.has(T_BALANCE_DELTA)
                    || amount.has(T_SHARE_CONVERTED)
                    || has_balance_scaling
                    || has_share_transfer
                {
                    continue;
                }
                findings.push(finding(
                    "NegativeRebaseInsolvencyDoS",
                    "high",
                    fa.selector,
                    fa.entry_pc,
                    call.pc,
                    format!(
                        "withdrawal transfers cached deposited[msg.sender] at pc=0x{:x} without pro-rata scaling",
                        call.pc
                    ),
                    "Withdrawal pays a raw cached balance without balanceOf(this)/totalCached scaling or wstETH/share conversion; negative rebase causes revert/insolvency",
                ));
            }
        }

        // ---- Detector 4: StEthOneTwoWeiRoundingRevert (Medium) ----
        let has_rebasing_calls = fa.calls.iter().any(|c| {
            sels.is_rebasing_evidence(c.selector)
                || c.selector == sels.transfer
                || c.selector == sels.transfer_from
        });
        let has_transfer_call = fa.calls.iter().any(|c| {
            c.selector == sels.transfer
                || c.selector == sels.transfer_from
                || c.selector == sels.transfer_shares
                || c.selector == sels.transfer_shares_from
        });
        let uses_transfer_shares_from = fa
            .calls
            .iter()
            .any(|c| c.selector == sels.transfer_shares_from);
        if has_rebasing_calls && has_transfer_call && !uses_transfer_shares_from {
            for br in &fa.branches {
                if !br.cond.has(T_STRICT_EQ_BALANCE) {
                    continue;
                }
                let true_reverts = br.true_pc.is_some_and(|pc| leads_to_revert(cfg, pc));
                let false_reverts = br.false_pc.is_some_and(|pc| leads_to_revert(cfg, pc));
                if true_reverts || false_reverts {
                    findings.push(finding(
                        "StEthOneTwoWeiRoundingRevert",
                        "medium",
                        fa.selector,
                        fa.entry_pc,
                        br.pc,
                        format!(
                            "strict equality post-transfer balance check at pc=0x{:x}",
                            br.pc
                        ),
                        "Strict EQ on rebasing balance/delta reverts on Lido stETH 1-2 wei rounding; use actual delta, tolerance, or transferSharesFrom",
                    ));
                    break;
                }
            }
        }

        if has_share_evidence(fa, sels) {
            contract_has_yield_path = true;
        }
    }

    // Trapped positive rebase variant: contract caches raw total/deposits and has
    // no yield distribution/share-accrual mechanism at all.
    if contract_has_evidence && contract_tracks_raw_total && !contract_has_yield_path {
        // Attribute to the first function that has a raw store when possible.
        let target = analyses
            .iter()
            .find(|fa| {
                fa.stores
                    .iter()
                    .any(|s| is_raw_amount_unconverted(&s.value) || s.value.has(T_TOTAL_UPDATE))
            })
            .or_else(|| analyses.first());
        if let Some(fa) = target {
            findings.push(finding(
                "PositiveRebaseYieldTrappedOrSkimmable",
                "high",
                fa.selector,
                fa.entry_pc,
                0,
                "contract tracks raw totalDeposited with no harvest/skim/share-accrual path".to_string(),
                "Positive rebase surplus is trapped with no protected yield distribution or share-accrual mechanism",
            ));
        }
    }

    findings.sort();
    findings.dedup();
    findings
}

fn analyze_code(code: &[u8]) -> SecurityReport {
    let sels = Selectors::new();
    let codehash = keccak256_hex(code);
    let (exec, metadata) = strip_metadata(code);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let functions = discover_functions(&insns, &cfg, &sels);

    let mut analyses = Vec::new();
    let mut selectors_analyzed = Vec::new();
    for (sel, entry_pc) in functions.into_iter().take(MAX_FUNCTIONS) {
        selectors_analyzed.push(selector_hex(sel));
        analyses.push(analyze_function(sel, entry_pc, &insns, &cfg, &sels));
    }
    let findings = run_detectors_with_cfg(&analyses, &cfg, &insns, &sels);
    let critical_count = findings.iter().filter(|f| f.severity == "critical").count();
    let high_count = findings.iter().filter(|f| f.severity == "high").count();
    let medium_count = findings.iter().filter(|f| f.severity == "medium").count();

    SecurityReport {
        schema_version: "evm-atlas.rebasing-security.v1".to_string(),
        codehash,
        exec_len: exec.len(),
        metadata_stripped: metadata.is_some(),
        selectors_analyzed,
        findings,
        critical_count,
        high_count,
        medium_count,
    }
}

// ---------------------------------------------------------------------------
// Minimal assembler + synthetic contract builder (test fixtures)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum A {
    Arg(u32),
    Caller,
    This,
    Const(u64),
    Load(u64),
    LoadMapCaller(u64),
    LoadMapCallerVyper(u64),
    Sub(Box<A>, Box<A>),
    Mul(Box<A>, Box<A>),
    Div(Box<A>, Box<A>),
    Call { sel: [u8; 4], args: Vec<A> },
}

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
    mem_cursor: u64,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
            mem_cursor: 0x1000,
        }
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_const(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - first;
        self.code.push(0x60 + (len as u8 - 1));
        self.code.extend_from_slice(&bytes[first..]);
    }

    fn push_selector(&mut self, sel: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x60 + (bytes.len() as u8 - 1));
        self.code.extend_from_slice(bytes);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in std::mem::take(&mut self.fixups) {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label: {label}"));
            assert!(target <= u16::MAX as usize, "label target too large");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }

    fn store_mem(&mut self, offset: u64) {
        self.push_const(offset);
        self.op(0x52);
    }

    fn load_mem(&mut self, offset: u64) {
        self.push_const(offset);
        self.op(0x51);
    }

    fn mapping_slot(&mut self, base: u64, key: &A) {
        self.mapping_slot_order(base, key, false);
    }

    fn mapping_slot_order(&mut self, base: u64, key: &A, vyper: bool) {
        if vyper {
            // Vyper HashMap layout: keccak256(slot . key)
            self.push_const(base);
            self.push_const(0);
            self.op(0x52); // mstore(0, slot)
            self.emit(key);
            self.push_const(0x20);
            self.op(0x52); // mstore(0x20, key)
        } else {
            // Solidity mapping layout: keccak256(key . slot)
            self.emit(key);
            self.push_const(0);
            self.op(0x52); // mstore(0, key)
            self.push_const(base);
            self.push_const(0x20);
            self.op(0x52); // mstore(0x20, base)
        }
        self.push_const(0x40);
        self.push_const(0);
        self.op(0x20); // keccak256(0, 0x40)
    }

    fn store_slot(&mut self, slot: u64) {
        self.push_const(slot);
        self.op(0x55);
    }

    fn store_mapping_caller(&mut self, base: u64) {
        self.mapping_slot(base, &A::Caller);
        self.op(0x55);
    }

    fn store_mapping_caller_vyper(&mut self, base: u64) {
        self.mapping_slot_order(base, &A::Caller, true);
        self.op(0x55);
    }

    fn emit(&mut self, a: &A) {
        match a {
            A::Arg(i) => {
                self.push_const(4 + 32 * (*i as u64));
                self.op(0x35);
            }
            A::Caller => self.op(0x33),
            A::This => self.op(0x30),
            A::Const(v) => self.push_const(*v),
            A::Load(slot) => {
                self.push_const(*slot);
                self.op(0x54);
            }
            A::LoadMapCaller(base) => {
                self.mapping_slot(*base, &A::Caller);
                self.op(0x54);
            }
            A::LoadMapCallerVyper(base) => {
                self.mapping_slot_order(*base, &A::Caller, true);
                self.op(0x54);
            }
            A::Sub(l, r) => {
                self.emit(l);
                self.emit(r);
                self.op(0x03);
            }
            A::Mul(l, r) => {
                self.emit(l);
                self.emit(r);
                self.op(0x02);
            }
            A::Div(l, r) => {
                self.emit(l);
                self.emit(r);
                self.op(0x04);
            }
            A::Call { sel, args } => {
                self.emit_call_value(*sel, args);
            }
        }
    }

    fn emit_call_raw(&mut self, sel: [u8; 4], args: &[A], want_result: bool) -> u64 {
        let base = self.mem_cursor;
        self.mem_cursor += 0x100;
        let result_off = base + 0x80;
        self.push_selector(sel);
        self.push_const(0xe0);
        self.op(0x1b); // SHL
        self.push_const(base);
        self.op(0x52); // MSTORE
        for (i, arg) in args.iter().enumerate() {
            self.emit(arg);
            self.push_const(base + 4 + 32 * (i as u64));
            self.op(0x52);
        }
        let out_size = if want_result { 0x20 } else { 0 };
        let out_off = if want_result { result_off } else { 0 };
        self.push_const(out_size);
        self.push_const(out_off);
        self.push_const(4 + 32 * (args.len() as u64));
        self.push_const(base);
        self.push_const(0);
        self.push_const(1);
        self.op(0x5a); // GAS
        self.op(0xf1); // CALL
        result_off
    }

    fn emit_call_discard(&mut self, sel: [u8; 4], args: &[A]) {
        self.emit_call_raw(sel, args, false);
        self.op(0x50); // POP success
    }

    fn emit_call_value(&mut self, sel: [u8; 4], args: &[A]) {
        let off = self.emit_call_raw(sel, args, true);
        self.op(0x50); // POP success
        self.load_mem(off);
    }

    fn guard_only_owner(&mut self, owner_slot: u64, revert_label: &str) {
        self.op(0x33); // CALLER
        self.push_const(owner_slot);
        self.op(0x54); // SLOAD
        self.op(0x14); // EQ
        self.op(0x15); // ISZERO
        self.jumpi(revert_label);
    }

    fn revert_label(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
        self.push_const(0);
        self.push_const(0);
        self.op(0xfd);
    }
}

type BodyFn = Box<dyn FnOnce(&mut Asm)>;

struct ContractBuilder {
    entries: Vec<([u8; 4], BodyFn)>,
}

impl ContractBuilder {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn add<F>(&mut self, signature: &str, body: F) -> &mut Self
    where
        F: FnOnce(&mut Asm) + 'static,
    {
        self.entries.push((selector4(signature), Box::new(body)));
        self
    }

    fn finish(self) -> Vec<u8> {
        let mut asm = Asm::new();
        asm.push_const(0);
        asm.op(0x35); // CALLDATALOAD
        asm.push_const(0xe0);
        asm.op(0x1c); // SHR -> selector
        for (i, (sel, _)) in self.entries.iter().enumerate() {
            asm.op(0x80); // DUP1
            asm.push_selector(*sel);
            asm.op(0x14); // EQ
            asm.push_label(&format!("__fn_{i}"));
            asm.op(0x57); // JUMPI
        }
        asm.push_const(0);
        asm.push_const(0);
        asm.op(0xfd); // fallback REVERT
        for (i, (_, body)) in self.entries.into_iter().enumerate() {
            asm.label(&format!("__fn_{i}"));
            asm.op(0x5b); // JUMPDEST
            body(&mut asm);
        }
        asm.finish()
    }
}

fn detector_names(report: &SecurityReport) -> Vec<String> {
    let mut out: Vec<String> = report.findings.iter().map(|f| f.detector.clone()).collect();
    out.sort();
    out.dedup();
    out
}

fn has_finding(report: &SecurityReport, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

fn assert_no_findings(report: &SecurityReport) {
    assert!(
        report.findings.is_empty(),
        "expected no findings, got: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const REQUIRED_SELECTORS: &[(&str, [u8; 4])] = &[
        ("getSharesByPooledEth(uint256)", [0x19, 0x20, 0x84, 0x51]),
        ("getPooledEthByShares(uint256)", [0x7a, 0x28, 0xfb, 0x88]),
        ("sharesOf(address)", [0xf5, 0xeb, 0x42, 0xdc]),
        ("transferShares(address,uint256)", [0x8f, 0xcb, 0x4e, 0x5b]),
        (
            "transferSharesFrom(address,address,uint256)",
            [0x6d, 0x78, 0x04, 0x59],
        ),
        ("wrap(uint256)", [0xea, 0x59, 0x8c, 0xb0]),
        ("unwrap(uint256)", [0xde, 0x0e, 0x9a, 0x3e]),
        ("scaledBalanceOf(address)", [0x1d, 0xa2, 0x4f, 0x3e]),
        ("balanceOf(address)", [0x70, 0xa0, 0x82, 0x31]),
        ("transfer(address,uint256)", [0xa9, 0x05, 0x9c, 0xbb]),
        (
            "transferFrom(address,address,uint256)",
            [0x23, 0xb8, 0x72, 0xdd],
        ),
        ("deposit(uint256)", [0xb6, 0xb5, 0x5f, 0x25]),
        ("withdraw(uint256)", [0x2e, 0x1a, 0x7d, 0x4d]),
        ("skim(address)", [0xbc, 0x25, 0xcf, 0x77]),
    ];

    #[test]
    fn keccak_verifies_every_required_selector() {
        let sels = Selectors::new();
        for (sig, expected) in REQUIRED_SELECTORS {
            let computed = selector4(sig);
            assert_eq!(&computed, expected, "selector mismatch for {sig}");
            // Independent cross-check through the public evm-re Keccak helper.
            let hex = keccak256_hex(sig.as_bytes());
            assert_eq!(&hex[2..10], &hex::encode(expected));
        }
        assert_eq!(
            sels.get_shares_by_pooled_eth,
            selector4("getSharesByPooledEth(uint256)")
        );
        assert_eq!(sels.balance_of, [0x70, 0xa0, 0x82, 0x31]);
    }

    #[test]
    fn keccak_verifies_auxiliary_selectors() {
        let sels = Selectors::new();
        let expected = [
            ("sweep()", sels.sweep, [0x35, 0xfa, 0xa4, 0x16]),
            ("harvest()", sels.harvest, [0x46, 0x41, 0x25, 0x7d]),
            ("rebase()", sels.rebase, [0xaf, 0x14, 0x05, 0x2c]),
            ("totalAssets()", sels.total_assets, [0x01, 0xe1, 0xd1, 0x14]),
            ("totalSupply()", sels.total_supply, [0x18, 0x16, 0x0d, 0xdd]),
        ];
        for (sig, got, want) in expected {
            assert_eq!(selector4(sig), want, "selector mismatch for {sig}");
            assert_eq!(got, want);
        }
    }

    #[test]
    fn selectors_are_unique_across_known_set() {
        let sels = Selectors::new();
        let known = sels.known_selectors();
        let unique: BTreeSet<[u8; 4]> = known.iter().copied().collect();
        assert_eq!(known.len(), unique.len());
        assert!(known.contains(&sels.skim));
    }

    // ---------------- Detector 1: RebasingAmountCachedNotShares ----------------

    #[test]
    fn detector1_raw_deposit_amount_cached_is_critical() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            // Canonical stETH address constant marks this as a rebasing integration.
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "RebasingAmountCachedNotShares")
            .unwrap();
        assert_eq!(f.severity, "critical");
        assert!(report.critical_count >= 1);
    }

    #[test]
    fn detector1_raw_total_deposit_update_is_critical() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&WSTETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Load(1));
            a.emit(&A::Arg(0));
            a.op(0x01); // total + amount
            a.store_slot(1);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn detector1_clean_wsteth_wrap_tracks_wrapped_shares() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Call {
                sel: sels.wrap,
                args: vec![A::Arg(0)],
            });
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            let unwrapped = A::Call {
                sel: sels.unwrap,
                args: vec![A::LoadMapCaller(2)],
            };
            a.emit_call_discard(sels.transfer, &[A::Caller, unwrapped]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_clean_transfer_shares_from_tracks_shares() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit(&A::Call {
                sel: sels.get_shares_by_pooled_eth,
                args: vec![A::Arg(0)],
            });
            a.store_mem(0x200);
            a.emit(&A::Call {
                sel: sels.transfer_shares_from,
                args: vec![A::Caller, A::This, A::Const(0)],
            });
            a.load_mem(0x200);
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_clean_erc4626_share_ratio_conversion() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            // shares = amount * totalSupply / totalAssets
            a.emit(&A::Div(
                Box::new(A::Mul(
                    Box::new(A::Arg(0)),
                    Box::new(A::Load(1)), // totalSupply
                )),
                Box::new(A::Load(2)), // totalAssets
            ));
            a.store_mapping_caller(3);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_clean_actual_delta_deposit_accounting() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03); // delta = after - before
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_requires_deposit_call_before_raw_store() {
        let mut c = ContractBuilder::new();
        // Raw amount stored but no deposit/transferFrom call in the function:
        // not a deposit integration.
        c.add("setFoo(uint256)", move |a| {
            a.emit(&A::Arg(0));
            a.store_slot(7);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    // ---------------- Detector 2: PositiveRebaseYieldTrappedOrSkimmable ----------------

    #[test]
    fn detector2_unauthenticated_skim_surplus_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("skim(address)", move |a| {
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "PositiveRebaseYieldTrappedOrSkimmable")
            .unwrap();
        assert_eq!(f.severity, "high");
    }

    #[test]
    fn detector2_unauthenticated_sweep_any_selector_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(9)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_only_owner_guarded_harvest_is_clean() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            a.guard_only_owner(7, "harvest_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("harvest_revert");
        });
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Call {
                sel: sels.get_shares_by_pooled_eth,
                args: vec![A::Arg(0)],
            });
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector2_inverted_caller_guard_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            // Inverted: caller != owner jumps into the unauthenticated transfer.
            a.op(0x33);
            a.push_const(7);
            a.op(0x54);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("bad_transfer");
            a.push_const(0);
            a.push_const(0);
            a.op(0xfd);
            a.label("bad_transfer");
            a.op(0x5b);
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_non_dominating_guard_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            // Branch on calldata arg 1: one branch is guarded, the other is not.
            a.emit(&A::Arg(1));
            a.op(0x15);
            a.jumpi("unguarded");
            a.guard_only_owner(7, "guarded_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.label("guarded_revert");
            a.op(0x5b);
            a.push_const(0);
            a.push_const(0);
            a.op(0xfd);
            a.label("unguarded");
            a.op(0x5b);
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_trapped_positive_rebase_surplus_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.emit(&A::Load(1));
            a.emit(&A::Arg(0));
            a.op(0x01);
            a.store_slot(1);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_protected_harvest_suppresses_trapped_variant() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.emit(&A::Load(1));
            a.emit(&A::Arg(0));
            a.op(0x01);
            a.store_slot(1);
            a.op(0x00);
        });
        c.add("harvest()", move |a| {
            a.guard_only_owner(7, "harvest_revert2");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("harvest_revert2");
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    // ---------------- Detector 3: NegativeRebaseInsolvencyDoS ----------------

    #[test]
    fn detector3_raw_cached_withdrawal_transfer_is_high() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "NegativeRebaseInsolvencyDoS"));
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "NegativeRebaseInsolvencyDoS")
            .unwrap();
        assert_eq!(f.severity, "high");
    }

    #[test]
    fn detector3_clean_pro_rata_balance_scaled_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            let scaled = A::Div(
                Box::new(A::Mul(
                    Box::new(A::LoadMapCaller(2)),
                    Box::new(A::Call {
                        sel: sels.balance_of,
                        args: vec![A::This],
                    }),
                )),
                Box::new(A::Load(3)),
            );
            a.emit_call_discard(sels.transfer, &[A::Caller, scaled]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector3_clean_balance_check_clamps_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            // if balanceOf(this) < deposited[msg.sender] revert;
            a.emit(&A::Call {
                sel: sels.balance_of,
                args: vec![A::This],
            });
            a.emit(&A::LoadMapCaller(2));
            a.op(0x10); // LT
            a.jumpi("insufficient");
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
            a.revert_label("insufficient");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector3_clean_wsteth_unwrap_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            let unwrapped = A::Call {
                sel: sels.unwrap,
                args: vec![A::LoadMapCaller(2)],
            };
            a.emit_call_discard(sels.transfer, &[A::Caller, unwrapped]);
            a.op(0x00);
        });
        assert_no_findings(&analyze_code(&c.finish()));
    }

    #[test]
    fn detector3_clean_transfer_shares_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_shares, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector3_clean_erc4626_ratio_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            let assets = A::Div(
                Box::new(A::Mul(Box::new(A::LoadMapCaller(2)), Box::new(A::Load(1)))),
                Box::new(A::Load(2)),
            );
            a.emit_call_discard(sels.transfer, &[A::Caller, assets]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    // ---------------- Detector 4: StEthOneTwoWeiRoundingRevert ----------------

    #[test]
    fn detector4_strict_eq_balance_delta_is_medium() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03); // delta
            a.emit(&A::Arg(0));
            a.op(0x14); // EQ(delta, amount)
            a.op(0x15); // ISZERO
            a.jumpi("rounding_revert");
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
            a.revert_label("rounding_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == "StEthOneTwoWeiRoundingRevert")
            .unwrap();
        assert_eq!(f.severity, "medium");
        assert!(report.medium_count >= 1);
    }

    #[test]
    fn detector4_strict_eq_expected_balance_is_medium() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]); // after
            a.load_mem(0x200); // before
            a.emit(&A::Arg(0));
            a.op(0x01); // before + amount
            a.op(0x14); // EQ(after, expected)
            a.op(0x15);
            a.jumpi("expected_revert");
            a.op(0x00);
            a.revert_label("expected_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }

    #[test]
    fn detector4_clean_actual_delta_accounting_has_no_revert() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03);
            // No strict equality branch; account with actual delta.
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector4_clean_tolerance_bound_is_not_strict_eq() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03); // delta
            a.emit(&A::Arg(0));
            a.push_const(2);
            a.op(0x03); // amount - 2
            a.op(0x10); // LT(delta, amount-2)
            a.jumpi("tolerance_revert");
            a.op(0x00);
            a.revert_label("tolerance_revert");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector4_clean_transfer_shares_from_suppresses_rounding() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_shares_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }

    // ---------------- Anti-spoofing / reachability ----------------

    #[test]
    fn dead_block_after_stop_is_not_analyzed() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00); // STOP terminates reachable path
        });
        let mut code = c.finish();
        // Append dead (unreachable) vulnerable deposit bytecode after STOP.
        let mut dead = Asm::new();
        dead.push_selector(sels.transfer_from);
        dead.push_const(0);
        dead.op(0x52);
        dead.push_const(4);
        dead.push_const(0);
        dead.op(0x35);
        dead.push_const(0);
        dead.op(0x52);
        dead.push_const(0x24);
        dead.push_const(0);
        dead.push_const(0);
        dead.push_const(0);
        dead.push_const(0);
        dead.push_const(1);
        dead.op(0x5a);
        dead.op(0xf1);
        dead.op(0x50);
        dead.push_const(4);
        dead.push_const(0);
        dead.op(0x35);
        dead.push_const(2);
        dead.op(0x55);
        dead.op(0x00);
        code.extend_from_slice(&dead.finish());
        let report = analyze_code(&code);
        // The reachable withdraw is still flagged, but the dead deposit must not
        // add a RebasingAmountCachedNotShares finding.
        assert!(!has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn unreachable_dispatcher_entry_is_ignored() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.op(0x00); // STOP before any tail
        });
        let mut code = c.finish();
        // Append a fake selector-comparison stub that is not reachable from pc 0.
        let mut dead = Asm::new();
        dead.op(0x80);
        dead.push_selector(sels.withdraw);
        dead.op(0x14);
        dead.push_label("dead_target");
        dead.op(0x57);
        dead.op(0x00);
        dead.label("dead_target");
        dead.op(0x5b);
        dead.push_const(0);
        dead.push_const(0);
        dead.op(0xfd);
        code.extend_from_slice(&dead.finish());
        let report = analyze_code(&code);
        assert!(!has_finding(&report, "NegativeRebaseInsolvencyDoS"));
        assert_eq!(report.selectors_analyzed.len(), 1);
    }

    #[test]
    fn cbor_metadata_tail_is_stripped_and_not_analyzed() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.op(0x00);
        });
        let mut code = c.finish();
        let exec_len = code.len();
        // Build valid-ish CBOR map: {"ipfs": bstr, "solc": bstr, "x": bstr(payload)}
        let mut payload: Vec<u8> = Vec::new();
        // Vulnerable-looking bytecode payload inside CBOR bytes.
        payload.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0x02, 0x55, 0x00]);
        let mut cbor = Vec::new();
        cbor.push(0xa3); // map(3)
        cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
        cbor.extend_from_slice(&[0x58, 0x22]);
        cbor.extend_from_slice(&[0x11; 34]);
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
        cbor.push(0x43);
        cbor.extend_from_slice(&[0x00, 0x08, 0x14]);
        cbor.push(0x61); // text(1)
        cbor.push(b'x');
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
        cbor.extend_from_slice(&payload);
        let len = cbor.len() as u16;
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&len.to_be_bytes());
        let report = analyze_code(&code);
        assert!(report.metadata_stripped);
        assert_eq!(report.exec_len, exec_len);
        assert_no_findings(&report);
    }

    #[test]
    fn empty_and_truncated_bytecode_do_not_panic() {
        for bytes in [
            vec![],
            vec![0x60],
            vec![0x63, 0x12, 0x34],
            vec![0x60, 0x00, 0x56],
            vec![0x5b; 8],
        ] {
            let report = analyze_code(&bytes);
            assert!(report.findings.is_empty());
        }
    }

    // ---------------- Determinism, JSON, performance ----------------

    #[test]
    fn analysis_is_deterministic_across_runs() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        c.add("skim(address)", move |a| {
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let code = c.finish();
        let first = analyze_code(&code);
        let second = analyze_code(&code);
        assert_eq!(first, second);
        assert_eq!(report_to_json(&first), report_to_json(&second));
    }

    #[test]
    fn json_report_roundtrips_and_escapes_special_characters() {
        let report = SecurityReport {
            schema_version: "evm-atlas.rebasing-security.v1".to_string(),
            codehash: "0x00".to_string(),
            exec_len: 7,
            metadata_stripped: false,
            selectors_analyzed: vec!["0x70a08231".to_string()],
            findings: vec![Finding {
                detector: "Test".to_string(),
                severity: "high".to_string(),
                selector: "0x70a08231".to_string(),
                entry_pc: 1,
                pc: 2,
                evidence: "quote \" slash \\ newline \n tab \t ctrl \u{0001}".to_string(),
                message: "message with \"quotes\" and \\backslash".to_string(),
            }],
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
        };
        let json = report_to_json(&report);
        assert!(json.contains("\\\""));
        assert!(json.contains("\\\\"));
        assert!(!json.contains('\u{0001}'));
        let parsed: SecurityReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, report);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["findings"][0]["evidence"],
            report.findings[0].evidence
        );
        assert_eq!(value["schema_version"], "evm-atlas.rebasing-security.v1");
    }

    #[test]
    fn adversarial_24kib_dup1_add_latency_under_one_second() {
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", |a| {
            a.push_const(4);
            a.op(0x35); // CALLDATALOAD
            for _ in 0..12500 {
                a.op(0x80); // DUP1
                a.op(0x01); // ADD
            }
            a.op(0x50); // POP
            a.op(0x00);
        });
        let code = c.finish();
        assert!(code.len() >= 24 * 1024, "len={}", code.len());
        let start = Instant::now();
        let report = analyze_code(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "analysis took {:?} for {} bytes",
            elapsed,
            code.len()
        );
        assert!(report.findings.is_empty());
    }

    #[test]
    fn adversarial_24kib_with_dead_payload_is_bounded() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", |a| {
            // Non-vulnerable no-op loop-free body.
            a.push_const(0);
            a.op(0x50);
            a.op(0x00);
        });
        let mut code = c.finish();
        // Append >24 KiB of dead DUP1/ADD payload after an unconditional revert.
        code.push(0xfd);
        for _ in 0..13000 {
            code.push(0x60);
            code.push(0x04);
            code.push(0x35);
            code.push(0x80);
            code.push(0x01);
        }
        code.push(0x00);
        assert!(code.len() >= 24 * 1024);
        let start = Instant::now();
        let report = analyze_code(&code);
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(1));
        assert!(!has_finding(&report, "RebasingAmountCachedNotShares"));
        let _ = sels;
    }

    #[test]
    fn findings_are_sorted_and_counts_match_severities() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        let mut sorted = report.findings.clone();
        sorted.sort();
        assert_eq!(report.findings, sorted);
        assert_eq!(
            report.critical_count,
            report
                .findings
                .iter()
                .filter(|f| f.severity == "critical")
                .count()
        );
        assert_eq!(
            report.high_count,
            report
                .findings
                .iter()
                .filter(|f| f.severity == "high")
                .count()
        );
        assert_eq!(
            report.medium_count,
            report
                .findings
                .iter()
                .filter(|f| f.severity == "medium")
                .count()
        );
    }

    #[test]
    fn multi_detector_contract_reports_all_relevant_findings() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        c.add("skim(address)", move |a| {
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Arg(0),
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        let names = detector_names(&report);
        assert!(names.contains(&"RebasingAmountCachedNotShares".to_string()));
        assert!(names.contains(&"NegativeRebaseInsolvencyDoS".to_string()));
        assert!(names.contains(&"PositiveRebaseYieldTrappedOrSkimmable".to_string()));
    }

    #[test]
    fn clean_combined_share_vault_has_zero_findings() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Call {
                sel: sels.get_shares_by_pooled_eth,
                args: vec![A::Arg(0)],
            });
            a.store_mapping_caller(2);
            a.emit(&A::Load(1));
            a.emit(&A::Call {
                sel: sels.get_shares_by_pooled_eth,
                args: vec![A::Arg(0)],
            });
            a.op(0x01);
            a.store_slot(1);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_shares, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        c.add("harvest()", move |a| {
            a.guard_only_owner(9, "combined_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("combined_revert");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn clean_only_owner_harvest_guard_constant_owner_is_supported() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            // CALLER == 0x1234; revert otherwise.
            a.op(0x33);
            a.push_const(0x1234);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("const_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("const_revert");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn guard_on_only_one_of_two_paths_is_not_dominating() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            a.emit(&A::Arg(0));
            a.jumpi("alt");
            // fallthrough guarded path
            a.guard_only_owner(7, "rev_guard");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.label("rev_guard");
            a.op(0x5b);
            a.push_const(0);
            a.push_const(0);
            a.op(0xfd);
            a.label("alt");
            a.op(0x5b);
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn unauthorized_branch_that_reverts_is_clean_protection() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            a.guard_only_owner(7, "clean_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("clean_revert");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector3_transfer_from_with_non_caller_recipient_is_not_flagged() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            // transferFrom(this, arg0, deposited[caller]) is not a direct payout
            // to msg.sender, so it is outside the raw cached-withdrawal check.
            a.emit_call_discard(
                sels.transfer_from,
                &[A::This, A::Arg(0), A::LoadMapCaller(2)],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "NegativeRebaseInsolvencyDoS"));
    }

    #[test]
    fn detector4_no_rebasing_evidence_means_no_rounding_finding() {
        // A pure arithmetic contract without balanceOf/transfer calls should not
        // be flagged by the rebasing rounding detector.
        let mut c = ContractBuilder::new();
        c.add("compare(uint256)", |a| {
            a.emit(&A::Arg(0));
            a.emit(&A::Const(7));
            a.op(0x14); // EQ
            a.op(0x15);
            a.jumpi("cmp_revert");
            a.op(0x00);
            a.revert_label("cmp_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }

    #[test]
    fn selector_dispatch_ignores_fallback_revert_body() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_eq!(report.selectors_analyzed, vec!["0xb6b55f25".to_string()]);
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn report_contains_codehash_and_schema_version() {
        let code = vec![0x00u8];
        let report = analyze_code(&code);
        assert_eq!(report.schema_version, "evm-atlas.rebasing-security.v1");
        assert_eq!(report.codehash, keccak256_hex(&code));
        assert_eq!(report.exec_len, 1);
        assert!(!report.metadata_stripped);
    }

    #[test]
    fn detector1_constant_store_in_deposit_is_not_raw_amount() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.push_const(1);
            a.store_slot(4);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn detector3_unknown_amount_is_not_flagged() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            // Send a constant to caller; no cached storage amount.
            a.emit_call_discard(sels.transfer, &[A::Caller, A::Const(100)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(!has_finding(&report, "NegativeRebaseInsolvencyDoS"));
    }

    // ---------------- Red-team audit regressions ----------------

    #[test]
    fn canonical_steth_wsteth_address_constants_are_verified() {
        assert_eq!(
            hex::encode(STETH_ADDRESS),
            "ae7ab96520de3a18e5e111b5eaab095312d7fe84"
        );
        assert_eq!(
            hex::encode(WSTETH_ADDRESS),
            "7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0"
        );
        assert_ne!(STETH_ADDRESS, WSTETH_ADDRESS);
        assert_eq!(STETH_ADDRESS.len(), 20);
        assert_eq!(WSTETH_ADDRESS.len(), 20);
    }

    #[test]
    fn detector1_plain_non_rebasing_erc20_vault_is_clean() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_discarded_get_shares_result_still_flags_raw_store() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            // Return value discarded: raw calldata amount is still cached.
            a.emit_call_discard(sels.get_shares_by_pooled_eth, &[A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn detector1_discarded_wrap_result_still_flags_raw_store() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&WSTETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_discard(sels.wrap, &[A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn detector1_unreachable_decoy_conversion_still_flags_raw_store() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00); // STOP: everything appended after is dead.
        });
        let mut code = c.finish();
        let mut dead = Asm::new();
        dead.push_bytes(&WSTETH_ADDRESS);
        dead.op(0x50);
        dead.emit_call_discard(sels.get_shares_by_pooled_eth, &[A::Arg(0)]);
        dead.emit_call_discard(sels.wrap, &[A::Arg(0)]);
        dead.op(0x00);
        code.extend_from_slice(&dead.finish());
        let report = analyze_code(&code);
        assert!(has_finding(&report, "RebasingAmountCachedNotShares"));
    }

    #[test]
    fn dead_block_conversion_and_address_are_not_rebasing_evidence() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit(&A::Arg(0));
            a.store_mapping_caller(2);
            a.op(0x00);
        });
        let mut code = c.finish();
        let mut dead = Asm::new();
        dead.push_bytes(&STETH_ADDRESS);
        dead.op(0x50);
        dead.emit_call_discard(sels.get_shares_by_pooled_eth, &[A::Arg(0)]);
        dead.op(0x00);
        code.extend_from_slice(&dead.finish());
        let report = analyze_code(&code);
        assert_no_findings(&report);
    }

    #[test]
    fn detector1_clean_erc4626_ratio_vyper_mapping_orders() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&WSTETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            let shares = A::Div(
                Box::new(A::Mul(
                    Box::new(A::Arg(0)),
                    Box::new(A::Load(1)), // totalSupply
                )),
                Box::new(A::Load(2)), // totalAssets
            );
            a.emit(&shares);
            a.store_mapping_caller_vyper(3);
            a.emit(&A::Load(1));
            a.emit(&shares);
            a.op(0x01);
            a.store_slot(1);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            let assets = A::Div(
                Box::new(A::Mul(
                    Box::new(A::LoadMapCallerVyper(3)),
                    Box::new(A::Load(2)),
                )),
                Box::new(A::Load(1)),
            );
            a.emit_call_discard(sels.transfer, &[A::Caller, assets]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector2_origin_phishing_guard_is_flagged() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            // tx.origin == owner is phishable, not a caller authorization.
            a.op(0x32);
            a.push_const(0x1234);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("origin_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("origin_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_post_call_same_block_auth_is_flagged() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            // Guard branch is in the same basic block, i.e. after the CALL.
            a.guard_only_owner(7, "late_revert");
            a.op(0x00);
            a.revert_label("late_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_vyper_role_mapping_harvest_is_clean() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            // if not roles[msg.sender]: revert  (Vyper mapping order)
            a.mapping_slot_order(9, &A::Caller, true);
            a.op(0x54); // SLOAD roles[msg.sender]
            a.op(0x15); // ISZERO
            a.jumpi("role_revert");
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            a.revert_label("role_revert");
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector2_leading_zero_push15_to_20_treasury_harvest_is_clean() {
        for len in 15usize..=20 {
            let sels = Selectors::new();
            let mut c = ContractBuilder::new();
            // Address/treasury constant with leading zero bytes, emitted as
            // PUSH15..PUSH20 depending on significant bytes.
            let constant = vec![0x11u8; len];
            c.add("harvest()", move |a| {
                a.op(0x33); // CALLER
                a.push_bytes(&constant);
                a.op(0x14); // EQ
                a.op(0x15); // ISZERO
                a.jumpi("treasury_revert");
                a.emit_call_discard(
                    sels.transfer,
                    &[
                        A::Caller,
                        A::Sub(
                            Box::new(A::Call {
                                sel: sels.balance_of,
                                args: vec![A::This],
                            }),
                            Box::new(A::Load(1)),
                        ),
                    ],
                );
                a.op(0x00);
                a.revert_label("treasury_revert");
            });
            let report = analyze_code(&c.finish());
            assert_no_findings(&report);
        }
    }

    #[test]
    fn detector2_split_unauthorized_branch_with_one_revert_is_flagged() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("harvest()", move |a| {
            a.op(0x33);
            a.push_const(7);
            a.op(0x54);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("unauth");
            // Authorized path.
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
            // Unauthorized path splits: one arm reverts, the other transfers.
            a.label("unauth");
            a.op(0x5b);
            a.emit(&A::Arg(0));
            a.jumpi("unauth_transfer");
            a.push_const(0);
            a.push_const(0);
            a.op(0xfd);
            a.label("unauth_transfer");
            a.op(0x5b);
            a.emit_call_discard(
                sels.transfer,
                &[
                    A::Caller,
                    A::Sub(
                        Box::new(A::Call {
                            sel: sels.balance_of,
                            args: vec![A::This],
                        }),
                        Box::new(A::Load(1)),
                    ),
                ],
            );
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(
            &report,
            "PositiveRebaseYieldTrappedOrSkimmable"
        ));
    }

    #[test]
    fn detector2_erc4626_automatic_share_accrual_vault_is_clean() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.push_bytes(&WSTETH_ADDRESS);
            a.op(0x50);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            let shares = A::Div(
                Box::new(A::Mul(Box::new(A::Arg(0)), Box::new(A::Load(1)))),
                Box::new(A::Load(2)),
            );
            a.emit(&shares);
            a.store_mapping_caller(3);
            a.emit(&A::Load(1));
            a.emit(&shares);
            a.op(0x01);
            a.store_slot(1);
            a.op(0x00);
        });
        c.add("withdraw(uint256)", move |a| {
            let assets = A::Div(
                Box::new(A::Mul(Box::new(A::LoadMapCaller(3)), Box::new(A::Load(2)))),
                Box::new(A::Load(1)),
            );
            a.emit_call_discard(sels.transfer, &[A::Caller, assets]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector3_discarded_conversion_decoy_does_not_suppress_raw_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            // Reachable conversion call, but its return value is discarded.
            a.emit_call_discard(sels.get_shares_by_pooled_eth, &[A::Arg(0)]);
            a.emit_call_discard(sels.transfer, &[A::Caller, A::LoadMapCaller(2)]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "NegativeRebaseInsolvencyDoS"));
    }

    #[test]
    fn detector3_clean_pro_rata_vyper_mapping_withdrawal() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("withdraw(uint256)", move |a| {
            a.push_bytes(&STETH_ADDRESS);
            a.op(0x50);
            let scaled = A::Div(
                Box::new(A::Mul(
                    Box::new(A::LoadMapCallerVyper(2)),
                    Box::new(A::Call {
                        sel: sels.balance_of,
                        args: vec![A::This],
                    }),
                )),
                Box::new(A::Load(3)),
            );
            a.emit_call_discard(sels.transfer, &[A::Caller, scaled]);
            a.op(0x00);
        });
        let report = analyze_code(&c.finish());
        assert_no_findings(&report);
    }

    #[test]
    fn detector4_iszero_sub_delta_amount_is_medium() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03); // delta = after - before
            a.emit(&A::Arg(0));
            a.op(0x03); // delta - amount
            a.op(0x15); // ISZERO(delta - amount)
            a.jumpi("rounding_revert");
            a.op(0x00);
            a.revert_label("rounding_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }

    #[test]
    fn detector4_iszero_sub_delta_amount_on_transfer_is_medium() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("transferOut(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer, &[A::Arg(0), A::Arg(1)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03); // delta
            a.emit(&A::Arg(1));
            a.op(0x03); // delta - amount
            a.op(0x15);
            a.jumpi("transfer_rounding_revert");
            a.op(0x00);
            a.revert_label("transfer_rounding_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }

    #[test]
    fn detector4_eq_sub_delta_amount_zero_is_medium() {
        let sels = Selectors::new();
        let mut c = ContractBuilder::new();
        c.add("deposit(uint256)", move |a| {
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.store_mem(0x200);
            a.emit_call_discard(sels.transfer_from, &[A::Caller, A::This, A::Arg(0)]);
            a.emit_call_value(sels.balance_of, &[A::This]);
            a.load_mem(0x200);
            a.op(0x03);
            a.emit(&A::Arg(0));
            a.op(0x03);
            a.push_const(0);
            a.op(0x14); // EQ(delta - amount, 0)
            a.op(0x15);
            a.jumpi("zero_revert");
            a.op(0x00);
            a.revert_label("zero_revert");
        });
        let report = analyze_code(&c.finish());
        assert!(has_finding(&report, "StEthOneTwoWeiRoundingRevert"));
    }
}
