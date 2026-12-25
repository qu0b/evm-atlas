//! Stage-3 research prototype: Perpetuals & Derivatives (GMX/Synthetix-style)
//! keeper-auth, funding-rate and leverage/open-interest security analyzer.
//!
//! This test-only module reuses `evm_re`'s metadata stripping, disassembler, CFG,
//! dispatch analysis and bounded dataflow primitives. It is intentionally
//! standalone (zero edits to `crates/evm-re/src/`) and applies reachable-only,
//! polarity-aware checks for four perpetuals/derivatives vulnerability classes.

use evm_re::analyze_bytecode;
use evm_re::cfg::EdgeKind;
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Keccak-256 selector helpers
// ---------------------------------------------------------------------------

fn keccak4(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

fn selector_hex(signature: &str) -> String {
    let sel = keccak4(signature);
    format!("0x{}", hex_encode(&sel))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_selector_hex(input: &str) -> Option<[u8; 4]> {
    let h = input.strip_prefix("0x")?;
    if h.len() != 8 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

const SIG_INCREASE_POSITION: &str = "increasePosition(address,address,address,uint256,bool)";
const SIG_OPEN_POSITION: &str = "openPosition(uint256,uint256,bool)";
const SIG_DECREASE_POSITION: &str = "decreasePosition(address,address,address,uint256,bool)";
const SIG_CLOSE_POSITION: &str = "closePosition(uint256)";
const SIG_EXECUTE_ORDER: &str = "executeOrder(bytes32)";
const SIG_EXECUTE_ORDER_PRICE: &str = "executeOrder(bytes32,uint256)";
const SIG_EXECUTE_INCREASE_ORDER: &str = "executeIncreaseOrder(address,uint256,address)";
const SIG_EXECUTE_DECREASE_ORDER: &str = "executeDecreaseOrder(address,uint256,address)";
const SIG_ACCRUE_FUNDING: &str = "accrueFunding()";
const SIG_UPDATE_FUNDING_RATE: &str = "updateFundingRate(address,address)";
const SIG_LIQUIDATE_POSITION: &str = "liquidatePosition(address,address,address,bool)";
const SIG_LIQUIDATE: &str = "liquidate(uint256)";
const SIG_LATEST_ROUND_DATA: &str = "latestRoundData()";
const SIG_GET_PRICE: &str = "getPrice()";
const SIG_GET_PRICE_ADDRESS: &str = "getPrice(address)";

const ALL_SIGNATURES: &[&str] = &[
    SIG_INCREASE_POSITION,
    SIG_OPEN_POSITION,
    SIG_DECREASE_POSITION,
    SIG_CLOSE_POSITION,
    SIG_EXECUTE_ORDER,
    SIG_EXECUTE_ORDER_PRICE,
    SIG_EXECUTE_INCREASE_ORDER,
    SIG_EXECUTE_DECREASE_ORDER,
    SIG_ACCRUE_FUNDING,
    SIG_UPDATE_FUNDING_RATE,
    SIG_LIQUIDATE_POSITION,
    SIG_LIQUIDATE,
    SIG_LATEST_ROUND_DATA,
    SIG_GET_PRICE,
    SIG_GET_PRICE_ADDRESS,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    ExecuteOrder,
    Funding,
    OpenPosition,
    ClosePosition,
    Liquidate,
    Other,
}

struct Selectors {
    execute_order: BTreeSet<[u8; 4]>,
    funding: BTreeSet<[u8; 4]>,
    open_position: BTreeSet<[u8; 4]>,
    close_position: BTreeSet<[u8; 4]>,
    liquidate: BTreeSet<[u8; 4]>,
    latest_round_data: [u8; 4],
    get_price: [u8; 4],
    get_price_address: [u8; 4],
}

impl Selectors {
    fn new() -> Self {
        let set = |sigs: &[&str]| sigs.iter().map(|s| keccak4(s)).collect::<BTreeSet<_>>();
        Self {
            execute_order: set(&[
                SIG_EXECUTE_ORDER,
                SIG_EXECUTE_ORDER_PRICE,
                SIG_EXECUTE_INCREASE_ORDER,
                SIG_EXECUTE_DECREASE_ORDER,
            ]),
            funding: set(&[SIG_ACCRUE_FUNDING, SIG_UPDATE_FUNDING_RATE]),
            open_position: set(&[SIG_OPEN_POSITION, SIG_INCREASE_POSITION]),
            close_position: set(&[SIG_CLOSE_POSITION, SIG_DECREASE_POSITION]),
            liquidate: set(&[SIG_LIQUIDATE_POSITION, SIG_LIQUIDATE]),
            latest_round_data: keccak4(SIG_LATEST_ROUND_DATA),
            get_price: keccak4(SIG_GET_PRICE),
            get_price_address: keccak4(SIG_GET_PRICE_ADDRESS),
        }
    }

    fn classify(&self, sel: [u8; 4]) -> EntryKind {
        if self.execute_order.contains(&sel) {
            EntryKind::ExecuteOrder
        } else if self.funding.contains(&sel) {
            EntryKind::Funding
        } else if self.open_position.contains(&sel) {
            EntryKind::OpenPosition
        } else if self.close_position.contains(&sel) {
            EntryKind::ClosePosition
        } else if self.liquidate.contains(&sel) {
            EntryKind::Liquidate
        } else {
            EntryKind::Other
        }
    }

    fn is_oracle_selector(&self, sel: [u8; 4]) -> bool {
        sel == self.latest_round_data || sel == self.get_price || sel == self.get_price_address
    }
}

// ---------------------------------------------------------------------------
// Deterministic report model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Severity {
    High,
    Critical,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: String,
    function_selector: String,
    entry_pc: usize,
    reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AnalysisReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Bounded, reachable-only, polarity-aware analyzer
// ---------------------------------------------------------------------------

const F_CALLER: u32 = 1 << 0;
const F_KEEPER_MAP: u32 = 1 << 1;
const F_RATE_CAP: u32 = 1 << 2;
const F_MAX_LEVERAGE: u32 = 1 << 3;
const F_OI_CAP: u32 = 1 << 4;
const F_PRICE_POSITIVE: u32 = 1 << 5;
const F_FRESHNESS: u32 = 1 << 6;
const F_ORACLE: u32 = 1 << 7;
const F_CALLDATA: u32 = 1 << 8;
const F_TIME_DELTA: u32 = 1 << 9;
const F_ADD: u32 = 1 << 10;
const F_MUL: u32 = 1 << 11;
const F_ORACLE_OK: u32 = 1 << 12;
const ALL_FACTS: u32 = F_CALLER
    | F_KEEPER_MAP
    | F_RATE_CAP
    | F_MAX_LEVERAGE
    | F_OI_CAP
    | F_PRICE_POSITIVE
    | F_FRESHNESS
    | F_ORACLE
    | F_CALLDATA
    | F_TIME_DELTA
    | F_ADD
    | F_MUL
    | F_ORACLE_OK;

/// Facts certified by dominating guards. Computational facts attached to
/// values (calldata/oracle/time-delta/add/mul) are tracked per stored value so
/// an unrelated computation in the same block cannot contaminate a sink.
const GUARD_FACTS: u32 = F_CALLER
    | F_KEEPER_MAP
    | F_RATE_CAP
    | F_MAX_LEVERAGE
    | F_OI_CAP
    | F_PRICE_POSITIVE
    | F_FRESHNESS
    | F_ORACLE_OK;

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_STACK_DEPTH: usize = 256;

#[derive(Clone, Debug, Default)]
struct Flags {
    caller: bool,
    origin: bool,
    constant: bool,
    storage: bool,
    calldata: bool,
    oracle: bool,
    add: bool,
    sub: bool,
    mul: bool,
    timestamp: bool,
    time_delta: bool,
    freshness_delta: bool,
    mapping_slot: bool,
    keeper_value: bool,
    oracle_price: bool,
    oracle_updated_at: bool,
    oracle_success: bool,
}

impl Flags {
    fn union(&self, other: &Flags) -> Flags {
        Flags {
            caller: self.caller || other.caller,
            origin: self.origin || other.origin,
            constant: self.constant || other.constant,
            storage: self.storage || other.storage,
            calldata: self.calldata || other.calldata,
            oracle: self.oracle || other.oracle,
            add: self.add || other.add,
            sub: self.sub || other.sub,
            mul: self.mul || other.mul,
            timestamp: self.timestamp || other.timestamp,
            time_delta: self.time_delta || other.time_delta,
            freshness_delta: self.freshness_delta || other.freshness_delta,
            mapping_slot: self.mapping_slot || other.mapping_slot,
            keeper_value: self.keeper_value || other.keeper_value,
            oracle_price: self.oracle_price || other.oracle_price,
            oracle_updated_at: self.oracle_updated_at || other.oracle_updated_at,
            oracle_success: self.oracle_success || other.oracle_success,
        }
    }
}

fn flags_to_facts(flags: &Flags) -> u32 {
    let mut fact = 0u32;
    if flags.oracle {
        fact |= F_ORACLE;
    }
    if flags.calldata {
        fact |= F_CALLDATA;
    }
    if flags.time_delta {
        fact |= F_TIME_DELTA;
    }
    if flags.add {
        fact |= F_ADD;
    }
    if flags.mul {
        fact |= F_MUL;
    }
    fact
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Lt,
    Gt,
}

#[derive(Clone, Debug, Default)]
struct ValSummary {
    flags: Flags,
    is_const: bool,
    const_val: Option<u64>,
}

#[derive(Clone, Debug)]
struct Cmp {
    op: CmpOp,
    left: ValSummary,
    right: ValSummary,
}

#[derive(Clone, Debug, Default)]
struct Val {
    flags: Flags,
    is_const: bool,
    const_val: Option<u64>,
    cmp: Option<Cmp>,
    negated: bool,
}

impl Val {
    fn unknown() -> Self {
        Self::default()
    }

    fn constant(v: u64) -> Self {
        Self {
            flags: Flags {
                constant: true,
                ..Flags::default()
            },
            is_const: true,
            const_val: Some(v),
            ..Self::default()
        }
    }

    fn with_flags(flags: Flags) -> Self {
        Self {
            flags,
            ..Self::default()
        }
    }

    fn summary(&self) -> ValSummary {
        ValSummary {
            flags: self.flags.clone(),
            is_const: self.is_const,
            const_val: self.const_val,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SinkKind {
    SStore,
    Call,
}

#[derive(Clone, Debug)]
struct Sink {
    kind: SinkKind,
    pc: usize,
    local_facts: u32,
}

#[derive(Clone, Copy, Debug)]
struct GuardEffect {
    fact: u32,
    /// `Some(true)` applies on the conditional-true edge, `Some(false)` on the
    /// false edge, and `None` applies after both edges (a clamping branch).
    pass_true: Option<bool>,
}

type OracleLayout = (u64, u64, [u8; 4]);

#[derive(Clone, Debug, Default)]
struct BlockInfo {
    seq_facts: u32,
    guard: Option<GuardEffect>,
    sinks: Vec<Sink>,
    saw_oracle: bool,
    local_oracle_layout: Option<OracleLayout>,
}

#[derive(Clone, Debug, Default)]
struct FuncFacts {
    sstore_sinks: Vec<(usize, u32)>,
    call_sinks: Vec<(usize, u32)>,
    saw_oracle_call: bool,
}

impl FuncFacts {
    fn all_sink_masks(&self) -> Vec<u32> {
        self.sstore_sinks
            .iter()
            .chain(self.call_sinks.iter())
            .map(|(_, mask)| *mask)
            .collect()
    }
}

fn pop_stack(stack: &mut VecDeque<Val>) -> Val {
    stack.pop_back().unwrap_or_else(Val::unknown)
}

fn push_stack(stack: &mut VecDeque<Val>, value: Val) {
    if stack.len() >= MAX_STACK_DEPTH {
        stack.pop_front();
    }
    stack.push_back(value);
}

fn combine_flags(a: &Val, b: &Val) -> (Flags, bool) {
    let flags = a.flags.union(&b.flags);
    let is_const = a.is_const && b.is_const;
    (flags, is_const)
}

fn combine_add(a: &Val, b: &Val) -> Val {
    let (mut flags, is_const) = combine_flags(a, b);
    flags.add = true;
    let const_val = if is_const {
        match (a.const_val, b.const_val) {
            (Some(x), Some(y)) => x.checked_add(y),
            _ => None,
        }
    } else {
        None
    };
    Val {
        flags,
        is_const,
        const_val,
        ..Val::default()
    }
}

fn combine_mul(a: &Val, b: &Val) -> Val {
    let (mut flags, is_const) = combine_flags(a, b);
    flags.mul = true;
    let const_val = if is_const {
        match (a.const_val, b.const_val) {
            (Some(x), Some(y)) => x.checked_mul(y),
            _ => None,
        }
    } else {
        None
    };
    Val {
        flags,
        is_const,
        const_val,
        ..Val::default()
    }
}

fn combine_other_binary(op_byte: u8, a: &Val, b: &Val) -> Val {
    let (mut flags, is_const) = combine_flags(a, b);
    if op_byte == 0x03 {
        flags.sub = true;
        let a_time = a.flags.timestamp && !a.flags.origin;
        let b_time = b.flags.timestamp && !b.flags.origin;
        // Solidity `block.timestamp - lastFundingTime` / `block.timestamp - updatedAt`
        // (top-of-stack is block.timestamp because SUB computes top - second).
        if a_time && !b_time && b.flags.storage && !b.flags.oracle {
            flags.time_delta = true;
        }
        if a_time && !b_time && b.flags.oracle_updated_at {
            flags.freshness_delta = true;
        }
        // Also tolerate hand-written `SUB` with timestamp second.
        if b_time && !a_time && a.flags.storage && !a.flags.oracle {
            flags.time_delta = true;
        }
        if b_time && !a_time && a.flags.oracle_updated_at {
            flags.freshness_delta = true;
        }
    }
    let mut const_val = None;
    if is_const {
        const_val = match (a.const_val, b.const_val) {
            (Some(x), Some(y)) => match op_byte {
                0x03 => x.checked_sub(y),
                0x04..=0x07 => x.checked_div(y),
                _ => None,
            },
            _ => None,
        };
    }
    Val {
        flags,
        is_const,
        const_val,
        ..Val::default()
    }
}

fn make_cmp(op: CmpOp, a: &Val, b: &Val) -> Val {
    Val {
        cmp: Some(Cmp {
            op,
            left: a.summary(),
            right: b.summary(),
        }),
        ..Val::default()
    }
}

fn is_linear_edge(kind: &EdgeKind) -> bool {
    matches!(kind, EdgeKind::Jump | EdgeKind::Fallthrough)
}

fn is_revert_target(cfg: &evm_re::cfg::ControlFlowGraph, pc: usize) -> bool {
    let mut cur = pc;
    for _ in 0..4 {
        let Some(block) = cfg.blocks.get(&cur) else {
            return false;
        };
        if block.ends_with_revert {
            return true;
        }
        if block.edges.len() == 1 && is_linear_edge(&block.edges[0].kind) {
            cur = block.edges[0].target_pc;
            continue;
        }
        return false;
    }
    false
}

fn is_clamp_target(insns: &[Instruction], cfg: &evm_re::cfg::ControlFlowGraph, pc: usize) -> bool {
    let mut cur = pc;
    for _ in 0..4 {
        let Some(block) = cfg.blocks.get(&cur) else {
            return false;
        };
        if block.ends_with_revert || block.ends_with_return || block.ends_with_stop {
            return false;
        }
        if block.edges.len() != 1 || !is_linear_edge(&block.edges[0].kind) {
            return false;
        }
        let body = &insns[block.insn_start..block.insn_end];
        // Clamp assignment blocks contain only stack manipulation plus an
        // optional jump to the merge point. Exclude the trailing JUMP and its
        // immediately preceding PUSH target when checking for a value write so
        // a bare `PUSH merge; JUMP` safe branch is not mistaken for a clamp.
        let mut end = body.len();
        if end > 0 && body[end - 1].opcode.byte == 0x56 {
            end -= 1;
            if end > 0 && body[end - 1].opcode.is_push() {
                end -= 1;
            }
        }
        let mut has_value_write = false;
        for insn in &body[..end] {
            let b = insn.opcode.byte;
            match b {
                0x5b => {}
                0x5f..=0x7f => has_value_write = true,
                0x50 | 0x80..=0x9f => has_value_write = true,
                _ => return false,
            }
        }
        if has_value_write {
            return true;
        }
        cur = block.edges[0].target_pc;
    }
    false
}

fn threshold_like(s: &ValSummary) -> bool {
    s.is_const || s.flags.constant || s.flags.storage || s.flags.mul
}

fn caller_guard_violation(cmp: &Cmp) -> Option<bool> {
    if cmp.op != CmpOp::Eq {
        return None;
    }
    let l = &cmp.left;
    let r = &cmp.right;
    // Never accept tx.origin as an authorization principal.
    if l.flags.origin || r.flags.origin {
        return None;
    }
    let pair = (l.flags.caller && !l.is_const && r.is_const && !r.flags.caller)
        || (r.flags.caller && !r.is_const && l.is_const && !l.flags.caller)
        || (l.flags.caller && !l.is_const && r.flags.storage && !r.flags.caller)
        || (r.flags.caller && !r.is_const && l.flags.storage && !l.flags.caller);
    if !pair {
        return None;
    }
    // Eq(caller, keeper) is true when authorized: un-negated true is not an unsafe violation.
    Some(false)
}

fn mapping_guard_violation(cond: &Val) -> Option<bool> {
    if let Some(cmp) = &cond.cmp {
        let l = &cmp.left;
        let r = &cmp.right;
        if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
            return None;
        }
        let (keeper_left, const_side) = if l.flags.keeper_value && r.is_const {
            (true, r)
        } else if r.flags.keeper_value && l.is_const {
            (false, l)
        } else {
            return None;
        };
        let zero = const_side.const_val == Some(0);
        let nonzero = const_side.const_val.is_some_and(|v| v != 0);
        return match (keeper_left, cmp.op) {
            (true, CmpOp::Gt) if zero => Some(false),
            (true, CmpOp::Eq) if zero => Some(true),
            (true, CmpOp::Eq) if nonzero => Some(false),
            (false, CmpOp::Lt) if zero => Some(false),
            (false, CmpOp::Eq) if zero => Some(true),
            (false, CmpOp::Eq) if nonzero => Some(false),
            _ => None,
        };
    }
    if cond.flags.keeper_value {
        // Truthy mapping value: un-negated true means authorized.
        return Some(false);
    }
    None
}

fn oracle_success_guard_violation(cond: &Val) -> Option<bool> {
    if let Some(cmp) = &cond.cmp {
        let l = &cmp.left;
        let r = &cmp.right;
        if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
            return None;
        }
        let (success_left, const_side) = if l.flags.oracle_success && r.is_const {
            (true, r)
        } else if r.flags.oracle_success && l.is_const {
            (false, l)
        } else {
            return None;
        };
        let zero = const_side.const_val == Some(0);
        let nonzero = const_side.const_val.is_some_and(|v| v != 0);
        return match (success_left, cmp.op) {
            (true, CmpOp::Gt) if zero => Some(false),
            (true, CmpOp::Eq) if zero => Some(true),
            (true, CmpOp::Eq) if nonzero => Some(false),
            (false, CmpOp::Lt) if zero => Some(false),
            (false, CmpOp::Eq) if zero => Some(true),
            (false, CmpOp::Eq) if nonzero => Some(false),
            _ => None,
        };
    }
    if cond.flags.oracle_success {
        // Truthy success status: un-negated true means the oracle call succeeded.
        return Some(false);
    }
    None
}

fn cap_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
        return None;
    }
    match cmp.op {
        CmpOp::Gt => {
            if l.flags.add && !r.flags.add && threshold_like(r) {
                Some(true)
            } else if !l.flags.add && r.flags.add && threshold_like(l) {
                Some(false)
            } else {
                None
            }
        }
        CmpOp::Lt => {
            if l.flags.add && !r.flags.add && threshold_like(r) {
                Some(false)
            } else if !l.flags.add && r.flags.add && threshold_like(l) {
                Some(true)
            } else {
                None
            }
        }
        CmpOp::Eq => None,
    }
}

fn rate_cap_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
        return None;
    }
    let rate_like = |s: &ValSummary| s.flags.time_delta || s.flags.sub || s.flags.mul;
    let l_rate = rate_like(l);
    let r_rate = rate_like(r);
    if l_rate == r_rate {
        return None;
    }
    let left_is_rate = l_rate && !r_rate;
    let threshold = if left_is_rate { r } else { l };
    if !threshold_like(threshold) {
        return None;
    }
    match (cmp.op, left_is_rate) {
        (CmpOp::Gt, true) => Some(true),   // rate > max
        (CmpOp::Lt, true) => Some(false),  // rate < max (safe)
        (CmpOp::Lt, false) => Some(true),  // max < rate
        (CmpOp::Gt, false) => Some(false), // max > rate (safe)
        (CmpOp::Eq, _) => None,
    }
}

fn leverage_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
        return None;
    }
    let (left_is_size, limit) = if !l.flags.mul && r.flags.mul && threshold_like(r) {
        (true, r)
    } else if l.flags.mul && !r.flags.mul && threshold_like(l) {
        (false, l)
    } else {
        return None;
    };
    if limit.flags.add {
        return None;
    }
    match (cmp.op, left_is_size) {
        (CmpOp::Gt, true) => Some(true),   // size > collateral * maxLeverage
        (CmpOp::Lt, true) => Some(false),  // size < limit (safe)
        (CmpOp::Lt, false) => Some(true),  // limit < size
        (CmpOp::Gt, false) => Some(false), // limit > size (safe)
        (CmpOp::Eq, _) => None,
    }
}

fn price_positive_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
        return None;
    }
    let zero_const = |s: &ValSummary| s.is_const && s.const_val == Some(0);
    let oracle_side = |s: &ValSummary| s.flags.oracle_price && !s.is_const;
    let left_oracle_right_zero = oracle_side(l) && zero_const(r);
    let left_zero_right_oracle = zero_const(l) && oracle_side(r);
    if !left_oracle_right_zero && !left_zero_right_oracle {
        return None;
    }
    if left_oracle_right_zero {
        match cmp.op {
            CmpOp::Gt => Some(false), // price > 0 true = safe
            CmpOp::Eq => Some(true),  // price == 0 true = unsafe
            CmpOp::Lt => None,        // price < 0 does not prove positivity
        }
    } else {
        match cmp.op {
            CmpOp::Lt => Some(false), // 0 < price true = safe
            CmpOp::Eq => Some(true),  // 0 == price true = unsafe
            CmpOp::Gt => None,        // 0 > price does not prove positivity
        }
    }
}

fn freshness_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller || l.flags.origin || r.flags.origin {
        return None;
    }
    let delta_like = |s: &ValSummary| s.flags.freshness_delta;
    let l_delta = delta_like(l);
    let r_delta = delta_like(r);
    if l_delta == r_delta {
        return None;
    }
    let left_is_delta = l_delta && !r_delta;
    let threshold = if left_is_delta { r } else { l };
    if !threshold_like(threshold) {
        return None;
    }
    match (cmp.op, left_is_delta) {
        (CmpOp::Gt, true) => Some(true),   // delta > maxDelay
        (CmpOp::Lt, true) => Some(false),  // delta < maxDelay (fresh)
        (CmpOp::Lt, false) => Some(true),  // maxDelay < delta
        (CmpOp::Gt, false) => Some(false), // maxDelay > delta (fresh)
        (CmpOp::Eq, _) => None,
    }
}

fn predicate_guard_violation(kind: EntryKind, cond: &Val) -> Option<(u32, bool)> {
    match kind {
        EntryKind::ExecuteOrder => {
            if let Some(v) = cond.cmp.as_ref().and_then(caller_guard_violation) {
                return Some((F_CALLER, v));
            }
            if let Some(v) = mapping_guard_violation(cond) {
                return Some((F_KEEPER_MAP, v));
            }
            None
        }
        EntryKind::Funding => cond
            .cmp
            .as_ref()
            .and_then(rate_cap_guard_violation)
            .map(|v| (F_RATE_CAP, v)),
        EntryKind::OpenPosition => {
            if let Some(v) = cond.cmp.as_ref().and_then(leverage_guard_violation) {
                return Some((F_MAX_LEVERAGE, v));
            }
            if let Some(v) = cond.cmp.as_ref().and_then(cap_guard_violation) {
                return Some((F_OI_CAP, v));
            }
            None
        }
        EntryKind::ClosePosition | EntryKind::Liquidate => {
            if let Some(v) = cond.cmp.as_ref().and_then(price_positive_guard_violation) {
                return Some((F_PRICE_POSITIVE, v));
            }
            if let Some(v) = cond.cmp.as_ref().and_then(freshness_guard_violation) {
                return Some((F_FRESHNESS, v));
            }
            if let Some(v) = oracle_success_guard_violation(cond) {
                return Some((F_ORACLE_OK, v));
            }
            None
        }
        EntryKind::Other => None,
    }
}

fn classify_guard(
    kind: EntryKind,
    cond: &Val,
    insns: &[Instruction],
    cfg: &evm_re::cfg::ControlFlowGraph,
    block: &evm_re::cfg::BasicBlock,
) -> Option<GuardEffect> {
    let (fact, positive_violation) = predicate_guard_violation(kind, cond)?;
    let actual_true_unsafe = positive_violation ^ cond.negated;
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
    let true_rev = true_pc.map(|pc| is_revert_target(cfg, pc)).unwrap_or(false);
    let false_rev = false_pc
        .map(|pc| is_revert_target(cfg, pc))
        .unwrap_or(false);

    if true_rev != false_rev {
        // Revert guard: continuing edge must guarantee the safe predicate.
        let pass_true = false_rev;
        if pass_true != actual_true_unsafe {
            return Some(GuardEffect {
                fact,
                pass_true: Some(pass_true),
            });
        }
        return None;
    }

    // No revert branch: optionally recognize a dedicated clamp/sanitize branch
    // for rate/delta caps (e.g. `if (rate > maxRate) rate = maxRate;`).
    if kind == EntryKind::Funding && !true_rev && !false_rev {
        let violation_target = if actual_true_unsafe {
            true_pc
        } else {
            false_pc
        };
        if let Some(target) = violation_target
            && is_clamp_target(insns, cfg, target)
        {
            return Some(GuardEffect {
                fact,
                pass_true: None,
            });
        }
    }
    None
}

fn analyze_block(
    insns: &[Instruction],
    block: &evm_re::cfg::BasicBlock,
    cfg: &evm_re::cfg::ControlFlowGraph,
    kind: EntryKind,
    sel: &Selectors,
    inherited_oracle: Option<OracleLayout>,
) -> BlockInfo {
    let mut stack: VecDeque<Val> = VecDeque::new();
    let mut mem: BTreeMap<u64, Val> = BTreeMap::new();
    let mut local_facts = 0u32;
    let mut sinks = Vec::new();
    let mut pending_selector: Option<[u8; 4]> = None;
    let mut oracle_returned = inherited_oracle.is_some();
    let mut oracle_return: Option<OracleLayout> = inherited_oracle;
    let mut local_oracle_layout: Option<OracleLayout> = None;
    let mut saw_oracle = false;
    let mut guard = None;

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        match b {
            0x5f => push_stack(&mut stack, Val::constant(0)),
            0x60..=0x7f => {
                let const_val = insn.imm_as_u64();
                if b == 0x63 {
                    pending_selector = insn.imm_as_selector4();
                }
                push_stack(
                    &mut stack,
                    Val {
                        flags: Flags {
                            constant: true,
                            ..Flags::default()
                        },
                        is_const: true,
                        const_val,
                        ..Val::default()
                    },
                );
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    Val::unknown()
                };
                push_stack(&mut stack, value);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_stack(&mut stack);
            }
            0x01 => {
                let a = pop_stack(&mut stack);
                let b = pop_stack(&mut stack);
                local_facts |= F_ADD;
                push_stack(&mut stack, combine_add(&a, &b));
            }
            0x02 => {
                let a = pop_stack(&mut stack);
                let b = pop_stack(&mut stack);
                local_facts |= F_MUL;
                push_stack(&mut stack, combine_mul(&a, &b));
            }
            0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a => {
                let opcode = b;
                let a = pop_stack(&mut stack);
                let rhs = pop_stack(&mut stack);
                let result = combine_other_binary(opcode, &a, &rhs);
                if result.flags.time_delta {
                    local_facts |= F_TIME_DELTA;
                }
                push_stack(&mut stack, result);
            }
            0x10..=0x14 => {
                let opcode = b;
                let a = pop_stack(&mut stack);
                let rhs = pop_stack(&mut stack);
                let op = match opcode {
                    0x10 | 0x12 => CmpOp::Lt,
                    0x11 | 0x13 => CmpOp::Gt,
                    _ => CmpOp::Eq,
                };
                push_stack(&mut stack, make_cmp(op, &a, &rhs));
            }
            0x15 => {
                let mut a = pop_stack(&mut stack);
                if a.cmp.is_some()
                    || a.flags.keeper_value
                    || a.flags.caller
                    || a.flags.calldata
                    || a.flags.oracle_success
                {
                    a.negated = !a.negated;
                    push_stack(&mut stack, a);
                } else {
                    push_stack(&mut stack, Val::unknown());
                }
            }
            0x20 => {
                let offset = pop_stack(&mut stack);
                let size = pop_stack(&mut stack);
                let mut mapping_slot = false;
                if let (Some(off), Some(sz)) = (offset.const_val, size.const_val)
                    && sz >= 0x40
                {
                    let v0 = mem.get(&off);
                    let v1 = mem.get(&(off.saturating_add(0x20)));
                    let caller_slot = v0.is_some_and(|v| v.flags.caller && !v.flags.origin)
                        && v1.is_some_and(|v| v.is_const || v.flags.storage);
                    let slot_caller = v1.is_some_and(|v| v.flags.caller && !v.flags.origin)
                        && v0.is_some_and(|v| v.is_const || v.flags.storage);
                    if caller_slot || slot_caller {
                        mapping_slot = true;
                    }
                }
                push_stack(
                    &mut stack,
                    Val::with_flags(Flags {
                        mapping_slot,
                        ..Flags::default()
                    }),
                );
            }
            0x30 => push_stack(
                &mut stack,
                Val::with_flags(Flags {
                    storage: true,
                    ..Flags::default()
                }),
            ),
            0x32 => push_stack(
                &mut stack,
                Val::with_flags(Flags {
                    origin: true,
                    ..Flags::default()
                }),
            ),
            0x33 => push_stack(
                &mut stack,
                Val::with_flags(Flags {
                    caller: true,
                    ..Flags::default()
                }),
            ),
            0x42 => push_stack(
                &mut stack,
                Val::with_flags(Flags {
                    timestamp: true,
                    ..Flags::default()
                }),
            ),
            0x35 => {
                let off = pop_stack(&mut stack);
                let off_val = off.const_val;
                if off_val != Some(0) {
                    local_facts |= F_CALLDATA;
                }
                push_stack(
                    &mut stack,
                    Val::with_flags(Flags {
                        calldata: true,
                        ..Flags::default()
                    }),
                );
            }
            0x36 => push_stack(&mut stack, Val::unknown()),
            0x51 => {
                let off = pop_stack(&mut stack);
                let off_val = off.const_val;
                let mut oracle_val: Option<Val> = None;
                if oracle_returned {
                    match (off_val, oracle_return) {
                        (Some(o), Some((ret_off, ret_size, osel))) => {
                            if o >= ret_off && o < ret_off.saturating_add(ret_size) {
                                let word = (o - ret_off) / 0x20;
                                let is_latest = osel == sel.latest_round_data;
                                // latestRoundData returns (roundId, answer,
                                // startedAt, updatedAt, answeredInRound): answer
                                // is word 1 and updatedAt is word 3. getPrice
                                // returns the positive price in word 0 (we also
                                // accept word 1 for legacy tuple-style fixtures).
                                let price_word = if is_latest {
                                    word == 1
                                } else {
                                    word == 0 || word == 1
                                };
                                let updated_word = word == 3;
                                oracle_val = Some(Val::with_flags(Flags {
                                    oracle: true,
                                    oracle_price: price_word,
                                    oracle_updated_at: updated_word,
                                    ..Flags::default()
                                }));
                            }
                        }
                        _ => {
                            oracle_val = Some(Val::with_flags(Flags {
                                oracle: true,
                                ..Flags::default()
                            }));
                        }
                    }
                }
                if let Some(v) = oracle_val {
                    push_stack(&mut stack, v);
                } else if let Some(o) = off_val {
                    if let Some(v) = mem.get(&o) {
                        push_stack(&mut stack, v.clone());
                    } else {
                        push_stack(&mut stack, Val::unknown());
                    }
                } else {
                    push_stack(&mut stack, Val::unknown());
                }
            }
            0x52 => {
                let offset = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                if let Some(o) = offset.const_val {
                    mem.insert(o, value);
                }
            }
            0x54 => {
                let slot = pop_stack(&mut stack);
                let keeper_value = slot.flags.mapping_slot;
                push_stack(
                    &mut stack,
                    Val::with_flags(Flags {
                        storage: true,
                        keeper_value,
                        ..Flags::default()
                    }),
                );
            }
            0x55 => {
                let _key = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                // Only facts carried by the stored value (plus dominating guard
                // facts added later) are relevant to this sink.
                let sink_facts = flags_to_facts(&value.flags);
                sinks.push(Sink {
                    kind: SinkKind::SStore,
                    pc: insn.pc,
                    local_facts: sink_facts,
                });
            }
            0x56 => {
                let _ = pop_stack(&mut stack);
            }
            0x57 => {
                let _target = pop_stack(&mut stack);
                let cond = pop_stack(&mut stack);
                if let Some(g) = classify_guard(kind, &cond, insns, cfg, block) {
                    guard = Some(g);
                }
            }
            0xf1 | 0xf2 | 0xf4 => {
                let mut popped: Vec<Val> = Vec::with_capacity(insn.opcode.inputs as usize);
                for _ in 0..insn.opcode.inputs {
                    popped.push(pop_stack(&mut stack));
                }
                let mut arg_flags = Flags::default();
                for v in &popped {
                    arg_flags = arg_flags.union(&v.flags);
                }
                let oracle_sel = if b == 0xf1 {
                    pending_selector.filter(|s| sel.is_oracle_selector(*s))
                } else {
                    None
                };
                if let Some(s) = oracle_sel {
                    // CALL to an oracle selector is a price read, not a settlement sink.
                    let ret_off = popped.get(5).and_then(|v| v.const_val);
                    let ret_size = popped.get(6).and_then(|v| v.const_val);
                    local_facts |= F_ORACLE;
                    local_facts |= flags_to_facts(&arg_flags) & !F_ORACLE;
                    oracle_returned = true;
                    oracle_return = match (ret_off, ret_size) {
                        (Some(o), Some(z)) => Some((o, z, s)),
                        _ => None,
                    };
                    local_oracle_layout = oracle_return;
                    saw_oracle = true;
                    pending_selector = None;
                    for _ in 0..insn.opcode.outputs {
                        push_stack(
                            &mut stack,
                            Val::with_flags(Flags {
                                oracle_success: true,
                                ..Flags::default()
                            }),
                        );
                    }
                } else {
                    let sink_facts = flags_to_facts(&arg_flags);
                    sinks.push(Sink {
                        kind: SinkKind::Call,
                        pc: insn.pc,
                        local_facts: sink_facts,
                    });
                    pending_selector = None;
                    for _ in 0..insn.opcode.outputs {
                        push_stack(&mut stack, Val::unknown());
                    }
                }
            }
            0xfa => {
                let mut popped: Vec<Val> = Vec::with_capacity(insn.opcode.inputs as usize);
                for _ in 0..insn.opcode.inputs {
                    popped.push(pop_stack(&mut stack));
                }
                let mut arg_flags = Flags::default();
                for v in &popped {
                    arg_flags = arg_flags.union(&v.flags);
                }
                if let Some(s) = pending_selector
                    && sel.is_oracle_selector(s)
                {
                    let ret_off = popped.get(4).and_then(|v| v.const_val);
                    let ret_size = popped.get(5).and_then(|v| v.const_val);
                    local_facts |= F_ORACLE;
                    local_facts |= flags_to_facts(&arg_flags) & !F_ORACLE;
                    oracle_returned = true;
                    oracle_return = match (ret_off, ret_size) {
                        (Some(o), Some(z)) => Some((o, z, s)),
                        _ => None,
                    };
                    local_oracle_layout = oracle_return;
                    saw_oracle = true;
                    pending_selector = None;
                    for _ in 0..insn.opcode.outputs {
                        push_stack(
                            &mut stack,
                            Val::with_flags(Flags {
                                oracle_success: true,
                                ..Flags::default()
                            }),
                        );
                    }
                } else {
                    pending_selector = None;
                    for _ in 0..insn.opcode.outputs {
                        push_stack(&mut stack, Val::unknown());
                    }
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_stack(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    push_stack(&mut stack, Val::unknown());
                }
            }
        }
    }

    BlockInfo {
        seq_facts: local_facts,
        guard,
        sinks,
        saw_oracle,
        local_oracle_layout,
    }
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &evm_re::cfg::ControlFlowGraph,
    entry_pc: usize,
    kind: EntryKind,
    sel: &Selectors,
) -> Option<FuncFacts> {
    let entry_block = if cfg.blocks.contains_key(&entry_pc) {
        entry_pc
    } else {
        cfg.blocks
            .values()
            .find(|b| b.start_pc <= entry_pc && entry_pc < b.end_pc)
            .map(|b| b.start_pc)?
    };
    let reachable = cfg.reachable_from(entry_block, MAX_REACHABLE_BLOCKS);
    if reachable.is_empty() {
        return None;
    }

    let mut preds: BTreeMap<usize, Vec<(usize, EdgeKind)>> = BTreeMap::new();
    for &pc in &reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            if reachable.contains(&edge.target_pc) {
                preds
                    .entry(edge.target_pc)
                    .or_default()
                    .push((pc, edge.kind.clone()));
            }
        }
    }

    let solve_in_masks = |infos: &BTreeMap<usize, BlockInfo>| -> Option<BTreeMap<usize, u32>> {
        let mut in_masks: BTreeMap<usize, u32> = BTreeMap::new();
        for &pc in &reachable {
            in_masks.insert(pc, if pc == entry_block { 0 } else { ALL_FACTS });
        }
        let max_iter = reachable.len().saturating_mul(32).max(32);
        for _ in 0..max_iter {
            let mut changed = false;
            for &pc in &reachable {
                let new_in = if pc == entry_block {
                    0
                } else {
                    let mut mask = ALL_FACTS;
                    if let Some(ps) = preds.get(&pc) {
                        for (pred_pc, edge_kind) in ps {
                            let pred_info = infos.get(pred_pc)?;
                            let mut out = in_masks.get(pred_pc).copied().unwrap_or(ALL_FACTS)
                                | pred_info.seq_facts;
                            if let Some(g) = pred_info.guard {
                                let applies = match g.pass_true {
                                    Some(pass_true) => match edge_kind {
                                        EdgeKind::ConditionalJumpTrue => pass_true,
                                        EdgeKind::ConditionalJumpFalse => !pass_true,
                                        _ => false,
                                    },
                                    None => true,
                                };
                                if applies {
                                    out |= g.fact;
                                }
                            }
                            mask &= out;
                        }
                    }
                    mask
                };
                if in_masks.get(&pc).copied() != Some(new_in) {
                    in_masks.insert(pc, new_in);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Some(in_masks)
    };

    let mut infos: BTreeMap<usize, BlockInfo> = BTreeMap::new();
    for &pc in &reachable {
        let block = cfg.blocks.get(&pc)?;
        infos.insert(pc, analyze_block(insns, block, cfg, kind, sel, None));
    }
    let first_masks = solve_in_masks(&infos)?;

    // Determine the oracle return-data layout (retOffset, retSize, selector)
    // from oracle calls found in this function. When a single layout dominates a
    // block on every path, propagate it so Chainlink words remain identifiable
    // after guards split basic blocks.
    let layouts: BTreeSet<OracleLayout> = infos
        .values()
        .filter_map(|info| info.local_oracle_layout)
        .collect();
    if layouts.len() == 1 {
        let layout = *layouts.iter().next()?;
        let mut second = BTreeMap::new();
        for &pc in &reachable {
            let block = cfg.blocks.get(&pc)?;
            let dominates = first_masks.get(&pc).copied().unwrap_or(0) & F_ORACLE != 0;
            let inherited = if dominates { Some(layout) } else { None };
            second.insert(pc, analyze_block(insns, block, cfg, kind, sel, inherited));
        }
        infos = second;
    }
    let in_masks = solve_in_masks(&infos)?;

    let mut facts = FuncFacts::default();
    for &pc in &reachable {
        let info = infos.get(&pc)?;
        if info.saw_oracle || info.seq_facts & F_ORACLE != 0 {
            facts.saw_oracle_call = true;
        }
        let base = in_masks.get(&pc).copied().unwrap_or(0);
        // Only guard-certified facts dominate from predecessor blocks; value
        // facts come from the stored value / call arguments themselves.
        let guard_base = base & GUARD_FACTS;
        for sink in &info.sinks {
            let mask = guard_base | sink.local_facts;
            if mask & F_ORACLE != 0 {
                facts.saw_oracle_call = true;
            }
            match sink.kind {
                SinkKind::SStore => facts.sstore_sinks.push((sink.pc, mask)),
                SinkKind::Call => facts.call_sinks.push((sink.pc, mask)),
            }
        }
    }
    facts.sstore_sinks.sort_by_key(|(pc, _)| *pc);
    facts.call_sinks.sort_by_key(|(pc, _)| *pc);
    Some(facts)
}

fn detect_execute_order(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let masks = facts.all_sink_masks();
    if masks.is_empty() {
        return None;
    }
    // A calldata-supplied execution price reaches settlement without a trusted
    // on-chain oracle price dominating the sink.
    let calldata_settlements: Vec<u32> = masks
        .iter()
        .copied()
        .filter(|m| m & F_CALLDATA != 0 && m & F_ORACLE == 0)
        .collect();
    if calldata_settlements.is_empty() {
        return None;
    }
    let unguarded = calldata_settlements
        .iter()
        .any(|m| m & (F_CALLER | F_KEEPER_MAP) == 0);
    if !unguarded {
        return None;
    }
    Some(Finding {
        detector: "UnprotectedKeeperOrderExecution".to_string(),
        severity: Severity::Critical.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason: "order execution settles a trade with calldata-supplied price without a dominating polarity-checked keeper guard (CALLER == keeper or keepers[CALLER] mapping)".to_string(),
    })
}

fn detect_funding(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let funding_sinks: Vec<u32> = facts
        .sstore_sinks
        .iter()
        .filter(|(_, mask)| mask & F_TIME_DELTA != 0 && mask & F_MUL != 0)
        .map(|(_, mask)| *mask)
        .collect();
    if funding_sinks.is_empty() {
        return None;
    }
    let missing_cap = funding_sinks.iter().any(|mask| mask & F_RATE_CAP == 0);
    if !missing_cap {
        return None;
    }
    Some(Finding {
        detector: "UnboundedFundingRateDelta".to_string(),
        severity: Severity::High.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason: "funding accrual folds SUB(TIMESTAMP, lastFundingTime) * rate into cumulative funding SSTORE without a dominating rate cap/clamp or time-delta cap".to_string(),
    })
}

fn detect_leverage_or_oi(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let risk_sinks: Vec<u32> = facts
        .sstore_sinks
        .iter()
        .filter(|(_, mask)| mask & (F_ADD | F_MUL) != 0)
        .map(|(_, mask)| *mask)
        .collect();
    if risk_sinks.is_empty() {
        return None;
    }
    let missing_leverage = risk_sinks.iter().any(|mask| mask & F_MAX_LEVERAGE == 0);
    let missing_oi = risk_sinks.iter().any(|mask| mask & F_OI_CAP == 0);
    if !missing_leverage && !missing_oi {
        return None;
    }
    let reason = match (missing_leverage, missing_oi) {
        (true, true) => "position/open-interest SSTORE lacks a dominating max-leverage check (size <= collateral * maxLeverage) and global open-interest cap (newOI <= maxOI)".to_string(),
        (true, false) => "position/open-interest SSTORE lacks a dominating max-leverage check (size <= collateral * maxLeverage)".to_string(),
        (false, true) => "position/open-interest SSTORE lacks a dominating global open-interest cap (newOI <= maxOI)".to_string(),
        (false, false) => unreachable!(),
    };
    Some(Finding {
        detector: "MissingLeverageOrOpenInterestCap".to_string(),
        severity: Severity::High.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason,
    })
}

fn detect_oracle_settlement(
    selector: String,
    entry_pc: usize,
    facts: &FuncFacts,
) -> Option<Finding> {
    // Only sinks whose value actually depends on oracle data are settlements in
    // this class; a pure local accounting mutation (e.g. closePosition reducing
    // open interest with MLOAD/MSTORE scratch work and no oracle query) is not.
    let masks: Vec<u32> = facts
        .all_sink_masks()
        .into_iter()
        .filter(|m| m & F_ORACLE != 0)
        .collect();
    if masks.is_empty() {
        return None;
    }
    let missing_call_ok = masks.iter().any(|mask| mask & F_ORACLE_OK == 0);
    let missing_price = masks.iter().any(|mask| mask & F_PRICE_POSITIVE == 0);
    let missing_freshness = masks.iter().any(|mask| mask & F_FRESHNESS == 0);
    if !missing_call_ok && !missing_price && !missing_freshness {
        return None;
    }
    let mut missing = Vec::new();
    if missing_call_ok {
        missing.push("checked oracle call status (ISZERO(success) -> revert)");
    }
    if missing_price {
        missing.push("price > 0 check (GT/SGT(answer, 0))");
    }
    if missing_freshness {
        missing.push("freshness check (TIMESTAMP - updatedAt <= maxDelay)");
    }
    let reason = format!(
        "oracle settlement lacks a dominating {}",
        missing.join(" and ")
    );
    Some(Finding {
        detector: "ZeroPriceOrUncheckedOracleSettlement".to_string(),
        severity: Severity::Critical.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason,
    })
}

fn analyze_perpetuals(raw_bytecode: &[u8]) -> AnalysisReport {
    let (pipeline, insns, cfg) = analyze_bytecode(raw_bytecode);
    let sel = Selectors::new();
    let mut findings = Vec::new();
    for function in &pipeline.dispatch.functions {
        let Some(selector4) = parse_selector_hex(&function.selector) else {
            continue;
        };
        let kind = sel.classify(selector4);
        if kind == EntryKind::Other {
            continue;
        }
        let Some(facts) = analyze_function(&insns, &cfg, function.entry_pc, kind, &sel) else {
            continue;
        };
        let finding = match kind {
            EntryKind::ExecuteOrder => {
                detect_execute_order(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::Funding => {
                detect_funding(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::OpenPosition => {
                detect_leverage_or_oi(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::ClosePosition | EntryKind::Liquidate => {
                detect_oracle_settlement(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::Other => None,
        };
        if let Some(f) = finding {
            findings.push(f);
        }
    }
    findings.sort_by(|a, b| {
        (
            a.function_selector.as_str(),
            a.detector.as_str(),
            a.reason.as_str(),
        )
            .cmp(&(
                b.function_selector.as_str(),
                b.detector.as_str(),
                b.reason.as_str(),
            ))
    });
    AnalysisReport {
        schema_version: 1,
        codehash: pipeline.codehash,
        raw_len: pipeline.raw_len,
        exec_len: pipeline.exec_len,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Bytecode assembler used by offline fixtures
// ---------------------------------------------------------------------------

struct Fixup {
    pos: usize,
    label: String,
}

struct Asm {
    code: Vec<u8>,
    labels: HashMap<String, usize>,
    fixups: Vec<Fixup>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push_imm(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.code.push(0x60);
            self.code.push(0x00);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_imm(&bytes[first..]);
    }

    fn push4(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn push20(&mut self, bytes: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&bytes);
    }

    fn push_label2(&mut self, label: &str) {
        let imm_pos = self.code.len() + 1;
        self.code.push(0x61);
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push(Fixup {
            pos: imm_pos,
            label: label.to_string(),
        });
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(self.labels.insert(name.to_string(), pc).is_none());
        self.code.push(0x5b);
    }

    fn emit_revert(&mut self) {
        self.push_u64(0);
        self.push_u64(0);
        self.raw(&[0xfd]);
    }

    fn finalize(mut self) -> Vec<u8> {
        for fixup in &self.fixups {
            let target = *self
                .labels
                .get(&fixup.label)
                .unwrap_or_else(|| panic!("missing label {}", fixup.label));
            assert!(target <= u16::MAX as usize);
            let bytes = (target as u16).to_be_bytes();
            self.code[fixup.pos] = bytes[0];
            self.code[fixup.pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], String)]) {
    asm.push_u64(0);
    asm.raw(&[0x35]); // CALLDATALOAD selector word
    asm.push_u64(0xe0);
    asm.raw(&[0x1c]); // SHR
    for (selector, body_label) in entries {
        asm.raw(&[0x80]); // DUP1
        asm.push4(*selector);
        asm.raw(&[0x14]); // EQ
        asm.push_label2(body_label);
        asm.raw(&[0x57]); // JUMPI
    }
    asm.emit_revert();
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.emit_revert();
}

fn emit_caller_eq_guard(asm: &mut Asm, revert_label: &str) {
    // require(msg.sender == keeper)
    asm.raw(&[0x33]); // CALLER
    asm.push20([0x11; 20]);
    asm.raw(&[0x14]); // EQ
    asm.raw(&[0x15]); // ISZERO -> caller != keeper
    asm.push_label2(revert_label);
    asm.raw(&[0x57]); // JUMPI -> revert
}

fn emit_caller_eq_inverted_guard(asm: &mut Asm, revert_label: &str) {
    // Inverted polarity: reverts when caller == keeper.
    asm.raw(&[0x33]);
    asm.push20([0x11; 20]);
    asm.raw(&[0x14]); // EQ
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_origin_guard(asm: &mut Asm, revert_label: &str) {
    // Unsafe tx.origin authorization (must be rejected as keeper auth).
    asm.raw(&[0x32]); // ORIGIN
    asm.push20([0x11; 20]);
    asm.raw(&[0x14, 0x15]);
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_keeper_mapping_guard(asm: &mut Asm, revert_label: &str) {
    // require(keepers[msg.sender])
    asm.raw(&[0x33]); // CALLER (value)
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE(0, caller)
    asm.push_u64(5); // keepers mapping slot
    asm.push_u64(0x20);
    asm.raw(&[0x52]); // MSTORE(0x20, slot)
    asm.push_u64(0x40); // size
    asm.push_u64(0);
    asm.raw(&[0x20]); // KECCAK256(0, 0x40)
    asm.raw(&[0x54]); // SLOAD(keepers[caller])
    asm.raw(&[0x15]); // ISZERO -> not keeper
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_keeper_mapping_inverted_guard(asm: &mut Asm, revert_label: &str) {
    // Inverted polarity: reverts when keepers[caller] is non-zero.
    asm.raw(&[0x33]);
    asm.push_u64(0);
    asm.raw(&[0x52]);
    asm.push_u64(5);
    asm.push_u64(0x20);
    asm.raw(&[0x52]);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.raw(&[0x20]);
    asm.raw(&[0x54]);
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_oracle_call(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]); // SHL
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE selector at 0
    asm.push_u64(0x80); // retSize (4 words: round, price, startedAt, updatedAt)
    asm.push_u64(0x20); // retOffset
    asm.push_u64(0x04); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push20([0x22; 20]); // oracle address
    asm.push_u64(0xffff); // gas
    asm.raw(&[0xfa]); // STATICCALL
    asm.raw(&[0x50]); // POP success (unchecked)
}

fn emit_oracle_call_checked(asm: &mut Asm, selector: [u8; 4], revert_label: &str) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]); // SHL
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE selector at 0
    asm.push_u64(0x80); // retSize (4 words: round, price, startedAt, updatedAt)
    asm.push_u64(0x20); // retOffset
    asm.push_u64(0x04); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push20([0x22; 20]); // oracle address
    asm.push_u64(0xffff); // gas
    asm.raw(&[0xfa]); // STATICCALL -> pushes success flag
    asm.raw(&[0x15]); // ISZERO(success)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]); // JUMPI revert on failure
}

fn emit_oracle_call_via_call_unchecked(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]); // SHL
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE selector at 0
    asm.push_u64(0x80); // retSize
    asm.push_u64(0x20); // retOffset
    asm.push_u64(0x04); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push_u64(0x00); // value
    asm.push20([0x22; 20]); // oracle address
    asm.push_u64(0xffff); // gas
    asm.raw(&[0xf1]); // CALL
    asm.raw(&[0x50]); // POP success (unchecked)
}

fn emit_oracle_word_mload(asm: &mut Asm, word: u64) {
    let offset = 0x20 + word * 0x20;
    asm.push_u64(offset);
    asm.raw(&[0x51]); // MLOAD
}

fn emit_oracle_price_mload(asm: &mut Asm) {
    // answer is Chainlink word 1 at retOffset 0x20 + 0x20.
    emit_oracle_word_mload(asm, 1);
}

fn emit_oracle_updated_at_mload(asm: &mut Asm) {
    // updatedAt is Chainlink word 3 at retOffset 0x20 + 0x60.
    emit_oracle_word_mload(asm, 3);
}

fn emit_settlement_sstore(asm: &mut Asm) {
    // realizedPnl[slot 4] += oraclePrice * size (calldata 4)
    asm.push_u64(4);
    asm.raw(&[0x54]); // SLOAD
    emit_oracle_price_mload(asm);
    asm.push_u64(4);
    asm.raw(&[0x35]); // CALLDATALOAD size
    asm.raw(&[0x02]); // MUL
    asm.raw(&[0x01]); // ADD
    asm.push_u64(4);
    asm.raw(&[0x55]); // SSTORE
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecuteVariant {
    VulnerableCalldataPrice,
    KeeperCallerGuard,
    KeeperMappingGuard,
    KeeperMappingVyperGuard,
    KeeperlessOraclePriced,
    OriginGuard,
    InvertedCallerGuard,
    InvertedMappingGuard,
    KeeperGuardAfterSettle,
    CalldataPriceWithBalanceOfStaticcall,
    CalldataPriceWithDecimalsStaticcall,
    CalldataPriceWithUnrelatedOracleRead,
}

fn emit_unrelated_staticcall(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]); // SHL
    asm.push_u64(0);
    asm.raw(&[0x52]);
    asm.push_u64(0x20); // retSize
    asm.push_u64(0xc0); // retOffset (distinct from oracle range)
    asm.push_u64(0x04); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push20([0x33; 20]);
    asm.push_u64(0xffff);
    asm.raw(&[0xfa]); // STATICCALL
    asm.raw(&[0x50]); // POP
}

fn emit_keeper_mapping_vyper_guard(asm: &mut Asm, revert_label: &str) {
    // Vyper-style keccak256(slot, msg.sender) key/slot order.
    asm.push_u64(5);
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE(0, slot)
    asm.raw(&[0x33]); // CALLER
    asm.push_u64(0x20);
    asm.raw(&[0x52]); // MSTORE(0x20, caller)
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.raw(&[0x20]); // KECCAK256(0, 0x40)
    asm.raw(&[0x54]); // SLOAD
    asm.raw(&[0x15]); // ISZERO
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_execute_vulnerable_settle(asm: &mut Asm) {
    // settlement = calldata price (offset 36) * size (offset 4)
    asm.push_u64(4);
    asm.raw(&[0x35]); // size
    asm.push_u64(36);
    asm.raw(&[0x35]); // caller-supplied execution price
    asm.raw(&[0x02]); // MUL
    asm.push_u64(4);
    asm.raw(&[0x55]); // SSTORE position/settlement
}

fn build_execute_order(signature: &str, variant: ExecuteVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let exec_sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(exec_sel, "fn_exec".to_string())]);
    asm.label("fn_exec");
    let rev = "exec_revert";
    match variant {
        ExecuteVariant::VulnerableCalldataPrice => {
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
        }
        ExecuteVariant::KeeperCallerGuard => {
            emit_caller_eq_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::KeeperMappingGuard => {
            emit_keeper_mapping_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::KeeperlessOraclePriced => {
            emit_oracle_call(&mut asm, keccak4(SIG_LATEST_ROUND_DATA));
            asm.push_u64(4);
            asm.raw(&[0x35]); // size arg
            emit_oracle_price_mload(&mut asm);
            asm.raw(&[0x02]); // MUL
            asm.push_u64(4);
            asm.raw(&[0x55]);
            asm.raw(&[0x00]);
        }
        ExecuteVariant::OriginGuard => {
            emit_origin_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::InvertedCallerGuard => {
            emit_caller_eq_inverted_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::InvertedMappingGuard => {
            emit_keeper_mapping_inverted_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::KeeperGuardAfterSettle => {
            emit_execute_vulnerable_settle(&mut asm);
            emit_caller_eq_guard(&mut asm, rev);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::KeeperMappingVyperGuard => {
            emit_keeper_mapping_vyper_guard(&mut asm, rev);
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        ExecuteVariant::CalldataPriceWithBalanceOfStaticcall => {
            emit_unrelated_staticcall(&mut asm, keccak4("balanceOf(address)"));
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
        }
        ExecuteVariant::CalldataPriceWithDecimalsStaticcall => {
            emit_unrelated_staticcall(&mut asm, keccak4("decimals()"));
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
        }
        ExecuteVariant::CalldataPriceWithUnrelatedOracleRead => {
            emit_oracle_call(&mut asm, keccak4(SIG_LATEST_ROUND_DATA));
            emit_execute_vulnerable_settle(&mut asm);
            asm.raw(&[0x00]);
        }
    }
    asm.finalize()
}

fn emit_funding_delta_and_rate(asm: &mut Asm) {
    // delta = block.timestamp - lastFundingTime(slot 1)
    asm.push_u64(1);
    asm.raw(&[0x54]); // SLOAD lastFundingTime
    asm.raw(&[0x42]); // TIMESTAMP
    asm.raw(&[0x03]); // SUB(timestamp, lastFundingTime)
    // rateDelta = delta * ratePerSec(0x10)
    asm.push_u64(0x10);
    asm.raw(&[0x02]); // MUL
}

fn emit_funding_rate_cap_guard(asm: &mut Asm, revert_label: &str, inverted: bool) {
    // require(rateDelta <= maxRateConst)
    if inverted {
        // Inverted polarity: LT(rate, maxRate) reverts on safe/under-cap rates.
        asm.push_u64(0x40); // maxRate
        emit_funding_delta_and_rate(asm); // rate top
        asm.raw(&[0x10]); // LT(rate, maxRate)
    } else {
        // GT(rate, maxRate): rate exceeds the cap.
        asm.push_u64(0x40); // maxRate
        emit_funding_delta_and_rate(asm); // rate top
        asm.raw(&[0x11]); // GT(rate, maxRate)
    }
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_funding_time_delta_cap_guard(asm: &mut Asm, revert_label: &str) {
    // require(delta <= maxDelta)
    asm.push_u64(1);
    asm.raw(&[0x54]);
    asm.raw(&[0x42]); // TIMESTAMP
    asm.raw(&[0x03]); // delta
    asm.push_u64(0x20); // maxDelta
    asm.raw(&[0x10]); // LT(maxDelta, delta)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_funding_accumulate(asm: &mut Asm) {
    // fundingIndex(slot 0) += delta * ratePerSec
    asm.push_u64(0);
    asm.raw(&[0x54]);
    emit_funding_delta_and_rate(asm);
    asm.raw(&[0x01]); // ADD
    asm.push_u64(0);
    asm.raw(&[0x55]); // SSTORE fundingIndex
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FundingVariant {
    VulnerableNoCap,
    CappedLtMaxRate,
    CappedGtMaxRate,
    CappedTimeDelta,
    ClampedBranch,
    ClampedMinNoPop,
    ClampedDeltaBranch,
    InvertedPolarity,
    CapAfterSstore,
    EventOnlyTimestamp,
    InvertedClampedBranch,
}

fn build_funding(variant: FundingVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(SIG_ACCRUE_FUNDING);
    emit_dispatcher(&mut asm, &[(sel, "fn_funding".to_string())]);
    asm.label("fn_funding");
    let rev = "funding_revert";
    match variant {
        FundingVariant::VulnerableNoCap => {
            emit_funding_accumulate(&mut asm);
            asm.raw(&[0x00]);
        }
        FundingVariant::CappedLtMaxRate => {
            // LT(maxRate, rate) -> revert (maxRate < rate).
            emit_funding_delta_and_rate(&mut asm);
            asm.push_u64(0x40);
            asm.raw(&[0x10]); // LT(maxRate, rate)
            asm.push_label2(rev);
            asm.raw(&[0x57]);
            emit_funding_accumulate(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        FundingVariant::CappedGtMaxRate => {
            emit_funding_rate_cap_guard(&mut asm, rev, false);
            emit_funding_accumulate(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        FundingVariant::CappedTimeDelta => {
            emit_funding_time_delta_cap_guard(&mut asm, rev);
            emit_funding_accumulate(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        FundingVariant::ClampedBranch => {
            // if (rateDelta > maxRate) rateDelta = maxRate;
            asm.push_u64(0x40); // maxRate
            emit_funding_delta_and_rate(&mut asm); // rate top
            asm.raw(&[0x11]); // GT(rate, max)
            asm.push_label2("funding_clamp");
            asm.raw(&[0x57]);
            asm.push_label2("funding_merge");
            asm.raw(&[0x56]); // JUMP merge (safe branch)
            asm.label("funding_clamp");
            asm.raw(&[0x50]); // POP tainted rate
            asm.push_u64(0x40); // capped value
            asm.push_label2("funding_merge");
            asm.raw(&[0x56]);
            asm.label("funding_merge");
            asm.push_u64(0);
            asm.raw(&[0x54]);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x01]);
            asm.push_u64(0);
            asm.raw(&[0x55]);
            asm.raw(&[0x00]);
        }
        FundingVariant::InvertedPolarity => {
            emit_funding_rate_cap_guard(&mut asm, rev, true);
            emit_funding_accumulate(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        FundingVariant::CapAfterSstore => {
            emit_funding_accumulate(&mut asm);
            emit_funding_rate_cap_guard(&mut asm, rev, false);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        FundingVariant::ClampedMinNoPop => {
            // if (rateDelta > maxRate) rateDelta = maxRate; (no POP in clamp block)
            asm.push_u64(0x40);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x11]); // GT(rate, max)
            asm.push_label2("funding_min_clamp");
            asm.raw(&[0x57]);
            asm.push_label2("funding_min_merge");
            asm.raw(&[0x56]);
            asm.label("funding_min_clamp");
            asm.push_u64(0x40);
            asm.push_label2("funding_min_merge");
            asm.raw(&[0x56]);
            asm.label("funding_min_merge");
            asm.push_u64(0);
            asm.raw(&[0x54]);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x01]);
            asm.push_u64(0);
            asm.raw(&[0x55]);
            asm.raw(&[0x00]);
        }
        FundingVariant::ClampedDeltaBranch => {
            // dt = TIMESTAMP - lastTime; if (dt > maxDt) dt = maxDt; then accrue.
            asm.push_u64(0x20); // maxDt
            asm.push_u64(1);
            asm.raw(&[0x54]);
            asm.raw(&[0x42]);
            asm.raw(&[0x03]); // delta
            asm.raw(&[0x11]); // GT(delta, maxDt)
            asm.push_label2("funding_dt_clamp");
            asm.raw(&[0x57]);
            asm.push_label2("funding_dt_merge");
            asm.raw(&[0x56]);
            asm.label("funding_dt_clamp");
            asm.push_u64(0x20);
            asm.push_label2("funding_dt_merge");
            asm.raw(&[0x56]);
            asm.label("funding_dt_merge");
            asm.push_u64(0);
            asm.raw(&[0x54]);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x01]);
            asm.push_u64(0);
            asm.raw(&[0x55]);
            asm.raw(&[0x00]);
        }
        FundingVariant::EventOnlyTimestamp => {
            // Emit an event carrying delta, then only update lastFundingTime.
            asm.push_u64(1);
            asm.raw(&[0x54]);
            asm.raw(&[0x42]);
            asm.raw(&[0x03]); // delta = timestamp - lastFundingTime
            asm.push_u64(0);
            asm.raw(&[0x52]); // MSTORE(0, delta)
            asm.push_u64(32);
            asm.push_u64(0);
            asm.raw(&[0xa0]); // LOG0(0, 32)
            asm.raw(&[0x42]); // TIMESTAMP value
            asm.push_u64(1); // slot 1 key
            asm.raw(&[0x55]); // SSTORE lastFundingTime = TIMESTAMP
            asm.raw(&[0x00]);
        }
        FundingVariant::InvertedClampedBranch => {
            // Inverted clamp: if (rate < maxRate) rate = maxRate; does not bound high rates.
            asm.push_u64(0x40);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x10]); // LT(rate, max)
            asm.push_label2("funding_inv_clamp");
            asm.raw(&[0x57]);
            asm.push_label2("funding_inv_merge");
            asm.raw(&[0x56]);
            asm.label("funding_inv_clamp");
            asm.push_u64(0x40);
            asm.push_label2("funding_inv_merge");
            asm.raw(&[0x56]);
            asm.label("funding_inv_merge");
            asm.push_u64(0);
            asm.raw(&[0x54]);
            emit_funding_delta_and_rate(&mut asm);
            asm.raw(&[0x01]);
            asm.push_u64(0);
            asm.raw(&[0x55]);
            asm.raw(&[0x00]);
        }
    }
    asm.finalize()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PositionVariant {
    MissingBoth,
    MissingLeverage,
    MissingOiCap,
    SafeBoth,
    SafeBothAltOrder,
    InvertedLeverage,
    InvertedOiCap,
    InvertedLeverageAlt,
    InvertedOiCapAlt,
    LeverageAfterSstore,
}

fn emit_open_position_mutation(asm: &mut Asm) {
    // positionSize[slot 1] += size(calldata 4)
    asm.push_u64(1);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]);
    asm.push_u64(1);
    asm.raw(&[0x55]);
    // openInterest[slot 2] += size(calldata 4)
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]);
    asm.push_u64(2);
    asm.raw(&[0x55]);
}

fn emit_max_leverage_guard(asm: &mut Asm, revert_label: &str, inverted: bool) {
    // require(size <= collateral * maxLeverage)
    // limit = collateral(calldata 36) * 20
    asm.push_u64(36);
    asm.raw(&[0x35]); // collateral
    asm.push_u64(20); // maxLeverage
    asm.raw(&[0x02]); // MUL
    if inverted {
        // Inverted: revert when size < limit (allows over-leveraged sizes).
        asm.push_u64(4);
        asm.raw(&[0x35]); // size
        asm.raw(&[0x10]); // LT(limit? top=size? Let's compute: stack [limit]; push size => [limit, size]; LT => size < limit
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    } else {
        // GT(size, limit): push limit already on stack then push size => top=size, second=limit
        asm.push_u64(4);
        asm.raw(&[0x35]); // size
        asm.raw(&[0x11]); // GT(size, limit)
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    }
}

fn emit_max_leverage_guard_alt(asm: &mut Asm, revert_label: &str) {
    // require(collateral * maxLeverage >= size), written as
    // LT(limit, size) -> REVERT.
    asm.push_u64(4);
    asm.raw(&[0x35]); // size
    asm.push_u64(36);
    asm.raw(&[0x35]); // collateral
    asm.push_u64(20); // maxLeverage
    asm.raw(&[0x02]); // limit
    asm.raw(&[0x10]); // LT(limit, size)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_max_leverage_inverted_gt(asm: &mut Asm, revert_label: &str) {
    // Inverted: GT(limit, size) -> REVERT rejects safe under-leveraged sizes.
    asm.push_u64(4);
    asm.raw(&[0x35]); // size
    asm.push_u64(36);
    asm.raw(&[0x35]);
    asm.push_u64(20);
    asm.raw(&[0x02]); // limit
    asm.raw(&[0x11]); // GT(limit, size)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_max_oi_guard_alt(asm: &mut Asm, revert_label: &str) {
    // require(newOI <= maxOI), written as LT(maxOI, newOI) -> REVERT.
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]); // newOI
    asm.push_u64(10_000); // maxOI
    asm.raw(&[0x10]); // LT(maxOI, newOI)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_max_oi_inverted_gt(asm: &mut Asm, revert_label: &str) {
    // Inverted: GT(maxOI, newOI) -> REVERT rejects safe under-cap open interest.
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]); // newOI
    asm.push_u64(10_000); // maxOI
    asm.raw(&[0x11]); // GT(maxOI, newOI)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_max_oi_guard(asm: &mut Asm, revert_label: &str, inverted: bool) {
    // newOI = openInterest(slot 2) + size(calldata 4)
    asm.push_u64(10_000); // maxOI
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]); // newOI top, maxOI second
    if inverted {
        // Inverted: LT(newOI, maxOI) reverts on safe/under-cap open interest.
        asm.raw(&[0x10]); // LT(newOI, maxOI)
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    } else {
        asm.raw(&[0x11]); // GT(newOI, maxOI)
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    }
}

fn build_open_position(signature: &str, variant: PositionVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(sel, "fn_open".to_string())]);
    asm.label("fn_open");
    let rev = "open_revert";
    let lev_before = matches!(
        variant,
        PositionVariant::MissingOiCap
            | PositionVariant::SafeBoth
            | PositionVariant::SafeBothAltOrder
            | PositionVariant::InvertedLeverage
            | PositionVariant::InvertedOiCap
            | PositionVariant::InvertedLeverageAlt
            | PositionVariant::InvertedOiCapAlt
    );
    let oi_before = matches!(
        variant,
        PositionVariant::MissingLeverage
            | PositionVariant::SafeBoth
            | PositionVariant::SafeBothAltOrder
            | PositionVariant::InvertedLeverage
            | PositionVariant::InvertedOiCap
            | PositionVariant::InvertedLeverageAlt
            | PositionVariant::InvertedOiCapAlt
    );
    let lev_after = matches!(variant, PositionVariant::LeverageAfterSstore);
    if lev_before {
        match variant {
            PositionVariant::SafeBothAltOrder => emit_max_leverage_guard_alt(&mut asm, rev),
            PositionVariant::InvertedLeverageAlt => emit_max_leverage_inverted_gt(&mut asm, rev),
            _ => emit_max_leverage_guard(
                &mut asm,
                rev,
                matches!(variant, PositionVariant::InvertedLeverage),
            ),
        }
    }
    if oi_before {
        match variant {
            PositionVariant::SafeBothAltOrder => emit_max_oi_guard_alt(&mut asm, rev),
            PositionVariant::InvertedOiCapAlt => emit_max_oi_inverted_gt(&mut asm, rev),
            _ => emit_max_oi_guard(
                &mut asm,
                rev,
                matches!(variant, PositionVariant::InvertedOiCap),
            ),
        }
    }
    emit_open_position_mutation(&mut asm);
    if lev_after {
        emit_max_leverage_guard(&mut asm, rev, false);
    }
    asm.raw(&[0x00]);
    if matches!(
        variant,
        PositionVariant::MissingLeverage
            | PositionVariant::MissingOiCap
            | PositionVariant::SafeBoth
            | PositionVariant::SafeBothAltOrder
            | PositionVariant::InvertedLeverage
            | PositionVariant::InvertedOiCap
            | PositionVariant::InvertedLeverageAlt
            | PositionVariant::InvertedOiCapAlt
            | PositionVariant::LeverageAfterSstore
    ) {
        emit_revert_block(&mut asm, rev);
    }
    asm.finalize()
}

fn emit_price_positive_guard(asm: &mut Asm, revert_label: &str, inverted: bool) {
    // require(price > 0)
    if inverted {
        // Inverted: LT(price, 0) reversed / GT(0, price) reverting the wrong side.
        asm.push_u64(0); // zero
        emit_oracle_price_mload(asm); // price top, 0 second
        asm.raw(&[0x10]); // LT(price, 0) (top price < second zero)
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    } else {
        // GT(price, 0): push zero then price => top price > second zero
        asm.push_u64(0);
        emit_oracle_price_mload(asm);
        asm.raw(&[0x11]); // GT(price, 0)
        asm.raw(&[0x15]); // ISZERO -> !(price > 0)
        asm.push_label2(revert_label);
        asm.raw(&[0x57]);
    }
}

fn emit_price_positive_sgt_guard(asm: &mut Asm, revert_label: &str) {
    // require(SGT(answer, 0)): signed int256 positivity.
    asm.push_u64(0);
    emit_oracle_price_mload(asm);
    asm.raw(&[0x13]); // SGT(answer, 0)
    asm.raw(&[0x15]); // ISZERO
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_price_positive_sgt_zero_guard(asm: &mut Asm, revert_label: &str) {
    // Inverted SGT(0, answer) -> REVERT: rejects negative prices but allows zero.
    emit_oracle_price_mload(asm);
    asm.push_u64(0);
    asm.raw(&[0x13]); // SGT(0, answer)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_price_positive_unrevert_guard(asm: &mut Asm, revert_label: &str) {
    // Correct comparison but inverted branch (reverts when price > 0): unsafe polarity.
    asm.push_u64(0);
    emit_oracle_price_mload(asm);
    asm.raw(&[0x11]); // GT(price, 0)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_freshness_guard_alt_inverted(asm: &mut Asm, revert_label: &str) {
    // Inverted: GT(maxDelay, delta) -> REVERT rejects fresh oracle data.
    emit_oracle_updated_at_mload(asm);
    asm.raw(&[0x42]);
    asm.raw(&[0x03]); // delta
    asm.push_u64(3_600); // maxDelay on top
    asm.raw(&[0x11]); // GT(maxDelay, delta)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_wrong_word_guards(asm: &mut Asm, revert_label: &str) {
    // Price guard on roundId (word 0) and freshness on startedAt (word 2).
    asm.push_u64(0);
    emit_oracle_word_mload(asm, 0);
    asm.raw(&[0x11]); // GT(roundId, 0)
    asm.raw(&[0x15]);
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
    asm.push_u64(3_600);
    emit_oracle_word_mload(asm, 2);
    asm.raw(&[0x42]);
    asm.raw(&[0x03]);
    asm.raw(&[0x11]); // GT(ts - startedAt, maxDelay)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_freshness_guard(asm: &mut Asm, revert_label: &str, inverted: bool) {
    // require(timestamp - updatedAt <= maxDelay)
    asm.push_u64(3_600); // maxDelay
    emit_oracle_updated_at_mload(asm);
    asm.raw(&[0x42]); // TIMESTAMP top
    asm.raw(&[0x03]); // SUB(timestamp, updatedAt) -> delta top
    if inverted {
        // Inverted: LT(delta, maxDelay) reverts on fresh oracle data.
        asm.raw(&[0x10]); // LT(delta, maxDelay)
    } else {
        // Stale when delta > maxDelay.
        asm.raw(&[0x11]); // GT(delta, maxDelay)
    }
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OracleVariant {
    Safe,
    SafeSgt,
    MissingPriceCheck,
    MissingFreshness,
    MissingBoth,
    InvertedPricePolarity,
    InvertedPriceBranch,
    InvertedSignedPriceSgtZero,
    InvertedFreshnessPolarity,
    InvertedFreshnessAlt,
    PriceCheckAfterSettle,
    FreshnessCheckAfterSettle,
    UncheckedStaticcallStatus,
    UncheckedCallOpcodeStatus,
    WrongChainlinkWord,
}

fn build_oracle_settlement(signature: &str, variant: OracleVariant) -> Vec<u8> {
    build_oracle_settlement_with_oracle(signature, SIG_LATEST_ROUND_DATA, variant)
}

fn build_oracle_settlement_with_oracle(
    signature: &str,
    oracle_signature: &str,
    variant: OracleVariant,
) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(sel, "fn_settle".to_string())]);
    asm.label("fn_settle");
    let rev = "settle_revert";
    let price_before = matches!(
        variant,
        OracleVariant::Safe
            | OracleVariant::SafeSgt
            | OracleVariant::MissingFreshness
            | OracleVariant::InvertedFreshnessPolarity
            | OracleVariant::InvertedFreshnessAlt
            | OracleVariant::FreshnessCheckAfterSettle
            | OracleVariant::UncheckedStaticcallStatus
            | OracleVariant::UncheckedCallOpcodeStatus
    );
    let fresh_before = matches!(
        variant,
        OracleVariant::Safe
            | OracleVariant::SafeSgt
            | OracleVariant::MissingPriceCheck
            | OracleVariant::InvertedPricePolarity
            | OracleVariant::InvertedPriceBranch
            | OracleVariant::InvertedSignedPriceSgtZero
            | OracleVariant::PriceCheckAfterSettle
            | OracleVariant::UncheckedStaticcallStatus
            | OracleVariant::UncheckedCallOpcodeStatus
    );
    let price_after = matches!(variant, OracleVariant::PriceCheckAfterSettle);
    let fresh_after = matches!(variant, OracleVariant::FreshnessCheckAfterSettle);
    match variant {
        OracleVariant::UncheckedStaticcallStatus => {
            emit_oracle_call(&mut asm, keccak4(oracle_signature));
        }
        OracleVariant::UncheckedCallOpcodeStatus => {
            emit_oracle_call_via_call_unchecked(&mut asm, keccak4(oracle_signature));
        }
        _ => {
            emit_oracle_call_checked(&mut asm, keccak4(oracle_signature), rev);
        }
    }
    match variant {
        OracleVariant::InvertedPricePolarity => {
            emit_price_positive_guard(&mut asm, rev, true);
        }
        OracleVariant::InvertedPriceBranch => {
            emit_price_positive_unrevert_guard(&mut asm, rev);
        }
        OracleVariant::InvertedSignedPriceSgtZero => {
            emit_price_positive_sgt_zero_guard(&mut asm, rev);
        }
        OracleVariant::InvertedFreshnessPolarity => {
            emit_freshness_guard(&mut asm, rev, true);
        }
        OracleVariant::InvertedFreshnessAlt => {
            emit_freshness_guard_alt_inverted(&mut asm, rev);
        }
        OracleVariant::SafeSgt => {
            emit_price_positive_sgt_guard(&mut asm, rev);
        }
        OracleVariant::WrongChainlinkWord => {
            emit_wrong_word_guards(&mut asm, rev);
        }
        _ => {}
    }
    if price_before {
        emit_price_positive_guard(&mut asm, rev, false);
    }
    if fresh_before {
        emit_freshness_guard(&mut asm, rev, false);
    }
    emit_settlement_sstore(&mut asm);
    if price_after {
        emit_price_positive_guard(&mut asm, rev, false);
    }
    if fresh_after {
        emit_freshness_guard(&mut asm, rev, false);
    }
    asm.raw(&[0x00]);
    emit_revert_block(&mut asm, rev);
    asm.finalize()
}

fn selector_report(raw: &[u8]) -> AnalysisReport {
    analyze_perpetuals(raw)
}

fn append_cbor_metadata(code: &[u8], payload: &[u8]) -> Vec<u8> {
    // Valid Solidity-style CBOR auxdata map: {"ipfs": <payload bytes>}
    let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's'];
    let len = payload.len();
    if len <= 23 {
        cbor.push(0x40 + len as u8);
    } else if len <= 0xff {
        cbor.push(0x58);
        cbor.push(len as u8);
    } else {
        cbor.push(0x59);
        cbor.extend_from_slice(&(len as u16).to_be_bytes());
    }
    cbor.extend_from_slice(payload);
    let mut out = code.to_vec();
    out.extend_from_slice(&cbor);
    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    out
}

fn build_reducing_position(signature: &str) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(sel, "fn_close".to_string())]);
    asm.label("fn_close");
    // Scratch memory work (MLOAD/MSTORE) must not be mistaken for oracle data.
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.push_u64(0);
    asm.raw(&[0x52]);
    asm.push_u64(0);
    asm.raw(&[0x51]);
    asm.raw(&[0x50]);
    // openInterest[slot 2] -= size(calldata 4) (risk-reducing, no leverage/OI cap needed)
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x03]); // SUB
    asm.push_u64(2);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);
    asm.finalize()
}

fn build_close_position_reducing_oi() -> Vec<u8> {
    build_reducing_position(SIG_CLOSE_POSITION)
}

fn build_oracle_settlement_call_guards_after_call() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(SIG_LIQUIDATE_POSITION);
    emit_dispatcher(&mut asm, &[(sel, "fn_settle_call".to_string())]);
    asm.label("fn_settle_call");
    let rev = "settle_call_rev";
    emit_oracle_call_checked(&mut asm, keccak4(SIG_LATEST_ROUND_DATA), rev);
    // Settlement via CALL whose value depends on the oracle price.
    asm.push_u64(0); // retSize
    asm.push_u64(0); // retOffset
    asm.push_u64(0); // argsSize
    asm.push_u64(0); // argsOffset
    emit_oracle_price_mload(&mut asm);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x02]); // price * size
    asm.push20([0x44; 20]);
    asm.push_u64(0xffff);
    asm.raw(&[0xf1]); // CALL
    asm.raw(&[0x50]);
    // Non-dominating guards placed after the settlement CALL.
    emit_price_positive_guard(&mut asm, rev, false);
    emit_freshness_guard(&mut asm, rev, false);
    asm.raw(&[0x00]);
    emit_revert_block(&mut asm, rev);
    asm.finalize()
}

fn build_mixed_vulnerable() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = Selectors::new();
    emit_dispatcher(
        &mut asm,
        &[
            (keccak4(SIG_EXECUTE_ORDER), "mix_exec".to_string()),
            (keccak4(SIG_ACCRUE_FUNDING), "mix_funding".to_string()),
            (keccak4(SIG_OPEN_POSITION), "mix_open".to_string()),
            (keccak4(SIG_LIQUIDATE_POSITION), "mix_liquidate".to_string()),
        ],
    );
    asm.label("mix_exec");
    emit_execute_vulnerable_settle(&mut asm);
    asm.raw(&[0x00]);

    asm.label("mix_funding");
    emit_funding_accumulate(&mut asm);
    asm.raw(&[0x00]);

    asm.label("mix_open");
    emit_open_position_mutation(&mut asm);
    asm.raw(&[0x00]);

    asm.label("mix_liquidate");
    emit_oracle_call(&mut asm, sel.latest_round_data);
    emit_settlement_sstore(&mut asm);
    asm.raw(&[0x00]);
    asm.finalize()
}

fn build_unreachable_spoof() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = keccak4(SIG_EXECUTE_ORDER);
    emit_dispatcher(&mut asm, &[(sel, "safe_exec".to_string())]);
    asm.label("safe_exec");
    emit_caller_eq_guard(&mut asm, "safe_exec_rev");
    emit_execute_vulnerable_settle(&mut asm);
    asm.raw(&[0x00]);
    emit_revert_block(&mut asm, "safe_exec_rev");

    // Dead vulnerable body after STOP; not reachable from any dispatcher entry.
    asm.label("dead_tail");
    emit_execute_vulnerable_settle(&mut asm);
    emit_open_position_mutation(&mut asm);
    asm.raw(&[0x00]);
    asm.finalize()
}

fn build_adversarial_24kib(seed: &[u8]) -> Vec<u8> {
    let mut code = seed.to_vec();
    code.push(0x00); // STOP: ensure junk tail is unreachable from legitimate paths.
    let mut state: u32 = 0x85eb_ca6b;
    let start = code.len();
    while code.len() - start < 24 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (state >> 16) as u8;
        match b % 19 {
            0 => code.push(0x5b),                                         // JUMPDEST
            1 => code.extend_from_slice(&[0x61, 0xff, 0xff, 0x57]),       // PUSH2; JUMPI
            2 => code.extend_from_slice(&[0x63, 0xfb, 0x80, 0x1d, 0xf5]), // PUSH4 executeOrder(bytes32,uint256)
            3 => code.extend_from_slice(&[0x63, 0x15, 0x58, 0xc9, 0x66]), // PUSH4 openPosition
            4 => code.push(0x55),                                         // SSTORE
            5 => code.push(0x01),                                         // ADD
            6 => code.push(0x02),                                         // MUL
            7 => code.push(0x54),                                         // SLOAD
            8 => code.push(0x35),                                         // CALLDATALOAD
            9 => code.push(0x03),                                         // SUB
            10 => code.push(0x42),                                        // TIMESTAMP
            11 => code.push(0xfa),                                        // STATICCALL
            12 => code.push(0xf1),                                        // CALL
            13 => code.push(0xfd),                                        // REVERT
            14 => code.extend_from_slice(&[0x7f]), // PUSH32 with 32 bytes below
            _ => code.push(b),
        }
        if b % 19 == 14 {
            for j in 0..32 {
                code.push((state.wrapping_add(j as u32) & 0xff) as u8);
            }
        }
    }
    code
}

#[test]
fn all_selectors_match_self_contained_keccak256() {
    let expected: &[(&str, [u8; 4])] = &[
        (
            "increasePosition(address,address,address,uint256,bool)",
            [0x48, 0xd9, 0x1a, 0xbf],
        ),
        (
            "openPosition(uint256,uint256,bool)",
            [0x15, 0x58, 0xc9, 0x66],
        ),
        (
            "decreasePosition(address,address,address,uint256,bool)",
            [0x6a, 0x07, 0x24, 0xbe],
        ),
        ("closePosition(uint256)", [0xa1, 0x26, 0xd6, 0x01]),
        ("executeOrder(bytes32)", [0x04, 0x9b, 0x76, 0xc4]),
        ("executeOrder(bytes32,uint256)", [0xfb, 0x80, 0x1d, 0xf5]),
        (
            "executeIncreaseOrder(address,uint256,address)",
            [0xd3, 0x8a, 0xb5, 0x19],
        ),
        (
            "executeDecreaseOrder(address,uint256,address)",
            [0x11, 0xd9, 0x44, 0x4a],
        ),
        ("accrueFunding()", [0x91, 0x0e, 0x4e, 0xd5]),
        (
            "updateFundingRate(address,address)",
            [0x78, 0x06, 0x60, 0xc7],
        ),
        (
            "liquidatePosition(address,address,address,bool)",
            [0xf8, 0x93, 0x3e, 0x93],
        ),
        ("liquidate(uint256)", [0x41, 0x5f, 0x12, 0x40]),
        ("latestRoundData()", [0xfe, 0xaf, 0x96, 0x8c]),
        ("getPrice()", [0x98, 0xd5, 0xfd, 0xca]),
        ("getPrice(address)", [0x41, 0x97, 0x6e, 0x09]),
    ];
    assert_eq!(expected.len(), ALL_SIGNATURES.len());
    for (sig, bytes) in expected {
        assert_eq!(&keccak4(sig), bytes, "selector mismatch for {sig}");
        assert_eq!(selector_hex(sig), format!("0x{}", hex_encode(bytes)));
    }
    let mut seen = BTreeSet::new();
    for sig in ALL_SIGNATURES {
        let sel = keccak4(sig);
        assert!(seen.insert(sel), "duplicate selector for {sig}");
        assert_eq!(parse_selector_hex(&selector_hex(sig)), Some(sel));
    }
    let sels = Selectors::new();
    assert_eq!(
        sels.classify(keccak4(SIG_INCREASE_POSITION)),
        EntryKind::OpenPosition
    );
    assert_eq!(
        sels.classify(keccak4(SIG_CLOSE_POSITION)),
        EntryKind::ClosePosition
    );
    assert_eq!(
        sels.classify(keccak4(SIG_EXECUTE_ORDER)),
        EntryKind::ExecuteOrder
    );
    assert_eq!(
        sels.classify(keccak4(SIG_ACCRUE_FUNDING)),
        EntryKind::Funding
    );
    assert_eq!(
        sels.classify(keccak4(SIG_LIQUIDATE_POSITION)),
        EntryKind::Liquidate
    );
    assert!(sels.is_oracle_selector(keccak4(SIG_LATEST_ROUND_DATA)));
    assert!(sels.is_oracle_selector(keccak4(SIG_GET_PRICE)));
    assert!(sels.is_oracle_selector(keccak4(SIG_GET_PRICE_ADDRESS)));
}

#[test]
fn detects_unprotected_keeper_order_execution_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::VulnerableCalldataPrice,
    ));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnprotectedKeeperOrderExecution");
    assert_eq!(f.severity, "Critical");
    assert_eq!(f.function_selector, selector_hex(SIG_EXECUTE_ORDER));
}

#[test]
fn detects_execute_order_price_variant_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER_PRICE,
        ExecuteVariant::VulnerableCalldataPrice,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );
    assert_eq!(report.findings[0].severity, "Critical");
    assert_eq!(
        report.findings[0].function_selector,
        selector_hex(SIG_EXECUTE_ORDER_PRICE)
    );
}

#[test]
fn clean_keeper_caller_guarded_execute_order_no_finding() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::KeeperCallerGuard,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_keeper_mapping_guarded_execute_order_no_finding() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER_PRICE,
        ExecuteVariant::KeeperMappingGuard,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_keeperless_oracle_priced_execute_order_no_finding() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::KeeperlessOraclePriced,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rejects_origin_guarded_execute_order_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::OriginGuard,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );
    assert_eq!(report.findings[0].severity, "Critical");
}

#[test]
fn rejects_inverted_caller_guard_execute_order_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::InvertedCallerGuard,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );
}

#[test]
fn rejects_inverted_mapping_guard_execute_order_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::InvertedMappingGuard,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );
}

#[test]
fn rejects_non_dominating_keeper_guard_after_settlement_critical() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::KeeperGuardAfterSettle,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );
}

#[test]
fn detects_unbounded_funding_rate_delta_high() {
    let report = selector_report(&build_funding(FundingVariant::VulnerableNoCap));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnboundedFundingRateDelta");
    assert_eq!(f.severity, "High");
    assert_eq!(f.function_selector, selector_hex(SIG_ACCRUE_FUNDING));
}

#[test]
fn clean_capped_funding_gt_and_lt_max_rate_no_finding() {
    for variant in [
        FundingVariant::CappedGtMaxRate,
        FundingVariant::CappedLtMaxRate,
        FundingVariant::CappedTimeDelta,
        FundingVariant::ClampedBranch,
    ] {
        let report = selector_report(&build_funding(variant));
        assert!(
            report.findings.is_empty(),
            "variant {variant:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn rejects_inverted_funding_cap_polarity_high() {
    let report = selector_report(&build_funding(FundingVariant::InvertedPolarity));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].detector, "UnboundedFundingRateDelta");
    assert_eq!(report.findings[0].severity, "High");
}

#[test]
fn rejects_funding_cap_after_sstore_high() {
    let report = selector_report(&build_funding(FundingVariant::CapAfterSstore));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].detector, "UnboundedFundingRateDelta");
}

#[test]
fn detects_open_position_missing_leverage_and_oi_high() {
    let report = selector_report(&build_open_position(
        SIG_OPEN_POSITION,
        PositionVariant::MissingBoth,
    ));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingLeverageOrOpenInterestCap");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("max-leverage") && f.reason.contains("open-interest"));
}

#[test]
fn detects_open_position_missing_leverage_only_high() {
    let report = selector_report(&build_open_position(
        SIG_INCREASE_POSITION,
        PositionVariant::MissingLeverage,
    ));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingLeverageOrOpenInterestCap");
    assert!(f.reason.contains("max-leverage"));
    assert!(!f.reason.contains("global open-interest cap"));
}

#[test]
fn detects_open_position_missing_oi_cap_only_high() {
    let report = selector_report(&build_open_position(
        SIG_OPEN_POSITION,
        PositionVariant::MissingOiCap,
    ));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingLeverageOrOpenInterestCap");
    assert!(f.reason.contains("open-interest"));
}

#[test]
fn clean_open_position_max_leverage_and_oi_cap_no_finding() {
    let report = selector_report(&build_open_position(
        SIG_OPEN_POSITION,
        PositionVariant::SafeBoth,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rejects_inverted_leverage_and_oi_guard_polarities_high() {
    for variant in [
        PositionVariant::InvertedLeverage,
        PositionVariant::InvertedOiCap,
        PositionVariant::LeverageAfterSstore,
    ] {
        let report = selector_report(&build_open_position(SIG_OPEN_POSITION, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        assert_eq!(
            report.findings[0].detector,
            "MissingLeverageOrOpenInterestCap"
        );
        assert_eq!(report.findings[0].severity, "High");
    }
}

#[test]
fn clean_close_position_reducing_oi_no_finding() {
    let report = selector_report(&build_close_position_reducing_oi());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_positive_and_fresh_oracle_liquidation_no_finding() {
    for (signature, variant) in [
        (SIG_LIQUIDATE_POSITION, OracleVariant::Safe),
        (SIG_LIQUIDATE, OracleVariant::Safe),
        (SIG_CLOSE_POSITION, OracleVariant::Safe),
    ] {
        let report = selector_report(&build_oracle_settlement(signature, variant));
        assert!(
            report.findings.is_empty(),
            "{signature}: {:?}",
            report.findings
        );
    }
}

#[test]
fn recognizes_get_price_address_oracle_variants() {
    let safe = selector_report(&build_oracle_settlement_with_oracle(
        SIG_LIQUIDATE_POSITION,
        SIG_GET_PRICE_ADDRESS,
        OracleVariant::Safe,
    ));
    assert!(safe.findings.is_empty(), "{:?}", safe.findings);
    let unsafe_report = selector_report(&build_oracle_settlement_with_oracle(
        SIG_LIQUIDATE_POSITION,
        SIG_GET_PRICE_ADDRESS,
        OracleVariant::MissingPriceCheck,
    ));
    assert_eq!(unsafe_report.findings.len(), 1);
    assert_eq!(
        unsafe_report.findings[0].detector,
        "ZeroPriceOrUncheckedOracleSettlement"
    );
}

#[test]
fn detects_oracle_settlement_missing_price_or_freshness_critical() {
    for variant in [
        OracleVariant::MissingPriceCheck,
        OracleVariant::MissingFreshness,
        OracleVariant::MissingBoth,
    ] {
        let report = selector_report(&build_oracle_settlement(SIG_LIQUIDATE_POSITION, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        let f = &report.findings[0];
        assert_eq!(f.detector, "ZeroPriceOrUncheckedOracleSettlement");
        assert_eq!(f.severity, "Critical");
    }
}

#[test]
fn rejects_inverted_oracle_guard_polarities_and_non_dominating_check_critical() {
    for variant in [
        OracleVariant::InvertedPricePolarity,
        OracleVariant::InvertedPriceBranch,
        OracleVariant::InvertedFreshnessPolarity,
        OracleVariant::PriceCheckAfterSettle,
    ] {
        let report = selector_report(&build_oracle_settlement(SIG_LIQUIDATE, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        let f = &report.findings[0];
        assert_eq!(f.detector, "ZeroPriceOrUncheckedOracleSettlement");
        assert_eq!(f.severity, "Critical");
    }
}

#[test]
fn cbor_metadata_anti_spoof_preserves_findings() {
    let base = build_execute_order(SIG_EXECUTE_ORDER, ExecuteVariant::VulnerableCalldataPrice);
    let base_report = selector_report(&base);
    assert_eq!(base_report.findings.len(), 1);

    let mut payload = Vec::new();
    payload.push(0x63);
    payload.extend_from_slice(&keccak4(SIG_OPEN_POSITION));
    payload.extend_from_slice(&[0x54, 0x35, 0x01, 0x60, 0x00, 0x55]);
    payload.extend_from_slice(&[0xfa, 0xf1, 0xfd]);
    let spoofed = append_cbor_metadata(&base, &payload);
    assert!(spoofed.len() > base.len());

    let spoofed_report = selector_report(&spoofed);
    assert_eq!(spoofed_report.findings, base_report.findings);
    assert_eq!(spoofed_report.exec_len, base_report.exec_len);
    assert_eq!(
        spoofed_report.findings[0].detector,
        "UnprotectedKeeperOrderExecution"
    );

    let clean = build_execute_order(SIG_EXECUTE_ORDER, ExecuteVariant::KeeperCallerGuard);
    let clean_spoofed = append_cbor_metadata(&clean, &payload);
    assert!(selector_report(&clean_spoofed).findings.is_empty());
}

#[test]
fn unreachable_data_section_anti_spoof_no_false_positive() {
    let report = selector_report(&build_unreachable_spoof());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mixed_contract_emits_all_four_findings_sorted() {
    let report = selector_report(&build_mixed_vulnerable());
    assert_eq!(report.findings.len(), 4, "{:?}", report.findings);
    let detectors: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect();
    assert!(detectors.contains("UnprotectedKeeperOrderExecution"));
    assert!(detectors.contains("UnboundedFundingRateDelta"));
    assert!(detectors.contains("MissingLeverageOrOpenInterestCap"));
    assert!(detectors.contains("ZeroPriceOrUncheckedOracleSettlement"));
    let mut sorted = report.findings.clone();
    sorted.sort_by(|a, b| {
        (a.function_selector.as_str(), a.detector.as_str())
            .cmp(&(b.function_selector.as_str(), b.detector.as_str()))
    });
    assert_eq!(report.findings, sorted);
}

#[test]
fn deterministic_json_report_is_stable_and_parseable() {
    let raw = build_mixed_vulnerable();
    let report_a = analyze_perpetuals(&raw);
    let report_b = analyze_perpetuals(&raw);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize report");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    assert_eq!(report_a, report_b);
    let parsed: AnalysisReport = serde_json::from_str(&json_a).expect("parse report");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.findings.len(), 4);
    assert!(json_a.contains("\"detector\""));
    assert!(json_a.contains("UnprotectedKeeperOrderExecution"));
    assert_eq!(parsed.exec_len, report_a.exec_len);
    assert_eq!(parsed.codehash, report_a.codehash);
}

#[test]
fn adversarial_24kib_latency_bounded_under_one_second() {
    let raw = build_adversarial_24kib(&build_open_position(
        SIG_OPEN_POSITION,
        PositionVariant::SafeBoth,
    ));
    assert!(raw.len() >= 24 * 1024);
    let started = Instant::now();
    let report = analyze_perpetuals(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB adversarial analysis took {:?}",
        elapsed
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_keeper_mapping_vyper_key_slot_order_no_finding() {
    let report = selector_report(&build_execute_order(
        SIG_EXECUTE_ORDER,
        ExecuteVariant::KeeperMappingVyperGuard,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn execute_order_calldata_price_with_unrelated_staticcalls_still_flags() {
    for variant in [
        ExecuteVariant::CalldataPriceWithBalanceOfStaticcall,
        ExecuteVariant::CalldataPriceWithDecimalsStaticcall,
        ExecuteVariant::CalldataPriceWithUnrelatedOracleRead,
    ] {
        let report = selector_report(&build_execute_order(SIG_EXECUTE_ORDER_PRICE, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        assert_eq!(
            report.findings[0].detector,
            "UnprotectedKeeperOrderExecution"
        );
        assert_eq!(report.findings[0].severity, "Critical");
    }
}

#[test]
fn clean_clamped_funding_min_and_time_delta_no_finding() {
    for variant in [
        FundingVariant::ClampedBranch,
        FundingVariant::ClampedMinNoPop,
        FundingVariant::ClampedDeltaBranch,
    ] {
        let report = selector_report(&build_funding(variant));
        assert!(
            report.findings.is_empty(),
            "variant {variant:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn rejects_inverted_clamped_funding_branch_high() {
    let report = selector_report(&build_funding(FundingVariant::InvertedClampedBranch));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(report.findings[0].detector, "UnboundedFundingRateDelta");
}

#[test]
fn event_only_timestamp_log_without_funding_mul_no_finding() {
    let report = selector_report(&build_funding(FundingVariant::EventOnlyTimestamp));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_open_position_alt_order_guards_no_finding() {
    let report = selector_report(&build_open_position(
        SIG_OPEN_POSITION,
        PositionVariant::SafeBothAltOrder,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rejects_inverted_leverage_and_oi_alt_order_high() {
    for variant in [
        PositionVariant::InvertedLeverageAlt,
        PositionVariant::InvertedOiCapAlt,
    ] {
        let report = selector_report(&build_open_position(SIG_INCREASE_POSITION, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        assert_eq!(
            report.findings[0].detector,
            "MissingLeverageOrOpenInterestCap"
        );
        assert_eq!(report.findings[0].severity, "High");
    }
}

#[test]
fn clean_signed_sgt_word1_and_updated_at_word3_oracle_no_finding() {
    let report = selector_report(&build_oracle_settlement(
        SIG_LIQUIDATE_POSITION,
        OracleVariant::SafeSgt,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rejects_inverted_signed_price_alt_staleness_and_wrong_word_critical() {
    for variant in [
        OracleVariant::InvertedSignedPriceSgtZero,
        OracleVariant::InvertedFreshnessAlt,
        OracleVariant::WrongChainlinkWord,
    ] {
        let report = selector_report(&build_oracle_settlement(SIG_LIQUIDATE, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        let f = &report.findings[0];
        assert_eq!(f.detector, "ZeroPriceOrUncheckedOracleSettlement");
        assert_eq!(f.severity, "Critical");
    }
}

#[test]
fn rejects_unchecked_oracle_call_status_and_non_dominating_freshness_critical() {
    for variant in [
        OracleVariant::UncheckedStaticcallStatus,
        OracleVariant::UncheckedCallOpcodeStatus,
        OracleVariant::FreshnessCheckAfterSettle,
    ] {
        let report = selector_report(&build_oracle_settlement(SIG_LIQUIDATE_POSITION, variant));
        assert_eq!(report.findings.len(), 1, "variant {variant:?}");
        let f = &report.findings[0];
        assert_eq!(f.detector, "ZeroPriceOrUncheckedOracleSettlement");
        assert_eq!(f.severity, "Critical");
    }
    let call_settlement = selector_report(&build_oracle_settlement_call_guards_after_call());
    assert_eq!(
        call_settlement.findings.len(),
        1,
        "{:?}",
        call_settlement.findings
    );
    assert_eq!(
        call_settlement.findings[0].detector,
        "ZeroPriceOrUncheckedOracleSettlement"
    );
}

#[test]
fn clean_decrease_position_reducing_oi_no_finding() {
    let report = selector_report(&build_reducing_position(SIG_DECREASE_POSITION));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
