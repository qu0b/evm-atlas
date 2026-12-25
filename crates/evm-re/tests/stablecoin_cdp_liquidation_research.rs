//! Stage-3 research prototype: Stablecoin & CDP (Maker/Liquity/CrvUSD) mint-cap,
//! peg-module and liquidation security analyzer.
//!
//! This test-only module reuses `evm_re`'s metadata stripping, disassembler, CFG and
//! dispatch analysis, then applies bounded, reachable-only, polarity-aware dataflow
//! checks for four stablecoin/CDP vulnerability classes.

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

const SIG_MINT: &str = "mint(address,uint256)";
const SIG_MINT_UINT: &str = "mint(uint256)";
const SIG_BURN_ADDR: &str = "burn(address,uint256)";
const SIG_BURN_UINT: &str = "burn(uint256)";
const SIG_BURN_FROM: &str = "burnFrom(address,uint256)";
const SIG_BORROW: &str = "borrow(uint256)";
const SIG_MINT_DEBT: &str = "mintDebt(uint256)";
const SIG_WITHDRAW_COLLATERAL: &str = "withdrawCollateral(uint256)";
const SIG_OPEN_TROVE: &str = "openTrove(uint256)";
const SIG_REPAY: &str = "repay(uint256)";
const SIG_DEPOSIT_COLLATERAL: &str = "depositCollateral(uint256)";
const SIG_LIQUIDATE_ADDRESS: &str = "liquidate(address)";
const SIG_LIQUIDATE_UINT: &str = "liquidate(uint256)";
const SIG_SELL_GEM: &str = "sellGem(address,uint256)";
const SIG_BUY_GEM: &str = "buyGem(address,uint256)";
const SIG_SWAP_IN: &str = "swapIn(uint256)";
const SIG_SWAP_OUT: &str = "swapOut(uint256)";
const SIG_SET_DEBT_CEILING: &str = "setDebtCeiling(uint256)";
const SIG_SET_MINT_CAP: &str = "setMintCap(uint256)";
const SIG_FREEZE: &str = "freeze(address)";
const SIG_BLACKLIST: &str = "blacklist(address)";
const SIG_LATEST_ROUND_DATA: &str = "latestRoundData()";
const SIG_GET_PRICE: &str = "getPrice()";
const SIG_DECIMALS: &str = "decimals()";
const SIG_TRANSFER: &str = "transfer(address,uint256)";

const ALL_SIGNATURES: &[&str] = &[
    SIG_MINT,
    SIG_MINT_UINT,
    SIG_BURN_ADDR,
    SIG_BURN_UINT,
    SIG_BURN_FROM,
    SIG_BORROW,
    SIG_MINT_DEBT,
    SIG_WITHDRAW_COLLATERAL,
    SIG_OPEN_TROVE,
    SIG_REPAY,
    SIG_DEPOSIT_COLLATERAL,
    SIG_LIQUIDATE_ADDRESS,
    SIG_LIQUIDATE_UINT,
    SIG_SELL_GEM,
    SIG_BUY_GEM,
    SIG_SWAP_IN,
    SIG_SWAP_OUT,
    SIG_SET_DEBT_CEILING,
    SIG_SET_MINT_CAP,
    SIG_FREEZE,
    SIG_BLACKLIST,
    SIG_LATEST_ROUND_DATA,
    SIG_GET_PRICE,
    SIG_DECIMALS,
    SIG_TRANSFER,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Mint,
    Borrow,
    Liquidate,
    Psm,
    Other,
}

struct Selectors {
    mint: BTreeSet<[u8; 4]>,
    borrow: BTreeSet<[u8; 4]>,
    liquidate: BTreeSet<[u8; 4]>,
    psm: BTreeSet<[u8; 4]>,
    latest_round_data: [u8; 4],
    get_price: [u8; 4],
    decimals: [u8; 4],
    transfer: [u8; 4],
}

impl Selectors {
    fn new() -> Self {
        let set = |sigs: &[&str]| sigs.iter().map(|s| keccak4(s)).collect::<BTreeSet<_>>();
        Self {
            mint: set(&[SIG_MINT, SIG_MINT_UINT]),
            borrow: set(&[SIG_BORROW, SIG_MINT_DEBT, SIG_WITHDRAW_COLLATERAL]),
            liquidate: set(&[SIG_LIQUIDATE_ADDRESS, SIG_LIQUIDATE_UINT]),
            psm: set(&[SIG_SELL_GEM, SIG_BUY_GEM, SIG_SWAP_IN, SIG_SWAP_OUT]),
            latest_round_data: keccak4(SIG_LATEST_ROUND_DATA),
            get_price: keccak4(SIG_GET_PRICE),
            decimals: keccak4(SIG_DECIMALS),
            transfer: keccak4(SIG_TRANSFER),
        }
    }

    fn classify(&self, sel: [u8; 4]) -> EntryKind {
        if self.mint.contains(&sel) {
            EntryKind::Mint
        } else if self.borrow.contains(&sel) {
            EntryKind::Borrow
        } else if self.liquidate.contains(&sel) {
            EntryKind::Liquidate
        } else if self.psm.contains(&sel) {
            EntryKind::Psm
        } else {
            EntryKind::Other
        }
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
const F_CAP: u32 = 1 << 1;
const F_MCR: u32 = 1 << 2;
const F_HEALTH: u32 = 1 << 3;
const F_PSM_BOUND: u32 = 1 << 4;
const F_ORACLE: u32 = 1 << 5;
const F_DECIMALS: u32 = 1 << 6;
const F_ADD: u32 = 1 << 7;
const ALL_FACTS: u32 =
    F_CALLER | F_CAP | F_MCR | F_HEALTH | F_PSM_BOUND | F_ORACLE | F_DECIMALS | F_ADD;

const ONE_E12: u64 = 1_000_000_000_000;
const ONE_E10: u64 = 10_000_000_000;
const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_STACK_DEPTH: usize = 256;

fn is_decimal_scale_const(value: Option<u64>) -> bool {
    matches!(value, Some(v) if v == ONE_E12 || v == ONE_E10)
}

#[derive(Clone, Debug, Default)]
struct Flags {
    caller: bool,
    constant: bool,
    storage: bool,
    calldata: bool,
    oracle: bool,
    add: bool,
    mul: bool,
    caller_hashed: bool,
    caller_mapping: bool,
}

impl Flags {
    fn union(&self, other: &Flags) -> Flags {
        Flags {
            caller: self.caller || other.caller,
            constant: self.constant || other.constant,
            storage: self.storage || other.storage,
            calldata: self.calldata || other.calldata,
            oracle: self.oracle || other.oracle,
            add: self.add || other.add,
            mul: self.mul || other.mul,
            caller_hashed: self.caller_hashed || other.caller_hashed,
            caller_mapping: self.caller_mapping || other.caller_mapping,
        }
    }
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

#[derive(Clone, Debug, Default)]
struct BlockInfo {
    seq_facts: u32,
    guard: Option<(u32, bool)>,
    sinks: Vec<Sink>,
}

#[derive(Clone, Debug, Default)]
struct FuncFacts {
    sstore_sinks: Vec<(usize, u32)>,
    call_sinks: Vec<(usize, u32)>,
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
    let (flags, is_const) = combine_flags(a, b);
    let mut const_val = None;
    if is_const {
        const_val = match (a.const_val, b.const_val) {
            (Some(x), Some(y)) => match op_byte {
                0x03 => x.checked_sub(y),
                0x04..=0x07 => x.checked_div(y),
                0x0a => {
                    if (x == 10 && y == 12) || (x == 12 && y == 10) {
                        Some(ONE_E12)
                    } else {
                        None
                    }
                }
                0x10 => Some(u64::from(x < y)),
                0x11 => Some(u64::from(x > y)),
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

fn is_revert_target(cfg: &evm_re::cfg::ControlFlowGraph, pc: usize) -> bool {
    let mut cur = pc;
    for _ in 0..4 {
        let Some(block) = cfg.blocks.get(&cur) else {
            return false;
        };
        if block.ends_with_revert {
            return true;
        }
        if block.edges.len() == 1 && block.edges[0].kind == EdgeKind::Jump {
            cur = block.edges[0].target_pc;
            continue;
        }
        return false;
    }
    false
}

fn caller_guard_violation(cmp: &Cmp) -> Option<bool> {
    if cmp.op != CmpOp::Eq {
        return None;
    }
    let l = &cmp.left;
    let r = &cmp.right;
    // Direct caller authorization: CALLER == immutable role constant or CALLER == role SLOAD.
    let caller_pair = (l.flags.caller
        && !l.is_const
        && !r.flags.caller
        && (r.is_const || r.flags.storage))
        || (r.flags.caller && !r.is_const && !l.flags.caller && (l.is_const || l.flags.storage));
    if caller_pair {
        let other = if l.flags.caller { r } else { l };
        // A zero-address sanity check is not minter/role authorization.
        if other.is_const && other.const_val == Some(0) {
            return None;
        }
        // Positive Eq(caller, role) is true when authorized, so truth is not a violation.
        return Some(false);
    }
    // Mapping-based role authorization: SLOAD(keccak256(CALLER, slot)) != 0.
    let mapping_pair =
        (l.flags.caller_mapping && !l.is_const && r.is_const && !r.flags.caller_mapping)
            || (r.flags.caller_mapping && !r.is_const && l.is_const && !l.flags.caller_mapping);
    if !mapping_pair {
        return None;
    }
    let other = if l.flags.caller_mapping { r } else { l };
    // Eq(authValue, 0) being true means unauthorized (violation); Eq(authValue, roleConstant)
    // being true means authorized when the constant is non-zero.
    Some(other.const_val == Some(0))
}

fn threshold_like(s: &ValSummary) -> bool {
    s.is_const || s.flags.constant || s.flags.storage || s.flags.mul
}

fn cumulative_supply_like(s: &ValSummary) -> bool {
    !s.is_const && s.flags.add && s.flags.storage
}

fn cap_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    match cmp.op {
        CmpOp::Gt => {
            if cumulative_supply_like(l) && !r.flags.add && threshold_like(r) {
                Some(true)
            } else if cumulative_supply_like(r) && !l.flags.add && threshold_like(l) {
                Some(false)
            } else {
                None
            }
        }
        CmpOp::Lt => {
            if cumulative_supply_like(l) && !r.flags.add && threshold_like(r) {
                Some(false)
            } else if cumulative_supply_like(r) && !l.flags.add && threshold_like(l) {
                Some(true)
            } else {
                None
            }
        }
        CmpOp::Eq => None,
    }
}

fn ratio_positive_under(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller {
        return None;
    }
    let l_sig = l.flags.oracle
        || l.flags.calldata
        || l.flags.mul
        || l.flags.add
        || (l.flags.storage && !l.is_const);
    let r_sig = r.flags.oracle
        || r.flags.calldata
        || r.flags.mul
        || r.flags.add
        || (r.flags.storage && !r.is_const);
    if !l_sig && !r_sig {
        return None;
    }
    let left_is_value = if l.flags.oracle != r.flags.oracle {
        l.flags.oracle
    } else if l.flags.calldata != r.flags.calldata {
        l.flags.calldata
    } else if l.flags.mul != r.flags.mul {
        l.flags.mul
    } else if l.flags.storage != r.flags.storage {
        l.flags.storage && !l.is_const
    } else if l.is_const != r.is_const {
        !l.is_const
    } else {
        true
    };
    match cmp.op {
        CmpOp::Lt => Some(left_is_value),
        CmpOp::Gt => Some(!left_is_value),
        CmpOp::Eq => None,
    }
}

fn psm_amount_like(s: &ValSummary) -> bool {
    !s.is_const && (s.flags.calldata || s.flags.add || s.flags.mul || s.flags.oracle)
}

fn bound_guard_violation(cmp: &Cmp) -> Option<bool> {
    let l = &cmp.left;
    let r = &cmp.right;
    if l.flags.caller || r.flags.caller {
        return None;
    }
    if !(threshold_like(l) || threshold_like(r)) {
        return None;
    }
    let l_amt = psm_amount_like(l);
    let r_amt = psm_amount_like(r);
    let left_is_amount = if l_amt != r_amt {
        l_amt
    } else if l.is_const != r.is_const {
        !l.is_const
    } else {
        return None;
    };
    match cmp.op {
        CmpOp::Gt => Some(left_is_amount),
        CmpOp::Lt => Some(!left_is_amount),
        CmpOp::Eq => None,
    }
}

fn classify_guard(
    kind: EntryKind,
    cond: &Val,
    cfg: &evm_re::cfg::ControlFlowGraph,
    block: &evm_re::cfg::BasicBlock,
) -> Option<(u32, bool)> {
    let cmp = cond.cmp.as_ref()?;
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
    if true_rev == false_rev {
        return None;
    }
    // If the false edge is the revert path, the true edge is the continuing edge.
    let pass_true = false_rev;
    let neg = cond.negated;
    match kind {
        EntryKind::Mint => {
            if let Some(positive_violation) = caller_guard_violation(cmp) {
                let cond_true_violation = positive_violation ^ neg;
                if pass_true != cond_true_violation {
                    return Some((F_CALLER, pass_true));
                }
            }
            if let Some(positive_violation) = cap_guard_violation(cmp) {
                let cond_true_violation = positive_violation ^ neg;
                if pass_true != cond_true_violation {
                    return Some((F_CAP, pass_true));
                }
            }
            None
        }
        EntryKind::Borrow => {
            if let Some(positive_under) = ratio_positive_under(cmp) {
                let cond_true_under = positive_under ^ neg;
                // Borrow must revert when undercollateralized.
                if pass_true != cond_true_under {
                    return Some((F_MCR, pass_true));
                }
            }
            None
        }
        EntryKind::Liquidate => {
            if let Some(positive_under) = ratio_positive_under(cmp) {
                let cond_true_under = positive_under ^ neg;
                // Liquidation must continue only when undercollateralized and revert healthy vaults.
                if pass_true == cond_true_under {
                    return Some((F_HEALTH, pass_true));
                }
            }
            None
        }
        EntryKind::Psm => {
            if let Some(positive_violation) = bound_guard_violation(cmp) {
                let cond_true_violation = positive_violation ^ neg;
                if pass_true != cond_true_violation {
                    return Some((F_PSM_BOUND, pass_true));
                }
            }
            None
        }
        EntryKind::Other => None,
    }
}

fn analyze_block(
    insns: &[Instruction],
    block: &evm_re::cfg::BasicBlock,
    cfg: &evm_re::cfg::ControlFlowGraph,
    kind: EntryKind,
    sel: &Selectors,
) -> BlockInfo {
    let mut stack: VecDeque<Val> = VecDeque::new();
    let mut local_facts = 0u32;
    let mut sinks = Vec::new();
    let mut pending_selector: Option<[u8; 4]> = None;
    let mut oracle_returned = false;
    let mut memory_caller = false;
    let mut guard = None;

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        match b {
            0x5f => push_stack(&mut stack, Val::constant(0)),
            0x60..=0x7f => {
                let is_const = true;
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
                        is_const,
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
                let decimal_scale =
                    is_decimal_scale_const(a.const_val) || is_decimal_scale_const(b.const_val);
                if decimal_scale {
                    local_facts |= F_DECIMALS;
                }
                let cached_price = (a.flags.storage && !a.is_const && b.flags.calldata)
                    || (b.flags.storage && !b.is_const && a.flags.calldata)
                    || (a.flags.storage && !a.is_const && b.flags.storage && !b.is_const);
                let mut result = combine_mul(&a, &b);
                if cached_price {
                    local_facts |= F_ORACLE;
                    result.flags.oracle = true;
                }
                push_stack(&mut stack, result);
            }
            0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a => {
                let opcode = b;
                let a = pop_stack(&mut stack);
                let rhs = pop_stack(&mut stack);
                if opcode == 0x0a
                    && ((a.const_val == Some(10) && rhs.const_val == Some(12))
                        || (a.const_val == Some(12) && rhs.const_val == Some(10))
                        || (a.const_val == Some(10) && rhs.const_val == Some(10)))
                {
                    local_facts |= F_DECIMALS;
                }
                if matches!(opcode, 0x04 | 0x05)
                    && (is_decimal_scale_const(a.const_val)
                        || is_decimal_scale_const(rhs.const_val))
                {
                    local_facts |= F_DECIMALS;
                }
                let result = combine_other_binary(opcode, &a, &rhs);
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
                if a.cmp.is_some() {
                    a.negated = !a.negated;
                    push_stack(&mut stack, a);
                } else if a.flags.caller_mapping {
                    // ISZERO(roleMapping[caller]) is true when the account is unauthorized.
                    let zero = Val::constant(0);
                    push_stack(&mut stack, make_cmp(CmpOp::Eq, &a, &zero));
                } else {
                    push_stack(&mut stack, Val::unknown());
                }
            }
            0x20 => {
                let a = pop_stack(&mut stack);
                let b = pop_stack(&mut stack);
                let mut flags = Flags::default();
                if memory_caller
                    || a.flags.caller
                    || b.flags.caller
                    || a.flags.caller_mapping
                    || b.flags.caller_mapping
                {
                    flags.caller_hashed = true;
                }
                push_stack(
                    &mut stack,
                    Val {
                        flags,
                        ..Val::default()
                    },
                );
            }
            // ORIGIN (tx.origin) must never satisfy CALLER-based authorization.
            0x32 => push_stack(&mut stack, Val::unknown()),
            0x33 => push_stack(
                &mut stack,
                Val {
                    flags: Flags {
                        caller: true,
                        ..Flags::default()
                    },
                    ..Val::default()
                },
            ),
            0x35 => {
                let _off = pop_stack(&mut stack);
                push_stack(
                    &mut stack,
                    Val {
                        flags: Flags {
                            calldata: true,
                            ..Flags::default()
                        },
                        ..Val::default()
                    },
                );
            }
            0x51 => {
                let _off = pop_stack(&mut stack);
                let mut val = Val::unknown();
                if oracle_returned {
                    val.flags.oracle = true;
                }
                push_stack(&mut stack, val);
            }
            0x52 => {
                // MSTORE pops offset (top) then value.
                let _off = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                if value.flags.caller || value.flags.caller_mapping {
                    memory_caller = true;
                }
            }
            0x54 => {
                let slot = pop_stack(&mut stack);
                let mut flags = Flags {
                    storage: true,
                    ..Flags::default()
                };
                if slot.flags.caller_hashed || slot.flags.caller {
                    flags.caller_mapping = true;
                }
                push_stack(
                    &mut stack,
                    Val {
                        flags,
                        ..Val::default()
                    },
                );
            }
            0x55 => {
                sinks.push(Sink {
                    kind: SinkKind::SStore,
                    pc: insn.pc,
                    local_facts,
                });
                let _ = pop_stack(&mut stack);
                let _ = pop_stack(&mut stack);
            }
            0x57 => {
                let _target = pop_stack(&mut stack);
                let cond = pop_stack(&mut stack);
                if let Some(g) = classify_guard(kind, &cond, cfg, block) {
                    guard = Some(g);
                }
            }
            0xf1 => {
                sinks.push(Sink {
                    kind: SinkKind::Call,
                    pc: insn.pc,
                    local_facts,
                });
                pending_selector = None;
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_stack(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    push_stack(&mut stack, Val::unknown());
                }
            }
            0xfa => {
                if let Some(s) = pending_selector {
                    if s == sel.latest_round_data || s == sel.get_price {
                        local_facts |= F_ORACLE;
                        oracle_returned = true;
                    }
                    if s == sel.decimals {
                        local_facts |= F_DECIMALS;
                    }
                }
                pending_selector = None;
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_stack(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    push_stack(&mut stack, Val::unknown());
                }
            }
            0x56 => {
                let _ = pop_stack(&mut stack);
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

    let mut infos: BTreeMap<usize, BlockInfo> = BTreeMap::new();
    for &pc in &reachable {
        let block = cfg.blocks.get(&pc)?;
        infos.insert(pc, analyze_block(insns, block, cfg, kind, sel));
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

    let mut in_masks: BTreeMap<usize, u32> = BTreeMap::new();
    for &pc in &reachable {
        in_masks.insert(pc, if pc == entry_block { 0 } else { ALL_FACTS });
    }

    // Worklist intersection dataflow: monotone fact masks shrink toward the meet, so each
    // block is re-queued only when its inbound facts change (bounded by |facts| * |edges|).
    let mut worklist: VecDeque<usize> = reachable.iter().copied().collect();
    let mut queued: BTreeSet<usize> = reachable.iter().copied().collect();
    while let Some(pc) = worklist.pop_front() {
        queued.remove(&pc);
        let new_in = if pc == entry_block {
            0
        } else {
            let mut mask = ALL_FACTS;
            if let Some(ps) = preds.get(&pc) {
                for (pred_pc, edge_kind) in ps {
                    let pred_info = infos.get(pred_pc)?;
                    let mut out =
                        in_masks.get(pred_pc).copied().unwrap_or(ALL_FACTS) | pred_info.seq_facts;
                    if let Some((fact, pass_true)) = pred_info.guard {
                        let passes = match edge_kind {
                            EdgeKind::ConditionalJumpTrue => pass_true,
                            EdgeKind::ConditionalJumpFalse => !pass_true,
                            _ => false,
                        };
                        if passes {
                            out |= fact;
                        }
                    }
                    mask &= out;
                }
            }
            mask
        };
        if in_masks.get(&pc).copied() != Some(new_in) {
            in_masks.insert(pc, new_in);
            if let Some(block) = cfg.blocks.get(&pc) {
                for edge in &block.edges {
                    if reachable.contains(&edge.target_pc) && queued.insert(edge.target_pc) {
                        worklist.push_back(edge.target_pc);
                    }
                }
            }
        }
    }

    let mut facts = FuncFacts::default();
    for &pc in &reachable {
        let info = infos.get(&pc)?;
        let base = in_masks.get(&pc).copied().unwrap_or(0);
        for sink in &info.sinks {
            let mask = base | sink.local_facts;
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

fn detect_mint(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let relevant: Vec<u32> = facts
        .sstore_sinks
        .iter()
        .filter(|(_, mask)| mask & F_ADD != 0)
        .map(|(_, mask)| *mask)
        .collect();
    if relevant.is_empty() {
        return None;
    }
    let missing_caller = relevant.iter().any(|mask| mask & F_CALLER == 0);
    let missing_cap = relevant.iter().any(|mask| mask & F_CAP == 0);
    if !missing_caller && !missing_cap {
        return None;
    }
    let (severity, reason) = if missing_caller && missing_cap {
        (
            Severity::Critical,
            "mint mutates supply (SSTORE+ADD) without a dominating CALLER guard or mint-cap check",
        )
    } else if missing_caller {
        (
            Severity::Critical,
            "mint mutates supply (SSTORE+ADD) without a dominating CALLER authorization guard",
        )
    } else {
        (
            Severity::High,
            "role-gated mint mutates supply (SSTORE+ADD) without a dominating mint-cap/debt-ceiling check",
        )
    };
    Some(Finding {
        detector: "UnboundedStablecoinMint".to_string(),
        severity: severity.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason: reason.to_string(),
    })
}

fn detect_borrow(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    if facts.sstore_sinks.is_empty() {
        return None;
    }
    let missing_oracle = facts
        .sstore_sinks
        .iter()
        .any(|(_, mask)| mask & F_ORACLE == 0);
    let missing_mcr = facts.sstore_sinks.iter().any(|(_, mask)| mask & F_MCR == 0);
    if !missing_oracle && !missing_mcr {
        return None;
    }
    let reason = match (missing_oracle, missing_mcr) {
        (true, true) => {
            "borrow/withdraw mutates debt or collateral storage without oracle price query or collateral-ratio/MCR guard"
        }
        (true, false) => {
            "borrow/withdraw mutates debt or collateral storage without an oracle price query (latestRoundData/getPrice or cached price SLOAD)"
        }
        (false, true) => {
            "borrow/withdraw mutates debt or collateral storage without a dominating collateral-ratio/MCR guard"
        }
        (false, false) => unreachable!(),
    };
    Some(Finding {
        detector: "MissingCollateralRatioCheckOnBorrow".to_string(),
        severity: Severity::Critical.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason: reason.to_string(),
    })
}

fn detect_liquidate(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let masks: Vec<u32> = facts
        .sstore_sinks
        .iter()
        .chain(facts.call_sinks.iter())
        .map(|(_, mask)| *mask)
        .collect();
    if masks.is_empty() {
        return None;
    }
    if masks.iter().any(|mask| mask & F_HEALTH == 0) {
        return Some(Finding {
            detector: "UnsafeLiquidationWithoutHealthCheck".to_string(),
            severity: Severity::Critical.as_str().to_string(),
            function_selector: selector,
            entry_pc,
            reason: "liquidation seizes collateral without a dominating undercollateralization/health-factor guard (healthy vaults must revert)".to_string(),
        });
    }
    None
}

fn detect_psm(selector: String, entry_pc: usize, facts: &FuncFacts) -> Option<Finding> {
    let masks: Vec<u32> = facts
        .sstore_sinks
        .iter()
        .chain(facts.call_sinks.iter())
        .map(|(_, mask)| *mask)
        .collect();
    if masks.is_empty() {
        return None;
    }
    let missing_bound = masks.iter().any(|mask| mask & F_PSM_BOUND == 0);
    let missing_decimals = masks.iter().any(|mask| mask & F_DECIMALS == 0);
    if !missing_bound && !missing_decimals {
        return None;
    }
    let reason = match (missing_bound, missing_decimals) {
        (true, true) => {
            "PSM swap lacks a dominating mint/tin/tout cap or fee bound and lacks collateral decimals normalization (decimals()/1e12)"
        }
        (true, false) => "PSM swap lacks a dominating mint/tin/tout cap or fee bound",
        (false, true) => {
            "PSM swap lacks collateral decimals normalization (decimals() call or explicit 1e12 scaling)"
        }
        (false, false) => unreachable!(),
    };
    Some(Finding {
        detector: "UncheckedPsmFeeOrReserveDrain".to_string(),
        severity: Severity::High.as_str().to_string(),
        function_selector: selector,
        entry_pc,
        reason: reason.to_string(),
    })
}

fn analyze_stablecoin(raw_bytecode: &[u8]) -> AnalysisReport {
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
            EntryKind::Mint => detect_mint(function.selector.clone(), function.entry_pc, &facts),
            EntryKind::Borrow => {
                detect_borrow(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::Liquidate => {
                detect_liquidate(function.selector.clone(), function.entry_pc, &facts)
            }
            EntryKind::Psm => detect_psm(function.selector.clone(), function.entry_pc, &facts),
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
    asm.raw(&[0x35]); // CALLDATALOAD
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

fn emit_caller_guard(asm: &mut Asm, revert_label: &str) {
    asm.raw(&[0x33]); // CALLER
    asm.push20([0x11; 20]);
    asm.raw(&[0x14, 0x15]); // EQ; ISZERO -> caller != role
    asm.push_label2(revert_label);
    asm.raw(&[0x57]); // JUMPI -> revert
}

fn emit_storage_role_guard(asm: &mut Asm, slot: u64, revert_label: &str) {
    asm.raw(&[0x33]); // CALLER
    asm.push_u64(slot);
    asm.raw(&[0x54]); // SLOAD role
    asm.raw(&[0x14, 0x15]); // EQ; ISZERO -> caller != role
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_mapping_role_guard(asm: &mut Asm, slot: u64, revert_label: &str) {
    // minters[msg.sender]: keccak256(msg.sender, mintersSlot)
    asm.raw(&[0x33]); // CALLER
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE(0, caller)
    asm.push_u64(slot);
    asm.push_u64(0x20);
    asm.raw(&[0x52]); // MSTORE(32, slot)
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.raw(&[0x20]); // KECCAK256(0, 64)
    asm.raw(&[0x54]); // SLOAD mapping
    asm.raw(&[0x15]); // ISZERO -> mapping == 0 (unauthorized)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_origin_guard(asm: &mut Asm, revert_label: &str) {
    asm.raw(&[0x32]); // ORIGIN (tx.origin)
    asm.push20([0x11; 20]);
    asm.raw(&[0x14, 0x15]); // EQ; ISZERO -> origin != role
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_new_supply(asm: &mut Asm) {
    asm.push_u64(0);
    asm.raw(&[0x54]); // SLOAD totalSupply slot 0
    asm.push_u64(4);
    asm.raw(&[0x35]); // CALLDATALOAD amount
    asm.raw(&[0x01]); // ADD
}

const MINT_CAP: u64 = 1_000_000_000;

fn emit_cap_guard(asm: &mut Asm, mode: CapMode, revert_label: &str) {
    match mode {
        CapMode::CorrectGt => {
            asm.push_u64(MINT_CAP);
            emit_new_supply(asm);
            asm.raw(&[0x11]); // GT(newSupply, cap)
        }
        CapMode::CorrectLt => {
            emit_new_supply(asm);
            asm.push_u64(MINT_CAP);
            asm.raw(&[0x10]); // LT(cap, newSupply)
        }
        CapMode::InvertedGt => {
            emit_new_supply(asm);
            asm.push_u64(MINT_CAP);
            asm.raw(&[0x11]); // GT(cap, newSupply) -- inverted
        }
        CapMode::InvertedLt => {
            asm.push_u64(MINT_CAP);
            emit_new_supply(asm);
            asm.raw(&[0x10]); // LT(newSupply, cap) -- inverted
        }
        CapMode::PerTx => {
            asm.push_u64(MINT_CAP);
            asm.push_u64(4);
            asm.raw(&[0x35]); // CALLDATALOAD amount
            asm.raw(&[0x11]); // GT(amount, cap) -- per-tx only, bypassable across calls
        }
        CapMode::PerTxPlusOne => {
            asm.push_u64(MINT_CAP);
            asm.push_u64(4);
            asm.raw(&[0x35]); // CALLDATALOAD amount
            asm.push_u64(1);
            asm.raw(&[0x01]); // ADD amount + 1 (no supply read)
            asm.raw(&[0x11]); // GT(amount + 1, cap)
        }
        CapMode::None | CapMode::AfterSstore => {}
    }
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapMode {
    None,
    CorrectGt,
    CorrectLt,
    InvertedGt,
    InvertedLt,
    PerTx,
    PerTxPlusOne,
    AfterSstore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MintRoleGate {
    None,
    Immutable,
    Storage,
    Mapping,
    Origin,
}

fn build_mint(role_gate: bool, cap: CapMode) -> Vec<u8> {
    let gate = if role_gate {
        MintRoleGate::Immutable
    } else {
        MintRoleGate::None
    };
    build_mint_with_gate(gate, cap)
}

fn build_mint_with_gate(gate: MintRoleGate, cap: CapMode) -> Vec<u8> {
    let mut asm = Asm::new();
    let mint_sel = keccak4(SIG_MINT);
    emit_dispatcher(&mut asm, &[(mint_sel, "fn_mint".to_string())]);
    asm.label("fn_mint");
    match gate {
        MintRoleGate::None => {}
        MintRoleGate::Immutable => emit_caller_guard(&mut asm, "mint_revert"),
        MintRoleGate::Storage => emit_storage_role_guard(&mut asm, 9, "mint_revert"),
        MintRoleGate::Mapping => emit_mapping_role_guard(&mut asm, 9, "mint_revert"),
        MintRoleGate::Origin => emit_origin_guard(&mut asm, "mint_revert"),
    }
    if !matches!(cap, CapMode::None | CapMode::AfterSstore) {
        emit_cap_guard(&mut asm, cap, "mint_revert");
    }
    emit_new_supply(&mut asm);
    asm.push_u64(0);
    asm.raw(&[0x55]); // SSTORE totalSupply = newSupply
    if matches!(cap, CapMode::AfterSstore) {
        emit_cap_guard(&mut asm, CapMode::CorrectGt, "mint_revert");
    }
    asm.raw(&[0x00]); // STOP
    emit_revert_block(&mut asm, "mint_revert");
    asm.finalize()
}

fn build_fixed_supply_token() -> Vec<u8> {
    let mut asm = Asm::new();
    let burn_sel = keccak4(SIG_BURN_ADDR);
    emit_dispatcher(&mut asm, &[(burn_sel, "fn_burn".to_string())]);
    asm.label("fn_burn");
    asm.push_u64(0);
    asm.raw(&[0x54]); // SLOAD totalSupply
    asm.push_u64(4);
    asm.raw(&[0x35]); // CALLDATALOAD amount
    asm.raw(&[0x03]); // SUB
    asm.push_u64(0);
    asm.raw(&[0x55]); // SSTORE
    asm.raw(&[0x00]); // STOP
    asm.finalize()
}

fn emit_oracle_call(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]); // SHL
    asm.push_u64(0);
    asm.raw(&[0x52]); // MSTORE selector at 0
    asm.push_u64(0x20); // retSize
    asm.push_u64(0x20); // retOffset
    asm.push_u64(0x04); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push20([0x22; 20]); // oracle address
    asm.push_u64(0xffff); // gas
    asm.raw(&[0xfa]); // STATICCALL
    asm.raw(&[0x50]); // POP success
}

fn emit_decimals_call(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]);
    asm.push_u64(0);
    asm.raw(&[0x52]);
    asm.push_u64(0x20);
    asm.push_u64(0x40);
    asm.push_u64(0x04);
    asm.push_u64(0x00);
    asm.push20([0x44; 20]);
    asm.push_u64(0xffff);
    asm.raw(&[0xfa]);
    asm.raw(&[0x50]);
}

fn emit_transfer_call(asm: &mut Asm, sel: &Selectors) {
    asm.push4(sel.transfer);
    asm.push_u64(0xe0);
    asm.raw(&[0x1b]);
    asm.push_u64(0);
    asm.raw(&[0x52]);
    asm.push_u64(0x00); // retSize
    asm.push_u64(0x00); // retOffset
    asm.push_u64(0x44); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push_u64(0x00); // value
    asm.push20([0x33; 20]); // collateral token
    asm.push_u64(0xffff); // gas
    asm.raw(&[0xf1]); // CALL
    asm.raw(&[0x50]); // POP success
}

fn emit_borrow_mutations(asm: &mut Asm) {
    // debt[slot 1] += amount
    asm.push_u64(1);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]);
    asm.push_u64(1);
    asm.raw(&[0x55]);
    // collateral[slot 2] -= amount
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x03]);
    asm.push_u64(2);
    asm.raw(&[0x55]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BorrowVariant {
    SafeOracleMcr,
    SafeCachedPriceMcr,
    MissingOracle,
    MissingMcr,
    InvertedMcr,
    McrAfterSstore,
}

fn emit_oracle_mcr_guard(asm: &mut Asm, revert_label: &str) {
    // required = debt[slot 1] * 8000
    asm.push_u64(1);
    asm.raw(&[0x54]);
    asm.push_u64(8000);
    asm.raw(&[0x02]); // MUL
    // collateralValue = oraclePrice (MLOAD 0x20) * amount
    asm.push_u64(0x20);
    asm.raw(&[0x51]); // MLOAD
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x02]); // MUL
    asm.raw(&[0x10]); // LT(collateralValue, required)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_required(asm: &mut Asm) {
    asm.push_u64(1);
    asm.raw(&[0x54]);
    asm.push_u64(8000);
    asm.raw(&[0x02]);
}

fn emit_collateral_value_oracle(asm: &mut Asm) {
    asm.push_u64(0x20);
    asm.raw(&[0x51]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x02]);
}

fn build_borrow(signature: &str, variant: BorrowVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = Selectors::new();
    let borrow_sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(borrow_sel, "fn_borrow".to_string())]);
    asm.label("fn_borrow");
    let rev = "borrow_revert";
    match variant {
        BorrowVariant::SafeOracleMcr => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_oracle_mcr_guard(&mut asm, rev);
            emit_borrow_mutations(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        BorrowVariant::SafeCachedPriceMcr => {
            emit_required(&mut asm);
            asm.push_u64(7);
            asm.raw(&[0x54]); // SLOAD cached price slot 7
            asm.push_u64(4);
            asm.raw(&[0x35]); // CALLDATALOAD collateral amount
            asm.raw(&[0x02]); // MUL (storage * calldata == cached price use)
            asm.raw(&[0x10]); // LT(collateralValue, required)
            asm.push_label2(rev);
            asm.raw(&[0x57]);
            emit_borrow_mutations(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        BorrowVariant::MissingOracle => {
            // Ratio-style guard using raw calldata quantity, no oracle or cached price load.
            asm.push_u64(8000);
            asm.push_u64(4);
            asm.raw(&[0x35]);
            asm.raw(&[0x10]); // LT(amount, required)
            asm.push_label2(rev);
            asm.raw(&[0x57]);
            emit_borrow_mutations(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        BorrowVariant::MissingMcr => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_borrow_mutations(&mut asm);
            asm.raw(&[0x00]);
        }
        BorrowVariant::InvertedMcr => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            // collateral value computed first, then required, then LT(required, collateral):
            // true means healthy, and reverting on true liquidates the wrong side.
            emit_collateral_value_oracle(&mut asm);
            emit_required(&mut asm);
            asm.raw(&[0x10]); // LT(required, collateralValue)
            asm.push_label2(rev);
            asm.raw(&[0x57]);
            emit_borrow_mutations(&mut asm);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        BorrowVariant::McrAfterSstore => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_borrow_mutations(&mut asm);
            emit_oracle_mcr_guard(&mut asm, rev);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
    }
    asm.finalize()
}

fn emit_seizure(asm: &mut Asm, use_call: bool, sel: &Selectors) {
    if use_call {
        emit_transfer_call(asm, sel);
    } else {
        // collateral[slot 2] -= amount
        asm.push_u64(2);
        asm.raw(&[0x54]);
        asm.push_u64(4);
        asm.raw(&[0x35]);
        asm.raw(&[0x03]);
        asm.push_u64(2);
        asm.raw(&[0x55]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiquidateVariant {
    Safe,
    NoHealthCheck,
    InvertedPolarity,
    InvertedGtPolarity,
    HealthAfterSeizure,
}

fn emit_health_guard(asm: &mut Asm, variant: LiquidateVariant, revert_label: &str) {
    match variant {
        LiquidateVariant::Safe => {
            emit_required(asm);
            emit_collateral_value_oracle(asm);
            asm.raw(&[0x10]); // LT(collateralValue, required) == undercollateralized
            // Continue when undercollateralized, revert when healthy.
            asm.raw(&[0x15]); // ISZERO -> healthy
            asm.push_label2(revert_label);
            asm.raw(&[0x57]); // healthy -> revert
        }
        LiquidateVariant::InvertedPolarity => {
            emit_required(asm);
            emit_collateral_value_oracle(asm);
            asm.raw(&[0x10]); // LT(collateralValue, required) == undercollateralized
            // Revert when undercollateralized, continue on healthy vaults (unsafe polarity).
            asm.push_label2(revert_label);
            asm.raw(&[0x57]);
        }
        LiquidateVariant::InvertedGtPolarity => {
            emit_collateral_value_oracle(asm);
            emit_required(asm);
            asm.raw(&[0x11]); // GT(required, collateralValue) == undercollateralized
            // Reverts undercollateralized vaults and liquidates healthy ones (unsafe polarity).
            asm.push_label2(revert_label);
            asm.raw(&[0x57]);
        }
        LiquidateVariant::NoHealthCheck | LiquidateVariant::HealthAfterSeizure => {}
    }
}

fn build_liquidation(use_call: bool, variant: LiquidateVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = Selectors::new();
    let liq_sel = keccak4(SIG_LIQUIDATE_ADDRESS);
    emit_dispatcher(&mut asm, &[(liq_sel, "fn_liquidate".to_string())]);
    asm.label("fn_liquidate");
    let rev = "liq_revert";
    match variant {
        LiquidateVariant::Safe => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_health_guard(&mut asm, variant, rev);
            emit_seizure(&mut asm, use_call, &sel);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        LiquidateVariant::NoHealthCheck => {
            emit_seizure(&mut asm, use_call, &sel);
            asm.raw(&[0x00]);
        }
        LiquidateVariant::InvertedPolarity | LiquidateVariant::InvertedGtPolarity => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_health_guard(&mut asm, variant, rev);
            emit_seizure(&mut asm, use_call, &sel);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
        LiquidateVariant::HealthAfterSeizure => {
            emit_oracle_call(&mut asm, sel.latest_round_data);
            emit_seizure(&mut asm, use_call, &sel);
            emit_health_guard(&mut asm, LiquidateVariant::Safe, rev);
            asm.raw(&[0x00]);
            emit_revert_block(&mut asm, rev);
        }
    }
    asm.finalize()
}

fn emit_psm_mutation(asm: &mut Asm, scale: Option<u64>, sel: &Selectors) {
    // reserve[slot 3] += scaled amount
    asm.push_u64(3);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    if let Some(scale) = scale {
        asm.push_u64(scale);
        asm.raw(&[0x02]); // MUL
    }
    asm.raw(&[0x01]); // ADD
    asm.push_u64(3);
    asm.raw(&[0x55]);
    emit_transfer_call(asm, sel);
}

fn emit_psm_bound_guard(asm: &mut Asm, revert_label: &str) {
    asm.push_u64(10_000); // max tin/tout cap
    asm.push_u64(4);
    asm.raw(&[0x35]); // amount
    asm.raw(&[0x11]); // GT(amount, cap)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_psm_inverted_bound_guard(asm: &mut Asm, revert_label: &str) {
    asm.push_u64(10_000);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x10]); // LT(amount, cap) -> true when under cap; reverting is inverted
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

fn emit_psm_debt_ceiling_guard(asm: &mut Asm, revert_label: &str) {
    // newDebt = debt[slot 3] + amount; revert when newDebt > line.
    asm.push_u64(10_000_000_000); // line (debt ceiling)
    asm.push_u64(3);
    asm.raw(&[0x54]); // SLOAD debt
    asm.push_u64(4);
    asm.raw(&[0x35]); // CALLDATALOAD amount
    asm.raw(&[0x01]); // ADD newDebt
    asm.raw(&[0x11]); // GT(newDebt, line)
    asm.push_label2(revert_label);
    asm.raw(&[0x57]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsmVariant {
    SafeDecimals,
    SafeExplicit1e12,
    SafeMakerDao1e12,
    SafeMakerDao1e10,
    MissingCap,
    MissingCap1e10,
    MissingDecimals,
    MissingBoth,
    InvertedCap,
    CapAfterState,
}

fn build_psm(signature: &str, variant: PsmVariant) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = Selectors::new();
    let psm_sel = keccak4(signature);
    emit_dispatcher(&mut asm, &[(psm_sel, "fn_psm".to_string())]);
    asm.label("fn_psm");
    let rev = "psm_revert";
    let scale = match variant {
        PsmVariant::SafeExplicit1e12 | PsmVariant::SafeMakerDao1e12 => Some(ONE_E12),
        PsmVariant::SafeMakerDao1e10 | PsmVariant::MissingCap1e10 => Some(ONE_E10),
        _ => None,
    };
    let use_decimals_call = matches!(
        variant,
        PsmVariant::SafeDecimals
            | PsmVariant::MissingCap
            | PsmVariant::InvertedCap
            | PsmVariant::CapAfterState
    );
    if use_decimals_call {
        emit_decimals_call(&mut asm, sel.decimals);
    }
    let guard_before = matches!(
        variant,
        PsmVariant::SafeDecimals | PsmVariant::SafeExplicit1e12 | PsmVariant::MissingDecimals
    );
    if guard_before {
        emit_psm_bound_guard(&mut asm, rev);
    } else if matches!(
        variant,
        PsmVariant::SafeMakerDao1e12 | PsmVariant::SafeMakerDao1e10
    ) {
        emit_psm_debt_ceiling_guard(&mut asm, rev);
    } else if matches!(variant, PsmVariant::InvertedCap) {
        emit_psm_inverted_bound_guard(&mut asm, rev);
    }
    emit_psm_mutation(&mut asm, scale, &sel);
    if matches!(variant, PsmVariant::CapAfterState) {
        emit_psm_bound_guard(&mut asm, rev);
    }
    asm.raw(&[0x00]);
    if matches!(
        variant,
        PsmVariant::SafeDecimals
            | PsmVariant::SafeExplicit1e12
            | PsmVariant::SafeMakerDao1e12
            | PsmVariant::SafeMakerDao1e10
            | PsmVariant::MissingCap
            | PsmVariant::MissingDecimals
            | PsmVariant::InvertedCap
            | PsmVariant::CapAfterState
    ) {
        emit_revert_block(&mut asm, rev);
    }
    asm.finalize()
}

fn selector_report(raw: &[u8]) -> AnalysisReport {
    analyze_stablecoin(raw)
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

fn build_mixed_vulnerable() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = Selectors::new();
    emit_dispatcher(
        &mut asm,
        &[
            (keccak4(SIG_MINT), "mix_mint".to_string()),
            (keccak4(SIG_BORROW), "mix_borrow".to_string()),
            (keccak4(SIG_LIQUIDATE_ADDRESS), "mix_liquidate".to_string()),
            (keccak4(SIG_SELL_GEM), "mix_psm".to_string()),
        ],
    );
    asm.label("mix_mint");
    emit_new_supply(&mut asm);
    asm.push_u64(0);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);

    asm.label("mix_borrow");
    emit_oracle_call(&mut asm, sel.latest_round_data);
    emit_borrow_mutations(&mut asm);
    asm.raw(&[0x00]);

    asm.label("mix_liquidate");
    emit_seizure(&mut asm, true, &sel);
    asm.raw(&[0x00]);

    asm.label("mix_psm");
    emit_psm_mutation(&mut asm, None, &sel);
    asm.raw(&[0x00]);
    asm.finalize()
}

fn build_unreachable_spoof() -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (keccak4(SIG_MINT), "safe_mint".to_string()),
            (keccak4(SIG_BURN_ADDR), "safe_burn".to_string()),
        ],
    );
    asm.label("safe_mint");
    emit_caller_guard(&mut asm, "safe_mint_rev");
    emit_cap_guard(&mut asm, CapMode::CorrectGt, "safe_mint_rev");
    emit_new_supply(&mut asm);
    asm.push_u64(0);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);
    emit_revert_block(&mut asm, "safe_mint_rev");

    asm.label("safe_burn");
    asm.push_u64(0);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x03]);
    asm.push_u64(0);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);

    // Unreachable fake vulnerable bodies (no terminator path reaches these).
    asm.label("dead_tail");
    asm.push4(keccak4(SIG_MINT));
    asm.raw(&[0x50]);
    emit_new_supply(&mut asm);
    asm.push_u64(0);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);
    asm.finalize()
}

fn build_adversarial_24kib(seed: &[u8]) -> Vec<u8> {
    let mut code = seed.to_vec();
    // Ensure the junk tail is unreachable from the legitimate body paths.
    code.push(0x00); // STOP
    let mut state: u32 = 0x9e37_79b9;
    let start = code.len();
    while code.len() - start < 24 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (state >> 16) as u8;
        match b % 17 {
            0 => code.push(0x5b),                                         // JUMPDEST
            1 => code.extend_from_slice(&[0x61, 0xff, 0xff, 0x57]),       // PUSH2; JUMPI
            2 => code.extend_from_slice(&[0x63, 0x40, 0xc1, 0x0f, 0x19]), // PUSH4 mint sel
            3 => code.push(0x55),                                         // SSTORE
            4 => code.push(0x01),                                         // ADD
            5 => code.push(0x54),                                         // SLOAD
            6 => code.extend_from_slice(&[0x65, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00]), // PUSH5 1e12
            7 => code.push(0x35),
            8 => code.push(0xfa),
            9 => code.push(0xf1),
            10 => code.push(0xfd),
            11 => code.extend_from_slice(&[0x7f]), // PUSH32 with 32 bytes below
            _ => code.push(b),
        }
        if b % 17 == 11 {
            for j in 0..32 {
                code.push((state.wrapping_add(j as u32) & 0xff) as u8);
            }
        }
    }
    code
}

fn build_reachable_chain_24kib(blocks: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(keccak4(SIG_MINT), "chain_0".to_string())]);
    // Emit blocks in reverse label order so traversal jumps toward lower PCs.
    for idx in (1..blocks).rev() {
        asm.label(&format!("chain_{idx}"));
        asm.raw(&[0x60, 0x01, 0x50]); // PUSH1 1; POP
        let next = if idx + 1 == blocks {
            "fn_mint".to_string()
        } else {
            format!("chain_{}", idx + 1)
        };
        asm.push_label2(&next);
        asm.raw(&[0x56]); // JUMP
    }
    asm.label("chain_0");
    asm.raw(&[0x60, 0x01, 0x50]);
    asm.push_label2("chain_1");
    asm.raw(&[0x56]);
    asm.label("fn_mint");
    emit_caller_guard(&mut asm, "chain_mint_revert");
    emit_cap_guard(&mut asm, CapMode::CorrectGt, "chain_mint_revert");
    emit_new_supply(&mut asm);
    asm.push_u64(0);
    asm.raw(&[0x55]); // SSTORE totalSupply
    asm.raw(&[0x00]);
    emit_revert_block(&mut asm, "chain_mint_revert");
    asm.finalize()
}

#[test]
fn all_selectors_match_self_contained_keccak256() {
    let expected: &[(&str, [u8; 4])] = &[
        ("mint(address,uint256)", [0x40, 0xc1, 0x0f, 0x19]),
        ("mint(uint256)", [0xa0, 0x71, 0x2d, 0x68]),
        ("burn(address,uint256)", [0x9d, 0xc2, 0x9f, 0xac]),
        ("burn(uint256)", [0x42, 0x96, 0x6c, 0x68]),
        ("burnFrom(address,uint256)", [0x79, 0xcc, 0x67, 0x90]),
        ("borrow(uint256)", [0xc5, 0xeb, 0xea, 0xec]),
        ("mintDebt(uint256)", [0x27, 0x18, 0xb2, 0x48]),
        ("withdrawCollateral(uint256)", [0x61, 0x12, 0xfe, 0x2e]),
        ("openTrove(uint256)", [0xbe, 0xcc, 0xbe, 0xa3]),
        ("repay(uint256)", [0x37, 0x1f, 0xd8, 0xe6]),
        ("depositCollateral(uint256)", [0xba, 0xd4, 0xa0, 0x1f]),
        ("liquidate(address)", [0x2f, 0x86, 0x55, 0x68]),
        ("liquidate(uint256)", [0x41, 0x5f, 0x12, 0x40]),
        ("sellGem(address,uint256)", [0x95, 0x99, 0x12, 0x76]),
        ("buyGem(address,uint256)", [0x8d, 0x7e, 0xf9, 0xbb]),
        ("swapIn(uint256)", [0x75, 0x9c, 0x72, 0x65]),
        ("swapOut(uint256)", [0x74, 0xd9, 0x45, 0xd9]),
        ("setDebtCeiling(uint256)", [0xb1, 0x51, 0x1c, 0xc9]),
        ("setMintCap(uint256)", [0x40, 0x70, 0xa0, 0xc9]),
        ("freeze(address)", [0x8d, 0x1f, 0xdf, 0x2f]),
        ("blacklist(address)", [0xf9, 0xf9, 0x2b, 0xe4]),
        ("latestRoundData()", [0xfe, 0xaf, 0x96, 0x8c]),
        ("getPrice()", [0x98, 0xd5, 0xfd, 0xca]),
        ("decimals()", [0x31, 0x3c, 0xe5, 0x67]),
        ("transfer(address,uint256)", [0xa9, 0x05, 0x9c, 0xbb]),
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
    assert_eq!(sels.classify(keccak4(SIG_MINT)), EntryKind::Mint);
    assert_eq!(sels.classify(keccak4(SIG_BORROW)), EntryKind::Borrow);
    assert_eq!(
        sels.classify(keccak4(SIG_WITHDRAW_COLLATERAL)),
        EntryKind::Borrow
    );
    assert_eq!(
        sels.classify(keccak4(SIG_LIQUIDATE_ADDRESS)),
        EntryKind::Liquidate
    );
    assert_eq!(sels.classify(keccak4(SIG_SWAP_IN)), EntryKind::Psm);
    assert_eq!(sels.classify(keccak4(SIG_BURN_ADDR)), EntryKind::Other);
}

#[test]
fn detects_uncapped_role_gated_mint_high() {
    let report = selector_report(&build_mint(true, CapMode::None));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnboundedStablecoinMint");
    assert_eq!(f.severity, "High");
    assert_eq!(f.function_selector, selector_hex(SIG_MINT));
}

#[test]
fn detects_uncapped_mint_without_caller_guard_critical() {
    let report = selector_report(&build_mint(false, CapMode::None));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnboundedStablecoinMint");
    assert_eq!(f.severity, "Critical");
    assert!(f.reason.contains("CALLER"));
}

#[test]
fn clean_capped_role_gated_mint_no_finding() {
    for mode in [CapMode::CorrectGt, CapMode::CorrectLt] {
        let report = selector_report(&build_mint(true, mode));
        assert!(
            report.findings.is_empty(),
            "mode {mode:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn capped_mint_without_caller_is_still_critical() {
    let report = selector_report(&build_mint(false, CapMode::CorrectGt));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].detector, "UnboundedStablecoinMint");
    assert_eq!(report.findings[0].severity, "Critical");
}

#[test]
fn rejects_inverted_cap_check_mint_high() {
    for mode in [CapMode::InvertedGt, CapMode::InvertedLt] {
        let report = selector_report(&build_mint(true, mode));
        assert_eq!(report.findings.len(), 1, "mode {mode:?}");
        assert_eq!(report.findings[0].detector, "UnboundedStablecoinMint");
        assert_eq!(report.findings[0].severity, "High");
    }
}

#[test]
fn rejects_non_dominating_cap_check_after_sstore_mint_high() {
    let report = selector_report(&build_mint(true, CapMode::AfterSstore));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].detector, "UnboundedStablecoinMint");
    assert_eq!(report.findings[0].severity, "High");
}

#[test]
fn clean_fixed_supply_non_mintable_token_no_finding() {
    let report = selector_report(&build_fixed_supply_token());
    assert!(report.findings.is_empty());
}

#[test]
fn safe_borrow_oracle_plus_mcr_no_finding() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::SafeOracleMcr));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn safe_borrow_cached_price_mcr_no_finding() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::SafeCachedPriceMcr));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_borrow_missing_oracle_critical() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::MissingOracle));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingCollateralRatioCheckOnBorrow");
    assert_eq!(f.severity, "Critical");
    assert!(f.reason.contains("oracle"));
}

#[test]
fn detects_borrow_missing_mcr_critical() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::MissingMcr));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingCollateralRatioCheckOnBorrow");
    assert_eq!(f.severity, "Critical");
    assert!(f.reason.contains("MCR") || f.reason.contains("ratio"));
}

#[test]
fn rejects_inverted_mcr_polarity_borrow_critical() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::InvertedMcr));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "MissingCollateralRatioCheckOnBorrow");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn rejects_mcr_check_after_sstore_borrow_critical() {
    let report = selector_report(&build_borrow(SIG_BORROW, BorrowVariant::McrAfterSstore));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "MissingCollateralRatioCheckOnBorrow"
    );
    assert_eq!(report.findings[0].severity, "Critical");
}

#[test]
fn detects_withdraw_collateral_missing_checks_critical() {
    let report = selector_report(&build_borrow(
        SIG_WITHDRAW_COLLATERAL,
        BorrowVariant::MissingMcr,
    ));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "MissingCollateralRatioCheckOnBorrow"
    );
    assert_eq!(report.findings[0].severity, "Critical");
    assert_eq!(
        report.findings[0].function_selector,
        selector_hex(SIG_WITHDRAW_COLLATERAL)
    );
}

#[test]
fn safe_health_factor_gated_liquidation_call_no_finding() {
    let report = selector_report(&build_liquidation(true, LiquidateVariant::Safe));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn safe_health_factor_gated_liquidation_sstore_no_finding() {
    let report = selector_report(&build_liquidation(false, LiquidateVariant::Safe));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_liquidation_without_health_check_critical() {
    for use_call in [true, false] {
        let report = selector_report(&build_liquidation(
            use_call,
            LiquidateVariant::NoHealthCheck,
        ));
        assert_eq!(report.findings.len(), 1);
        let f = &report.findings[0];
        assert_eq!(f.detector, "UnsafeLiquidationWithoutHealthCheck");
        assert_eq!(f.severity, "Critical");
    }
}

#[test]
fn rejects_inverted_liquidation_health_polarity_critical() {
    let report = selector_report(&build_liquidation(true, LiquidateVariant::InvertedPolarity));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnsafeLiquidationWithoutHealthCheck");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn rejects_health_check_after_collateral_seizure_critical() {
    let report = selector_report(&build_liquidation(
        true,
        LiquidateVariant::HealthAfterSeizure,
    ));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnsafeLiquidationWithoutHealthCheck");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn safe_psm_decimals_and_cap_no_finding() {
    let report = selector_report(&build_psm(SIG_SELL_GEM, PsmVariant::SafeDecimals));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn safe_psm_explicit_1e12_scaling_and_cap_no_finding() {
    let report = selector_report(&build_psm(SIG_SWAP_IN, PsmVariant::SafeExplicit1e12));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_psm_missing_cap_high() {
    let report = selector_report(&build_psm(SIG_BUY_GEM, PsmVariant::MissingCap));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("cap") || f.reason.contains("fee"));
}

#[test]
fn detects_psm_missing_decimals_normalization_high() {
    let report = selector_report(&build_psm(SIG_SWAP_OUT, PsmVariant::MissingDecimals));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("decimals") || f.reason.contains("1e12"));
}

#[test]
fn detects_psm_missing_both_protections_high() {
    let report = selector_report(&build_psm(SIG_SELL_GEM, PsmVariant::MissingBoth));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("cap") && f.reason.contains("decimals"));
}

#[test]
fn rejects_inverted_psm_cap_polarity_high() {
    let report = selector_report(&build_psm(SIG_BUY_GEM, PsmVariant::InvertedCap));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
}

#[test]
fn rejects_non_dominating_psm_cap_after_state_change_high() {
    let report = selector_report(&build_psm(SIG_SELL_GEM, PsmVariant::CapAfterState));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("cap") || f.reason.contains("fee"));
}

#[test]
fn clean_governance_and_freeze_selectors_not_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (keccak4(SIG_SET_MINT_CAP), "fn_cap".to_string()),
            (keccak4(SIG_FREEZE), "fn_freeze".to_string()),
            (keccak4(SIG_REPAY), "fn_repay".to_string()),
        ],
    );
    asm.label("fn_cap");
    asm.push_u64(4);
    asm.raw(&[0x35, 0x60, 0x00, 0x55]);
    asm.raw(&[0x00]);
    asm.label("fn_freeze");
    asm.push_u64(1);
    asm.push_u64(2);
    asm.raw(&[0x55, 0x00]);
    asm.label("fn_repay");
    emit_borrow_mutations(&mut asm);
    asm.raw(&[0x00]);
    let report = selector_report(&asm.finalize());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_metadata_anti_spoof_preserves_findings() {
    let base = build_mint(true, CapMode::None);
    let base_report = selector_report(&base);
    assert_eq!(base_report.findings.len(), 1);

    let mut payload = Vec::new();
    payload.push(0x63);
    payload.extend_from_slice(&keccak4(SIG_MINT));
    payload.extend_from_slice(&[0x54, 0x35, 0x01, 0x60, 0x00, 0x55]);
    payload.extend_from_slice(&[0xfa, 0xf1, 0xfd]);
    let spoofed = append_cbor_metadata(&base, &payload);
    assert!(spoofed.len() > base.len());

    let spoofed_report = selector_report(&spoofed);
    assert_eq!(spoofed_report.findings, base_report.findings);
    assert_eq!(spoofed_report.exec_len, base_report.exec_len);
    assert_eq!(
        spoofed_report.findings[0].detector,
        "UnboundedStablecoinMint"
    );

    // Appending CBOR spoof bytes must not turn a clean contract vulnerable either.
    let clean = build_mint(true, CapMode::CorrectGt);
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
    assert!(detectors.contains("UnboundedStablecoinMint"));
    assert!(detectors.contains("MissingCollateralRatioCheckOnBorrow"));
    assert!(detectors.contains("UnsafeLiquidationWithoutHealthCheck"));
    assert!(detectors.contains("UncheckedPsmFeeOrReserveDrain"));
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
    let report_a = analyze_stablecoin(&raw);
    let report_b = analyze_stablecoin(&raw);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize report");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    assert_eq!(report_a, report_b);
    let parsed: AnalysisReport = serde_json::from_str(&json_a).expect("parse report");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.findings.len(), 4);
    assert!(json_a.contains("\"detector\""));
    assert!(json_a.contains("UnboundedStablecoinMint"));
    assert_eq!(parsed.exec_len, report_a.exec_len);
    assert_eq!(parsed.codehash, report_a.codehash);
}

#[test]
fn adversarial_24kib_latency_bounded_under_one_second() {
    let raw = build_adversarial_24kib(&build_mint(true, CapMode::CorrectGt));
    assert!(raw.len() >= 24 * 1024);
    let started = Instant::now();
    let report = analyze_stablecoin(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB adversarial analysis took {:?}",
        elapsed
    );
    // Safe seed findings remain clean; unreachable adversarial bytes must not fabricate findings.
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mapping_role_gated_mint_without_cap_is_high() {
    let report = selector_report(&build_mint_with_gate(MintRoleGate::Mapping, CapMode::None));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnboundedStablecoinMint");
    assert_eq!(f.severity, "High");
    assert_eq!(f.function_selector, selector_hex(SIG_MINT));
}

#[test]
fn mapping_role_gated_mint_with_cumulative_cap_is_safe() {
    for mode in [CapMode::CorrectGt, CapMode::CorrectLt] {
        let report = selector_report(&build_mint_with_gate(MintRoleGate::Mapping, mode));
        assert!(
            report.findings.is_empty(),
            "mode {mode:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn storage_role_gated_mint_uncapped_high_and_capped_safe() {
    let uncapped = selector_report(&build_mint_with_gate(MintRoleGate::Storage, CapMode::None));
    assert_eq!(uncapped.findings.len(), 1, "{:?}", uncapped.findings);
    assert_eq!(uncapped.findings[0].detector, "UnboundedStablecoinMint");
    assert_eq!(uncapped.findings[0].severity, "High");

    let capped = selector_report(&build_mint_with_gate(
        MintRoleGate::Storage,
        CapMode::CorrectGt,
    ));
    assert!(capped.findings.is_empty(), "{:?}", capped.findings);
}

#[test]
fn per_tx_only_cap_bypass_still_flags_uncapped_mint_high() {
    for mode in [CapMode::PerTx, CapMode::PerTxPlusOne] {
        for gate in [MintRoleGate::Immutable, MintRoleGate::Mapping] {
            let report = selector_report(&build_mint_with_gate(gate, mode));
            assert_eq!(report.findings.len(), 1, "gate {gate:?} mode {mode:?}");
            let f = &report.findings[0];
            assert_eq!(f.detector, "UnboundedStablecoinMint");
            assert_eq!(f.severity, "High");
            assert!(f.reason.contains("mint-cap") || f.reason.contains("debt-ceiling"));
        }
    }
}

#[test]
fn origin_minter_guard_is_not_caller_auth_and_flags_critical() {
    let report = selector_report(&build_mint_with_gate(
        MintRoleGate::Origin,
        CapMode::CorrectGt,
    ));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UnboundedStablecoinMint");
    assert_eq!(f.severity, "Critical");
    assert!(f.reason.contains("CALLER"));
}

#[test]
fn repay_and_deposit_collateral_never_flag_as_borrow() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (keccak4(SIG_REPAY), "fn_repay".to_string()),
            (keccak4(SIG_DEPOSIT_COLLATERAL), "fn_deposit".to_string()),
        ],
    );
    asm.label("fn_repay");
    emit_borrow_mutations(&mut asm);
    asm.raw(&[0x00]);
    asm.label("fn_deposit");
    // collateral[slot 2] += amount (increases safety, no oracle/MCR required)
    asm.push_u64(2);
    asm.raw(&[0x54]);
    asm.push_u64(4);
    asm.raw(&[0x35]);
    asm.raw(&[0x01]);
    asm.push_u64(2);
    asm.raw(&[0x55]);
    asm.raw(&[0x00]);
    let report = selector_report(&asm.finalize());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn inverted_liquidation_polarity_caught_for_both_forms_and_paths() {
    for use_call in [true, false] {
        for variant in [
            LiquidateVariant::InvertedPolarity,
            LiquidateVariant::InvertedGtPolarity,
        ] {
            let report = selector_report(&build_liquidation(use_call, variant));
            assert_eq!(
                report.findings.len(),
                1,
                "use_call {use_call} variant {variant:?}: {:?}",
                report.findings
            );
            let f = &report.findings[0];
            assert_eq!(f.detector, "UnsafeLiquidationWithoutHealthCheck");
            assert_eq!(f.severity, "Critical");
        }
    }
}

#[test]
fn safe_makerdao_1e12_and_1e10_psm_with_debt_ceiling_no_finding() {
    for variant in [PsmVariant::SafeMakerDao1e12, PsmVariant::SafeMakerDao1e10] {
        let report = selector_report(&build_psm(SIG_SELL_GEM, variant));
        assert!(
            report.findings.is_empty(),
            "variant {variant:?}: {:?}",
            report.findings
        );
    }
}

#[test]
fn unscaled_1to1_sell_gem_psm_is_flagged() {
    let report = selector_report(&build_psm(SIG_SELL_GEM, PsmVariant::MissingDecimals));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("decimals") || f.reason.contains("1e12"));
}

#[test]
fn psm_1e10_scaling_without_cap_is_flagged() {
    let report = selector_report(&build_psm(SIG_SELL_GEM, PsmVariant::MissingCap1e10));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!(f.detector, "UncheckedPsmFeeOrReserveDrain");
    assert_eq!(f.severity, "High");
    assert!(f.reason.contains("cap") || f.reason.contains("fee"));
}

#[test]
fn cbor_spoof_selectors_do_not_satisfy_oracle_or_decimals_guards() {
    let mut oracle_payload = Vec::new();
    oracle_payload.push(0x63);
    oracle_payload.extend_from_slice(&keccak4(SIG_LATEST_ROUND_DATA));
    oracle_payload.extend_from_slice(&[0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x61, 0xff, 0xff, 0xfa]);

    let borrow = build_borrow(SIG_BORROW, BorrowVariant::MissingOracle);
    let borrow_report = selector_report(&borrow);
    assert_eq!(
        borrow_report.findings.len(),
        1,
        "{:?}",
        borrow_report.findings
    );
    assert_eq!(
        borrow_report.findings[0].detector,
        "MissingCollateralRatioCheckOnBorrow"
    );
    let borrow_spoofed = append_cbor_metadata(&borrow, &oracle_payload);
    let borrow_spoofed_report = selector_report(&borrow_spoofed);
    assert_eq!(borrow_spoofed_report.findings, borrow_report.findings);
    assert_eq!(borrow_spoofed_report.exec_len, borrow_report.exec_len);

    let mut decimals_payload = Vec::new();
    decimals_payload.push(0x63);
    decimals_payload.extend_from_slice(&keccak4(SIG_DECIMALS));
    decimals_payload.extend_from_slice(&[0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x61, 0xff, 0xff, 0xfa]);

    let psm = build_psm(SIG_SELL_GEM, PsmVariant::MissingDecimals);
    let psm_report = selector_report(&psm);
    assert_eq!(psm_report.findings.len(), 1, "{:?}", psm_report.findings);
    assert_eq!(
        psm_report.findings[0].detector,
        "UncheckedPsmFeeOrReserveDrain"
    );
    let psm_spoofed = append_cbor_metadata(&psm, &decimals_payload);
    let psm_spoofed_report = selector_report(&psm_spoofed);
    assert_eq!(psm_spoofed_report.findings, psm_report.findings);
    assert_eq!(psm_spoofed_report.exec_len, psm_report.exec_len);
}

#[test]
fn unreachable_data_section_selectors_do_not_clear_findings() {
    let mut dead = vec![0x5b, 0x63];
    dead.extend_from_slice(&keccak4(SIG_LATEST_ROUND_DATA));
    dead.extend_from_slice(&[0x50, 0x63]);
    dead.extend_from_slice(&keccak4(SIG_DECIMALS));
    dead.extend_from_slice(&[0x50, 0x00]);

    let borrow = build_borrow(SIG_BORROW, BorrowVariant::MissingOracle);
    let borrow_report = selector_report(&borrow);
    let mut borrow_with_dead = borrow;
    borrow_with_dead.extend_from_slice(&dead);
    let borrow_dead_report = selector_report(&borrow_with_dead);
    assert_eq!(borrow_dead_report.findings, borrow_report.findings);
    assert_eq!(borrow_dead_report.findings.len(), 1);

    let psm = build_psm(SIG_SELL_GEM, PsmVariant::MissingDecimals);
    let psm_report = selector_report(&psm);
    let mut psm_with_dead = psm;
    psm_with_dead.extend_from_slice(&dead);
    let psm_dead_report = selector_report(&psm_with_dead);
    assert_eq!(psm_dead_report.findings, psm_report.findings);
    assert_eq!(psm_dead_report.findings.len(), 1);
}

#[test]
fn adversarial_24kib_reachable_chain_bounded_under_one_second() {
    let raw = build_reachable_chain_24kib(3100);
    assert!(raw.len() >= 24 * 1024, "len {}", raw.len());
    let started = Instant::now();
    let report = selector_report(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB reachable adversarial analysis took {:?}",
        elapsed
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
