//! Stage-3 research prototype: Uniswap v4 hook permission-bit, PoolManager callback,
//! and delta-settlement static security analyzer.
//!
//! This test-only module intentionally keeps the analyzer self-contained so it does not
//! touch `crates/evm-re/src/`. It reuses `evm_re::disasm`, `evm_re::cfg`, and
//! `evm_re::metadata` for decoding and control-flow construction.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Uniswap v4 constants and selector derivation
// ---------------------------------------------------------------------------

const BEFORE_INITIALIZE_FLAG: u16 = 1 << 13;
const AFTER_INITIALIZE_FLAG: u16 = 1 << 12;
const BEFORE_ADD_LIQUIDITY_FLAG: u16 = 1 << 11;
const AFTER_ADD_LIQUIDITY_FLAG: u16 = 1 << 10;
const BEFORE_REMOVE_LIQUIDITY_FLAG: u16 = 1 << 9;
const AFTER_REMOVE_LIQUIDITY_FLAG: u16 = 1 << 8;
const BEFORE_SWAP_FLAG: u16 = 1 << 7;
const AFTER_SWAP_FLAG: u16 = 1 << 6;
const BEFORE_DONATE_FLAG: u16 = 1 << 5;
const AFTER_DONATE_FLAG: u16 = 1 << 4;
const BEFORE_SWAP_RETURNS_DELTA_FLAG: u16 = 1 << 3;
const AFTER_SWAP_RETURNS_DELTA_FLAG: u16 = 1 << 2;
const AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG: u16 = 1 << 1;
const AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG: u16 = 1 << 0;

const PERMISSION_MASK: u16 = 0x3fff;
const OVERRIDE_FEE_FLAG: u64 = 0x400000;
const MAX_LP_FEE: u64 = 1_000_000;
const LP_FEE_24BIT_MAX: u64 = 0x00ff_ffff;

/// Compute Keccak-256 of `input`.
fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(input);
    hasher.finalize(&mut out);
    out
}

/// Compute the 4-byte function selector for an ABI signature using real Keccak-256.
fn selector4(signature: &str) -> [u8; 4] {
    let digest = keccak256(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum HookCallback {
    BeforeInitialize,
    AfterInitialize,
    BeforeAddLiquidity,
    AfterAddLiquidity,
    BeforeRemoveLiquidity,
    AfterRemoveLiquidity,
    BeforeSwap,
    AfterSwap,
    BeforeDonate,
    AfterDonate,
    UnlockCallback,
}

const ALL_CALLBACKS: [HookCallback; 11] = [
    HookCallback::BeforeInitialize,
    HookCallback::AfterInitialize,
    HookCallback::BeforeAddLiquidity,
    HookCallback::AfterAddLiquidity,
    HookCallback::BeforeRemoveLiquidity,
    HookCallback::AfterRemoveLiquidity,
    HookCallback::BeforeSwap,
    HookCallback::AfterSwap,
    HookCallback::BeforeDonate,
    HookCallback::AfterDonate,
    HookCallback::UnlockCallback,
];

impl HookCallback {
    fn name(self) -> &'static str {
        match self {
            Self::BeforeInitialize => "beforeInitialize",
            Self::AfterInitialize => "afterInitialize",
            Self::BeforeAddLiquidity => "beforeAddLiquidity",
            Self::AfterAddLiquidity => "afterAddLiquidity",
            Self::BeforeRemoveLiquidity => "beforeRemoveLiquidity",
            Self::AfterRemoveLiquidity => "afterRemoveLiquidity",
            Self::BeforeSwap => "beforeSwap",
            Self::AfterSwap => "afterSwap",
            Self::BeforeDonate => "beforeDonate",
            Self::AfterDonate => "afterDonate",
            Self::UnlockCallback => "unlockCallback",
        }
    }

    fn signature(self) -> &'static str {
        match self {
            Self::BeforeInitialize => {
                "beforeInitialize(address,(address,address,uint24,int24,address),uint160)"
            }
            Self::AfterInitialize => {
                "afterInitialize(address,(address,address,uint24,int24,address),uint160,int24)"
            }
            Self::BeforeAddLiquidity => {
                "beforeAddLiquidity(address,(address,address,uint24,int24,address),(int24,int24,int256,bytes32),bytes)"
            }
            Self::AfterAddLiquidity => {
                "afterAddLiquidity(address,(address,address,uint24,int24,address),(int24,int24,int256,bytes32),int256,int256,bytes)"
            }
            Self::BeforeRemoveLiquidity => {
                "beforeRemoveLiquidity(address,(address,address,uint24,int24,address),(int24,int24,int256,bytes32),bytes)"
            }
            Self::AfterRemoveLiquidity => {
                "afterRemoveLiquidity(address,(address,address,uint24,int24,address),(int24,int24,int256,bytes32),int256,int256,bytes)"
            }
            Self::BeforeSwap => {
                "beforeSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),bytes)"
            }
            Self::AfterSwap => {
                "afterSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),int256,bytes)"
            }
            Self::BeforeDonate => {
                "beforeDonate(address,(address,address,uint24,int24,address),uint256,uint256,bytes)"
            }
            Self::AfterDonate => {
                "afterDonate(address,(address,address,uint24,int24,address),uint256,uint256,bytes)"
            }
            Self::UnlockCallback => "unlockCallback(bytes)",
        }
    }

    fn selector(self) -> [u8; 4] {
        selector4(self.signature())
    }

    /// Permission bit in the low 14 bits of the hook deployment address, if any.
    fn flag_mask(self) -> Option<u16> {
        match self {
            Self::BeforeInitialize => Some(BEFORE_INITIALIZE_FLAG),
            Self::AfterInitialize => Some(AFTER_INITIALIZE_FLAG),
            Self::BeforeAddLiquidity => Some(BEFORE_ADD_LIQUIDITY_FLAG),
            Self::AfterAddLiquidity => Some(AFTER_ADD_LIQUIDITY_FLAG),
            Self::BeforeRemoveLiquidity => Some(BEFORE_REMOVE_LIQUIDITY_FLAG),
            Self::AfterRemoveLiquidity => Some(AFTER_REMOVE_LIQUIDITY_FLAG),
            Self::BeforeSwap => Some(BEFORE_SWAP_FLAG),
            Self::AfterSwap => Some(AFTER_SWAP_FLAG),
            Self::BeforeDonate => Some(BEFORE_DONATE_FLAG),
            Self::AfterDonate => Some(AFTER_DONATE_FLAG),
            Self::UnlockCallback => None,
        }
    }

    /// `true` when PoolManager expects a left-aligned bytes4 magic selector return.
    fn expects_magic_return(self) -> bool {
        self != Self::UnlockCallback
    }
}

struct FlagSpec {
    mask: u16,
    name: &'static str,
    callback: Option<HookCallback>,
    parent_delta: Option<(u16, &'static str)>,
}

const FLAG_SPECS: &[FlagSpec] = &[
    FlagSpec {
        mask: BEFORE_INITIALIZE_FLAG,
        name: "beforeInitialize",
        callback: Some(HookCallback::BeforeInitialize),
        parent_delta: None,
    },
    FlagSpec {
        mask: AFTER_INITIALIZE_FLAG,
        name: "afterInitialize",
        callback: Some(HookCallback::AfterInitialize),
        parent_delta: None,
    },
    FlagSpec {
        mask: BEFORE_ADD_LIQUIDITY_FLAG,
        name: "beforeAddLiquidity",
        callback: Some(HookCallback::BeforeAddLiquidity),
        parent_delta: None,
    },
    FlagSpec {
        mask: AFTER_ADD_LIQUIDITY_FLAG,
        name: "afterAddLiquidity",
        callback: Some(HookCallback::AfterAddLiquidity),
        parent_delta: None,
    },
    FlagSpec {
        mask: BEFORE_REMOVE_LIQUIDITY_FLAG,
        name: "beforeRemoveLiquidity",
        callback: Some(HookCallback::BeforeRemoveLiquidity),
        parent_delta: None,
    },
    FlagSpec {
        mask: AFTER_REMOVE_LIQUIDITY_FLAG,
        name: "afterRemoveLiquidity",
        callback: Some(HookCallback::AfterRemoveLiquidity),
        parent_delta: None,
    },
    FlagSpec {
        mask: BEFORE_SWAP_FLAG,
        name: "beforeSwap",
        callback: Some(HookCallback::BeforeSwap),
        parent_delta: None,
    },
    FlagSpec {
        mask: AFTER_SWAP_FLAG,
        name: "afterSwap",
        callback: Some(HookCallback::AfterSwap),
        parent_delta: None,
    },
    FlagSpec {
        mask: BEFORE_DONATE_FLAG,
        name: "beforeDonate",
        callback: Some(HookCallback::BeforeDonate),
        parent_delta: None,
    },
    FlagSpec {
        mask: AFTER_DONATE_FLAG,
        name: "afterDonate",
        callback: Some(HookCallback::AfterDonate),
        parent_delta: None,
    },
    FlagSpec {
        mask: BEFORE_SWAP_RETURNS_DELTA_FLAG,
        name: "beforeSwapReturnDelta",
        callback: None,
        parent_delta: Some((BEFORE_SWAP_FLAG, "beforeSwap")),
    },
    FlagSpec {
        mask: AFTER_SWAP_RETURNS_DELTA_FLAG,
        name: "afterSwapReturnDelta",
        callback: None,
        parent_delta: Some((AFTER_SWAP_FLAG, "afterSwap")),
    },
    FlagSpec {
        mask: AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG,
        name: "afterAddLiquidityReturnDelta",
        callback: None,
        parent_delta: Some((AFTER_ADD_LIQUIDITY_FLAG, "afterAddLiquidity")),
    },
    FlagSpec {
        mask: AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG,
        name: "afterRemoveLiquidityReturnDelta",
        callback: None,
        parent_delta: Some((AFTER_REMOVE_LIQUIDITY_FLAG, "afterRemoveLiquidity")),
    },
];

/// PoolManager settlement entrypoints that custom-accounting hooks are expected to use.
const SETTLEMENT_SIGNATURES: &[(&str, &str)] = &[
    ("take(address,address,uint256)", "take"),
    ("take(address,uint256)", "take"),
    ("settle()", "settle"),
    ("settleFor(address)", "settleFor"),
    ("sync(address)", "sync"),
    ("mint(address,int24,int24,uint256,bytes)", "mint"),
    ("mint(address,uint160,int24,int24,uint256,bytes)", "mint"),
    ("burn(address,int24,int24,uint256,bytes)", "burn"),
    ("burn(address,uint160,int24,int24,uint256,bytes)", "burn"),
];

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    code: String,
    severity: String,
    callback: Option<String>,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HookReport {
    permission_bits: String,
    declared_flags: Vec<String>,
    implemented_callbacks: Vec<String>,
    unprotected_callbacks: Vec<String>,
    delta_flags: Vec<String>,
    settlement_calls: Vec<String>,
    findings: Vec<Finding>,
    risk_score: u32,
}

fn finding(
    code: &str,
    severity: &str,
    callback: Option<HookCallback>,
    detail: impl Into<String>,
) -> Finding {
    Finding {
        code: code.to_string(),
        severity: severity.to_string(),
        callback: callback.map(|c| c.name().to_string()),
        detail: detail.into(),
    }
}

fn severity_weight(severity: &str) -> u32 {
    match severity {
        "critical" => 40,
        "high" => 20,
        "medium" => 10,
        "low" => 5,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

/// Analyze a runtime hook contract against the hook address permission bits.
fn analyze_hook(address: [u8; 20], bytecode: &[u8]) -> HookReport {
    let low_bits = (((address[18] as u16) << 8) | address[19] as u16) & PERMISSION_MASK;
    let declared_flags: Vec<String> = FLAG_SPECS
        .iter()
        .filter(|f| low_bits & f.mask != 0)
        .map(|f| f.name.to_string())
        .collect();
    let delta_flags: Vec<String> = FLAG_SPECS
        .iter()
        .filter(|f| f.parent_delta.is_some() && low_bits & f.mask != 0)
        .map(|f| f.name.to_string())
        .collect();

    let (exec_slice, _metadata) = strip_metadata(bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let mut findings: Vec<Finding> = Vec::new();
    let entries = discover_callback_entries(&insns, &cfg);

    // Determine which hooks are really implemented (selector dispatch exists and body
    // is not an unconditional revert).
    let mut implemented: BTreeSet<HookCallback> = BTreeSet::new();
    let mut reverting: BTreeSet<HookCallback> = BTreeSet::new();
    for (&cb, &entry_pc) in &entries {
        if is_unconditional_revert(&insns, &cfg, entry_pc) {
            reverting.insert(cb);
        } else {
            implemented.insert(cb);
        }
    }

    let implemented_names: Vec<String> = implemented.iter().map(|c| c.name().to_string()).collect();

    // Contract-wide known settlement calls are useful context for delta hooks.
    let settlement_map = settlement_selector_map();
    let contract_settlement = collect_settlement_calls(&insns, &settlement_map);

    // 1. Cross-check declared permission bits vs implemented callback selectors.
    for spec in FLAG_SPECS {
        let bit_set = low_bits & spec.mask != 0;
        match spec.callback {
            Some(cb) => {
                if bit_set && !implemented.contains(&cb) {
                    let detail = if reverting.contains(&cb) {
                        format!(
                            "declared permission bit {} (0x{:04x}) but callback {} unconditionally reverts",
                            spec.name,
                            spec.mask,
                            cb.name()
                        )
                    } else {
                        format!(
                            "declared permission bit {} (0x{:04x}) but callback selector 0x{} is missing",
                            spec.name,
                            spec.mask,
                            hex_of(&cb.selector())
                        )
                    };
                    findings.push(finding("HookFlagMismatch", "high", Some(cb), detail));
                } else if !bit_set && implemented.contains(&cb) {
                    findings.push(finding(
                        "HookFlagMismatch",
                        "high",
                        Some(cb),
                        format!(
                            "callback {} is implemented but permission bit {} (0x{:04x}) is unset in hook address",
                            cb.name(),
                            spec.name,
                            spec.mask
                        ),
                    ));
                }
            }
            None => {
                if bit_set
                    && let Some((parent_mask, parent_name)) = spec.parent_delta
                    && low_bits & parent_mask == 0
                {
                    findings.push(finding(
                        "HookFlagMismatch",
                        "high",
                        None,
                        format!(
                            "delta flag {} (0x{:04x}) is set without parent hook flag {} (0x{:04x})",
                            spec.name, spec.mask, parent_name, parent_mask
                        ),
                    ));
                }
            }
        }
    }

    // 2. Per-callback auth guard, magic return, external call, fee, and delta checks.
    let mut unprotected: BTreeSet<String> = BTreeSet::new();
    let mut saw_delta_flag = false;

    for cb in &implemented {
        let Some(&entry_pc) = entries.get(cb) else {
            continue;
        };
        let reachable = reachable_blocks(&cfg, entry_pc, 512);
        let guard = analyze_guard(&cfg, &insns, &reachable);
        match guard {
            GuardStatus::Valid => {}
            GuardStatus::Missing => {
                unprotected.insert(cb.name().to_string());
                findings.push(finding(
                    "UnprotectedHookCallback",
                    "critical",
                    Some(*cb),
                    format!(
                        "callback {} does not guard against CALLER != poolManager",
                        cb.name()
                    ),
                ));
            }
            GuardStatus::Inverted => {
                unprotected.insert(cb.name().to_string());
                findings.push(finding(
                    "InvertedPoolManagerGuard",
                    "critical",
                    Some(*cb),
                    format!(
                        "callback {} has an inverted CALLER == poolManager branch polarity",
                        cb.name()
                    ),
                ));
            }
            GuardStatus::Origin => {
                unprotected.insert(cb.name().to_string());
                findings.push(finding(
                    "OriginPoolManagerSpoof",
                    "critical",
                    Some(*cb),
                    format!(
                        "callback {} authorizes with ORIGIN instead of CALLER",
                        cb.name()
                    ),
                ));
            }
        }

        if cb.expects_magic_return() {
            let expected = cb.selector();
            let summary = check_magic_return(&cfg, &insns, &reachable, expected);
            if summary.valid == 0 || summary.invalid > 0 || summary.unknown > 0 {
                findings.push(finding(
                    "MagicSelectorMismatch",
                    "high",
                    Some(*cb),
                    format!(
                        "callback {} does not return left-aligned bytes4 0x{} (valid={}, invalid={}, unknown={})",
                        cb.name(),
                        hex_of(&expected),
                        summary.valid,
                        summary.invalid,
                        summary.unknown
                    ),
                ));
            }
        }

        let callback_settlement =
            collect_settlement_calls_in_blocks(&insns, &cfg, &reachable, &settlement_map);
        let has_external_call = has_external_call(&insns, &cfg, &reachable);

        // Arbitrary external calls inside a hook callback are reentrancy-sensitive unless
        // they are clearly a guarded PoolManager settlement call.
        if has_external_call
            && (callback_settlement.is_empty() || !matches!(guard, GuardStatus::Valid))
        {
            findings.push(finding(
                "UnsafeHookExternalCall",
                "high",
                Some(*cb),
                format!(
                    "callback {} performs an external CALL/DELEGATECALL/STATICCALL without a recognized PoolManager settlement pattern",
                    cb.name()
                ),
            ));
        }

        // Dynamic fee override bounds check.
        let fee_check = check_dynamic_fee(&insns, &cfg, &reachable);
        if let Some(detail) = fee_check.finding_detail() {
            findings.push(finding(
                "UnboundedDynamicFeeOverride",
                "high",
                Some(*cb),
                detail,
            ));
        }

        // Delta flag accounting checks.
        if let Some(spec) = FLAG_SPECS
            .iter()
            .find(|s| s.parent_delta.is_some() && s.mask != 0 && is_delta_callback(*cb, s))
            && low_bits & spec.mask != 0
        {
            saw_delta_flag = true;
            if has_external_call && callback_settlement.is_empty() && contract_settlement.is_empty()
            {
                findings.push(finding(
                    "UnsafeDeltaAccounting",
                    "high",
                    Some(*cb),
                    format!(
                        "callback {} returns a custom delta and makes external calls without take/settle/mint/burn accounting",
                        cb.name()
                    ),
                ));
            }
        }
    }

    // Global delta-settlement presence check (only when a delta flag is actually declared).
    for spec in FLAG_SPECS {
        if spec.parent_delta.is_some() && low_bits & spec.mask != 0 {
            saw_delta_flag = true;
        }
    }
    if saw_delta_flag && contract_settlement.is_empty() {
        findings.push(finding(
            "MissingDeltaSettlement",
            "medium",
            None,
            "return-delta permission flag is set but no PoolManager take/settle/mint/burn call selector was found",
        ));
    }

    findings.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| a.callback.cmp(&b.callback))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    findings.dedup();

    let risk_score = findings
        .iter()
        .map(|f| severity_weight(&f.severity))
        .sum::<u32>()
        .min(100);

    HookReport {
        permission_bits: format!("0x{low_bits:04x}"),
        declared_flags,
        implemented_callbacks: implemented_names,
        unprotected_callbacks: unprotected.into_iter().collect(),
        delta_flags,
        settlement_calls: contract_settlement.into_iter().collect(),
        findings,
        risk_score,
    }
}

fn is_delta_callback(cb: HookCallback, spec: &FlagSpec) -> bool {
    matches!(
        (cb, spec.parent_delta),
        (
            HookCallback::BeforeSwap,
            Some((BEFORE_SWAP_FLAG, "beforeSwap"))
        ) | (
            HookCallback::AfterSwap,
            Some((AFTER_SWAP_FLAG, "afterSwap"))
        ) | (
            HookCallback::AfterAddLiquidity,
            Some((AFTER_ADD_LIQUIDITY_FLAG, "afterAddLiquidity"))
        ) | (
            HookCallback::AfterRemoveLiquidity,
            Some((AFTER_REMOVE_LIQUIDITY_FLAG, "afterRemoveLiquidity"))
        )
    )
}

fn hex_of(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

// ---------------------------------------------------------------------------
// Callback selector discovery
// ---------------------------------------------------------------------------

fn callback_for_selector(sel: [u8; 4]) -> Option<HookCallback> {
    ALL_CALLBACKS
        .iter()
        .copied()
        .find(|cb| cb.selector() == sel)
}

/// Find callback selector -> body entry PC from PUSH3/PUSH4 selector comparisons.
fn discover_callback_entries(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<HookCallback, usize> {
    let mut entries = BTreeMap::new();
    for (idx, insn) in insns.iter().enumerate() {
        if !(0x60..=0x63).contains(&insn.opcode.byte) {
            continue;
        }
        let Some(sel) = insn.imm_as_selector4() else {
            continue;
        };
        let Some(cb) = callback_for_selector(sel) else {
            continue;
        };
        if entries.contains_key(&cb) {
            continue;
        }
        // Standard dispatcher shape: PUSH4 sel; ...; EQ; PUSH2 body; JUMPI.
        let mut target = None;
        for j in (idx + 1)..insns.len().min(idx + 9) {
            let b = insns[j].opcode.byte;
            if b == 0x57 || b == 0x56 {
                if j > idx && insns[j - 1].opcode.is_push() {
                    target = insns[j - 1].imm_as_u64().map(|v| v as usize);
                }
                break;
            }
            if b == 0x5b || b == 0xf3 || b == 0xfd || b == 0x00 {
                break;
            }
        }
        if let Some(t) = target
            && cfg.blocks.contains_key(&t)
        {
            entries.insert(cb, t);
        }
    }
    entries
}

fn reachable_blocks(cfg: &ControlFlowGraph, entry: usize, max_blocks: usize) -> Vec<usize> {
    cfg.reachable_from(entry, max_blocks).into_iter().collect()
}

/// True if all statically reachable paths from `entry` terminate in REVERT/INVALID
/// without returning, stopping, calling out, or writing state.
fn is_unconditional_revert(insns: &[Instruction], cfg: &ControlFlowGraph, entry: usize) -> bool {
    let reachable = cfg.reachable_from(entry, 128);
    if reachable.is_empty() {
        return false;
    }
    let mut saw_revert = false;
    let mut escaping = false;
    for pc in reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if blk.has_dynamic_jump {
            escaping = true;
        }
        for insn in &insns[blk.insn_start..blk.insn_end] {
            match insn.opcode.byte {
                0xfd | 0xfe => saw_revert = true,
                0xf3
                | 0x00
                | 0xf0
                | 0xf1
                | 0xf2
                | 0xf4
                | 0xf5
                | 0xfa
                | 0xff
                | 0x55
                | 0x5d
                | 0xa0..=0xa4 => escaping = true,
                _ => {}
            }
        }
    }
    saw_revert && !escaping
}

// ---------------------------------------------------------------------------
// PoolManager caller authorization guard analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const(u64),
    Word([u8; 32]),
    Caller,
    Origin,
    Address,
    SLoad(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardKind {
    Caller,
    Origin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardCondition {
    kind: GuardKind,
    inverted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardStatus {
    Valid,
    Missing,
    Inverted,
    Origin,
}

fn is_guard_target(expr: &Expr) -> bool {
    match expr {
        Expr::SLoad(_) => true,
        Expr::Const(v) => *v != 0,
        Expr::Word(w) => w.iter().any(|b| *b != 0),
        _ => false,
    }
}

fn classify_guard_condition(expr: &Expr) -> Option<GuardCondition> {
    let (inverted, inner) = match expr {
        Expr::IsZero(inner) => (true, inner.as_ref()),
        other => (false, other),
    };
    let Expr::Eq(a, b) = inner else {
        return None;
    };
    let kind = match (a.as_ref(), b.as_ref()) {
        (Expr::Caller, other) if is_guard_target(other) => GuardKind::Caller,
        (other, Expr::Caller) if is_guard_target(other) => GuardKind::Caller,
        (Expr::Origin, other) if is_guard_target(other) => GuardKind::Origin,
        (other, Expr::Origin) if is_guard_target(other) => GuardKind::Origin,
        _ => return None,
    };
    Some(GuardCondition { kind, inverted })
}

/// Bounded linear stack simulation over one basic block, returning stack expressions
/// consumed as `JUMPI` conditions.
fn simulate_block_jumpi_conditions(insns: &[Instruction]) -> Vec<Expr> {
    let mut stack: Vec<Expr> = Vec::with_capacity(32);
    let mut conditions = Vec::new();
    for insn in insns {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Expr::Const(0)),
            0x60..=0x7f => {
                if let Some(word) = insn.imm_as_word32() {
                    if let Some(v) = insn.imm_as_u64() {
                        stack.push(Expr::Const(v));
                    } else {
                        stack.push(Expr::Word(word));
                    }
                } else {
                    stack.push(Expr::Other);
                }
            }
            0x33 => stack.push(Expr::Caller),
            0x32 => stack.push(Expr::Origin),
            0x30 => stack.push(Expr::Address),
            0x54 => {
                let key = stack.pop().unwrap_or(Expr::Other);
                stack.push(Expr::SLoad(Box::new(key)));
            }
            0x14 => {
                let a = stack.pop().unwrap_or(Expr::Other);
                let b = stack.pop().unwrap_or(Expr::Other);
                stack.push(Expr::Eq(Box::new(a), Box::new(b)));
            }
            0x15 => {
                let a = stack.pop().unwrap_or(Expr::Other);
                stack.push(Expr::IsZero(Box::new(a)));
            }
            0x50 => {
                stack.pop();
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Expr::Other);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x57 => {
                // JUMPI pops destination (top) then condition.
                let _dest = stack.pop();
                let cond = stack.pop().unwrap_or(Expr::Other);
                conditions.push(cond);
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs.min(stack.len()) {
                    stack.pop();
                }
                for _ in 0..outputs {
                    stack.push(Expr::Other);
                }
            }
        }
    }
    conditions
}

fn is_revert_sink(insns: &[Instruction], cfg: &ControlFlowGraph, pc: usize, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    for insn in &insns[blk.insn_start..blk.insn_end] {
        match insn.opcode.byte {
            0xfd | 0xfe => return true,
            0xf3
            | 0x00
            | 0xf0
            | 0xf1
            | 0xf2
            | 0xf4
            | 0xf5
            | 0xfa
            | 0xff
            | 0x55
            | 0x5d
            | 0xa0..=0xa4 => return false,
            _ => {}
        }
    }
    if blk.ends_with_revert {
        return true;
    }
    if blk.ends_with_return || blk.ends_with_stop || blk.has_dynamic_jump {
        return false;
    }
    if blk.edges.len() == 1 {
        return is_revert_sink(insns, cfg, blk.edges[0].target_pc, depth + 1);
    }
    false
}

fn analyze_guard(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    reachable: &[usize],
) -> GuardStatus {
    let mut valid_caller = false;
    let mut inverted_caller = false;
    let mut origin_guard = false;

    for &pc in reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if !insns[blk.insn_start..blk.insn_end]
            .iter()
            .any(|i| i.opcode.byte == 0x57)
        {
            continue;
        }
        let conditions = simulate_block_jumpi_conditions(&insns[blk.insn_start..blk.insn_end]);
        let Some(cond_expr) = conditions.last() else {
            continue;
        };
        let Some(gc) = classify_guard_condition(cond_expr) else {
            continue;
        };
        let true_target = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| e.target_pc);
        let false_target = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| e.target_pc);

        let true_reverts = true_target
            .map(|t| is_revert_sink(insns, cfg, t, 0))
            .unwrap_or(false);
        let false_reverts = false_target
            .map(|t| is_revert_sink(insns, cfg, t, 0))
            .unwrap_or(false);
        if true_reverts == false_reverts {
            continue;
        }
        let pass_on_true = !true_reverts;
        let requires_equal = if gc.inverted {
            !pass_on_true
        } else {
            pass_on_true
        };
        match gc.kind {
            GuardKind::Caller => {
                if requires_equal {
                    valid_caller = true;
                } else {
                    inverted_caller = true;
                }
            }
            GuardKind::Origin => {
                origin_guard = true;
            }
        }
    }

    if valid_caller {
        GuardStatus::Valid
    } else if inverted_caller {
        GuardStatus::Inverted
    } else if origin_guard {
        GuardStatus::Origin
    } else {
        GuardStatus::Missing
    }
}

// ---------------------------------------------------------------------------
// Magic return selector analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Word([u8; 32]),
    Sym,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ReturnSummary {
    valid: usize,
    invalid: usize,
    unknown: usize,
}

fn word_to_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|b| *b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(buf))
}

fn shl_word(word: &[u8; 32], shift: usize) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src >= 32 {
            break;
        }
        let hi = (word[src] as u16) << bit_shift;
        let carry = if bit_shift != 0 && src + 1 < 32 {
            (word[src + 1] as u16) >> (8 - bit_shift)
        } else {
            0
        };
        *slot = (hi | carry) as u8;
    }
    out
}

fn shr_word(word: &[u8; 32], shift: usize) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    for (i, slot) in out.iter_mut().enumerate() {
        if i < byte_shift {
            continue;
        }
        let src = i - byte_shift;
        let lo = (word[src] as u16) >> bit_shift;
        let carry = if bit_shift != 0 && src > 0 {
            (word[src - 1] as u16) << (8 - bit_shift)
        } else {
            0
        };
        *slot = (lo | carry) as u8;
    }
    out
}

fn word_and(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn simulate_block_returns(insns: &[Instruction], expected: [u8; 4]) -> ReturnSummary {
    let mut summary = ReturnSummary::default();
    let mut stack: Vec<Val> = Vec::with_capacity(32);
    let mut memory: BTreeMap<usize, u8> = BTreeMap::new();

    for insn in insns {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Val::Word([0u8; 32])),
            0x60..=0x7f => match insn.imm_as_word32() {
                Some(word) => stack.push(Val::Word(word)),
                None => stack.push(Val::Sym),
            },
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Val::Sym);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                stack.pop();
            }
            0x1b => {
                // SHL: pop shift, then value.
                let shift = stack.pop().unwrap_or(Val::Sym);
                let value = stack.pop().unwrap_or(Val::Sym);
                let result = match (shift, value) {
                    (Val::Word(s), Val::Word(v)) => match word_to_u64(&s) {
                        Some(n) if n < 256 => Val::Word(shl_word(&v, n as usize)),
                        _ => Val::Sym,
                    },
                    _ => Val::Sym,
                };
                stack.push(result);
            }
            0x1c => {
                // SHR: pop shift, then value.
                let shift = stack.pop().unwrap_or(Val::Sym);
                let value = stack.pop().unwrap_or(Val::Sym);
                let result = match (shift, value) {
                    (Val::Word(s), Val::Word(v)) => match word_to_u64(&s) {
                        Some(n) if n < 256 => Val::Word(shr_word(&v, n as usize)),
                        _ => Val::Sym,
                    },
                    _ => Val::Sym,
                };
                stack.push(result);
            }
            0x16 | 0x17 => {
                let a = stack.pop().unwrap_or(Val::Sym);
                let b_val = stack.pop().unwrap_or(Val::Sym);
                let result = match (a, b_val) {
                    (Val::Word(x), Val::Word(y)) => {
                        if b == 0x16 {
                            Val::Word(word_and(&x, &y))
                        } else {
                            Val::Word(word_or(&x, &y))
                        }
                    }
                    _ => Val::Sym,
                };
                stack.push(result);
            }
            0x52 => {
                // MSTORE: pop offset, then value.
                let offset = stack.pop().unwrap_or(Val::Sym);
                let value = stack.pop().unwrap_or(Val::Sym);
                if let (Val::Word(o), Val::Word(v)) = (offset, value)
                    && let Some(off) = word_to_u64(&o)
                    && off <= 1 << 20
                {
                    for (j, byte) in v.iter().enumerate() {
                        memory.insert(off as usize + j, *byte);
                    }
                }
            }
            0x53 => {
                // MSTORE8: pop offset, then value.
                let offset = stack.pop().unwrap_or(Val::Sym);
                let value = stack.pop().unwrap_or(Val::Sym);
                if let (Val::Word(o), Val::Word(v)) = (offset, value)
                    && let Some(off) = word_to_u64(&o)
                    && off <= 1 << 20
                {
                    memory.insert(off as usize, v[31]);
                }
            }
            0xf3 => {
                let offset = stack.pop().unwrap_or(Val::Sym);
                let size = stack.pop().unwrap_or(Val::Sym);
                if let (Val::Word(o), Val::Word(s)) = (offset, size) {
                    if let (Some(off), Some(sz)) = (word_to_u64(&o), word_to_u64(&s)) {
                        if off <= 1 << 20 && sz <= 1 << 20 {
                            if sz < 4 {
                                summary.invalid += 1;
                            } else {
                                let mut first = [0u8; 4];
                                let mut known = true;
                                for (j, slot) in first.iter_mut().enumerate() {
                                    if let Some(byte) = memory.get(&(off as usize + j)) {
                                        *slot = *byte;
                                    } else {
                                        known = false;
                                        break;
                                    }
                                }
                                if !known {
                                    summary.unknown += 1;
                                } else if first == expected {
                                    summary.valid += 1;
                                } else {
                                    summary.invalid += 1;
                                }
                            }
                        } else {
                            summary.unknown += 1;
                        }
                    } else {
                        summary.unknown += 1;
                    }
                } else {
                    summary.unknown += 1;
                }
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs.min(stack.len()) {
                    stack.pop();
                }
                for _ in 0..outputs {
                    stack.push(Val::Sym);
                }
            }
        }
    }
    summary
}

fn check_magic_return(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    reachable: &[usize],
    expected: [u8; 4],
) -> ReturnSummary {
    let mut total = ReturnSummary::default();
    for &pc in reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let block_insns = &insns[blk.insn_start..blk.insn_end];
        if !block_insns.iter().any(|i| i.opcode.byte == 0xf3) {
            continue;
        }
        let summary = simulate_block_returns(block_insns, expected);
        total.valid += summary.valid;
        total.invalid += summary.invalid;
        total.unknown += summary.unknown;
    }
    total
}

// ---------------------------------------------------------------------------
// External call, settlement, and dynamic fee checks
// ---------------------------------------------------------------------------

fn block_slices<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    reachable: &[usize],
) -> Vec<&'a [Instruction]> {
    let mut out = Vec::new();
    for &pc in reachable {
        if let Some(blk) = cfg.blocks.get(&pc) {
            out.push(&insns[blk.insn_start..blk.insn_end]);
        }
    }
    out
}

fn has_external_call(insns: &[Instruction], cfg: &ControlFlowGraph, reachable: &[usize]) -> bool {
    for block in block_slices(insns, cfg, reachable) {
        for insn in block {
            if matches!(insn.opcode.byte, 0xf1 | 0xf2 | 0xf4 | 0xfa) {
                return true;
            }
        }
    }
    false
}

fn settlement_selector_map() -> BTreeMap<[u8; 4], String> {
    let mut map = BTreeMap::new();
    for (sig, label) in SETTLEMENT_SIGNATURES {
        map.insert(selector4(sig), (*label).to_string());
    }
    map
}

fn collect_settlement_calls(
    insns: &[Instruction],
    settlement_map: &BTreeMap<[u8; 4], String>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for insn in insns {
        if (0x60..=0x63).contains(&insn.opcode.byte)
            && let Some(sel) = insn.imm_as_selector4()
            && let Some(name) = settlement_map.get(&sel)
        {
            names.insert(name.clone());
        }
    }
    names
}

fn collect_settlement_calls_in_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &[usize],
    settlement_map: &BTreeMap<[u8; 4], String>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for block in block_slices(insns, cfg, reachable) {
        for insn in block {
            if (0x60..=0x63).contains(&insn.opcode.byte)
                && let Some(sel) = insn.imm_as_selector4()
                && let Some(name) = settlement_map.get(&sel)
            {
                names.insert(name.clone());
            }
        }
    }
    names
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FeeCheckResult {
    override_without_cap: bool,
    over_max_fee: bool,
    constant: Option<u64>,
}

impl FeeCheckResult {
    fn finding_detail(&self) -> Option<String> {
        if self.override_without_cap && self.over_max_fee {
            Some(format!(
                "hook uses OVERRIDE_FEE_FLAG (0x{OVERRIDE_FEE_FLAG:x}) without a 1_000_000 fee cap check and contains fee constant 0x{:x} above MAX_LP_FEE",
                self.constant.unwrap_or(0)
            ))
        } else if self.override_without_cap {
            Some(format!(
                "hook uses OVERRIDE_FEE_FLAG (0x{OVERRIDE_FEE_FLAG:x}) without a <=1_000_000 fee cap check"
            ))
        } else if self.over_max_fee {
            Some(format!(
                "hook uses fee constant 0x{:x} above MAX_LP_FEE (1_000_000) without a cap check",
                self.constant.unwrap_or(0)
            ))
        } else {
            None
        }
    }
}

fn check_dynamic_fee(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &[usize],
) -> FeeCheckResult {
    let mut known_selectors: BTreeSet<[u8; 4]> =
        ALL_CALLBACKS.iter().map(|c| c.selector()).collect();
    for (sig, _) in SETTLEMENT_SIGNATURES {
        known_selectors.insert(selector4(sig));
    }

    let mut override_present = false;
    let mut over_max = false;
    let mut cap_check = false;
    let mut over_max_constant = None;

    for block in block_slices(insns, cfg, reachable) {
        let mut block_has_max_constant = false;
        let mut block_has_comparison = false;
        for insn in block {
            let b = insn.opcode.byte;
            if matches!(b, 0x10..=0x14) {
                block_has_comparison = true;
            }
            // Fee constants are small enough to be encoded by PUSH1..PUSH3 in
            // production bytecode. Ignoring wider pushes avoids mistaking arbitrary
            // selectors or addresses for fee values.
            if !(0x60..=0x62).contains(&b) {
                continue;
            }
            if let Some(sel) = insn.imm_as_selector4()
                && known_selectors.contains(&sel)
            {
                continue;
            }
            let Some(value) = insn.imm_as_u64() else {
                continue;
            };
            if value == MAX_LP_FEE {
                block_has_max_constant = true;
                continue;
            }
            if value == 0 || value > LP_FEE_24BIT_MAX {
                continue;
            }
            if value & OVERRIDE_FEE_FLAG == OVERRIDE_FEE_FLAG {
                override_present = true;
            }
            if value > MAX_LP_FEE && value != OVERRIDE_FEE_FLAG {
                over_max = true;
                if over_max_constant.is_none() {
                    over_max_constant = Some(value);
                }
            }
        }
        if block_has_max_constant && block_has_comparison {
            cap_check = true;
        }
    }

    let override_without_cap = override_present && !cap_check;
    let constant = over_max_constant.or(if override_present {
        Some(OVERRIDE_FEE_FLAG)
    } else {
        None
    });
    FeeCheckResult {
        override_without_cap,
        over_max_fee: over_max,
        constant,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler and fixtures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn raw(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn op(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn push1(&mut self, v: u8) {
        self.raw(0x60);
        self.raw(v);
    }

    fn push2_label(&mut self, label: &str) {
        self.raw(0x61);
        let pos = self.bytes.len();
        self.fixups.push((pos, label.to_string()));
        self.bytes.extend_from_slice(&[0, 0]);
    }

    fn push3(&mut self, v: u32) {
        assert!(v <= 0x00ff_ffff);
        self.raw(0x62);
        self.bytes
            .extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.raw(0x63);
        self.bytes.extend_from_slice(&sel);
    }

    fn push20(&mut self, addr: &[u8; 20]) {
        self.raw(0x73);
        self.bytes.extend_from_slice(addr);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.bytes.len());
        self.raw(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let addr = self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing asm label {label}"));
            assert!(*addr <= 0xffff, "label address does not fit PUSH2");
            self.bytes[pos] = (*addr >> 8) as u8;
            self.bytes[pos + 1] = (*addr & 0xff) as u8;
        }
        self.bytes
    }
}

fn hook_address(bits: u16) -> [u8; 20] {
    let mut addr = [0u8; 20];
    addr[18] = (bits >> 8) as u8;
    addr[19] = (bits & 0xff) as u8;
    addr
}

fn pool_manager() -> [u8; 20] {
    let mut addr = [0u8; 20];
    addr[19] = 0xaa;
    addr[18] = 0xbb;
    addr
}

fn start_dispatcher(callbacks: &[HookCallback]) -> Asm {
    let mut a = Asm::new();
    // Extract calldata[0..4] selector.
    a.push1(0x00);
    a.raw(0x35); // CALLDATALOAD
    a.push1(0xe0);
    a.raw(0x1c); // SHR
    for cb in callbacks {
        a.raw(0x80); // DUP1
        a.push4(cb.selector());
        a.raw(0x14); // EQ
        a.push2_label(&format!("body_{}", cb.name()));
        a.raw(0x57); // JUMPI
    }
    // Fallback: PUSH0 DUP1 REVERT
    a.op(&[0x5f, 0x80, 0xfd]);
    a
}

fn emit_guard_positive(a: &mut Asm, label_prefix: &str) {
    let pm = pool_manager();
    let ok = format!("{label_prefix}_ok");
    // CALLER PUSH20(pm) EQ PUSH2(ok) JUMPI; PUSH0 DUP1 REVERT; ok: JUMPDEST
    a.raw(0x33); // CALLER
    a.push20(&pm);
    a.raw(0x14); // EQ
    a.push2_label(&ok);
    a.raw(0x57); // JUMPI
    a.op(&[0x5f, 0x80, 0xfd]); // revert fallthrough
    a.label(&ok);
}

fn emit_guard_iszero_to_revert(a: &mut Asm, label_prefix: &str) {
    let pm = pool_manager();
    let revert = format!("{label_prefix}_revert");
    // CALLER PUSH20(pm) EQ ISZERO PUSH2(revert) JUMPI; <body>; revert: JUMPDEST PUSH0 DUP1 REVERT
    a.raw(0x33);
    a.push20(&pm);
    a.raw(0x14); // EQ
    a.raw(0x15); // ISZERO
    a.push2_label(&revert);
    a.raw(0x57);
    // Body continues after JUMPI; revert sink is appended by caller via label.
    // Caller must define `{label_prefix}_revert` at end with emit_revert_sink.
}

fn emit_revert_sink(a: &mut Asm, label: &str) {
    a.label(label);
    a.op(&[0x5f, 0x80, 0xfd]);
}

fn emit_guard_storage(a: &mut Asm, label_prefix: &str) {
    let ok = format!("{label_prefix}_ok");
    // CALLER PUSH0 SLOAD EQ PUSH2(ok) JUMPI; PUSH0 DUP1 REVERT; ok: JUMPDEST
    a.raw(0x33);
    a.raw(0x5f); // PUSH0 slot
    a.raw(0x54); // SLOAD
    a.raw(0x14); // EQ
    a.push2_label(&ok);
    a.raw(0x57);
    a.op(&[0x5f, 0x80, 0xfd]);
    a.label(&ok);
}

fn emit_guard_inverted(a: &mut Asm, label_prefix: &str) {
    let pm = pool_manager();
    let ok = format!("{label_prefix}_ok");
    // CALLER PUSH20(pm) EQ ISZERO PUSH2(ok) JUMPI; revert; ok: JUMPDEST
    a.raw(0x33);
    a.push20(&pm);
    a.raw(0x14);
    a.raw(0x15); // ISZERO
    a.push2_label(&ok);
    a.raw(0x57);
    a.op(&[0x5f, 0x80, 0xfd]);
    a.label(&ok);
}

fn emit_guard_origin(a: &mut Asm, label_prefix: &str) {
    let pm = pool_manager();
    let ok = format!("{label_prefix}_ok");
    // ORIGIN PUSH20(pm) EQ PUSH2(ok) JUMPI; revert; ok: JUMPDEST
    a.raw(0x32); // ORIGIN
    a.push20(&pm);
    a.raw(0x14);
    a.push2_label(&ok);
    a.raw(0x57);
    a.op(&[0x5f, 0x80, 0xfd]);
    a.label(&ok);
}

fn emit_magic_store(a: &mut Asm, sel: [u8; 4], offset: u8) {
    // Store `bytes4 sel << 224` at `offset` memory word.
    a.push4(sel);
    a.push1(0xe0);
    a.raw(0x1b); // SHL
    a.push1(offset);
    a.raw(0x52); // MSTORE
}

fn emit_magic_return(a: &mut Asm, sel: [u8; 4]) {
    emit_magic_store(a, sel, 0);
    a.push1(0x20);
    a.raw(0x5f);
    a.raw(0xf3); // RETURN
}

fn emit_u24_word_store(a: &mut Asm, value: u32, offset: u8) {
    a.push3(value);
    a.push1(offset);
    a.raw(0x52);
}

fn emit_return_range(a: &mut Asm, offset: u8, size: u8) {
    a.push1(size);
    a.push1(offset);
    a.raw(0xf3);
}

fn emit_call_settlement(a: &mut Asm, sig: &str) {
    // Minimal CALL sequence carrying the settlement selector constant. The analyzer's
    // external-call and settlement detectors operate directly on the opcode stream.
    a.push4(selector4(sig));
    a.raw(0x5f); // retSize
    a.raw(0x5f); // retOffset
    a.raw(0x5f); // argSize
    a.raw(0x5f); // argOffset
    a.raw(0x5f); // value
    a.raw(0x30); // ADDRESS as target placeholder
    a.raw(0x5a); // GAS
    a.raw(0xf1); // CALL
    a.raw(0x50); // POP
}

fn emit_plain_call(a: &mut Asm) {
    a.raw(0x5f);
    a.raw(0x5f);
    a.raw(0x5f);
    a.raw(0x5f);
    a.raw(0x5f);
    a.raw(0x30);
    a.raw(0x5a);
    a.raw(0xf1);
    a.raw(0x50);
}

fn single_callback_bytecode(cb: HookCallback, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut a = start_dispatcher(&[cb]);
    a.label(&format!("body_{}", cb.name()));
    body(&mut a);
    a.finish()
}

fn guarded_magic_callback(cb: HookCallback) -> Vec<u8> {
    let sel = cb.selector();
    single_callback_bytecode(cb, |a| {
        emit_guard_positive(a, "guard");
        emit_magic_return(a, sel);
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn selector_keccak_verifies_all_uniswap_v4_callbacks() {
    // Fundamental Keccak-256 sanity checks (proves it is not NIST SHA3-256).
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        selector4("transfer(address,uint256)"),
        [0xa9, 0x05, 0x9c, 0xbb]
    );
    assert_eq!(selector4("unlockCallback(bytes)"), [0x91, 0xdd, 0x73, 0x46]);

    let mut seen = BTreeSet::new();
    for cb in ALL_CALLBACKS {
        let sel = cb.selector();
        assert_eq!(sel, selector4(cb.signature()));
        assert!(seen.insert(sel), "duplicate selector for {}", cb.name());
        assert_ne!(sel, [0, 0, 0, 0], "zero selector for {}", cb.name());
    }
    assert_eq!(
        HookCallback::UnlockCallback.selector(),
        [0x91, 0xdd, 0x73, 0x46]
    );
}

#[test]
fn permission_flag_masks_match_uniswap_v4_layout() {
    assert_eq!(BEFORE_INITIALIZE_FLAG, 0x2000);
    assert_eq!(AFTER_INITIALIZE_FLAG, 0x1000);
    assert_eq!(BEFORE_ADD_LIQUIDITY_FLAG, 0x0800);
    assert_eq!(AFTER_ADD_LIQUIDITY_FLAG, 0x0400);
    assert_eq!(BEFORE_REMOVE_LIQUIDITY_FLAG, 0x0200);
    assert_eq!(AFTER_REMOVE_LIQUIDITY_FLAG, 0x0100);
    assert_eq!(BEFORE_SWAP_FLAG, 0x0080);
    assert_eq!(AFTER_SWAP_FLAG, 0x0040);
    assert_eq!(BEFORE_DONATE_FLAG, 0x0020);
    assert_eq!(AFTER_DONATE_FLAG, 0x0010);
    assert_eq!(BEFORE_SWAP_RETURNS_DELTA_FLAG, 0x0008);
    assert_eq!(AFTER_SWAP_RETURNS_DELTA_FLAG, 0x0004);
    assert_eq!(AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG, 0x0002);
    assert_eq!(AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG, 0x0001);
    let all = FLAG_SPECS.iter().fold(0u16, |acc, s| acc | s.mask);
    assert_eq!(all, PERMISSION_MASK);
    for cb in ALL_CALLBACKS {
        let spec = FLAG_SPECS.iter().find(|s| s.callback == Some(cb));
        assert_eq!(cb.flag_mask(), spec.map(|s| s.mask));
    }
}

#[test]
fn clean_before_swap_hook_has_no_findings() {
    let code = guarded_magic_callback(HookCallback::BeforeSwap);
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.declared_flags, vec!["beforeSwap"]);
    assert_eq!(report.implemented_callbacks, vec!["beforeSwap"]);
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.risk_score, 0);

    let json1 = serde_json::to_string(&report).unwrap();
    let json2 = serde_json::to_string(&report).unwrap();
    assert_eq!(json1, json2);
    let parsed: serde_json::Value = serde_json::from_str(&json1).unwrap();
    assert!(parsed.get("declared_flags").is_some());
    assert!(parsed.get("implemented_callbacks").is_some());
    assert!(parsed.get("unprotected_callbacks").is_some());
    assert!(parsed.get("findings").is_some());
    assert!(parsed.get("risk_score").is_some());
}

#[test]
fn clean_after_swap_and_guarded_unlock_callback() {
    let mut a = start_dispatcher(&[HookCallback::AfterSwap, HookCallback::UnlockCallback]);
    a.label("body_afterSwap");
    emit_guard_positive(&mut a, "after_swap");
    emit_magic_return(&mut a, HookCallback::AfterSwap.selector());

    a.label("body_unlockCallback");
    emit_guard_storage(&mut a, "unlock");
    a.raw(0x5f);
    a.raw(0x5f);
    a.raw(0xf3); // RETURN empty

    let report = analyze_hook(hook_address(AFTER_SWAP_FLAG), &a.finish());
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(
        report.implemented_callbacks,
        vec!["afterSwap", "unlockCallback"]
    );
}

#[test]
fn clean_solc_style_iszero_jump_to_revert_guard() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_iszero_to_revert(a, "solc_guard");
        emit_magic_return(a, sel);
        emit_revert_sink(a, "solc_guard_revert");
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flag_mismatch_missing_callback_for_declared_bit() {
    let code = guarded_magic_callback(HookCallback::BeforeSwap);
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG | AFTER_SWAP_FLAG), &code);
    assert_eq!(report.implemented_callbacks, vec!["beforeSwap"]);
    assert!(
        report.findings.iter().any(|f| f.code == "HookFlagMismatch"
            && f.callback.as_deref() == Some("afterSwap")
            && f.detail.contains("missing")),
        "{:?}",
        report.findings
    );
}

#[test]
fn flag_mismatch_implemented_callback_with_unset_bit() {
    let code = guarded_magic_callback(HookCallback::BeforeSwap);
    let report = analyze_hook(hook_address(0), &code);
    assert!(
        report.findings.iter().any(|f| f.code == "HookFlagMismatch"
            && f.callback.as_deref() == Some("beforeSwap")
            && f.detail.contains("unset")),
        "{:?}",
        report.findings
    );
}

#[test]
fn flag_mismatch_unconditionally_reverting_callback() {
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        a.op(&[0x5f, 0x80, 0xfd]);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.implemented_callbacks.is_empty());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "HookFlagMismatch" && f.detail.contains("unconditionally reverts")),
        "{:?}",
        report.findings
    );
}

#[test]
fn delta_flag_without_parent_flag_is_flagged() {
    let report = analyze_hook(hook_address(AFTER_SWAP_RETURNS_DELTA_FLAG), &[]);
    assert_eq!(report.declared_flags, vec!["afterSwapReturnDelta"]);
    assert_eq!(report.delta_flags, vec!["afterSwapReturnDelta"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "HookFlagMismatch" && f.detail.contains("without parent")),
        "{:?}",
        report.findings
    );
}

#[test]
fn clean_return_delta_hook_with_settlement_accounting() {
    let bits = BEFORE_SWAP_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG;
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "delta");
        emit_call_settlement(a, "take(address,address,uint256)");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x000080, 0x60); // placeholder delta/memory word at 0x60? offset 0x60
        emit_return_range(a, 0, 0x60);
    });
    let report = analyze_hook(hook_address(bits), &code);
    assert_eq!(
        report.declared_flags,
        vec!["beforeSwap", "beforeSwapReturnDelta"]
    );
    assert_eq!(report.settlement_calls, vec!["take"]);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "UnsafeDeltaAccounting" || f.code == "MissingDeltaSettlement"),
        "{:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "UnsafeHookExternalCall"),
        "{:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "MagicSelectorMismatch")
    );
}

#[test]
fn delta_hook_without_settlement_is_flagged() {
    let bits = BEFORE_SWAP_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG;
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "delta_missing");
        emit_magic_store(a, sel, 0);
        emit_return_range(a, 0, 0x20);
    });
    let report = analyze_hook(hook_address(bits), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingDeltaSettlement"),
        "{:?}",
        report.findings
    );
}

#[test]
fn delta_hook_with_arbitrary_external_call_is_flagged() {
    let bits = BEFORE_SWAP_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG;
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "delta_call");
        emit_plain_call(a);
        emit_magic_store(a, sel, 0);
        emit_return_range(a, 0, 0x20);
    });
    let report = analyze_hook(hook_address(bits), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnsafeDeltaAccounting"),
        "{:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnsafeHookExternalCall"),
        "{:?}",
        report.findings
    );
}

#[test]
fn unprotected_before_swap_callback_is_critical() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.unprotected_callbacks, vec!["beforeSwap"]);
    let f = report
        .findings
        .iter()
        .find(|f| f.code == "UnprotectedHookCallback")
        .expect("missing unprotected finding");
    assert_eq!(f.severity, "critical");
    assert_eq!(f.callback.as_deref(), Some("beforeSwap"));
    assert!(report.risk_score >= 40);
}

#[test]
fn inverted_pool_manager_guard_is_flagged() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_inverted(a, "inv");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.unprotected_callbacks, vec!["beforeSwap"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "InvertedPoolManagerGuard"),
        "{:?}",
        report.findings
    );
}

#[test]
fn tx_origin_guard_is_flagged_as_spoof() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_origin(a, "orig");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.unprotected_callbacks, vec!["beforeSwap"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "OriginPoolManagerSpoof" && f.severity == "critical"),
        "{:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "UnprotectedHookCallback")
    );
}

#[test]
fn storage_backed_pool_manager_guard_is_valid() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_storage(a, "storage_guard");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unlock_callback_exposure_is_flagged() {
    let code = single_callback_bytecode(HookCallback::UnlockCallback, |a| {
        a.raw(0x5f);
        a.raw(0x5f);
        a.raw(0xf3);
    });
    let report = analyze_hook(hook_address(0), &code);
    assert_eq!(report.implemented_callbacks, vec!["unlockCallback"]);
    assert_eq!(report.unprotected_callbacks, vec!["unlockCallback"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnprotectedHookCallback"
                && f.callback.as_deref() == Some("unlockCallback")),
        "{:?}",
        report.findings
    );
}

#[test]
fn magic_return_wrong_selector_is_flagged() {
    let wrong = selector4("wrongHookSelector()");
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "wrong_magic");
        emit_magic_return(a, wrong);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MagicSelectorMismatch"),
        "{:?}",
        report.findings
    );
}

#[test]
fn magic_return_right_aligned_is_mismatch() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "right");
        // Right-aligned selector in memory word: first 4 bytes are zero.
        a.push4(sel);
        a.raw(0x5f);
        a.raw(0x52);
        a.push1(0x20);
        a.raw(0x5f);
        a.raw(0xf3);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MagicSelectorMismatch"),
        "{:?}",
        report.findings
    );
}

#[test]
fn unbounded_dynamic_fee_override_is_flagged() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "fee");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x40_0000, 0x40);
        emit_return_range(a, 0, 0x60);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnboundedDynamicFeeOverride"),
        "{:?}",
        report.findings
    );
}

#[test]
fn dynamic_fee_override_with_cap_check_is_clean() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "fee_cap");
        // Cap check: compare fee candidate against MAX_LP_FEE = 1_000_000.
        a.push3(0x0f_4240);
        a.push3(0x40_0000);
        a.raw(0x11); // GT
        a.raw(0x50); // POP
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x40_0000, 0x40);
        emit_return_range(a, 0, 0x60);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "UnboundedDynamicFeeOverride"),
        "{:?}",
        report.findings
    );
}

#[test]
fn dynamic_fee_constant_above_max_is_flagged() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "fee_over");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x1e_8480, 0x40); // 2_000_000 > 1_000_000
        emit_return_range(a, 0, 0x60);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnboundedDynamicFeeOverride"
                && f.detail.contains("above MAX_LP_FEE")),
        "{:?}",
        report.findings
    );
}

#[test]
fn unsafe_external_call_in_guarded_before_swap_is_flagged() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "external");
        emit_plain_call(a);
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnsafeHookExternalCall" && f.severity == "high"),
        "{:?}",
        report.findings
    );
}

#[test]
fn non_hook_contract_is_negative_control() {
    let mut a = Asm::new();
    a.push1(0);
    a.raw(0x35);
    a.push1(0xe0);
    a.raw(0x1c);
    a.raw(0x80);
    a.push4(selector4("transfer(address,uint256)"));
    a.raw(0x14);
    a.push2_label("transfer_body");
    a.raw(0x57);
    a.op(&[0x5f, 0x80, 0xfd]);
    a.label("transfer_body");
    a.push1(1);
    a.push1(0);
    a.raw(0x52);
    a.push1(0x20);
    a.push1(0);
    a.raw(0xf3);
    let report = analyze_hook(hook_address(0), &a.finish());
    assert!(report.declared_flags.is_empty());
    assert!(report.implemented_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.risk_score, 0);
}

#[test]
fn multiple_findings_are_deterministically_sorted_and_score_clamped() {
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        // No guard + wrong magic + unsafe call + unbounded fee.
        emit_plain_call(a);
        a.push3(0x40_0000);
        a.push1(0x40);
        a.raw(0x52);
        emit_magic_return(a, selector4("wrong()"));
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.findings.len() >= 3);
    let mut sorted = report.findings.clone();
    sorted.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| a.callback.cmp(&b.callback))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    assert_eq!(report.findings, sorted);
    assert!(report.risk_score <= 100);
    assert!(report.risk_score > 0);
}

#[test]
fn adversarial_24k_bytecode_is_bounded_latency() {
    // Build a 24 KiB bytecode consisting of many JUMPDEST/branch blocks and an
    // implemented hook selector body, then verify analysis completes quickly.
    let mut a = start_dispatcher(&[HookCallback::BeforeSwap]);
    a.label("body_beforeSwap");
    emit_guard_positive(&mut a, "adv");
    emit_magic_return(&mut a, HookCallback::BeforeSwap.selector());
    let mut code = a.finish();
    let target_len = 24 * 1024;
    let mut pc = 0usize;
    while code.len() + 4 <= target_len {
        // Append JUMPDEST-heavy adversarial padding after the real contract.
        if pc.is_multiple_of(3) {
            code.push(0x5b); // JUMPDEST
        } else if pc % 3 == 1 {
            code.extend_from_slice(&[0x5f, 0x50]); // PUSH0 POP
        } else {
            code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
        }
        pc += 1;
    }
    while code.len() < target_len {
        code.push(0xfe);
    }
    assert!(code.len() >= target_len);
    let start = std::time::Instant::now();
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.declared_flags, vec!["beforeSwap"]);
    assert_eq!(report.implemented_callbacks, vec!["beforeSwap"]);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "HookFlagMismatch" && f.code != "UnprotectedHookCallback"),
        "{:?}",
        report.findings
    );
}

#[test]
fn all_ten_permissioned_callbacks_analyze_clean() {
    for cb in ALL_CALLBACKS {
        let Some(mask) = cb.flag_mask() else {
            continue;
        };
        let code = guarded_magic_callback(cb);
        let report = analyze_hook(hook_address(mask), &code);
        assert_eq!(report.declared_flags, vec![cb.name()]);
        assert_eq!(report.implemented_callbacks, vec![cb.name()]);
        assert!(
            report.findings.is_empty(),
            "{}: {:?}",
            cb.name(),
            report.findings
        );
        assert_eq!(report.risk_score, 0);
    }
}

#[test]
fn deterministic_report_serialization_for_findings() {
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_magic_return(a, selector4("wrong()"));
    });
    let r1 = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    let r2 = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(r1, r2);
    assert_eq!(
        serde_json::to_string_pretty(&r1).unwrap(),
        serde_json::to_string_pretty(&r2).unwrap()
    );
}
