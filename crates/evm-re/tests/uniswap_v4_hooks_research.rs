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
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    let contract_reachable = cfg.reachable_from(0, cfg.blocks.len().max(1));
    let reachable_mask = reachable_insn_mask(&insns, &cfg, &contract_reachable);
    let entries = discover_callback_entries(&insns, &cfg, &reachable_mask, &contract_reachable);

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
    let contract_reachable_vec: Vec<usize> = contract_reachable.iter().copied().collect();
    let contract_settlement =
        collect_settlement_calls_in_blocks(&insns, &cfg, &contract_reachable_vec, &settlement_map);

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
        let guard = analyze_guard(&cfg, &insns, entry_pc, &reachable);
        match guard.status {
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
        let call_summary = analyze_callback_calls(
            &insns,
            &cfg,
            &reachable,
            &settlement_map,
            !callback_settlement.is_empty(),
            guard.status == GuardStatus::Valid,
            guard.target.as_ref(),
        );
        let has_external_call = call_summary.has_state_changing_call;

        // Arbitrary external calls inside a hook callback are reentrancy-sensitive unless
        // they are clearly a guarded PoolManager settlement call. STATICCALLs are read-only
        // and do not count as arbitrary state-changing external calls.
        if call_summary.unsafe_external_call {
            findings.push(finding(
                "UnsafeHookExternalCall",
                "high",
                Some(*cb),
                format!(
                    "callback {} performs an external CALL/CALLCODE/DELEGATECALL without a recognized PoolManager settlement pattern",
                    cb.name()
                ),
            ));
        }

        // Dynamic fee override bounds check.
        let fee_check = check_dynamic_fee(&insns, &cfg, entry_pc, &reachable);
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

fn reachable_insn_mask(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> Vec<bool> {
    let mut mask = vec![false; insns.len()];
    for &pc in reachable {
        if let Some(blk) = cfg.blocks.get(&pc) {
            for slot in mask
                .iter_mut()
                .take(blk.insn_end.min(insns.len()))
                .skip(blk.insn_start)
            {
                *slot = true;
            }
        }
    }
    mask
}

/// Find callback selector -> body entry PC from PUSH3/PUSH4 selector comparisons
/// that are statically reachable from the contract entrypoint.
fn discover_callback_entries(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable_mask: &[bool],
    reachable: &BTreeSet<usize>,
) -> BTreeMap<HookCallback, usize> {
    let mut entries = BTreeMap::new();
    for (idx, insn) in insns.iter().enumerate() {
        if !reachable_mask.get(idx).copied().unwrap_or(false) {
            continue;
        }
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
            && reachable.contains(&t)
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
    let mut saw_terminal = false;
    for pc in &reachable {
        let Some(blk) = cfg.blocks.get(pc) else {
            continue;
        };
        if blk.has_dynamic_jump {
            escaping = true;
        }
        if blk.edges.is_empty() {
            saw_terminal = true;
            if !blk.ends_with_revert {
                escaping = true;
            }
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
    saw_revert && !escaping && saw_terminal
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
    CallDataLoad(Box<Expr>),
    SLoad(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardKind {
    Caller,
    Origin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuardCondition {
    kind: GuardKind,
    inverted: bool,
    target: Expr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardStatus {
    Valid,
    Missing,
    Inverted,
    Origin,
}

#[derive(Debug, Clone)]
struct GuardOutcome {
    status: GuardStatus,
    target: Option<Expr>,
}

#[derive(Debug, Clone)]
struct CallObservation {
    opcode: u8,
    target: Expr,
}

#[derive(Debug, Default)]
struct BlockExprSummary {
    jumpi_conditions: Vec<Expr>,
    calls: Vec<CallObservation>,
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
    let mut inverted = false;
    let mut inner = expr;
    while let Expr::IsZero(next) = inner {
        inverted = !inverted;
        inner = next.as_ref();
    }
    let Expr::Eq(a, b) = inner else {
        return None;
    };
    let (kind, target) = match (a.as_ref(), b.as_ref()) {
        (Expr::Caller, other) if is_guard_target(other) => (GuardKind::Caller, other.clone()),
        (other, Expr::Caller) if is_guard_target(other) => (GuardKind::Caller, other.clone()),
        (Expr::Origin, other) if is_guard_target(other) => (GuardKind::Origin, other.clone()),
        (other, Expr::Origin) if is_guard_target(other) => (GuardKind::Origin, other.clone()),
        _ => return None,
    };
    Some(GuardCondition {
        kind,
        inverted,
        target,
    })
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Other)
}

/// Bounded linear stack simulation over one basic block, returning stack expressions
/// consumed as `JUMPI` conditions plus observed external-call targets.
fn simulate_block_exprs(insns: &[Instruction]) -> BlockExprSummary {
    let mut stack: Vec<Expr> = Vec::with_capacity(32);
    let mut summary = BlockExprSummary::default();
    for insn in insns {
        let op = insn.opcode.byte;
        match op {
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
            0x35 => {
                let offset = pop_expr(&mut stack);
                stack.push(Expr::CallDataLoad(Box::new(offset)));
            }
            0x54 => {
                let key = pop_expr(&mut stack);
                stack.push(Expr::SLoad(Box::new(key)));
            }
            0x10 => {
                let a = pop_expr(&mut stack);
                let b = pop_expr(&mut stack);
                stack.push(Expr::Lt(Box::new(a), Box::new(b)));
            }
            0x11 => {
                let a = pop_expr(&mut stack);
                let b = pop_expr(&mut stack);
                stack.push(Expr::Gt(Box::new(a), Box::new(b)));
            }
            0x14 => {
                let a = pop_expr(&mut stack);
                let b = pop_expr(&mut stack);
                stack.push(Expr::Eq(Box::new(a), Box::new(b)));
            }
            0x15 => {
                let a = pop_expr(&mut stack);
                stack.push(Expr::IsZero(Box::new(a)));
            }
            0x16 => {
                let a = pop_expr(&mut stack);
                let b = pop_expr(&mut stack);
                stack.push(Expr::And(Box::new(a), Box::new(b)));
            }
            0x17 => {
                let a = pop_expr(&mut stack);
                let b = pop_expr(&mut stack);
                stack.push(Expr::Or(Box::new(a), Box::new(b)));
            }
            0x50 => {
                stack.pop();
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Expr::Other);
                }
            }
            0x90..=0x9f => {
                let depth = (op - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0xf1 | 0xf2 => {
                // CALL/CALLCODE: gas, target, value, argsOffset, argsSize, retOffset, retSize.
                let _gas = pop_expr(&mut stack);
                let target = pop_expr(&mut stack);
                for _ in 0..5 {
                    pop_expr(&mut stack);
                }
                summary.calls.push(CallObservation { opcode: op, target });
                stack.push(Expr::Other);
            }
            0xf4 | 0xfa => {
                // DELEGATECALL/STATICCALL: gas, target, argsOffset, argsSize, retOffset, retSize.
                let _gas = pop_expr(&mut stack);
                let target = pop_expr(&mut stack);
                for _ in 0..4 {
                    pop_expr(&mut stack);
                }
                summary.calls.push(CallObservation { opcode: op, target });
                stack.push(Expr::Other);
            }
            0x57 => {
                // JUMPI pops destination (top) then condition.
                let _dest = pop_expr(&mut stack);
                let cond = pop_expr(&mut stack);
                summary.jumpi_conditions.push(cond);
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
    summary
}

fn block_has_sensitive_op(insns: &[Instruction]) -> bool {
    insns.iter().any(|insn| {
        matches!(
            insn.opcode.byte,
            0x00 | 0x55 | 0x5d | 0xa0
                ..=0xa4 | 0xf0 | 0xf1 | 0xf2 | 0xf3 | 0xf4 | 0xf5 | 0xfa | 0xff
        )
    })
}

/// True when `guard_pc` lies on every path from `entry` to any reachable block that
/// satisfies `required`, and no required operation precedes the guard in its own block.
fn dominates_required(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    reachable: &[usize],
    entry: usize,
    guard_pc: usize,
    guard_jumpi_idx: usize,
    required: impl Fn(&[Instruction]) -> bool,
) -> bool {
    let reach_set: BTreeSet<usize> = reachable.iter().copied().collect();
    let Some(gblk) = cfg.blocks.get(&guard_pc) else {
        return false;
    };
    let pre_end = guard_jumpi_idx.min(gblk.insn_end);
    if required(&insns[gblk.insn_start..pre_end]) {
        return false;
    }
    if entry == guard_pc {
        return true;
    }
    if !reach_set.contains(&entry) {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry);
    queue.push_back(entry);
    while let Some(pc) = queue.pop_front() {
        if pc == guard_pc {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if required(&insns[blk.insn_start..blk.insn_end]) {
            return false;
        }
        for edge in &blk.edges {
            let target = edge.target_pc;
            if target == guard_pc || !reach_set.contains(&target) {
                continue;
            }
            if visited.insert(target) {
                queue.push_back(target);
            }
        }
    }
    true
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
    entry: usize,
    reachable: &[usize],
) -> GuardOutcome {
    let mut valid_target: Option<Expr> = None;
    let mut inverted_caller = false;
    let mut origin_guard = false;

    for &pc in reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if blk.insn_end == 0 || blk.insn_end <= blk.insn_start {
            continue;
        }
        let jumpi_idx = blk.insn_end - 1;
        if insns[jumpi_idx].opcode.byte != 0x57 {
            continue;
        }
        let summary = simulate_block_exprs(&insns[blk.insn_start..blk.insn_end]);
        let Some(cond_expr) = summary.jumpi_conditions.last() else {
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
        // A guard that occurs after state writes or external calls is non-dominating
        // and must not clear UnprotectedHookCallback.
        if !dominates_required(
            cfg,
            insns,
            reachable,
            entry,
            pc,
            jumpi_idx,
            block_has_sensitive_op,
        ) {
            continue;
        }
        match gc.kind {
            GuardKind::Caller => {
                if requires_equal {
                    if valid_target.is_none() {
                        valid_target = Some(gc.target);
                    }
                } else {
                    inverted_caller = true;
                }
            }
            GuardKind::Origin => {
                origin_guard = true;
            }
        }
    }

    if valid_target.is_some() {
        GuardOutcome {
            status: GuardStatus::Valid,
            target: valid_target,
        }
    } else if inverted_caller {
        GuardOutcome {
            status: GuardStatus::Inverted,
            target: None,
        }
    } else if origin_guard {
        GuardOutcome {
            status: GuardStatus::Origin,
            target: None,
        }
    } else {
        GuardOutcome {
            status: GuardStatus::Missing,
            target: None,
        }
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CallAnalysis {
    has_state_changing_call: bool,
    unsafe_external_call: bool,
}

fn expr_same_target(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Const(x), Expr::Const(y)) => x == y,
        (Expr::Word(x), Expr::Word(y)) => x == y,
        (Expr::Const(x), Expr::Word(w)) | (Expr::Word(w), Expr::Const(x)) => {
            word_to_u64(w) == Some(*x)
        }
        (Expr::SLoad(x), Expr::SLoad(y)) => expr_same_target(x, y),
        _ => false,
    }
}

fn analyze_callback_calls(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &[usize],
    settlement_map: &BTreeMap<[u8; 4], String>,
    callback_has_settlement: bool,
    guard_valid: bool,
    guard_target: Option<&Expr>,
) -> CallAnalysis {
    let mut analysis = CallAnalysis::default();
    for block in block_slices(insns, cfg, reachable) {
        let summary = simulate_block_exprs(block);
        if summary.calls.is_empty() {
            continue;
        }
        let block_settlement = collect_settlement_calls(block, settlement_map);
        for call in &summary.calls {
            match call.opcode {
                0xfa => {
                    // STATICCALL is read-only and cannot mutate hook or pool state.
                }
                0xf1 => {
                    analysis.has_state_changing_call = true;
                    let target_is_pool_manager = guard_valid
                        && guard_target.is_some_and(|gt| expr_same_target(&call.target, gt));
                    let is_settlement = !block_settlement.is_empty() || callback_has_settlement;
                    if !(target_is_pool_manager && is_settlement) {
                        analysis.unsafe_external_call = true;
                    }
                }
                _ => {
                    // CALLCODE / DELEGATECALL execute foreign code in the hook's context.
                    analysis.has_state_changing_call = true;
                    analysis.unsafe_external_call = true;
                }
            }
        }
    }
    analysis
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

fn is_const_max(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(v) if *v == MAX_LP_FEE)
}

fn is_exceeds_max_condition(expr: &Expr) -> bool {
    match expr {
        Expr::Gt(a, b) => is_const_max(b) && !is_const_max(a),
        Expr::Lt(a, b) => is_const_max(a) && !is_const_max(b),
        _ => false,
    }
}

fn block_has_unsafe_override_constant(block: &[Instruction]) -> bool {
    for insn in block {
        if !insn.opcode.is_push() {
            continue;
        }
        let Some(value) = insn.imm_as_u64() else {
            continue;
        };
        if value == OVERRIDE_FEE_FLAG {
            return true;
        }
        if (0x60..=0x62).contains(&insn.opcode.byte)
            && value != 0
            && value <= LP_FEE_24BIT_MAX
            && value & OVERRIDE_FEE_FLAG == OVERRIDE_FEE_FLAG
            && (value & !OVERRIDE_FEE_FLAG) > MAX_LP_FEE
        {
            return true;
        }
    }
    false
}

/// Find blocks whose JUMPI enforces `fee <= MAX_LP_FEE` by reverting on values above
/// the cap. Returns `(block_pc, jumpi_instruction_index)` pairs.
fn find_cap_guard_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &[usize],
) -> Vec<(usize, usize)> {
    let mut guards = Vec::new();
    for &pc in reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if blk.insn_end <= blk.insn_start {
            continue;
        }
        let jumpi_idx = blk.insn_end - 1;
        if insns[jumpi_idx].opcode.byte != 0x57 {
            continue;
        }
        let summary = simulate_block_exprs(&insns[blk.insn_start..blk.insn_end]);
        let Some(cond_expr) = summary.jumpi_conditions.last() else {
            continue;
        };
        let mut inner = cond_expr;
        let mut inverted = false;
        while let Expr::IsZero(next) = inner {
            inverted = !inverted;
            inner = next.as_ref();
        }
        if !is_exceeds_max_condition(inner) {
            continue;
        }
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
        let safe = if inverted {
            false_reverts && !true_reverts
        } else {
            true_reverts && !false_reverts
        };
        if safe {
            guards.push((pc, jumpi_idx));
        }
    }
    guards
}

fn check_dynamic_fee(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: usize,
    reachable: &[usize],
) -> FeeCheckResult {
    let mut known_selectors: BTreeSet<[u8; 4]> =
        ALL_CALLBACKS.iter().map(|c| c.selector()).collect();
    for (sig, _) in SETTLEMENT_SIGNATURES {
        known_selectors.insert(selector4(sig));
    }

    let mut over_max = false;
    let mut over_max_constant = None;
    let mut override_use_blocks: BTreeSet<usize> = BTreeSet::new();

    for &pc in reachable {
        let Some(block) = cfg
            .blocks
            .get(&pc)
            .map(|blk| &insns[blk.insn_start..blk.insn_end])
        else {
            continue;
        };
        for insn in block {
            let op = insn.opcode.byte;
            // The override flag can also be encoded by a wider PUSH immediate.
            if insn.opcode.is_push()
                && let Some(value) = insn.imm_as_u64()
                && value == OVERRIDE_FEE_FLAG
            {
                override_use_blocks.insert(pc);
            }
            // Fee constants are small enough to be encoded by PUSH1..PUSH3 in
            // production bytecode. Ignoring wider pushes avoids mistaking arbitrary
            // selectors or addresses for fee values.
            if !(0x60..=0x62).contains(&op) {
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
            if value == 0 || value > LP_FEE_24BIT_MAX || value == MAX_LP_FEE {
                continue;
            }
            let has_override = value & OVERRIDE_FEE_FLAG == OVERRIDE_FEE_FLAG;
            let base_fee = value & !OVERRIDE_FEE_FLAG;
            if base_fee > MAX_LP_FEE {
                over_max = true;
                if over_max_constant.is_none() {
                    over_max_constant = Some(value);
                }
                if has_override {
                    override_use_blocks.insert(pc);
                }
            } else if has_override && value == OVERRIDE_FEE_FLAG {
                // A bare flag constant is OR'd with a runtime/calldata/storage fee.
                override_use_blocks.insert(pc);
            }
        }
    }

    let override_present = !override_use_blocks.is_empty();
    let cap_check = override_present
        && find_cap_guard_blocks(insns, cfg, reachable)
            .into_iter()
            .any(|(guard_pc, jumpi_idx)| {
                dominates_required(
                    cfg,
                    insns,
                    reachable,
                    entry,
                    guard_pc,
                    jumpi_idx,
                    block_has_unsafe_override_constant,
                )
            });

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

    fn push_exact(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.raw(0x5f + bytes.len() as u8);
        self.bytes.extend_from_slice(bytes);
    }

    /// Emit a `PUSH<width>` whose value is `addr`, left-padded with zero bytes.
    fn push_address_exact(&mut self, addr: &[u8; 20], width: usize) {
        let first_nz = addr.iter().position(|&b| b != 0).unwrap_or(20);
        let sig = &addr[first_nz..];
        assert!(width >= sig.len() && width <= 20);
        let mut immediate = vec![0u8; width - sig.len()];
        immediate.extend_from_slice(sig);
        if immediate.is_empty() {
            self.raw(0x5f);
        } else {
            self.push_exact(&immediate);
        }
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

fn mainnet_pool_manager() -> [u8; 20] {
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44, 0x4c, 0x5d, 0xc7, 0x5c, 0xb3, 0x58, 0x38, 0x0d,
        0x2e, 0x3d, 0xe0, 0x8a, 0x90,
    ]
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

fn emit_guard_positive_with(a: &mut Asm, label_prefix: &str, pm: &[u8; 20], push_width: usize) {
    let ok = format!("{label_prefix}_ok");
    // CALLER PUSHn(pm) EQ PUSH2(ok) JUMPI; PUSH0 DUP1 REVERT; ok: JUMPDEST
    a.raw(0x33); // CALLER
    a.push_address_exact(pm, push_width);
    a.raw(0x14); // EQ
    a.push2_label(&ok);
    a.raw(0x57); // JUMPI
    a.op(&[0x5f, 0x80, 0xfd]); // revert fallthrough
    a.label(&ok);
}

fn emit_guard_positive(a: &mut Asm, label_prefix: &str) {
    emit_guard_positive_with(a, label_prefix, &pool_manager(), 20);
}

fn emit_guard_iszero_to_revert(a: &mut Asm, label_prefix: &str) {
    emit_guard_iszero_to_revert_with(a, label_prefix, &pool_manager(), 20);
}

fn emit_guard_iszero_to_revert_with(
    a: &mut Asm,
    label_prefix: &str,
    pm: &[u8; 20],
    push_width: usize,
) {
    let revert = format!("{label_prefix}_revert");
    // CALLER PUSHn(pm) EQ ISZERO PUSH2(revert) JUMPI; <body>; revert: JUMPDEST PUSH0 DUP1 REVERT
    a.raw(0x33);
    a.push_address_exact(pm, push_width);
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

fn emit_magic_store_push32(a: &mut Asm, sel: [u8; 4], offset: u8) {
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&sel);
    a.push_exact(&word);
    a.push1(offset);
    a.raw(0x52);
}

fn emit_magic_store_offset_minus_28(a: &mut Asm, sel: [u8; 4], return_offset: u8) {
    assert!(return_offset >= 28);
    // MSTORE(return_offset - 28, PUSH4 sel) leaves the selector left-aligned at return_offset.
    a.push4(sel);
    a.push1(return_offset - 28);
    a.raw(0x52);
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

fn emit_call_to_with(a: &mut Asm, sig: &str, target: &[u8; 20], push_width: usize) {
    // Minimal CALL sequence carrying the settlement selector constant and target address.
    a.push4(selector4(sig));
    a.raw(0x5f); // retSize
    a.raw(0x5f); // retOffset
    a.raw(0x5f); // argSize
    a.raw(0x5f); // argOffset
    a.raw(0x5f); // value
    a.push_address_exact(target, push_width);
    a.raw(0x5a); // GAS
    a.raw(0xf1); // CALL
    a.raw(0x50); // POP
}

fn emit_call_settlement(a: &mut Asm, sig: &str) {
    emit_call_to_with(a, sig, &pool_manager(), 20);
}

fn emit_call_calldata_target(a: &mut Asm, sig: Option<&str>) {
    if let Some(sig) = sig {
        a.push4(selector4(sig));
    }
    a.raw(0x5f); // retSize
    a.raw(0x5f); // retOffset
    a.raw(0x5f); // argSize
    a.raw(0x5f); // argOffset
    a.raw(0x5f); // value
    a.push1(0x00);
    a.raw(0x35); // CALLDATALOAD target
    a.raw(0x5a); // GAS
    a.raw(0xf1); // CALL
    a.raw(0x50); // POP
}

fn emit_delegatecall_calldata_target(a: &mut Asm) {
    a.raw(0x5f); // retSize
    a.raw(0x5f); // retOffset
    a.raw(0x5f); // argSize
    a.raw(0x5f); // argOffset
    a.push1(0x00);
    a.raw(0x35); // CALLDATALOAD target
    a.raw(0x5a); // GAS
    a.raw(0xf4); // DELEGATECALL
    a.raw(0x50); // POP
}

fn emit_staticcall(a: &mut Asm, target: &[u8; 20]) {
    a.raw(0x5f); // retSize
    a.raw(0x5f); // retOffset
    a.raw(0x5f); // argSize
    a.raw(0x5f); // argOffset
    a.push_address_exact(target, 20);
    a.raw(0x5a); // GAS
    a.raw(0xfa); // STATICCALL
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
    let expected_selectors = [
        (HookCallback::BeforeInitialize, "dc98354e"),
        (HookCallback::AfterInitialize, "6fe7e6eb"),
        (HookCallback::BeforeAddLiquidity, "259982e5"),
        (HookCallback::AfterAddLiquidity, "9f063efc"),
        (HookCallback::BeforeRemoveLiquidity, "21d0ee70"),
        (HookCallback::AfterRemoveLiquidity, "6c2bbe7e"),
        (HookCallback::BeforeSwap, "575e24b4"),
        (HookCallback::AfterSwap, "b47b2fb1"),
        (HookCallback::BeforeDonate, "b6a8b0fa"),
        (HookCallback::AfterDonate, "e1b4af69"),
        (HookCallback::UnlockCallback, "91dd7346"),
    ];
    for (cb, expected_hex) in expected_selectors {
        assert_eq!(
            hex::encode(cb.selector()),
            expected_hex,
            "selector mismatch for {}",
            cb.signature()
        );
    }

    // Canonical IPoolManager settlement selectors.
    assert_eq!(
        selector4("take(address,address,uint256)"),
        [0x0b, 0x0d, 0x9c, 0x09]
    );
    assert_eq!(selector4("settle()"), [0x11, 0xda, 0x60, 0xb4]);
    assert_eq!(
        selector4("mint(address,int24,int24,uint256,bytes)"),
        [0x42, 0x13, 0xcd, 0x32]
    );
    assert_eq!(
        selector4("burn(address,int24,int24,uint256,bytes)"),
        [0x8b, 0xeb, 0xcb, 0xf2]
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
        // raw = calldataload(0); if (raw > MAX_LP_FEE) revert;
        a.push1(0);
        a.raw(0x35); // CALLDATALOAD
        a.raw(0x80); // DUP1
        a.push3(MAX_LP_FEE as u32);
        a.raw(0x90); // SWAP1 -> [raw, MAX, raw]
        a.raw(0x11); // GT (raw > MAX)
        a.push2_label("fee_cap_revert");
        a.raw(0x57); // JUMPI to revert
        // fee = raw | OVERRIDE_FEE_FLAG; return fee as the third beforeSwap word.
        a.push3(OVERRIDE_FEE_FLAG as u32);
        a.raw(0x17); // OR
        a.push1(0x40);
        a.raw(0x52); // MSTORE
        emit_magic_store(a, sel, 0);
        emit_return_range(a, 0, 0x60);
        emit_revert_sink(a, "fee_cap_revert");
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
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
        elapsed.as_secs_f64() < 1.0,
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.declared_flags, vec!["beforeSwap"]);
    assert_eq!(report.implemented_callbacks, vec!["beforeSwap"]);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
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
fn base_hook_reverting_stub_with_unset_bit_is_not_flag_mismatch() {
    let mut a = start_dispatcher(&[HookCallback::BeforeSwap, HookCallback::AfterSwap]);
    a.label("body_beforeSwap");
    emit_guard_positive(&mut a, "impl");
    emit_magic_return(&mut a, HookCallback::BeforeSwap.selector());
    // BaseHook-style unimplemented stub: onlyPoolManager guard then HookNotImplemented revert.
    a.label("body_afterSwap");
    emit_guard_positive(&mut a, "stub");
    a.op(&[0x5f, 0x80, 0xfd]);
    let code = a.finish();

    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.implemented_callbacks, vec!["beforeSwap"]);
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    // If the bit is declared for the reverting stub, it must be flagged.
    let report_declared = analyze_hook(hook_address(BEFORE_SWAP_FLAG | AFTER_SWAP_FLAG), &code);
    assert!(
        report_declared
            .findings
            .iter()
            .any(|f| f.code == "HookFlagMismatch"
                && f.callback.as_deref() == Some("afterSwap")
                && f.detail.contains("unconditionally reverts")),
        "{:?}",
        report_declared.findings
    );
}

#[test]
fn mainnet_push15_to_push19_pool_manager_guard_and_settlement_clean() {
    let pm = mainnet_pool_manager();
    let bits = BEFORE_SWAP_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG;
    let sel = HookCallback::BeforeSwap.selector();
    for width in 15..=19 {
        let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
            emit_guard_positive_with(a, "pm_width", &pm, width);
            emit_call_to_with(a, "take(address,address,uint256)", &pm, width);
            emit_magic_store(a, sel, 0);
            emit_return_range(a, 0, 0x20);
        });
        let report = analyze_hook(hook_address(bits), &code);
        assert_eq!(report.settlement_calls, vec!["take"]);
        assert!(
            report.findings.is_empty(),
            "width {width}: {:?}",
            report.findings
        );
    }
}

#[test]
fn solc_iszero_guard_with_mainnet_push15_pool_manager_is_clean() {
    let pm = mainnet_pool_manager();
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_iszero_to_revert_with(a, "solc15", &pm, 15);
        emit_magic_return(a, sel);
        emit_revert_sink(a, "solc15_revert");
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.unprotected_callbacks.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn non_dominating_sstore_before_guard_is_unprotected() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        a.push1(1);
        a.push1(0);
        a.raw(0x55); // SSTORE before the onlyPoolManager check
        emit_guard_positive(a, "late_sstore");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.unprotected_callbacks, vec!["beforeSwap"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnprotectedHookCallback" && f.severity == "critical"),
        "{:?}",
        report.findings
    );
}

#[test]
fn non_dominating_call_before_guard_is_unprotected() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_plain_call(a);
        emit_guard_positive(a, "late_call");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.unprotected_callbacks, vec!["beforeSwap"]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "UnprotectedHookCallback"),
        "{:?}",
        report.findings
    );
}

#[test]
fn magic_return_left_aligned_across_32_64_96_byte_returns() {
    // 32-byte beforeInitialize return via PUSH32 <sel || 0...>.
    let cb = HookCallback::BeforeInitialize;
    let sel = cb.selector();
    let code = single_callback_bytecode(cb, |a| {
        emit_guard_positive(a, "magic32");
        emit_magic_store_push32(a, sel, 0);
        emit_return_range(a, 0, 0x20);
    });
    let report = analyze_hook(hook_address(cb.flag_mask().unwrap()), &code);
    assert!(report.findings.is_empty(), "32B {:?}", report.findings);

    // 64-byte afterSwap return via SHL(224, sel).
    let cb = HookCallback::AfterSwap;
    let sel = cb.selector();
    let code = single_callback_bytecode(cb, |a| {
        emit_guard_positive(a, "magic64");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x000080, 0x20);
        emit_return_range(a, 0, 0x40);
    });
    let report = analyze_hook(hook_address(cb.flag_mask().unwrap()), &code);
    assert!(report.findings.is_empty(), "64B {:?}", report.findings);

    // 96-byte beforeSwap return via MSTORE(offset - 28, PUSH4 sel).
    let cb = HookCallback::BeforeSwap;
    let sel = cb.selector();
    let ret_off = 0x80u8;
    let code = single_callback_bytecode(cb, |a| {
        emit_guard_positive(a, "magic96");
        emit_magic_store_offset_minus_28(a, sel, ret_off);
        emit_u24_word_store(a, 0x000080, ret_off + 0x20);
        emit_u24_word_store(a, 0x000bb8, ret_off + 0x40);
        emit_return_range(a, ret_off, 0x60);
    });
    let report = analyze_hook(hook_address(cb.flag_mask().unwrap()), &code);
    assert!(report.findings.is_empty(), "96B {:?}", report.findings);

    // Wrong selector in the same 96-byte MSTORE(offset - 28) shape must be flagged.
    let code_wrong = single_callback_bytecode(cb, |a| {
        emit_guard_positive(a, "magic96_wrong");
        emit_magic_store_offset_minus_28(a, selector4("wrong()"), ret_off);
        emit_return_range(a, ret_off, 0x60);
    });
    let report_wrong = analyze_hook(hook_address(cb.flag_mask().unwrap()), &code_wrong);
    assert!(
        report_wrong
            .findings
            .iter()
            .any(|f| f.code == "MagicSelectorMismatch"),
        "{:?}",
        report_wrong.findings
    );
}

#[test]
fn static_valid_overridden_fee_constant_is_clean() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "static_fee");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, 0x40_0bb8, 0x40); // 3000 | 0x400000
        emit_return_range(a, 0, 0x60);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unguarded_calldata_fee_override_is_flagged() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "dyn_fee");
        a.push1(0);
        a.raw(0x35); // CALLDATALOAD dynamic fee
        a.push3(OVERRIDE_FEE_FLAG as u32);
        a.raw(0x17); // OR
        a.push1(0x40);
        a.raw(0x52);
        emit_magic_store(a, sel, 0);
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
fn over_max_overridden_fee_constant_is_flagged_even_with_cap_check() {
    let sel = HookCallback::BeforeSwap.selector();
    let overridden = 0x40_0000u32 | 1_000_001u32;
    assert_eq!(overridden, 0x004f_4241);

    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "over_override");
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, overridden, 0x40);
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

    let code_with_cap = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "over_cap");
        a.push1(0);
        a.raw(0x35);
        a.raw(0x80);
        a.push3(MAX_LP_FEE as u32);
        a.raw(0x90);
        a.raw(0x11);
        a.push2_label("over_revert");
        a.raw(0x57);
        emit_magic_store(a, sel, 0);
        emit_u24_word_store(a, overridden, 0x40);
        emit_return_range(a, 0, 0x60);
        emit_revert_sink(a, "over_revert");
    });
    let report_cap = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code_with_cap);
    assert!(
        report_cap
            .findings
            .iter()
            .any(|f| f.code == "UnboundedDynamicFeeOverride"),
        "{:?}",
        report_cap.findings
    );
}

#[test]
fn non_dominating_fee_cap_check_does_not_clear_override_finding() {
    let sel = HookCallback::BeforeSwap.selector();
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "late_cap");
        a.push1(0);
        a.raw(0x35);
        a.push3(OVERRIDE_FEE_FLAG as u32);
        a.raw(0x17);
        a.push1(0x40);
        a.raw(0x52);
        // Cap check appears only after the override use in the same block.
        a.push1(0);
        a.raw(0x35);
        a.raw(0x80);
        a.push3(MAX_LP_FEE as u32);
        a.raw(0x90);
        a.raw(0x11);
        a.push2_label("late_cap_revert");
        a.raw(0x57);
        emit_magic_store(a, sel, 0);
        emit_return_range(a, 0, 0x60);
        emit_revert_sink(a, "late_cap_revert");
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
fn staticcall_to_oracle_is_not_unsafe_external_call() {
    let sel = HookCallback::BeforeSwap.selector();
    let oracle = [0x11u8; 20];
    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "oracle");
        emit_staticcall(a, &oracle);
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn call_target_precision_for_pool_manager_and_calldata_targets() {
    let sel = HookCallback::BeforeSwap.selector();

    let code = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "pm_call");
        emit_call_settlement(a, "take(address,address,uint256)");
        emit_magic_return(a, sel);
    });
    let report = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code);
    assert_eq!(report.settlement_calls, vec!["take"]);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let code_cd = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "cd_call");
        emit_call_calldata_target(a, Some("take(address,address,uint256)"));
        emit_magic_return(a, sel);
    });
    let report_cd = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code_cd);
    assert!(
        report_cd
            .findings
            .iter()
            .any(|f| f.code == "UnsafeHookExternalCall"),
        "{:?}",
        report_cd.findings
    );

    let code_dc = single_callback_bytecode(HookCallback::BeforeSwap, |a| {
        emit_guard_positive(a, "del_call");
        emit_delegatecall_calldata_target(a);
        emit_magic_return(a, sel);
    });
    let report_dc = analyze_hook(hook_address(BEFORE_SWAP_FLAG), &code_dc);
    assert!(
        report_dc
            .findings
            .iter()
            .any(|f| f.code == "UnsafeHookExternalCall"),
        "{:?}",
        report_dc.findings
    );
}

#[test]
fn dead_code_after_terminal_stop_revert_cannot_trigger_findings() {
    let build = |terminal: &[u8]| -> Vec<u8> {
        let mut a = Asm::new();
        a.op(terminal);
        a.push1(0);
        a.raw(0x35);
        a.push1(0xe0);
        a.raw(0x1c);
        for cb in [HookCallback::BeforeSwap, HookCallback::UnlockCallback] {
            a.raw(0x80);
            a.push4(cb.selector());
            a.raw(0x14);
            a.push2_label(&format!("body_{}", cb.name()));
            a.raw(0x57);
        }
        a.op(&[0x5f, 0x80, 0xfd]);
        a.label("body_beforeSwap");
        emit_guard_positive(&mut a, "dead");
        a.push3(0x40_0000);
        a.raw(0x50);
        emit_magic_return(&mut a, HookCallback::BeforeSwap.selector());
        a.label("body_unlockCallback");
        a.op(&[0x5f, 0x5f, 0xf3]);
        let mut bytes = a.finish();
        bytes.extend_from_slice(&[0x00, 0x00]); // avoid accidental CBOR tail parse
        bytes
    };

    for terminal in [&[0x00u8][..], &[0x5f, 0x80, 0xfd][..]] {
        let code = build(terminal);
        let report = analyze_hook(hook_address(0), &code);
        assert!(report.implemented_callbacks.is_empty());
        assert!(report.unprotected_callbacks.is_empty());
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.risk_score, 0);
    }
}

#[test]
fn dead_settlement_selector_does_not_satisfy_delta_accounting() {
    let bits = BEFORE_SWAP_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG;
    let sel = HookCallback::BeforeSwap.selector();
    let mut a = start_dispatcher(&[HookCallback::BeforeSwap]);
    a.label("body_beforeSwap");
    emit_guard_positive(&mut a, "dead_settle");
    emit_magic_store(&mut a, sel, 0);
    emit_return_range(&mut a, 0, 0x20);
    let mut code = a.finish();
    let take = selector4("take(address,address,uint256)");
    code.push(0x63);
    code.extend_from_slice(&take);
    code.extend_from_slice(&[0x00, 0x00]); // unreachable bytes after RETURN
    let report = analyze_hook(hook_address(bits), &code);
    assert!(report.settlement_calls.is_empty());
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
