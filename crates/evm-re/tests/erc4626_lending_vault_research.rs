//! Stage-3 research prototype: ERC-4626 tokenized vault security analyzer.
//!
//! This standalone research module lives in an integration test so it stays conflict-free with
//! the Wave-1 `evm-re` pipeline changes. It consumes public `evm-re` APIs to classify ERC-4626
//! vault surfaces, accounting models, first-depositor share-inflation defenses and rounding
//! direction from raw EVM runtime bytecode, producing a deterministic JSON-ready report.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_REACHABLE_BLOCKS: usize = 2048;

const SEL_ASSET: [u8; 4] = [0x38, 0xd5, 0x2e, 0x0f];
const SEL_TOTAL_ASSETS: [u8; 4] = [0x01, 0xe1, 0xd1, 0x14];
const SEL_CONVERT_TO_SHARES: [u8; 4] = [0xc6, 0xe6, 0xf5, 0x92];
const SEL_CONVERT_TO_ASSETS: [u8; 4] = [0x07, 0xa2, 0xd1, 0x3a];
const SEL_DEPOSIT: [u8; 4] = [0x6e, 0x55, 0x3f, 0x65];
const SEL_MINT: [u8; 4] = [0x94, 0xbf, 0x80, 0x4d];
const SEL_WITHDRAW: [u8; 4] = [0xb4, 0x60, 0xaf, 0x94];
const SEL_REDEEM: [u8; 4] = [0xba, 0x08, 0x76, 0x52];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_PREVIEW_DEPOSIT: [u8; 4] = [0xef, 0x8b, 0x30, 0xf7];
const SEL_PREVIEW_MINT: [u8; 4] = [0xb3, 0xd7, 0xf6, 0xb9];
const SEL_PREVIEW_WITHDRAW: [u8; 4] = [0x0a, 0x28, 0xa4, 0x77];
const SEL_PREVIEW_REDEEM: [u8; 4] = [0x4c, 0xda, 0xd5, 0x06];

const ERC4626_SELECTORS: [([u8; 4], &str); 8] = [
    (SEL_ASSET, "asset()"),
    (SEL_TOTAL_ASSETS, "totalAssets()"),
    (SEL_CONVERT_TO_SHARES, "convertToShares(uint256)"),
    (SEL_CONVERT_TO_ASSETS, "convertToAssets(uint256)"),
    (SEL_DEPOSIT, "deposit(uint256,address)"),
    (SEL_MINT, "mint(uint256,address)"),
    (SEL_WITHDRAW, "withdraw(uint256,address,address)"),
    (SEL_REDEEM, "redeem(uint256,address,address)"),
];

const ERC4626_PREVIEW_SELECTORS: [([u8; 4], &str); 4] = [
    (SEL_PREVIEW_DEPOSIT, "previewDeposit(uint256)"),
    (SEL_PREVIEW_MINT, "previewMint(uint256)"),
    (SEL_PREVIEW_WITHDRAW, "previewWithdraw(uint256)"),
    (SEL_PREVIEW_REDEEM, "previewRedeem(uint256)"),
];

const ERC20_SELECTORS: [([u8; 4], &str); 5] = [
    ([0xa9, 0x05, 0x9c, 0xbb], "transfer(address,uint256)"),
    (
        [0x23, 0xb8, 0x72, 0xdd],
        "transferFrom(address,address,uint256)",
    ),
    ([0x09, 0x5e, 0xa7, 0xb3], "approve(address,uint256)"),
    (SEL_BALANCE_OF, "balanceOf(address)"),
    ([0x18, 0x16, 0x0d, 0xdd], "totalSupply()"),
];

fn selector_hex(selector: [u8; 4]) -> String {
    format!(
        "0x{:02x}{:02x}{:02x}{:02x}",
        selector[0], selector[1], selector[2], selector[3]
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AccountingModel {
    LiveTokenBalance,
    InternalAccounting,
    HybridOrUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum FindingKind {
    LiveBalanceAccounting,
    InflationAttackRisk,
    ZeroSharesMintAllowed,
    ZeroAssetsRedeemAllowed,
    UnsafeFloorRoundingInWithdrawOrMint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum RoundingDirection {
    None,
    Floor,
    Ceiling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum VaultVerdict {
    Safe,
    Caution,
    Vulnerable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc4626Surface {
    pub is_vault: bool,
    pub present_selectors: Vec<String>,
    pub missing_selectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundingAudit {
    pub deposit: RoundingDirection,
    pub mint: RoundingDirection,
    pub withdraw: RoundingDirection,
    pub redeem: RoundingDirection,
    pub preview_deposit: RoundingDirection,
    pub preview_mint: RoundingDirection,
    pub preview_withdraw: RoundingDirection,
    pub preview_redeem: RoundingDirection,
    pub deposit_compliant: bool,
    pub mint_compliant: bool,
    pub withdraw_compliant: bool,
    pub redeem_compliant: bool,
    pub preview_mint_compliant: bool,
    pub preview_withdraw_compliant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub pc: usize,
    pub selector: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSecurityReport {
    pub codehash: String,
    pub bytecode_len: usize,
    pub exec_len: usize,
    pub surface: Erc4626Surface,
    pub accounting_model: AccountingModel,
    pub virtual_offset: bool,
    pub zero_shares_guard: bool,
    pub rounding: RoundingAudit,
    pub findings: Vec<SecurityFinding>,
    pub verdict: VaultVerdict,
}

#[derive(Debug, Clone)]
struct BodyAnalysis {
    insns: Vec<Instruction>,
    has_sload: bool,
    has_mul: bool,
    has_div: bool,
    first_div_pc: Option<usize>,
    live_balance_pc: Option<usize>,
}

impl BodyAnalysis {
    fn has_share_math(&self) -> bool {
        self.has_mul && self.has_div
    }

    fn has_virtual_offset(&self) -> bool {
        has_virtual_offset_before_div(&self.insns)
    }

    fn has_zero_shares_guard(&self, cfg: &ControlFlowGraph) -> bool {
        detect_zero_shares_guard(&self.insns, cfg)
    }

    fn rounding(&self) -> RoundingDirection {
        if !self.has_div {
            return RoundingDirection::None;
        }
        if detect_ceiling_rounding(&self.insns) {
            RoundingDirection::Ceiling
        } else {
            RoundingDirection::Floor
        }
    }
}

fn push_const_u64(insn: &Instruction) -> Option<u64> {
    if insn.opcode.byte == 0x5f {
        return Some(0);
    }
    if insn.opcode.is_push() {
        insn.imm_as_u64()
    } else {
        None
    }
}

fn is_power_of_ten(value: u64) -> bool {
    if value == 0 {
        return false;
    }
    let mut x = value;
    while x.is_multiple_of(10) {
        x /= 10;
    }
    x == 1
}

/// Value of a constant pushed immediately before an ADD (allowing DUP/SWAP glue).
fn add_const_value(insns: &[Instruction], add_idx: usize) -> Option<u64> {
    if insns.get(add_idx).map(|i| i.opcode.byte) != Some(0x01) {
        return None;
    }
    let mut idx = add_idx;
    let mut steps = 0;
    while idx > 0 && steps < 4 {
        idx -= 1;
        steps += 1;
        let insn = &insns[idx];
        if let Some(value) = push_const_u64(insn) {
            return Some(value);
        }
        if !(insn.opcode.is_dup() || insn.opcode.is_swap()) {
            return None;
        }
    }
    None
}

/// True when SUB is subtracting the literal constant 1.
fn sub_const_one_before(insns: &[Instruction], sub_idx: usize) -> bool {
    if insns.get(sub_idx).map(|i| i.opcode.byte) != Some(0x03) {
        return false;
    }
    let mut idx = sub_idx;
    let mut steps = 0;
    while idx > 0 && steps < 4 {
        idx -= 1;
        steps += 1;
        let insn = &insns[idx];
        if let Some(value) = push_const_u64(insn) {
            return value == 1;
        }
        if !(insn.opcode.is_dup() || insn.opcode.is_swap()) {
            return false;
        }
    }
    false
}

fn find_prev_add_with_const(
    insns: &[Instruction],
    before_idx: usize,
    window: usize,
    pred: impl Fn(u64) -> bool,
) -> Option<usize> {
    let start = before_idx.saturating_sub(window);
    for idx in (start..before_idx).rev() {
        let byte = insns[idx].opcode.byte;
        if byte == 0x01
            && let Some(value) = add_const_value(insns, idx)
            && pred(value)
        {
            return Some(idx);
        }
        if matches!(byte, 0x04 | 0x56 | 0x57 | 0x5b | 0x00 | 0xfd | 0xf3) {
            return None;
        }
    }
    None
}

fn find_prev_opcode(
    insns: &[Instruction],
    before_idx: usize,
    window: usize,
    opcode: u8,
) -> Option<usize> {
    let start = before_idx.saturating_sub(window);
    for idx in (start..before_idx).rev() {
        let byte = insns[idx].opcode.byte;
        if byte == opcode {
            return Some(idx);
        }
        if matches!(byte, 0x04 | 0x56 | 0x57 | 0x5b | 0x00 | 0xfd | 0xf3) {
            return None;
        }
    }
    None
}

/// OpenZeppelin v5 virtual offset: a numerator `ADD(totalSupply, 10^offset)` feeding
/// into `MUL`, followed by a denominator `ADD(totalAssets, 1)` feeding into `DIV`.
/// Requiring both additions in that order avoids certifying an unrelated ADD as a defense.
fn has_virtual_offset_before_div(insns: &[Instruction]) -> bool {
    for (div_idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x04 {
            continue;
        }
        let Some(den_add_idx) = find_prev_add_with_const(insns, div_idx, 6, |value| value == 1)
        else {
            continue;
        };
        if insns[den_add_idx + 1..div_idx]
            .iter()
            .any(|insn| insn.opcode.byte == 0x02)
        {
            continue;
        }
        let Some(mul_idx) = find_prev_opcode(insns, den_add_idx, 8, 0x02) else {
            continue;
        };
        if find_prev_add_with_const(insns, mul_idx, 8, is_power_of_ten).is_some() {
            return true;
        }
    }
    false
}

/// Detect `MOD/MULMOD -> (GT(rem, 0) | ISZERO(ISZERO(rem))) -> ADD`. This covers
/// OpenZeppelin `Math.mulDiv(..., Math.Rounding.Ceil)` and Solmate's modulo-style guard.
fn detect_mod_ceiling(insns: &[Instruction]) -> bool {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x06 && insn.opcode.byte != 0x09 {
            continue;
        }
        let mut saw_condition = false;
        let end = (idx + 16).min(insns.len());
        for next in &insns[idx + 1..end] {
            match next.opcode.byte {
                0x15 | 0x11 => saw_condition = true,
                0x01 if saw_condition => return true,
                0x01 => break,
                0x02 | 0x03 | 0x04 | 0x06 | 0x09 | 0x00 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
    }
    false
}

/// Detect the classic ceiling division `(num + denom - 1) / denom` tightly: a
/// `SUB(..., 1)` followed by an `ADD` that feeds directly into `DIV`.
fn detect_classic_ceiling(insns: &[Instruction]) -> bool {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x03 || !sub_const_one_before(insns, idx) {
            continue;
        }
        let add_end = (idx + 10).min(insns.len());
        let mut add_idx = None;
        for (offset, next) in insns[idx + 1..add_end].iter().enumerate() {
            match next.opcode.byte {
                0x01 => {
                    add_idx = Some(idx + 1 + offset);
                    break;
                }
                0x02 | 0x03 | 0x04 | 0x06 | 0x09 | 0x56 | 0x57 | 0x00 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
        let Some(add_idx) = add_idx else {
            continue;
        };
        let div_end = (add_idx + 12).min(insns.len());
        for next in &insns[add_idx + 1..div_end] {
            match next.opcode.byte {
                0x04 => return true,
                0x01 | 0x02 | 0x03 | 0x06 | 0x09 | 0x56 | 0x57 | 0x00 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
    }
    false
}

/// Detect Solmate `mulDivUp`: `(x * y - 1) / d + 1`, i.e. `SUB(..., 1) -> DIV -> ADD(..., 1)`.
fn detect_sub_div_add_one(insns: &[Instruction]) -> bool {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x03 || !sub_const_one_before(insns, idx) {
            continue;
        }
        let div_end = (idx + 10).min(insns.len());
        let mut div_idx = None;
        for (offset, next) in insns[idx + 1..div_end].iter().enumerate() {
            match next.opcode.byte {
                0x04 => {
                    div_idx = Some(idx + 1 + offset);
                    break;
                }
                0x01 | 0x02 | 0x03 | 0x06 | 0x09 | 0x56 | 0x57 | 0x00 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
        let Some(div_idx) = div_idx else {
            continue;
        };
        let add_end = (div_idx + 6).min(insns.len());
        for j in (div_idx + 1)..add_end {
            match insns[j].opcode.byte {
                0x01 => {
                    if add_const_value(insns, j) == Some(1) {
                        return true;
                    }
                    break;
                }
                0x02 | 0x03 | 0x04 | 0x06 | 0x09 | 0x56 | 0x57 | 0x00 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
    }
    false
}

fn detect_ceiling_rounding(insns: &[Instruction]) -> bool {
    detect_mod_ceiling(insns) || detect_classic_ceiling(insns) || detect_sub_div_add_one(insns)
}

/// Detect a real `STATICCALL`/`CALL` to `balanceOf(address(this))` inside the current
/// function body: the balanceOf selector must be followed by `ADDRESS` and then a call.
fn detect_live_self_balance_call(insns: &[Instruction]) -> Option<usize> {
    for (idx, insn) in insns.iter().enumerate() {
        if (0x60..=0x63).contains(&insn.opcode.byte)
            && insn.imm_as_selector4() == Some(SEL_BALANCE_OF)
        {
            let mut seen_address = false;
            let end = (idx + 64).min(insns.len());
            for next in &insns[idx + 1..end] {
                match next.opcode.byte {
                    0x30 => seen_address = true,
                    0xf1 | 0xfa => {
                        if seen_address {
                            return Some(insn.pc);
                        }
                        break;
                    }
                    0x00 | 0x56 | 0x57 | 0xf3 | 0xfd => break,
                    _ => {}
                }
            }
        }
    }
    None
}

fn detect_zero_shares_guard(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let mut saw_div = false;
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte == 0x04 {
            saw_div = true;
            continue;
        }
        if insn.opcode.byte != 0x15 || !saw_div {
            continue;
        }
        // Exclude the ubiquitous `CALLVALUE; ISZERO; JUMPI revert` nonpayable guard.
        let back_start = idx.saturating_sub(2);
        if insns[back_start..idx]
            .iter()
            .any(|prev| prev.opcode.byte == 0x34)
        {
            continue;
        }
        // Reject inverted polarity such as `ISZERO; ISZERO; JUMPI revert` (reverts on != 0)
        // and guards that are not close to the share-computation DIV.
        let prev_non_stack = insns[..idx].iter().rev().find(|prev| {
            !(prev.opcode.is_dup()
                || prev.opcode.is_swap()
                || prev.opcode.is_push()
                || prev.opcode.byte == 0x5f)
        });
        if prev_non_stack.is_some_and(|prev| prev.opcode.byte == 0x15) {
            continue;
        }
        let recent_div = insns[..idx]
            .iter()
            .rposition(|prev| prev.opcode.byte == 0x04)
            .is_some_and(|div_idx| idx - div_idx <= 12);
        if !recent_div {
            continue;
        }
        let end = (idx + 4).min(insns.len());
        for j in (idx + 1)..end {
            if insns[j].opcode.byte == 0x15 {
                break;
            }
            if insns[j].opcode.byte != 0x57 || j == 0 {
                continue;
            }
            if let Some(target) = insns[j - 1]
                .imm_as_u64()
                .and_then(|value| usize::try_from(value).ok())
                && block_leads_to_revert(cfg, target, 2)
            {
                return true;
            }
        }
    }
    false
}

fn block_leads_to_revert(cfg: &ControlFlowGraph, pc: usize, depth: u8) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if depth == 0 {
        return false;
    }
    block
        .edges
        .iter()
        .any(|edge| block_leads_to_revert(cfg, edge.target_pc, depth - 1))
}

fn collect_body_insns(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> Vec<Instruction> {
    let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    let mut body = Vec::new();
    for block_pc in reachable {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            body.extend_from_slice(&insns[block.insn_start..block.insn_end]);
        }
    }
    body
}

fn analyze_body(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> BodyAnalysis {
    let body = collect_body_insns(insns, cfg, entry_pc);
    let mut has_sload = false;
    let mut has_mul = false;
    let mut has_div = false;
    let mut first_div_pc = None;
    for insn in &body {
        match insn.opcode.byte {
            0x02 => has_mul = true,
            0x04 => {
                has_div = true;
                if first_div_pc.is_none() {
                    first_div_pc = Some(insn.pc);
                }
            }
            0x54 => has_sload = true,
            _ => {}
        }
    }
    let live_balance_pc = detect_live_self_balance_call(&body);
    BodyAnalysis {
        insns: body,
        has_sload,
        has_mul,
        has_div,
        first_div_pc,
        live_balance_pc,
    }
}

fn classify_accounting(facts: Option<&BodyAnalysis>) -> AccountingModel {
    let Some(facts) = facts else {
        return AccountingModel::HybridOrUnknown;
    };
    let live = facts.live_balance_pc.is_some();
    let internal = facts.has_sload;
    match (live, internal) {
        (true, false) => AccountingModel::LiveTokenBalance,
        (false, true) => AccountingModel::InternalAccounting,
        _ => AccountingModel::HybridOrUnknown,
    }
}

/// Analyze runtime bytecode for ERC-4626 vault security properties.
pub fn analyze_erc4626_vault(raw_bytecode: &[u8]) -> VaultSecurityReport {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let selector_entries: BTreeMap<String, usize> = dispatch
        .functions
        .iter()
        .map(|f| (f.selector.to_ascii_lowercase(), f.entry_pc))
        .collect();

    let expected: Vec<(String, String)> = ERC4626_SELECTORS
        .iter()
        .map(|(sel, sig)| (selector_hex(*sel), (*sig).to_string()))
        .collect();
    let present_selectors: Vec<String> = expected
        .iter()
        .filter(|(sel, _)| selector_entries.contains_key(sel))
        .map(|(sel, _)| sel.clone())
        .collect();
    let missing_selectors: Vec<String> = expected
        .iter()
        .filter(|(sel, _)| !selector_entries.contains_key(sel))
        .map(|(sel, _)| sel.clone())
        .collect();
    let is_vault = missing_selectors.is_empty();

    let surface = Erc4626Surface {
        is_vault,
        present_selectors,
        missing_selectors,
    };
    let default_rounding = RoundingAudit {
        deposit: RoundingDirection::None,
        mint: RoundingDirection::None,
        withdraw: RoundingDirection::None,
        redeem: RoundingDirection::None,
        preview_deposit: RoundingDirection::None,
        preview_mint: RoundingDirection::None,
        preview_withdraw: RoundingDirection::None,
        preview_redeem: RoundingDirection::None,
        deposit_compliant: true,
        mint_compliant: true,
        withdraw_compliant: true,
        redeem_compliant: true,
        preview_mint_compliant: true,
        preview_withdraw_compliant: true,
    };

    if !is_vault {
        return VaultSecurityReport {
            codehash,
            bytecode_len: raw_bytecode.len(),
            exec_len: exec_slice.len(),
            surface,
            accounting_model: AccountingModel::HybridOrUnknown,
            virtual_offset: false,
            zero_shares_guard: false,
            rounding: default_rounding,
            findings: Vec::new(),
            verdict: VaultVerdict::Safe,
        };
    }

    let body_specs = [
        ("asset", SEL_ASSET),
        ("totalAssets", SEL_TOTAL_ASSETS),
        ("convertToShares", SEL_CONVERT_TO_SHARES),
        ("convertToAssets", SEL_CONVERT_TO_ASSETS),
        ("deposit", SEL_DEPOSIT),
        ("mint", SEL_MINT),
        ("withdraw", SEL_WITHDRAW),
        ("redeem", SEL_REDEEM),
        ("previewDeposit", SEL_PREVIEW_DEPOSIT),
        ("previewMint", SEL_PREVIEW_MINT),
        ("previewWithdraw", SEL_PREVIEW_WITHDRAW),
        ("previewRedeem", SEL_PREVIEW_REDEEM),
    ];
    let mut bodies: BTreeMap<String, BodyAnalysis> = BTreeMap::new();
    for (key, selector) in body_specs {
        let hex = selector_hex(selector);
        if let Some(entry_pc) = selector_entries.get(&hex) {
            bodies.insert(key.to_string(), analyze_body(&insns, &cfg, *entry_pc));
        }
    }

    let total_assets = bodies.get("totalAssets");
    let accounting_model = classify_accounting(total_assets);
    let live_balance_pc = total_assets.and_then(|body| body.live_balance_pc);
    let donation_sensitive = live_balance_pc.is_some();

    let convert_to_shares = bodies.get("convertToShares");
    let convert_to_assets = bodies.get("convertToAssets");
    let deposit = bodies.get("deposit");
    let mint = bodies.get("mint");
    let withdraw = bodies.get("withdraw");
    let redeem = bodies.get("redeem");

    let has_share_math = convert_to_shares.is_some_and(BodyAnalysis::has_share_math)
        || deposit.is_some_and(BodyAnalysis::has_share_math)
        || convert_to_assets.is_some_and(BodyAnalysis::has_share_math);
    let virtual_offset = convert_to_shares.is_some_and(BodyAnalysis::has_virtual_offset)
        || deposit.is_some_and(BodyAnalysis::has_virtual_offset)
        || convert_to_assets.is_some_and(BodyAnalysis::has_virtual_offset);
    let zero_shares_guard = deposit.is_some_and(|body| body.has_zero_shares_guard(&cfg));
    let redeem_zero_assets_guard = redeem.is_some_and(|body| body.has_zero_shares_guard(&cfg));

    let deposit_rounding = deposit.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let mint_rounding = mint.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let withdraw_rounding = withdraw.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let redeem_rounding = redeem.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let preview_deposit_rounding = bodies
        .get("previewDeposit")
        .map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let preview_mint_rounding = bodies
        .get("previewMint")
        .map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let preview_withdraw_rounding = bodies
        .get("previewWithdraw")
        .map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let preview_redeem_rounding = bodies
        .get("previewRedeem")
        .map_or(RoundingDirection::None, BodyAnalysis::rounding);

    let rounding = RoundingAudit {
        deposit: deposit_rounding,
        mint: mint_rounding,
        withdraw: withdraw_rounding,
        redeem: redeem_rounding,
        preview_deposit: preview_deposit_rounding,
        preview_mint: preview_mint_rounding,
        preview_withdraw: preview_withdraw_rounding,
        preview_redeem: preview_redeem_rounding,
        deposit_compliant: deposit_rounding != RoundingDirection::Ceiling,
        mint_compliant: mint_rounding == RoundingDirection::Ceiling,
        withdraw_compliant: withdraw_rounding == RoundingDirection::Ceiling,
        redeem_compliant: redeem_rounding != RoundingDirection::Ceiling,
        preview_mint_compliant: preview_mint_rounding == RoundingDirection::Ceiling,
        preview_withdraw_compliant: preview_withdraw_rounding == RoundingDirection::Ceiling,
    };

    let mut findings: Vec<SecurityFinding> = Vec::new();

    if donation_sensitive {
        let detail = if accounting_model == AccountingModel::HybridOrUnknown {
            "totalAssets() sums live balanceOf(address(this)) with internal accounting -- still donation-sensitive"
        } else {
            "totalAssets() reads live balanceOf(address(this)) -- donation-sensitive accounting"
        };
        findings.push(SecurityFinding {
            kind: FindingKind::LiveBalanceAccounting,
            severity: Severity::Info,
            pc: live_balance_pc.unwrap_or(0),
            selector: Some(selector_hex(SEL_TOTAL_ASSETS)),
            detail: detail.to_string(),
        });
    }

    if donation_sensitive && has_share_math && !virtual_offset {
        let (pc, selector) = if convert_to_shares.is_some_and(BodyAnalysis::has_share_math) {
            (
                convert_to_shares.and_then(|body| body.first_div_pc),
                SEL_CONVERT_TO_SHARES,
            )
        } else if deposit.is_some_and(BodyAnalysis::has_share_math) {
            (deposit.and_then(|body| body.first_div_pc), SEL_DEPOSIT)
        } else {
            (
                convert_to_assets.and_then(|body| body.first_div_pc),
                SEL_CONVERT_TO_ASSETS,
            )
        };
        findings.push(SecurityFinding {
            kind: FindingKind::InflationAttackRisk,
            severity: Severity::Critical,
            pc: pc.unwrap_or(0),
            selector: Some(selector_hex(selector)),
            detail: "live-balance totalAssets() combined with assets * totalSupply / totalAssets share math and no virtual offset"
                .to_string(),
        });
    }

    if !zero_shares_guard {
        let pc = deposit
            .and_then(|body| body.first_div_pc)
            .or_else(|| selector_entries.get(&selector_hex(SEL_DEPOSIT)).copied())
            .unwrap_or(0);
        findings.push(SecurityFinding {
            kind: FindingKind::ZeroSharesMintAllowed,
            severity: Severity::Medium,
            pc,
            selector: Some(selector_hex(SEL_DEPOSIT)),
            detail: "deposit() lacks an ISZERO(shares) -> JUMPI revert guard for zero-share mints"
                .to_string(),
        });
    }

    if redeem.is_some_and(|body| body.has_div) && !redeem_zero_assets_guard {
        let pc = redeem
            .and_then(|body| body.first_div_pc)
            .or_else(|| selector_entries.get(&selector_hex(SEL_REDEEM)).copied())
            .unwrap_or(0);
        findings.push(SecurityFinding {
            kind: FindingKind::ZeroAssetsRedeemAllowed,
            severity: Severity::Medium,
            pc,
            selector: Some(selector_hex(SEL_REDEEM)),
            detail: "redeem() computes assets with DIV but lacks an ISZERO(assets) -> JUMPI revert guard for zero-asset redemptions"
                .to_string(),
        });
    }

    for (func_name, selector, rounding_dir, facts) in [
        ("withdraw", SEL_WITHDRAW, withdraw_rounding, withdraw),
        ("mint", SEL_MINT, mint_rounding, mint),
    ] {
        if rounding_dir == RoundingDirection::Floor {
            findings.push(SecurityFinding {
                kind: FindingKind::UnsafeFloorRoundingInWithdrawOrMint,
                severity: Severity::High,
                pc: facts.and_then(|body| body.first_div_pc).unwrap_or(0),
                selector: Some(selector_hex(selector)),
                detail: format!(
                    "{func_name}() uses floor/truncating DIV without ceiling-rounding adjustment"
                ),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.selector.cmp(&b.selector))
    });

    let has_critical_or_high = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    let has_medium = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Medium));
    let verdict = if has_critical_or_high {
        VaultVerdict::Vulnerable
    } else if has_medium {
        VaultVerdict::Caution
    } else {
        VaultVerdict::Safe
    };

    VaultSecurityReport {
        codehash,
        bytecode_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        surface,
        accounting_model,
        virtual_offset,
        zero_shares_guard,
        rounding,
        findings,
        verdict,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler and fixture builders
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push1(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push2_label(&mut self, label: &'static str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0x00, 0x00]);
        self.fixups.push((pos, label));
    }

    fn push4(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.code.len());
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self
                .labels
                .get(label)
                .copied()
                .unwrap_or_else(|| panic!("missing asm label: {label}"));
            assert!(
                target <= u16::MAX as usize,
                "label offset exceeds PUSH2: {label}"
            );
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(a: &mut Asm, entries: &[([u8; 4], &'static str)]) {
    a.op(0x36); // CALLDATASIZE
    a.push1(0x04);
    a.op(0x10); // LT
    a.push2_label("fallback");
    a.op(0x57); // JUMPI
    a.op(0x5f); // PUSH0
    a.op(0x35); // CALLDATALOAD
    a.push1(0xe0);
    a.op(0x1c); // SHR
    for (selector, label) in entries {
        a.op(0x80); // DUP1
        a.push4(*selector);
        a.op(0x14); // EQ
        a.push2_label(label);
        a.op(0x57); // JUMPI
    }
    a.push2_label("fallback");
    a.op(0x56); // JUMP
}

fn emit_return_word(a: &mut Asm) {
    a.op(0x5f); // PUSH0
    a.push1(0x20);
    a.op(0xf3); // RETURN
}

fn emit_revert(a: &mut Asm) {
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd); // REVERT
}

fn emit_share_math(a: &mut Asm, virtual_offset: bool) {
    a.op(0x5f); // PUSH0
    a.op(0x35); // CALLDATALOAD
    if virtual_offset {
        a.op(0x5f); // PUSH0
        a.op(0x54); // SLOAD (totalSupply)
        a.push1(0x01);
        a.op(0x01); // ADD (totalSupply + virtualShares)
        a.op(0x02); // MUL
        a.push1(0x01);
        a.op(0x54); // SLOAD (totalAssets)
        a.push1(0x01);
        a.op(0x01); // ADD (totalAssets + 1)
        a.op(0x04); // DIV
    } else {
        a.op(0x5f);
        a.op(0x54); // SLOAD
        a.op(0x02); // MUL
        a.push1(0x01);
        a.op(0x54); // SLOAD
        a.op(0x04); // DIV
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccountingFixture {
    Live,
    Internal,
    Hybrid,
    OtherAddressBalance,
    StrayBalanceInDeposit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CeilingFixture {
    Floor,
    ModAdjust,
    AddSubOne,
    MulMod,
    SolmateMulDivUp,
}

#[derive(Clone, Copy)]
struct VaultConfig {
    accounting: AccountingFixture,
    virtual_offset: bool,
    zero_shares_guard: bool,
    ceiling: CeilingFixture,
    post_div_state_add: bool,
    noise_before_div: bool,
}

const VAULT_ENTRIES: [([u8; 4], &str); 12] = [
    (SEL_ASSET, "fn_asset"),
    (SEL_TOTAL_ASSETS, "fn_total_assets"),
    (SEL_CONVERT_TO_SHARES, "fn_convert_to_shares"),
    (SEL_CONVERT_TO_ASSETS, "fn_convert_to_assets"),
    (SEL_DEPOSIT, "fn_deposit"),
    (SEL_MINT, "fn_mint"),
    (SEL_WITHDRAW, "fn_withdraw"),
    (SEL_REDEEM, "fn_redeem"),
    (SEL_PREVIEW_DEPOSIT, "fn_preview_deposit"),
    (SEL_PREVIEW_MINT, "fn_preview_mint"),
    (SEL_PREVIEW_WITHDRAW, "fn_preview_withdraw"),
    (SEL_PREVIEW_REDEEM, "fn_preview_redeem"),
];

fn emit_balance_of_call(a: &mut Asm, self_address: bool) {
    a.push4(SEL_BALANCE_OF);
    if self_address {
        a.op(0x30); // ADDRESS (address(this))
    } else {
        a.op(0x5f); // PUSH0
        a.op(0x35); // CALLDATALOAD (arbitrary caller-supplied address)
    }
    a.push1(0x20);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfa); // STATICCALL
    a.op(0x50); // POP
}

/// Unrelated arithmetic that looks risky to a naive token-presence detector but never
/// feeds the share division (no const-1 SUB feeding ADD/DIV).
fn emit_noise_before_div(a: &mut Asm) {
    a.push1(0x01);
    a.op(0x5f);
    a.op(0x54); // SLOAD
    a.op(0x01); // ADD
    a.op(0x50); // POP
    a.push1(0x03);
    a.push1(0x02);
    a.op(0x03); // SUB (3 - 2), not SUB 1
    a.op(0x50); // POP
}

/// Ordinary state update `balance[to] += shares` emitted after the share DIV.
fn emit_post_div_state_add(a: &mut Asm) {
    a.op(0x80); // DUP1 (shares)
    a.op(0x5f); // PUSH0
    a.op(0x54); // SLOAD (stored balance)
    a.op(0x01); // ADD (balance + shares)
    a.op(0x50); // POP
}

fn emit_floor_share_math(a: &mut Asm, config: VaultConfig) {
    if config.noise_before_div {
        emit_noise_before_div(a);
    }
    emit_share_math(a, config.virtual_offset);
}

fn emit_ceiling_math(a: &mut Asm, config: VaultConfig) {
    match config.ceiling {
        CeilingFixture::Floor => emit_floor_share_math(a, config),
        CeilingFixture::ModAdjust => {
            emit_floor_share_math(a, config);
            a.op(0x06); // MOD
            a.op(0x15); // ISZERO
            a.op(0x15); // ISZERO
            a.op(0x01); // ADD
        }
        CeilingFixture::AddSubOne => {
            a.op(0x5f);
            a.op(0x35);
            a.op(0x5f);
            a.op(0x54);
            a.op(0x02); // MUL
            a.push1(0x01);
            a.op(0x54); // SLOAD (denom)
            a.op(0x80); // DUP1
            a.push1(0x01); // constant 1
            a.op(0x03); // SUB (denom - 1)
            a.op(0x01); // ADD (num + denom - 1)
            a.push1(0x01);
            a.op(0x54);
            a.op(0x04); // DIV
        }
        CeilingFixture::MulMod => {
            // OpenZeppelin Math.mulDiv(..., Ceil): quotient/residue adjustment via MULMOD + GT.
            a.op(0x5f);
            a.op(0x35);
            a.op(0x5f);
            a.op(0x54);
            a.op(0x02); // product
            a.push1(0x01);
            a.op(0x54); // denominator
            a.op(0x09); // MULMOD (remainder)
            a.op(0x5f); // PUSH0
            a.op(0x11); // GT (remainder > 0)
            a.op(0x15); // ISZERO
            a.push1(0x01);
            a.op(0x01); // ADD (quotient + 1)
            a.op(0x04); // DIV
        }
        CeilingFixture::SolmateMulDivUp => {
            // Solmate FixedPointMathLib.mulDivUp: (x * y - 1) / d + 1.
            a.op(0x5f);
            a.op(0x35);
            a.op(0x5f);
            a.op(0x54);
            a.op(0x02); // product
            a.push1(0x01);
            a.op(0x03); // SUB (product - 1)
            a.push1(0x01);
            a.op(0x54); // denominator
            a.op(0x04); // DIV
            a.push1(0x01);
            a.op(0x01); // ADD (quotient + 1)
        }
    }
    if config.post_div_state_add {
        emit_post_div_state_add(a);
    }
}

fn build_vault(config: VaultConfig) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &VAULT_ENTRIES);

    a.label("fallback");
    a.op(0x5b); // JUMPDEST
    emit_revert(&mut a);

    a.label("fn_asset");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x54);
    emit_return_word(&mut a);

    a.label("fn_total_assets");
    a.op(0x5b);
    match config.accounting {
        AccountingFixture::Live | AccountingFixture::Hybrid => {
            emit_balance_of_call(&mut a, true);
        }
        AccountingFixture::OtherAddressBalance => {
            emit_balance_of_call(&mut a, false);
        }
        AccountingFixture::Internal | AccountingFixture::StrayBalanceInDeposit => {}
    }
    if matches!(
        config.accounting,
        AccountingFixture::Internal
            | AccountingFixture::Hybrid
            | AccountingFixture::StrayBalanceInDeposit
    ) {
        a.op(0x5f);
        a.op(0x54); // SLOAD (strategy/internal balance)
        a.op(0x50); // POP
    }
    a.op(0x5f);
    if matches!(
        config.accounting,
        AccountingFixture::Internal | AccountingFixture::StrayBalanceInDeposit
    ) {
        a.op(0x54); // SLOAD (result)
    } else {
        a.op(0x51); // MLOAD (result from staticcall returndata)
    }
    emit_return_word(&mut a);

    a.label("fn_convert_to_shares");
    a.op(0x5b);
    emit_share_math(&mut a, config.virtual_offset);
    emit_return_word(&mut a);

    a.label("fn_convert_to_assets");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x35);
    a.op(0x5f);
    a.op(0x54);
    a.op(0x02);
    a.push1(0x01);
    a.op(0x54);
    a.op(0x04);
    emit_return_word(&mut a);

    a.label("fn_deposit");
    a.op(0x5b);
    if config.accounting == AccountingFixture::StrayBalanceInDeposit {
        emit_balance_of_call(&mut a, true);
    }
    emit_floor_share_math(&mut a, config);
    if config.post_div_state_add {
        emit_post_div_state_add(&mut a);
    }
    if config.zero_shares_guard {
        a.op(0x80); // DUP1
        a.op(0x15); // ISZERO
        a.push2_label("deposit_revert");
        a.op(0x57); // JUMPI
        emit_return_word(&mut a);
        a.label("deposit_revert");
        a.op(0x5b);
        emit_revert(&mut a);
    } else {
        emit_return_word(&mut a);
    }

    for label in ["fn_mint", "fn_withdraw"] {
        a.label(label);
        a.op(0x5b);
        emit_ceiling_math(&mut a, config);
        emit_return_word(&mut a);
    }

    a.label("fn_redeem");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x35);
    a.op(0x5f);
    a.op(0x54);
    a.op(0x02);
    a.push1(0x01);
    a.op(0x54);
    a.op(0x04);
    if config.zero_shares_guard {
        a.op(0x80); // DUP1
        a.op(0x15); // ISZERO
        a.push2_label("redeem_revert");
        a.op(0x57); // JUMPI
        emit_return_word(&mut a);
        a.label("redeem_revert");
        a.op(0x5b);
        emit_revert(&mut a);
    } else {
        emit_return_word(&mut a);
    }

    a.label("fn_preview_deposit");
    a.op(0x5b);
    emit_share_math(&mut a, config.virtual_offset);
    emit_return_word(&mut a);

    a.label("fn_preview_mint");
    a.op(0x5b);
    emit_ceiling_math(&mut a, config);
    emit_return_word(&mut a);

    a.label("fn_preview_withdraw");
    a.op(0x5b);
    emit_ceiling_math(&mut a, config);
    emit_return_word(&mut a);

    a.label("fn_preview_redeem");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x35);
    a.op(0x5f);
    a.op(0x54);
    a.op(0x02);
    a.push1(0x01);
    a.op(0x54);
    a.op(0x04);
    emit_return_word(&mut a);

    a.finish()
}

fn naive_vault_config() -> VaultConfig {
    VaultConfig {
        accounting: AccountingFixture::Live,
        virtual_offset: false,
        zero_shares_guard: false,
        ceiling: CeilingFixture::Floor,
        post_div_state_add: false,
        noise_before_div: false,
    }
}

fn hardened_vault_config() -> VaultConfig {
    VaultConfig {
        accounting: AccountingFixture::Live,
        virtual_offset: true,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    }
}

fn build_erc20() -> Vec<u8> {
    let entries: [([u8; 4], &'static str); 5] = [
        (ERC20_SELECTORS[0].0, "erc20_transfer"),
        (ERC20_SELECTORS[1].0, "erc20_transfer_from"),
        (ERC20_SELECTORS[2].0, "erc20_approve"),
        (ERC20_SELECTORS[3].0, "erc20_balance_of"),
        (ERC20_SELECTORS[4].0, "erc20_total_supply"),
    ];
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &entries);
    a.label("fallback");
    a.op(0x5b);
    emit_revert(&mut a);
    for label in [
        "erc20_transfer",
        "erc20_transfer_from",
        "erc20_approve",
        "erc20_balance_of",
        "erc20_total_supply",
    ] {
        a.label(label);
        a.op(0x5b);
        a.op(0x5f);
        a.op(0x54);
        emit_return_word(&mut a);
    }
    a.finish()
}

fn build_erc721() -> Vec<u8> {
    let entries: [([u8; 4], &'static str); 5] = [
        ([0x23, 0xb8, 0x72, 0xdd], "erc721_transfer_from"),
        ([0x63, 0x52, 0x21, 0x1e], "erc721_owner_of"),
        ([0x09, 0x5e, 0xa7, 0xb3], "erc721_approve"),
        (SEL_BALANCE_OF, "erc721_balance_of"),
        ([0xa2, 0x2c, 0xb4, 0x65], "erc721_set_approval_for_all"),
    ];
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &entries);
    a.label("fallback");
    a.op(0x5b);
    emit_revert(&mut a);
    for label in [
        "erc721_transfer_from",
        "erc721_owner_of",
        "erc721_approve",
        "erc721_balance_of",
        "erc721_set_approval_for_all",
    ] {
        a.label(label);
        a.op(0x5b);
        a.op(0x5f);
        a.op(0x54);
        emit_return_word(&mut a);
    }
    a.finish()
}

fn findings_of(report: &VaultSecurityReport, kind: FindingKind) -> Vec<&SecurityFinding> {
    report
        .findings
        .iter()
        .filter(|finding| finding.kind == kind)
        .collect()
}

fn has_risk_finding_above_info(report: &VaultSecurityReport) -> bool {
    report
        .findings
        .iter()
        .any(|finding| finding.severity != Severity::Info)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn erc4626_selectors_match_exact_keccak256() {
    for (selector, signature) in ERC4626_SELECTORS
        .into_iter()
        .chain(ERC4626_PREVIEW_SELECTORS)
    {
        let hash = keccak256_hex(signature.as_bytes());
        let hex = selector_hex(selector);
        assert_eq!(&hash[..10], hex, "selector mismatch for {signature}");
    }
    assert_eq!(
        selector_hex(SEL_BALANCE_OF),
        &keccak256_hex(b"balanceOf(address)")[..10]
    );
}

#[test]
fn vulnerable_naive_vault_is_flagged_for_inflation_and_floor_rounding() {
    let report = analyze_erc4626_vault(&build_vault(naive_vault_config()));
    assert!(report.surface.is_vault);
    assert_eq!(report.surface.present_selectors.len(), 8);
    assert!(report.surface.missing_selectors.is_empty());
    assert_eq!(report.accounting_model, AccountingModel::LiveTokenBalance);
    assert!(!report.virtual_offset);
    assert_eq!(report.verdict, VaultVerdict::Vulnerable);

    let inflation = findings_of(&report, FindingKind::InflationAttackRisk);
    assert_eq!(inflation.len(), 1);
    assert!(matches!(
        inflation[0].severity,
        Severity::High | Severity::Critical
    ));

    let floor = findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint);
    assert_eq!(floor.len(), 2);
    let selectors: BTreeSet<&str> = floor
        .iter()
        .filter_map(|finding| finding.selector.as_deref())
        .collect();
    assert!(selectors.contains(&selector_hex(SEL_WITHDRAW).as_str()));
    assert!(selectors.contains(&selector_hex(SEL_MINT).as_str()));
    assert!(
        floor
            .iter()
            .all(|finding| finding.severity == Severity::High)
    );
}

#[test]
fn naive_vault_without_zero_shares_guard_flags_zero_shares_mint_allowed() {
    let report = analyze_erc4626_vault(&build_vault(naive_vault_config()));
    assert!(!report.zero_shares_guard);
    let zero = findings_of(&report, FindingKind::ZeroSharesMintAllowed);
    assert_eq!(zero.len(), 1);
    assert_eq!(zero[0].severity, Severity::Medium);
    assert_eq!(
        zero[0].selector.as_deref(),
        Some(selector_hex(SEL_DEPOSIT).as_str())
    );
}

#[test]
fn hardened_openzeppelin_v5_vault_is_safe() {
    let report = analyze_erc4626_vault(&build_vault(hardened_vault_config()));
    assert!(report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::LiveTokenBalance);
    assert!(report.virtual_offset);
    assert!(report.zero_shares_guard);
    assert_eq!(report.rounding.deposit, RoundingDirection::Floor);
    assert_eq!(report.rounding.mint, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.redeem, RoundingDirection::Floor);
    assert_eq!(report.rounding.preview_deposit, RoundingDirection::Floor);
    assert_eq!(report.rounding.preview_mint, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.preview_withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.preview_redeem, RoundingDirection::Floor);
    assert!(report.rounding.mint_compliant);
    assert!(report.rounding.withdraw_compliant);
    assert!(report.rounding.preview_mint_compliant);
    assert!(report.rounding.preview_withdraw_compliant);
    assert_eq!(report.verdict, VaultVerdict::Safe);
    assert!(!has_risk_finding_above_info(&report));
    assert!(findings_of(&report, FindingKind::InflationAttackRisk).is_empty());
    assert!(findings_of(&report, FindingKind::ZeroSharesMintAllowed).is_empty());
    assert!(findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint).is_empty());
}

#[test]
fn internal_accounting_vault_is_donation_resistant() {
    let config = VaultConfig {
        accounting: AccountingFixture::Internal,
        virtual_offset: false,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert!(report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::InternalAccounting);
    assert!(!report.virtual_offset);
    assert!(findings_of(&report, FindingKind::InflationAttackRisk).is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
    assert!(report.findings.is_empty());
}

#[test]
fn hybrid_accounting_vault_is_classified_as_unknown() {
    let config = VaultConfig {
        accounting: AccountingFixture::Hybrid,
        virtual_offset: true,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert!(report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::HybridOrUnknown);
    assert!(findings_of(&report, FindingKind::InflationAttackRisk).is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
}

#[test]
fn missing_zero_shares_guard_flags_medium_finding() {
    let config = VaultConfig {
        zero_shares_guard: false,
        ..hardened_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert!(report.virtual_offset);
    assert!(!report.zero_shares_guard);
    let zero = findings_of(&report, FindingKind::ZeroSharesMintAllowed);
    assert_eq!(zero.len(), 1);
    assert_eq!(zero[0].severity, Severity::Medium);
    assert_eq!(report.verdict, VaultVerdict::Caution);
    assert!(findings_of(&report, FindingKind::InflationAttackRisk).is_empty());
}

#[test]
fn zero_shares_guard_suppresses_zero_shares_finding() {
    let report = analyze_erc4626_vault(&build_vault(hardened_vault_config()));
    assert!(report.zero_shares_guard);
    assert!(findings_of(&report, FindingKind::ZeroSharesMintAllowed).is_empty());
}

#[test]
fn unsafe_floor_rounding_in_withdraw_and_mint_is_flagged() {
    let config = VaultConfig {
        ceiling: CeilingFixture::Floor,
        ..hardened_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert_eq!(report.rounding.withdraw, RoundingDirection::Floor);
    assert_eq!(report.rounding.mint, RoundingDirection::Floor);
    assert!(!report.rounding.withdraw_compliant);
    assert!(!report.rounding.mint_compliant);
    let floor = findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint);
    assert_eq!(floor.len(), 2);
    assert!(floor.iter().all(|f| f.severity == Severity::High));
    assert_eq!(report.verdict, VaultVerdict::Vulnerable);
}

#[test]
fn ceiling_rounding_mod_iszero_iszero_add_is_recognized() {
    let config = VaultConfig {
        ceiling: CeilingFixture::ModAdjust,
        ..hardened_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert_eq!(report.rounding.withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.mint, RoundingDirection::Ceiling);
    assert!(report.rounding.withdraw_compliant);
    assert!(report.rounding.mint_compliant);
    assert!(findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint).is_empty());
}

#[test]
fn ceiling_rounding_add_sub_one_is_recognized() {
    let config = VaultConfig {
        ceiling: CeilingFixture::AddSubOne,
        ..hardened_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert_eq!(report.rounding.withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.mint, RoundingDirection::Ceiling);
    assert!(report.rounding.withdraw_compliant);
    assert!(report.rounding.mint_compliant);
    assert!(findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint).is_empty());
}

#[test]
fn plain_erc20_negative_control_is_not_a_vault() {
    let report = analyze_erc4626_vault(&build_erc20());
    assert!(!report.surface.is_vault);
    assert!(report.surface.present_selectors.is_empty());
    assert_eq!(report.surface.missing_selectors.len(), 8);
    assert_eq!(report.accounting_model, AccountingModel::HybridOrUnknown);
    assert!(report.findings.is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
}

#[test]
fn data_section_selector_bytes_are_not_false_positives() {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xf3); // RETURN
    let mut bytecode = a.finish();
    // Unreachable data section containing all ERC-4626 selectors and risky-looking opcodes.
    for (selector, _) in ERC4626_SELECTORS {
        bytecode.push(0x63);
        bytecode.extend_from_slice(&selector);
    }
    bytecode.extend_from_slice(&[
        0x70, 0xa0, 0x82, 0x31, 0xfa, 0x54, 0x02, 0x04, 0x06, 0x15, 0x01, 0x60, 0x01, 0xfd, 0x00,
    ]);
    let report = analyze_erc4626_vault(&bytecode);
    assert!(!report.surface.is_vault);
    assert!(report.surface.present_selectors.is_empty());
    assert_eq!(report.surface.missing_selectors.len(), 8);
    assert!(report.findings.is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
}

#[test]
fn partial_erc4626_surface_is_not_classified_as_vault() {
    let entries: [([u8; 4], &'static str); 4] = [
        (SEL_ASSET, "p_asset"),
        (SEL_TOTAL_ASSETS, "p_total_assets"),
        (SEL_DEPOSIT, "p_deposit"),
        (SEL_WITHDRAW, "p_withdraw"),
    ];
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &entries);
    a.label("fallback");
    a.op(0x5b);
    emit_revert(&mut a);
    for (label, with_math) in [
        ("p_asset", false),
        ("p_total_assets", false),
        ("p_deposit", true),
        ("p_withdraw", true),
    ] {
        a.label(label);
        a.op(0x5b);
        if with_math {
            emit_share_math(&mut a, false);
        } else {
            a.op(0x5f);
            a.op(0x54);
        }
        emit_return_word(&mut a);
    }
    let report = analyze_erc4626_vault(&a.finish());
    assert!(!report.surface.is_vault);
    assert_eq!(report.surface.present_selectors.len(), 4);
    assert_eq!(report.surface.missing_selectors.len(), 4);
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_safe_and_does_not_panic() {
    let report = analyze_erc4626_vault(&[]);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.exec_len, 0);
    assert!(!report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::HybridOrUnknown);
    assert!(report.findings.is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
}

#[test]
fn truncated_push_and_malformed_bytecode_do_not_panic() {
    for bytecode in [
        vec![0x63, 0x38, 0xd5, 0x2e],       // truncated PUSH4 at EOF
        vec![0x7f, 0x01, 0x02, 0x03],       // truncated PUSH32 at EOF
        vec![0x5b, 0x56],                   // JUMPDEST then dynamic JUMP
        vec![0x60, 0x00, 0x57, 0xff, 0xff], // invalid opcodes and bad jumps
    ] {
        let report = analyze_erc4626_vault(&bytecode);
        assert!(!report.surface.is_vault);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn adversarial_24kb_bytecode_terminates_without_panics() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut bytecode = Vec::with_capacity(24 * 1024);
    for _ in 0..(24 * 1024) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        bytecode.push((state >> 33) as u8);
    }
    bytecode[0] = 0x5b;
    bytecode[1] = 0x61;
    bytecode[2] = 0x00;
    bytecode[3] = 0x00;
    bytecode[4] = 0x56; // self-looping jump near entry
    assert_eq!(bytecode.len(), 24 * 1024);

    let first = analyze_erc4626_vault(&bytecode);
    let second = analyze_erc4626_vault(&bytecode);
    assert_eq!(first, second);
    assert_eq!(first.bytecode_len, 24 * 1024);
    assert!(!first.surface.is_vault);
}

#[test]
fn findings_are_severity_sorted_and_include_info_context() {
    let report = analyze_erc4626_vault(&build_vault(naive_vault_config()));
    assert!(report.findings.len() >= 4);
    for pair in report.findings.windows(2) {
        assert!(
            pair[0].severity.rank() >= pair[1].severity.rank(),
            "findings must be sorted from highest to lowest severity"
        );
    }
    let info = findings_of(&report, FindingKind::LiveBalanceAccounting);
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].severity, Severity::Info);
    assert_eq!(
        info[0].selector.as_deref(),
        Some(selector_hex(SEL_TOTAL_ASSETS).as_str())
    );
    let severities: BTreeSet<Severity> = report.findings.iter().map(|f| f.severity).collect();
    assert!(severities.contains(&Severity::Critical));
    assert!(severities.contains(&Severity::High));
    assert!(severities.contains(&Severity::Medium));
    assert!(severities.contains(&Severity::Info));
}

#[test]
fn json_report_is_deterministic_and_roundtrips() {
    let bytecode = build_vault(naive_vault_config());
    let first = analyze_erc4626_vault(&bytecode);
    let second = analyze_erc4626_vault(&bytecode);
    assert_eq!(first, second);

    let json_first = serde_json::to_string_pretty(&first).expect("report serializes");
    let json_second = serde_json::to_string_pretty(&second).expect("report serializes");
    assert_eq!(json_first, json_second);
    assert!(json_first.contains("\"accounting_model\": \"LiveTokenBalance\""));
    assert!(json_first.contains("\"kind\": \"InflationAttackRisk\""));
    assert!(json_first.contains("\"verdict\": \"Vulnerable\""));

    let roundtrip: VaultSecurityReport =
        serde_json::from_str(&json_first).expect("report parses back");
    assert_eq!(roundtrip, first);
}

#[test]
fn naive_vault_with_post_div_state_add_still_flags_inflation_and_floor_rounding() {
    let config = VaultConfig {
        post_div_state_add: true,
        noise_before_div: true,
        ..naive_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert!(report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::LiveTokenBalance);
    assert!(!report.virtual_offset);
    assert_eq!(report.rounding.withdraw, RoundingDirection::Floor);
    assert_eq!(report.rounding.mint, RoundingDirection::Floor);
    assert_eq!(report.verdict, VaultVerdict::Vulnerable);
    assert_eq!(
        findings_of(&report, FindingKind::InflationAttackRisk).len(),
        1
    );
    let floor = findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint);
    assert_eq!(floor.len(), 2);
    let selectors: BTreeSet<&str> = floor
        .iter()
        .filter_map(|finding| finding.selector.as_deref())
        .collect();
    assert!(selectors.contains(&selector_hex(SEL_WITHDRAW).as_str()));
    assert!(selectors.contains(&selector_hex(SEL_MINT).as_str()));
}

#[test]
fn solmate_muldiv_up_sub_div_add_one_is_ceiling_rounding() {
    let config = VaultConfig {
        ceiling: CeilingFixture::SolmateMulDivUp,
        ..naive_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert_eq!(report.rounding.withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.mint, RoundingDirection::Ceiling);
    assert!(report.rounding.withdraw_compliant);
    assert!(report.rounding.mint_compliant);
    assert_eq!(report.rounding.preview_withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.preview_mint, RoundingDirection::Ceiling);
    assert!(findings_of(&report, FindingKind::UnsafeFloorRoundingInWithdrawOrMint).is_empty());
}

#[test]
fn openzeppelin_mulmod_gt_is_ceiling_rounding() {
    let config = VaultConfig {
        ceiling: CeilingFixture::MulMod,
        ..hardened_vault_config()
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert_eq!(report.rounding.withdraw, RoundingDirection::Ceiling);
    assert_eq!(report.rounding.mint, RoundingDirection::Ceiling);
    assert!(report.rounding.withdraw_compliant);
    assert!(report.rounding.mint_compliant);
    assert_eq!(report.rounding.withdraw, report.rounding.preview_withdraw);
    assert_eq!(report.rounding.mint, report.rounding.preview_mint);
    assert_eq!(report.verdict, VaultVerdict::Safe);
}

#[test]
fn hybrid_balance_of_self_plus_strategy_sload_is_donation_sensitive() {
    let config = VaultConfig {
        accounting: AccountingFixture::Hybrid,
        virtual_offset: false,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    };
    let report = analyze_erc4626_vault(&build_vault(config));
    assert!(report.surface.is_vault);
    assert_eq!(report.accounting_model, AccountingModel::HybridOrUnknown);
    assert!(!report.virtual_offset);
    let inflation = findings_of(&report, FindingKind::InflationAttackRisk);
    assert_eq!(inflation.len(), 1);
    assert_eq!(inflation[0].severity, Severity::Critical);
    assert_eq!(report.verdict, VaultVerdict::Vulnerable);
    assert_eq!(
        findings_of(&report, FindingKind::LiveBalanceAccounting).len(),
        1
    );
}

#[test]
fn preview_mint_and_withdraw_rounding_is_consistent() {
    let floor = analyze_erc4626_vault(&build_vault(VaultConfig {
        ceiling: CeilingFixture::Floor,
        ..hardened_vault_config()
    }));
    assert_eq!(floor.rounding.preview_mint, floor.rounding.mint);
    assert_eq!(floor.rounding.preview_withdraw, floor.rounding.withdraw);
    assert_eq!(floor.rounding.preview_mint, RoundingDirection::Floor);
    assert_eq!(floor.rounding.preview_withdraw, RoundingDirection::Floor);

    let ceiling = analyze_erc4626_vault(&build_vault(hardened_vault_config()));
    assert_eq!(ceiling.rounding.preview_mint, ceiling.rounding.mint);
    assert_eq!(ceiling.rounding.preview_withdraw, ceiling.rounding.withdraw);
    assert_eq!(ceiling.rounding.preview_mint, RoundingDirection::Ceiling);
    assert_eq!(
        ceiling.rounding.preview_withdraw,
        RoundingDirection::Ceiling
    );
    assert_eq!(ceiling.rounding.preview_deposit, RoundingDirection::Floor);
    assert_eq!(ceiling.rounding.preview_redeem, RoundingDirection::Floor);
}

#[test]
fn balance_of_other_address_or_other_function_is_not_live_total_assets() {
    let other_address = analyze_erc4626_vault(&build_vault(VaultConfig {
        accounting: AccountingFixture::OtherAddressBalance,
        virtual_offset: false,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    }));
    assert_eq!(
        other_address.accounting_model,
        AccountingModel::HybridOrUnknown
    );
    assert!(findings_of(&other_address, FindingKind::LiveBalanceAccounting).is_empty());
    assert!(findings_of(&other_address, FindingKind::InflationAttackRisk).is_empty());

    let stray = analyze_erc4626_vault(&build_vault(VaultConfig {
        accounting: AccountingFixture::StrayBalanceInDeposit,
        virtual_offset: false,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
        post_div_state_add: false,
        noise_before_div: false,
    }));
    assert_eq!(stray.accounting_model, AccountingModel::InternalAccounting);
    assert!(findings_of(&stray, FindingKind::LiveBalanceAccounting).is_empty());
    assert!(findings_of(&stray, FindingKind::InflationAttackRisk).is_empty());
}

#[test]
fn inverted_zero_shares_guard_polarity_is_not_accepted() {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &VAULT_ENTRIES);
    a.label("fallback");
    a.op(0x5b);
    emit_revert(&mut a);
    a.label("fn_asset");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x54);
    emit_return_word(&mut a);
    a.label("fn_total_assets");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x54);
    emit_return_word(&mut a);
    for label in [
        "fn_convert_to_shares",
        "fn_convert_to_assets",
        "fn_mint",
        "fn_withdraw",
        "fn_redeem",
        "fn_preview_deposit",
        "fn_preview_mint",
        "fn_preview_withdraw",
        "fn_preview_redeem",
    ] {
        a.label(label);
        a.op(0x5b);
        emit_share_math(&mut a, false);
        emit_return_word(&mut a);
    }
    a.label("fn_deposit");
    a.op(0x5b);
    emit_share_math(&mut a, false);
    a.op(0x15); // ISZERO
    a.op(0x15); // ISZERO (inverted: reverts when shares != 0)
    a.push2_label("bad_revert");
    a.op(0x57); // JUMPI
    emit_return_word(&mut a);
    a.label("bad_revert");
    a.op(0x5b);
    emit_revert(&mut a);

    let report = analyze_erc4626_vault(&a.finish());
    assert!(report.surface.is_vault);
    assert!(!report.zero_shares_guard);
    assert_eq!(
        findings_of(&report, FindingKind::ZeroSharesMintAllowed).len(),
        1
    );
}

#[test]
fn redeem_without_zero_assets_guard_is_flagged() {
    let guarded = analyze_erc4626_vault(&build_vault(hardened_vault_config()));
    assert!(findings_of(&guarded, FindingKind::ZeroAssetsRedeemAllowed).is_empty());
    let unguarded = analyze_erc4626_vault(&build_vault(naive_vault_config()));
    let finding = findings_of(&unguarded, FindingKind::ZeroAssetsRedeemAllowed);
    assert_eq!(finding.len(), 1);
    assert_eq!(finding[0].severity, Severity::Medium);
    assert_eq!(
        finding[0].selector.as_deref(),
        Some(selector_hex(SEL_REDEEM).as_str())
    );
}

#[test]
fn plain_erc721_negative_control_is_not_a_vault() {
    let report = analyze_erc4626_vault(&build_erc721());
    assert!(!report.surface.is_vault);
    assert!(report.surface.present_selectors.is_empty());
    assert_eq!(report.surface.missing_selectors.len(), 8);
    assert_eq!(report.accounting_model, AccountingModel::HybridOrUnknown);
    assert!(report.findings.is_empty());
    assert_eq!(report.verdict, VaultVerdict::Safe);
}
