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
    pub deposit_compliant: bool,
    pub mint_compliant: bool,
    pub withdraw_compliant: bool,
    pub redeem_compliant: bool,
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
    has_ext_call: bool,
    has_balance_of: bool,
    has_mul: bool,
    has_div: bool,
    has_add: bool,
    has_sub: bool,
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
        if detect_ceiling_rounding(&self.insns, self.has_add, self.has_sub) {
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

fn is_virtual_const_add(insns: &[Instruction], add_idx: usize) -> bool {
    if insns.get(add_idx).map(|i| i.opcode.byte) != Some(0x01) {
        return false;
    }
    let mut idx = add_idx;
    for _ in 0..2 {
        if idx == 0 {
            break;
        }
        idx -= 1;
        let insn = &insns[idx];
        if let Some(value) = push_const_u64(insn) {
            return is_power_of_ten(value);
        }
        if !(insn.opcode.is_dup() || insn.opcode.is_swap()) {
            return false;
        }
    }
    false
}

fn has_virtual_offset_before_div(insns: &[Instruction]) -> bool {
    let mut saw_virtual_add = false;
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte == 0x01 && is_virtual_const_add(insns, idx) {
            saw_virtual_add = true;
        }
        if insn.opcode.byte == 0x04 && saw_virtual_add {
            return true;
        }
    }
    false
}

fn detect_ceiling_rounding(insns: &[Instruction], has_add: bool, has_sub: bool) -> bool {
    // Pattern A: modulo remainder adjusted upward: MOD/MULMOD -> ISZERO -> ADD
    // (usually `iszero(iszero(mod(...)))` then `add`, as in OpenZeppelin Math.mulDiv round-up).
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x06 && insn.opcode.byte != 0x09 {
            continue;
        }
        let mut seen_iszero = false;
        for next in &insns[idx + 1..] {
            match next.opcode.byte {
                0x15 => seen_iszero = true,
                0x01 if seen_iszero => return true,
                0x55 | 0xf3 | 0xfd => break,
                _ => {}
            }
        }
    }

    // Pattern B: `(num + denom - 1) / denom` with an ADD and a SUB before DIV.
    if has_add && has_sub {
        let has_const_one = insns.iter().any(|insn| push_const_u64(insn) == Some(1));
        if has_const_one {
            let mut seen_add = false;
            let mut seen_sub = false;
            for insn in insns {
                match insn.opcode.byte {
                    0x01 => seen_add = true,
                    0x03 => seen_sub = true,
                    0x04 if seen_add && seen_sub => return true,
                    _ => {}
                }
            }
        }
    }
    false
}

fn detect_zero_shares_guard(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x15 {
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
        let end = (idx + 4).min(insns.len());
        for j in (idx + 1)..end {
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
    let mut analysis = BodyAnalysis {
        has_sload: false,
        has_ext_call: false,
        has_balance_of: false,
        has_mul: false,
        has_div: false,
        has_add: false,
        has_sub: false,
        first_div_pc: None,
        live_balance_pc: None,
        insns: body,
    };

    for insn in &analysis.insns {
        match insn.opcode.byte {
            0x01 => analysis.has_add = true,
            0x02 => analysis.has_mul = true,
            0x03 => analysis.has_sub = true,
            0x04 => {
                analysis.has_div = true;
                if analysis.first_div_pc.is_none() {
                    analysis.first_div_pc = Some(insn.pc);
                }
            }
            0x54 => analysis.has_sload = true,
            0xf1 | 0xfa => analysis.has_ext_call = true,
            _ => {}
        }
        if (0x60..=0x63).contains(&insn.opcode.byte)
            && insn.imm_as_selector4() == Some(SEL_BALANCE_OF)
        {
            analysis.has_balance_of = true;
            if analysis.live_balance_pc.is_none() {
                analysis.live_balance_pc = Some(insn.pc);
            }
        }
    }
    // If the staticcall appeared before the balanceOf selector constant in instruction order,
    // make sure we still have a useful reference PC.
    if analysis.live_balance_pc.is_none() {
        analysis.live_balance_pc = analysis
            .insns
            .iter()
            .find(|insn| matches!(insn.opcode.byte, 0xf1 | 0xfa))
            .map(|insn| insn.pc);
    }
    analysis
}

fn classify_accounting(facts: Option<&BodyAnalysis>) -> AccountingModel {
    let Some(facts) = facts else {
        return AccountingModel::HybridOrUnknown;
    };
    let live = facts.has_balance_of && facts.has_ext_call;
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
        deposit_compliant: true,
        mint_compliant: true,
        withdraw_compliant: true,
        redeem_compliant: true,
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

    let mut bodies: BTreeMap<String, BodyAnalysis> = BTreeMap::new();
    for key in [
        "asset",
        "totalAssets",
        "convertToShares",
        "convertToAssets",
        "deposit",
        "mint",
        "withdraw",
        "redeem",
    ] {
        let selector = match key {
            "asset" => SEL_ASSET,
            "totalAssets" => SEL_TOTAL_ASSETS,
            "convertToShares" => SEL_CONVERT_TO_SHARES,
            "convertToAssets" => SEL_CONVERT_TO_ASSETS,
            "deposit" => SEL_DEPOSIT,
            "mint" => SEL_MINT,
            "withdraw" => SEL_WITHDRAW,
            _ => SEL_REDEEM,
        };
        let hex = selector_hex(selector);
        if let Some(entry_pc) = selector_entries.get(&hex) {
            bodies.insert(key.to_string(), analyze_body(&insns, &cfg, *entry_pc));
        }
    }

    let accounting_model = classify_accounting(bodies.get("totalAssets"));

    let convert_to_shares = bodies.get("convertToShares");
    let deposit = bodies.get("deposit");
    let mint = bodies.get("mint");
    let withdraw = bodies.get("withdraw");
    let redeem = bodies.get("redeem");

    let has_share_math = convert_to_shares.is_some_and(BodyAnalysis::has_share_math)
        || deposit.is_some_and(BodyAnalysis::has_share_math);
    let virtual_offset = convert_to_shares.is_some_and(BodyAnalysis::has_virtual_offset)
        || deposit.is_some_and(BodyAnalysis::has_virtual_offset);
    let zero_shares_guard = deposit.is_some_and(|body| body.has_zero_shares_guard(&cfg));

    let deposit_rounding = deposit.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let mint_rounding = mint.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let withdraw_rounding = withdraw.map_or(RoundingDirection::None, BodyAnalysis::rounding);
    let redeem_rounding = redeem.map_or(RoundingDirection::None, BodyAnalysis::rounding);

    let rounding = RoundingAudit {
        deposit: deposit_rounding,
        mint: mint_rounding,
        withdraw: withdraw_rounding,
        redeem: redeem_rounding,
        deposit_compliant: deposit_rounding != RoundingDirection::Ceiling,
        mint_compliant: mint_rounding == RoundingDirection::Ceiling,
        withdraw_compliant: withdraw_rounding == RoundingDirection::Ceiling,
        redeem_compliant: redeem_rounding != RoundingDirection::Ceiling,
    };

    let mut findings: Vec<SecurityFinding> = Vec::new();

    if accounting_model == AccountingModel::LiveTokenBalance
        && let Some(total_assets) = bodies.get("totalAssets")
    {
        findings.push(SecurityFinding {
            kind: FindingKind::LiveBalanceAccounting,
            severity: Severity::Info,
            pc: total_assets.live_balance_pc.unwrap_or(0),
            selector: Some(selector_hex(SEL_TOTAL_ASSETS)),
            detail:
                "totalAssets() reads live balanceOf(address(this)) -- donation-sensitive accounting"
                    .to_string(),
        });
    }

    if accounting_model == AccountingModel::LiveTokenBalance && has_share_math && !virtual_offset {
        let pc = convert_to_shares
            .and_then(|body| body.first_div_pc)
            .or_else(|| deposit.and_then(|body| body.first_div_pc))
            .unwrap_or(0);
        let selector = if convert_to_shares.is_some_and(BodyAnalysis::has_share_math) {
            SEL_CONVERT_TO_SHARES
        } else {
            SEL_DEPOSIT
        };
        findings.push(SecurityFinding {
            kind: FindingKind::InflationAttackRisk,
            severity: Severity::Critical,
            pc,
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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CeilingFixture {
    Floor,
    ModAdjust,
    AddSubOne,
}

#[derive(Clone, Copy)]
struct VaultConfig {
    accounting: AccountingFixture,
    virtual_offset: bool,
    zero_shares_guard: bool,
    ceiling: CeilingFixture,
}

const SURFACE_ENTRIES: [([u8; 4], &str); 8] = [
    (SEL_ASSET, "fn_asset"),
    (SEL_TOTAL_ASSETS, "fn_total_assets"),
    (SEL_CONVERT_TO_SHARES, "fn_convert_to_shares"),
    (SEL_CONVERT_TO_ASSETS, "fn_convert_to_assets"),
    (SEL_DEPOSIT, "fn_deposit"),
    (SEL_MINT, "fn_mint"),
    (SEL_WITHDRAW, "fn_withdraw"),
    (SEL_REDEEM, "fn_redeem"),
];

fn build_vault(config: VaultConfig) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &SURFACE_ENTRIES);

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
            a.push4(SEL_BALANCE_OF);
            a.op(0x30); // ADDRESS
            a.push1(0x20);
            a.op(0x5f);
            a.op(0x5f);
            a.op(0x5f);
            a.op(0xfa); // STATICCALL
            a.op(0x50); // POP
        }
        AccountingFixture::Internal => {}
    }
    if matches!(
        config.accounting,
        AccountingFixture::Internal | AccountingFixture::Hybrid
    ) {
        a.op(0x5f);
        a.op(0x54); // SLOAD
        a.op(0x50); // POP
    }
    a.op(0x5f);
    if config.accounting == AccountingFixture::Internal {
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
    emit_share_math(&mut a, config.virtual_offset);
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
        match config.ceiling {
            CeilingFixture::Floor => {
                emit_share_math(&mut a, config.virtual_offset);
            }
            CeilingFixture::ModAdjust => {
                emit_share_math(&mut a, config.virtual_offset);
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
                a.op(0x54); // SLOAD
                a.op(0x03); // SUB (denom - 1)
                a.op(0x01); // ADD (num + denom - 1)
                a.push1(0x01);
                a.op(0x54);
                a.op(0x04); // DIV
            }
        }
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
    emit_return_word(&mut a);

    a.finish()
}

fn naive_vault_config() -> VaultConfig {
    VaultConfig {
        accounting: AccountingFixture::Live,
        virtual_offset: false,
        zero_shares_guard: false,
        ceiling: CeilingFixture::Floor,
    }
}

fn hardened_vault_config() -> VaultConfig {
    VaultConfig {
        accounting: AccountingFixture::Live,
        virtual_offset: true,
        zero_shares_guard: true,
        ceiling: CeilingFixture::ModAdjust,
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
    for (selector, signature) in ERC4626_SELECTORS {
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
    assert!(report.rounding.mint_compliant);
    assert!(report.rounding.withdraw_compliant);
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
