//! Stage-3 research prototype: stateless security analyzer for Ethereum Beacon staking,
//! Liquid Staking Tokens (LSTs), EigenLayer restaking and withdrawal queues.
//!
//! This file is intentionally self-contained so it stays conflict-free with Wave-1 work.
//! It reuses the public disassembler, CFG, dispatcher and metadata-stripping APIs from
//! `evm_re` and only analyzes statically reachable executable code.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::Serialize;

// ---------------------------------------------------------------------------
// Canonical constants
// ---------------------------------------------------------------------------

/// Canonical Ethereum Beacon Deposit Contract address, padded to 20 bytes.
const BEACON_DEPOSIT_ADDRESS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30,
    0x3d, 0x77, 0x05, 0xfa,
];

const SEL_DEPOSIT: u32 = 0x2289_5118; // deposit(bytes,bytes,bytes,bytes32)
const SEL_DEPOSIT_INTO_STRATEGY: u32 = 0xe7a0_50aa; // depositIntoStrategy(address,address,uint256)
const SEL_QUEUE_WITHDRAWALS: u32 = 0x0dd8_dd02; // queueWithdrawals((address[],uint256[],address)[])
const SEL_QUEUE_WITHDRAWALS_V2: u32 = 0xf4ef_a83e; // queueWithdrawals((address[],uint256[],address,address)[])
const SEL_COMPLETE_QUEUED_WITHDRAWALS: u32 = 0x4403_95c6; // completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[],address[][],bool[])
const SEL_COMPLETE_QUEUED_WITHDRAWALS_V2: u32 = 0x5f34_3215; // completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[])
const SEL_SUBMIT: u32 = 0xa190_3eab; // submit(address)
const SEL_GET_SHARES_BY_POOLED_ETH: u32 = 0x1920_8451; // getSharesByPooledEth(uint256)
const SEL_GET_POOLED_ETH_BY_SHARES: u32 = 0x7a28_fb88; // getPooledEthByShares(uint256)
const SEL_REQUEST_WITHDRAWALS: u32 = 0xd668_1042; // requestWithdrawals(uint256[],address)
const SEL_REQUEST_WITHDRAWAL: u32 = 0x9ee6_79e8; // requestWithdrawal(uint256)
const SEL_CLAIM_WITHDRAWAL: u32 = 0xf844_4436; // claimWithdrawal(uint256)
const SEL_CLAIM_WITHDRAWALS: u32 = 0x48e3_0f54; // claimWithdrawals(uint256[])

const MAX_FUNCTIONS_ANALYZED: usize = 128;
const MAX_BLOCKS_PER_FUNCTION: usize = 512;
const MAX_BLOCKS_CONTRACT_SCAN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorCategory {
    BeaconDeposit,
    EigenStrategy,
    EigenDelegation,
    Lst,
    WithdrawalQueue,
}

impl SelectorCategory {
    fn label(self) -> &'static str {
        match self {
            SelectorCategory::BeaconDeposit => "beacon_deposit",
            SelectorCategory::EigenStrategy => "eigenlayer_strategy_manager",
            SelectorCategory::EigenDelegation => "eigenlayer_delegation_manager",
            SelectorCategory::Lst => "lst",
            SelectorCategory::WithdrawalQueue => "withdrawal_queue",
        }
    }
}

struct KnownSelector {
    selector: u32,
    signature: &'static str,
    category: SelectorCategory,
}

const KNOWN_SELECTORS: &[KnownSelector] = &[
    KnownSelector {
        selector: SEL_DEPOSIT,
        signature: "deposit(bytes,bytes,bytes,bytes32)",
        category: SelectorCategory::BeaconDeposit,
    },
    KnownSelector {
        selector: SEL_DEPOSIT_INTO_STRATEGY,
        signature: "depositIntoStrategy(address,address,uint256)",
        category: SelectorCategory::EigenStrategy,
    },
    KnownSelector {
        selector: SEL_QUEUE_WITHDRAWALS,
        signature: "queueWithdrawals((address[],uint256[],address)[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_QUEUE_WITHDRAWALS_V2,
        signature: "queueWithdrawals((address[],uint256[],address,address)[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_COMPLETE_QUEUED_WITHDRAWALS,
        signature: "completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[],address[][],bool[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_COMPLETE_QUEUED_WITHDRAWALS_V2,
        signature: "completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_SUBMIT,
        signature: "submit(address)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_GET_SHARES_BY_POOLED_ETH,
        signature: "getSharesByPooledEth(uint256)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_GET_POOLED_ETH_BY_SHARES,
        signature: "getPooledEthByShares(uint256)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_REQUEST_WITHDRAWALS,
        signature: "requestWithdrawals(uint256[],address)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_REQUEST_WITHDRAWAL,
        signature: "requestWithdrawal(uint256)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_CLAIM_WITHDRAWAL,
        signature: "claimWithdrawal(uint256)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_CLAIM_WITHDRAWALS,
        signature: "claimWithdrawals(uint256[])",
        category: SelectorCategory::WithdrawalQueue,
    },
];

fn is_claim_selector(selector: u32) -> bool {
    matches!(
        selector,
        SEL_CLAIM_WITHDRAWAL
            | SEL_CLAIM_WITHDRAWALS
            | SEL_COMPLETE_QUEUED_WITHDRAWALS
            | SEL_COMPLETE_QUEUED_WITHDRAWALS_V2
    )
}

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum ContractClassification {
    BeaconStakingPool,
    LiquidStakingToken,
    EigenLayerRestaking,
    WithdrawalQueue,
    Other,
}

/// Severity variant order is the ranking order: Critical > High > Medium > Info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct EntrypointHit {
    selector: String,
    signature: String,
    category: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SecurityFinding {
    id: String,
    severity: Severity,
    function_selector: String,
    entry_pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct RestakingSecurityReport {
    schema_version: &'static str,
    codehash: String,
    bytecode_len: usize,
    classification: ContractClassification,
    beacon_deposit_address_detected: bool,
    beacon_deposit_selector_detected: bool,
    eigenlayer_strategy_manager_detected: bool,
    eigenlayer_delegation_manager_detected: bool,
    detected_entrypoints: Vec<EntrypointHit>,
    functions_analyzed: usize,
    findings: Vec<SecurityFinding>,
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

fn selector_from_hex(selector: &str) -> Option<u32> {
    let raw = selector.strip_prefix("0x")?;
    u32::from_str_radix(raw, 16).ok()
}

fn pushed_selector4(insn: &Instruction) -> Option<u32> {
    if (0x60..=0x63).contains(&insn.opcode.byte) {
        let bytes = insn.imm_as_selector4()?;
        Some(u32::from_be_bytes(bytes))
    } else {
        None
    }
}

fn push_is_beacon_address(insn: &Instruction) -> bool {
    if !insn.opcode.is_push() || insn.immediate.is_empty() || insn.immediate.len() > 32 {
        return false;
    }
    let Some(word) = insn.imm_as_word32() else {
        return false;
    };
    word[12..32] == BEACON_DEPOSIT_ADDRESS
}

fn reachable_instruction_refs<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> Vec<&'a Instruction> {
    let mut out = Vec::new();
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                out.push(insn);
            }
        }
    }
    out
}

fn block_reaches_revert(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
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
        .any(|edge| block_reaches_revert(cfg, edge.target_pc, depth - 1))
}

fn has_delay_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    for &pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let has_block_or_time = slice
            .iter()
            .any(|insn| matches!(insn.opcode.byte, 0x42 | 0x43));
        if !has_block_or_time {
            continue;
        }
        let has_order_cmp = slice
            .iter()
            .any(|insn| matches!(insn.opcode.byte, 0x10 | 0x11));
        if !has_order_cmp {
            continue;
        }
        let ends_with_jumpi = slice.last().is_some_and(|insn| insn.opcode.byte == 0x57);
        if ends_with_jumpi
            && block
                .edges
                .iter()
                .any(|edge| block_reaches_revert(cfg, edge.target_pc, 2))
        {
            return true;
        }
    }
    false
}

/// Detect a boolean withdrawal-request flag check: `SLOAD ... JUMPI -> revert`
/// on a block that is not the `NUMBER`/`TIMESTAMP` delay comparison itself.
fn has_claim_flag_check(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    for &pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let has_sload = slice.iter().any(|insn| insn.opcode.byte == 0x54);
        let has_time = slice
            .iter()
            .any(|insn| matches!(insn.opcode.byte, 0x42 | 0x43));
        if !has_sload || has_time {
            continue;
        }
        let ends_with_jumpi = slice.last().is_some_and(|insn| insn.opcode.byte == 0x57);
        if ends_with_jumpi
            && block
                .edges
                .iter()
                .any(|edge| block_reaches_revert(cfg, edge.target_pc, 2))
        {
            return true;
        }
    }
    false
}

fn has_caller_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    for &pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let has_caller = slice.iter().any(|insn| insn.opcode.byte == 0x33);
        if !has_caller {
            continue;
        }
        let ends_with_jumpi = slice.last().is_some_and(|insn| insn.opcode.byte == 0x57);
        if ends_with_jumpi
            && block
                .edges
                .iter()
                .any(|edge| block_reaches_revert(cfg, edge.target_pc, 2))
        {
            return true;
        }
    }
    false
}

fn has_reentrancy_lock(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    body: &[&Instruction],
    first_call_idx: usize,
) -> bool {
    let has_tload = body.iter().any(|insn| insn.opcode.byte == 0x5c);
    let has_tstore = body.iter().any(|insn| insn.opcode.byte == 0x5d);
    if has_tload && has_tstore {
        return true;
    }

    let sstore_before = body
        .iter()
        .take(first_call_idx)
        .any(|insn| insn.opcode.byte == 0x55);
    let sstore_after = body
        .iter()
        .skip(first_call_idx + 1)
        .any(|insn| insn.opcode.byte == 0x55);
    let sload_guard = has_claim_flag_check(insns, cfg, reachable);
    sstore_before && sstore_after && sload_guard
}

fn function_calls_beacon_deposit(body: &[&Instruction]) -> bool {
    let has_address = body.iter().any(|insn| push_is_beacon_address(insn));
    let has_selector = body
        .iter()
        .any(|insn| pushed_selector4(insn) == Some(SEL_DEPOSIT));
    let has_call = body.iter().any(|insn| insn.opcode.byte == 0xf1);
    has_address && has_selector && has_call
}

fn uses_calldata_credentials(body: &[&Instruction]) -> bool {
    body.iter()
        .any(|insn| matches!(insn.opcode.byte, 0x35 | 0x37))
}

fn analyze_restaking_security(raw_bytecode: &[u8]) -> RestakingSecurityReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);

    let contract_reachable = cfg.reachable_from(0, MAX_BLOCKS_CONTRACT_SCAN);
    let contract_insns = reachable_instruction_refs(&insns, &cfg, &contract_reachable);

    let mut known_selectors: BTreeSet<u32> = BTreeSet::new();
    for insn in &contract_insns {
        if let Some(selector) = pushed_selector4(insn)
            && KNOWN_SELECTORS
                .iter()
                .any(|known| known.selector == selector)
        {
            known_selectors.insert(selector);
        }
    }

    let beacon_deposit_address_detected = contract_insns
        .iter()
        .any(|insn| push_is_beacon_address(insn));
    let beacon_deposit_selector_detected = known_selectors.contains(&SEL_DEPOSIT);
    let eigenlayer_strategy_manager_detected = known_selectors.contains(&SEL_DEPOSIT_INTO_STRATEGY);
    let eigenlayer_delegation_manager_detected = known_selectors.contains(&SEL_QUEUE_WITHDRAWALS)
        || known_selectors.contains(&SEL_QUEUE_WITHDRAWALS_V2)
        || known_selectors.contains(&SEL_COMPLETE_QUEUED_WITHDRAWALS)
        || known_selectors.contains(&SEL_COMPLETE_QUEUED_WITHDRAWALS_V2);

    let has_eigen = eigenlayer_strategy_manager_detected || eigenlayer_delegation_manager_detected;
    let has_withdrawal_queue = known_selectors.iter().any(|selector| {
        KNOWN_SELECTORS.iter().any(|known| {
            known.selector == *selector && known.category == SelectorCategory::WithdrawalQueue
        })
    });
    let has_lst = known_selectors.iter().any(|selector| {
        KNOWN_SELECTORS
            .iter()
            .any(|known| known.selector == *selector && known.category == SelectorCategory::Lst)
    });
    let has_beacon = beacon_deposit_address_detected || beacon_deposit_selector_detected;

    let classification = if has_eigen {
        ContractClassification::EigenLayerRestaking
    } else if has_withdrawal_queue {
        ContractClassification::WithdrawalQueue
    } else if has_lst {
        ContractClassification::LiquidStakingToken
    } else if has_beacon {
        ContractClassification::BeaconStakingPool
    } else {
        ContractClassification::Other
    };

    let mut detected_entrypoints: Vec<EntrypointHit> = known_selectors
        .iter()
        .filter_map(|selector| {
            KNOWN_SELECTORS
                .iter()
                .find(|known| known.selector == *selector)
                .map(|known| EntrypointHit {
                    selector: format!("0x{selector:08x}"),
                    signature: known.signature.to_string(),
                    category: known.category.label().to_string(),
                })
        })
        .collect();
    detected_entrypoints.sort();

    // Function entries come from the public dispatcher recovery. If there is executable code
    // but no recovered dispatcher, analyze PC 0 once so raw/direct snippets stay covered.
    let mut functions: Vec<(String, u32, usize)> = analysis
        .dispatch
        .functions
        .iter()
        .take(MAX_FUNCTIONS_ANALYZED)
        .filter_map(|function| {
            let selector = selector_from_hex(&function.selector)?;
            Some((function.selector.clone(), selector, function.entry_pc))
        })
        .collect();
    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        functions.push(("0x00000000".to_string(), 0, 0));
    }

    let mut findings: Vec<SecurityFinding> = Vec::new();
    for (selector_hex, selector, entry_pc) in &functions {
        let reachable = cfg.reachable_from(*entry_pc, MAX_BLOCKS_PER_FUNCTION);
        let body = reachable_instruction_refs(&insns, &cfg, &reachable);

        if is_claim_selector(*selector) {
            let first_call_idx = body.iter().position(|insn| insn.opcode.byte == 0xf1);
            if let Some(first_call_idx) = first_call_idx {
                let delay_guard = has_delay_guard(&insns, &cfg, &reachable);
                let claim_check = has_claim_flag_check(&insns, &cfg, &reachable);
                let sstore_before = body
                    .iter()
                    .take(first_call_idx)
                    .any(|insn| insn.opcode.byte == 0x55);
                let sstore_after = body
                    .iter()
                    .skip(first_call_idx + 1)
                    .any(|insn| insn.opcode.byte == 0x55);
                let reentrancy_lock =
                    has_reentrancy_lock(&insns, &cfg, &reachable, &body, first_call_idx);

                if !delay_guard {
                    findings.push(SecurityFinding {
                        id: "MissingWithdrawalDelay".to_string(),
                        severity: Severity::High,
                        function_selector: selector_hex.clone(),
                        entry_pc: *entry_pc,
                        detail: "withdrawal claim/complete performs an outbound CALL without a block.number/block.timestamp delay guard".to_string(),
                    });
                }
                if !claim_check || !sstore_before {
                    findings.push(SecurityFinding {
                        id: "MissingWithdrawalDoubleClaimGuard".to_string(),
                        severity: Severity::Critical,
                        function_selector: selector_hex.clone(),
                        entry_pc: *entry_pc,
                        detail: "withdrawal claim/complete lacks both a pre-transfer SLOAD guard and a pre-transfer SSTORE claimed/deleted mark".to_string(),
                    });
                }
                if sstore_after && !reentrancy_lock {
                    findings.push(SecurityFinding {
                        id: "WithdrawalReentrancy".to_string(),
                        severity: Severity::High,
                        function_selector: selector_hex.clone(),
                        entry_pc: *entry_pc,
                        detail: "withdrawal state is written after the outbound CALL without a storage or transient reentrancy lock".to_string(),
                    });
                }
            }
        }

        if function_calls_beacon_deposit(&body)
            && uses_calldata_credentials(&body)
            && !has_caller_guard(&insns, &cfg, &reachable)
        {
            findings.push(SecurityFinding {
                id: "UnprotectedValidatorDeposit".to_string(),
                severity: Severity::Critical,
                function_selector: selector_hex.clone(),
                entry_pc: *entry_pc,
                detail: "public function forwards calldata credentials to the Beacon deposit contract without a CALLER owner/operator guard".to_string(),
            });
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.function_selector.cmp(&b.function_selector))
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
    });
    findings.dedup();

    RestakingSecurityReport {
        schema_version: "restaking-security/v1",
        codehash: analysis.codehash,
        bytecode_len: raw_bytecode.len(),
        classification,
        beacon_deposit_address_detected,
        beacon_deposit_selector_detected,
        eigenlayer_strategy_manager_detected,
        eigenlayer_delegation_manager_detected,
        detected_entrypoints,
        functions_analyzed: functions.len(),
        findings,
    }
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

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(value);
        self
    }

    fn push4(&mut self, value: u32) -> &mut Self {
        self.code.push(0x63);
        self.code.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn push_n(&mut self, bytes: &[u8]) -> &mut Self {
        assert!((1..=32).contains(&bytes.len()));
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.op(0x5f)
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.code.len();
        self.code.push(0x5b);
        self.labels.insert(name.to_string(), pc);
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.code.push(0x61);
        let patch = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((patch, name.to_string()));
        self
    }

    fn jump(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.op(0x56)
    }

    fn jumpi(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.op(0x57)
    }

    fn build(mut self) -> Vec<u8> {
        for (patch, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unresolved asm label {name}"));
            let bytes = u16::try_from(target)
                .unwrap_or_else(|_| panic!("asm target out of range: {target}"))
                .to_be_bytes();
            self.code[patch..patch + 2].copy_from_slice(&bytes);
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(u32, &str)]) {
    asm.op(0x36).push1(4).op(0x10);
    asm.jumpi("dispatch_revert");
    asm.push0().op(0x35).push1(0xe0).op(0x1c);
    for (selector, label) in entries {
        asm.op(0x80).push4(*selector).op(0x14);
        asm.jumpi(label);
    }
    asm.jump("dispatch_revert");
}

fn finish_dispatcher(asm: &mut Asm) {
    asm.label("dispatch_revert").push0().push0().op(0xfd);
}

#[derive(Debug, Clone, Copy, Default)]
struct ClaimSpec {
    delay_guard: bool,
    claim_check: bool,
    mark_before_call: bool,
    mark_after_call: bool,
    storage_reentrancy_lock: bool,
    transient_reentrancy_lock: bool,
}

fn emit_claim_body(asm: &mut Asm, label: &str, spec: ClaimSpec) {
    let revert_label = format!("{label}_revert");
    asm.label(label);

    if spec.storage_reentrancy_lock {
        // require(lock != 2)
        asm.push1(0x10).op(0x54).push1(0x02).op(0x14);
        asm.jumpi(&revert_label);
        // lock = 2
        asm.push1(0x02).push1(0x10).op(0x55);
    }
    if spec.transient_reentrancy_lock {
        // require(tload(lock) == 0)
        asm.push1(0x11).op(0x5c);
        asm.jumpi(&revert_label);
        // tstore(lock, 1)
        asm.push1(0x01).push1(0x11).op(0x5d);
    }
    if spec.delay_guard {
        // require(block.number >= unlock): LT(NUMBER, unlock) -> revert
        asm.push1(0x01).op(0x54).op(0x43).op(0x10);
        asm.jumpi(&revert_label);
    }
    if spec.claim_check {
        // require(claimed[request] == 0)
        asm.push1(0x02).op(0x54);
        asm.jumpi(&revert_label);
    }
    if spec.mark_before_call {
        // claimed = 1
        asm.push1(0x01).push1(0x02).op(0x55);
    }

    // Outbound ETH/token CALL (retSize, retOffset, argsSize, argsOffset, value, to, gas).
    asm.push0()
        .push0()
        .push0()
        .push0()
        .push1(0x01)
        .push1(0x04)
        .op(0x5a)
        .op(0xf1)
        .op(0x50);

    if spec.mark_after_call {
        asm.push1(0x01).push1(0x02).op(0x55);
    }
    if spec.storage_reentrancy_lock {
        asm.push1(0x01).push1(0x10).op(0x55);
    }
    if spec.transient_reentrancy_lock {
        asm.push0().push1(0x11).op(0x5d);
    }
    asm.op(0x00);

    asm.label(&revert_label).push0().push0().op(0xfd);
}

fn build_withdrawal_claim(selector: u32, spec: ClaimSpec) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(selector, "claim")]);
    emit_claim_body(&mut asm, "claim", spec);
    finish_dispatcher(&mut asm);
    asm.build()
}

fn emit_beacon_deposit_body(asm: &mut Asm, label: &str, guarded: bool, address_bytes: &[u8]) {
    let revert_label = format!("{label}_revert");
    asm.label(label);

    if guarded {
        // require(msg.sender == operator)
        asm.op(0x33).push1(0x01).op(0x14).op(0x15);
        asm.jumpi(&revert_label);
    }

    // Read credentials from calldata and stage the deposit selector.
    asm.push1(0x04).op(0x35).op(0x50);
    asm.push4(SEL_DEPOSIT).push0().op(0x52);

    // CALL beaconContract.deposit{value: 1}(...).
    asm.push0()
        .push0()
        .push0()
        .push0()
        .push1(0x01)
        .push_n(address_bytes)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);

    asm.label(&revert_label).push0().push0().op(0xfd);
}

fn build_beacon_deposit(guarded: bool, address_bytes: &[u8]) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(0x1234_5678, "deposit_wrapper")]);
    emit_beacon_deposit_body(&mut asm, "deposit_wrapper", guarded, address_bytes);
    finish_dispatcher(&mut asm);
    asm.build()
}

fn finding_ids(report: &RestakingSecurityReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_exact_keccak256_signatures() {
    for known in KNOWN_SELECTORS {
        let hash = keccak256_hex(known.signature.as_bytes());
        let expected = format!("0x{:08x}", known.selector);
        assert_eq!(
            &hash[..10],
            expected,
            "selector mismatch for {}",
            known.signature
        );
    }
    assert_eq!(format!("{SEL_DEPOSIT:08x}"), "22895118");
    assert_eq!(format!("{SEL_SUBMIT:08x}"), "a1903eab");
    assert!(Severity::Critical < Severity::High);
    assert!(Severity::High < Severity::Medium);
    assert!(Severity::Medium < Severity::Info);
}

#[test]
fn sound_withdrawal_queue_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::WithdrawalQueue
    );
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
    assert!(report.functions_analyzed >= 1);
}

#[test]
fn missing_withdrawal_delay_flags_high() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: false,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::WithdrawalQueue
    );
    assert_eq!(finding_ids(&report), vec!["MissingWithdrawalDelay"]);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].function_selector, "0xf8444436");
}

#[test]
fn missing_double_claim_guard_flags_critical() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: false,
            mark_before_call: false,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn post_call_state_update_flags_reentrancy_and_double_claim() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard", "WithdrawalReentrancy",]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[1].severity, Severity::High);
}

#[test]
fn nonreentrant_locked_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            storage_reentrancy_lock: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn transient_locked_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            transient_reentrancy_lock: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn guarded_beacon_deposit_push20_is_safe() {
    let code = build_beacon_deposit(true, &BEACON_DEPOSIT_ADDRESS);
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(report.beacon_deposit_address_detected);
    assert!(report.beacon_deposit_selector_detected);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn unprotected_beacon_deposit_push16_is_critical() {
    let code = build_beacon_deposit(false, &BEACON_DEPOSIT_ADDRESS[4..]);
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(report.beacon_deposit_address_detected);
    assert_eq!(finding_ids(&report), vec!["UnprotectedValidatorDeposit"]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].function_selector, "0x12345678");
}

#[test]
fn beacon_deposit_address_push_widths_detected() {
    let mut padded32 = [0u8; 32];
    padded32[12..32].copy_from_slice(&BEACON_DEPOSIT_ADDRESS);

    let variants: Vec<&[u8]> = vec![
        &BEACON_DEPOSIT_ADDRESS[4..], // PUSH16
        &BEACON_DEPOSIT_ADDRESS,      // PUSH20
        &padded32,                    // PUSH32
    ];
    for bytes in variants {
        let mut asm = Asm::new();
        asm.push_n(bytes).push4(SEL_DEPOSIT).op(0x00);
        let report = analyze_restaking_security(&asm.build());
        assert!(
            report.beacon_deposit_address_detected,
            "width {} not detected",
            bytes.len()
        );
        assert_eq!(
            report.classification,
            ContractClassification::BeaconStakingPool
        );
        assert!(report.findings.is_empty());
    }
}

#[test]
fn eigenlayer_restaking_entrypoints_detected() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_DEPOSIT_INTO_STRATEGY, "deposit_strategy"),
            (SEL_QUEUE_WITHDRAWALS, "queue"),
            (SEL_COMPLETE_QUEUED_WITHDRAWALS, "complete"),
        ],
    );
    asm.label("deposit_strategy").op(0x00);
    asm.label("queue").op(0x00);
    asm.label("complete").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(
        report.classification,
        ContractClassification::EigenLayerRestaking
    );
    assert!(report.eigenlayer_strategy_manager_detected);
    assert!(report.eigenlayer_delegation_manager_detected);
    assert_eq!(report.detected_entrypoints.len(), 3);
    assert!(report.findings.is_empty());
}

#[test]
fn complete_queued_withdrawals_claim_is_audited() {
    let code = build_withdrawal_claim(
        SEL_COMPLETE_QUEUED_WITHDRAWALS,
        ClaimSpec {
            delay_guard: false,
            claim_check: false,
            mark_before_call: false,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::EigenLayerRestaking
    );
    assert_eq!(
        finding_ids(&report),
        vec![
            "MissingWithdrawalDoubleClaimGuard",
            "MissingWithdrawalDelay",
        ]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[1].severity, Severity::High);
}

#[test]
fn lst_share_conversion_entrypoints_detected() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUBMIT, "submit"),
            (SEL_GET_SHARES_BY_POOLED_ETH, "shares"),
            (SEL_GET_POOLED_ETH_BY_SHARES, "pooled"),
        ],
    );
    asm.label("submit").op(0x00);
    asm.label("shares").op(0x00);
    asm.label("pooled").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(
        report.classification,
        ContractClassification::LiquidStakingToken
    );
    let selectors: Vec<&str> = report
        .detected_entrypoints
        .iter()
        .map(|hit| hit.selector.as_str())
        .collect();
    assert!(selectors.contains(&"0xa1903eab"));
    assert!(selectors.contains(&"0x19208451"));
    assert!(selectors.contains(&"0x7a28fb88"));
    assert!(report.findings.is_empty());
}

#[test]
fn plain_erc20_negative_control() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (0x1816_0ddd, "total_supply"),
            (0x70a0_8231, "balance_of"),
            (0xa905_9cbb, "transfer"),
        ],
    );
    asm.label("total_supply").op(0x00);
    asm.label("balance_of").op(0x00);
    asm.label("transfer").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(report.classification, ContractClassification::Other);
    assert!(report.detected_entrypoints.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn trailing_unreachable_data_section_not_flagged() {
    let mut code = vec![0x00]; // STOP: everything after is unreachable data
    code.extend_from_slice(&[0x6f]);
    code.extend_from_slice(&BEACON_DEPOSIT_ADDRESS[4..]);
    code.extend_from_slice(&[0x63]);
    code.extend_from_slice(&SEL_DEPOSIT.to_be_bytes());
    code.extend_from_slice(&[0x63]);
    code.extend_from_slice(&SEL_CLAIM_WITHDRAWAL.to_be_bytes());
    code.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x60, 0x01, 0x73]);
    code.extend_from_slice(&BEACON_DEPOSIT_ADDRESS);
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);

    let report = analyze_restaking_security(&code);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(!report.beacon_deposit_address_detected);
    assert!(!report.beacon_deposit_selector_detected);
    assert!(report.findings.is_empty());
}

#[test]
fn solidity_metadata_tail_not_flagged() {
    // Executable: STOP. Tail: valid CBOR metadata map {"ipfs": bytes(34)}.
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22]);
    let mut ipfs_digest = [0u8; 34];
    ipfs_digest[0..16].copy_from_slice(&BEACON_DEPOSIT_ADDRESS[4..]);
    ipfs_digest[16..20].copy_from_slice(&SEL_DEPOSIT.to_be_bytes());
    ipfs_digest[20..24].copy_from_slice(&SEL_CLAIM_WITHDRAWAL.to_be_bytes());
    payload.extend_from_slice(&ipfs_digest);

    let mut code = vec![0x00];
    code.extend_from_slice(&payload);
    code.extend_from_slice(&(payload.len() as u16).to_be_bytes());

    let report = analyze_restaking_security(&code);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(!report.beacon_deposit_address_detected);
    assert!(!report.beacon_deposit_selector_detected);
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_bounded_and_safe() {
    let report = analyze_restaking_security(&[]);
    assert_eq!(report.classification, ContractClassification::Other);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.functions_analyzed, 0);
    assert!(report.findings.is_empty());
    assert_eq!(report.codehash, keccak256_hex(&[]));
}

#[test]
fn large_adversarial_bytecode_is_bounded_and_panic_free() {
    let pattern = [
        0xfe, 0x5b, 0x7f, 0xff, 0x35, 0x57, 0x60, 0x00, 0x56, 0x61, 0xff, 0xff, 0x10, 0xfd, 0x00,
        0x5d,
    ];
    let target_len = 24 * 1024;
    let mut code = Vec::with_capacity(target_len);
    for i in 0..target_len {
        code.push(pattern[i % pattern.len()]);
    }

    let start = Instant::now();
    let report = analyze_restaking_security(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, target_len);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(report.findings.is_empty());
}

#[test]
fn report_json_is_deterministic() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: true,
            ..ClaimSpec::default()
        },
    );
    let first = analyze_restaking_security(&code);
    let second = analyze_restaking_security(&code);
    let first_json = serde_json::to_string(&first).expect("serialize report");
    let second_json = serde_json::to_string(&second).expect("serialize report");
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"MissingWithdrawalDoubleClaimGuard\""));
    assert!(first_json.contains("\"WithdrawalReentrancy\""));
    assert!(first_json.contains("\"schema_version\":\"restaking-security/v1\""));
}
