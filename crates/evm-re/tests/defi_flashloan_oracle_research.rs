//! Stage-3 DeFi risk research prototype.
//!
//! Standalone integration test module that identifies flash-loan callback
//! authentication gaps, spot-price oracle manipulation, and arbitrary
//! external-call approval-drain surfaces directly from EVM bytecode.
//!
//! It intentionally reuses public `evm-re` APIs (`analyze_bytecode`,
//! `disassemble`, `ControlFlowGraph`, `DispatchAnalysis`, `SymbolicSummary`)
//! and does not modify any `src/` file so it remains conflict-free with
//! Wave-1 workstream PRs.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::selector::DispatchAnalysis;
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Selector constants
// ---------------------------------------------------------------------------

const SEL_ERC3156_ON_FLASH_LOAN: [u8; 4] = [0x23, 0xe3, 0x0c, 0x8b];
const SEL_AAVE_EXECUTE_OPERATION_ARRAYS: [u8; 4] = [0x92, 0x0f, 0x5c, 0x84];
const SEL_AAVE_EXECUTE_OPERATION_SIMPLE: [u8; 4] = [0x1b, 0x11, 0xd0, 0xff];
const SEL_UNISWAP_V2_CALL: [u8; 4] = [0x10, 0xd1, 0xe8, 0x5c];
const SEL_UNISWAP_V3_FLASH_CALLBACK: [u8; 4] = [0xe9, 0xcb, 0xaf, 0xb0];
const SEL_UNISWAP_V3_SWAP_CALLBACK: [u8; 4] = [0xfa, 0x46, 0x1e, 0x33];
const SEL_UNISWAP_V4_UNLOCK_CALLBACK: [u8; 4] = [0x91, 0xdd, 0x73, 0x46];
const SEL_BALANCER_RECEIVE_FLASH_LOAN: [u8; 4] = [0xf0, 0x4f, 0x27, 0x07];

const SEL_GET_RESERVES: [u8; 4] = [0x09, 0x02, 0xf1, 0xac];
const SEL_SLOT0: [u8; 4] = [0x38, 0x50, 0xc7, 0xbd];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_TOTAL_ASSETS: [u8; 4] = [0x01, 0xe1, 0xd1, 0x14];
const SEL_GET_VIRTUAL_PRICE: [u8; 4] = [0xbb, 0x7b, 0x8b, 0x80];
const SEL_OBSERVE: [u8; 4] = [0x88, 0x3b, 0xdb, 0xfd];
const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];

const SEL_ERC20_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_ERC20_APPROVE: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
const SEL_ERC20_TOTAL_SUPPLY: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];

/// `keccak256("ERC3156FlashBorrower.onFlashLoan")`
const ERC3156_MAGIC: [u8; 32] = [
    0x43, 0x91, 0x48, 0xf0, 0xbb, 0xc6, 0x82, 0xca, 0x07, 0x9e, 0x46, 0xd6, 0xe2, 0xc2, 0xf0, 0xc1,
    0xe3, 0xb8, 0x20, 0xf1, 0xa2, 0x91, 0xb0, 0x69, 0xd8, 0x88, 0x2a, 0xbf, 0x8c, 0xf1, 0x8d, 0xd9,
];

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

/// Ordered severity (`Info < Medium < High < Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleKind {
    SpotPrice,
    Twap,
    Chainlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackProfile {
    pub selector: String,
    pub name: String,
    pub standard: String,
    pub pc: usize,
    pub has_caller_guard: bool,
    pub has_initiator_guard: bool,
    pub expects_initiator: bool,
    pub has_erc3156_magic: bool,
    pub authenticated: bool,
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleSource {
    pub selector: String,
    pub name: String,
    pub kind: OracleKind,
    pub pc: usize,
    pub outbound_call: bool,
    pub feeds_arithmetic: bool,
    pub feeds_state: bool,
    pub timestamp_staleness_checked: bool,
    pub positive_answer_checked: bool,
    pub mitigated_by_twap: bool,
    pub mitigated_by_chainlink: bool,
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    pub severity: Severity,
    pub category: String,
    pub pc: usize,
    pub selector: Option<String>,
    pub detail: String,
}

/// Deterministic, JSON-serializable DeFi risk report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefiRiskReport {
    pub codehash: String,
    pub bytecode_len: usize,
    pub instruction_count: usize,
    pub function_count: usize,
    pub external_call_count: usize,
    pub callbacks: Vec<CallbackProfile>,
    pub oracle_sources: Vec<OracleSource>,
    pub findings: Vec<RiskFinding>,
    pub overall_severity: Option<Severity>,
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

struct CallbackSpec {
    selector: [u8; 4],
    name: &'static str,
    standard: &'static str,
    expects_initiator: bool,
}

const CALLBACK_SPECS: &[CallbackSpec] = &[
    CallbackSpec {
        selector: SEL_ERC3156_ON_FLASH_LOAN,
        name: "onFlashLoan",
        standard: "ERC-3156",
        expects_initiator: true,
    },
    CallbackSpec {
        selector: SEL_AAVE_EXECUTE_OPERATION_ARRAYS,
        name: "executeOperation",
        standard: "Aave V2/V3",
        expects_initiator: true,
    },
    CallbackSpec {
        selector: SEL_AAVE_EXECUTE_OPERATION_SIMPLE,
        name: "executeOperation",
        standard: "Aave simple",
        expects_initiator: true,
    },
    CallbackSpec {
        selector: SEL_UNISWAP_V2_CALL,
        name: "uniswapV2Call",
        standard: "Uniswap V2",
        expects_initiator: true,
    },
    CallbackSpec {
        selector: SEL_UNISWAP_V3_FLASH_CALLBACK,
        name: "uniswapV3FlashCallback",
        standard: "Uniswap V3",
        expects_initiator: false,
    },
    CallbackSpec {
        selector: SEL_UNISWAP_V3_SWAP_CALLBACK,
        name: "uniswapV3SwapCallback",
        standard: "Uniswap V3",
        expects_initiator: false,
    },
    CallbackSpec {
        selector: SEL_UNISWAP_V4_UNLOCK_CALLBACK,
        name: "unlockCallback",
        standard: "Uniswap V4",
        expects_initiator: false,
    },
    CallbackSpec {
        selector: SEL_BALANCER_RECEIVE_FLASH_LOAN,
        name: "receiveFlashLoan",
        standard: "Balancer",
        expects_initiator: false,
    },
];

struct OracleSpec {
    selector: [u8; 4],
    name: &'static str,
    kind: OracleKind,
}

const ORACLE_SPECS: &[OracleSpec] = &[
    OracleSpec {
        selector: SEL_GET_RESERVES,
        name: "getReserves",
        kind: OracleKind::SpotPrice,
    },
    OracleSpec {
        selector: SEL_SLOT0,
        name: "slot0",
        kind: OracleKind::SpotPrice,
    },
    OracleSpec {
        selector: SEL_BALANCE_OF,
        name: "balanceOf",
        kind: OracleKind::SpotPrice,
    },
    OracleSpec {
        selector: SEL_TOTAL_ASSETS,
        name: "totalAssets",
        kind: OracleKind::SpotPrice,
    },
    OracleSpec {
        selector: SEL_GET_VIRTUAL_PRICE,
        name: "get_virtual_price",
        kind: OracleKind::SpotPrice,
    },
    OracleSpec {
        selector: SEL_OBSERVE,
        name: "observe",
        kind: OracleKind::Twap,
    },
    OracleSpec {
        selector: SEL_LATEST_ROUND_DATA,
        name: "latestRoundData",
        kind: OracleKind::Chainlink,
    },
];

/// Run the Stage-3 DeFi risk prototype over raw runtime bytecode.
pub fn analyze_defi_risks(raw_bytecode: &[u8]) -> DefiRiskReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);

    let mut findings = Vec::new();
    let callbacks = analyze_callbacks(&analysis.dispatch, &insns, &cfg, &mut findings);
    let (mut oracle_sources, oracle_findings) = analyze_oracles(&insns);
    findings.extend(oracle_findings);
    findings.extend(find_arbitrary_external_calls(&insns, &cfg));

    let mut callbacks = callbacks;
    callbacks.sort_by(|a, b| a.selector.cmp(&b.selector).then_with(|| a.pc.cmp(&b.pc)));
    oracle_sources.sort_by(|a, b| a.selector.cmp(&b.selector).then_with(|| a.pc.cmp(&b.pc)));
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.selector.cmp(&b.selector))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    findings.dedup();
    let overall_severity = findings.first().map(|f| f.severity);

    DefiRiskReport {
        codehash: analysis.codehash,
        bytecode_len: raw_bytecode.len(),
        instruction_count: insns.len(),
        function_count: analysis.dispatch.functions.len(),
        external_call_count: analysis.symbolic.external_call_count,
        callbacks,
        oracle_sources,
        findings,
        overall_severity,
    }
}

/// Decode a hex bytecode string (with or without `0x`) and analyze it.
pub fn analyze_defi_hex(input: &str) -> Result<DefiRiskReport, String> {
    let raw = decode_hex_bytecode(input).map_err(|err| err.to_string())?;
    Ok(analyze_defi_risks(&raw))
}

fn find_push4_pcs(insns: &[Instruction], selector: [u8; 4]) -> Vec<(usize, usize)> {
    insns
        .iter()
        .enumerate()
        .filter(|(_, insn)| {
            insn.opcode.byte == 0x63 && insn.immediate.as_slice() == selector.as_slice()
        })
        .map(|(idx, insn)| (idx, insn.pc))
        .collect()
}

fn find_outbound_call_after(insns: &[Instruction], push_idx: usize) -> Option<usize> {
    let end = (push_idx + 32).min(insns.len());
    for (j, insn) in insns.iter().enumerate().take(end).skip(push_idx + 1) {
        let b = insn.opcode.byte;
        if b == 0xfa || b == 0xf1 {
            return Some(j);
        }
        if insn.opcode.is_terminator || matches!(b, 0x56 | 0x57 | 0x5b) {
            break;
        }
    }
    None
}

fn has_outbound_selector(insns: &[Instruction], selector: [u8; 4]) -> bool {
    find_push4_pcs(insns, selector)
        .into_iter()
        .any(|(idx, _)| find_outbound_call_after(insns, idx).is_some())
}

fn function_region(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> Vec<Instruction> {
    let reachable = cfg.reachable_from(entry_pc, 1024);
    let mut region = Vec::new();
    for pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            region.extend_from_slice(&insns[block.insn_start..block.insn_end]);
        }
    }
    region
}

fn linear_region(insns: &[Instruction], start_idx: usize, max_insns: usize) -> Vec<Instruction> {
    insns
        .iter()
        .skip(start_idx)
        .take(max_insns)
        .cloned()
        .collect()
}

fn detect_caller_guard(region: &[Instruction]) -> bool {
    for (i, insn) in region.iter().enumerate() {
        if insn.opcode.byte != 0x33 {
            continue;
        }
        let start = i.saturating_sub(4);
        let end = (i + 16).min(region.len());
        let window = &region[start..end];
        let has_compare = window
            .iter()
            .any(|x| matches!(x.opcode.byte, 0x03 | 0x14 | 0x18));
        let has_jumpi = window.iter().any(|x| x.opcode.byte == 0x57);
        let has_trusted_operand = window
            .iter()
            .any(|x| (x.opcode.is_push() && x.immediate.len() >= 10) || x.opcode.byte == 0x54);
        if has_compare && has_jumpi && has_trusted_operand {
            return true;
        }
    }
    false
}

fn detect_initiator_guard(region: &[Instruction]) -> bool {
    for (i, insn) in region.iter().enumerate() {
        if insn.opcode.byte != 0x35 {
            continue;
        }
        let offset_pushed = i > 0
            && region[i - 1].opcode.is_push()
            && region[i - 1]
                .imm_as_u64()
                .is_some_and(|v| (4..=0x400).contains(&v));
        if !offset_pushed {
            continue;
        }
        let end = (i + 16).min(region.len());
        let window = &region[i..end];
        let has_address = window.iter().any(|x| x.opcode.byte == 0x30);
        let has_compare = window
            .iter()
            .any(|x| matches!(x.opcode.byte, 0x03 | 0x14 | 0x18));
        let has_jumpi = window.iter().any(|x| x.opcode.byte == 0x57);
        if has_address && has_compare && has_jumpi {
            return true;
        }
    }
    false
}

fn has_erc3156_magic(region: &[Instruction]) -> bool {
    region.iter().any(|insn| {
        insn.opcode.byte == 0x7f && insn.immediate.as_slice() == ERC3156_MAGIC.as_slice()
    })
}

fn analyze_callbacks(
    dispatch: &DispatchAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    findings: &mut Vec<RiskFinding>,
) -> Vec<CallbackProfile> {
    let mut profiles = Vec::new();
    for spec in CALLBACK_SPECS {
        let selector_hex = format!("0x{}", hex::encode(spec.selector));
        let push_pcs = find_push4_pcs(insns, spec.selector);
        let dispatch_fn = dispatch
            .functions
            .iter()
            .find(|f| f.selector == selector_hex);
        if push_pcs.is_empty() && dispatch_fn.is_none() {
            continue;
        }
        let pc = push_pcs
            .first()
            .map(|(_, pc)| *pc)
            .or_else(|| dispatch_fn.map(|f| f.entry_pc))
            .unwrap_or(0);

        let region = if let Some(func) = dispatch_fn {
            let region = function_region(insns, cfg, func.entry_pc);
            if region.is_empty() {
                insns.to_vec()
            } else {
                region
            }
        } else if let Some((idx, _)) = push_pcs.first() {
            linear_region(insns, *idx, 256)
        } else {
            insns.to_vec()
        };

        let has_caller_guard = detect_caller_guard(&region);
        let has_initiator_guard = detect_initiator_guard(&region);
        let has_magic = has_erc3156_magic(&region);
        let severity = if !has_caller_guard {
            Some(Severity::Critical)
        } else if spec.expects_initiator && !has_initiator_guard {
            Some(Severity::Medium)
        } else {
            None
        };
        let authenticated = severity.is_none();

        if !has_caller_guard {
            findings.push(RiskFinding {
                severity: Severity::Critical,
                category: "unauthenticated_flashloan_callback".to_string(),
                pc,
                selector: Some(selector_hex.clone()),
                detail: format!(
                    "{} ({}) lacks CALLER authentication guard",
                    spec.name, spec.standard
                ),
            });
        } else if spec.expects_initiator && !has_initiator_guard {
            findings.push(RiskFinding {
                severity: Severity::Medium,
                category: "callback_missing_initiator_guard".to_string(),
                pc,
                selector: Some(selector_hex.clone()),
                detail: format!(
                    "{} ({}) checks CALLER but not initiator == address(this)",
                    spec.name, spec.standard
                ),
            });
        }

        profiles.push(CallbackProfile {
            selector: selector_hex,
            name: spec.name.to_string(),
            standard: spec.standard.to_string(),
            pc,
            has_caller_guard,
            has_initiator_guard,
            expects_initiator: spec.expects_initiator,
            has_erc3156_magic: has_magic,
            authenticated,
            severity,
        });
    }
    profiles
}

fn scan_sinks_after_call(insns: &[Instruction], call_idx: usize) -> (bool, bool) {
    let mut feeds_arithmetic = false;
    let mut feeds_state = false;
    let end = (call_idx + 48).min(insns.len());
    for insn in &insns[call_idx + 1..end] {
        let b = insn.opcode.byte;
        if matches!(b, 0x02 | 0x04 | 0x05 | 0x06 | 0x07) {
            feeds_arithmetic = true;
        }
        if matches!(b, 0x55 | 0xf1 | 0xf4) {
            feeds_state = true;
        }
        if insn.opcode.is_terminator {
            break;
        }
    }
    (feeds_arithmetic, feeds_state)
}

fn detect_timestamp_staleness(insns: &[Instruction]) -> bool {
    for (i, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x42 {
            continue;
        }
        let start = i.saturating_sub(4);
        let end = (i + 8).min(insns.len());
        for candidate in &insns[start..end] {
            if matches!(
                candidate.opcode.byte,
                0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14
            ) {
                return true;
            }
        }
    }
    false
}

fn detect_positive_answer_check(insns: &[Instruction]) -> bool {
    for (i, insn) in insns.iter().enumerate() {
        let is_zero_push = insn.opcode.byte == 0x5f
            || (insn.opcode.byte == 0x60 && insn.immediate.first() == Some(&0));
        if !is_zero_push {
            continue;
        }
        let end = (i + 4).min(insns.len());
        for next in &insns[i + 1..end] {
            let b = next.opcode.byte;
            if matches!(b, 0x10..=0x13) {
                return true;
            }
            if !(0x80..=0x9f).contains(&b) {
                break;
            }
        }
    }
    false
}

fn analyze_oracles(insns: &[Instruction]) -> (Vec<OracleSource>, Vec<RiskFinding>) {
    let mut sources = Vec::new();
    let mut findings = Vec::new();

    let has_twap = has_outbound_selector(insns, SEL_OBSERVE);
    let has_chainlink = has_outbound_selector(insns, SEL_LATEST_ROUND_DATA);
    let staleness_checked = has_chainlink && detect_timestamp_staleness(insns);
    let positive_checked = has_chainlink && detect_positive_answer_check(insns);
    let validated_chainlink = has_chainlink && staleness_checked && positive_checked;

    for spec in ORACLE_SPECS {
        let selector_hex = format!("0x{}", hex::encode(spec.selector));
        for (push_idx, push_pc) in find_push4_pcs(insns, spec.selector) {
            let Some(call_idx) = find_outbound_call_after(insns, push_idx) else {
                continue;
            };
            let (feeds_arithmetic, feeds_state) = scan_sinks_after_call(insns, call_idx);
            let (source_staleness, source_positive) = if spec.kind == OracleKind::Chainlink {
                (staleness_checked, positive_checked)
            } else {
                (false, false)
            };
            let (severity, mitigated_by_twap, mitigated_by_chainlink) = match spec.kind {
                OracleKind::SpotPrice => {
                    let mitigated_by_twap = has_twap;
                    let mitigated_by_chainlink = validated_chainlink;
                    let feeds_sink = feeds_arithmetic || feeds_state;
                    if feeds_sink && !mitigated_by_twap && !mitigated_by_chainlink {
                        findings.push(RiskFinding {
                            severity: Severity::High,
                            category: "spot_price_manipulation".to_string(),
                            pc: push_pc,
                            selector: Some(selector_hex.clone()),
                            detail: format!(
                                "{} spot price feeds downstream DIV/MUL/state sink without TWAP or validated Chainlink",
                                spec.name
                            ),
                        });
                        (
                            Some(Severity::High),
                            mitigated_by_twap,
                            mitigated_by_chainlink,
                        )
                    } else {
                        (None, mitigated_by_twap, mitigated_by_chainlink)
                    }
                }
                OracleKind::Chainlink => {
                    let ok = staleness_checked && positive_checked;
                    let sev = if ok { None } else { Some(Severity::Medium) };
                    (sev, has_twap, validated_chainlink)
                }
                OracleKind::Twap => (None, true, false),
            };

            sources.push(OracleSource {
                selector: selector_hex.clone(),
                name: spec.name.to_string(),
                kind: spec.kind,
                pc: push_pc,
                outbound_call: true,
                feeds_arithmetic,
                feeds_state,
                timestamp_staleness_checked: source_staleness,
                positive_answer_checked: source_positive,
                mitigated_by_twap,
                mitigated_by_chainlink,
                severity,
            });
        }
    }

    if has_chainlink {
        let chainlink_pc = sources
            .iter()
            .filter(|s| s.kind == OracleKind::Chainlink)
            .map(|s| s.pc)
            .min()
            .unwrap_or(0);
        let selector = format!("0x{}", hex::encode(SEL_LATEST_ROUND_DATA));
        if !staleness_checked {
            findings.push(RiskFinding {
                severity: Severity::Medium,
                category: "chainlink_staleness_unchecked".to_string(),
                pc: chainlink_pc,
                selector: Some(selector.clone()),
                detail: "latestRoundData result is not checked against block.timestamp".to_string(),
            });
        }
        if !positive_checked {
            findings.push(RiskFinding {
                severity: Severity::Medium,
                category: "chainlink_answer_unchecked".to_string(),
                pc: chainlink_pc,
                selector: Some(selector),
                detail: "latestRoundData answer is not validated as positive".to_string(),
            });
        }
    }

    (sources, findings)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taint {
    Clean,
    Calldata,
    Unknown,
}

fn pop_taint(stack: &mut Vec<Taint>) -> Taint {
    stack.pop().unwrap_or(Taint::Unknown)
}

fn propagate_taint(inputs: &[Taint]) -> Taint {
    if inputs.contains(&Taint::Calldata) {
        Taint::Calldata
    } else if inputs.contains(&Taint::Unknown) {
        Taint::Unknown
    } else {
        Taint::Clean
    }
}

fn find_arbitrary_external_calls(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<RiskFinding> {
    let mut findings = Vec::new();
    for block in cfg.blocks.values() {
        let mut stack: Vec<Taint> = Vec::new();
        let mut calldata_copy_seen = false;

        for insn in &insns[block.insn_start..block.insn_end] {
            let b = insn.opcode.byte;
            match b {
                0x5f..=0x7f => stack.push(Taint::Clean),
                0x35 => {
                    // CALLDATALOAD: user-controlled scalar/address
                    let _offset = pop_taint(&mut stack);
                    stack.push(Taint::Calldata);
                }
                0x37 => {
                    // CALLDATACOPY writes user-controlled bytes into memory
                    let _dest = pop_taint(&mut stack);
                    let _offset = pop_taint(&mut stack);
                    let _size = pop_taint(&mut stack);
                    calldata_copy_seen = true;
                }
                0x80..=0x8f => {
                    let depth = (b - 0x80) as usize;
                    let value = if stack.len() > depth {
                        stack[stack.len() - 1 - depth]
                    } else {
                        Taint::Unknown
                    };
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = (b - 0x90 + 1) as usize;
                    let len = stack.len();
                    if len > depth {
                        stack.swap(len - 1, len - 1 - depth);
                    }
                }
                0x50 => {
                    let _ = pop_taint(&mut stack);
                }
                0xf1 => {
                    let gas = pop_taint(&mut stack);
                    let target = pop_taint(&mut stack);
                    let value = pop_taint(&mut stack);
                    let in_offset = pop_taint(&mut stack);
                    let in_size = pop_taint(&mut stack);
                    let out_offset = pop_taint(&mut stack);
                    let out_size = pop_taint(&mut stack);
                    let _ =
                        propagate_taint(&[gas, value, in_offset, in_size, out_offset, out_size]);
                    if target == Taint::Calldata && calldata_copy_seen {
                        findings.push(RiskFinding {
                            severity: Severity::Critical,
                            category: "arbitrary_external_call_approval_drain".to_string(),
                            pc: insn.pc,
                            selector: None,
                            detail: "CALL target from calldata with calldata-copied payload"
                                .to_string(),
                        });
                    }
                    stack.push(Taint::Unknown);
                }
                0xf4 => {
                    let gas = pop_taint(&mut stack);
                    let target = pop_taint(&mut stack);
                    let in_offset = pop_taint(&mut stack);
                    let in_size = pop_taint(&mut stack);
                    let out_offset = pop_taint(&mut stack);
                    let out_size = pop_taint(&mut stack);
                    let _ = propagate_taint(&[gas, in_offset, in_size, out_offset, out_size]);
                    if target == Taint::Calldata && calldata_copy_seen {
                        findings.push(RiskFinding {
                            severity: Severity::Critical,
                            category: "arbitrary_external_call_approval_drain".to_string(),
                            pc: insn.pc,
                            selector: None,
                            detail:
                                "DELEGATECALL target from calldata with calldata-copied payload"
                                    .to_string(),
                        });
                    }
                    stack.push(Taint::Unknown);
                }
                0xfa => {
                    for _ in 0..6 {
                        let _ = pop_taint(&mut stack);
                    }
                    stack.push(Taint::Unknown);
                }
                _ => {
                    let mut popped = Vec::with_capacity(insn.opcode.inputs as usize);
                    for _ in 0..insn.opcode.inputs {
                        popped.push(pop_taint(&mut stack));
                    }
                    let result = propagate_taint(&popped);
                    for _ in 0..insn.opcode.outputs {
                        stack.push(result);
                    }
                }
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Test bytecode assembler helpers
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push(&mut self, immediate: &[u8]) {
        assert!(
            (1..=32).contains(&immediate.len()),
            "PUSH immediate must be 1..=32 bytes"
        );
        self.code.push(0x5f + immediate.len() as u8);
        self.code.extend_from_slice(immediate);
    }

    fn push_u8(&mut self, value: u8) {
        self.push(&[value]);
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.push(&value);
    }

    fn push20(&mut self, value: [u8; 20]) {
        self.push(&value);
    }

    fn push32(&mut self, value: [u8; 32]) {
        self.push(&value);
    }

    fn push2_label(&mut self, label: &'static str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.fixups.push((pos, label));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn jumpdest(&mut self, label: &'static str) {
        self.labels.insert(label, self.code.len());
        self.op(0x5b);
    }

    fn emit_dispatch(&mut self, entries: &[([u8; 4], &'static str)]) {
        self.op(0x5f); // PUSH0
        self.op(0x35); // CALLDATALOAD
        self.push_u8(0xe0);
        self.op(0x1c); // SHR -> 4-byte selector
        for (selector, label) in entries {
            self.op(0x80); // DUP1
            self.push4(*selector);
            self.op(0x14); // EQ
            self.push2_label(label);
            self.op(0x57); // JUMPI
        }
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd); // fallback revert
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let bytes = u16::try_from(target).expect("label pc exceeds PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&bytes.to_be_bytes());
        }
        self.code
    }
}

fn single_body_contract(selector: [u8; 4], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_dispatch(&[(selector, "body")]);
    asm.jumpdest("body");
    body(&mut asm);
    asm.finish()
}

fn emit_caller_guard(asm: &mut Asm, ok_label: &'static str) {
    asm.op(0x33); // CALLER
    asm.push20([0xaa; 20]);
    asm.op(0x14); // EQ
    asm.push2_label(ok_label);
    asm.op(0x57); // JUMPI
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    asm.jumpdest(ok_label);
}

fn emit_initiator_guard(asm: &mut Asm, ok_label: &'static str) {
    asm.push_u8(0x04); // initiator is the first argument after selector
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x30); // ADDRESS
    asm.op(0x14); // EQ
    asm.push2_label(ok_label);
    asm.op(0x57); // JUMPI
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    asm.jumpdest(ok_label);
}

fn emit_outbound_selector_call(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u8(0xe0);
    asm.op(0x1b); // SHL
    asm.op(0x5f);
    asm.op(0x52); // MSTORE
    asm.push_u8(0x20);
    asm.op(0x5f);
    asm.push_u8(0x04);
    asm.op(0x5f);
    asm.push20([0x22; 20]);
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP success flag
}

fn emit_return_data_to_div_sstore(asm: &mut Asm) {
    asm.push_u8(0x20);
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0x3e); // RETURNDATACOPY
    asm.op(0x5f);
    asm.op(0x51); // MLOAD
    asm.push_u8(0x02);
    asm.op(0x04); // DIV
    asm.push_u8(0x01);
    asm.op(0x55); // SSTORE
}

fn emit_spot_price_vulnerable_body(asm: &mut Asm, selector: [u8; 4]) {
    emit_outbound_selector_call(asm, selector);
    emit_return_data_to_div_sstore(asm);
    asm.op(0x00);
}

fn emit_chainlink_body(asm: &mut Asm, with_staleness: bool, with_positive_check: bool) {
    emit_outbound_selector_call(asm, SEL_LATEST_ROUND_DATA);
    asm.push_u8(0x20);
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0x3e); // RETURNDATACOPY
    asm.op(0x5f);
    asm.op(0x51); // MLOAD -> answer on stack
    if with_positive_check {
        asm.op(0x5f); // PUSH0
        asm.op(0x81); // DUP2
        asm.op(0x11); // GT -> answer > 0 pattern
        asm.op(0x50); // POP
    }
    if with_staleness {
        asm.op(0x42); // TIMESTAMP
        asm.push_u8(0x3c); // 60 seconds staleness window
        asm.op(0x11); // GT
        asm.op(0x50); // POP
    }
    asm.op(0x00);
}

fn emit_arbitrary_call_body(asm: &mut Asm, delegatecall: bool) {
    // Copy user-controlled payload from calldata into memory.
    asm.push_u8(0x24);
    asm.push_u8(0x04);
    asm.op(0x5f);
    asm.op(0x37); // CALLDATACOPY
    if delegatecall {
        asm.op(0x5f); // outSize
        asm.op(0x5f); // outOffset
        asm.push_u8(0x24); // inSize
        asm.op(0x5f); // inOffset
        asm.push_u8(0x04);
        asm.op(0x35); // CALLDATALOAD -> tainted target
        asm.op(0x5a); // GAS
        asm.op(0xf4); // DELEGATECALL
    } else {
        asm.op(0x5f); // outSize
        asm.op(0x5f); // outOffset
        asm.push_u8(0x24); // inSize
        asm.op(0x5f); // inOffset
        asm.op(0x5f); // value
        asm.push_u8(0x04);
        asm.op(0x35); // CALLDATALOAD -> tainted target
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL
    }
    asm.op(0x50);
    asm.op(0x00);
}

fn emit_fixed_target_call_body(asm: &mut Asm) {
    // User-controlled payload bytes are copied, but the target is a fixed token.
    asm.push_u8(0x24);
    asm.push_u8(0x04);
    asm.op(0x5f);
    asm.op(0x37); // CALLDATACOPY
    asm.op(0x5f); // outSize
    asm.op(0x5f); // outOffset
    asm.push_u8(0x24); // inSize
    asm.op(0x5f); // inOffset
    asm.op(0x5f); // value
    asm.push20([0x33; 20]); // fixed ERC20 target
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50);
    asm.op(0x00);
}

// ---------------------------------------------------------------------------
// Tests: flash-loan callback authentication
// ---------------------------------------------------------------------------

#[test]
fn unauthenticated_erc3156_callback_is_critical() {
    let raw = single_body_contract(SEL_ERC3156_ON_FLASH_LOAN, |a| {
        a.push32(ERC3156_MAGIC);
        a.push_u8(0x20);
        a.op(0x5f);
        a.op(0xf3); // RETURN magic
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.callbacks.len(), 1);
    let cb = &report.callbacks[0];
    assert_eq!(cb.name, "onFlashLoan");
    assert_eq!(cb.standard, "ERC-3156");
    assert!(!cb.has_caller_guard);
    assert!(!cb.authenticated);
    assert!(cb.has_erc3156_magic);
    assert_eq!(cb.severity, Some(Severity::Critical));
    assert_eq!(report.overall_severity, Some(Severity::Critical));
    assert!(report.findings.iter().any(|f| {
        f.severity == Severity::Critical && f.category == "unauthenticated_flashloan_callback"
    }));
}

#[test]
fn unauthenticated_uniswap_v3_flash_callback_is_critical() {
    let raw = single_body_contract(SEL_UNISWAP_V3_FLASH_CALLBACK, |a| {
        a.op(0x00);
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.callbacks.len(), 1);
    let cb = &report.callbacks[0];
    assert_eq!(cb.name, "uniswapV3FlashCallback");
    assert_eq!(cb.standard, "Uniswap V3");
    assert!(!cb.has_caller_guard);
    assert!(!cb.authenticated);
    assert_eq!(report.overall_severity, Some(Severity::Critical));
}

#[test]
fn guarded_erc3156_callback_is_safe() {
    let raw = single_body_contract(SEL_ERC3156_ON_FLASH_LOAN, |a| {
        emit_caller_guard(a, "caller_ok");
        emit_initiator_guard(a, "init_ok");
        a.push32(ERC3156_MAGIC);
        a.push_u8(0x20);
        a.op(0x5f);
        a.op(0xf3);
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.callbacks.len(), 1);
    let cb = &report.callbacks[0];
    assert!(cb.has_caller_guard);
    assert!(cb.has_initiator_guard);
    assert!(cb.authenticated);
    assert!(cb.has_erc3156_magic);
    assert_eq!(cb.severity, None);
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);
}

#[test]
fn caller_guard_without_initiator_guard_is_medium() {
    let raw = single_body_contract(SEL_ERC3156_ON_FLASH_LOAN, |a| {
        emit_caller_guard(a, "caller_ok");
        a.op(0x00);
    });
    let report = analyze_defi_risks(&raw);
    let cb = &report.callbacks[0];
    assert!(cb.has_caller_guard);
    assert!(!cb.has_initiator_guard);
    assert!(!cb.authenticated);
    assert_eq!(cb.severity, Some(Severity::Medium));
    assert!(report.findings.iter().any(
        |f| f.category == "callback_missing_initiator_guard" && f.severity == Severity::Medium
    ));
}

#[test]
fn detects_uniswap_v4_unlock_and_balancer_receive_flash_loan() {
    for (selector, expected_name, expected_standard) in [
        (
            SEL_UNISWAP_V4_UNLOCK_CALLBACK,
            "unlockCallback",
            "Uniswap V4",
        ),
        (
            SEL_BALANCER_RECEIVE_FLASH_LOAN,
            "receiveFlashLoan",
            "Balancer",
        ),
    ] {
        let raw = single_body_contract(selector, |a| {
            emit_caller_guard(a, "caller_ok");
            a.op(0x00);
        });
        let report = analyze_defi_risks(&raw);
        assert_eq!(report.callbacks.len(), 1);
        let cb = &report.callbacks[0];
        assert_eq!(cb.name, expected_name);
        assert_eq!(cb.standard, expected_standard);
        assert!(cb.has_caller_guard);
        assert!(cb.authenticated);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn detects_aave_and_uniswap_callback_selectors() {
    let cases: [([u8; 4], &str, bool); 5] = [
        (SEL_AAVE_EXECUTE_OPERATION_ARRAYS, "executeOperation", true),
        (SEL_AAVE_EXECUTE_OPERATION_SIMPLE, "executeOperation", true),
        (SEL_UNISWAP_V2_CALL, "uniswapV2Call", true),
        (SEL_UNISWAP_V3_SWAP_CALLBACK, "uniswapV3SwapCallback", false),
        (
            SEL_UNISWAP_V3_FLASH_CALLBACK,
            "uniswapV3FlashCallback",
            false,
        ),
    ];
    for (selector, expected_name, needs_initiator) in cases {
        let raw = single_body_contract(selector, |a| {
            emit_caller_guard(a, "caller_ok");
            if needs_initiator {
                emit_initiator_guard(a, "init_ok");
            }
            a.op(0x00);
        });
        let report = analyze_defi_risks(&raw);
        assert_eq!(report.callbacks.len(), 1);
        let cb = &report.callbacks[0];
        assert_eq!(cb.name, expected_name);
        assert_eq!(cb.expects_initiator, needs_initiator);
        assert!(cb.has_caller_guard);
        assert!(cb.authenticated);
        assert!(report.findings.is_empty());
    }
}

// ---------------------------------------------------------------------------
// Tests: spot-price oracle manipulation
// ---------------------------------------------------------------------------

#[test]
fn get_reserves_feeding_div_and_sstore_without_safeguard_is_high() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_spot_price_vulnerable_body(a, SEL_GET_RESERVES);
    });
    let report = analyze_defi_risks(&raw);
    assert!(report.callbacks.is_empty());
    assert_eq!(report.oracle_sources.len(), 1);
    let src = &report.oracle_sources[0];
    assert_eq!(src.name, "getReserves");
    assert_eq!(src.kind, OracleKind::SpotPrice);
    assert!(src.outbound_call);
    assert!(src.feeds_arithmetic);
    assert!(src.feeds_state);
    assert_eq!(src.severity, Some(Severity::High));
    assert_eq!(report.overall_severity, Some(Severity::High));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::High && f.category == "spot_price_manipulation")
    );
}

#[test]
fn detects_all_spot_price_selectors() {
    for (selector, expected_name) in [
        (SEL_GET_RESERVES, "getReserves"),
        (SEL_SLOT0, "slot0"),
        (SEL_BALANCE_OF, "balanceOf"),
        (SEL_TOTAL_ASSETS, "totalAssets"),
        (SEL_GET_VIRTUAL_PRICE, "get_virtual_price"),
    ] {
        let raw = single_body_contract(SEL_ERC20_APPROVE, |a| {
            emit_spot_price_vulnerable_body(a, selector);
        });
        let report = analyze_defi_risks(&raw);
        assert_eq!(
            report.oracle_sources.len(),
            1,
            "expected one source for {expected_name}"
        );
        let src = &report.oracle_sources[0];
        assert_eq!(src.name, expected_name);
        assert_eq!(src.kind, OracleKind::SpotPrice);
        assert!(src.feeds_arithmetic);
        assert!(src.feeds_state);
        assert_eq!(src.severity, Some(Severity::High));
    }
}

#[test]
fn twap_observe_mitigates_spot_price_high_finding() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_outbound_selector_call(a, SEL_GET_RESERVES);
        emit_return_data_to_div_sstore(a);
        emit_outbound_selector_call(a, SEL_OBSERVE);
        a.op(0x00);
    });
    let report = analyze_defi_risks(&raw);
    let spot = report
        .oracle_sources
        .iter()
        .find(|s| s.name == "getReserves")
        .expect("getReserves source");
    assert!(spot.mitigated_by_twap);
    assert_eq!(spot.severity, None);
    assert!(
        report
            .oracle_sources
            .iter()
            .any(|s| s.kind == OracleKind::Twap && s.name == "observe")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.category == "spot_price_manipulation")
    );
    assert!(report.findings.is_empty());
}

#[test]
fn chainlink_with_staleness_and_positive_answer_checks_is_safe() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_chainlink_body(a, true, true);
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.oracle_sources.len(), 1);
    let src = &report.oracle_sources[0];
    assert_eq!(src.kind, OracleKind::Chainlink);
    assert!(src.timestamp_staleness_checked);
    assert!(src.positive_answer_checked);
    assert_eq!(src.severity, None);
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);
}

#[test]
fn stale_unchecked_chainlink_is_medium() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_chainlink_body(a, false, true);
    });
    let report = analyze_defi_risks(&raw);
    let src = &report.oracle_sources[0];
    assert_eq!(src.kind, OracleKind::Chainlink);
    assert!(!src.timestamp_staleness_checked);
    assert!(src.positive_answer_checked);
    assert_eq!(src.severity, Some(Severity::Medium));
    assert_eq!(report.overall_severity, Some(Severity::Medium));
    assert!(
        report.findings.iter().any(
            |f| f.category == "chainlink_staleness_unchecked" && f.severity == Severity::Medium
        )
    );
}

#[test]
fn chainlink_without_positive_answer_check_is_medium() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_chainlink_body(a, true, false);
    });
    let report = analyze_defi_risks(&raw);
    let src = &report.oracle_sources[0];
    assert!(src.timestamp_staleness_checked);
    assert!(!src.positive_answer_checked);
    assert_eq!(src.severity, Some(Severity::Medium));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == "chainlink_answer_unchecked" && f.severity == Severity::Medium)
    );
}

// ---------------------------------------------------------------------------
// Tests: arbitrary external call / approval drain
// ---------------------------------------------------------------------------

#[test]
fn calldata_target_and_calldata_payload_call_is_critical() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_arbitrary_call_body(a, false);
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.overall_severity, Some(Severity::Critical));
    assert!(report.external_call_count >= 1);
    assert!(report.findings.iter().any(|f| {
        f.severity == Severity::Critical && f.category == "arbitrary_external_call_approval_drain"
    }));
}

#[test]
fn calldata_target_and_calldata_payload_delegatecall_is_critical() {
    let raw = single_body_contract(SEL_ERC20_APPROVE, |a| {
        emit_arbitrary_call_body(a, true);
    });
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.overall_severity, Some(Severity::Critical));
    assert!(report.findings.iter().any(|f| {
        f.severity == Severity::Critical
            && f.category == "arbitrary_external_call_approval_drain"
            && f.detail.contains("DELEGATECALL")
    }));
}

#[test]
fn fixed_target_erc20_transfer_call_is_safe() {
    let raw = single_body_contract(SEL_ERC20_TRANSFER, |a| {
        emit_fixed_target_call_body(a);
    });
    let report = analyze_defi_risks(&raw);
    assert!(report.external_call_count >= 1);
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);
}

// ---------------------------------------------------------------------------
// Tests: negative controls, adversarial input, determinism
// ---------------------------------------------------------------------------

#[test]
fn plain_erc20_token_has_zero_defi_findings() {
    let mut asm = Asm::new();
    asm.emit_dispatch(&[
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_ERC20_TRANSFER, "transfer"),
        (SEL_ERC20_APPROVE, "approve"),
        (SEL_ERC20_TOTAL_SUPPLY, "total_supply"),
    ]);

    asm.jumpdest("balance_of");
    asm.op(0x5f);
    asm.op(0x54); // SLOAD
    asm.op(0x5f);
    asm.op(0x52); // MSTORE
    asm.push_u8(0x20);
    asm.op(0x5f);
    asm.op(0xf3); // RETURN

    asm.jumpdest("transfer");
    asm.push_u8(0x04);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x33); // CALLER
    asm.op(0x55); // SSTORE
    asm.push_u8(0x01);
    asm.op(0x00); // STOP

    asm.jumpdest("approve");
    asm.push_u8(0x05);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x55); // SSTORE
    asm.op(0xa3); // LOG3
    asm.op(0x00);

    asm.jumpdest("total_supply");
    asm.op(0x5f);
    asm.op(0x54); // SLOAD
    asm.op(0x00);

    let raw = asm.finish();
    let report = analyze_defi_risks(&raw);
    assert_eq!(report.function_count, 4);
    assert_eq!(report.external_call_count, 0);
    assert!(report.callbacks.is_empty());
    assert!(report.oracle_sources.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);
}

#[test]
fn empty_bytecode_is_clean() {
    let report = analyze_defi_risks(&[]);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.instruction_count, 0);
    assert!(report.callbacks.is_empty());
    assert!(report.oracle_sources.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_and_panic_free() {
    const TARGET: usize = 24 * 1024;
    let mut raw = Vec::with_capacity(TARGET + 64);
    while raw.len() < TARGET {
        raw.push(0x63);
        raw.extend_from_slice(&SEL_GET_RESERVES);
        raw.extend_from_slice(&[0x5f, 0x52, 0x5f, 0x5f, 0x5f, 0x5f, 0xfa, 0x50]);
        raw.extend_from_slice(&[0x5f, 0x51, 0x60, 0x02, 0x04, 0x60, 0x01, 0x55]);
        raw.extend_from_slice(&[0x5b, 0x00]);
        raw.push(0x63);
        raw.extend_from_slice(&SEL_ERC3156_ON_FLASH_LOAN);
        raw.extend_from_slice(&[0x5f, 0x5f, 0xfd]);
        raw.extend_from_slice(&[0x5b, 0x60, 0x80, 0x35, 0x37, 0xf4, 0xfe]);
    }
    raw.truncate(TARGET);
    assert_eq!(raw.len(), TARGET);

    let started = Instant::now();
    let report = analyze_defi_risks(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, TARGET);
    assert!(report.instruction_count > 0);
    assert!(report.codehash.starts_with("0x"));
    assert!(report.findings.len() <= TARGET);
    assert!(report.overall_severity.is_some());
}

#[test]
fn deterministic_json_report_and_hex_entrypoint() {
    let raw = single_body_contract(SEL_ERC3156_ON_FLASH_LOAN, |a| {
        // Unauthenticated callback + spot-price manipulation + arbitrary call.
        emit_outbound_selector_call(a, SEL_GET_RESERVES);
        emit_return_data_to_div_sstore(a);
        emit_arbitrary_call_body(a, false);
    });
    let report_a = analyze_defi_risks(&raw);
    let report_b = analyze_defi_risks(&raw);
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.overall_severity, Some(Severity::Critical));
    assert!(report_a.findings.len() >= 3);

    // Findings must be severity-ranked (Critical before High before Medium before Info).
    let severities: Vec<&str> = report_a
        .findings
        .iter()
        .map(|f| match f.severity {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Info => "Info",
        })
        .collect();
    let mut sorted = severities.clone();
    sorted.sort_by_key(|s| match *s {
        "Info" => 0,
        "Medium" => 1,
        "High" => 2,
        _ => 3,
    });
    sorted.reverse();
    assert_eq!(severities, sorted);

    let json_a = serde_json::to_string(&report_a).expect("serialize report");
    let json_b = serde_json::to_string(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    let round_trip: DefiRiskReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(round_trip, report_a);

    let hex = format!("0x{}", hex::encode(&raw));
    let from_hex = analyze_defi_hex(&hex).expect("hex analysis");
    assert_eq!(from_hex, report_a);
    assert!(analyze_defi_hex("zz").is_err());
}
