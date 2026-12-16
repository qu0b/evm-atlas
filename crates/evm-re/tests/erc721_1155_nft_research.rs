//! Stage-3 research prototype: NFT, multi-token, royalty, and token-bound-account
//! security analyzer operating directly on runtime EVM bytecode.
//!
//! This integration test is intentionally standalone: it only uses public `evm-re`
//! APIs (`disasm`, `cfg`, `metadata`, `selector`, `keccak256_hex`) so it remains
//! conflict-free with ongoing engine work.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Canonical selectors and ERC-165 interface IDs.
// ---------------------------------------------------------------------------

const SEL_SUPPORTS_INTERFACE: u32 = 0x01ff_c9a7;

// ERC-721
const SEL_BALANCE_OF: u32 = 0x70a0_8231;
const SEL_OWNER_OF: u32 = 0x6352_211e;
const SEL_TRANSFER_FROM: u32 = 0x23b8_72dd;
const SEL_SAFE_TRANSFER_FROM: u32 = 0x4284_2e0e;
const SEL_SAFE_TRANSFER_FROM_DATA: u32 = 0xb88d_4fde;
const SEL_APPROVE: u32 = 0x095e_a7b3;
const SEL_GET_APPROVED: u32 = 0x0818_12fc;
const SEL_SET_APPROVAL_FOR_ALL: u32 = 0xa22c_b465;
const SEL_IS_APPROVED_FOR_ALL: u32 = 0xe985_e9c5;
const SEL_NAME: u32 = 0x06fd_de03;
const SEL_SYMBOL: u32 = 0x95d8_9b41;
const SEL_TOKEN_URI: u32 = 0xc87b_56dd;
const SEL_TOTAL_SUPPLY: u32 = 0x1816_0ddd;
const SEL_TOKEN_BY_INDEX: u32 = 0x4f6c_cce7;
const SEL_TOKEN_OF_OWNER_BY_INDEX: u32 = 0x2f74_5c59;

// ERC-1155
const SEL_BALANCE_OF_1155: u32 = 0x00fd_d58e;
const SEL_BALANCE_OF_BATCH: u32 = 0x4e12_73f4;
const SEL_SAFE_TRANSFER_FROM_1155: u32 = 0xf242_432a;
const SEL_SAFE_BATCH_TRANSFER_FROM: u32 = 0x2eb2_c2d6;
const SEL_URI: u32 = 0x0e89_341c;

// ERC-2981
const SEL_ROYALTY_INFO: u32 = 0x2a55_205a;
const SEL_SET_DEFAULT_ROYALTY: u32 = 0x0463_4d8d;
const SEL_SET_TOKEN_ROYALTY: u32 = 0x5944_c753;
const SEL_DELETE_DEFAULT_ROYALTY: u32 = 0xaa1b_103f;
const SEL_RESET_TOKEN_ROYALTY: u32 = 0x8a61_6bc0;
const SEL_SET_ROYALTY: u32 = 0x8f2f_c60b;
const SEL_SET_ROYALTY_INFO: u32 = 0x02fa_7c47;
const SEL_SET_ROYALTIES: u32 = 0xc21b_471b;
const SEL_SET_ROYALTY_INFO_U256: u32 = 0xe2e7_84d5;
const SEL_SET_DEFAULT_ROYALTY_U256: u32 = 0xd8d0_45b4;
const SEL_SET_FEE: u32 = 0xae27_5dce;
const SEL_SET_ROYALTY_FEE: u32 = 0x31fa_afb4;
const SEL_SET_ROYALTY_RECEIVER: u32 = 0x8dc2_51e3;
const SEL_SET_ROYALTY_3: u32 = 0x80c8_d690;
const SEL_SET_MUTABLE_ROYALTY: u32 = 0x553b_11b4;

// ERC-6551 Token Bound Account
const SEL_TBA_TOKEN: u32 = 0xfc0c_546a;
const SEL_TBA_STATE: u32 = 0xc19d_93fb;
const SEL_TBA_IS_VALID_SIGNER: u32 = 0x523e_3260;

// NFT receiver callbacks (outbound calls)
const SEL_ON_ERC721_RECEIVED: u32 = 0x150b_7a02;
const SEL_ON_ERC1155_RECEIVED: u32 = 0xf23a_6e61;
const SEL_ON_ERC1155_BATCH_RECEIVED: u32 = 0xbc19_7c81;

// Common mint entrypoint (used in tests; not required for detection)
const SEL_SAFE_MINT: u32 = 0xa144_8194;

// ERC-20 negative control selectors
const SEL_ERC20_TRANSFER: u32 = 0xa905_9cbb;
const SEL_ERC20_TRANSFER_FROM: u32 = 0x23b8_72dd; // same signature as ERC-721 transferFrom
const SEL_ERC20_APPROVE: u32 = 0x095e_a7b3; // same signature as ERC-721 approve
const SEL_ERC20_ALLOWANCE: u32 = 0xdd62_ed3e;

const ERC165_ID: u32 = 0x01ff_c9a7;
const ERC721_ID: u32 = 0x80ac_58cd;
const ERC721_METADATA_ID: u32 = 0x5b5e_139f;
const ERC721_ENUMERABLE_ID: u32 = 0x780e_9d63;
const ERC1155_ID: u32 = 0xd9b6_7a26;
const ERC1155_METADATA_URI_ID: u32 = 0x0e89_341c;
const ERC2981_ID: u32 = 0x2a55_205a;
const ERC4906_ID: u32 = 0x4906_4906;

const INTERFACE_NAMES: &[(u32, &str)] = &[
    (ERC165_ID, "ERC165"),
    (ERC721_ID, "ERC721"),
    (ERC721_METADATA_ID, "ERC721Metadata"),
    (ERC721_ENUMERABLE_ID, "ERC721Enumerable"),
    (ERC1155_ID, "ERC1155"),
    (ERC1155_METADATA_URI_ID, "ERC1155MetadataURI"),
    (ERC2981_ID, "ERC2981"),
    (ERC4906_ID, "ERC4906MetadataUpdate"),
];

const ERC721_REQUIRED: &[u32] = &[
    SEL_BALANCE_OF,
    SEL_OWNER_OF,
    SEL_SAFE_TRANSFER_FROM,
    SEL_SAFE_TRANSFER_FROM_DATA,
    SEL_TRANSFER_FROM,
    SEL_APPROVE,
    SEL_SET_APPROVAL_FOR_ALL,
    SEL_GET_APPROVED,
    SEL_IS_APPROVED_FOR_ALL,
];

const ERC721_METADATA_REQUIRED: &[u32] = &[SEL_NAME, SEL_SYMBOL, SEL_TOKEN_URI];

const ERC721_ENUMERABLE_REQUIRED: &[u32] = &[
    SEL_TOTAL_SUPPLY,
    SEL_TOKEN_BY_INDEX,
    SEL_TOKEN_OF_OWNER_BY_INDEX,
];

const ERC1155_REQUIRED: &[u32] = &[
    SEL_BALANCE_OF_1155,
    SEL_BALANCE_OF_BATCH,
    SEL_SAFE_TRANSFER_FROM_1155,
    SEL_SAFE_BATCH_TRANSFER_FROM,
    SEL_SET_APPROVAL_FOR_ALL,
    SEL_IS_APPROVED_FOR_ALL,
];

const ERC1155_METADATA_REQUIRED: &[u32] = &[SEL_URI];

const ROYALTY_SETTERS: &[(u32, &str)] = &[
    (SEL_SET_DEFAULT_ROYALTY, "setDefaultRoyalty(address,uint96)"),
    (
        SEL_SET_TOKEN_ROYALTY,
        "setTokenRoyalty(uint256,address,uint96)",
    ),
    (SEL_DELETE_DEFAULT_ROYALTY, "deleteDefaultRoyalty()"),
    (SEL_RESET_TOKEN_ROYALTY, "resetTokenRoyalty(uint256)"),
    (SEL_SET_ROYALTY, "setRoyalty(address,uint96)"),
    (SEL_SET_ROYALTY_INFO, "setRoyaltyInfo(address,uint96)"),
    (SEL_SET_ROYALTIES, "setRoyalties(address,uint96)"),
    (SEL_SET_ROYALTY_INFO_U256, "setRoyaltyInfo(address,uint256)"),
    (
        SEL_SET_DEFAULT_ROYALTY_U256,
        "setDefaultRoyalty(address,uint256)",
    ),
    (SEL_SET_FEE, "setFee(uint96)"),
    (SEL_SET_ROYALTY_FEE, "setRoyaltyFee(uint96)"),
    (SEL_SET_ROYALTY_RECEIVER, "setRoyaltyReceiver(address)"),
    (SEL_SET_ROYALTY_3, "setRoyalty(uint256,address,uint96)"),
    (SEL_SET_MUTABLE_ROYALTY, "setMutableRoyalty(address,uint96)"),
];

const CALLBACKS: &[(u32, &str)] = &[
    (SEL_ON_ERC721_RECEIVED, "onERC721Received"),
    (SEL_ON_ERC1155_RECEIVED, "onERC1155Received"),
    (SEL_ON_ERC1155_BATCH_RECEIVED, "onERC1155BatchReceived"),
];

const TRANSFER_FUNCTIONS: &[u32] = &[
    SEL_TRANSFER_FROM,
    SEL_SAFE_TRANSFER_FROM,
    SEL_SAFE_TRANSFER_FROM_DATA,
    SEL_SAFE_TRANSFER_FROM_1155,
    SEL_SAFE_BATCH_TRANSFER_FROM,
];

const MAX_REACHABLE_BLOCKS: usize = 1024;
const MAX_CALLBACK_CALL_WINDOW: usize = 48;

// ---------------------------------------------------------------------------
// Deterministic report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NftStandard {
    Erc721,
    Erc1155,
    Erc6551Tba,
    NonNft,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Info => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SupportedInterface {
    /// Lowercase `0x` + 8 hex chars.
    pub id: String,
    /// Canonical standard interface name.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub function: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_pcs: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftSecurityReport {
    pub schema_version: u32,
    pub standard: NftStandard,
    pub codehash: String,
    pub raw_len: usize,
    pub recovered_selectors: Vec<String>,
    pub supported_interfaces: Vec<SupportedInterface>,
    pub royalty_info_present: bool,
    pub token_bound_account: bool,
    pub findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Analyzer helpers
// ---------------------------------------------------------------------------

fn selector_hex(sel: u32) -> String {
    format!("0x{sel:08x}")
}

fn parse_selector_hex(s: &str) -> Option<u32> {
    let raw = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if raw.len() != 8 {
        return None;
    }
    u32::from_str_radix(raw, 16).ok()
}

fn interface_name(id: u32) -> Option<&'static str> {
    INTERFACE_NAMES
        .iter()
        .find_map(|(known, name)| (*known == id).then_some(*name))
}

fn required_selectors_for(id: u32) -> Option<(&'static str, &'static [u32])> {
    match id {
        ERC165_ID => Some(("ERC165", &[SEL_SUPPORTS_INTERFACE])),
        ERC721_ID => Some(("ERC721", ERC721_REQUIRED)),
        ERC721_METADATA_ID => Some(("ERC721Metadata", ERC721_METADATA_REQUIRED)),
        ERC721_ENUMERABLE_ID => Some(("ERC721Enumerable", ERC721_ENUMERABLE_REQUIRED)),
        ERC1155_ID => Some(("ERC1155", ERC1155_REQUIRED)),
        ERC1155_METADATA_URI_ID => Some(("ERC1155MetadataURI", ERC1155_METADATA_REQUIRED)),
        ERC2981_ID => Some(("ERC2981", &[SEL_ROYALTY_INFO])),
        // ERC-4906 is event-only: no function selectors are required.
        ERC4906_ID => None,
        _ => None,
    }
}

fn push_matches_u32(insn: &Instruction, value: u32) -> bool {
    insn.opcode.is_push() && insn.imm_as_u64() == Some(u64::from(value))
}

fn push_matches_any_callback(insn: &Instruction) -> bool {
    CALLBACKS
        .iter()
        .any(|(sel, _)| push_matches_u32(insn, *sel))
}

/// Collect instructions in statically reachable CFG blocks from `entry_pc`, sorted by PC.
/// Unreachable code/data tails are deliberately excluded to prevent data-section false positives.
fn reachable_insns<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> Vec<&'a Instruction> {
    let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    let mut out = Vec::new();
    for pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                out.push(insn);
            }
        }
    }
    out
}

fn extract_supported_interfaces(
    entries: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<SupportedInterface> {
    let Some(&entry_pc) = entries.get(&SEL_SUPPORTS_INTERFACE) else {
        return Vec::new();
    };
    let mut ids = BTreeSet::new();
    for insn in reachable_insns(insns, cfg, entry_pc) {
        if !insn.opcode.is_push() {
            continue;
        }
        if let Some(value) = insn.imm_as_u64()
            && let Ok(id) = u32::try_from(value)
            && interface_name(id).is_some()
        {
            ids.insert(id);
        }
    }
    ids.into_iter()
        .map(|id| SupportedInterface {
            id: selector_hex(id),
            name: interface_name(id).unwrap_or("Unknown").to_string(),
        })
        .collect()
}

fn check_interface_spoofing(
    supported: &[SupportedInterface],
    selectors: &BTreeSet<u32>,
    findings: &mut Vec<Finding>,
) {
    for iface in supported {
        let Some(id) = parse_selector_hex(&iface.id) else {
            continue;
        };
        let Some((name, required)) = required_selectors_for(id) else {
            continue;
        };
        let missing: Vec<String> = required
            .iter()
            .filter(|sel| !selectors.contains(sel))
            .map(|sel| selector_hex(*sel))
            .collect();
        if !missing.is_empty() {
            findings.push(Finding {
                code: "SpoofedErc165Interface".to_string(),
                severity: Severity::High,
                function: selector_hex(SEL_SUPPORTS_INTERFACE),
                detail: format!(
                    "supportsInterface claims {name} ({}) but is missing required selectors: {}",
                    iface.id,
                    missing.join(", ")
                ),
                evidence_pcs: Vec::new(),
            });
        }
    }
}

/// Locate a selector constant followed within a bounded window by an outbound `CALL`.
fn find_callback_call(insns: &[&Instruction], selector: u32) -> Option<(usize, usize)> {
    for (idx, insn) in insns.iter().enumerate() {
        if !push_matches_u32(insn, selector) {
            continue;
        }
        let limit = (idx + 1 + MAX_CALLBACK_CALL_WINDOW).min(insns.len());
        for candidate in &insns[idx + 1..limit] {
            if candidate.opcode.byte == 0xf1 {
                return Some((insn.pc, candidate.pc));
            }
        }
    }
    None
}

/// Return the nearest preceding static PUSH value (used to approximate a storage slot).
fn previous_push_u64(insns: &[&Instruction], idx: usize) -> Option<u64> {
    let start = idx.saturating_sub(3);
    for insn in insns[start..idx].iter().rev() {
        if insn.opcode.is_push() {
            return insn.imm_as_u64();
        }
    }
    None
}

/// Heuristic reentrancy lock detection: transient `TLOAD`/`TSTORE` guard or the classic
/// `SLOAD -> ISZERO -> JUMPI -> REVERT` storage guard with a matching pre-call `SSTORE`
/// acquire of the same static slot.
fn has_reentrancy_lock(insns: &[&Instruction], call_pc: usize) -> bool {
    if insns
        .iter()
        .any(|insn| insn.pc < call_pc && matches!(insn.opcode.byte, 0x5c | 0x5d))
    {
        return true;
    }

    for (idx, insn) in insns.iter().enumerate() {
        if insn.pc >= call_pc {
            break;
        }
        if insn.opcode.byte != 0x54 {
            // SLOAD
            continue;
        }
        let sload_slot = previous_push_u64(insns, idx);

        let iszero_idx = (idx + 1..(idx + 5).min(insns.len())).find(|&j| {
            if insns[j].pc >= call_pc {
                return false;
            }
            insns[j].opcode.byte == 0x15
        });
        let Some(zi) = iszero_idx else {
            continue;
        };

        let jumpi_idx = (zi + 1..(zi + 5).min(insns.len())).find(|&j| {
            if insns[j].pc >= call_pc {
                return false;
            }
            insns[j].opcode.byte == 0x57
        });
        let Some(ji) = jumpi_idx else {
            continue;
        };

        let revert_near = insns[ji + 1..(ji + 4).min(insns.len())]
            .iter()
            .any(|i| i.opcode.byte == 0xfd);
        if !revert_near {
            continue;
        }

        for (k, candidate) in insns.iter().enumerate() {
            if candidate.pc >= call_pc {
                break;
            }
            if candidate.opcode.byte != 0x55 {
                continue;
            }
            let sstore_slot = previous_push_u64(insns, k);
            let slot_matches = match (sload_slot, sstore_slot) {
                (Some(a), Some(b)) => a == b,
                // Unknown stack-derived slot: still accept the guard pattern if an SSTORE
                // acquisition occurs before the callback.
                _ => true,
            };
            if slot_matches {
                return true;
            }
        }
    }
    false
}

fn analyze_callbacks(
    function_sel: u32,
    function_insns: &[&Instruction],
    findings: &mut Vec<Finding>,
) {
    for &(callback_sel, callback_name) in CALLBACKS {
        let Some((_selector_pc, call_pc)) = find_callback_call(function_insns, callback_sel) else {
            continue;
        };
        let post_update = function_insns
            .iter()
            .find(|insn| insn.pc > call_pc && insn.opcode.byte == 0x55);
        let Some(sstore) = post_update else {
            continue;
        };
        if has_reentrancy_lock(function_insns, call_pc) {
            continue;
        }
        findings.push(Finding {
            code: "CallbackBeforeStateUpdate".to_string(),
            severity: Severity::High,
            function: selector_hex(function_sel),
            detail: format!(
                "outbound {callback_name} call at pc 0x{:x} precedes SSTORE at pc 0x{:x} without a reentrancy lock",
                call_pc, sstore.pc
            ),
            evidence_pcs: vec![call_pc, sstore.pc],
        });
    }
}

/// True when every statically reachable path from `entry_pc` terminates in REVERT/INVALID
/// and at least one revert is present.
fn function_always_reverts(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> bool {
    let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    if reachable.is_empty() {
        return false;
    }
    let mut saw_revert = false;
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        if slice
            .iter()
            .any(|insn| matches!(insn.opcode.byte, 0xfd | 0xfe))
        {
            saw_revert = true;
        }
        if block.ends_with_return || block.ends_with_stop {
            return false;
        }
        if block.edges.is_empty() && !block.ends_with_revert {
            return false;
        }
    }
    saw_revert
}

fn analyze_soulbound(
    entries: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    nft_context: bool,
    findings: &mut Vec<Finding>,
) {
    if !nft_context {
        return;
    }
    for &sel in TRANSFER_FUNCTIONS {
        let Some(&entry_pc) = entries.get(&sel) else {
            continue;
        };
        if function_always_reverts(insns, cfg, entry_pc) {
            findings.push(Finding {
                code: "SoulboundNonTransferable".to_string(),
                severity: Severity::High,
                function: selector_hex(sel),
                detail: "transfer entrypoint unconditionally reverts (soulbound / non-transferable token)"
                    .to_string(),
                evidence_pcs: vec![entry_pc],
            });
        }
    }
}

fn analyze_royalty(
    entries: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    royalty_info_present: bool,
    findings: &mut Vec<Finding>,
) {
    if !royalty_info_present {
        return;
    }
    for &(sel, name) in ROYALTY_SETTERS {
        let Some(&entry_pc) = entries.get(&sel) else {
            continue;
        };
        if function_always_reverts(insns, cfg, entry_pc) {
            continue;
        }
        let function_insns = reachable_insns(insns, cfg, entry_pc);
        if !function_insns.iter().any(|insn| insn.opcode.byte == 0x55) {
            continue;
        }
        findings.push(Finding {
            code: "RoyaltyMutableSetter".to_string(),
            severity: Severity::Medium,
            function: selector_hex(sel),
            detail: format!("mutable royalty setter {name} writes storage"),
            evidence_pcs: vec![entry_pc],
        });
        // A standard ERC-2981 setter bounds the numerator by 10000 basis points.
        let has_cap_constant = function_insns.iter().any(|insn| {
            insn.opcode.is_push()
                && matches!(insn.imm_as_u64(), Some(10_000) | Some(1_000) | Some(100))
        });
        if !has_cap_constant {
            findings.push(Finding {
                code: "RoyaltyUncapped".to_string(),
                severity: Severity::Medium,
                function: selector_hex(sel),
                detail: format!("royalty setter {name} does not enforce a basis-point cap"),
                evidence_pcs: vec![entry_pc],
            });
        }
    }
}

fn analyze_operator_filter(
    entries: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    findings: &mut Vec<Finding>,
) {
    for &sel in TRANSFER_FUNCTIONS {
        let Some(&entry_pc) = entries.get(&sel) else {
            continue;
        };
        let function_insns = reachable_insns(insns, cfg, entry_pc);
        for (idx, insn) in function_insns.iter().enumerate() {
            if insn.opcode.byte != 0xf1 {
                continue;
            }
            let window_start = idx.saturating_sub(MAX_CALLBACK_CALL_WINDOW);
            let is_callback_call = function_insns[window_start..idx]
                .iter()
                .any(|prev| push_matches_any_callback(prev));
            if !is_callback_call {
                findings.push(Finding {
                    code: "OperatorFilterExternalCall".to_string(),
                    severity: Severity::Medium,
                    function: selector_hex(sel),
                    detail: format!(
                        "transfer entrypoint performs an external CALL hook at pc 0x{:x}",
                        insn.pc
                    ),
                    evidence_pcs: vec![insn.pc],
                });
                break;
            }
        }
    }
}

fn has_any_selector(selectors: &BTreeSet<u32>, wanted: &[u32]) -> bool {
    wanted.iter().any(|sel| selectors.contains(sel))
}

/// Analyze raw runtime bytecode and produce a deterministic NFT security report.
pub fn analyze_nft_security(raw_bytecode: &[u8]) -> NftSecurityReport {
    let codehash = evm_re::keccak256_hex(raw_bytecode);
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut entries: BTreeMap<u32, usize> = BTreeMap::new();
    for function in &dispatch.functions {
        if let Some(sel) = parse_selector_hex(&function.selector) {
            entries.entry(sel).or_insert(function.entry_pc);
        }
    }
    let selectors: BTreeSet<u32> = entries.keys().copied().collect();

    let supported_interfaces = extract_supported_interfaces(&entries, &insns, &cfg);
    let deductible_ids: BTreeSet<u32> = supported_interfaces
        .iter()
        .filter_map(|iface| parse_selector_hex(&iface.id))
        .collect();

    let royalty_info_present = selectors.contains(&SEL_ROYALTY_INFO);
    let token_bound_account = selectors.contains(&SEL_TBA_TOKEN)
        && selectors.contains(&SEL_TBA_STATE)
        && selectors.contains(&SEL_TBA_IS_VALID_SIGNER);

    let erc1155_markers = has_any_selector(
        &selectors,
        &[
            SEL_BALANCE_OF_1155,
            SEL_BALANCE_OF_BATCH,
            SEL_SAFE_TRANSFER_FROM_1155,
            SEL_SAFE_BATCH_TRANSFER_FROM,
            SEL_URI,
        ],
    ) || deductible_ids.contains(&ERC1155_ID);
    let erc721_markers = has_any_selector(
        &selectors,
        &[
            SEL_OWNER_OF,
            SEL_TOKEN_URI,
            SEL_SAFE_TRANSFER_FROM,
            SEL_SAFE_TRANSFER_FROM_DATA,
            SEL_GET_APPROVED,
            SEL_TOKEN_BY_INDEX,
            SEL_TOKEN_OF_OWNER_BY_INDEX,
        ],
    ) || deductible_ids.contains(&ERC721_ID);

    let standard = if token_bound_account {
        NftStandard::Erc6551Tba
    } else if erc1155_markers {
        NftStandard::Erc1155
    } else if erc721_markers {
        NftStandard::Erc721
    } else {
        NftStandard::NonNft
    };

    let mut findings = Vec::new();
    check_interface_spoofing(&supported_interfaces, &selectors, &mut findings);

    for (&sel, &entry_pc) in &entries {
        let function_insns = reachable_insns(&insns, &cfg, entry_pc);
        analyze_callbacks(sel, &function_insns, &mut findings);
    }

    let nft_context = standard != NftStandard::NonNft || erc721_markers || erc1155_markers;
    analyze_soulbound(&entries, &insns, &cfg, nft_context, &mut findings);
    analyze_royalty(&entries, &insns, &cfg, royalty_info_present, &mut findings);
    analyze_operator_filter(&entries, &insns, &cfg, &mut findings);

    if token_bound_account {
        findings.push(Finding {
            code: "Erc6551TokenBoundAccount".to_string(),
            severity: Severity::Info,
            function: selector_hex(SEL_TBA_TOKEN),
            detail: format!(
                "ERC-6551 Token Bound Account markers detected: token() {}, state() {}, isValidSigner() {}",
                selector_hex(SEL_TBA_TOKEN),
                selector_hex(SEL_TBA_STATE),
                selector_hex(SEL_TBA_IS_VALID_SIGNER)
            ),
            evidence_pcs: Vec::new(),
        });
    }

    findings.sort_by(|a, b| {
        (
            a.severity.rank(),
            &a.code,
            &a.function,
            &a.detail,
            &a.evidence_pcs,
        )
            .cmp(&(
                b.severity.rank(),
                &b.code,
                &b.function,
                &b.detail,
                &b.evidence_pcs,
            ))
    });
    findings.dedup();

    let recovered_selectors: Vec<String> = selectors.iter().map(|sel| selector_hex(*sel)).collect();

    NftSecurityReport {
        schema_version: 1,
        standard,
        codehash,
        raw_len: raw_bytecode.len(),
        recovered_selectors,
        supported_interfaces,
        royalty_info_present,
        token_bound_account,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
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

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.op(0x5f)
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.op(0x60).op(value)
    }

    fn push2(&mut self, value: u16) -> &mut Self {
        self.op(0x61)
            .op((value >> 8) as u8)
            .op((value & 0xff) as u8)
    }

    fn push4(&mut self, selector: u32) -> &mut Self {
        self.op(0x63).raw(&selector.to_be_bytes())
    }

    fn jumpdest(&mut self, label: &str) -> &mut Self {
        self.labels.insert(label.to_string(), self.code.len());
        self.op(0x5b)
    }

    fn push2_label(&mut self, label: &str) -> &mut Self {
        self.op(0x61);
        let offset = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((offset, label.to_string()));
        self
    }

    fn resolve_absolute(&self, base_pc: usize) -> Vec<u8> {
        let mut out = self.code.clone();
        for (offset, label) in &self.fixups {
            let target = self
                .labels
                .get(label)
                .copied()
                .map(|rel| base_pc + rel)
                .unwrap_or(0);
            let target = u16::try_from(target).unwrap_or(0xffff);
            out[*offset] = (target >> 8) as u8;
            out[*offset + 1] = (target & 0xff) as u8;
        }
        out
    }
}

const HEADER_LEN: usize = 13;
const SELECTOR_STUB_LEN: usize = 11;
const REVERT_BLOCK: [u8; 4] = [0x5b, 0x5f, 0x5f, 0xfd];

/// Build a dispatcher-style runtime bytecode from `(selector, body)` function specs.
fn build_contract(functions: &[(u32, Asm)]) -> Vec<u8> {
    let n = functions.len();
    let revert_pc = (HEADER_LEN + n * SELECTOR_STUB_LEN) as u16;
    let mut body_base = HEADER_LEN + n * SELECTOR_STUB_LEN + REVERT_BLOCK.len();
    let mut bodies: Vec<(u16, Vec<u8>)> = Vec::with_capacity(n);
    for (_, body) in functions {
        let body_pc = body_base as u16;
        // Body starts at JUMPDEST inserted by the builder; labels are relative to code after it.
        let resolved = body.resolve_absolute(body_base + 1);
        body_base += 1 + resolved.len();
        bodies.push((body_pc, resolved));
    }

    let mut code = Vec::with_capacity(body_base);
    // Header: CALLDATASIZE < 4 -> revert; selector = CALLDATALOAD(0) >> 224
    code.extend_from_slice(&[
        0x36,
        0x60,
        0x04,
        0x10,
        0x61,
        (revert_pc >> 8) as u8,
        (revert_pc & 0xff) as u8,
        0x57,
        0x5f,
        0x35,
        0x60,
        0xe0,
        0x1c,
    ]);
    // Selector comparison stubs: DUP1; PUSH4 sel; EQ; PUSH2 body; JUMPI
    for (i, (sel, _)) in functions.iter().enumerate() {
        let body_pc = bodies[i].0;
        code.push(0x80);
        code.push(0x63);
        code.extend_from_slice(&sel.to_be_bytes());
        code.push(0x14);
        code.push(0x61);
        code.push((body_pc >> 8) as u8);
        code.push((body_pc & 0xff) as u8);
        code.push(0x57);
    }
    code.extend_from_slice(&REVERT_BLOCK);
    for (_, resolved) in bodies {
        code.push(0x5b);
        code.extend_from_slice(&resolved);
    }
    debug_assert_eq!(code.len(), body_base);
    code
}

// Body building helpers -----------------------------------------------------

fn simple_return() -> Asm {
    let mut body = Asm::new();
    body.push1(0x20)
        .push0()
        .op(0x52) // MSTORE(0, 0x20)
        .push1(0x20)
        .push0()
        .op(0xf3); // RETURN(0, 0x20)
    body
}

fn revert_body() -> Asm {
    let mut body = Asm::new();
    body.push0().push0().op(0xfd);
    body
}

fn sstore_body(slot: u8, value: u8) -> Asm {
    let mut body = Asm::new();
    body.push1(value).push1(slot).op(0x55);
    body.push0().push0().op(0xf3);
    body
}

fn supports_interface_body(ids: &[u32]) -> Asm {
    let mut body = Asm::new();
    for id in ids {
        body.push4(*id).op(0x50); // PUSH4 id; POP
    }
    body.push1(0x01).push0().op(0x52);
    body.push1(0x20).push0().op(0xf3);
    body
}

fn callback_body(callback_sel: u32, sstore_before: bool, sstore_after: bool) -> Asm {
    let mut body = Asm::new();
    if sstore_before {
        body.push1(0x01).push1(0x05).op(0x55);
    }
    body.push4(callback_sel);
    for _ in 0..7 {
        body.push0();
    }
    body.op(0xf1).op(0x50); // CALL; POP
    if sstore_after {
        body.push1(0x01).push1(0x05).op(0x55);
    }
    body.push0().push0().op(0xf3);
    body
}

fn locked_callback_body(callback_sel: u32) -> Asm {
    let mut body = Asm::new();
    // if (lock != 0) revert;
    body.push0()
        .op(0x54) // SLOAD slot 0
        .op(0x15) // ISZERO
        .push2_label("unlocked")
        .op(0x57); // JUMPI
    body.push0().push0().op(0xfd); // REVERT
    body.jumpdest("unlocked");
    // lock = 1
    body.push1(0x01).push0().op(0x55);
    // outbound receiver callback
    body.push4(callback_sel);
    for _ in 0..7 {
        body.push0();
    }
    body.op(0xf1).op(0x50);
    // post-callback state update (would be vulnerable without the lock)
    body.push1(0x01).push1(0x05).op(0x55);
    // lock = 0
    body.push0().push0().op(0x55);
    body.push0().push0().op(0xf3);
    body
}

fn transient_locked_callback_body(callback_sel: u32) -> Asm {
    let mut body = Asm::new();
    body.push0()
        .op(0x5c) // TLOAD slot 0
        .op(0x15) // ISZERO
        .op(0x15) // placeholder guard shape
        .op(0x50) // POP
        .push1(0x01)
        .push0()
        .op(0x5d); // TSTORE slot 0 = 1
    body.push4(callback_sel);
    for _ in 0..7 {
        body.push0();
    }
    body.op(0xf1).op(0x50);
    body.push1(0x01).push1(0x05).op(0x55);
    body.push0().push0().op(0x5d);
    body.push0().push0().op(0xf3);
    body
}

fn operator_filter_body() -> Asm {
    let mut body = Asm::new();
    body.push4(0x1234_5678); // external registry call payload selector
    for _ in 0..7 {
        body.push0();
    }
    body.op(0xf1).op(0x50);
    body.push0().push0().op(0xf3);
    body
}

fn capped_royalty_setter_body() -> Asm {
    let mut body = Asm::new();
    // if (fee > 10000) revert;
    body.push2(10_000).op(0x11).push2_label("ok").op(0x57);
    body.push0().push0().op(0xfd);
    body.jumpdest("ok");
    body.push1(0x03).push1(0x00).op(0x55);
    body.push0().push0().op(0xf3);
    body
}

fn full_erc721_functions() -> Vec<(u32, Asm)> {
    vec![
        (
            SEL_SUPPORTS_INTERFACE,
            supports_interface_body(&[
                ERC165_ID,
                ERC721_ID,
                ERC721_METADATA_ID,
                ERC721_ENUMERABLE_ID,
            ]),
        ),
        (SEL_BALANCE_OF, simple_return()),
        (SEL_OWNER_OF, simple_return()),
        (SEL_TRANSFER_FROM, sstore_body(0x01, 0x01)),
        (
            SEL_SAFE_TRANSFER_FROM,
            callback_body(SEL_ON_ERC721_RECEIVED, true, false),
        ),
        (
            SEL_SAFE_TRANSFER_FROM_DATA,
            callback_body(SEL_ON_ERC721_RECEIVED, true, false),
        ),
        (SEL_APPROVE, sstore_body(0x02, 0x01)),
        (SEL_GET_APPROVED, simple_return()),
        (SEL_SET_APPROVAL_FOR_ALL, sstore_body(0x03, 0x01)),
        (SEL_IS_APPROVED_FOR_ALL, simple_return()),
        (SEL_NAME, simple_return()),
        (SEL_SYMBOL, simple_return()),
        (SEL_TOKEN_URI, simple_return()),
        (SEL_TOTAL_SUPPLY, simple_return()),
        (SEL_TOKEN_BY_INDEX, simple_return()),
        (SEL_TOKEN_OF_OWNER_BY_INDEX, simple_return()),
    ]
}

fn full_erc1155_functions() -> Vec<(u32, Asm)> {
    vec![
        (
            SEL_SUPPORTS_INTERFACE,
            supports_interface_body(&[ERC165_ID, ERC1155_ID, ERC1155_METADATA_URI_ID]),
        ),
        (SEL_BALANCE_OF_1155, simple_return()),
        (SEL_BALANCE_OF_BATCH, simple_return()),
        (
            SEL_SAFE_TRANSFER_FROM_1155,
            callback_body(SEL_ON_ERC1155_RECEIVED, true, false),
        ),
        (
            SEL_SAFE_BATCH_TRANSFER_FROM,
            callback_body(SEL_ON_ERC1155_BATCH_RECEIVED, true, false),
        ),
        (SEL_SET_APPROVAL_FOR_ALL, sstore_body(0x03, 0x01)),
        (SEL_IS_APPROVED_FOR_ALL, simple_return()),
        (SEL_URI, simple_return()),
    ]
}

fn plain_erc20_functions() -> Vec<(u32, Asm)> {
    vec![
        (SEL_TOTAL_SUPPLY, simple_return()),
        (SEL_BALANCE_OF, simple_return()),
        (SEL_ERC20_TRANSFER, sstore_body(0x01, 0x01)),
        (SEL_ERC20_TRANSFER_FROM, sstore_body(0x01, 0x01)),
        (SEL_ERC20_APPROVE, sstore_body(0x02, 0x01)),
        (SEL_ERC20_ALLOWANCE, simple_return()),
    ]
}

fn finding_codes(report: &NftSecurityReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.code.as_str()).collect()
}

fn count_code(report: &NftSecurityReport, code: &str) -> usize {
    report.findings.iter().filter(|f| f.code == code).count()
}

fn find_finding<'a>(report: &'a NftSecurityReport, code: &str) -> Option<&'a Finding> {
    report.findings.iter().find(|f| f.code == code)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn canonical_selectors_and_interface_ids_match_keccak256() {
    let selector_of = |sig: &str| -> u32 {
        let hash = evm_re::keccak256_hex(sig.as_bytes());
        let hex = hash.strip_prefix("0x").unwrap();
        u32::from_str_radix(&hex[..8], 16).unwrap()
    };

    assert_eq!(
        selector_of("supportsInterface(bytes4)"),
        SEL_SUPPORTS_INTERFACE
    );
    assert_eq!(
        selector_of("royaltyInfo(uint256,uint256)"),
        SEL_ROYALTY_INFO
    );
    assert_eq!(selector_of("royaltyInfo(uint256,uint256)"), ERC2981_ID);
    assert_eq!(
        selector_of("safeTransferFrom(address,address,uint256)"),
        SEL_SAFE_TRANSFER_FROM
    );
    assert_eq!(
        selector_of("transferFrom(address,address,uint256)"),
        SEL_TRANSFER_FROM
    );
    assert_eq!(
        selector_of("balanceOf(address,uint256)"),
        SEL_BALANCE_OF_1155
    );
    assert_eq!(selector_of("uri(uint256)"), SEL_URI);
    assert_eq!(selector_of("token()"), SEL_TBA_TOKEN);
    assert_eq!(selector_of("state()"), SEL_TBA_STATE);
    assert_eq!(
        selector_of("isValidSigner(address,bytes)"),
        SEL_TBA_IS_VALID_SIGNER
    );
    assert_eq!(
        selector_of("onERC721Received(address,address,uint256,bytes)"),
        SEL_ON_ERC721_RECEIVED
    );
    assert_eq!(
        selector_of("onERC1155Received(address,address,uint256,uint256,bytes)"),
        SEL_ON_ERC1155_RECEIVED
    );
    assert_eq!(
        selector_of("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"),
        SEL_ON_ERC1155_BATCH_RECEIVED
    );
    assert_eq!(
        selector_of("setDefaultRoyalty(address,uint96)"),
        SEL_SET_DEFAULT_ROYALTY
    );
    assert_eq!(selector_of("safeMint(address,uint256)"), SEL_SAFE_MINT);

    // ERC-165 interface IDs are XORs of the interface function selectors.
    let xor = |selectors: &[u32]| selectors.iter().fold(0u32, |acc, sel| acc ^ sel);
    assert_eq!(xor(ERC721_REQUIRED), ERC721_ID);
    assert_eq!(xor(ERC721_METADATA_REQUIRED), ERC721_METADATA_ID);
    assert_eq!(xor(ERC721_ENUMERABLE_REQUIRED), ERC721_ENUMERABLE_ID);
    assert_eq!(xor(ERC1155_REQUIRED), ERC1155_ID);
}

#[test]
fn supports_interface_extracts_all_erc721_standard_ids() {
    let mut functions = full_erc721_functions();
    functions[0].1 = supports_interface_body(&[
        ERC165_ID,
        ERC721_ID,
        ERC721_METADATA_ID,
        ERC721_ENUMERABLE_ID,
        ERC2981_ID,
        ERC4906_ID,
    ]);
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc721);
    let ids: Vec<&str> = report
        .supported_interfaces
        .iter()
        .map(|iface| iface.id.as_str())
        .collect();
    for expected in [
        "0x01ffc9a7",
        "0x80ac58cd",
        "0x5b5e139f",
        "0x780e9d63",
        "0x2a55205a",
        "0x49064906",
    ] {
        assert!(
            ids.contains(&expected),
            "missing interface {expected}: {ids:?}"
        );
    }
    let names: Vec<&str> = report
        .supported_interfaces
        .iter()
        .map(|iface| iface.name.as_str())
        .collect();
    assert!(names.contains(&"ERC165"));
    assert!(names.contains(&"ERC721"));
    assert!(names.contains(&"ERC721Metadata"));
    assert!(names.contains(&"ERC721Enumerable"));
    assert!(names.contains(&"ERC2981"));
    assert!(names.contains(&"ERC4906MetadataUpdate"));
}

#[test]
fn supports_interface_extracts_erc1155_ids() {
    let bytecode = build_contract(&full_erc1155_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc1155);
    let ids: Vec<&str> = report
        .supported_interfaces
        .iter()
        .map(|iface| iface.id.as_str())
        .collect();
    assert!(ids.contains(&"0x01ffc9a7"));
    assert!(ids.contains(&"0xd9b67a26"));
    assert!(ids.contains(&"0x0e89341c"));
    assert_eq!(count_code(&report, "SpoofedErc165Interface"), 0);
}

#[test]
fn spoofed_erc165_interface_flags_missing_required_selectors() {
    let functions = vec![
        (
            SEL_SUPPORTS_INTERFACE,
            supports_interface_body(&[ERC165_ID, ERC721_ID, ERC2981_ID]),
        ),
        (SEL_OWNER_OF, simple_return()),
        (SEL_BALANCE_OF, simple_return()),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    let spoofs: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.code == "SpoofedErc165Interface")
        .collect();
    assert_eq!(spoofs.len(), 2, "expected ERC721 + ERC2981 spoof findings");
    assert!(spoofs.iter().all(|f| f.severity == Severity::High));
    let detail: String = spoofs
        .iter()
        .map(|f| f.detail.as_str())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(detail.contains("ERC721"));
    assert!(detail.contains("0x23b872dd")); // missing transferFrom
    assert!(detail.contains("ERC2981"));
    assert!(detail.contains("0x2a55205a"));
}

#[test]
fn honest_erc721_supports_interface_has_no_spoof_findings() {
    let bytecode = build_contract(&full_erc721_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc721);
    assert_eq!(count_code(&report, "SpoofedErc165Interface"), 0);
    assert_eq!(
        report.findings.len(),
        0,
        "honest contract should have no findings: {:?}",
        finding_codes(&report)
    );
}

#[test]
fn vulnerable_safe_mint_callback_before_sstore_flagged_high() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (
            SEL_SAFE_MINT,
            callback_body(SEL_ON_ERC721_RECEIVED, false, true),
        ),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    let finding = find_finding(&report, "CallbackBeforeStateUpdate")
        .expect("vulnerable safeMint should flag CallbackBeforeStateUpdate");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.function, "0xa1448194");
    assert!(finding.detail.contains("onERC721Received"));
    assert_eq!(finding.evidence_pcs.len(), 2);
    assert!(finding.evidence_pcs[0] < finding.evidence_pcs[1]);
}

#[test]
fn cei_safe_safe_mint_is_not_flagged() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (
            SEL_SAFE_MINT,
            callback_body(SEL_ON_ERC721_RECEIVED, true, false),
        ),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
}

#[test]
fn reentrancy_locked_safe_mint_is_not_flagged() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (SEL_SAFE_MINT, locked_callback_body(SEL_ON_ERC721_RECEIVED)),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.code == "CallbackBeforeStateUpdate")
    );
}

#[test]
fn transient_locked_safe_mint_is_not_flagged() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (
            SEL_SAFE_MINT,
            transient_locked_callback_body(SEL_ON_ERC721_RECEIVED),
        ),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
}

#[test]
fn erc1155_single_receiver_callback_before_update_is_flagged() {
    let mut functions = full_erc1155_functions();
    // Replace safeTransferFrom with a CEI-violating version: callback then SSTORE.
    functions[3].1 = callback_body(SEL_ON_ERC1155_RECEIVED, false, true);
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc1155);
    let finding = find_finding(&report, "CallbackBeforeStateUpdate")
        .expect("ERC-1155 single receiver callback before SSTORE should be flagged");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.function, "0xf242432a");
    assert!(finding.detail.contains("onERC1155Received"));
}

#[test]
fn erc1155_batch_receiver_callback_before_update_is_flagged() {
    let mut functions = full_erc1155_functions();
    functions[4].1 = callback_body(SEL_ON_ERC1155_BATCH_RECEIVED, false, true);
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    let finding = find_finding(&report, "CallbackBeforeStateUpdate")
        .expect("ERC-1155 batch receiver callback before SSTORE should be flagged");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.function, "0x2eb2c2d6");
    assert!(finding.detail.contains("onERC1155BatchReceived"));
}

#[test]
fn erc1155_callback_after_state_update_is_cei_safe() {
    let bytecode = build_contract(&full_erc1155_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
    assert_eq!(count_code(&report, "OperatorFilterExternalCall"), 0);
}

#[test]
fn soulbound_always_reverting_transfer_is_flagged() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (SEL_BALANCE_OF, simple_return()),
        (SEL_TRANSFER_FROM, revert_body()),
        (SEL_SAFE_TRANSFER_FROM, revert_body()),
        (
            SEL_SUPPORTS_INTERFACE,
            supports_interface_body(&[ERC165_ID, ERC721_ID]),
        ),
    ];
    // Include the full required ERC-721 surface for an honest ERC-165 claim.
    let mut functions = functions;
    for sel in ERC721_REQUIRED {
        if !functions.iter().any(|(existing, _)| existing == sel) {
            functions.push((*sel, simple_return()));
        }
    }
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc721);
    assert_eq!(count_code(&report, "SpoofedErc165Interface"), 0);
    let soulbound: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.code == "SoulboundNonTransferable")
        .collect();
    assert_eq!(soulbound.len(), 2);
    assert!(soulbound.iter().all(|f| f.severity == Severity::High));
    assert!(soulbound.iter().any(|f| f.function == "0x23b872dd"));
    assert!(soulbound.iter().any(|f| f.function == "0x42842e0e"));
}

#[test]
fn normal_transfer_is_not_flagged_as_soulbound() {
    let bytecode = build_contract(&full_erc721_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "SoulboundNonTransferable"), 0);
}

#[test]
fn erc2981_royalty_info_and_mutable_setter_detected() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (SEL_ROYALTY_INFO, simple_return()),
        (SEL_SET_DEFAULT_ROYALTY, sstore_body(0x04, 0x05)),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert!(report.royalty_info_present);
    let setter = find_finding(&report, "RoyaltyMutableSetter")
        .expect("mutable royalty setter should be detected");
    assert_eq!(setter.severity, Severity::Medium);
    assert_eq!(setter.function, "0x04634d8d");
    assert!(setter.detail.contains("setDefaultRoyalty"));
    assert_eq!(count_code(&report, "RoyaltyUncapped"), 1);
}

#[test]
fn capped_royalty_setter_is_not_flagged_uncapped() {
    let functions = vec![
        (SEL_ROYALTY_INFO, simple_return()),
        (SEL_SET_DEFAULT_ROYALTY, capped_royalty_setter_body()),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert!(report.royalty_info_present);
    assert_eq!(count_code(&report, "RoyaltyMutableSetter"), 1);
    assert_eq!(count_code(&report, "RoyaltyUncapped"), 0);
}

#[test]
fn immutable_royalty_without_setter_has_no_royalty_findings() {
    let functions = vec![
        (SEL_ROYALTY_INFO, simple_return()),
        (SEL_OWNER_OF, simple_return()),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert!(report.royalty_info_present);
    assert_eq!(count_code(&report, "RoyaltyMutableSetter"), 0);
    assert_eq!(count_code(&report, "RoyaltyUncapped"), 0);
}

#[test]
fn operator_filter_external_call_in_transfer_is_detected() {
    let mut functions = full_erc721_functions();
    let idx = functions
        .iter()
        .position(|(sel, _)| *sel == SEL_TRANSFER_FROM)
        .unwrap();
    functions[idx].1 = operator_filter_body();
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    let finding = find_finding(&report, "OperatorFilterExternalCall")
        .expect("external CALL inside transferFrom should be detected");
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.function, "0x23b872dd");
}

#[test]
fn safe_transfer_receiver_callback_not_misclassified_as_operator_filter() {
    let bytecode = build_contract(&full_erc721_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "OperatorFilterExternalCall"), 0);
    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
}

#[test]
fn erc6551_token_bound_account_detected() {
    let functions = vec![
        (SEL_TBA_TOKEN, simple_return()),
        (SEL_TBA_STATE, simple_return()),
        (SEL_TBA_IS_VALID_SIGNER, simple_return()),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::Erc6551Tba);
    assert!(report.token_bound_account);
    let finding = find_finding(&report, "Erc6551TokenBoundAccount")
        .expect("ERC-6551 TBA markers should be reported");
    assert_eq!(finding.severity, Severity::Info);
    assert!(
        report
            .recovered_selectors
            .contains(&"0xfc0c546a".to_string())
    );
    assert!(
        report
            .recovered_selectors
            .contains(&"0xc19d93fb".to_string())
    );
    assert!(
        report
            .recovered_selectors
            .contains(&"0x523e3260".to_string())
    );
}

#[test]
fn partial_tba_markers_are_not_classified_as_tba() {
    let functions = vec![
        (SEL_TBA_TOKEN, simple_return()),
        (SEL_TBA_STATE, simple_return()),
    ];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::NonNft);
    assert!(!report.token_bound_account);
    assert_eq!(count_code(&report, "Erc6551TokenBoundAccount"), 0);
}

#[test]
fn plain_erc20_negative_control_is_non_nft_with_zero_findings() {
    let bytecode = build_contract(&plain_erc20_functions());
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::NonNft);
    assert!(report.supported_interfaces.is_empty());
    assert!(!report.royalty_info_present);
    assert!(!report.token_bound_account);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        finding_codes(&report)
    );
}

#[test]
fn data_section_bytes_do_not_false_positive() {
    let mut bytecode = build_contract(&plain_erc20_functions());
    // Append unreachable "data section" bytes that look like selector/callback/interface
    // constants when decoded naively.
    bytecode.push(0x00); // STOP
    bytecode.extend_from_slice(&[
        0x63, 0x15, 0x0b, 0x7a, 0x02, // PUSH4 onERC721Received
        0x63, 0xbc, 0x19, 0x7c, 0x81, // PUSH4 onERC1155BatchReceived
        0x63, 0x80, 0xac, 0x58, 0xcd, // PUSH4 ERC721 interface id
        0x63, 0x2a, 0x55, 0x20, 0x5a, // PUSH4 royaltyInfo
        0x63, 0x04, 0x63, 0x4d, 0x8d, // PUSH4 setDefaultRoyalty
        0x55, // SSTORE
        0xfc, 0x0c, 0x54, 0x6a, // token()
    ]);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(report.standard, NftStandard::NonNft);
    assert!(report.supported_interfaces.is_empty());
    assert!(!report.royalty_info_present);
    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
    assert_eq!(count_code(&report, "RoyaltyMutableSetter"), 0);
    assert_eq!(count_code(&report, "OperatorFilterExternalCall"), 0);
    assert!(
        report.findings.is_empty(),
        "data section caused findings: {:?}",
        finding_codes(&report)
    );
}

#[test]
fn data_inside_push32_immediate_does_not_false_positive() {
    let mut body = Asm::new();
    body.op(0x7f); // PUSH32
    let mut data = [0u8; 32];
    data[..4].copy_from_slice(&SEL_ON_ERC721_RECEIVED.to_be_bytes());
    data[28..].copy_from_slice(&SEL_ROYALTY_INFO.to_be_bytes());
    body.raw(&data).op(0x50); // POP
    body.push0().push0().op(0xf3);

    let functions = vec![(SEL_OWNER_OF, body)];
    let bytecode = build_contract(&functions);
    let report = analyze_nft_security(&bytecode);

    assert_eq!(count_code(&report, "CallbackBeforeStateUpdate"), 0);
    assert_eq!(count_code(&report, "RoyaltyMutableSetter"), 0);
    assert!(report.supported_interfaces.is_empty());
}

#[test]
fn empty_bytecode_is_safe_and_non_nft() {
    let report = analyze_nft_security(&[]);
    assert_eq!(report.standard, NftStandard::NonNft);
    assert_eq!(report.raw_len, 0);
    assert!(report.recovered_selectors.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.codehash, evm_re::keccak256_hex(&[]));
}

#[test]
fn truncated_push_and_malformed_bytecode_do_not_panic() {
    let mut code = vec![0x63, 0x15, 0x0b]; // truncated PUSH4
    code.extend_from_slice(&[0x7f, 0xaa, 0xbb]); // truncated PUSH32
    let report = analyze_nft_security(&code);
    assert_eq!(report.standard, NftStandard::NonNft);

    // A jump into arbitrary bytes and unknown opcodes must also remain panic-free.
    let malformed = [0x61, 0xff, 0xff, 0x56, 0xfe, 0x63, 0x2a, 0x55, 0x20, 0x5a];
    let report2 = analyze_nft_security(&malformed);
    assert!(report2.schema_version >= 1);
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_deterministic() {
    // 24 KiB adversarial stream cycling selector-like pushes, callback constants, JUMP/JUMPI,
    // SSTORE, CALL, and malformed PUSH tails.
    let mut code = Vec::with_capacity(24 * 1024);
    let patterns: &[&[u8]] = &[
        &[0x63, 0x15, 0x0b, 0x7a, 0x02],
        &[0x63, 0xf2, 0x3a, 0x6e, 0x61],
        &[0x63, 0xbc, 0x19, 0x7c, 0x81],
        &[0x63, 0x80, 0xac, 0x58, 0xcd],
        &[0x63, 0x2a, 0x55, 0x20, 0x5a],
        &[0x63, 0x01, 0xff, 0xc9, 0xa7],
        &[0x60, 0x00, 0x54, 0x15, 0x61, 0x00, 0x10, 0x57, 0x55, 0xf1],
        &[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0xfe, 0xfd, 0x00, 0x5b, 0x56, 0x57],
    ];
    let mut idx = 0usize;
    while code.len() < 24 * 1024 {
        let p = patterns[idx % patterns.len()];
        idx += 1;
        let remaining = 24 * 1024 - code.len();
        code.extend_from_slice(&p[..p.len().min(remaining)]);
    }
    assert_eq!(code.len(), 24 * 1024);

    let start = Instant::now();
    let report1 = analyze_nft_security(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "24 KiB adversarial analysis took too long: {elapsed:?}"
    );
    let report2 = analyze_nft_security(&code);
    assert_eq!(report1, report2);
    assert_eq!(
        serde_json::to_string(&report1).unwrap(),
        serde_json::to_string(&report2).unwrap()
    );
}

#[test]
fn deterministic_json_report_and_severity_ordering() {
    let functions = vec![
        (SEL_OWNER_OF, simple_return()),
        (SEL_ROYALTY_INFO, simple_return()),
        (SEL_SET_DEFAULT_ROYALTY, sstore_body(0x04, 0x05)),
        (
            SEL_SAFE_MINT,
            callback_body(SEL_ON_ERC721_RECEIVED, false, true),
        ),
        (SEL_TRANSFER_FROM, operator_filter_body()),
        (
            SEL_SUPPORTS_INTERFACE,
            supports_interface_body(&[ERC165_ID, ERC721_ID, ERC2981_ID]),
        ),
    ];
    let bytecode = build_contract(&functions);
    let report_a = analyze_nft_security(&bytecode);
    let report_b = analyze_nft_security(&bytecode);
    assert_eq!(report_a, report_b);

    let json_a = serde_json::to_string(&report_a).unwrap();
    let json_b = serde_json::to_string(&report_b).unwrap();
    assert_eq!(json_a, json_b);

    // Severity ordering: High findings before Medium before Info.
    let ranks: Vec<u8> = report_a
        .findings
        .iter()
        .map(|f| f.severity.rank())
        .collect();
    let mut sorted = ranks.clone();
    sorted.sort_unstable();
    assert_eq!(ranks, sorted);

    // JSON round-trip preserves exact structure and names.
    let parsed: NftSecurityReport = serde_json::from_str(&json_a).unwrap();
    assert_eq!(parsed, report_a);
    assert!(json_a.contains("\"standard\":\"Erc721\""));
    assert!(json_a.contains("\"SpoofedErc165Interface\""));
    assert!(json_a.contains("\"CallbackBeforeStateUpdate\""));
    assert!(json_a.contains("\"RoyaltyMutableSetter\""));
    assert!(json_a.contains("\"OperatorFilterExternalCall\""));
}
