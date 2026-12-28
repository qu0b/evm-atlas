//! Stage-3 research prototype: standalone spec-compliance and deviation auditor
//! for eight core Ethereum standards (ERC-20, ERC-721, ERC-1155, ERC-4626,
//! ERC-165, ERC-2612, ERC-1967, ERC-3156).
//!
//! This file is intentionally self-contained and only uses public `evm-re` APIs.

use evm_re::cfa::CfaResult;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::selector::FunctionEntry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SelectorSpec {
    name: &'static str,
    signature: &'static str,
    selector: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct EventSpec {
    name: &'static str,
    signature: &'static str,
    topic0: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SlotSpec {
    name: &'static str,
    value: &'static str,
}

#[derive(Debug)]
struct StandardSpec {
    id: &'static str,
    selector_sets: &'static [&'static [SelectorSpec]],
    events: &'static [EventSpec],
    view_functions: &'static [&'static str],
    bool_functions: &'static [&'static str],
    interface_id: Option<&'static str>,
    invalid_interface_id: Option<&'static str>,
    anchor_selectors: &'static [&'static str],
    anchor_events: &'static [&'static str],
    slots: &'static [SlotSpec],
}

static ERC20_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "totalSupply",
        signature: "totalSupply()",
        selector: "0x18160ddd",
    },
    SelectorSpec {
        name: "balanceOf",
        signature: "balanceOf(address)",
        selector: "0x70a08231",
    },
    SelectorSpec {
        name: "transfer",
        signature: "transfer(address,uint256)",
        selector: "0xa9059cbb",
    },
    SelectorSpec {
        name: "allowance",
        signature: "allowance(address,address)",
        selector: "0xdd62ed3e",
    },
    SelectorSpec {
        name: "approve",
        signature: "approve(address,uint256)",
        selector: "0x095ea7b3",
    },
    SelectorSpec {
        name: "transferFrom",
        signature: "transferFrom(address,address,uint256)",
        selector: "0x23b872dd",
    },
];

static ERC721_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "balanceOf",
        signature: "balanceOf(address)",
        selector: "0x70a08231",
    },
    SelectorSpec {
        name: "ownerOf",
        signature: "ownerOf(uint256)",
        selector: "0x6352211e",
    },
    SelectorSpec {
        name: "safeTransferFrom3",
        signature: "safeTransferFrom(address,address,uint256)",
        selector: "0x42842e0e",
    },
    SelectorSpec {
        name: "safeTransferFrom4",
        signature: "safeTransferFrom(address,address,uint256,bytes)",
        selector: "0xb88d4fde",
    },
    SelectorSpec {
        name: "transferFrom",
        signature: "transferFrom(address,address,uint256)",
        selector: "0x23b872dd",
    },
    SelectorSpec {
        name: "approve",
        signature: "approve(address,uint256)",
        selector: "0x095ea7b3",
    },
    SelectorSpec {
        name: "setApprovalForAll",
        signature: "setApprovalForAll(address,bool)",
        selector: "0xa22cb465",
    },
    SelectorSpec {
        name: "getApproved",
        signature: "getApproved(uint256)",
        selector: "0x081812fc",
    },
    SelectorSpec {
        name: "isApprovedForAll",
        signature: "isApprovedForAll(address,address)",
        selector: "0xe985e9c5",
    },
];

static ERC1155_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "balanceOf",
        signature: "balanceOf(address,uint256)",
        selector: "0x00fdd58e",
    },
    SelectorSpec {
        name: "balanceOfBatch",
        signature: "balanceOfBatch(address[],uint256[])",
        selector: "0x4e1273f4",
    },
    SelectorSpec {
        name: "setApprovalForAll",
        signature: "setApprovalForAll(address,bool)",
        selector: "0xa22cb465",
    },
    SelectorSpec {
        name: "isApprovedForAll",
        signature: "isApprovedForAll(address,address)",
        selector: "0xe985e9c5",
    },
    SelectorSpec {
        name: "safeTransferFrom",
        signature: "safeTransferFrom(address,address,uint256,uint256,bytes)",
        selector: "0xf242432a",
    },
    SelectorSpec {
        name: "safeBatchTransferFrom",
        signature: "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
        selector: "0x2eb2c2d6",
    },
];

static ERC4626_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "asset",
        signature: "asset()",
        selector: "0x38d52e0f",
    },
    SelectorSpec {
        name: "totalAssets",
        signature: "totalAssets()",
        selector: "0x01e1d114",
    },
    SelectorSpec {
        name: "convertToShares",
        signature: "convertToShares(uint256)",
        selector: "0xc6e6f592",
    },
    SelectorSpec {
        name: "convertToAssets",
        signature: "convertToAssets(uint256)",
        selector: "0x07a2d13a",
    },
    SelectorSpec {
        name: "deposit",
        signature: "deposit(uint256,address)",
        selector: "0x6e553f65",
    },
    SelectorSpec {
        name: "mint",
        signature: "mint(uint256,address)",
        selector: "0x94bf804d",
    },
    SelectorSpec {
        name: "withdraw",
        signature: "withdraw(uint256,address,address)",
        selector: "0xb460af94",
    },
    SelectorSpec {
        name: "redeem",
        signature: "redeem(uint256,address,address)",
        selector: "0xba087652",
    },
];

static ERC165_SELECTORS: &[SelectorSpec] = &[SelectorSpec {
    name: "supportsInterface",
    signature: "supportsInterface(bytes4)",
    selector: "0x01ffc9a7",
}];

static ERC2612_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "permit",
        signature: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        selector: "0xd505accf",
    },
    SelectorSpec {
        name: "nonces",
        signature: "nonces(address)",
        selector: "0x7ecebe00",
    },
    SelectorSpec {
        name: "DOMAIN_SEPARATOR",
        signature: "DOMAIN_SEPARATOR()",
        selector: "0x3644e515",
    },
];

static ERC3156_LENDER_SELECTORS: &[SelectorSpec] = &[
    SelectorSpec {
        name: "maxFlashLoan",
        signature: "maxFlashLoan(address)",
        selector: "0x613255ab",
    },
    SelectorSpec {
        name: "flashFee",
        signature: "flashFee(address,uint256)",
        selector: "0xd9d98ce4",
    },
    SelectorSpec {
        name: "flashLoan",
        signature: "flashLoan(address,address,uint256,bytes)",
        selector: "0x5cffe9de",
    },
];

static ERC3156_BORROWER_SELECTORS: &[SelectorSpec] = &[SelectorSpec {
    name: "onFlashLoan",
    signature: "onFlashLoan(address,address,uint256,uint256,bytes)",
    selector: "0x23e30c8b",
}];

static ERC20_SETS: &[&[SelectorSpec]] = &[ERC20_SELECTORS];
static ERC721_SETS: &[&[SelectorSpec]] = &[ERC721_SELECTORS];
static ERC1155_SETS: &[&[SelectorSpec]] = &[ERC1155_SELECTORS];
static ERC4626_SETS: &[&[SelectorSpec]] = &[ERC4626_SELECTORS];
static ERC165_SETS: &[&[SelectorSpec]] = &[ERC165_SELECTORS];
static ERC2612_SETS: &[&[SelectorSpec]] = &[ERC2612_SELECTORS];
static ERC3156_SETS: &[&[SelectorSpec]] = &[ERC3156_LENDER_SELECTORS, ERC3156_BORROWER_SELECTORS];

static ERC20_EVENTS: &[EventSpec] = &[
    EventSpec {
        name: "Transfer",
        signature: "Transfer(address,address,uint256)",
        topic0: "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
    },
    EventSpec {
        name: "Approval",
        signature: "Approval(address,address,uint256)",
        topic0: "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
    },
];

static ERC721_EVENTS: &[EventSpec] = &[
    EventSpec {
        name: "Transfer",
        signature: "Transfer(address,address,uint256)",
        topic0: "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
    },
    EventSpec {
        name: "Approval",
        signature: "Approval(address,address,uint256)",
        topic0: "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
    },
    EventSpec {
        name: "ApprovalForAll",
        signature: "ApprovalForAll(address,address,bool)",
        topic0: "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31",
    },
];

static ERC1155_EVENTS: &[EventSpec] = &[
    EventSpec {
        name: "TransferSingle",
        signature: "TransferSingle(address,address,address,uint256,uint256)",
        topic0: "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62",
    },
    EventSpec {
        name: "TransferBatch",
        signature: "TransferBatch(address,address,address,uint256[],uint256[])",
        topic0: "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb",
    },
    EventSpec {
        name: "ApprovalForAll",
        signature: "ApprovalForAll(address,address,bool)",
        topic0: "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31",
    },
];

static ERC4626_EVENTS: &[EventSpec] = &[
    EventSpec {
        name: "Deposit",
        signature: "Deposit(address,address,uint256,uint256)",
        topic0: "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7",
    },
    EventSpec {
        name: "Withdraw",
        signature: "Withdraw(address,address,address,uint256,uint256)",
        topic0: "0xfbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db",
    },
];

static ERC1967_EVENTS: &[EventSpec] = &[
    EventSpec {
        name: "Upgraded",
        signature: "Upgraded(address)",
        topic0: "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b",
    },
    EventSpec {
        name: "AdminChanged",
        signature: "AdminChanged(address,address)",
        topic0: "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f",
    },
    EventSpec {
        name: "BeaconUpgraded",
        signature: "BeaconUpgraded(address)",
        topic0: "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e",
    },
];

static ERC1967_SLOTS: &[SlotSpec] = &[
    SlotSpec {
        name: "implementation",
        value: "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    },
    SlotSpec {
        name: "admin",
        value: "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    },
    SlotSpec {
        name: "beacon",
        value: "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
    },
];

static STANDARDS: &[StandardSpec] = &[
    StandardSpec {
        id: "ERC-20",
        selector_sets: ERC20_SETS,
        events: ERC20_EVENTS,
        view_functions: &[
            "totalSupply()",
            "balanceOf(address)",
            "allowance(address,address)",
        ],
        bool_functions: &[
            "transfer(address,uint256)",
            "approve(address,uint256)",
            "transferFrom(address,address,uint256)",
        ],
        interface_id: None,
        invalid_interface_id: None,
        anchor_selectors: &["0x18160ddd", "0xa9059cbb", "0xdd62ed3e"],
        anchor_events: &[],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-721",
        selector_sets: ERC721_SETS,
        events: ERC721_EVENTS,
        view_functions: &[
            "balanceOf(address)",
            "ownerOf(uint256)",
            "getApproved(uint256)",
            "isApprovedForAll(address,address)",
        ],
        bool_functions: &[],
        interface_id: Some("0x80ac58cd"),
        invalid_interface_id: Some("0xffffffff"),
        anchor_selectors: &["0x6352211e", "0x42842e0e", "0xb88d4fde", "0x081812fc"],
        anchor_events: &[],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-1155",
        selector_sets: ERC1155_SETS,
        events: ERC1155_EVENTS,
        view_functions: &[
            "balanceOf(address,uint256)",
            "balanceOfBatch(address[],uint256[])",
            "isApprovedForAll(address,address)",
        ],
        bool_functions: &[],
        interface_id: Some("0xd9b67a26"),
        invalid_interface_id: Some("0xffffffff"),
        anchor_selectors: &["0x00fdd58e", "0x4e1273f4", "0xf242432a", "0x2eb2c2d6"],
        anchor_events: &[
            "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62",
            "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb",
        ],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-4626",
        selector_sets: ERC4626_SETS,
        events: ERC4626_EVENTS,
        view_functions: &[
            "asset()",
            "totalAssets()",
            "convertToShares(uint256)",
            "convertToAssets(uint256)",
        ],
        bool_functions: &[],
        interface_id: None,
        invalid_interface_id: None,
        anchor_selectors: &[
            "0x38d52e0f",
            "0x01e1d114",
            "0xc6e6f592",
            "0x07a2d13a",
            "0x6e553f65",
            "0x94bf804d",
            "0xb460af94",
            "0xba087652",
        ],
        anchor_events: &[
            "0xdcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7",
            "0xfbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db",
        ],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-165",
        selector_sets: ERC165_SETS,
        events: &[],
        view_functions: &["supportsInterface(bytes4)"],
        bool_functions: &[],
        interface_id: Some("0x01ffc9a7"),
        invalid_interface_id: Some("0xffffffff"),
        anchor_selectors: &["0x01ffc9a7"],
        anchor_events: &[],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-2612",
        selector_sets: ERC2612_SETS,
        events: &[],
        view_functions: &["nonces(address)", "DOMAIN_SEPARATOR()"],
        bool_functions: &[],
        interface_id: None,
        invalid_interface_id: None,
        anchor_selectors: &["0xd505accf", "0x7ecebe00", "0x3644e515"],
        anchor_events: &[],
        slots: &[],
    },
    StandardSpec {
        id: "ERC-1967",
        selector_sets: &[],
        events: ERC1967_EVENTS,
        view_functions: &[],
        bool_functions: &[],
        interface_id: None,
        invalid_interface_id: None,
        anchor_selectors: &[],
        anchor_events: &[
            "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b",
            "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f",
            "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e",
        ],
        slots: ERC1967_SLOTS,
    },
    StandardSpec {
        id: "ERC-3156",
        selector_sets: ERC3156_SETS,
        events: &[],
        view_functions: &["maxFlashLoan(address)", "flashFee(address,uint256)"],
        bool_functions: &[],
        interface_id: None,
        invalid_interface_id: None,
        anchor_selectors: &["0x613255ab", "0xd9d98ce4", "0x5cffe9de", "0x23e30c8b"],
        anchor_events: &[],
        slots: &[],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum DeviationKind {
    MissingRequiredSelector,
    MissingRequiredEvent,
    ViewFunctionMutatesState,
    MissingBoolReturn,
    MissingErc165Declaration,
    InvalidErc165WildcardReturn,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Deviation {
    kind: DeviationKind,
    target: String,
    hex_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ComplianceStatus {
    FullyCompliant,
    PartiallyCompliant,
    NonCompliant,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StandardReport {
    standard: String,
    status: ComplianceStatus,
    score: f64,
    matched_selectors: Vec<String>,
    matched_events: Vec<String>,
    deviations: Vec<Deviation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ComplianceReport {
    bytecode_len: usize,
    codehash: String,
    standards: Vec<StandardReport>,
}

fn hex_word32(hex_str: &str) -> [u8; 32] {
    let bytes = evm_re::decode_hex_bytecode(hex_str).expect("registry hex constant is valid");
    assert!(bytes.len() <= 32, "word constant exceeds 32 bytes");
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn selector_bytes(hex_str: &str) -> [u8; 4] {
    let bytes = evm_re::decode_hex_bytecode(hex_str).expect("selector hex constant is valid");
    assert_eq!(bytes.len(), 4, "selector must be exactly 4 bytes");
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn word_in_code(hex_str: &str, code_words: &BTreeSet<[u8; 32]>) -> bool {
    code_words.contains(&hex_word32(hex_str))
}

fn find_selector<'a>(spec: &'a StandardSpec, signature: &str) -> Option<&'a SelectorSpec> {
    for set in spec.selector_sets {
        if let Some(item) = set.iter().find(|item| item.signature == signature) {
            return Some(item);
        }
    }
    None
}

fn function_mutates_state(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: &FunctionEntry,
) -> bool {
    // `is_state_modifying` covers SSTORE, TSTORE (EIP-1153), LOG0..LOG4,
    // CREATE/CREATE2, CALL-family mutations, and SELFDESTRUCT -- every opcode
    // forbidden by a STATICCALL context (the EVM mutability guarantee for `view`).
    let (reachable, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry.entry_pc, 1024);
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.is_state_modifying {
                return true;
            }
        }
    }
    false
}

fn function_returns_bool(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: &FunctionEntry,
) -> bool {
    let (reachable, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry.entry_pc, 1024);
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        for (idx, insn) in slice.iter().enumerate() {
            if insn.opcode.byte == 0xf3 {
                let start = idx.saturating_sub(10);
                if slice[start..idx]
                    .iter()
                    .any(|prev| prev.opcode.is_push() && prev.imm_as_u64() == Some(0x20))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Detect a `supportsInterface(bytes4)` body that ignores its argument and
/// blindly returns `true`, which violates EIP-165's mandatory rejection of
/// `0xffffffff` (and every unsupported interface id).
fn supports_interface_is_wildcard_true(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: &FunctionEntry,
) -> bool {
    let (reachable, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry.entry_pc, 1024);
    let mut reads_calldata = false;
    let mut has_argument_dependent_op = false;
    let mut returns_bool_word = false;
    let mut stores_constant_true = false;

    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        for (idx, insn) in slice.iter().enumerate() {
            match insn.opcode.byte {
                0x35 => reads_calldata = true,
                0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 | 0x18 | 0x57 => {
                    has_argument_dependent_op = true;
                }
                0x52 => {
                    // MSTORE with a literal `1` value in the preceding window.
                    let start = idx.saturating_sub(4);
                    if slice[start..idx]
                        .iter()
                        .any(|prev| prev.opcode.is_push() && prev.imm_as_u64() == Some(1))
                    {
                        stores_constant_true = true;
                    }
                }
                0xf3 => {
                    let start = idx.saturating_sub(10);
                    if slice[start..idx]
                        .iter()
                        .any(|prev| prev.opcode.is_push() && prev.imm_as_u64() == Some(0x20))
                    {
                        returns_bool_word = true;
                    }
                }
                _ => {}
            }
        }
    }

    returns_bool_word && stores_constant_true && (!reads_calldata || !has_argument_dependent_op)
}

fn compute_score(passed: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let passed = passed.min(total);
    (((passed as f64 / total as f64) * 10_000.0).round() / 10_000.0).clamp(0.0, 1.0)
}

fn audit_standard(
    spec: &StandardSpec,
    matched_selectors: &BTreeSet<&str>,
    matched_events: &BTreeSet<&str>,
    code_words: &BTreeSet<[u8; 32]>,
    function_map: &BTreeMap<&str, &FunctionEntry>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> StandardReport {
    let mut matched_sel_names = Vec::new();
    let mut seen_sel_names = BTreeSet::new();
    for set in spec.selector_sets {
        for item in *set {
            if matched_selectors.contains(item.selector) && seen_sel_names.insert(item.signature) {
                matched_sel_names.push(item.signature.to_string());
            }
        }
    }

    let mut matched_event_names = Vec::new();
    for event in spec.events {
        if matched_events.contains(event.topic0) {
            matched_event_names.push(event.signature.to_string());
        }
    }

    // ERC-721 shares `balanceOf`, `transferFrom`, `approve`, and the
    // `Transfer`/`Approval` events with ERC-20. Never classify an ERC-721-only
    // shape as ERC-20, even if it also exposes an Enumerable `totalSupply`.
    let erc721_only_shape = matched_selectors.contains("0x6352211e")
        && (matched_selectors.contains("0x42842e0e") || matched_selectors.contains("0xb88d4fde"))
        && !matched_selectors.contains("0xa9059cbb")
        && !matched_selectors.contains("0xdd62ed3e");

    let applicable = !(spec.id == "ERC-20" && erc721_only_shape)
        && (spec
            .anchor_selectors
            .iter()
            .any(|selector| matched_selectors.contains(selector))
            || spec
                .anchor_events
                .iter()
                .any(|topic| matched_events.contains(topic))
            || spec
                .slots
                .iter()
                .any(|slot| word_in_code(slot.value, code_words)));

    if !applicable {
        return StandardReport {
            standard: spec.id.to_string(),
            status: ComplianceStatus::NotApplicable,
            score: 0.0,
            matched_selectors: matched_sel_names,
            matched_events: matched_event_names,
            deviations: Vec::new(),
        };
    }

    let mut passed = 0usize;
    let mut total = 0usize;
    let mut deviations = Vec::new();

    let mut best_set: Option<&[SelectorSpec]> = None;
    let mut best_count = 0usize;
    for set in spec.selector_sets {
        let count = set
            .iter()
            .filter(|item| matched_selectors.contains(item.selector))
            .count();
        if best_set.is_none() || count > best_count {
            best_set = Some(set);
            best_count = count;
        }
    }

    if let Some(set) = best_set {
        for item in set {
            total += 1;
            if matched_selectors.contains(item.selector) {
                passed += 1;
            } else {
                deviations.push(Deviation {
                    kind: DeviationKind::MissingRequiredSelector,
                    target: item.signature.to_string(),
                    hex_id: Some(item.selector.to_string()),
                });
            }
        }
    }

    for event in spec.events {
        total += 1;
        if matched_events.contains(event.topic0) {
            passed += 1;
        } else {
            deviations.push(Deviation {
                kind: DeviationKind::MissingRequiredEvent,
                target: event.signature.to_string(),
                hex_id: Some(event.topic0.to_string()),
            });
        }
    }

    for signature in spec.view_functions {
        let Some(item) = find_selector(spec, signature) else {
            continue;
        };
        if !matched_selectors.contains(item.selector) {
            continue;
        }
        total += 1;
        if let Some(entry) = function_map.get(item.selector)
            && function_mutates_state(insns, cfg, entry)
        {
            deviations.push(Deviation {
                kind: DeviationKind::ViewFunctionMutatesState,
                target: item.signature.to_string(),
                hex_id: Some(item.selector.to_string()),
            });
        } else {
            passed += 1;
        }
    }

    for signature in spec.bool_functions {
        let Some(item) = find_selector(spec, signature) else {
            continue;
        };
        if !matched_selectors.contains(item.selector) {
            continue;
        }
        total += 1;
        if let Some(entry) = function_map.get(item.selector)
            && function_returns_bool(insns, cfg, entry)
        {
            passed += 1;
        } else {
            deviations.push(Deviation {
                kind: DeviationKind::MissingBoolReturn,
                target: item.signature.to_string(),
                hex_id: Some(item.selector.to_string()),
            });
        }
    }

    if let Some(interface_id) = spec.interface_id {
        total += 1;
        let supports_present = matched_selectors.contains("0x01ffc9a7");
        let advertised = word_in_code(interface_id, code_words);
        if supports_present && advertised {
            passed += 1;
        } else {
            deviations.push(Deviation {
                kind: DeviationKind::MissingErc165Declaration,
                target: format!("{} interface {}", spec.id, interface_id),
                hex_id: Some(interface_id.to_string()),
            });
        }
    }

    if let Some(invalid_id) = spec.invalid_interface_id
        && matched_selectors.contains("0x01ffc9a7")
    {
        total += 1;
        let wildcard_true = function_map
            .get("0x01ffc9a7")
            .is_some_and(|entry| supports_interface_is_wildcard_true(insns, cfg, entry));
        if wildcard_true {
            deviations.push(Deviation {
                kind: DeviationKind::InvalidErc165WildcardReturn,
                target: format!("{} supportsInterface({})", spec.id, invalid_id),
                hex_id: Some(invalid_id.to_string()),
            });
        } else {
            passed += 1;
        }
    }

    deviations.sort();

    let score = compute_score(passed, total);
    let status = if deviations.is_empty() && total > 0 && passed == total {
        ComplianceStatus::FullyCompliant
    } else if score >= 0.5 {
        ComplianceStatus::PartiallyCompliant
    } else {
        ComplianceStatus::NonCompliant
    };

    StandardReport {
        standard: spec.id.to_string(),
        status,
        score,
        matched_selectors: matched_sel_names,
        matched_events: matched_event_names,
        deviations,
    }
}

fn audit_bytecode(raw: &[u8]) -> ComplianceReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw);
    let dispatch = &analysis.dispatch;

    let function_map: BTreeMap<&str, &FunctionEntry> = dispatch
        .functions
        .iter()
        .map(|entry| (entry.selector.as_str(), entry))
        .collect();
    let matched_selectors: BTreeSet<&str> = function_map.keys().copied().collect();
    let matched_events: BTreeSet<&str> = dispatch
        .events
        .iter()
        .map(|event| event.topic0.as_str())
        .collect();
    let code_words: BTreeSet<[u8; 32]> = insns
        .iter()
        .filter_map(|insn| insn.imm_as_word32())
        .collect();

    let standards = STANDARDS
        .iter()
        .map(|spec| {
            audit_standard(
                spec,
                &matched_selectors,
                &matched_events,
                &code_words,
                &function_map,
                &insns,
                &cfg,
            )
        })
        .collect();

    ComplianceReport {
        bytecode_len: raw.len(),
        codehash: analysis.codehash,
        standards,
    }
}

// --- Synthetic bytecode helpers for the research test suite -----------------

fn sel(signature: &str) -> &'static str {
    for spec in STANDARDS {
        if let Some(item) = find_selector(spec, signature) {
            return item.selector;
        }
    }
    panic!("unknown registry selector signature: {signature}");
}

fn evt(signature: &str) -> &'static str {
    for spec in STANDARDS {
        if let Some(event) = spec
            .events
            .iter()
            .find(|event| event.signature == signature)
        {
            return event.topic0;
        }
    }
    panic!("unknown registry event signature: {signature}");
}

fn slot(name: &str) -> &'static str {
    ERC1967_SLOTS
        .iter()
        .find(|slot| slot.name == name)
        .map(|slot| slot.value)
        .expect("known EIP-1967 slot")
}

fn fn_entry(signature: &str, body: Vec<u8>) -> (&'static str, Vec<u8>) {
    (sel(signature), body)
}

fn body_view_uint() -> Vec<u8> {
    // JUMPDEST; PUSH1 0; SLOAD; PUSH1 0; MSTORE; PUSH1 0x20; PUSH1 0; RETURN
    vec![
        0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]
}

fn body_stateful_view() -> Vec<u8> {
    // JUMPDEST; PUSH1 0; PUSH1 0; SSTORE; then return a 32-byte word.
    vec![
        0x5b, 0x60, 0x00, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
        0x00, 0xf3,
    ]
}

fn body_bool_true() -> Vec<u8> {
    // JUMPDEST; PUSH1 1; PUSH1 0; MSTORE; PUSH1 0x20; PUSH1 0; RETURN
    vec![
        0x5b, 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]
}

fn body_bool_true_mutating() -> Vec<u8> {
    let mut out = vec![0x5b, 0x60, 0x00, 0x60, 0x00, 0x55];
    out.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    out
}

fn body_void_mutating() -> Vec<u8> {
    // JUMPDEST; PUSH1 0; PUSH1 0; SSTORE; STOP (USDT-style void return)
    vec![0x5b, 0x60, 0x00, 0x60, 0x00, 0x55, 0x00]
}

/// Build a genuinely calldata-driven ERC-165 `supportsInterface(bytes4)` body.
/// It returns `true` iff the argument equals one of `supported`, so it returns
/// `false` for `0xffffffff` without needing a literal `0xffffffff` constant.
fn body_supports_interface(supported: &[&str]) -> Vec<u8> {
    let mut out = vec![0x5b];
    if supported.is_empty() {
        out.push(0x5f);
    } else {
        for (idx, interface_id) in supported.iter().enumerate() {
            // CALLDATALOAD(0x04) >> 0xe0 == interface_id
            out.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0xe0, 0x1c, 0x63]);
            out.extend_from_slice(&selector_bytes(interface_id));
            out.push(0x14);
            if idx > 0 {
                out.push(0x17);
            }
        }
    }
    out.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    out
}

/// A broken `supportsInterface` that ignores calldata and always returns true.
fn body_supports_interface_wildcard_true() -> Vec<u8> {
    body_bool_true()
}

fn body_log_view() -> Vec<u8> {
    // JUMPDEST; LOG1(0, 0, 0); return a word. LOG is forbidden under STATICCALL.
    vec![0x5b, 0x5f, 0x5f, 0x5f, 0xa1, 0x60, 0x20, 0x5f, 0xf3]
}

fn body_tstore_view() -> Vec<u8> {
    // JUMPDEST; TSTORE(0, 0); return a word. TSTORE is forbidden under STATICCALL.
    vec![0x5b, 0x5f, 0x5f, 0x5d, 0x60, 0x20, 0x5f, 0xf3]
}

fn build_contract_with_offsets(
    functions: &[(&str, Vec<u8>)],
    events: &[&str],
) -> (Vec<u8>, Vec<usize>) {
    let n = functions.len();
    let preamble_len = 8usize;
    let extract_len = 5usize;
    let selector_blocks_len = if n == 0 { 0 } else { 11 + (n - 1) * 10 };
    let dispatcher_end = preamble_len + extract_len + selector_blocks_len;
    let revert_block = [0x5b, 0x5f, 0x5f, 0xfd];

    let mut body_pcs = Vec::with_capacity(n);
    let mut cursor = dispatcher_end + revert_block.len();
    for (_, body) in functions {
        body_pcs.push(cursor);
        cursor += body.len();
    }

    let mut out = Vec::with_capacity(cursor + events.len() * 40);
    let revert_pc = dispatcher_end as u16;
    out.extend_from_slice(&[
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

    for (idx, (selector_hex, _)) in functions.iter().enumerate() {
        if idx == 0 {
            out.push(0x80);
        }
        let selector = selector_bytes(selector_hex);
        out.push(0x63);
        out.extend_from_slice(&selector);
        out.push(0x14);
        let body_pc = body_pcs[idx] as u16;
        out.push(0x61);
        out.extend_from_slice(&body_pc.to_be_bytes());
        out.push(0x57);
    }

    out.extend_from_slice(&revert_block);

    for (idx, (_, body)) in functions.iter().enumerate() {
        assert_eq!(out.len(), body_pcs[idx]);
        out.extend_from_slice(body);
    }

    for topic in events {
        out.push(0x5b);
        out.push(0x7f);
        out.extend_from_slice(&hex_word32(topic));
        out.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa1, 0x00]);
    }

    (out, body_pcs)
}

fn build_contract(functions: &[(&str, Vec<u8>)], events: &[&str]) -> Vec<u8> {
    build_contract_with_offsets(functions, events).0
}

fn build_erc1967_contract(slots: &[&str], events: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for slot_value in slots {
        out.push(0x7f);
        out.extend_from_slice(&hex_word32(slot_value));
        out.push(0x50);
    }
    for topic in events {
        out.push(0x5b);
        out.push(0x7f);
        out.extend_from_slice(&hex_word32(topic));
        out.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa1, 0x00]);
    }
    if out.is_empty() {
        out.push(0x00);
    }
    out
}

fn standard_report<'a>(report: &'a ComplianceReport, id: &str) -> &'a StandardReport {
    report
        .standards
        .iter()
        .find(|item| item.standard == id)
        .expect("standard report present")
}

fn has_deviation(report: &StandardReport, kind: DeviationKind, target: &str) -> bool {
    report
        .deviations
        .iter()
        .any(|deviation| deviation.kind == kind && deviation.target == target)
}

fn erc20_functions() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        fn_entry("totalSupply()", body_view_uint()),
        fn_entry("balanceOf(address)", body_view_uint()),
        fn_entry("transfer(address,uint256)", body_bool_true_mutating()),
        fn_entry("allowance(address,address)", body_view_uint()),
        fn_entry("approve(address,uint256)", body_bool_true_mutating()),
        fn_entry(
            "transferFrom(address,address,uint256)",
            body_bool_true_mutating(),
        ),
    ]
}

fn erc20_events() -> Vec<&'static str> {
    vec![
        evt("Transfer(address,address,uint256)"),
        evt("Approval(address,address,uint256)"),
    ]
}

fn erc721_supports_body() -> Vec<u8> {
    body_supports_interface(&["0x01ffc9a7", "0x80ac58cd"])
}

fn erc1155_supports_body() -> Vec<u8> {
    body_supports_interface(&["0x01ffc9a7", "0xd9b67a26"])
}

fn erc721_functions(supports_body: Vec<u8>) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        fn_entry("balanceOf(address)", body_view_uint()),
        fn_entry("ownerOf(uint256)", body_view_uint()),
        fn_entry(
            "safeTransferFrom(address,address,uint256)",
            body_void_mutating(),
        ),
        fn_entry(
            "safeTransferFrom(address,address,uint256,bytes)",
            body_void_mutating(),
        ),
        fn_entry(
            "transferFrom(address,address,uint256)",
            body_void_mutating(),
        ),
        fn_entry("approve(address,uint256)", body_void_mutating()),
        fn_entry("setApprovalForAll(address,bool)", body_void_mutating()),
        fn_entry("getApproved(uint256)", body_view_uint()),
        fn_entry("isApprovedForAll(address,address)", body_view_uint()),
        fn_entry("supportsInterface(bytes4)", supports_body),
    ]
}

fn erc721_events() -> Vec<&'static str> {
    vec![
        evt("Transfer(address,address,uint256)"),
        evt("Approval(address,address,uint256)"),
        evt("ApprovalForAll(address,address,bool)"),
    ]
}

fn erc1155_functions(supports_body: Vec<u8>) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        fn_entry("balanceOf(address,uint256)", body_view_uint()),
        fn_entry("balanceOfBatch(address[],uint256[])", body_view_uint()),
        fn_entry("setApprovalForAll(address,bool)", body_void_mutating()),
        fn_entry("isApprovedForAll(address,address)", body_view_uint()),
        fn_entry(
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            body_void_mutating(),
        ),
        fn_entry(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            body_void_mutating(),
        ),
        fn_entry("supportsInterface(bytes4)", supports_body),
    ]
}

fn erc1155_events() -> Vec<&'static str> {
    vec![
        evt("TransferSingle(address,address,address,uint256,uint256)"),
        evt("TransferBatch(address,address,address,uint256[],uint256[])"),
        evt("ApprovalForAll(address,address,bool)"),
    ]
}

fn erc4626_functions() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        fn_entry("asset()", body_view_uint()),
        fn_entry("totalAssets()", body_view_uint()),
        fn_entry("convertToShares(uint256)", body_view_uint()),
        fn_entry("convertToAssets(uint256)", body_view_uint()),
        fn_entry("deposit(uint256,address)", body_void_mutating()),
        fn_entry("mint(uint256,address)", body_void_mutating()),
        fn_entry("withdraw(uint256,address,address)", body_void_mutating()),
        fn_entry("redeem(uint256,address,address)", body_void_mutating()),
    ]
}

fn erc4626_events() -> Vec<&'static str> {
    vec![
        evt("Deposit(address,address,uint256,uint256)"),
        evt("Withdraw(address,address,address,uint256,uint256)"),
    ]
}

// --- Registry self-verification ---------------------------------------------

#[test]
fn registry_has_eight_standards_and_all_selectors_match_keccak256() {
    let ids: Vec<&str> = STANDARDS.iter().map(|spec| spec.id).collect();
    assert_eq!(
        ids,
        vec![
            "ERC-20", "ERC-721", "ERC-1155", "ERC-4626", "ERC-165", "ERC-2612", "ERC-1967",
            "ERC-3156"
        ]
    );

    let mut checked = 0usize;
    for spec in STANDARDS {
        for set in spec.selector_sets {
            for item in *set {
                assert_eq!(item.selector.len(), 10, "selector width: {}", item.name);
                let hash = evm_re::keccak256_hex(item.signature.as_bytes());
                assert_eq!(
                    &hash[..10],
                    item.selector,
                    "selector mismatch for {} ({})",
                    spec.id,
                    item.signature
                );
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 37, "expected full registry selector coverage");
}

#[test]
fn registry_all_event_topic0_hashes_match_keccak256() {
    let mut checked = 0usize;
    for spec in STANDARDS {
        for event in spec.events {
            assert_eq!(event.topic0.len(), 66, "topic0 width: {}", event.name);
            let hash = evm_re::keccak256_hex(event.signature.as_bytes());
            assert_eq!(
                hash, event.topic0,
                "topic0 mismatch for {} ({})",
                spec.id, event.signature
            );
            checked += 1;
        }
    }
    assert!(checked >= 13, "expected all event topics, got {checked}");
}

fn eip1967_slot(name: &str) -> String {
    let hash = evm_re::keccak256_hex(name.as_bytes());
    let mut bytes = evm_re::decode_hex_bytecode(&hash).expect("valid hash hex");
    let mut idx = bytes.len() - 1;
    loop {
        if bytes[idx] > 0 {
            bytes[idx] -= 1;
            break;
        }
        bytes[idx] = 0xff;
        idx -= 1;
    }
    let mut out = String::from("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[test]
fn registry_eip1967_slots_match_spec_formula() {
    assert_eq!(
        slot("implementation"),
        eip1967_slot("eip1967.proxy.implementation")
    );
    assert_eq!(slot("admin"), eip1967_slot("eip1967.proxy.admin"));
    assert_eq!(slot("beacon"), eip1967_slot("eip1967.proxy.beacon"));
}

// --- ERC-20 -----------------------------------------------------------------

#[test]
fn compliant_erc20_scores_one_with_zero_deviations() {
    let code = build_contract(&erc20_functions(), &erc20_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert_eq!(erc20.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc20.score, 1.0);
    assert!(erc20.deviations.is_empty());
    assert_eq!(erc20.matched_selectors.len(), 6);
    assert_eq!(erc20.matched_events.len(), 2);
}

#[test]
fn broken_erc20_reports_void_transfer_missing_event_and_stateful_view() {
    let code = build_contract(
        &[
            fn_entry("totalSupply()", body_view_uint()),
            fn_entry("balanceOf(address)", body_stateful_view()),
            fn_entry("transfer(address,uint256)", body_void_mutating()),
            fn_entry("allowance(address,address)", body_view_uint()),
            fn_entry("approve(address,uint256)", body_bool_true_mutating()),
            fn_entry(
                "transferFrom(address,address,uint256)",
                body_bool_true_mutating(),
            ),
        ],
        &[evt("Transfer(address,address,uint256)")],
    );
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert_eq!(erc20.status, ComplianceStatus::PartiallyCompliant);
    assert!(erc20.score > 0.5 && erc20.score < 1.0);
    assert_eq!(
        erc20.score,
        compute_score(11, 14),
        "6 selectors + 2 events + 3 views + 3 bool checks"
    );
    assert!(has_deviation(
        erc20,
        DeviationKind::MissingRequiredEvent,
        "Approval(address,address,uint256)"
    ));
    assert!(has_deviation(
        erc20,
        DeviationKind::ViewFunctionMutatesState,
        "balanceOf(address)"
    ));
    assert!(has_deviation(
        erc20,
        DeviationKind::MissingBoolReturn,
        "transfer(address,uint256)"
    ));
    assert_eq!(erc20.deviations.len(), 3);
}

#[test]
fn usdt_style_void_transfer_and_approve_are_both_flagged() {
    let code = build_contract(
        &[
            fn_entry("totalSupply()", body_view_uint()),
            fn_entry("balanceOf(address)", body_view_uint()),
            fn_entry("transfer(address,uint256)", body_void_mutating()),
            fn_entry("allowance(address,address)", body_view_uint()),
            fn_entry("approve(address,uint256)", body_void_mutating()),
            fn_entry(
                "transferFrom(address,address,uint256)",
                body_bool_true_mutating(),
            ),
        ],
        &erc20_events(),
    );
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert_eq!(erc20.status, ComplianceStatus::PartiallyCompliant);
    assert!(has_deviation(
        erc20,
        DeviationKind::MissingBoolReturn,
        "transfer(address,uint256)"
    ));
    assert!(has_deviation(
        erc20,
        DeviationKind::MissingBoolReturn,
        "approve(address,uint256)"
    ));
    assert_eq!(erc20.deviations.len(), 2);
}

// --- ERC-721 + ERC-165 ------------------------------------------------------

#[test]
fn compliant_erc721_with_erc165_scores_one() {
    let code = build_contract(&erc721_functions(erc721_supports_body()), &erc721_events());
    let report = audit_bytecode(&code);
    let erc721 = standard_report(&report, "ERC-721");
    let erc165 = standard_report(&report, "ERC-165");
    assert_eq!(erc721.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc721.score, 1.0);
    assert!(erc721.deviations.is_empty());
    assert_eq!(erc165.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc165.score, 1.0);
    assert_eq!(
        standard_report(&report, "ERC-20").status,
        ComplianceStatus::NotApplicable
    );
}

#[test]
fn erc721_missing_approval_for_all_event_is_reported() {
    let code = build_contract(
        &erc721_functions(erc721_supports_body()),
        &[
            evt("Transfer(address,address,uint256)"),
            evt("Approval(address,address,uint256)"),
        ],
    );
    let report = audit_bytecode(&code);
    let erc721 = standard_report(&report, "ERC-721");
    assert_eq!(erc721.status, ComplianceStatus::PartiallyCompliant);
    assert!(has_deviation(
        erc721,
        DeviationKind::MissingRequiredEvent,
        "ApprovalForAll(address,address,bool)"
    ));
    assert_eq!(erc721.deviations.len(), 1);
}

#[test]
fn erc721_missing_erc165_declaration_is_reported() {
    let code = build_contract(
        &erc721_functions(body_supports_interface(&["0x01ffc9a7"])),
        &erc721_events(),
    );
    let report = audit_bytecode(&code);
    let erc721 = standard_report(&report, "ERC-721");
    assert_eq!(erc721.status, ComplianceStatus::PartiallyCompliant);
    let declaration = erc721
        .deviations
        .iter()
        .find(|deviation| deviation.kind == DeviationKind::MissingErc165Declaration)
        .expect("missing ERC-165 declaration");
    assert_eq!(declaration.hex_id.as_deref(), Some("0x80ac58cd"));
    assert!(declaration.target.contains("0x80ac58cd"));
}

#[test]
fn erc165_rejection_of_invalid_interface_is_checked() {
    let compliant = build_contract(
        &[fn_entry(
            "supportsInterface(bytes4)",
            body_supports_interface(&["0x01ffc9a7"]),
        )],
        &[],
    );
    let report = audit_bytecode(&compliant);
    let erc165 = standard_report(&report, "ERC-165");
    assert_eq!(erc165.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc165.score, 1.0);

    let wildcard_true = build_contract(
        &[fn_entry(
            "supportsInterface(bytes4)",
            body_supports_interface_wildcard_true(),
        )],
        &[],
    );
    let report = audit_bytecode(&wildcard_true);
    let erc165 = standard_report(&report, "ERC-165");
    assert_eq!(erc165.status, ComplianceStatus::PartiallyCompliant);
    assert!(erc165.deviations.iter().any(|deviation| {
        deviation.kind == DeviationKind::InvalidErc165WildcardReturn
            && deviation.hex_id.as_deref() == Some("0xffffffff")
    }));
}

// --- ERC-1155 ---------------------------------------------------------------

#[test]
fn compliant_erc1155_with_erc165_scores_one() {
    let code = build_contract(
        &erc1155_functions(erc1155_supports_body()),
        &erc1155_events(),
    );
    let report = audit_bytecode(&code);
    let erc1155 = standard_report(&report, "ERC-1155");
    let erc165 = standard_report(&report, "ERC-165");
    assert_eq!(erc1155.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc1155.score, 1.0);
    assert!(erc1155.deviations.is_empty());
    assert_eq!(erc165.status, ComplianceStatus::FullyCompliant);
    assert_eq!(
        standard_report(&report, "ERC-721").status,
        ComplianceStatus::NotApplicable
    );
}

// --- ERC-4626 + ERC-20 dual compliance --------------------------------------

#[test]
fn dual_compliant_erc4626_and_erc20_scores_one_for_both() {
    let mut functions = erc20_functions();
    functions.extend(erc4626_functions());
    let mut events = erc20_events();
    events.extend(erc4626_events());

    let code = build_contract(&functions, &events);
    let report = audit_bytecode(&code);

    let erc20 = standard_report(&report, "ERC-20");
    let erc4626 = standard_report(&report, "ERC-4626");
    assert_eq!(erc20.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc20.score, 1.0);
    assert!(erc20.deviations.is_empty());
    assert_eq!(erc4626.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc4626.score, 1.0);
    assert!(erc4626.deviations.is_empty());
    assert_eq!(erc20.matched_selectors.len(), 6);
    assert_eq!(erc4626.matched_selectors.len(), 8);
}

// --- ERC-2612 ---------------------------------------------------------------

#[test]
fn compliant_erc2612_scores_one() {
    let code = build_contract(
        &[
            fn_entry(
                "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                body_void_mutating(),
            ),
            fn_entry("nonces(address)", body_view_uint()),
            fn_entry("DOMAIN_SEPARATOR()", body_view_uint()),
        ],
        &[],
    );
    let report = audit_bytecode(&code);
    let erc2612 = standard_report(&report, "ERC-2612");
    assert_eq!(erc2612.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc2612.score, 1.0);
    assert!(erc2612.deviations.is_empty());
}

// --- ERC-1967 ---------------------------------------------------------------

#[test]
fn compliant_erc1967_proxy_scores_one() {
    let code = build_erc1967_contract(
        &[slot("implementation"), slot("admin"), slot("beacon")],
        &[
            evt("Upgraded(address)"),
            evt("AdminChanged(address,address)"),
            evt("BeaconUpgraded(address)"),
        ],
    );
    let report = audit_bytecode(&code);
    let erc1967 = standard_report(&report, "ERC-1967");
    assert_eq!(erc1967.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc1967.score, 1.0);
    assert!(erc1967.deviations.is_empty());
    assert_eq!(erc1967.matched_events.len(), 3);
}

#[test]
fn erc1967_missing_beacon_upgraded_event_is_reported() {
    let code = build_erc1967_contract(
        &[slot("implementation")],
        &[
            evt("Upgraded(address)"),
            evt("AdminChanged(address,address)"),
        ],
    );
    let report = audit_bytecode(&code);
    let erc1967 = standard_report(&report, "ERC-1967");
    assert_eq!(erc1967.status, ComplianceStatus::PartiallyCompliant);
    assert!(has_deviation(
        erc1967,
        DeviationKind::MissingRequiredEvent,
        "BeaconUpgraded(address)"
    ));
}

// --- ERC-3156 ---------------------------------------------------------------

#[test]
fn compliant_erc3156_lender_and_borrower_variants_score_one() {
    let lender = build_contract(
        &[
            fn_entry("maxFlashLoan(address)", body_view_uint()),
            fn_entry("flashFee(address,uint256)", body_view_uint()),
            fn_entry("flashLoan(address,address,uint256,bytes)", body_bool_true()),
        ],
        &[],
    );
    let report = audit_bytecode(&lender);
    let erc3156 = standard_report(&report, "ERC-3156");
    assert_eq!(erc3156.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc3156.score, 1.0);
    assert!(erc3156.deviations.is_empty());

    let borrower = build_contract(
        &[fn_entry(
            "onFlashLoan(address,address,uint256,uint256,bytes)",
            body_bool_true_mutating(),
        )],
        &[],
    );
    let report = audit_bytecode(&borrower);
    let erc3156 = standard_report(&report, "ERC-3156");
    assert_eq!(erc3156.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc3156.score, 1.0);
    assert!(erc3156.deviations.is_empty());
}

#[test]
fn erc3156_partial_lender_reports_missing_flash_loan_selector() {
    let code = build_contract(
        &[
            fn_entry("maxFlashLoan(address)", body_view_uint()),
            fn_entry("flashFee(address,uint256)", body_view_uint()),
        ],
        &[],
    );
    let report = audit_bytecode(&code);
    let erc3156 = standard_report(&report, "ERC-3156");
    assert_eq!(erc3156.status, ComplianceStatus::PartiallyCompliant);
    assert!(has_deviation(
        erc3156,
        DeviationKind::MissingRequiredSelector,
        "flashLoan(address,address,uint256,bytes)"
    ));
    assert_eq!(erc3156.deviations.len(), 1);
}

// --- Red-team regression hardening -----------------------------------------

#[test]
fn pure_erc721_is_not_penalized_as_erc20() {
    let code = build_contract(&erc721_functions(erc721_supports_body()), &erc721_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert_eq!(erc20.status, ComplianceStatus::NotApplicable);
    assert_eq!(erc20.score, 0.0);
    assert!(erc20.deviations.is_empty());
    assert_eq!(
        standard_report(&report, "ERC-721").status,
        ComplianceStatus::FullyCompliant
    );

    // Even an ERC-721 Enumerable shape (extra totalSupply) must stay N/A for
    // ERC-20 when the ERC-20-only transfer/allowance surface is absent.
    let mut functions = erc721_functions(erc721_supports_body());
    functions.push(fn_entry("totalSupply()", body_view_uint()));
    let code = build_contract(&functions, &erc721_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert_eq!(erc20.status, ComplianceStatus::NotApplicable);
    assert_eq!(erc20.score, 0.0);
    assert!(erc20.deviations.is_empty());
    assert_eq!(
        standard_report(&report, "ERC-721").status,
        ComplianceStatus::FullyCompliant
    );
}

#[test]
fn wildcard_supports_interface_is_flagged_even_with_dead_invalid_constant() {
    // Old heuristic only checked whether the literal 0xffffffff appeared in a
    // PUSH immediate. A buggy implementation that discards it and returns true
    // for every id must still be flagged.
    let mut body = vec![0x5b];
    body.extend_from_slice(&[0x63, 0x01, 0xff, 0xc9, 0xa7, 0x50]);
    body.extend_from_slice(&[0x63, 0xff, 0xff, 0xff, 0xff, 0x50]);
    body.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let code = build_contract(&[fn_entry("supportsInterface(bytes4)", body)], &[]);
    let report = audit_bytecode(&code);
    let erc165 = standard_report(&report, "ERC-165");
    assert_eq!(erc165.status, ComplianceStatus::PartiallyCompliant);
    assert!(erc165.deviations.iter().any(|deviation| {
        deviation.kind == DeviationKind::InvalidErc165WildcardReturn
            && deviation.hex_id.as_deref() == Some("0xffffffff")
    }));
}

#[test]
fn log_inside_view_balance_of_is_flagged_as_state_mutating() {
    let balance_selector = sel("balanceOf(address)");
    let mut functions = erc20_functions();
    for (selector, body) in &mut functions {
        if *selector == balance_selector {
            *body = body_log_view();
        }
    }
    let code = build_contract(&functions, &erc20_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert!(has_deviation(
        erc20,
        DeviationKind::ViewFunctionMutatesState,
        "balanceOf(address)"
    ));
    assert_eq!(erc20.score, compute_score(13, 14));
}

#[test]
fn tstore_inside_view_balance_of_is_flagged_as_state_mutating() {
    let balance_selector = sel("balanceOf(address)");
    let mut functions = erc20_functions();
    for (selector, body) in &mut functions {
        if *selector == balance_selector {
            *body = body_tstore_view();
        }
    }
    let code = build_contract(&functions, &erc20_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert!(has_deviation(
        erc20,
        DeviationKind::ViewFunctionMutatesState,
        "balanceOf(address)"
    ));
    assert_eq!(erc20.score, compute_score(13, 14));
}

#[test]
fn revert_branch_does_not_false_positive_missing_bool_return() {
    // JUMPDEST; CALLDATASIZE; PUSH2 <success>; JUMPI; REVERT(0,0);
    // success: JUMPDEST; MSTORE(0, 1); RETURN(0, 0x20)
    let placeholder = vec![
        0x5b, 0x36, 0x61, 0x00, 0x00, 0x57, 0x60, 0x00, 0x60, 0x00, 0xfd, 0x5b, 0x60, 0x01, 0x60,
        0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    let transfer_selector = sel("transfer(address,uint256)");
    let approve_selector = sel("approve(address,uint256)");
    let mut functions = erc20_functions();
    for (selector, body) in &mut functions {
        if *selector == transfer_selector || *selector == approve_selector {
            *body = placeholder.clone();
        }
    }
    let (_, offsets) = build_contract_with_offsets(&functions, &erc20_events());
    for (idx, (selector, body)) in functions.iter_mut().enumerate() {
        if *selector == transfer_selector || *selector == approve_selector {
            let success_pc = (offsets[idx] + 11) as u16;
            body[3] = (success_pc >> 8) as u8;
            body[4] = (success_pc & 0xff) as u8;
        }
    }
    let code = build_contract(&functions, &erc20_events());
    let report = audit_bytecode(&code);
    let erc20 = standard_report(&report, "ERC-20");
    assert!(!has_deviation(
        erc20,
        DeviationKind::MissingBoolReturn,
        "transfer(address,uint256)"
    ));
    assert!(!has_deviation(
        erc20,
        DeviationKind::MissingBoolReturn,
        "approve(address,uint256)"
    ));
    assert_eq!(erc20.status, ComplianceStatus::FullyCompliant);
}

#[test]
fn erc1967_upgraded_event_presence_is_distinguished() {
    let with_upgraded = build_erc1967_contract(
        &[slot("implementation")],
        &[
            evt("Upgraded(address)"),
            evt("AdminChanged(address,address)"),
            evt("BeaconUpgraded(address)"),
        ],
    );
    let report = audit_bytecode(&with_upgraded);
    let erc1967 = standard_report(&report, "ERC-1967");
    assert_eq!(erc1967.status, ComplianceStatus::FullyCompliant);
    assert!(
        erc1967
            .matched_events
            .iter()
            .any(|event| event == "Upgraded(address)")
    );

    let without_upgraded = build_erc1967_contract(
        &[slot("implementation")],
        &[
            evt("AdminChanged(address,address)"),
            evt("BeaconUpgraded(address)"),
        ],
    );
    let report = audit_bytecode(&without_upgraded);
    let erc1967 = standard_report(&report, "ERC-1967");
    assert_eq!(erc1967.status, ComplianceStatus::PartiallyCompliant);
    assert!(has_deviation(
        erc1967,
        DeviationKind::MissingRequiredEvent,
        "Upgraded(address)"
    ));
}

#[test]
fn erc3156_flash_lender_and_borrower_shapes_are_distinct() {
    let lender = build_contract(
        &[
            fn_entry("maxFlashLoan(address)", body_view_uint()),
            fn_entry("flashFee(address,uint256)", body_view_uint()),
            fn_entry("flashLoan(address,address,uint256,bytes)", body_bool_true()),
        ],
        &[],
    );
    let report = audit_bytecode(&lender);
    let erc3156 = standard_report(&report, "ERC-3156");
    assert_eq!(erc3156.status, ComplianceStatus::FullyCompliant);
    assert_eq!(erc3156.matched_selectors.len(), 3);
    assert!(
        !erc3156
            .deviations
            .iter()
            .any(|deviation| deviation.kind == DeviationKind::MissingRequiredSelector)
    );

    let borrower = build_contract(
        &[fn_entry(
            "onFlashLoan(address,address,uint256,uint256,bytes)",
            body_bool_true_mutating(),
        )],
        &[],
    );
    let report = audit_bytecode(&borrower);
    let erc3156 = standard_report(&report, "ERC-3156");
    assert_eq!(erc3156.status, ComplianceStatus::FullyCompliant);
    assert_eq!(
        erc3156.matched_selectors,
        vec!["onFlashLoan(address,address,uint256,uint256,bytes)".to_string()]
    );
    assert!(erc3156.deviations.is_empty());
}

// --- Negative controls, adversarial input, determinism ----------------------

#[test]
fn unrelated_custom_contract_is_not_applicable_for_all_standards() {
    let custom_event = evm_re::keccak256_hex(b"CustomEvent(uint256)");
    let code = build_contract(
        &[
            ("0xdeadbeef", body_bool_true_mutating()),
            ("0x12345678", body_view_uint()),
        ],
        &[custom_event.as_str()],
    );
    let report = audit_bytecode(&code);
    assert_eq!(report.standards.len(), 8);
    for standard in &report.standards {
        assert_eq!(
            standard.status,
            ComplianceStatus::NotApplicable,
            "{} should be N/A",
            standard.standard
        );
        assert_eq!(standard.score, 0.0);
        assert!(standard.deviations.is_empty());
    }
}

#[test]
fn empty_bytecode_is_not_applicable_and_does_not_panic() {
    let report = audit_bytecode(&[]);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.codehash, evm_re::keccak256_hex(&[]));
    assert_eq!(report.standards.len(), 8);
    for standard in &report.standards {
        assert_eq!(standard.status, ComplianceStatus::NotApplicable);
        assert_eq!(standard.score, 0.0);
    }
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
    let size = 24 * 1024;
    let mut bytes = vec![0u8; size];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for byte in &mut bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xff) as u8;
    }
    // Prefix with dynamic-jump / JUMPDEST-heavy shapes and end on a truncated PUSH32.
    let pattern = [0x5b, 0x61, 0xff, 0xff, 0x56, 0x57, 0x60, 0x20, 0xfd];
    for (idx, byte) in bytes.iter_mut().take(256).enumerate() {
        *byte = pattern[idx % pattern.len()];
    }
    bytes[size - 1] = 0x7f;

    let started = Instant::now();
    let report = audit_bytecode(&bytes);
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_secs_f64() < 10.0,
        "audit exceeded bounded latency budget: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, size);
    assert_eq!(report.standards.len(), 8);
    for standard in &report.standards {
        assert!(standard.score.is_finite());
        assert!((0.0..=1.0).contains(&standard.score));
    }
}

#[test]
fn compliance_report_json_is_deterministic_and_roundtrips() {
    let code = build_contract(&erc20_functions(), &erc20_events());
    let first = audit_bytecode(&code);
    let second = audit_bytecode(&code);

    let first_json = serde_json::to_string(&first).expect("serialize report");
    let second_json = serde_json::to_string(&second).expect("serialize report");
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"status\":\"FullyCompliant\""));

    let parsed: ComplianceReport = serde_json::from_str(&first_json).expect("deserialize report");
    assert_eq!(parsed, first);
}
