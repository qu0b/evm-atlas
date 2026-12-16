//! Stage-3 research prototype: Account Abstraction & signature-validation analyzer.
//!
//! This test target intentionally lives entirely under `crates/evm-re/tests/` and only
//! consumes public `evm_re` APIs (`disassemble`, `metadata::strip_metadata`,
//! `cfg::ControlFlowGraph`, `proxy::detect_proxy`, `decode_hex_bytecode`,
//! `keccak256_hex`, and `analyze_bytecode`). It statically recognizes:
//!
//! - EIP-7702 exact 23-byte delegation designators (`0xef0100 || 20-byte address`),
//!   rejecting malformed lengths and EOF magic (`0xef00`).
//! - ERC-4337 v0.6 and v0.7 smart accounts (`validateUserOp`, `execute`,
//!   `executeBatch`, `entryPoint`) and paymasters (`validatePaymasterUserOp`,
//!   `postOp`) with canonical EntryPoint address pinning and caller-guard checks.
//! - ERC-1271 `isValidSignature` implementations with magic return detection,
//!   `ecrecover` precompile (`0x01`) zero-address check auditing, RIP-7212 P256
//!   precompile (`0x0100`) passkey verification, and EIP-1271 forwarding calls.
//! - EIP-712 `DOMAIN_SEPARATOR()` / `eip712Domain()` selectors.
//!
//! Findings are emitted as deterministic sorted lists; malformed and adversarial
//! bytecode never panics.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::decode_hex_bytecode;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::proxy::{ProxyKind, detect_proxy};
use std::collections::{BTreeMap, BTreeSet};

const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

const ENTRYPOINT_V06: [u8; 20] = [
    0x5f, 0xf1, 0x37, 0xd4, 0xb0, 0xfd, 0xcd, 0x49, 0xdc, 0xa3, 0x0c, 0x7c, 0xf5, 0x7e, 0x57, 0x8a,
    0x02, 0x6d, 0x27, 0x89,
];
const ENTRYPOINT_V07: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6,
    0xf3, 0x7d, 0xa0, 0x32,
];

const ECRECOVER_ADDRESS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];
const P256_PRECOMPILE_ADDRESS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00,
];

const SEL_VALIDATE_USER_OP_V06: [u8; 4] = [0x3a, 0x87, 0x1c, 0xdd];
const SEL_VALIDATE_USER_OP_V07: [u8; 4] = [0x19, 0x82, 0x2f, 0x7c];
const SEL_EXECUTE: [u8; 4] = [0xb6, 0x1d, 0x27, 0xf6];
const SEL_EXECUTE_BATCH: [u8; 4] = [0x34, 0xfc, 0xd5, 0xbe];
const SEL_ENTRYPOINT: [u8; 4] = [0xb0, 0xd6, 0x91, 0xfe];
const SEL_VALIDATE_PAYMASTER_USER_OP_V06: [u8; 4] = [0xf4, 0x65, 0xc7, 0x7e];
const SEL_VALIDATE_PAYMASTER_USER_OP_V07: [u8; 4] = [0x52, 0xb7, 0x51, 0x2c];
const SEL_POST_OP_V06: [u8; 4] = [0xa9, 0xa2, 0x34, 0x09];
const SEL_POST_OP_V07: [u8; 4] = [0x7c, 0x62, 0x7b, 0x21];
const SEL_IS_VALID_SIGNATURE: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];
const SEL_EIP712_DOMAIN: [u8; 4] = [0x84, 0xb0, 0x19, 0x6e];
const SEL_DOMAIN_SEPARATOR: [u8; 4] = [0x36, 0x44, 0xe5, 0x15];

const TRACKED_SELECTORS: [[u8; 4]; 12] = [
    SEL_VALIDATE_USER_OP_V06,
    SEL_VALIDATE_USER_OP_V07,
    SEL_EXECUTE,
    SEL_EXECUTE_BATCH,
    SEL_ENTRYPOINT,
    SEL_VALIDATE_PAYMASTER_USER_OP_V06,
    SEL_VALIDATE_PAYMASTER_USER_OP_V07,
    SEL_POST_OP_V06,
    SEL_POST_OP_V07,
    SEL_IS_VALID_SIGNATURE,
    SEL_EIP712_DOMAIN,
    SEL_DOMAIN_SEPARATOR,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationError {
    /// Bytecode length is not the exact EIP-7702 designator length of 23 bytes.
    WrongLength { len: usize },
    /// EOF container magic (`0xef00`) is never a valid delegation designator.
    EofMagic,
    /// 23 bytes long, but the first three bytes are not `0xef0100`.
    InvalidPrefix([u8; 3]),
}

/// Parse an exact EIP-7702 delegation designator (`0xef0100 || 20-byte address`).
///
/// Rejects every non-23-byte input and explicitly rejects EOF magic (`0xef00`)
/// before the generic length/prefix checks so EOF containers are never mistaken
/// for EOA delegations.
pub fn parse_eip7702_delegation(raw: &[u8]) -> Result<[u8; 20], DelegationError> {
    if raw.len() >= 2 && raw[0] == 0xef && raw[1] == 0x00 {
        return Err(DelegationError::EofMagic);
    }
    if raw.len() != 23 {
        return Err(DelegationError::WrongLength { len: raw.len() });
    }
    if raw[0..3] != EIP7702_PREFIX {
        return Err(DelegationError::InvalidPrefix([raw[0], raw[1], raw[2]]));
    }
    let mut target = [0u8; 20];
    target.copy_from_slice(&raw[3..23]);
    Ok(target)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryPointVersion {
    V06,
    V07,
}

impl EntryPointVersion {
    const fn address(self) -> [u8; 20] {
        match self {
            Self::V06 => ENTRYPOINT_V06,
            Self::V07 => ENTRYPOINT_V07,
        }
    }

    fn of_address(addr: [u8; 20]) -> Option<Self> {
        if addr == ENTRYPOINT_V06 {
            Some(Self::V06)
        } else if addr == ENTRYPOINT_V07 {
            Some(Self::V07)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedEntryPoint {
    pub address: String,
    pub version: EntryPointVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AaRole {
    Eip7702Designator,
    Erc4337AccountV06,
    Erc4337AccountV07,
    Erc4337Paymaster,
    Erc1271Signer,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureVerifier {
    Ecrecover,
    P256Precompile,
    Erc1271Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AaFinding {
    UnprotectedValidateUserOp,
    UnprotectedPostOp,
    UncheckedEcrecoverZeroAddress,
    MissingMagicReturn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Eip712Info {
    pub has_domain_separator: bool,
    pub has_eip712_domain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AaReport {
    pub role: AaRole,
    pub delegation_target: Option<String>,
    pub pinned_entry_point: Option<PinnedEntryPoint>,
    pub has_entrypoint_caller_guard: bool,
    pub signature_verifiers: Vec<SignatureVerifier>,
    pub eip712: Eip712Info,
    pub findings: Vec<AaFinding>,
    pub recognized_selectors: Vec<String>,
}

fn hex_address(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

fn selector_hex(selector: &[u8; 4]) -> String {
    format!("0x{}", hex::encode(selector))
}

fn is_tracked_selector(selector: [u8; 4]) -> bool {
    TRACKED_SELECTORS.contains(&selector)
}

fn detect_selectors(insns: &[Instruction]) -> BTreeSet<[u8; 4]> {
    let mut found = BTreeSet::new();
    for insn in insns {
        if let Some(selector) = insn.imm_as_selector4()
            && is_tracked_selector(selector)
        {
            found.insert(selector);
        }
        if insn.opcode.byte == 0x7f && insn.immediate.len() == 32 {
            let high = [
                insn.immediate[0],
                insn.immediate[1],
                insn.immediate[2],
                insn.immediate[3],
            ];
            let low = [
                insn.immediate[28],
                insn.immediate[29],
                insn.immediate[30],
                insn.immediate[31],
            ];
            if is_tracked_selector(high) {
                found.insert(high);
            }
            if is_tracked_selector(low) {
                found.insert(low);
            }
        }
    }
    found
}

fn extract_push_address(insn: &Instruction) -> Option<[u8; 20]> {
    let immediate = &insn.immediate;
    if insn.opcode.byte == 0x7f {
        if immediate.len() == 32 && immediate[..12].iter().all(|&byte| byte == 0) {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&immediate[12..32]);
            return Some(addr);
        }
        return None;
    }
    if (0x60..=0x73).contains(&insn.opcode.byte) && !immediate.is_empty() && immediate.len() <= 20 {
        let mut addr = [0u8; 20];
        addr[20 - immediate.len()..].copy_from_slice(immediate);
        return Some(addr);
    }
    None
}

fn detect_entry_point_versions(insns: &[Instruction]) -> BTreeSet<EntryPointVersion> {
    let mut versions = BTreeSet::new();
    for insn in insns {
        if let Some(addr) = extract_push_address(insn)
            && let Some(version) = EntryPointVersion::of_address(addr)
        {
            versions.insert(version);
        }
    }
    versions
}

fn detect_entrypoint_caller_guard(insns: &[Instruction]) -> bool {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x33 {
            // CALLER
            continue;
        }
        let start = idx.saturating_sub(4);
        let end = (idx + 13).min(insns.len());
        for candidate in start..end {
            if extract_push_address(&insns[candidate])
                .and_then(EntryPointVersion::of_address)
                .is_none()
            {
                continue;
            }
            let lo = idx.min(candidate);
            let cmp_end = (idx.max(candidate) + 4).min(insns.len());
            let has_comparison = insns[lo..cmp_end]
                .iter()
                .any(|item| matches!(item.opcode.byte, 0x14 | 0x18 | 0x03));
            let branch_end = (idx.max(candidate) + 8).min(insns.len());
            let has_branch = insns[lo..branch_end]
                .iter()
                .any(|item| item.opcode.byte == 0x57);
            if has_comparison && has_branch {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
enum StackVal {
    Const([u8; 32]),
    Unknown,
}

#[derive(Default)]
struct CallAnalysis {
    ecrecover_calls: Vec<usize>,
    p256_calls: Vec<usize>,
    forward_targets: BTreeSet<[u8; 20]>,
}

fn stack_word_address(value: StackVal) -> Option<[u8; 20]> {
    let StackVal::Const(word) = value else {
        return None;
    };
    if word[..12].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..32]);
    Some(addr)
}

fn analyze_calls(insns: &[Instruction], cfg: &ControlFlowGraph) -> CallAnalysis {
    let index_by_pc: BTreeMap<usize, usize> = insns
        .iter()
        .enumerate()
        .map(|(index, insn)| (insn.pc, index))
        .collect();
    let mut analysis = CallAnalysis::default();

    for block in cfg.blocks.values() {
        let start = block.insn_start.min(insns.len());
        let end = block.insn_end.min(insns.len());
        if start >= end {
            continue;
        }
        let mut stack: Vec<StackVal> = Vec::new();

        for insn in &insns[start..end] {
            let byte = insn.opcode.byte;
            match byte {
                0x5f => stack.push(StackVal::Const([0u8; 32])),
                0x60..=0x7f => {
                    let value = insn
                        .imm_as_word32()
                        .map_or(StackVal::Unknown, StackVal::Const);
                    stack.push(value);
                }
                0x80..=0x8f => {
                    let depth = usize::from(byte - 0x80);
                    let value = stack
                        .len()
                        .checked_sub(depth + 1)
                        .and_then(|pos| stack.get(pos))
                        .copied()
                        .unwrap_or(StackVal::Unknown);
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = usize::from(byte - 0x90) + 1;
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                _ => {
                    if matches!(byte, 0xf1 | 0xf2 | 0xf4 | 0xfa) {
                        let target = stack
                            .len()
                            .checked_sub(2)
                            .and_then(|pos| stack.get(pos))
                            .copied()
                            .and_then(stack_word_address);
                        if let Some(addr) = target
                            && let Some(&call_index) = index_by_pc.get(&insn.pc)
                        {
                            if addr == ECRECOVER_ADDRESS {
                                analysis.ecrecover_calls.push(call_index);
                            } else if addr == P256_PRECOMPILE_ADDRESS {
                                analysis.p256_calls.push(call_index);
                            } else if addr != [0u8; 20]
                                && EntryPointVersion::of_address(addr).is_none()
                            {
                                analysis.forward_targets.insert(addr);
                            }
                        }
                    }
                    for _ in 0..usize::from(insn.opcode.inputs) {
                        stack.pop();
                    }
                    for _ in 0..usize::from(insn.opcode.outputs) {
                        stack.push(StackVal::Unknown);
                    }
                }
            }
        }
    }

    analysis
}

fn is_zero_push(insn: &Instruction) -> bool {
    insn.opcode.is_push()
        && insn
            .imm_as_word32()
            .is_some_and(|word| word.iter().all(|&byte| byte == 0))
}

fn has_ecrecover_zero_check(insns: &[Instruction], call_index: usize) -> bool {
    let end = (call_index + 48).min(insns.len());
    let mut saw_return_data_read = false;
    let mut last_zero_push: Option<usize> = None;
    let mut last_return_data_read: Option<usize> = None;

    for (index, insn) in insns.iter().enumerate().take(end).skip(call_index + 1) {
        let byte = insn.opcode.byte;
        if matches!(byte, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa | 0xff) {
            break;
        }
        if matches!(byte, 0x3e | 0x51) {
            saw_return_data_read = true;
            last_return_data_read = Some(index);
        }
        if is_zero_push(insn) {
            last_zero_push = Some(index);
        }
        if byte == 0x15 && saw_return_data_read {
            let near_read = last_return_data_read.is_some_and(|read| index - read <= 12);
            let near_branch = (index + 1..(index + 5).min(insns.len()))
                .any(|next| matches!(insns[next].opcode.byte, 0x56 | 0x57));
            if near_read || near_branch {
                return true;
            }
        }
        if byte == 0x14 && saw_return_data_read {
            let zero_compared = last_zero_push.is_some_and(|zero| index - zero <= 4);
            let near_read = last_return_data_read.is_some_and(|read| index - read <= 12);
            let near_branch = (index + 1..(index + 5).min(insns.len()))
                .any(|next| matches!(insns[next].opcode.byte, 0x56 | 0x57));
            if zero_compared && (near_read || near_branch) {
                return true;
            }
        }
        if matches!(byte, 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff) {
            break;
        }
    }
    false
}

fn has_magic_return(insns: &[Instruction]) -> bool {
    for (index, insn) in insns.iter().enumerate() {
        let compare_end = (index + 4).min(insns.len());
        let next_is_comparison = insns[index + 1..compare_end].iter().any(|item| {
            matches!(
                item.opcode.byte,
                0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x18
            )
        });

        if insn.opcode.byte == 0x7f
            && insn.immediate.len() == 32
            && insn.immediate.starts_with(&SEL_IS_VALID_SIGNATURE)
            && insn.immediate[4..].iter().all(|&byte| byte == 0)
            && !next_is_comparison
        {
            return true;
        }
        if insn.opcode.byte == 0x63
            && insn.immediate.len() == 4
            && insn.immediate.as_slice() == SEL_IS_VALID_SIGNATURE.as_slice()
            && !next_is_comparison
        {
            let lookahead_end = (index + 11).min(insns.len());
            let looks_returned = insns[index + 1..lookahead_end]
                .iter()
                .any(|item| matches!(item.opcode.byte, 0x1b | 0x52 | 0x53 | 0xf3));
            if looks_returned {
                return true;
            }
        }
    }
    false
}

fn select_pinned_entry_point(
    role: AaRole,
    versions: &BTreeSet<EntryPointVersion>,
    selectors: &BTreeSet<[u8; 4]>,
) -> Option<PinnedEntryPoint> {
    let preferred = match role {
        AaRole::Erc4337AccountV07 => EntryPointVersion::V07,
        AaRole::Erc4337AccountV06 => EntryPointVersion::V06,
        AaRole::Erc4337Paymaster
            if selectors.contains(&SEL_VALIDATE_PAYMASTER_USER_OP_V07)
                || selectors.contains(&SEL_POST_OP_V07) =>
        {
            EntryPointVersion::V07
        }
        _ => EntryPointVersion::V06,
    };
    let version = if versions.contains(&preferred) {
        preferred
    } else {
        versions.iter().next().copied()?
    };
    let addr = version.address();
    Some(PinnedEntryPoint {
        address: hex_address(&addr),
        version,
    })
}

/// Analyze runtime EVM bytecode for Account Abstraction roles, signature verifiers,
/// EIP-712 domain detection, and AA-specific security findings.
pub fn analyze_aa(raw: &[u8]) -> AaReport {
    if let Ok(target) = parse_eip7702_delegation(raw) {
        return AaReport {
            role: AaRole::Eip7702Designator,
            delegation_target: Some(hex_address(&target)),
            pinned_entry_point: None,
            has_entrypoint_caller_guard: false,
            signature_verifiers: Vec::new(),
            eip712: Eip712Info::default(),
            findings: Vec::new(),
            recognized_selectors: Vec::new(),
        };
    }

    let (executable, _metadata) = strip_metadata(raw);
    let insns = disassemble(executable);
    let cfg = ControlFlowGraph::build(&insns);
    let selectors = detect_selectors(&insns);

    let has_validate_user_op = selectors.contains(&SEL_VALIDATE_USER_OP_V06)
        || selectors.contains(&SEL_VALIDATE_USER_OP_V07);
    let has_paymaster = selectors.contains(&SEL_VALIDATE_PAYMASTER_USER_OP_V06)
        || selectors.contains(&SEL_VALIDATE_PAYMASTER_USER_OP_V07)
        || selectors.contains(&SEL_POST_OP_V06)
        || selectors.contains(&SEL_POST_OP_V07);
    let has_post_op = selectors.contains(&SEL_POST_OP_V06) || selectors.contains(&SEL_POST_OP_V07);
    let has_is_valid_signature = selectors.contains(&SEL_IS_VALID_SIGNATURE);

    let role = if has_paymaster {
        AaRole::Erc4337Paymaster
    } else if selectors.contains(&SEL_VALIDATE_USER_OP_V07) {
        AaRole::Erc4337AccountV07
    } else if selectors.contains(&SEL_VALIDATE_USER_OP_V06) {
        AaRole::Erc4337AccountV06
    } else if has_is_valid_signature {
        AaRole::Erc1271Signer
    } else {
        AaRole::None
    };

    let entry_point_versions = detect_entry_point_versions(&insns);
    let pinned_entry_point = select_pinned_entry_point(role, &entry_point_versions, &selectors);
    let has_entrypoint_caller_guard = detect_entrypoint_caller_guard(&insns);
    let calls = analyze_calls(&insns, &cfg);
    let has_magic = has_magic_return(&insns);

    let mut verifiers = BTreeSet::new();
    let mut findings = BTreeSet::new();

    if !calls.ecrecover_calls.is_empty() {
        verifiers.insert(SignatureVerifier::Ecrecover);
        if calls
            .ecrecover_calls
            .iter()
            .any(|&call_index| !has_ecrecover_zero_check(&insns, call_index))
        {
            findings.insert(AaFinding::UncheckedEcrecoverZeroAddress);
        }
    }
    if !calls.p256_calls.is_empty() {
        verifiers.insert(SignatureVerifier::P256Precompile);
    }
    if has_is_valid_signature && !calls.forward_targets.is_empty() {
        verifiers.insert(SignatureVerifier::Erc1271Forward);
    }

    if matches!(role, AaRole::Erc4337AccountV06 | AaRole::Erc4337AccountV07)
        && has_validate_user_op
        && !has_entrypoint_caller_guard
    {
        findings.insert(AaFinding::UnprotectedValidateUserOp);
    }
    if has_post_op && !has_entrypoint_caller_guard {
        findings.insert(AaFinding::UnprotectedPostOp);
    }
    if has_is_valid_signature && !has_magic {
        findings.insert(AaFinding::MissingMagicReturn);
    }

    let eip712 = Eip712Info {
        has_domain_separator: selectors.contains(&SEL_DOMAIN_SEPARATOR),
        has_eip712_domain: selectors.contains(&SEL_EIP712_DOMAIN),
    };
    let recognized_selectors = selectors.iter().map(selector_hex).collect::<Vec<String>>();

    AaReport {
        role,
        delegation_target: None,
        pinned_entry_point,
        has_entrypoint_caller_guard,
        signature_verifiers: verifiers.into_iter().collect(),
        eip712,
        findings: findings.into_iter().collect(),
        recognized_selectors,
    }
}

// ---------------------------------------------------------------------------
// Synthetic bytecode fixtures (assembled programmatically, no deployed code)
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push_u8(&mut self, value: u8) {
        self.op(0x60);
        self.code.push(value);
    }

    fn push_u16(&mut self, value: u16) {
        self.op(0x61);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push_sel(&mut self, selector: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn push_addr(&mut self, addr: &[u8; 20]) {
        self.op(0x73);
        self.code.extend_from_slice(addr);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        self.op(0x7f);
        self.code.extend_from_slice(&word);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = self
                .labels
                .get(label)
                .copied()
                .unwrap_or_else(|| panic!("missing fixture label {label}"));
            let encoded = u16::try_from(target).expect("fixture fits in PUSH2");
            self.code[*pos..*pos + 2].copy_from_slice(&encoded.to_be_bytes());
        }
        self.code
    }
}

fn entry_point_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(addr);
    word
}

fn emit_entrypoint_guard(asm: &mut Asm, entry_point: &[u8; 20], fail_label: &str) {
    asm.op(0x33); // CALLER
    asm.push_addr(entry_point);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label(fail_label);
    asm.op(0x57); // JUMPI to revert block when caller != entryPoint
}

fn validate_user_op_selector(version: EntryPointVersion) -> [u8; 4] {
    match version {
        EntryPointVersion::V06 => SEL_VALIDATE_USER_OP_V06,
        EntryPointVersion::V07 => SEL_VALIDATE_USER_OP_V07,
    }
}

fn account_fixture(version: EntryPointVersion, guarded: bool) -> Vec<u8> {
    let entry_point = version.address();
    let mut asm = Asm::new();
    if guarded {
        emit_entrypoint_guard(&mut asm, &entry_point, "guard_fail");
    }
    asm.push_sel(validate_user_op_selector(version));
    asm.op(0x50); // POP
    asm.push_sel(SEL_EXECUTE);
    asm.op(0x50);
    asm.push_sel(SEL_EXECUTE_BATCH);
    asm.op(0x50);
    asm.push_sel(SEL_ENTRYPOINT);
    asm.op(0x50);
    asm.push_word(entry_point_word(&entry_point));
    asm.op(0x50);
    asm.op(0x00); // STOP on allowed path
    if guarded {
        asm.label("guard_fail");
        asm.push0();
        asm.push0();
        asm.op(0xfd); // REVERT
    }
    asm.finish()
}

fn paymaster_fixture(version: EntryPointVersion, guarded: bool) -> Vec<u8> {
    let entry_point = version.address();
    let (validate_selector, post_op_selector) = match version {
        EntryPointVersion::V06 => (SEL_VALIDATE_PAYMASTER_USER_OP_V06, SEL_POST_OP_V06),
        EntryPointVersion::V07 => (SEL_VALIDATE_PAYMASTER_USER_OP_V07, SEL_POST_OP_V07),
    };
    let mut asm = Asm::new();
    if guarded {
        emit_entrypoint_guard(&mut asm, &entry_point, "guard_fail");
    }
    asm.push_sel(validate_selector);
    asm.op(0x50);
    asm.push_sel(post_op_selector);
    asm.op(0x50);
    asm.push_sel(SEL_ENTRYPOINT);
    asm.op(0x50);
    asm.push_addr(&entry_point);
    asm.op(0x50);
    asm.op(0x00);
    if guarded {
        asm.label("guard_fail");
        asm.push0();
        asm.push0();
        asm.op(0xfd);
    }
    asm.finish()
}

#[derive(Clone, Copy)]
enum StaticCallTarget {
    Ecrecover,
    P256,
    Address([u8; 20]),
}

impl StaticCallTarget {
    fn emit(self, asm: &mut Asm) {
        // Push call arguments in reverse EVM pop order: retSize, retOffset,
        // argsSize, argsOffset, address, gas, STATICCALL.
        asm.push_u8(0x20);
        asm.push_u8(0x80);
        asm.push_u8(0x80);
        asm.push0();
        match self {
            Self::Ecrecover => asm.push_u8(0x01),
            Self::P256 => asm.push_u16(0x0100),
            Self::Address(addr) => asm.push_addr(&addr),
        }
        asm.op(0x5a); // GAS
        asm.op(0xfa); // STATICCALL
    }
}

fn erc1271_fixture(target: StaticCallTarget, zero_check: bool, magic: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    // Minimal selector dispatch: DUP1; PUSH4 0x1626ba7e; EQ; PUSH body; JUMPI.
    asm.push0();
    asm.op(0x80);
    asm.push_sel(SEL_IS_VALID_SIGNATURE);
    asm.op(0x14); // EQ (selector comparison, not a magic return)
    asm.push_label("body");
    asm.op(0x57);
    asm.op(0x00);
    asm.label("body");
    target.emit(&mut asm);
    asm.op(0x15); // ISZERO on staticcall success flag
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_u8(0x80);
    asm.op(0x51); // MLOAD recovered signer / verification result
    if zero_check {
        asm.op(0x15); // ISZERO signer: reject address(0)
        asm.push_label("fail");
        asm.op(0x57);
    } else {
        asm.op(0x50); // POP without zero-address check
    }
    if magic {
        asm.push_sel(SEL_IS_VALID_SIGNATURE);
        asm.push_u8(0xe0);
        asm.op(0x1b); // SHL 224 => left-aligned bytes4 magic word
        asm.push_u8(0x00);
        asm.op(0x52); // MSTORE
        asm.push_u8(0x20);
        asm.push_u8(0x00);
        asm.op(0xf3); // RETURN 32 bytes
    } else {
        asm.push_u8(0x20);
        asm.push_u8(0x00);
        asm.op(0xf3); // RETURN 32 zero bytes (missing magic value)
    }
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn eip712_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_sel(SEL_DOMAIN_SEPARATOR);
    asm.op(0x50);
    asm.push_sel(SEL_EIP712_DOMAIN);
    asm.op(0x50);
    asm.op(0x00);
    asm.finish()
}

fn erc20_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    // transfer(address,uint256), balanceOf(address), totalSupply(), approve(address,uint256)
    for selector in [
        [0xa9, 0x05, 0x9c, 0xbb],
        [0x70, 0x08, 0x2a, 0x31],
        [0x18, 0x16, 0x0d, 0xdd],
        [0xdd, 0x62, 0xed, 0x3e],
    ] {
        asm.push_sel(selector);
        asm.op(0x50);
    }
    asm.op(0x00);
    asm.finish()
}

fn adversarial_code(len: usize) -> Vec<u8> {
    let mut state: u32 = 0x9e37_79b9;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state & 0xff) as u8);
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn known_selectors_match_keccak_signatures() {
    let selector_of =
        |signature: &str| format!("0x{}", &keccak256_hex(signature.as_bytes())[2..10]);
    let v06_tuple =
        "(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)";
    let v07_tuple = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";

    assert_eq!(
        selector_of(&format!("validateUserOp({v06_tuple},bytes32,uint256)")),
        selector_hex(&SEL_VALIDATE_USER_OP_V06)
    );
    assert_eq!(
        selector_of(&format!("validateUserOp({v07_tuple},bytes32,uint256)")),
        selector_hex(&SEL_VALIDATE_USER_OP_V07)
    );
    assert_eq!(
        selector_of("execute(address,uint256,bytes)"),
        selector_hex(&SEL_EXECUTE)
    );
    assert_eq!(
        selector_of("executeBatch((address,uint256,bytes)[])"),
        selector_hex(&SEL_EXECUTE_BATCH)
    );
    assert_eq!(selector_of("entryPoint()"), selector_hex(&SEL_ENTRYPOINT));
    assert_eq!(
        selector_of(&format!(
            "validatePaymasterUserOp({v06_tuple},bytes32,uint256)"
        )),
        selector_hex(&SEL_VALIDATE_PAYMASTER_USER_OP_V06)
    );
    assert_eq!(
        selector_of(&format!(
            "validatePaymasterUserOp({v07_tuple},bytes32,uint256)"
        )),
        selector_hex(&SEL_VALIDATE_PAYMASTER_USER_OP_V07)
    );
    assert_eq!(
        selector_of("postOp(uint8,bytes,uint256)"),
        selector_hex(&SEL_POST_OP_V06)
    );
    assert_eq!(
        selector_of("postOp(uint8,bytes,uint256,uint256)"),
        selector_hex(&SEL_POST_OP_V07)
    );
    assert_eq!(
        selector_of("isValidSignature(bytes32,bytes)"),
        selector_hex(&SEL_IS_VALID_SIGNATURE)
    );
    assert_eq!(
        selector_of("eip712Domain()"),
        selector_hex(&SEL_EIP712_DOMAIN)
    );
    assert_eq!(
        selector_of("DOMAIN_SEPARATOR()"),
        selector_hex(&SEL_DOMAIN_SEPARATOR)
    );
}

#[test]
fn eip7702_exact_designator_parses_and_classifies() {
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&[0x42; 20]);
    let decoded = decode_hex_bytecode(&format!("0x{}", hex::encode(&raw)))
        .expect("valid delegation hex decodes");
    assert_eq!(decoded, raw);

    let target = parse_eip7702_delegation(&raw).expect("exact 23-byte designator parses");
    assert_eq!(target, [0x42; 20]);
    assert_eq!(
        hex_address(&target),
        "0x4242424242424242424242424242424242424242"
    );

    let report = analyze_aa(&raw);
    assert_eq!(report.role, AaRole::Eip7702Designator);
    assert_eq!(report.delegation_target, Some(hex_address(&target)));
    assert!(report.findings.is_empty());
    assert!(report.signature_verifiers.is_empty());

    let insns = disassemble(&raw);
    let proxy = detect_proxy(&raw, &insns);
    assert_eq!(proxy.kind, ProxyKind::Eip7702Delegation);
    assert_eq!(proxy.static_target, Some(hex_address(&target)));
}

#[test]
fn eip7702_rejects_malformed_lengths_and_eof_magic() {
    let mut valid = vec![0xef, 0x01, 0x00];
    valid.extend_from_slice(&[0x11; 20]);

    assert_eq!(
        parse_eip7702_delegation(&valid[..22]),
        Err(DelegationError::WrongLength { len: 22 })
    );
    let mut too_long = valid.clone();
    too_long.push(0x00);
    assert_eq!(
        parse_eip7702_delegation(&too_long),
        Err(DelegationError::WrongLength { len: 24 })
    );
    assert_eq!(
        parse_eip7702_delegation(&[]),
        Err(DelegationError::WrongLength { len: 0 })
    );

    let mut eof_magic = vec![0xef, 0x00];
    eof_magic.extend_from_slice(&[0xaa; 21]);
    assert_eq!(
        parse_eip7702_delegation(&eof_magic),
        Err(DelegationError::EofMagic)
    );
    assert_eq!(
        parse_eip7702_delegation(&[0xef, 0x00]),
        Err(DelegationError::EofMagic)
    );

    let mut invalid_prefix = vec![0xef, 0x01, 0x01];
    invalid_prefix.extend_from_slice(&[0x22; 20]);
    assert_eq!(
        parse_eip7702_delegation(&invalid_prefix),
        Err(DelegationError::InvalidPrefix([0xef, 0x01, 0x01]))
    );

    // Malformed designator fragments are not classified as EOAs/proxies.
    assert_eq!(analyze_aa(&eof_magic).role, AaRole::None);
    assert_eq!(analyze_aa(&invalid_prefix).role, AaRole::None);
}

#[test]
fn erc4337_v06_account_safe_has_pinned_entrypoint_and_caller_guard() {
    let code = account_fixture(EntryPointVersion::V06, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert_eq!(
        report.pinned_entry_point,
        Some(PinnedEntryPoint {
            address: "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789".to_string(),
            version: EntryPointVersion::V06,
        })
    );
    assert!(report.has_entrypoint_caller_guard);
    assert!(report.findings.is_empty());
    assert_eq!(
        report.recognized_selectors,
        vec![
            selector_hex(&SEL_EXECUTE_BATCH),
            selector_hex(&SEL_VALIDATE_USER_OP_V06),
            selector_hex(&SEL_ENTRYPOINT),
            selector_hex(&SEL_EXECUTE),
        ]
    );
}

#[test]
fn erc4337_v07_account_safe_has_pinned_entrypoint_and_caller_guard() {
    let code = account_fixture(EntryPointVersion::V07, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV07);
    assert_eq!(
        report.pinned_entry_point,
        Some(PinnedEntryPoint {
            address: "0x0000000071727de22e5e9d8baf0edac6f37da032".to_string(),
            version: EntryPointVersion::V07,
        })
    );
    assert!(report.has_entrypoint_caller_guard);
    assert!(report.findings.is_empty());
    assert_eq!(
        report.recognized_selectors,
        vec![
            selector_hex(&SEL_VALIDATE_USER_OP_V07),
            selector_hex(&SEL_EXECUTE_BATCH),
            selector_hex(&SEL_ENTRYPOINT),
            selector_hex(&SEL_EXECUTE),
        ]
    );
}

#[test]
fn erc4337_v06_account_without_guard_flags_unprotected_validate_user_op() {
    let code = account_fixture(EntryPointVersion::V06, false);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(report.findings, vec![AaFinding::UnprotectedValidateUserOp]);
    assert!(report.pinned_entry_point.is_some());
}

#[test]
fn erc4337_v07_account_without_guard_flags_unprotected_validate_user_op() {
    let code = account_fixture(EntryPointVersion::V07, false);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV07);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(report.findings, vec![AaFinding::UnprotectedValidateUserOp]);
    assert_eq!(
        report.pinned_entry_point.as_ref().map(|pin| pin.version),
        Some(EntryPointVersion::V07)
    );
}

#[test]
fn erc4337_paymaster_safe_with_entrypoint_guard() {
    let code = paymaster_fixture(EntryPointVersion::V06, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337Paymaster);
    assert!(report.has_entrypoint_caller_guard);
    assert!(report.findings.is_empty());
    assert_eq!(
        report.pinned_entry_point,
        Some(PinnedEntryPoint {
            address: "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789".to_string(),
            version: EntryPointVersion::V06,
        })
    );
    assert_eq!(
        report.recognized_selectors,
        vec![
            selector_hex(&SEL_POST_OP_V06),
            selector_hex(&SEL_ENTRYPOINT),
            selector_hex(&SEL_VALIDATE_PAYMASTER_USER_OP_V06),
        ]
    );
}

#[test]
fn erc4337_paymaster_unprotected_post_op_flags_finding() {
    let code = paymaster_fixture(EntryPointVersion::V07, false);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337Paymaster);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(report.findings, vec![AaFinding::UnprotectedPostOp]);
    assert_eq!(
        report.pinned_entry_point.as_ref().map(|pin| pin.version),
        Some(EntryPointVersion::V07)
    );
    assert!(
        !report
            .recognized_selectors
            .contains(&selector_hex(&SEL_POST_OP_V06))
    );
    assert!(
        report
            .recognized_selectors
            .contains(&selector_hex(&SEL_POST_OP_V07))
    );
}

#[test]
fn erc1271_safe_ecrecover_with_zero_check_and_magic() {
    let code = erc1271_fixture(StaticCallTarget::Ecrecover, true, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc1271Signer);
    assert_eq!(
        report.signature_verifiers,
        vec![SignatureVerifier::Ecrecover]
    );
    assert!(report.findings.is_empty());
    assert_eq!(
        report.recognized_selectors,
        vec![selector_hex(&SEL_IS_VALID_SIGNATURE)]
    );
}

#[test]
fn erc1271_unchecked_ecrecover_zero_address_is_flagged() {
    let code = erc1271_fixture(StaticCallTarget::Ecrecover, false, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc1271Signer);
    assert_eq!(
        report.signature_verifiers,
        vec![SignatureVerifier::Ecrecover]
    );
    assert_eq!(
        report.findings,
        vec![AaFinding::UncheckedEcrecoverZeroAddress]
    );
}

#[test]
fn erc1271_missing_magic_return_is_flagged() {
    let code = erc1271_fixture(StaticCallTarget::Ecrecover, true, false);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc1271Signer);
    assert_eq!(report.findings, vec![AaFinding::MissingMagicReturn]);
    assert_eq!(
        report.signature_verifiers,
        vec![SignatureVerifier::Ecrecover]
    );
}

#[test]
fn erc1271_forwarding_call_is_detected() {
    let code = erc1271_fixture(StaticCallTarget::Address([0xab; 20]), false, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc1271Signer);
    assert_eq!(
        report.signature_verifiers,
        vec![SignatureVerifier::Erc1271Forward]
    );
    assert!(report.findings.is_empty());
}

#[test]
fn rip7212_p256_passkey_precompile_is_detected() {
    let code = erc1271_fixture(StaticCallTarget::P256, false, true);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc1271Signer);
    assert_eq!(
        report.signature_verifiers,
        vec![SignatureVerifier::P256Precompile]
    );
    assert!(report.findings.is_empty());
}

#[test]
fn eip712_domain_selectors_are_detected() {
    let code = eip712_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::None);
    assert!(report.eip712.has_domain_separator);
    assert!(report.eip712.has_eip712_domain);
    assert!(report.findings.is_empty());
    assert_eq!(
        report.recognized_selectors,
        vec![
            selector_hex(&SEL_DOMAIN_SEPARATOR),
            selector_hex(&SEL_EIP712_DOMAIN),
        ]
    );
}

#[test]
fn erc20_negative_control_has_no_aa_role_or_findings() {
    let code = erc20_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::None);
    assert_eq!(report.delegation_target, None);
    assert_eq!(report.pinned_entry_point, None);
    assert!(!report.has_entrypoint_caller_guard);
    assert!(report.signature_verifiers.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.recognized_selectors.is_empty());
    assert!(!report.eip712.has_domain_separator);
    assert!(!report.eip712.has_eip712_domain);

    // The shared Stage 1+2 public pipeline also accepts the fixture without panicking.
    let (analysis, _insns, _cfg) = analyze_bytecode(&code);
    assert_eq!(analysis.raw_len, code.len());
}

#[test]
fn empty_bytecode_is_handled_without_panics() {
    let report = analyze_aa(&[]);
    assert_eq!(
        report,
        AaReport {
            role: AaRole::None,
            delegation_target: None,
            pinned_entry_point: None,
            has_entrypoint_caller_guard: false,
            signature_verifiers: Vec::new(),
            eip712: Eip712Info::default(),
            findings: Vec::new(),
            recognized_selectors: Vec::new(),
        }
    );
}

#[test]
fn twenty_four_kib_adversarial_bytecode_is_bounded_and_deterministic() {
    let code = adversarial_code(24 * 1024);
    assert_eq!(code.len(), 24 * 1024);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::None);
    assert!(report.findings.is_empty());
    assert!(report.signature_verifiers.is_empty());
    assert_eq!(report, analyze_aa(&code));
}

#[test]
fn repeated_analysis_is_deterministic() {
    let fixtures = [
        account_fixture(EntryPointVersion::V06, true),
        account_fixture(EntryPointVersion::V07, false),
        paymaster_fixture(EntryPointVersion::V06, true),
        paymaster_fixture(EntryPointVersion::V07, false),
        erc1271_fixture(StaticCallTarget::Ecrecover, true, true),
        erc1271_fixture(StaticCallTarget::Ecrecover, false, false),
        erc1271_fixture(StaticCallTarget::P256, false, true),
        eip712_fixture(),
        erc20_fixture(),
    ];
    for code in fixtures {
        let first = analyze_aa(&code);
        let second = analyze_aa(&code);
        let third = analyze_aa(&code);
        assert_eq!(first, second);
        assert_eq!(second, third);
    }
}
