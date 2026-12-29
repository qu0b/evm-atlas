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
    /// `0xef0100 || 0x00..00` is an EIP-7702 revocation marker, not a valid
    /// non-zero delegate target.
    ZeroTarget,
}

/// Parse an exact EIP-7702 delegation designator (`0xef0100 || 20-byte address`).
///
/// Rejects every non-23-byte input, explicitly rejects EOF magic (`0xef00`) before
/// the generic length/prefix checks, and distinguishes the all-zero revocation
/// designator from a real non-zero delegate target. Any longer contract that
/// merely embeds `0xef0100` in a data section is rejected by the exact length
/// check and never classified as a designator.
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
    if target == [0u8; 20] {
        return Err(DelegationError::ZeroTarget);
    }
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
    UnprotectedExecute,
    UncheckedEcrecoverZeroAddress,
    PotentialZeroOwnerEcrecover,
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
        // Only PUSH1..PUSH4 selector immediates count as selector evidence. Do not
        // scan arbitrary 32-byte PUSH words: contracts commonly embed 0x1626ba7e
        // or other selector bytes inside data constants without implementing a
        // corresponding function.
        if let Some(selector) = insn.imm_as_selector4()
            && is_tracked_selector(selector)
        {
            found.insert(selector);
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum GuardExpr {
    Caller,
    ConstWord([u8; 32]),
    Storage,
    Eq(Box<GuardExpr>, Box<GuardExpr>),
    Or(Box<GuardExpr>, Box<GuardExpr>),
    And(Box<GuardExpr>, Box<GuardExpr>),
    Xor(Box<GuardExpr>, Box<GuardExpr>),
    IsZero(Box<GuardExpr>),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GuardAtom {
    Bool(bool),
    Word([u8; 32]),
    Storage,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CallerToken {
    Const([u8; 20]),
    Storage,
}

#[derive(Debug, Default, Clone, Copy)]
struct CallerGuardAnalysis {
    entry_point: bool,
    owner: bool,
}

fn guard_eval(expr: &GuardExpr, caller: &GuardAtom) -> GuardAtom {
    match expr {
        GuardExpr::Caller => caller.clone(),
        GuardExpr::ConstWord(word) => GuardAtom::Word(*word),
        GuardExpr::Storage => GuardAtom::Storage,
        GuardExpr::Unknown => GuardAtom::Unknown,
        GuardExpr::Eq(lhs, rhs) => match (guard_eval(lhs, caller), guard_eval(rhs, caller)) {
            (GuardAtom::Bool(a), GuardAtom::Bool(b)) => GuardAtom::Bool(a == b),
            (GuardAtom::Word(a), GuardAtom::Word(b)) => GuardAtom::Bool(a == b),
            (GuardAtom::Storage, GuardAtom::Storage) => GuardAtom::Bool(true),
            (GuardAtom::Other, GuardAtom::Other) => GuardAtom::Bool(true),
            (GuardAtom::Unknown, _) | (_, GuardAtom::Unknown) => GuardAtom::Unknown,
            _ => GuardAtom::Bool(false),
        },
        GuardExpr::IsZero(inner) => match guard_eval(inner, caller) {
            GuardAtom::Bool(value) => GuardAtom::Bool(!value),
            GuardAtom::Word(word) => GuardAtom::Bool(word.iter().all(|&byte| byte == 0)),
            _ => GuardAtom::Unknown,
        },
        GuardExpr::Or(lhs, rhs) => match (guard_eval(lhs, caller), guard_eval(rhs, caller)) {
            (GuardAtom::Bool(a), GuardAtom::Bool(b)) => GuardAtom::Bool(a || b),
            _ => GuardAtom::Unknown,
        },
        GuardExpr::And(lhs, rhs) => match (guard_eval(lhs, caller), guard_eval(rhs, caller)) {
            (GuardAtom::Bool(a), GuardAtom::Bool(b)) => GuardAtom::Bool(a && b),
            _ => GuardAtom::Unknown,
        },
        GuardExpr::Xor(lhs, rhs) => match (guard_eval(lhs, caller), guard_eval(rhs, caller)) {
            (GuardAtom::Bool(a), GuardAtom::Bool(b)) => GuardAtom::Bool(a ^ b),
            _ => GuardAtom::Unknown,
        },
    }
}

fn caller_token_from(expr: &GuardExpr) -> Option<CallerToken> {
    match expr {
        GuardExpr::ConstWord(word) if word[..12].iter().all(|&byte| byte == 0) => {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&word[12..]);
            Some(CallerToken::Const(addr))
        }
        GuardExpr::Storage => Some(CallerToken::Storage),
        _ => None,
    }
}

fn collect_caller_tokens(expr: &GuardExpr, out: &mut Vec<CallerToken>) {
    match expr {
        GuardExpr::Eq(lhs, rhs) => {
            if matches!(lhs.as_ref(), GuardExpr::Caller)
                && let Some(token) = caller_token_from(rhs)
            {
                out.push(token);
            }
            if matches!(rhs.as_ref(), GuardExpr::Caller)
                && let Some(token) = caller_token_from(lhs)
            {
                out.push(token);
            }
            collect_caller_tokens(lhs, out);
            collect_caller_tokens(rhs, out);
        }
        GuardExpr::Or(lhs, rhs) | GuardExpr::And(lhs, rhs) | GuardExpr::Xor(lhs, rhs) => {
            collect_caller_tokens(lhs, out);
            collect_caller_tokens(rhs, out);
        }
        GuardExpr::IsZero(inner) => collect_caller_tokens(inner, out),
        _ => {}
    }
}

fn guard_expr_as_pc(expr: &GuardExpr) -> Option<usize> {
    let GuardExpr::ConstWord(word) = expr else {
        return None;
    };
    if word[..24].iter().any(|&byte| byte != 0) {
        return None;
    }
    let bytes: [u8; 8] = word[24..32].try_into().ok()?;
    usize::try_from(u64::from_be_bytes(bytes)).ok()
}

fn is_effect_opcode(byte: u8) -> bool {
    matches!(
        byte,
        0x55 | 0x5d | 0xa0..=0xa4 | 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa | 0xff
    )
}

fn classify_guard_branch(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    jumpi_idx: usize,
    cond: &GuardExpr,
    dest_pc: usize,
    first_effect_idx: Option<usize>,
    guards: &mut CallerGuardAnalysis,
) {
    // A post-effect check cannot protect state that has already been mutated.
    if first_effect_idx.is_some_and(|effect| jumpi_idx > effect) {
        return;
    }
    let dest_fails = cfg
        .blocks
        .get(&dest_pc)
        .is_some_and(|block| block.ends_with_revert);
    let fall_fails = insns
        .get(jumpi_idx + 1)
        .and_then(|next| cfg.blocks.get(&next.pc))
        .is_some_and(|block| block.ends_with_revert);
    let allowed_cond = match (dest_fails, fall_fails) {
        (true, false) => false,
        (false, true) => true,
        _ => return,
    };

    let mut tokens = Vec::new();
    collect_caller_tokens(cond, &mut tokens);
    tokens.sort();
    tokens.dedup();
    if tokens.is_empty() {
        return;
    }
    // Any arbitrary caller must not take the allowed branch.
    match guard_eval(cond, &GuardAtom::Other) {
        GuardAtom::Bool(value) if value != allowed_cond => {}
        _ => return,
    }

    for token in tokens {
        let caller_atom = match token {
            CallerToken::Const(addr) => {
                if addr == [0u8; 20] {
                    continue;
                }
                let mut word = [0u8; 32];
                word[12..].copy_from_slice(&addr);
                GuardAtom::Word(word)
            }
            CallerToken::Storage => GuardAtom::Storage,
        };
        match guard_eval(cond, &caller_atom) {
            GuardAtom::Bool(value) if value == allowed_cond => match token {
                CallerToken::Storage => guards.entry_point = true,
                CallerToken::Const(addr) => {
                    if EntryPointVersion::of_address(addr).is_some() {
                        guards.entry_point = true;
                    } else {
                        guards.owner = true;
                    }
                }
            },
            _ => {}
        }
    }
}

fn analyze_caller_guards(insns: &[Instruction], cfg: &ControlFlowGraph) -> CallerGuardAnalysis {
    let first_effect_idx = insns
        .iter()
        .position(|insn| is_effect_opcode(insn.opcode.byte));
    let mut guards = CallerGuardAnalysis::default();

    for block in cfg.blocks.values() {
        let start = block.insn_start.min(insns.len());
        let end = block.insn_end.min(insns.len());
        if start >= end {
            continue;
        }
        let mut stack: Vec<GuardExpr> = Vec::new();
        for (idx, insn) in insns.iter().enumerate().take(end).skip(start) {
            let byte = insn.opcode.byte;
            match byte {
                0x5f => stack.push(GuardExpr::ConstWord([0u8; 32])),
                0x60..=0x7f => {
                    let expr = insn
                        .imm_as_word32()
                        .map_or(GuardExpr::Unknown, GuardExpr::ConstWord);
                    stack.push(expr);
                }
                0x80..=0x8f => {
                    let depth = usize::from(byte - 0x80);
                    let value = stack
                        .len()
                        .checked_sub(depth + 1)
                        .and_then(|pos| stack.get(pos))
                        .cloned()
                        .unwrap_or(GuardExpr::Unknown);
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = usize::from(byte - 0x90) + 1;
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x33 => stack.push(GuardExpr::Caller),
                0x54 => {
                    stack.pop();
                    stack.push(GuardExpr::Storage);
                }
                0x14 => {
                    let rhs = stack.pop().unwrap_or(GuardExpr::Unknown);
                    let lhs = stack.pop().unwrap_or(GuardExpr::Unknown);
                    stack.push(GuardExpr::Eq(Box::new(lhs), Box::new(rhs)));
                }
                0x15 => {
                    let inner = stack.pop().unwrap_or(GuardExpr::Unknown);
                    stack.push(GuardExpr::IsZero(Box::new(inner)));
                }
                0x16..=0x18 => {
                    let rhs = stack.pop().unwrap_or(GuardExpr::Unknown);
                    let lhs = stack.pop().unwrap_or(GuardExpr::Unknown);
                    let expr = match byte {
                        0x16 => GuardExpr::And(Box::new(lhs), Box::new(rhs)),
                        0x17 => GuardExpr::Or(Box::new(lhs), Box::new(rhs)),
                        _ => GuardExpr::Xor(Box::new(lhs), Box::new(rhs)),
                    };
                    stack.push(expr);
                }
                0x57 => {
                    let dest = stack.pop().unwrap_or(GuardExpr::Unknown);
                    let cond = stack.pop().unwrap_or(GuardExpr::Unknown);
                    if let Some(dest_pc) = guard_expr_as_pc(&dest) {
                        classify_guard_branch(
                            insns,
                            cfg,
                            idx,
                            &cond,
                            dest_pc,
                            first_effect_idx,
                            &mut guards,
                        );
                    }
                }
                _ => {
                    for _ in 0..usize::from(insn.opcode.inputs) {
                        stack.pop();
                    }
                    for _ in 0..usize::from(insn.opcode.outputs) {
                        stack.push(GuardExpr::Unknown);
                    }
                }
            }
        }
    }
    guards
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

fn branch_fail_directions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    jumpi_idx: usize,
) -> Option<(bool, bool)> {
    let jumpi = insns.get(jumpi_idx)?;
    if jumpi.opcode.byte != 0x57 {
        return None;
    }
    let prev = insns.get(jumpi_idx.checked_sub(1)?)?;
    if !prev.opcode.is_push() {
        return None;
    }
    let dest_pc = usize::try_from(prev.imm_as_u64()?).ok()?;
    let dest_fails = cfg
        .blocks
        .get(&dest_pc)
        .is_some_and(|block| block.ends_with_revert);
    let fall_pc = insns.get(jumpi_idx + 1)?.pc;
    let fall_fails = cfg
        .blocks
        .get(&fall_pc)
        .is_some_and(|block| block.ends_with_revert);
    Some((dest_fails, fall_fails))
}

fn find_branch_after(
    insns: &[Instruction],
    expr_idx: usize,
    max_ahead: usize,
) -> Option<(usize, usize)> {
    let end = (expr_idx + max_ahead + 1).min(insns.len());
    let mut iszero_count = 0usize;
    for (idx, insn) in insns.iter().enumerate().take(end).skip(expr_idx + 1) {
        let byte = insn.opcode.byte;
        match byte {
            0x15 => iszero_count += 1,
            0x57 => return Some((idx, iszero_count)),
            0x56 | 0x00 | 0xf3 | 0x52 | 0x53 | 0xfd | 0xfe | 0xff | 0xf0 | 0xf1 | 0xf2 | 0xf4
            | 0xf5 | 0x3e | 0xfa => break,
            _ if insn.opcode.is_push() || matches!(byte, 0x80..=0x9f) => {}
            _ => break,
        }
    }
    None
}

fn zero_leads_to_fail(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    jumpi_idx: usize,
    cond_true_when_zero: bool,
) -> bool {
    let Some((dest_fails, fall_fails)) = branch_fail_directions(insns, cfg, jumpi_idx) else {
        return false;
    };
    if dest_fails == fall_fails {
        return false;
    }
    if cond_true_when_zero {
        dest_fails
    } else {
        fall_fails
    }
}

/// True when the value produced by the instruction at `value_idx` (e.g. MLOAD of
/// ecrecover output or SLOAD of an owner slot) is compared to zero and rejected
/// on a branch that actually reaches REVERT/INVALID.
fn value_has_zero_check(insns: &[Instruction], cfg: &ControlFlowGraph, value_idx: usize) -> bool {
    let end = (value_idx + 20).min(insns.len());
    let mut last_push_zero: Option<(usize, bool)> = None;
    let mut last_sload_idx: Option<usize> = None;
    for (idx, insn) in insns.iter().enumerate().take(end).skip(value_idx + 1) {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => last_push_zero = Some((idx, true)),
            0x60..=0x7f => last_push_zero = Some((idx, is_zero_push(insn))),
            0x54 => {
                last_sload_idx = Some(idx);
                last_push_zero = None;
            }
            0x15 => {
                let prev_byte = idx
                    .checked_sub(1)
                    .and_then(|pos| insns.get(pos))
                    .map(|item| item.opcode.byte);
                let wraps_other = matches!(prev_byte, Some(0x14))
                    || last_sload_idx.is_some_and(|sload| idx - sload <= 2);
                if wraps_other {
                    continue;
                }
                if let Some((jumpi, extra_iszero)) = find_branch_after(insns, idx, 6) {
                    let cond_true_when_zero = extra_iszero % 2 == 0;
                    if zero_leads_to_fail(insns, cfg, jumpi, cond_true_when_zero) {
                        return true;
                    }
                }
            }
            0x14 => {
                if last_push_zero.is_some_and(|(push_idx, is_zero)| is_zero && idx - push_idx <= 4)
                    && let Some((jumpi, extra_iszero)) = find_branch_after(insns, idx, 6)
                {
                    let cond_true_when_zero = extra_iszero % 2 == 0;
                    if zero_leads_to_fail(insns, cfg, jumpi, cond_true_when_zero) {
                        return true;
                    }
                }
            }
            0x50 => {}
            0x51 | 0x3e | 0x57 | 0x56 | 0x00 | 0xf3 | 0x52 | 0x53 | 0xfd | 0xfe | 0xff | 0xf0
            | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa => break,
            _ if insn.opcode.is_push() || matches!(byte, 0x80..=0x9f) => {}
            _ => {}
        }
    }
    false
}

fn has_sload_nonzero_check(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    start: usize,
    end: usize,
) -> bool {
    let start = start.min(insns.len());
    let end = end.min(insns.len());
    (start..end).any(|idx| insns[idx].opcode.byte == 0x54 && value_has_zero_check(insns, cfg, idx))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcrecoverPostCheck {
    Safe,
    PotentialZeroOwner,
    Unchecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerOperand {
    ConstNonZero,
    Storage,
    Unknown,
}

fn owner_compare_after(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    read_idx: usize,
    call_index: usize,
) -> Option<EcrecoverPostCheck> {
    let end = (read_idx + 24).min(insns.len());
    let mut last_push_zero: Option<(usize, bool)> = None;
    let mut last_sload: Option<usize> = None;
    let mut last_caller: Option<usize> = None;
    for (idx, insn) in insns.iter().enumerate().take(end).skip(read_idx + 1) {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => last_push_zero = Some((idx, true)),
            0x60..=0x7f => last_push_zero = Some((idx, is_zero_push(insn))),
            0x54 => {
                last_sload = Some(idx);
                last_push_zero = None;
            }
            0x33 => last_caller = Some(idx),
            0x14 => {
                let zero_cmp = last_push_zero
                    .is_some_and(|(push_idx, is_zero)| is_zero && idx - push_idx <= 4);
                if !zero_cmp {
                    let operand = if last_sload.is_some_and(|sload| idx - sload <= 4) {
                        Some(OwnerOperand::Storage)
                    } else if last_push_zero
                        .is_some_and(|(push_idx, is_zero)| !is_zero && idx - push_idx <= 4)
                    {
                        Some(OwnerOperand::ConstNonZero)
                    } else if last_caller.is_some_and(|caller| idx - caller <= 4) {
                        Some(OwnerOperand::Unknown)
                    } else {
                        None
                    };
                    if let Some(operand) = operand
                        && let Some((jumpi, extra_iszero)) = find_branch_after(insns, idx, 6)
                        && let Some((dest_fails, fall_fails)) =
                            branch_fail_directions(insns, cfg, jumpi)
                        && dest_fails != fall_fails
                    {
                        let equal_cond_true = extra_iszero % 2 == 0;
                        let equal_fails = if equal_cond_true {
                            dest_fails
                        } else {
                            fall_fails
                        };
                        if !equal_fails {
                            let region_start = call_index.saturating_sub(32);
                            let region_end = (read_idx + 40).min(insns.len());
                            let owner_checked =
                                has_sload_nonzero_check(insns, cfg, region_start, region_end);
                            return Some(match operand {
                                OwnerOperand::ConstNonZero => EcrecoverPostCheck::Safe,
                                OwnerOperand::Storage | OwnerOperand::Unknown => {
                                    if owner_checked {
                                        EcrecoverPostCheck::Safe
                                    } else {
                                        EcrecoverPostCheck::PotentialZeroOwner
                                    }
                                }
                            });
                        }
                    }
                }
            }
            0x57 | 0x56 | 0x00 | 0xf3 | 0x52 | 0x53 | 0xfd | 0xfe | 0xff | 0xf0 | 0xf1 | 0xf2
            | 0xf4 | 0xf5 | 0xfa => break,
            _ if insn.opcode.is_push() || matches!(byte, 0x80..=0x9f) => {}
            _ => {}
        }
    }
    None
}

fn analyze_ecrecover_post_check(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    call_index: usize,
) -> EcrecoverPostCheck {
    let end = (call_index + 80).min(insns.len());
    let mut read_candidate = None;
    for (idx, insn) in insns.iter().enumerate().take(end).skip(call_index + 1) {
        let byte = insn.opcode.byte;
        match byte {
            0x51 => {
                read_candidate = Some(idx);
                break;
            }
            0x3e => read_candidate = Some(idx),
            0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff | 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa => {
                break;
            }
            _ => {}
        }
    }
    let Some(read_idx) = read_candidate else {
        return EcrecoverPostCheck::Unchecked;
    };
    if value_has_zero_check(insns, cfg, read_idx) {
        return EcrecoverPostCheck::Safe;
    }
    owner_compare_after(insns, cfg, read_idx, call_index).unwrap_or(EcrecoverPostCheck::Unchecked)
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
        {
            // PUSH32 magic must be stored/returned or compared against returndata;
            // a bare data constant is not a magic-return implementation.
            let lookahead_end = (index + 9).min(insns.len());
            let used = insns[index + 1..lookahead_end].iter().any(|item| {
                matches!(
                    item.opcode.byte,
                    0x52 | 0x53 | 0xf3 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x18
                )
            });
            if used {
                return true;
            }
        }
        if insn.opcode.byte == 0x63
            && insn.immediate.len() == 4
            && insn.immediate.as_slice() == SEL_IS_VALID_SIGNATURE.as_slice()
            && !next_is_comparison
        {
            let lookahead_end = (index + 11).min(insns.len());
            let has_shift = insns[index + 1..lookahead_end]
                .iter()
                .any(|item| item.opcode.byte == 0x1b);
            let has_store_or_return = insns[index + 1..lookahead_end]
                .iter()
                .any(|item| matches!(item.opcode.byte, 0x52 | 0x53 | 0xf3));
            if has_shift && has_store_or_return {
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
    let guard_analysis = analyze_caller_guards(&insns, &cfg);
    let has_entrypoint_caller_guard = guard_analysis.entry_point;
    let calls = analyze_calls(&insns, &cfg);
    let has_magic = has_magic_return(&insns);

    let mut verifiers = BTreeSet::new();
    let mut findings = BTreeSet::new();

    if !calls.ecrecover_calls.is_empty() {
        verifiers.insert(SignatureVerifier::Ecrecover);
        for &call_index in &calls.ecrecover_calls {
            match analyze_ecrecover_post_check(&insns, &cfg, call_index) {
                EcrecoverPostCheck::Safe => {}
                EcrecoverPostCheck::Unchecked => {
                    findings.insert(AaFinding::UncheckedEcrecoverZeroAddress);
                }
                EcrecoverPostCheck::PotentialZeroOwner => {
                    findings.insert(AaFinding::PotentialZeroOwnerEcrecover);
                }
            }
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
    if (selectors.contains(&SEL_EXECUTE) || selectors.contains(&SEL_EXECUTE_BATCH))
        && !(guard_analysis.entry_point || guard_analysis.owner)
    {
        findings.insert(AaFinding::UnprotectedExecute);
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
    fn push_target(self, asm: &mut Asm) {
        match self {
            Self::Ecrecover => asm.push_u8(0x01),
            Self::P256 => asm.push_u16(0x0100),
            Self::Address(addr) => asm.push_addr(&addr),
        }
    }

    fn emit(self, asm: &mut Asm) {
        // Push call arguments in reverse EVM pop order: retSize, retOffset,
        // argsSize, argsOffset, address, gas, STATICCALL.
        asm.push_u8(0x20);
        asm.push_u8(0x80);
        asm.push_u8(0x80);
        asm.push0();
        self.push_target(asm);
        asm.op(0x5a); // GAS
        asm.op(0xfa); // STATICCALL
    }

    fn emit_legacy_call(self, asm: &mut Asm) {
        // Legacy CALL stack pops: gas, addr, value, argsOffset, argsSize,
        // retOffset, retSize.
        asm.push_u8(0x20);
        asm.push_u8(0x80);
        asm.push_u8(0x80);
        asm.push0();
        asm.push0(); // value
        self.push_target(asm);
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL
    }
}

#[derive(Clone, Copy)]
enum MagicStyle {
    Missing,
    Push4Shl,
    Push32,
}

fn erc1271_fixture_inner(
    target: StaticCallTarget,
    zero_check: bool,
    magic: MagicStyle,
    legacy_call: bool,
) -> Vec<u8> {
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
    if legacy_call {
        target.emit_legacy_call(&mut asm);
    } else {
        target.emit(&mut asm);
    }
    asm.op(0x15); // ISZERO on call success flag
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
    match magic {
        MagicStyle::Push4Shl => {
            asm.push_sel(SEL_IS_VALID_SIGNATURE);
            asm.push_u8(0xe0);
            asm.op(0x1b); // SHL 224 => left-aligned bytes4 magic word
            asm.push_u8(0x00);
            asm.op(0x52); // MSTORE
            asm.push_u8(0x20);
            asm.push_u8(0x00);
            asm.op(0xf3); // RETURN 32 bytes
        }
        MagicStyle::Push32 => {
            let mut word = [0u8; 32];
            word[..4].copy_from_slice(&SEL_IS_VALID_SIGNATURE);
            asm.push_word(word);
            asm.push_u8(0x00);
            asm.op(0x52); // MSTORE
            asm.push_u8(0x20);
            asm.push_u8(0x00);
            asm.op(0xf3); // RETURN 32 bytes
        }
        MagicStyle::Missing => {
            asm.push_u8(0x20);
            asm.push_u8(0x00);
            asm.op(0xf3); // RETURN 32 zero bytes (missing magic value)
        }
    }
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn erc1271_fixture(target: StaticCallTarget, zero_check: bool, magic: bool) -> Vec<u8> {
    let style = if magic {
        MagicStyle::Push4Shl
    } else {
        MagicStyle::Missing
    };
    erc1271_fixture_inner(target, zero_check, style, false)
}

fn erc1271_fixture_with_style(
    target: StaticCallTarget,
    zero_check: bool,
    magic: MagicStyle,
) -> Vec<u8> {
    erc1271_fixture_inner(target, zero_check, magic, false)
}

fn erc1271_legacy_call_fixture(zero_check: bool) -> Vec<u8> {
    erc1271_fixture_inner(
        StaticCallTarget::Ecrecover,
        zero_check,
        MagicStyle::Push4Shl,
        true,
    )
}

fn erc1271_owner_compare_fixture(owner_nonzero_checked: bool, use_storage: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_sel(SEL_IS_VALID_SIGNATURE);
    asm.op(0x50);
    StaticCallTarget::Ecrecover.emit(&mut asm);
    asm.op(0x15); // success flag
    asm.push_label("fail");
    asm.op(0x57);
    if owner_nonzero_checked {
        asm.push_u8(0x07); // owner slot
        asm.op(0x54); // SLOAD
        asm.op(0x15); // ISZERO owner: reject zero owner
        asm.push_label("fail");
        asm.op(0x57);
    }
    asm.push_u8(0x80);
    asm.op(0x51); // recovered signer
    if use_storage {
        asm.push_u8(0x07);
        asm.op(0x54); // SLOAD expected owner
    } else {
        asm.push_addr(&[0x42; 20]);
    }
    asm.op(0x14); // EQ signer == expected owner
    asm.op(0x15); // ISZERO (reject mismatch)
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_sel(SEL_IS_VALID_SIGNATURE);
    asm.push_u8(0xe0);
    asm.op(0x1b);
    asm.push_u8(0x00);
    asm.op(0x52);
    asm.push_u8(0x20);
    asm.push_u8(0x00);
    asm.op(0xf3);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn inverted_guard_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_addr(&ENTRYPOINT_V06);
    asm.op(0x14); // EQ
    asm.push_label("fail");
    asm.op(0x57); // BUG: jumps to revert when CALLER == entryPoint
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn allow_jump_guard_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33);
    asm.push_addr(&ENTRYPOINT_V06);
    asm.op(0x14); // CALLER == entryPoint
    asm.push_label("allow");
    asm.op(0x57); // jump to allow when equal; fallthrough reverts
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label("allow");
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.op(0x00);
    asm.finish()
}

fn sload_guard_account_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_u8(0x07); // entryPoint slot
    asm.op(0x54); // SLOAD
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.push_sel(SEL_ENTRYPOINT);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn post_effect_guard_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push0();
    asm.push0();
    asm.op(0x55); // SSTORE effect before the caller check
    emit_entrypoint_guard(&mut asm, &ENTRYPOINT_V06, "fail");
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn combined_guard_account_fixture() -> Vec<u8> {
    let owner = [0xaa; 20];
    let mut asm = Asm::new();
    asm.op(0x33);
    asm.push_addr(&ENTRYPOINT_V06);
    asm.op(0x14); // CALLER == entryPoint
    asm.op(0x33);
    asm.push_addr(&owner);
    asm.op(0x14); // CALLER == owner
    asm.op(0x17); // OR
    asm.op(0x15); // ISZERO
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.push_sel(SEL_EXECUTE);
    asm.op(0x50);
    asm.push_sel(SEL_EXECUTE_BATCH);
    asm.op(0x50);
    asm.push_addr(&ENTRYPOINT_V06);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn owner_only_guard_fixture() -> Vec<u8> {
    let owner = [0xaa; 20];
    let mut asm = Asm::new();
    asm.op(0x33);
    asm.push_addr(&owner);
    asm.op(0x14); // CALLER == owner
    asm.op(0x15); // ISZERO
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_sel(SEL_VALIDATE_USER_OP_V06);
    asm.op(0x50);
    asm.push_sel(SEL_EXECUTE);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn data_section_non_aa_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    let mut high_magic = [0u8; 32];
    high_magic[..4].copy_from_slice(&SEL_IS_VALID_SIGNATURE);
    asm.push_word(high_magic);
    asm.op(0x50);
    let mut low_magic = [0u8; 32];
    low_magic[28..].copy_from_slice(&SEL_IS_VALID_SIGNATURE);
    asm.push_word(low_magic);
    asm.op(0x50);
    asm.push_u16(0x0100); // P256 precompile address bytes in data, not a call target
    asm.op(0x50);
    asm.op(0x00);
    asm.finish()
}

fn staticcall_precompile_like_data_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_u8(0x20);
    asm.push_u8(0x80);
    asm.push_u16(0x0100); // argsSize, not the call target
    asm.push0();
    asm.push_addr(&[0xab; 20]);
    asm.op(0x5a);
    asm.op(0xfa);
    asm.push0();
    asm.push0();
    asm.op(0xf3);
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
    assert_eq!(
        report.findings,
        vec![
            AaFinding::UnprotectedValidateUserOp,
            AaFinding::UnprotectedExecute,
        ]
    );
    assert!(report.pinned_entry_point.is_some());
}

#[test]
fn erc4337_v07_account_without_guard_flags_unprotected_validate_user_op() {
    let code = account_fixture(EntryPointVersion::V07, false);
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV07);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(
        report.findings,
        vec![
            AaFinding::UnprotectedValidateUserOp,
            AaFinding::UnprotectedExecute,
        ]
    );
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

// ---------------------------------------------------------------------------
// Red-team / hardening regression tests
// ---------------------------------------------------------------------------

#[test]
fn entrypoint_guard_rejects_inverted_polarity() {
    let code = inverted_guard_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(report.findings, vec![AaFinding::UnprotectedValidateUserOp]);
    assert_eq!(
        report.pinned_entry_point.as_ref().map(|pin| pin.version),
        Some(EntryPointVersion::V06)
    );
}

#[test]
fn entrypoint_guard_accepts_allow_jump_polarity() {
    let code = allow_jump_guard_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert!(report.has_entrypoint_caller_guard);
    assert!(report.findings.is_empty());
}

#[test]
fn entrypoint_guard_rejects_post_effect_check() {
    let code = post_effect_guard_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert!(!report.has_entrypoint_caller_guard);
    assert_eq!(report.findings, vec![AaFinding::UnprotectedValidateUserOp]);
}

#[test]
fn entrypoint_guard_supports_sload_stored_address() {
    let code = sload_guard_account_fixture();
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::Erc4337AccountV06);
    assert!(report.has_entrypoint_caller_guard);
    assert!(report.findings.is_empty());
    // The address lives in storage, so no constant address can be pinned.
    assert_eq!(report.pinned_entry_point, None);
}

#[test]
fn unprotected_execute_and_combined_entrypoint_or_owner_guard() {
    let unprotected = analyze_aa(&account_fixture(EntryPointVersion::V06, false));
    assert!(
        unprotected
            .findings
            .contains(&AaFinding::UnprotectedExecute)
    );

    let combined = analyze_aa(&combined_guard_account_fixture());
    assert!(combined.has_entrypoint_caller_guard);
    assert!(combined.findings.is_empty());

    let owner_only = analyze_aa(&owner_only_guard_fixture());
    assert!(!owner_only.has_entrypoint_caller_guard);
    assert_eq!(
        owner_only.findings,
        vec![AaFinding::UnprotectedValidateUserOp]
    );
}

#[test]
fn erc1271_magic_return_accepts_push4_shl_and_push32_forms() {
    let push4 = analyze_aa(&erc1271_fixture_with_style(
        StaticCallTarget::Ecrecover,
        true,
        MagicStyle::Push4Shl,
    ));
    assert_eq!(push4.role, AaRole::Erc1271Signer);
    assert!(push4.findings.is_empty());

    let push32 = analyze_aa(&erc1271_fixture_with_style(
        StaticCallTarget::Ecrecover,
        true,
        MagicStyle::Push32,
    ));
    assert_eq!(push32.role, AaRole::Erc1271Signer);
    assert!(push32.findings.is_empty());
    assert!(has_magic_return(&disassemble(&erc1271_fixture_with_style(
        StaticCallTarget::Ecrecover,
        true,
        MagicStyle::Push32,
    ))));

    let missing = analyze_aa(&erc1271_fixture_with_style(
        StaticCallTarget::Ecrecover,
        true,
        MagicStyle::Missing,
    ));
    assert_eq!(missing.findings, vec![AaFinding::MissingMagicReturn]);
}

#[test]
fn ecrecover_legacy_call_and_owner_comparison_checks() {
    let legacy_safe = analyze_aa(&erc1271_legacy_call_fixture(true));
    assert_eq!(
        legacy_safe.signature_verifiers,
        vec![SignatureVerifier::Ecrecover]
    );
    assert!(legacy_safe.findings.is_empty());

    let legacy_unchecked = analyze_aa(&erc1271_legacy_call_fixture(false));
    assert_eq!(
        legacy_unchecked.findings,
        vec![AaFinding::UncheckedEcrecoverZeroAddress]
    );

    let const_owner = analyze_aa(&erc1271_owner_compare_fixture(false, false));
    assert!(const_owner.findings.is_empty());

    let checked_storage_owner = analyze_aa(&erc1271_owner_compare_fixture(true, true));
    assert!(checked_storage_owner.findings.is_empty());

    let unchecked_storage_owner = analyze_aa(&erc1271_owner_compare_fixture(false, true));
    assert_eq!(
        unchecked_storage_owner.findings,
        vec![AaFinding::PotentialZeroOwnerEcrecover]
    );
}

#[test]
fn eip7702_zero_target_and_non_designator_prefixes_are_rejected() {
    let mut zero = vec![0xef, 0x01, 0x00];
    zero.extend_from_slice(&[0u8; 20]);
    assert_eq!(
        parse_eip7702_delegation(&zero),
        Err(DelegationError::ZeroTarget)
    );
    let zero_report = analyze_aa(&zero);
    assert_ne!(zero_report.role, AaRole::Eip7702Designator);
    assert_eq!(zero_report.delegation_target, None);

    // Exact prefix but wrong length (22/24 bytes and a longer data-section contract).
    let mut short = vec![0xef, 0x01, 0x00];
    short.extend_from_slice(&[0x33; 19]);
    assert_eq!(
        parse_eip7702_delegation(&short),
        Err(DelegationError::WrongLength { len: 22 })
    );
    let mut long = vec![0xef, 0x01, 0x00];
    long.extend_from_slice(&[0x44; 21]);
    assert_eq!(
        parse_eip7702_delegation(&long),
        Err(DelegationError::WrongLength { len: 24 })
    );
    let mut longer_contract = vec![0xef, 0x01, 0x00];
    longer_contract.extend_from_slice(&[0x55; 40]);
    assert_eq!(
        parse_eip7702_delegation(&longer_contract),
        Err(DelegationError::WrongLength { len: 43 })
    );
    assert_ne!(analyze_aa(&short).role, AaRole::Eip7702Designator);
    assert_ne!(analyze_aa(&long).role, AaRole::Eip7702Designator);

    // A 0xef0100 fragment embedded inside a contract data push is not a designator.
    let mut asm = Asm::new();
    let mut word = [0u8; 32];
    word[..3].copy_from_slice(&EIP7702_PREFIX);
    word[3] = 0x99;
    asm.push_word(word);
    asm.op(0x50);
    asm.op(0x00);
    let embedded = asm.finish();
    assert_eq!(
        parse_eip7702_delegation(&embedded),
        Err(DelegationError::WrongLength {
            len: embedded.len()
        })
    );
    assert_eq!(analyze_aa(&embedded).role, AaRole::None);
}

#[test]
fn data_section_magic_and_p256_bytes_are_not_false_positives() {
    let code = data_section_non_aa_fixture();
    let insns = disassemble(&code);
    assert!(!has_magic_return(&insns));
    let report = analyze_aa(&code);
    assert_eq!(report.role, AaRole::None);
    assert!(report.signature_verifiers.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.recognized_selectors.is_empty());
    assert!(!report.has_entrypoint_caller_guard);

    // 0x0100 in STATICCALL args is argsSize, not the call target, so no P256.
    let call_like = analyze_aa(&staticcall_precompile_like_data_fixture());
    assert_eq!(call_like.role, AaRole::None);
    assert!(call_like.signature_verifiers.is_empty());
    assert!(call_like.findings.is_empty());
}

fn ecrecover_eq_zero_fixture(inverted_zero_check: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_sel(SEL_IS_VALID_SIGNATURE);
    asm.op(0x50);
    StaticCallTarget::Ecrecover.emit(&mut asm);
    asm.op(0x15);
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_u8(0x80);
    asm.op(0x51); // recovered signer
    asm.push0();
    asm.op(0x14); // EQ(signer, 0)
    if inverted_zero_check {
        asm.op(0x15); // inverted: reject non-zero signer, accept zero
    }
    asm.push_label("fail");
    asm.op(0x57);
    asm.push_sel(SEL_IS_VALID_SIGNATURE);
    asm.push_u8(0xe0);
    asm.op(0x1b);
    asm.push_u8(0x00);
    asm.op(0x52);
    asm.push_u8(0x20);
    asm.push_u8(0x00);
    asm.op(0xf3);
    asm.label("fail");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

#[test]
fn ecrecover_eq_zero_check_and_inverted_polarity() {
    let safe = analyze_aa(&ecrecover_eq_zero_fixture(false));
    assert_eq!(safe.signature_verifiers, vec![SignatureVerifier::Ecrecover]);
    assert!(safe.findings.is_empty());

    let inverted = analyze_aa(&ecrecover_eq_zero_fixture(true));
    assert_eq!(
        inverted.findings,
        vec![AaFinding::UncheckedEcrecoverZeroAddress]
    );
}
