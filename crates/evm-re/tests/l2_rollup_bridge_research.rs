//! Stage-3 research prototype: L2 / Rollup predeploy detection, OP Stack
//! cross-domain authentication auditing, Chainlink L2 sequencer-uptime and
//! grace-period auditing, and L2 opcode portability hazards.
//!
//! This file is intentionally self-contained in an integration test so that the
//! research prototype does not touch `crates/evm-re/src/`. It reuses only the
//! public `evm_re` disassembly, CFG, metadata, and hashing APIs.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// Canonical OP Stack predeploys (0x4200... prefix).
const OP_L2_CROSS_DOMAIN_MESSENGER: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x07,
];
const OP_L2_STANDARD_BRIDGE: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x10,
];
const OP_GAS_PRICE_ORACLE: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0f,
];
const OP_L1_BLOCK: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x15,
];

// Canonical Arbitrum predeploys (leading-zero 0x64 / 0x6c encodings).
const ARB_SYS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x64,
];
const ARB_GAS_INFO: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x6c,
];

// Arbitrum L1-to-L2 address aliasing offset (`applyL1ToL2Alias` / `undoL1ToL2Alias`).
const ARB_L1_TO_L2_ALIAS_OFFSET: [u8; 20] = [
    0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x11, 0x11,
];

// Verified 4-byte keccak256 selectors.
const SELECTOR_XDOMAIN_SENDER: [u8; 4] = [0x6e, 0x29, 0x6e, 0x45];
const SELECTOR_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];
const SELECTOR_ARB_BLOCK_NUMBER: [u8; 4] = [0xa3, 0xb1, 0xb3, 0x1d];
const SELECTOR_SEND_MESSAGE: [u8; 4] = [0x3d, 0xbb, 0x20, 0x2b];

const TRUSTED_L1_SENDER: [u8; 20] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11,
];

const SCHEMA_VERSION: u32 = 1;
const MAX_REACHABLE_BLOCKS: usize = 16_384;
const MAX_STACK_VALUES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum L2Ecosystem {
    OpStack,
    Arbitrum,
    GenericL2,
    L1OrGeneric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Predeploy {
    L2CrossDomainMessenger,
    L2StandardBridge,
    GasPriceOracle,
    L1Block,
    ArbSys,
    ArbGasInfo,
}

impl Predeploy {
    const ALL: [Predeploy; 6] = [
        Predeploy::L2CrossDomainMessenger,
        Predeploy::L2StandardBridge,
        Predeploy::GasPriceOracle,
        Predeploy::L1Block,
        Predeploy::ArbSys,
        Predeploy::ArbGasInfo,
    ];

    fn address(self) -> [u8; 20] {
        match self {
            Predeploy::L2CrossDomainMessenger => OP_L2_CROSS_DOMAIN_MESSENGER,
            Predeploy::L2StandardBridge => OP_L2_STANDARD_BRIDGE,
            Predeploy::GasPriceOracle => OP_GAS_PRICE_ORACLE,
            Predeploy::L1Block => OP_L1_BLOCK,
            Predeploy::ArbSys => ARB_SYS,
            Predeploy::ArbGasInfo => ARB_GAS_INFO,
        }
    }

    fn from_address(addr: [u8; 20]) -> Option<Predeploy> {
        Predeploy::ALL
            .into_iter()
            .find(|predeploy| predeploy.address() == addr)
    }

    fn is_op_stack(self) -> bool {
        matches!(
            self,
            Predeploy::L2CrossDomainMessenger
                | Predeploy::L2StandardBridge
                | Predeploy::GasPriceOracle
                | Predeploy::L1Block
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PredeployUseKind {
    Call,
    StaticCall,
    DelegateCall,
    CallerCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PredeployUse {
    pub predeploy: Predeploy,
    pub kind: PredeployUseKind,
    pub pc: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingCode {
    MissingXDomainSenderCheck,
    MissingMessengerCallerCheck,
    MissingL2SequencerCheck,
    MissingSequencerGracePeriod,
    Push0Compatibility,
    TxOriginUsage,
    SelfdestructUsage,
    ArbitrumBlockNumberHazard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: FindingCode,
    pub severity: Severity,
    pub pc: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpcodeHazardKind {
    Push0Compatibility,
    TxOriginUsage,
    SelfdestructUsage,
    L1BlockNumberAssumption,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcodeHazard {
    pub kind: OpcodeHazardKind,
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossDomainAuthAudit {
    pub is_receiver: bool,
    pub caller_check_messenger: bool,
    pub xdomain_sender_selector_call: bool,
    pub xdomain_sender_compared: bool,
    pub outbound_send_message_selector_call: bool,
    pub arbitrum_l1_alias_offset_recognized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencerAudit {
    pub latest_round_data_calls: usize,
    pub l2_context: bool,
    pub checked_answer_zero: bool,
    pub checked_grace_period: bool,
    pub checked_started_at_zero: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2SecurityReport {
    pub schema_version: u32,
    pub codehash: String,
    pub bytecode_len: usize,
    pub ecosystem: L2Ecosystem,
    pub predeploys: Vec<Predeploy>,
    pub predeploy_uses: Vec<PredeployUse>,
    pub arb_block_number_calls: usize,
    pub cross_domain_auth: CrossDomainAuthAudit,
    pub sequencer: SequencerAudit,
    pub opcode_hazards: Vec<OpcodeHazard>,
    pub findings: Vec<Finding>,
    pub max_severity: Option<Severity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondAtom {
    CallerIsMessenger,
    XDomainTrusted,
    AnswerUp,
    StartedAtZero,
    GraceElapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cond {
    atom: CondAtom,
    negated: bool,
}

impl Cond {
    fn new(atom: CondAtom) -> Self {
        Self {
            atom,
            negated: false,
        }
    }

    fn negate(self) -> Self {
        Self {
            atom: self.atom,
            negated: !self.negated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    Const([u8; 32]),
    Caller,
    Origin,
    Timestamp,
    CallResult([u8; 4]),
    ChainlinkField { selector: [u8; 4], index: u8 },
    Cond(Cond),
    GraceElapsed,
    Unknown(&'static str),
}

#[derive(Default)]
struct BlockState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    last_selector: Option<[u8; 4]>,
}

impl BlockState {
    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or(Val::Unknown("stack_underflow"))
    }

    fn push(&mut self, value: Val) {
        if self.stack.len() < MAX_STACK_VALUES {
            self.stack.push(value);
        }
    }
}

#[derive(Default)]
struct Analyzer {
    predeploy_uses: BTreeSet<PredeployUse>,
    hazards: BTreeMap<OpcodeHazardKind, usize>,
    block_context_pc: Option<usize>,
    global_mem: BTreeMap<u64, Val>,
    has_caller_check_messenger: bool,
    caller_check_pc: Option<usize>,
    has_xdomain_sender_call: bool,
    xdomain_call_pc: Option<usize>,
    has_xdomain_sender_compare: bool,
    xdomain_compare_pc: Option<usize>,
    has_outbound_send_message: bool,
    arbitrum_alias_recognized: bool,
    has_arb_block_number_call: bool,
    arb_block_number_calls: usize,
    latest_round_data_pcs: Vec<usize>,
    has_answer_zero_check: bool,
    answer_zero_pc: Option<usize>,
    has_grace_period: bool,
    grace_pc: Option<usize>,
    has_started_at_zero_check: bool,
    revert_blocks: BTreeSet<usize>,
}

fn word_to_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(buf))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&byte| byte == 0)
}

fn word_as_address(word: &[u8; 32]) -> Option<[u8; 20]> {
    if word[..12].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..]);
    Some(addr)
}

fn shl_word(value: [u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    if bit_shift == 0 {
        for (dst, src) in out.iter_mut().zip(value.iter().skip(byte_shift)) {
            *dst = *src;
        }
    } else {
        for (idx, dst) in out.iter_mut().enumerate() {
            let src = idx + byte_shift;
            if src < 32 {
                let mut byte = value[src] << bit_shift;
                if src + 1 < 32 {
                    byte |= value[src + 1] >> (8 - bit_shift);
                }
                *dst = byte;
            }
        }
    }
    out
}

fn shr_word(value: [u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    if bit_shift == 0 {
        for (dst, src) in out.iter_mut().skip(byte_shift).zip(value.iter()) {
            *dst = *src;
        }
    } else {
        for (idx, dst) in out.iter_mut().enumerate() {
            if idx >= byte_shift {
                let src = idx - byte_shift;
                let mut byte = value[src] >> bit_shift;
                if src > 0 {
                    byte |= value[src - 1] << (8 - bit_shift);
                }
                *dst = byte;
            }
        }
    }
    out
}

fn bitwise_word(a: [u8; 32], b: [u8; 32], op: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, (lhs, rhs)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *dst = match op {
            0x16 => lhs & rhs,
            0x17 => lhs | rhs,
            _ => lhs ^ rhs,
        };
    }
    out
}

fn is_known_selector(selector: [u8; 4]) -> bool {
    selector == SELECTOR_XDOMAIN_SENDER
        || selector == SELECTOR_LATEST_ROUND_DATA
        || selector == SELECTOR_ARB_BLOCK_NUMBER
        || selector == SELECTOR_SEND_MESSAGE
}

fn is_alias_offset_word(word: &[u8; 32]) -> bool {
    word_as_address(word) == Some(ARB_L1_TO_L2_ALIAS_OFFSET)
}

fn is_alias_offset(value: Val) -> bool {
    matches!(value, Val::Const(word) if is_alias_offset_word(&word))
}

fn is_sender_provenance(value: Val) -> bool {
    matches!(value, Val::Caller | Val::Origin | Val::Unknown(_))
}

fn pushed_known_selector(insn: &Instruction) -> Option<[u8; 4]> {
    let selector = insn.imm_as_selector4()?;
    is_known_selector(selector).then_some(selector)
}

fn value_u64(value: Val) -> Option<u64> {
    match value {
        Val::Const(word) => word_to_u64(&word),
        _ => None,
    }
}

fn value_predeploy(value: Val) -> Option<Predeploy> {
    match value {
        Val::Const(word) => word_as_address(&word).and_then(Predeploy::from_address),
        _ => None,
    }
}

fn is_chainlink_field(value: Val, index: u8) -> bool {
    matches!(
        value,
        Val::ChainlinkField {
            selector,
            index: field_index,
        } if selector == SELECTOR_LATEST_ROUND_DATA && field_index == index
    )
}

impl Analyzer {
    fn note_predeploy(&mut self, predeploy: Predeploy, kind: PredeployUseKind, pc: usize) {
        self.predeploy_uses.insert(PredeployUse {
            predeploy,
            kind,
            pc,
        });
    }

    fn note_answer_zero_check(&mut self, pc: usize) {
        self.has_answer_zero_check = true;
        self.answer_zero_pc.get_or_insert(pc);
    }

    fn note_grace_period(&mut self, pc: usize) {
        self.has_grace_period = true;
        self.grace_pc.get_or_insert(pc);
    }

    fn note_alias_use(&mut self, a: Val, b: Val) {
        let alias_and_sender = (is_alias_offset(a) && is_sender_provenance(b))
            || (is_alias_offset(b) && is_sender_provenance(a));
        if alias_and_sender {
            self.arbitrum_alias_recognized = true;
        }
    }

    fn handle_guard_jump(&mut self, cond: Cond, pc: usize) {
        // JUMPI targets a revert block, so the condition being true means failure.
        match cond.atom {
            CondAtom::CallerIsMessenger if cond.negated => {
                self.has_caller_check_messenger = true;
                self.caller_check_pc.get_or_insert(pc);
                self.note_predeploy(
                    Predeploy::L2CrossDomainMessenger,
                    PredeployUseKind::CallerCheck,
                    pc,
                );
            }
            CondAtom::XDomainTrusted if cond.negated => {
                self.has_xdomain_sender_compare = true;
                self.xdomain_compare_pc.get_or_insert(pc);
            }
            CondAtom::AnswerUp if cond.negated => {
                // True when answer != 0 (sequencer DOWN) -> revert on DOWN is safe.
                self.note_answer_zero_check(pc);
            }
            CondAtom::StartedAtZero if !cond.negated => {
                // True when startedAt == 0 (sequencer restarting) -> revert is safe.
                self.has_started_at_zero_check = true;
            }
            CondAtom::GraceElapsed if cond.negated => {
                // True when elapsed <= grace period -> revert is safe.
                self.note_grace_period(pc);
            }
            _ => {}
        }
    }

    fn step(&mut self, insn: &Instruction, bs: &mut BlockState) {
        let pc = insn.pc;
        let byte = insn.opcode.byte;

        match byte {
            0x5f => {
                self.hazards
                    .entry(OpcodeHazardKind::Push0Compatibility)
                    .or_insert(pc);
            }
            0x32 => {
                self.hazards
                    .entry(OpcodeHazardKind::TxOriginUsage)
                    .or_insert(pc);
            }
            0xff => {
                self.hazards
                    .entry(OpcodeHazardKind::SelfdestructUsage)
                    .or_insert(pc);
            }
            0x40 | 0x43 => {
                self.block_context_pc.get_or_insert(pc);
            }
            _ => {}
        }

        if insn.opcode.is_push() {
            if let Some(selector) = pushed_known_selector(insn) {
                bs.last_selector = Some(selector);
            }
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            bs.push(Val::Const(word));
            return;
        }

        if insn.opcode.is_dup() {
            let depth = (byte - 0x80) as usize + 1;
            let value = if bs.stack.len() >= depth {
                bs.stack[bs.stack.len() - depth]
            } else {
                Val::Unknown("dup_underflow")
            };
            bs.push(value);
            return;
        }

        if insn.opcode.is_swap() {
            let depth = (byte - 0x90) as usize + 1;
            if bs.stack.len() > depth {
                let top = bs.stack.len() - 1;
                bs.stack.swap(top, top - depth);
            }
            return;
        }

        match byte {
            0x00 | 0x5b => {}
            0x01..=0x03 => {
                let a = bs.pop();
                let b = bs.pop();
                self.note_alias_use(a, b);
                if byte == 0x03 {
                    let timestamp = matches!(a, Val::Timestamp) || matches!(b, Val::Timestamp);
                    let started_at = is_chainlink_field(a, 2) || is_chainlink_field(b, 2);
                    if timestamp && started_at {
                        bs.push(Val::GraceElapsed);
                    } else {
                        bs.push(Val::Unknown("SUB"));
                    }
                } else {
                    bs.push(Val::Unknown(insn.opcode.name));
                }
            }
            0x10..=0x13 => {
                let a = bs.pop();
                let b = bs.pop();
                self.note_alias_use(a, b);
                let cond = match byte {
                    0x11 => match (a, b) {
                        (Val::GraceElapsed, Val::Const(_)) => {
                            Some(Cond::new(CondAtom::GraceElapsed))
                        }
                        (Val::Const(_), Val::GraceElapsed) => {
                            Some(Cond::new(CondAtom::GraceElapsed).negate())
                        }
                        _ => None,
                    },
                    0x10 => match (a, b) {
                        (Val::GraceElapsed, Val::Const(_)) => {
                            Some(Cond::new(CondAtom::GraceElapsed).negate())
                        }
                        (Val::Const(_), Val::GraceElapsed) => {
                            Some(Cond::new(CondAtom::GraceElapsed))
                        }
                        _ => None,
                    },
                    _ => None,
                };
                bs.push(match cond {
                    Some(cond) => Val::Cond(cond),
                    None => Val::Unknown(insn.opcode.name),
                });
            }
            0x14 => {
                let a = bs.pop();
                let b = bs.pop();
                self.note_alias_use(a, b);
                let mut cond: Option<Cond> = None;
                for (x, y) in [(a, b), (b, a)] {
                    if matches!(x, Val::Caller)
                        && value_predeploy(y) == Some(Predeploy::L2CrossDomainMessenger)
                    {
                        cond.get_or_insert(Cond::new(CondAtom::CallerIsMessenger));
                    }
                    if x == Val::CallResult(SELECTOR_XDOMAIN_SENDER)
                        && let Val::Const(word) = y
                        && let Some(address) = word_as_address(&word)
                        && address.iter().any(|&byte| byte != 0)
                    {
                        cond.get_or_insert(Cond::new(CondAtom::XDomainTrusted));
                    }
                    if is_chainlink_field(x, 1)
                        && let Val::Const(word) = y
                    {
                        if word_is_zero(&word) {
                            cond.get_or_insert(Cond::new(CondAtom::AnswerUp));
                        } else if word_to_u64(&word).is_some() {
                            cond.get_or_insert(Cond::new(CondAtom::AnswerUp).negate());
                        }
                    }
                    if is_chainlink_field(x, 2)
                        && let Val::Const(word) = y
                    {
                        if word_is_zero(&word) {
                            cond.get_or_insert(Cond::new(CondAtom::StartedAtZero));
                        } else if word_to_u64(&word).is_some() {
                            cond.get_or_insert(Cond::new(CondAtom::StartedAtZero).negate());
                        }
                    }
                }
                bs.push(match cond {
                    Some(cond) => Val::Cond(cond),
                    None => Val::Unknown("EQ"),
                });
            }
            0x15 => {
                let arg = bs.pop();
                let cond = if is_chainlink_field(arg, 1) {
                    Some(Cond::new(CondAtom::AnswerUp))
                } else if is_chainlink_field(arg, 2) {
                    Some(Cond::new(CondAtom::StartedAtZero))
                } else if let Val::Cond(cond) = arg {
                    Some(cond.negate())
                } else if matches!(arg, Val::GraceElapsed) {
                    Some(Cond::new(CondAtom::GraceElapsed).negate())
                } else {
                    None
                };
                bs.push(match cond {
                    Some(cond) => Val::Cond(cond),
                    None => Val::Unknown("ISZERO"),
                });
            }
            0x16..=0x18 => {
                let a = bs.pop();
                let b = bs.pop();
                if let (Val::Const(lhs), Val::Const(rhs)) = (a, b) {
                    bs.push(Val::Const(bitwise_word(lhs, rhs, byte)));
                } else {
                    bs.push(Val::Unknown(insn.opcode.name));
                }
            }
            0x1b => {
                let shift = bs.pop();
                let value = bs.pop();
                if let (Some(shift), Val::Const(value)) = (value_u64(shift), value) {
                    bs.push(Val::Const(shl_word(value, shift)));
                } else {
                    bs.push(Val::Unknown("SHL"));
                }
            }
            0x1c => {
                let shift = bs.pop();
                let value = bs.pop();
                if let (Some(shift), Val::Const(value)) = (value_u64(shift), value) {
                    bs.push(Val::Const(shr_word(value, shift)));
                } else {
                    bs.push(Val::Unknown("SHR"));
                }
            }
            0x20 => {
                let _ = bs.pop();
                let _ = bs.pop();
                bs.push(Val::Unknown("KECCAK256"));
            }
            0x32 => bs.push(Val::Origin),
            0x33 => bs.push(Val::Caller),
            0x35 => {
                let _ = bs.pop();
                bs.push(Val::Unknown("CALLDATALOAD"));
            }
            0x42 => bs.push(Val::Timestamp),
            0x50 => {
                let _ = bs.pop();
            }
            0x51 => {
                let offset = bs.pop();
                let value = if let Some(offset) = value_u64(offset) {
                    bs.mem
                        .get(&offset)
                        .copied()
                        .or_else(|| self.global_mem.get(&offset).copied())
                        .unwrap_or(Val::Unknown("MLOAD"))
                } else {
                    Val::Unknown("MLOAD")
                };
                bs.push(value);
            }
            0x52 => {
                let offset = bs.pop();
                let value = bs.pop();
                if let Some(offset) = value_u64(offset) {
                    bs.mem.insert(offset, value);
                    self.global_mem.remove(&offset);
                }
            }
            0x56 => {
                let _ = bs.pop();
            }
            0x57 => {
                let destination = bs.pop();
                let condition = bs.pop();
                if let Some(destination) = value_u64(destination)
                    && let Ok(destination) = usize::try_from(destination)
                    && self.revert_blocks.contains(&destination)
                    && let Val::Cond(cond) = condition
                {
                    self.handle_guard_jump(cond, pc);
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => self.handle_call(insn, bs),
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = bs.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    bs.push(Val::Unknown(insn.opcode.name));
                }
            }
        }
    }

    fn handle_call(&mut self, insn: &Instruction, bs: &mut BlockState) {
        let pc = insn.pc;
        let (kind, has_value) = match insn.opcode.byte {
            0xfa => (PredeployUseKind::StaticCall, false),
            0xf4 => (PredeployUseKind::DelegateCall, false),
            0xf2 => (PredeployUseKind::Call, true),
            _ => (PredeployUseKind::Call, true),
        };

        let _gas = bs.pop();
        let address_value = bs.pop();
        let _value = if has_value { Some(bs.pop()) } else { None };
        let args_offset_value = bs.pop();
        let args_size_value = bs.pop();
        let ret_offset_value = bs.pop();
        let _ret_size_value = bs.pop();

        let target_predeploy = value_predeploy(address_value);
        if let Some(predeploy) = target_predeploy {
            self.note_predeploy(predeploy, kind, pc);
        }

        let selector = if value_u64(args_size_value).is_some_and(|size| size >= 4) {
            let memory_selector =
                value_u64(args_offset_value).and_then(|offset| match bs.mem.get(&offset) {
                    Some(Val::Const(word)) => Some([word[0], word[1], word[2], word[3]]),
                    _ => None,
                });
            match memory_selector {
                Some(selector) if is_known_selector(selector) => Some(selector),
                _ => bs.last_selector,
            }
        } else {
            None
        };
        bs.last_selector = None;

        if let Some(selector) = selector {
            if selector == SELECTOR_XDOMAIN_SENDER
                && target_predeploy == Some(Predeploy::L2CrossDomainMessenger)
            {
                self.has_xdomain_sender_call = true;
                self.xdomain_call_pc.get_or_insert(pc);
            }
            if selector == SELECTOR_SEND_MESSAGE
                && target_predeploy == Some(Predeploy::L2CrossDomainMessenger)
            {
                self.has_outbound_send_message = true;
            }
            if selector == SELECTOR_ARB_BLOCK_NUMBER && target_predeploy == Some(Predeploy::ArbSys)
            {
                self.has_arb_block_number_call = true;
                self.arb_block_number_calls += 1;
            }
            if selector == SELECTOR_LATEST_ROUND_DATA {
                self.latest_round_data_pcs.push(pc);
            }
        }

        if let Some(ret_offset) = value_u64(ret_offset_value) {
            if selector == Some(SELECTOR_XDOMAIN_SENDER) {
                let result = Val::CallResult(SELECTOR_XDOMAIN_SENDER);
                bs.mem.insert(ret_offset, result);
                self.global_mem.insert(ret_offset, result);
            } else if selector == Some(SELECTOR_LATEST_ROUND_DATA) {
                let answer = Val::ChainlinkField {
                    selector: SELECTOR_LATEST_ROUND_DATA,
                    index: 1,
                };
                let started_at = Val::ChainlinkField {
                    selector: SELECTOR_LATEST_ROUND_DATA,
                    index: 2,
                };
                let answer_offset = ret_offset.wrapping_add(0x20);
                let started_at_offset = ret_offset.wrapping_add(0x40);
                bs.mem.insert(answer_offset, answer);
                self.global_mem.insert(answer_offset, answer);
                bs.mem.insert(started_at_offset, started_at);
                self.global_mem.insert(started_at_offset, started_at);
            }
        }

        bs.push(Val::Unknown("CALL_SUCCESS"));
    }

    fn analyze(mut self, bytecode: &[u8]) -> L2SecurityReport {
        let codehash = keccak256_hex(bytecode);
        let (exec_slice, _metadata) = strip_metadata(bytecode);
        let insns = disassemble(exec_slice);
        let cfg = ControlFlowGraph::build(&insns);
        let reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
        self.revert_blocks = cfg
            .blocks
            .values()
            .filter(|block| block.ends_with_revert)
            .map(|block| block.start_pc)
            .collect();

        for (start_pc, block) in &cfg.blocks {
            if !reachable.contains(start_pc) {
                continue;
            }
            let mut bs = BlockState::default();
            for insn in &insns[block.insn_start..block.insn_end] {
                self.step(insn, &mut bs);
            }
        }

        let op_stack_present = self
            .predeploy_uses
            .iter()
            .any(|usage| usage.predeploy.is_op_stack());
        let arbitrum_present = self.arbitrum_alias_recognized
            || self
                .predeploy_uses
                .iter()
                .any(|usage| !usage.predeploy.is_op_stack());
        let ecosystem = match (op_stack_present, arbitrum_present) {
            (true, false) => L2Ecosystem::OpStack,
            (false, true) => L2Ecosystem::Arbitrum,
            (true, true) => L2Ecosystem::GenericL2,
            (false, false) => L2Ecosystem::L1OrGeneric,
        };

        // Sequencer-uptime auditing only applies when there is concrete L2 context
        // (an L2 predeploy or Arbitrum alias/auth evidence). A pure L1 Chainlink
        // consumer is not an L2 sequencer-uptime consumer.
        let l2_context = ecosystem != L2Ecosystem::L1OrGeneric;
        let mut findings = Vec::new();

        let is_receiver = self.has_caller_check_messenger || self.has_xdomain_sender_call;
        if self.has_caller_check_messenger && !self.has_xdomain_sender_call {
            findings.push(Finding {
                code: FindingCode::MissingXDomainSenderCheck,
                severity: Severity::Critical,
                pc: self.caller_check_pc,
                message: "CALLER is checked against L2CrossDomainMessenger but \
                          xDomainMessageSender() (0x6e296e45) is never verified"
                    .to_string(),
            });
        }
        if self.has_xdomain_sender_call && !self.has_xdomain_sender_compare {
            findings.push(Finding {
                code: FindingCode::MissingXDomainSenderCheck,
                severity: Severity::Critical,
                pc: self.xdomain_call_pc,
                message: "xDomainMessageSender() (0x6e296e45) is called but its result is not \
                          compared against the trusted L1 sender and reverted on mismatch"
                    .to_string(),
            });
        }
        if self.has_xdomain_sender_call && !self.has_caller_check_messenger {
            findings.push(Finding {
                code: FindingCode::MissingMessengerCallerCheck,
                severity: Severity::Critical,
                pc: self.xdomain_call_pc,
                message: "xDomainMessageSender() is queried without checking \
                          CALLER == L2CrossDomainMessenger"
                    .to_string(),
            });
        }

        if l2_context && !self.latest_round_data_pcs.is_empty() {
            let first_latest = self.latest_round_data_pcs[0];
            if !self.has_answer_zero_check {
                findings.push(Finding {
                    code: FindingCode::MissingL2SequencerCheck,
                    severity: Severity::Medium,
                    pc: Some(first_latest),
                    message: "L2 contract calls latestRoundData() (0xfeaf968c) without verifying \
                              the sequencer uptime answer == 0"
                        .to_string(),
                });
            } else if !self.has_grace_period {
                findings.push(Finding {
                    code: FindingCode::MissingSequencerGracePeriod,
                    severity: Severity::Medium,
                    pc: self.answer_zero_pc.or(Some(first_latest)),
                    message: "sequencer uptime answer == 0 is checked but the post-recovery \
                              grace period SUB(TIMESTAMP, startedAt) is missing"
                        .to_string(),
                });
            }
        }

        let mut opcode_hazards: Vec<OpcodeHazard> = self
            .hazards
            .iter()
            .map(|(&kind, &pc)| OpcodeHazard { kind, pc })
            .collect();
        for (&kind, &pc) in &self.hazards {
            match kind {
                OpcodeHazardKind::Push0Compatibility => findings.push(Finding {
                    code: FindingCode::Push0Compatibility,
                    severity: Severity::Low,
                    pc: Some(pc),
                    message: "PUSH0 requires Shanghai/Cancun EVM support and can break older \
                              L2/zkEVM environments"
                        .to_string(),
                }),
                OpcodeHazardKind::TxOriginUsage => findings.push(Finding {
                    code: FindingCode::TxOriginUsage,
                    severity: Severity::Low,
                    pc: Some(pc),
                    message: "ORIGIN (tx.origin) usage is an L1/L2 authorization portability \
                              hazard"
                        .to_string(),
                }),
                OpcodeHazardKind::SelfdestructUsage => findings.push(Finding {
                    code: FindingCode::SelfdestructUsage,
                    severity: Severity::Low,
                    pc: Some(pc),
                    message: "SELFDESTRUCT semantics differ across EVM forks and L2/zkEVM \
                              execution environments"
                        .to_string(),
                }),
                OpcodeHazardKind::L1BlockNumberAssumption => {}
            }
        }

        if ecosystem == L2Ecosystem::Arbitrum
            && !self.has_arb_block_number_call
            && let Some(pc) = self.block_context_pc
        {
            opcode_hazards.push(OpcodeHazard {
                kind: OpcodeHazardKind::L1BlockNumberAssumption,
                pc,
            });
            findings.push(Finding {
                code: FindingCode::ArbitrumBlockNumberHazard,
                severity: Severity::Medium,
                pc: Some(pc),
                message: "NUMBER/BLOCKHASH is used on Arbitrum without ArbSys.arbBlockNumber() \
                          (0xa3b1b31d); NUMBER returns the L2 block number"
                    .to_string(),
            });
        }
        opcode_hazards.sort_by_key(|hazard| (hazard.pc, hazard.kind));

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.pc.cmp(&b.pc))
                .then_with(|| a.message.cmp(&b.message))
        });
        findings.dedup();

        let predeploy_uses: Vec<PredeployUse> = self.predeploy_uses.iter().cloned().collect();
        let predeploys: Vec<Predeploy> = predeploy_uses
            .iter()
            .map(|usage| usage.predeploy)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let max_severity = findings.iter().map(|finding| finding.severity).max();

        L2SecurityReport {
            schema_version: SCHEMA_VERSION,
            codehash,
            bytecode_len: bytecode.len(),
            ecosystem,
            predeploys,
            predeploy_uses,
            arb_block_number_calls: self.arb_block_number_calls,
            cross_domain_auth: CrossDomainAuthAudit {
                is_receiver,
                caller_check_messenger: self.has_caller_check_messenger,
                xdomain_sender_selector_call: self.has_xdomain_sender_call,
                xdomain_sender_compared: self.has_xdomain_sender_compare,
                outbound_send_message_selector_call: self.has_outbound_send_message,
                arbitrum_l1_alias_offset_recognized: self.arbitrum_alias_recognized,
            },
            sequencer: SequencerAudit {
                latest_round_data_calls: self.latest_round_data_pcs.len(),
                l2_context,
                checked_answer_zero: self.has_answer_zero_check,
                checked_grace_period: self.has_grace_period,
                checked_started_at_zero: self.has_started_at_zero_check,
            },
            opcode_hazards,
            findings,
            max_severity,
        }
    }
}

/// Analyze L2/Rollup bridge, predeploy, oracle, and portability assumptions in
/// runtime EVM bytecode. The report is deterministic for identical bytecode.
pub fn analyze_l2_security(bytecode: &[u8]) -> L2SecurityReport {
    Analyzer::default().analyze(bytecode)
}

fn selector_from_signature(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut digest = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut digest);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u8(&mut self, value: u8) {
        self.push_bytes(&[value]);
    }

    fn push_placeholder(&mut self) -> usize {
        self.push_u8(0);
        self.code.len() - 1
    }

    fn patch_push1(&mut self, immediate_index: usize, target: usize) {
        assert!(target <= u8::MAX as usize);
        self.code[immediate_index] = target as u8;
    }

    fn push_addr20(&mut self, address: &[u8; 20]) {
        self.push_bytes(address);
    }

    fn push_addr_minimal(&mut self, address: &[u8; 20]) {
        let first = address
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(address.len() - 1);
        self.push_bytes(&address[first..]);
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.push_bytes(&selector);
    }

    fn emit_selector_to_memory(&mut self, selector: [u8; 4], memory_offset: u8) {
        self.push_selector(selector);
        self.push_u8(0xe0);
        self.op(0x1b); // SHL
        self.push_u8(memory_offset);
        self.op(0x52); // MSTORE
    }

    fn emit_staticcall_raw(
        &mut self,
        target_bytes: &[u8],
        selector: [u8; 4],
        ret_offset: u8,
        ret_size: u8,
    ) {
        self.emit_selector_to_memory(selector, 0);
        self.push_u8(ret_size);
        self.push_u8(ret_offset);
        self.push_u8(4);
        self.push_u8(0);
        self.push_bytes(target_bytes);
        self.push_bytes(&[0xff, 0xff]); // GAS
        self.op(0xfa); // STATICCALL
    }

    fn emit_staticcall(
        &mut self,
        target: &[u8; 20],
        selector: [u8; 4],
        ret_offset: u8,
        ret_size: u8,
        minimal_target: bool,
    ) {
        self.emit_selector_to_memory(selector, 0);
        self.push_u8(ret_size);
        self.push_u8(ret_offset);
        self.push_u8(4);
        self.push_u8(0);
        if minimal_target {
            self.push_addr_minimal(target);
        } else {
            self.push_addr20(target);
        }
        self.push_bytes(&[0xff, 0xff]); // GAS
        self.op(0xfa); // STATICCALL
    }

    fn emit_call(
        &mut self,
        target: &[u8; 20],
        selector: [u8; 4],
        args_size: u8,
        ret_offset: u8,
        ret_size: u8,
    ) {
        self.emit_selector_to_memory(selector, 0);
        self.push_u8(ret_size);
        self.push_u8(ret_offset);
        self.push_u8(args_size);
        self.push_u8(0); // args offset
        self.push_u8(0); // value
        self.push_addr20(target);
        self.push_bytes(&[0xff, 0xff]); // GAS
        self.op(0xf1); // CALL
    }

    fn append_revert_block(&mut self) -> usize {
        let pc = self.code.len();
        self.op(0x5b); // JUMPDEST
        self.push_u8(0);
        self.push_u8(0);
        self.op(0xfd); // REVERT
        pc
    }
}

fn feed_address(last_byte: u8) -> [u8; 20] {
    let mut address = [0u8; 20];
    address[19] = last_byte;
    address
}

fn op_sound_receiver_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_addr20(&OP_L2_CROSS_DOMAIN_MESSENGER);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    let jump_caller = asm.push_placeholder();
    asm.op(0x57); // JUMPI revert
    asm.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    asm.op(0x50); // POP success
    asm.push_u8(0);
    asm.op(0x51); // MLOAD returned sender
    asm.push_addr20(&TRUSTED_L1_SENDER);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    let jump_sender = asm.push_placeholder();
    asm.op(0x57); // JUMPI revert
    asm.op(0x00); // STOP safe path
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_caller, revert_pc);
    asm.patch_push1(jump_sender, revert_pc);
    asm.code
}

fn op_vulnerable_receiver_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_addr20(&OP_L2_CROSS_DOMAIN_MESSENGER);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    let jump_caller = asm.push_placeholder();
    asm.op(0x57); // JUMPI revert
    asm.op(0x00); // STOP: no xDomainMessageSender check
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_caller, revert_pc);
    asm.code
}

fn op_receiver_missing_caller_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0);
    asm.op(0x51);
    asm.push_addr20(&TRUSTED_L1_SENDER);
    asm.op(0x14);
    asm.op(0x15);
    let jump_sender = asm.push_placeholder();
    asm.op(0x57);
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_sender, revert_pc);
    asm.code
}

fn op_receiver_unchecked_sender_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33);
    asm.push_addr20(&OP_L2_CROSS_DOMAIN_MESSENGER);
    asm.op(0x14);
    asm.op(0x15);
    let jump_caller = asm.push_placeholder();
    asm.op(0x57);
    asm.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    asm.op(0x50); // discard call result without comparing it
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_caller, revert_pc);
    asm.code
}

fn op_receiver_eq_discarded_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33);
    asm.push_addr20(&OP_L2_CROSS_DOMAIN_MESSENGER);
    asm.op(0x14);
    asm.op(0x15);
    let jump_caller = asm.push_placeholder();
    asm.op(0x57);
    asm.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0);
    asm.op(0x51);
    asm.push_addr20(&TRUSTED_L1_SENDER);
    asm.op(0x14); // EQ is computed...
    asm.op(0x50); // ...but discarded without reverting on mismatch
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_caller, revert_pc);
    asm.code
}

fn op_receiver_missing_caller_unchecked_sender_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn op_outbound_send_message_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_call(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_SEND_MESSAGE,
        0x64,
        0,
        0,
    );
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn arbitrum_l1_alias_offset_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.op(0x33); // CALLER (L1 aliased sender)
    asm.push_addr20(&ARB_L1_TO_L2_ALIAS_OFFSET);
    asm.op(0x03); // SUB: undoL1ToL2Alias
    asm.push_addr20(&TRUSTED_L1_SENDER);
    asm.op(0x14); // EQ
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn arb_predeploys_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.emit_staticcall(&ARB_GAS_INFO, [0xde, 0xad, 0xbe, 0xef], 0x20, 32, true);
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn all_op_predeploys_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    for predeploy in [
        OP_L2_CROSS_DOMAIN_MESSENGER,
        OP_L2_STANDARD_BRIDGE,
        OP_GAS_PRICE_ORACLE,
        OP_L1_BLOCK,
    ] {
        asm.emit_staticcall(&predeploy, [0x12, 0x34, 0x56, 0x78], 0, 32, false);
        asm.op(0x50);
    }
    asm.op(0x00);
    asm.code
}

fn push_arithmetic_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_u8(0x64);
    asm.push_u8(0x02);
    asm.op(0x01); // ADD
    asm.push_u8(0x64);
    asm.push_u8(0x03);
    asm.op(0x02); // MUL
    asm.push_u8(0x6c);
    asm.op(0x03); // SUB
    asm.op(0x50);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(0xf3); // RETURN
    asm.code
}

fn data_section_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x00); // STOP, all following bytes are unreachable data
    let mut embedded = Asm::new();
    embedded.op(0x33);
    embedded.push_addr20(&OP_L2_CROSS_DOMAIN_MESSENGER);
    embedded.op(0x14);
    embedded.op(0x15);
    embedded.push_u8(0x00);
    embedded.op(0x57);
    embedded.emit_staticcall(
        &OP_L2_CROSS_DOMAIN_MESSENGER,
        SELECTOR_XDOMAIN_SENDER,
        0,
        32,
        false,
    );
    embedded.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    embedded.emit_staticcall(&ARB_GAS_INFO, [0xde, 0xad, 0xbe, 0xef], 0, 32, true);
    embedded.emit_selector_to_memory(SELECTOR_LATEST_ROUND_DATA, 0);
    embedded.push_u8(0x20);
    embedded.op(0x51);
    embedded.push_u8(0);
    embedded.op(0x14);
    asm.code.extend_from_slice(&embedded.code);
    asm.code
}

fn l2_chainlink_safe_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.emit_staticcall(
        &feed_address(0x11),
        SELECTOR_LATEST_ROUND_DATA,
        0x00,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51); // MLOAD answer
    asm.push_u8(0x00);
    asm.op(0x14); // answer == 0
    asm.op(0x15); // ISZERO -> revert when down
    let jump_answer = asm.push_placeholder();
    asm.op(0x57);
    asm.push_u8(0x40);
    asm.op(0x51); // MLOAD startedAt
    asm.push_u8(0x00);
    asm.op(0x14); // startedAt == 0 (sequencer restarting)
    let jump_started = asm.push_placeholder();
    asm.op(0x57); // JUMPI revert when startedAt == 0
    asm.op(0x42); // TIMESTAMP
    asm.push_u8(0x40);
    asm.op(0x51); // MLOAD startedAt
    asm.op(0x03); // SUB: block.timestamp - startedAt
    asm.push_bytes(&[0x0e, 0x10]); // 3600s grace period
    asm.op(0x90); // SWAP1
    asm.op(0x11); // GT: elapsed > grace
    asm.op(0x15); // ISZERO -> revert inside grace period
    let jump_grace = asm.push_placeholder();
    asm.op(0x57);
    asm.emit_staticcall(
        &feed_address(0x22),
        SELECTOR_LATEST_ROUND_DATA,
        0x60,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_answer, revert_pc);
    asm.patch_push1(jump_started, revert_pc);
    asm.patch_push1(jump_grace, revert_pc);
    asm.code
}

fn l2_chainlink_inverted_answer_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.emit_staticcall(
        &feed_address(0x11),
        SELECTOR_LATEST_ROUND_DATA,
        0x00,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51); // MLOAD answer
    asm.op(0x15); // ISZERO -> true when answer == 0 (sequencer UP)
    let jump_answer = asm.push_placeholder();
    asm.op(0x57); // JUMPI revert: reverts when UP (inverted)
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_answer, revert_pc);
    asm.code
}

fn plain_l1_chainlink_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(
        &feed_address(0x11),
        SELECTOR_LATEST_ROUND_DATA,
        0x00,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51); // answer
    asm.push_u8(0x00);
    asm.op(0x14); // answer == 0
    asm.op(0x15);
    let jump_answer = asm.push_placeholder();
    asm.op(0x57);
    asm.emit_staticcall(
        &feed_address(0x22),
        SELECTOR_LATEST_ROUND_DATA,
        0x60,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.op(0x00);
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_answer, revert_pc);
    asm.code
}

fn l2_chainlink_missing_grace_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.emit_staticcall(
        &feed_address(0x11),
        SELECTOR_LATEST_ROUND_DATA,
        0x00,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51);
    asm.push_u8(0x00);
    asm.op(0x14);
    asm.op(0x15);
    let jump_answer = asm.push_placeholder();
    asm.op(0x57);
    asm.op(0x00); // no SUB(TIMESTAMP, startedAt)
    let revert_pc = asm.append_revert_block();
    asm.patch_push1(jump_answer, revert_pc);
    asm.code
}

fn l2_chainlink_missing_sequencer_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32, true);
    asm.op(0x50);
    asm.emit_staticcall(
        &feed_address(0x22),
        SELECTOR_LATEST_ROUND_DATA,
        0x00,
        0x60,
        false,
    );
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51); // read answer but never verify == 0 or grace period
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn plain_l1_erc20_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.op(0x33); // CALLER
    asm.push_u8(0x00);
    asm.op(0x52); // MSTORE(0, caller)
    asm.push_selector([0xa9, 0x05, 0x9c, 0xbb]); // transfer(address,uint256)
    asm.op(0x50);
    asm.push_u8(0x20);
    asm.op(0x51);
    asm.op(0x50);
    asm.op(0x00);
    asm.code
}

fn opcode_hazards_bytecode() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_staticcall(&ARB_GAS_INFO, [0xde, 0xad, 0xbe, 0xef], 0, 32, true);
    asm.op(0x50);
    asm.op(0x32); // ORIGIN
    asm.op(0x50);
    asm.op(0x5f); // PUSH0
    asm.op(0x50);
    asm.op(0x43); // NUMBER
    asm.op(0x50);
    asm.push_u8(0x00);
    asm.op(0x40); // BLOCKHASH
    asm.op(0x50);
    asm.push_u8(0x00);
    asm.op(0xff); // SELFDESTRUCT
    asm.code
}

fn adversarial_24k_bytecode() -> Vec<u8> {
    let mut code = Vec::with_capacity(24 * 1024);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..(24 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        code.push((state & 0xff) as u8);
    }
    code
}

#[test]
fn verifies_exact_four_byte_keccak_selectors() {
    assert_eq!(
        selector_from_signature("xDomainMessageSender()"),
        SELECTOR_XDOMAIN_SENDER
    );
    assert_eq!(
        selector_from_signature("latestRoundData()"),
        SELECTOR_LATEST_ROUND_DATA
    );
    assert_eq!(
        selector_from_signature("arbBlockNumber()"),
        SELECTOR_ARB_BLOCK_NUMBER
    );
    assert_eq!(
        selector_from_signature("sendMessage(address,bytes,uint32)"),
        SELECTOR_SEND_MESSAGE
    );
    assert_eq!(SELECTOR_XDOMAIN_SENDER, [0x6e, 0x29, 0x6e, 0x45]);
    assert_eq!(SELECTOR_LATEST_ROUND_DATA, [0xfe, 0xaf, 0x96, 0x8c]);
    assert_eq!(SELECTOR_ARB_BLOCK_NUMBER, [0xa3, 0xb1, 0xb3, 0x1d]);
    assert_eq!(SELECTOR_SEND_MESSAGE, [0x3d, 0xbb, 0x20, 0x2b]);
}

#[test]
fn sound_op_stack_receiver_checks_caller_and_xdomain_sender() {
    let report = analyze_l2_security(&op_sound_receiver_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(
        report
            .predeploys
            .contains(&Predeploy::L2CrossDomainMessenger)
    );
    assert!(report.cross_domain_auth.is_receiver);
    assert!(report.cross_domain_auth.caller_check_messenger);
    assert!(report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(report.cross_domain_auth.xdomain_sender_compared);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.max_severity, None);
    assert!(report.predeploy_uses.iter().any(|usage| {
        usage.predeploy == Predeploy::L2CrossDomainMessenger
            && usage.kind == PredeployUseKind::CallerCheck
    }));
    assert!(report.predeploy_uses.iter().any(|usage| {
        usage.predeploy == Predeploy::L2CrossDomainMessenger
            && usage.kind == PredeployUseKind::StaticCall
    }));
}

#[test]
fn vulnerable_op_stack_receiver_missing_xdomain_sender_is_critical() {
    let report = analyze_l2_security(&op_vulnerable_receiver_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(report.cross_domain_auth.caller_check_messenger);
    assert!(!report.cross_domain_auth.xdomain_sender_selector_call);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingXDomainSenderCheck
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.max_severity, Some(Severity::Critical));
}

#[test]
fn op_stack_receiver_unchecked_xdomain_sender_result_is_critical() {
    let report = analyze_l2_security(&op_receiver_unchecked_sender_bytecode());
    assert!(report.cross_domain_auth.caller_check_messenger);
    assert!(report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(!report.cross_domain_auth.xdomain_sender_compared);
    assert!(report.findings.iter().any(|finding| finding.code
        == FindingCode::MissingXDomainSenderCheck
        && finding.severity == Severity::Critical));
}

#[test]
fn op_stack_receiver_missing_caller_check_is_flagged() {
    let report = analyze_l2_security(&op_receiver_missing_caller_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(!report.cross_domain_auth.caller_check_messenger);
    assert!(report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(report.findings.iter().any(|finding| finding.code
        == FindingCode::MissingMessengerCallerCheck
        && finding.severity == Severity::Critical));
}

#[test]
fn op_stack_receiver_missing_messenger_caller_check_is_critical() {
    let report = analyze_l2_security(&op_receiver_missing_caller_unchecked_sender_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(!report.cross_domain_auth.caller_check_messenger);
    assert!(report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(!report.cross_domain_auth.xdomain_sender_compared);
    assert!(report.findings.iter().any(|finding| {
        finding.code == FindingCode::MissingMessengerCallerCheck
            && finding.severity == Severity::Critical
    }));
    assert!(report.findings.iter().any(|finding| {
        finding.code == FindingCode::MissingXDomainSenderCheck
            && finding.severity == Severity::Critical
    }));
    assert_eq!(report.max_severity, Some(Severity::Critical));
}

#[test]
fn op_stack_xdomain_sender_eq_without_revert_is_not_safe() {
    let report = analyze_l2_security(&op_receiver_eq_discarded_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(report.cross_domain_auth.caller_check_messenger);
    assert!(report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(!report.cross_domain_auth.xdomain_sender_compared);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingXDomainSenderCheck
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn op_stack_outbound_send_message_does_not_require_xdomain_sender_check() {
    let report = analyze_l2_security(&op_outbound_send_message_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    assert!(
        report
            .predeploys
            .contains(&Predeploy::L2CrossDomainMessenger)
    );
    assert!(report.cross_domain_auth.outbound_send_message_selector_call);
    assert!(!report.cross_domain_auth.is_receiver);
    assert!(!report.cross_domain_auth.xdomain_sender_selector_call);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.max_severity, None);
}

#[test]
fn detects_all_op_stack_canonical_predeploys() {
    let report = analyze_l2_security(&all_op_predeploys_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::OpStack);
    for predeploy in [
        Predeploy::L2CrossDomainMessenger,
        Predeploy::L2StandardBridge,
        Predeploy::GasPriceOracle,
        Predeploy::L1Block,
    ] {
        assert!(report.predeploys.contains(&predeploy));
    }
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.code != FindingCode::MissingXDomainSenderCheck)
    );
}

#[test]
fn detects_arbitrum_arbsys_and_arbgasinfo_predeploys() {
    let report = analyze_l2_security(&arb_predeploys_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(report.predeploys.contains(&Predeploy::ArbSys));
    assert!(report.predeploys.contains(&Predeploy::ArbGasInfo));
    assert_eq!(report.arb_block_number_calls, 1);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.predeploy_uses.iter().any(|usage| {
        usage.predeploy == Predeploy::ArbSys && usage.kind == PredeployUseKind::StaticCall
    }));
}

#[test]
fn detects_leading_zero_push_width_encodings_for_arbitrum_predeploys() {
    let mut asm = Asm::new();
    // PUSH2 0x0064 encoding of ArbSys.
    asm.emit_staticcall_raw(&[0x00, 0x64], SELECTOR_ARB_BLOCK_NUMBER, 0, 32);
    asm.op(0x50);
    // PUSH2 0x006c encoding of ArbGasInfo.
    asm.emit_staticcall_raw(&[0x00, 0x6c], [0xde, 0xad, 0xbe, 0xef], 0, 32);
    asm.op(0x50);
    // PUSH20 zero-padded encoding of ArbSys.
    asm.emit_staticcall_raw(&ARB_SYS, SELECTOR_ARB_BLOCK_NUMBER, 0, 32);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_l2_security(&asm.code);
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(report.predeploys.contains(&Predeploy::ArbSys));
    assert!(report.predeploys.contains(&Predeploy::ArbGasInfo));
    assert_eq!(report.arb_block_number_calls, 2);
}

#[test]
fn arbitrum_l1_to_l2_alias_offset_is_recognized() {
    let report = analyze_l2_security(&arbitrum_l1_alias_offset_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(report.cross_domain_auth.arbitrum_l1_alias_offset_recognized);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn arbitrum_alias_offset_without_sender_is_not_recognized() {
    let mut asm = Asm::new();
    asm.push_addr20(&ARB_L1_TO_L2_ALIAS_OFFSET);
    asm.push_u8(1);
    asm.op(0x01); // ADD unrelated constants
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_l2_security(&asm.code);
    assert!(!report.cross_domain_auth.arbitrum_l1_alias_offset_recognized);
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
}

#[test]
fn push1_0x64_arithmetic_does_not_false_positive_arbitrum() {
    let report = analyze_l2_security(&push_arithmetic_bytecode());
    assert!(report.predeploys.is_empty());
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
    assert!(report.findings.is_empty());
    assert_eq!(report.arb_block_number_calls, 0);
}

#[test]
fn l2_chainlink_safe_has_sequencer_and_grace_period() {
    let report = analyze_l2_security(&l2_chainlink_safe_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert_eq!(report.sequencer.latest_round_data_calls, 2);
    assert!(report.sequencer.checked_answer_zero);
    assert!(report.sequencer.checked_grace_period);
    assert!(report.sequencer.checked_started_at_zero);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn l2_chainlink_inverted_answer_check_is_not_certified_safe() {
    let report = analyze_l2_security(&l2_chainlink_inverted_answer_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(!report.sequencer.checked_answer_zero);
    assert!(!report.sequencer.checked_grace_period);
    assert!(report.findings.iter().any(|finding| {
        finding.code == FindingCode::MissingL2SequencerCheck && finding.severity == Severity::Medium
    }));
}

#[test]
fn plain_l1_chainlink_consumer_is_not_flagged_for_sequencer() {
    let report = analyze_l2_security(&plain_l1_chainlink_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
    assert!(report.predeploys.is_empty());
    assert!(!report.sequencer.l2_context);
    assert_eq!(report.sequencer.latest_round_data_calls, 2);
    assert!(report.findings.iter().all(|finding| finding.code
        != FindingCode::MissingL2SequencerCheck
        && finding.code != FindingCode::MissingSequencerGracePeriod));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn l2_chainlink_missing_grace_period_is_medium() {
    let report = analyze_l2_security(&l2_chainlink_missing_grace_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(report.sequencer.checked_answer_zero);
    assert!(!report.sequencer.checked_grace_period);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingSequencerGracePeriod
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn l2_chainlink_missing_sequencer_check_is_medium() {
    let report = analyze_l2_security(&l2_chainlink_missing_sequencer_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    assert!(!report.sequencer.checked_answer_zero);
    assert!(!report.sequencer.checked_grace_period);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingL2SequencerCheck
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn plain_l1_erc20_is_generic_with_zero_findings() {
    let report = analyze_l2_security(&plain_l1_erc20_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
    assert!(report.predeploys.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.max_severity, None);
    assert!(!report.cross_domain_auth.is_receiver);
    assert_eq!(report.sequencer.latest_round_data_calls, 0);
}

#[test]
fn unreachable_data_section_never_false_positives() {
    let report = analyze_l2_security(&data_section_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
    assert!(report.predeploys.is_empty(), "{:?}", report.predeploys);
    assert!(report.predeploy_uses.is_empty());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(!report.cross_domain_auth.is_receiver);
    assert_eq!(report.sequencer.latest_round_data_calls, 0);
}

#[test]
fn empty_bytecode_is_bounded_and_empty_report() {
    let report = analyze_l2_security(&[]);
    assert_eq!(report.ecosystem, L2Ecosystem::L1OrGeneric);
    assert_eq!(report.bytecode_len, 0);
    assert!(report.predeploys.is_empty());
    assert!(report.findings.is_empty());
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(json.contains("\"ecosystem\":\"L1OrGeneric\""));
}

#[test]
fn opcode_portability_hazards_are_flagged() {
    let report = analyze_l2_security(&opcode_hazards_bytecode());
    assert_eq!(report.ecosystem, L2Ecosystem::Arbitrum);
    for code in [
        FindingCode::Push0Compatibility,
        FindingCode::TxOriginUsage,
        FindingCode::SelfdestructUsage,
        FindingCode::ArbitrumBlockNumberHazard,
    ] {
        assert!(
            report.findings.iter().any(|finding| finding.code == code),
            "missing {code:?} in {:?}",
            report.findings
        );
    }
    assert!(
        report
            .opcode_hazards
            .iter()
            .any(|hazard| hazard.kind == OpcodeHazardKind::L1BlockNumberAssumption)
    );
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
    let code = adversarial_24k_bytecode();
    let start = Instant::now();
    let report = analyze_l2_security(&code);
    let elapsed = start.elapsed();
    assert_eq!(report.bytecode_len, 24 * 1024);
    assert!(elapsed < Duration::from_secs(5), "elapsed: {elapsed:?}");
    let second = analyze_l2_security(&code);
    assert_eq!(report, second);
}

#[test]
fn json_report_is_deterministic_across_runs() {
    let code = l2_chainlink_safe_bytecode();
    let first = analyze_l2_security(&code);
    let second = analyze_l2_security(&code);
    let first_json = serde_json::to_string_pretty(&first).expect("serialize first");
    let second_json = serde_json::to_string_pretty(&second).expect("serialize second");
    assert_eq!(first, second);
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"schema_version\": 1"));
    assert!(first_json.contains("\"ecosystem\": \"Arbitrum\""));
    assert!(first_json.contains("\"checked_grace_period\": true"));
}
