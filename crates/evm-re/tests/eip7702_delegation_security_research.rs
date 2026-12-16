//! Stage-3 research prototype: EIP-7702 smart-EOA delegation security analyzer.
//!
//! This integration test intentionally keeps the analyzer self-contained so the research
//! prototype never edits `crates/evm-re/src/`. It reuses `evm_re`'s disassembler, CFG builder,
//! and Stage 1/2 dispatcher analysis (`analyze_bytecode`), then layers a bounded, path-aware
//! symbolic walk over the recovered function bodies.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Verified EIP-7702 / smart-EOA selectors (also checked by a Keccak test below)
// ---------------------------------------------------------------------------

const SEL_EXECUTE: [u8; 4] = [0xb6, 0x1d, 0x27, 0xf6]; // execute(address,uint256,bytes)
const SEL_EXECUTE_BATCH: [u8; 4] = [0x34, 0xfc, 0xd5, 0xbe]; // executeBatch((address,uint256,bytes)[])
const SEL_EXECUTE_USER_OP: [u8; 4] = [0x1a, 0xe8, 0x69, 0x67]; // executeUserOp(...)
const SEL_INITIALIZE_ADDRESS: [u8; 4] = [0xc4, 0xd6, 0x6d, 0xe8]; // initialize(address)
const SEL_INITIALIZE_EMPTY: [u8; 4] = [0x81, 0x29, 0xfc, 0x1c]; // initialize()
const SEL_INITIALIZE_BYTES: [u8; 4] = [0x43, 0x9f, 0xab, 0x91]; // initialize(bytes)
const SEL_INIT_ADDRESS: [u8; 4] = [0x19, 0xab, 0x45, 0x3c]; // init(address)
const SEL_INIT_EMPTY: [u8; 4] = [0xe1, 0xc7, 0x39, 0x2a]; // init()
const SEL_INIT_BYTES: [u8; 4] = [0x4d, 0xdf, 0x47, 0xd4]; // init(bytes)
const SEL_IS_VALID_SIGNATURE: [u8; 4] = [0x16, 0x26, 0xba, 0x7e]; // isValidSignature(bytes32,bytes)
const SEL_VALIDATE_USER_OP: [u8; 4] = [0x9d, 0x0d, 0x9a, 0x45]; // validateUserOp(...)

const EIP1967_IMPL_SLOT: &str = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";

// Canonical ERC-4337 EntryPoint versions. v0.7 has four leading zero bytes, so solc
// emits it as a 16-byte PUSH16 rather than PUSH20.
const ENTRYPOINT_V06: [u8; 20] = [
    0x5f, 0xf1, 0x37, 0xd4, 0xb0, 0xfd, 0xcd, 0x49, 0xdc, 0xa3, 0x0c, 0x7c, 0xf5, 0x7e, 0x57, 0x8a,
    0x02, 0x6d, 0x27, 0x89,
];
const ENTRYPOINT_V07: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6,
    0xf3, 0x7d, 0xa0, 0x32,
];
const ENTRYPOINT_V08: [u8; 20] = [
    0x43, 0x37, 0x08, 0x4d, 0x9e, 0x25, 0x5f, 0xf0, 0x70, 0x24, 0x61, 0xcf, 0x88, 0x95, 0xce, 0x9e,
    0x3b, 0x5f, 0xf1, 0x08,
];

fn is_entrypoint_address(addr: &[u8; 20]) -> bool {
    *addr == ENTRYPOINT_V06 || *addr == ENTRYPOINT_V07 || *addr == ENTRYPOINT_V08
}

// ---------------------------------------------------------------------------
// EIP-7702 designation parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DesignationKind {
    None,
    Active,
    Revocation,
    FalsePrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DesignationReport {
    kind: DesignationKind,
    target: Option<String>,
    byte_len: usize,
}

fn parse_designation(raw: &[u8]) -> DesignationReport {
    let has_prefix = raw.len() >= 3 && raw[0..3] == [0xef, 0x01, 0x00];
    if raw.len() == 23 && has_prefix {
        let target = &raw[3..23];
        if target.iter().all(|&b| b == 0) {
            return DesignationReport {
                kind: DesignationKind::Revocation,
                target: None,
                byte_len: raw.len(),
            };
        }
        return DesignationReport {
            kind: DesignationKind::Active,
            target: Some(format!("0x{}", hex::encode(target))),
            byte_len: raw.len(),
        };
    }
    if has_prefix {
        return DesignationReport {
            kind: DesignationKind::FalsePrefix,
            target: None,
            byte_len: raw.len(),
        };
    }
    DesignationReport {
        kind: DesignationKind::None,
        target: None,
        byte_len: raw.len(),
    }
}

// ---------------------------------------------------------------------------
// Report schema (deterministic JSON)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: Severity,
    function: String,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DelegateClassification {
    smart_eoa_delegate: bool,
    batch_executor: bool,
    has_initialize: bool,
    erc1271_signature: bool,
    erc4337_userop: bool,
    selectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SecurityReport {
    codehash: String,
    byte_len: usize,
    designation: DesignationReport,
    classification: DelegateClassification,
    findings: Vec<Finding>,
    functions_analyzed: usize,
    states_explored: usize,
    exploration_truncated: bool,
}

fn selector_bytes(selector: &str) -> Option<[u8; 4]> {
    let raw = selector.strip_prefix("0x")?;
    let bytes = hex::decode(raw).ok()?;
    if bytes.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn selector_is_initialize(sel: &[u8; 4]) -> bool {
    [
        SEL_INITIALIZE_ADDRESS,
        SEL_INITIALIZE_EMPTY,
        SEL_INITIALIZE_BYTES,
        SEL_INIT_ADDRESS,
        SEL_INIT_EMPTY,
        SEL_INIT_BYTES,
    ]
    .contains(sel)
}

fn selector_is_execute(sel: &[u8; 4]) -> bool {
    *sel == SEL_EXECUTE || *sel == SEL_EXECUTE_USER_OP
}

fn selector_is_batch(sel: &[u8; 4]) -> bool {
    *sel == SEL_EXECUTE_BATCH
}

fn classify_functions(functions: &[evm_re::selector::FunctionEntry]) -> DelegateClassification {
    let mut selectors = Vec::new();
    let mut batch_executor = false;
    let mut has_initialize = false;
    let mut erc1271_signature = false;
    let mut erc4337_userop = false;

    for f in functions {
        selectors.push(f.selector.clone());
        if let Some(sel) = selector_bytes(&f.selector) {
            if selector_is_execute(&sel) || selector_is_batch(&sel) {
                batch_executor = true;
            }
            if selector_is_initialize(&sel) {
                has_initialize = true;
            }
            if sel == SEL_IS_VALID_SIGNATURE {
                erc1271_signature = true;
            }
            if sel == SEL_VALIDATE_USER_OP || sel == SEL_EXECUTE_USER_OP {
                erc4337_userop = true;
            }
        }
    }
    selectors.sort();
    selectors.dedup();
    let smart_eoa_delegate =
        batch_executor || has_initialize || erc1271_signature || erc4337_userop;
    DelegateClassification {
        smart_eoa_delegate,
        batch_executor,
        has_initialize,
        erc1271_signature,
        erc4337_userop,
        selectors,
    }
}

fn analyze_security(raw: &[u8]) -> SecurityReport {
    let designation = parse_designation(raw);
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw);
    let classification = classify_functions(&analysis.dispatch.functions);

    let mut findings = BTreeSet::new();
    let mut states_explored = 0usize;
    let mut exploration_truncated = false;
    let mut functions_analyzed = 0usize;

    if classification.smart_eoa_delegate && !insns.is_empty() {
        for function in analysis.dispatch.functions.iter().take(MAX_FUNCTIONS) {
            functions_analyzed += 1;
            let sel = selector_bytes(&function.selector);
            let ctx = FunctionContext {
                selector: function.selector.clone(),
                is_initialize: sel.as_ref().is_some_and(selector_is_initialize),
                is_execute: sel.as_ref().is_some_and(selector_is_execute),
                is_batch: sel.as_ref().is_some_and(selector_is_batch),
                has_nonpayable_guard: function.has_nonpayable_guard,
            };
            let mut explorer = Explorer::new(&insns, &cfg, &ctx, classification.smart_eoa_delegate);
            explorer.run(function.entry_pc);
            states_explored = states_explored.saturating_add(explorer.states_explored);
            exploration_truncated |= explorer.truncated;
            findings.extend(explorer.findings);
        }
    }

    SecurityReport {
        codehash: analysis.codehash,
        byte_len: raw.len(),
        designation,
        classification,
        findings: findings.into_iter().collect(),
        functions_analyzed,
        states_explored,
        exploration_truncated,
    }
}

// ---------------------------------------------------------------------------
// Bounded path-aware symbolic explorer
// ---------------------------------------------------------------------------

const MAX_FUNCTIONS: usize = 64;
const MAX_STATES_PER_FUNCTION: usize = 4096;
const MAX_STEPS_PER_FUNCTION: usize = 160_000;
const MAX_STACK: usize = 256;
const MAX_MEM_ENTRIES: usize = 64;

const FACT_SELF_CALL: u16 = 1 << 0;
const FACT_SELF_CALL_NEG: u16 = 1 << 1;
const FACT_ENTRYPOINT: u16 = 1 << 2;
const FACT_ENTRYPOINT_NEG: u16 = 1 << 3;
const FACT_SIG_AUTH: u16 = 1 << 4;
const FACT_SIG_AUTH_NEG: u16 = 1 << 5;
const FACT_TX_ORIGIN_GUARD: u16 = 1 << 6;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Sym {
    Const([u8; 32]),
    Caller,
    Address,
    Origin,
    CallValue,
    ChainId,
    CalldataLoad(Box<Sym>),
    CalldataSize,
    MLoad(Box<Sym>),
    SLoad(Box<Sym>),
    Keccak {
        offset: Box<Sym>,
        size: Box<Sym>,
    },
    MapSlot {
        base: Box<Sym>,
        key: Box<Sym>,
    },
    ECRecover,
    Eq(Box<Sym>, Box<Sym>),
    Xor(Box<Sym>, Box<Sym>),
    Sub(Box<Sym>, Box<Sym>),
    IsZero(Box<Sym>),
    BinOp {
        op: &'static str,
        a: Box<Sym>,
        b: Box<Sym>,
    },
    Unknown,
}

impl Sym {
    fn const_u64(v: u64) -> Self {
        let mut word = [0u8; 32];
        word[24..32].copy_from_slice(&v.to_be_bytes());
        Sym::Const(word)
    }

    fn const_bytes(bytes: &[u8]) -> Self {
        let mut word = [0u8; 32];
        let len = bytes.len().min(32);
        word[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
        Sym::Const(word)
    }

    fn as_word(&self) -> Option<[u8; 32]> {
        match self {
            Sym::Const(word) => Some(*word),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        let word = self.as_word()?;
        word_as_u64(&word)
    }
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(buf))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_shift_left(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = bits % 8;
    let mut out = [0u8; 32];
    for (i, out_byte) in out.iter_mut().enumerate() {
        let mut v = 0u16;
        if let Some(&src) = value.get(i + byte_shift) {
            v = u16::from(src) << bit_shift;
            if bit_shift > 0
                && let Some(&carry) = value.get(i + byte_shift + 1)
            {
                v |= u16::from(carry) >> (8 - bit_shift);
            }
        }
        *out_byte = (v & 0xff) as u8;
    }
    out
}

fn word_shift_right(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = bits % 8;
    let mut out = [0u8; 32];
    for (i, out_byte) in out.iter_mut().enumerate() {
        let mut v = 0u16;
        if let Some(idx) = i.checked_sub(byte_shift) {
            v = u16::from(value[idx]) >> bit_shift;
            if bit_shift > 0 && idx > 0 {
                v |= u16::from(value[idx - 1]) << (8 - bit_shift);
            }
        }
        *out_byte = (v & 0xff) as u8;
    }
    out
}

fn contains_calldata(sym: &Sym) -> bool {
    match sym {
        Sym::CalldataLoad(_) => true,
        Sym::MLoad(inner) | Sym::SLoad(inner) | Sym::IsZero(inner) => contains_calldata(inner),
        Sym::Keccak { offset, size } => contains_calldata(offset) || contains_calldata(size),
        Sym::MapSlot { base, key } => contains_calldata(base) || contains_calldata(key),
        Sym::Eq(a, b) | Sym::Xor(a, b) | Sym::Sub(a, b) | Sym::BinOp { a, b, .. } => {
            contains_calldata(a) || contains_calldata(b)
        }
        Sym::CalldataSize => true,
        _ => false,
    }
}

fn contains_keccak(sym: &Sym) -> bool {
    match sym {
        Sym::Keccak { .. } | Sym::MapSlot { .. } => true,
        Sym::CalldataLoad(inner) | Sym::MLoad(inner) | Sym::SLoad(inner) | Sym::IsZero(inner) => {
            contains_keccak(inner)
        }
        Sym::Eq(a, b) | Sym::Xor(a, b) | Sym::Sub(a, b) | Sym::BinOp { a, b, .. } => {
            contains_keccak(a) || contains_keccak(b)
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotClass {
    LowSequential { slot: String },
    Namespaced { kind: &'static str, slot: String },
    Neutral,
}

fn slot_hex_equals(word: &[u8; 32], expected: &str) -> bool {
    hex::encode(word) == expected
}

fn looks_high_entropy(word: &[u8; 32]) -> bool {
    word.iter().filter(|&&b| b != 0).count() >= 16
}

fn classify_slot(sym: &Sym) -> SlotClass {
    match sym {
        Sym::Const(word) => {
            if let Some(v) = word_as_u64(word) {
                if v <= 15 {
                    return SlotClass::LowSequential {
                        slot: format!("0x{v:x}"),
                    };
                }
                return SlotClass::Neutral;
            }
            let slot = format!("0x{}", hex::encode(word));
            if [
                EIP1967_IMPL_SLOT,
                EIP1967_BEACON_SLOT,
                EIP1967_ADMIN_SLOT,
                EIP1822_PROXIABLE_SLOT,
            ]
            .iter()
            .any(|known| slot_hex_equals(word, known))
            {
                return SlotClass::Namespaced {
                    kind: "eip1967",
                    slot,
                };
            }
            if looks_high_entropy(word) {
                let kind = if word[31] == 0 {
                    "erc7201_namespaced"
                } else {
                    "custom_high_entropy"
                };
                return SlotClass::Namespaced { kind, slot };
            }
            SlotClass::Neutral
        }
        Sym::MapSlot { base, .. } => match classify_slot(base) {
            SlotClass::LowSequential { slot } => SlotClass::LowSequential {
                slot: format!("mapping(base={slot})"),
            },
            SlotClass::Namespaced { kind, slot } => SlotClass::Namespaced {
                kind,
                slot: format!("mapping(base={slot})"),
            },
            SlotClass::Neutral => SlotClass::Neutral,
        },
        Sym::Keccak { .. } => SlotClass::Namespaced {
            kind: "keccak_derived",
            slot: "dynamic_keccak".to_string(),
        },
        Sym::BinOp { op, a, b } => {
            // ERC-7201 formula: `(keccak256(...) - 1) & ~0xff`.
            let mask_like = |sym: &Sym| sym.as_word().is_some_and(|w| w[31] == 0);
            if *op == "AND"
                && ((contains_keccak(a) && mask_like(b)) || (contains_keccak(b) && mask_like(a)))
            {
                return SlotClass::Namespaced {
                    kind: "erc7201_namespaced",
                    slot: "computed_keccak_minus_one_masked".to_string(),
                };
            }
            let left = classify_slot(a);
            let right = classify_slot(b);
            match (left, right) {
                // Adding an offset to a namespaced base (e.g. ERC-7201 struct fields
                // `base + 1`, `base + 2`) stays inside that namespace. Namespaced must win
                // over a small constant offset to avoid false positives.
                (SlotClass::Namespaced { kind, slot }, _)
                | (_, SlotClass::Namespaced { kind, slot }) => SlotClass::Namespaced { kind, slot },
                (SlotClass::LowSequential { slot }, _) | (_, SlotClass::LowSequential { slot }) => {
                    SlotClass::LowSequential { slot }
                }
                _ => SlotClass::Neutral,
            }
        }
        _ => SlotClass::Neutral,
    }
}

const MAX_TRACKED_SLOTS: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct AbsState {
    stack: Vec<Sym>,
    mem: Vec<(u64, Sym)>,
    facts: u16,
    has_chainid: bool,
    saw_sload: bool,
    saw_sstore: bool,
    loaded_slots: Vec<Sym>,
    saw_same_slot_sload_sstore: bool,
}

impl AbsState {
    fn note_sload_slot(&mut self, slot: &Sym) {
        if self.loaded_slots.contains(slot) || self.loaded_slots.len() >= MAX_TRACKED_SLOTS {
            return;
        }
        self.loaded_slots.push(slot.clone());
    }

    fn replay_protected(&self) -> bool {
        self.has_chainid && self.saw_sload && self.saw_sstore && self.saw_same_slot_sload_sstore
    }

    fn replay_gap_reason(&self) -> String {
        match (self.has_chainid, self.saw_same_slot_sload_sstore) {
            (false, false) => "lacks CHAINID cross-chain replay protection and same-slot nonce SLOAD+SSTORE same-chain replay protection".to_string(),
            (false, true) => "lacks CHAINID cross-chain replay protection".to_string(),
            (true, false) => "lacks same-slot nonce SLOAD+SSTORE same-chain replay protection".to_string(),
            (true, true) => "has replay protection".to_string(),
        }
    }

    fn mem_get(&self, key: u64) -> Option<&Sym> {
        self.mem
            .binary_search_by_key(&key, |(k, _)| *k)
            .ok()
            .map(|idx| &self.mem[idx].1)
    }

    fn mem_set(&mut self, key: u64, value: Sym) {
        match self.mem.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(idx) => self.mem[idx].1 = value,
            Err(idx) => {
                if self.mem.len() < MAX_MEM_ENTRIES {
                    self.mem.insert(idx, (key, value));
                }
            }
        }
    }
}

fn pop(st: &mut AbsState) -> Sym {
    st.stack.pop().unwrap_or(Sym::Unknown)
}

fn push(st: &mut AbsState, value: Sym) {
    if st.stack.len() < MAX_STACK {
        st.stack.push(value);
    }
}

fn binop(op_byte: u8, top: Sym, next: Sym) -> Sym {
    if let (Some(a), Some(b)) = (top.as_word(), next.as_word()) {
        match op_byte {
            0x01 => return Sym::Const(word_add(&a, &b)),
            0x02 => {
                if let (Some(x), Some(y)) = (word_as_u64(&a), word_as_u64(&b)) {
                    return Sym::const_u64(x.wrapping_mul(y));
                }
            }
            0x03 => return Sym::Const(word_sub(&a, &b)),
            0x04 => {
                if let (Some(x), Some(y)) = (word_as_u64(&a), word_as_u64(&b)) {
                    return Sym::const_u64(x.checked_div(y).unwrap_or(0));
                }
            }
            0x06 => {
                if let (Some(x), Some(y)) = (word_as_u64(&a), word_as_u64(&b)) {
                    return Sym::const_u64(x.checked_rem(y).unwrap_or(0));
                }
            }
            0x10 => {
                if let (Some(x), Some(y)) = (word_as_u64(&a), word_as_u64(&b)) {
                    return Sym::const_u64(u64::from(x < y));
                }
            }
            0x11 => {
                if let (Some(x), Some(y)) = (word_as_u64(&a), word_as_u64(&b)) {
                    return Sym::const_u64(u64::from(x > y));
                }
            }
            0x14 => return Sym::const_u64(u64::from(a == b)),
            0x16 => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] & b[i];
                }
                return Sym::Const(out);
            }
            0x17 => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] | b[i];
                }
                return Sym::Const(out);
            }
            0x18 => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] ^ b[i];
                }
                return Sym::Const(out);
            }
            0x1b => {
                if let Some(shift) = word_as_u64(&a) {
                    return Sym::Const(word_shift_left(&b, shift));
                }
            }
            0x1c => {
                if let Some(shift) = word_as_u64(&a) {
                    return Sym::Const(word_shift_right(&b, shift));
                }
            }
            _ => {}
        }
    }
    match op_byte {
        0x14 => Sym::Eq(Box::new(top), Box::new(next)),
        0x18 => Sym::Xor(Box::new(top), Box::new(next)),
        0x03 => Sym::Sub(Box::new(top), Box::new(next)),
        _ => Sym::BinOp {
            op: static_binop_name(op_byte),
            a: Box::new(top),
            b: Box::new(next),
        },
    }
}

fn static_binop_name(op_byte: u8) -> &'static str {
    match op_byte {
        0x01 => "ADD",
        0x02 => "MUL",
        0x03 => "SUB",
        0x04 => "DIV",
        0x06 => "MOD",
        0x10 => "LT",
        0x11 => "GT",
        0x14 => "EQ",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x1b => "SHL",
        0x1c => "SHR",
        _ => "OP",
    }
}

fn const_address(sym: &Sym) -> Option<[u8; 20]> {
    let word = sym.as_word()?;
    if word[..12].iter().any(|&b| b != 0) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..32]);
    if addr.iter().all(|&b| b == 0) {
        None
    } else {
        Some(addr)
    }
}

fn apply_eq_facts(a: &Sym, b: &Sym, equal: bool, facts: &mut u16) {
    let pair = match (a, b) {
        (Sym::Caller, Sym::Address) | (Sym::Address, Sym::Caller) => {
            if equal {
                *facts |= FACT_SELF_CALL;
                *facts &= !FACT_SELF_CALL_NEG;
            } else {
                *facts |= FACT_SELF_CALL_NEG;
                *facts &= !FACT_SELF_CALL;
            }
            true
        }
        (Sym::Caller, other) | (other, Sym::Caller)
            if const_address(other).is_some_and(|addr| is_entrypoint_address(&addr)) =>
        {
            if equal {
                *facts |= FACT_ENTRYPOINT;
                *facts &= !FACT_ENTRYPOINT_NEG;
            } else {
                *facts |= FACT_ENTRYPOINT_NEG;
                *facts &= !FACT_ENTRYPOINT;
            }
            true
        }
        (Sym::Origin, Sym::Address) | (Sym::Address, Sym::Origin) => {
            *facts |= FACT_TX_ORIGIN_GUARD;
            true
        }
        (Sym::Origin, other) | (other, Sym::Origin) if const_address(other).is_some() => {
            *facts |= FACT_TX_ORIGIN_GUARD;
            true
        }
        (Sym::ECRecover, Sym::Address) | (Sym::Address, Sym::ECRecover) => {
            if equal {
                *facts |= FACT_SIG_AUTH;
                *facts &= !FACT_SIG_AUTH_NEG;
            } else {
                *facts |= FACT_SIG_AUTH_NEG;
                *facts &= !FACT_SIG_AUTH;
            }
            true
        }
        _ => false,
    };
    let _ = pair;
}

fn apply_guard_facts(cond: &Sym, branch_true: bool, facts: &mut u16) {
    match cond {
        Sym::IsZero(inner) => apply_guard_facts(inner, !branch_true, facts),
        Sym::Eq(a, b) => apply_eq_facts(a, b, branch_true, facts),
        Sym::Xor(a, b) | Sym::Sub(a, b) => apply_eq_facts(a, b, !branch_true, facts),
        Sym::BinOp { op: "EQ", a, b } => apply_eq_facts(a, b, branch_true, facts),
        Sym::BinOp {
            op: "XOR" | "SUB",
            a,
            b,
        } => apply_eq_facts(a, b, !branch_true, facts),
        _ => {}
    }
}

struct FunctionContext {
    selector: String,
    is_initialize: bool,
    is_execute: bool,
    is_batch: bool,
    has_nonpayable_guard: bool,
}

struct Explorer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    ctx: &'a FunctionContext,
    smart_eoa: bool,
    findings: BTreeSet<Finding>,
    states_explored: usize,
    step_budget: usize,
    truncated: bool,
}

impl<'a> Explorer<'a> {
    fn new(
        insns: &'a [Instruction],
        cfg: &'a ControlFlowGraph,
        ctx: &'a FunctionContext,
        smart_eoa: bool,
    ) -> Self {
        Self {
            insns,
            cfg,
            ctx,
            smart_eoa,
            findings: BTreeSet::new(),
            states_explored: 0,
            step_budget: MAX_STEPS_PER_FUNCTION,
            truncated: false,
        }
    }

    fn record(&mut self, detector: &str, severity: Severity, pc: usize, detail: String) {
        self.findings.insert(Finding {
            detector: detector.to_string(),
            severity,
            function: self.ctx.selector.clone(),
            pc,
            detail,
        });
    }

    fn run(&mut self, entry_pc: usize) {
        let mut queue: VecDeque<(usize, AbsState)> = VecDeque::new();
        let mut visited: HashSet<(usize, AbsState)> = HashSet::new();
        queue.push_back((entry_pc, AbsState::default()));

        while let Some((block_pc, mut st)) = queue.pop_front() {
            if self.states_explored >= MAX_STATES_PER_FUNCTION || self.step_budget == 0 {
                self.truncated = true;
                break;
            }
            if !visited.insert((block_pc, st.clone())) {
                continue;
            }
            self.states_explored += 1;
            let Some(block) = self.cfg.blocks.get(&block_pc) else {
                continue;
            };

            let mut cond: Option<Sym> = None;
            let mut terminated = false;
            for insn in &self.insns[block.insn_start..block.insn_end] {
                if self.step_budget == 0 {
                    self.truncated = true;
                    terminated = true;
                    break;
                }
                self.step_budget -= 1;
                if self.step_insn(insn, &mut st, &mut cond) {
                    terminated = true;
                    break;
                }
                if st.stack.len() >= MAX_STACK {
                    terminated = true;
                    break;
                }
            }
            if terminated {
                continue;
            }

            let is_jumpi = block
                .edges
                .iter()
                .any(|e| matches!(e.kind, EdgeKind::ConditionalJumpTrue));
            if is_jumpi {
                let cond_expr = cond.unwrap_or(Sym::Unknown);
                for edge in &block.edges {
                    if !self.cfg.blocks.contains_key(&edge.target_pc) {
                        continue;
                    }
                    let branch_true = matches!(edge.kind, EdgeKind::ConditionalJumpTrue);
                    let mut next = st.clone();
                    apply_guard_facts(&cond_expr, branch_true, &mut next.facts);
                    queue.push_back((edge.target_pc, next));
                }
            } else {
                for edge in &block.edges {
                    if self.cfg.blocks.contains_key(&edge.target_pc) {
                        queue.push_back((edge.target_pc, st.clone()));
                    }
                }
            }
        }
        if self.step_budget == 0 {
            self.truncated = true;
        }
    }

    /// Returns true when the path must stop at this instruction.
    fn step_insn(&mut self, insn: &Instruction, st: &mut AbsState, cond: &mut Option<Sym>) -> bool {
        let b = insn.opcode.byte;
        match b {
            // STOP / RETURN / REVERT / INVALID / SELFDESTRUCT
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => return true,
            0x56 => {
                let _dest = pop(st);
            }
            0x57 => {
                let _dest = pop(st);
                let condition = pop(st);
                *cond = Some(condition);
            }
            0x5f => push(st, Sym::const_u64(0)),
            0x60..=0x7f => push(st, Sym::const_bytes(&insn.immediate)),
            0x80..=0x8f => {
                let depth = usize::from(b - 0x80);
                let value = if st.stack.len() > depth {
                    st.stack[st.stack.len() - 1 - depth].clone()
                } else {
                    Sym::Unknown
                };
                push(st, value);
            }
            0x90..=0x9f => {
                let depth = usize::from(b - 0x90) + 1;
                let len = st.stack.len();
                if len > depth {
                    st.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = pop(st);
            }
            0x30 => push(st, Sym::Address),
            0x32 => push(st, Sym::Origin),
            0x33 => push(st, Sym::Caller),
            0x34 => {
                push(st, Sym::CallValue);
                if (self.ctx.is_execute || self.ctx.is_batch) && !self.ctx.has_nonpayable_guard {
                    self.record(
                        "UnsafeDelegatecallInSmartEoa",
                        Severity::High,
                        insn.pc,
                        "unprotected CALLVALUE read in smart-EOA execution entrypoint".to_string(),
                    );
                }
            }
            0x35 => {
                let off = pop(st);
                push(st, Sym::CalldataLoad(Box::new(off)));
            }
            0x36 => push(st, Sym::CalldataSize),
            0x46 => {
                st.has_chainid = true;
                push(st, Sym::ChainId);
            }
            0x51 => {
                let off = pop(st);
                if let Some(off_u64) = off.as_u64() {
                    let value = st.mem_get(off_u64).cloned().unwrap_or(Sym::Unknown);
                    push(st, value);
                } else {
                    push(st, Sym::MLoad(Box::new(off)));
                }
            }
            0x52 => {
                let off = pop(st);
                let value = pop(st);
                if let Some(off_u64) = off.as_u64() {
                    st.mem_set(off_u64, value);
                }
            }
            0x53 => {
                let _off = pop(st);
                let _value = pop(st);
            }
            0x20 => {
                let off = pop(st);
                let size = pop(st);
                if off.as_u64() == Some(0) && size.as_u64() == Some(0x40) {
                    // EVM memory is zero-initialized: an unwritten key/base word is 0.
                    let key = st.mem_get(0).cloned().unwrap_or_else(|| Sym::const_u64(0));
                    let base = st
                        .mem_get(0x20)
                        .cloned()
                        .unwrap_or_else(|| Sym::const_u64(0));
                    push(
                        st,
                        Sym::MapSlot {
                            base: Box::new(base),
                            key: Box::new(key),
                        },
                    );
                    return false;
                }
                push(
                    st,
                    Sym::Keccak {
                        offset: Box::new(off),
                        size: Box::new(size),
                    },
                );
            }
            0x54 => {
                let slot = pop(st);
                st.saw_sload = true;
                st.note_sload_slot(&slot);
                push(st, Sym::SLoad(Box::new(slot)));
            }
            0x55 => {
                let slot = pop(st);
                let _value = pop(st);
                st.saw_sstore = true;
                if st.loaded_slots.contains(&slot) {
                    st.saw_same_slot_sload_sstore = true;
                }
                self.record_storage_findings(insn.pc, &slot, st);
            }
            // Binary arithmetic / comparisons
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b
            | 0x1c => {
                let top = pop(st);
                let next = pop(st);
                push(st, binop(b, top, next));
            }
            0x15 => {
                let value = pop(st);
                let folded = match value {
                    Sym::Const(word) => Sym::const_u64(u64::from(word_is_zero(&word))),
                    other => Sym::IsZero(Box::new(other)),
                };
                push(st, folded);
            }
            0x19 => {
                let value = pop(st);
                let folded = match value {
                    Sym::Const(word) => {
                        let mut out = [0u8; 32];
                        for i in 0..32 {
                            out[i] = !word[i];
                        }
                        Sym::Const(out)
                    }
                    other => Sym::BinOp {
                        op: "NOT",
                        a: Box::new(other),
                        b: Box::new(Sym::Unknown),
                    },
                };
                push(st, folded);
            }
            // CALL
            0xf1 => {
                let gas = pop(st);
                let target = pop(st);
                let _value = pop(st);
                let _args_off = pop(st);
                let _args_size = pop(st);
                let ret_off = pop(st);
                let _ret_size = pop(st);
                let _ = gas;
                self.check_execute_call_auth(insn.pc, st);
                if target.as_u64() == Some(1) {
                    if let Some(off) = ret_off.as_u64() {
                        st.mem_set(off, Sym::ECRecover);
                    }
                    push(st, Sym::ECRecover);
                } else {
                    push(st, Sym::Unknown);
                }
            }
            // CALLCODE
            0xf2 => {
                let gas = pop(st);
                let target = pop(st);
                let _value = pop(st);
                let _args_off = pop(st);
                let _args_size = pop(st);
                let _ret_off = pop(st);
                let _ret_size = pop(st);
                let _ = gas;
                self.check_execute_call_auth(insn.pc, st);
                if self.smart_eoa && contains_calldata(&target) {
                    self.record(
                        "UnsafeDelegatecallInSmartEoa",
                        Severity::High,
                        insn.pc,
                        "calldata-controlled CALLCODE target in smart-EOA".to_string(),
                    );
                }
                push(st, Sym::Unknown);
            }
            // DELEGATECALL
            0xf4 => {
                let gas = pop(st);
                let target = pop(st);
                let _args_off = pop(st);
                let _args_size = pop(st);
                let _ret_off = pop(st);
                let _ret_size = pop(st);
                let _ = gas;
                self.check_execute_call_auth(insn.pc, st);
                if self.smart_eoa && contains_calldata(&target) {
                    self.record(
                        "UnsafeDelegatecallInSmartEoa",
                        Severity::High,
                        insn.pc,
                        "calldata-controlled DELEGATECALL target in smart-EOA delegate".to_string(),
                    );
                }
                push(st, Sym::Unknown);
            }
            // STATICCALL
            0xfa => {
                let gas = pop(st);
                let target = pop(st);
                let _args_off = pop(st);
                let _args_size = pop(st);
                let ret_off = pop(st);
                let _ret_size = pop(st);
                let _ = gas;
                if target.as_u64() == Some(1) {
                    if let Some(off) = ret_off.as_u64() {
                        st.mem_set(off, Sym::ECRecover);
                    }
                    push(st, Sym::ECRecover);
                } else {
                    push(st, Sym::Unknown);
                }
            }
            // RETURNDATACOPY / CALLDATACOPY / CODECOPY / MCOPY
            0x37 | 0x39 | 0x3e | 0x5e => {
                let _ = pop(st);
                let _ = pop(st);
                let _ = pop(st);
            }
            // TLOAD / TSTORE
            0x5c => {
                let slot = pop(st);
                push(st, Sym::SLoad(Box::new(slot)));
            }
            0x5d => {
                let _slot = pop(st);
                let _value = pop(st);
            }
            // LOG0..LOG4
            0xa0..=0xa4 => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(st);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(st);
                }
                for _ in 0..insn.opcode.outputs {
                    push(st, Sym::Unknown);
                }
            }
        }
        false
    }

    fn record_storage_findings(&mut self, pc: usize, slot: &Sym, st: &AbsState) {
        if self.smart_eoa
            && let SlotClass::LowSequential { slot: slot_desc } = classify_slot(slot)
        {
            self.record(
                "UnnamespacedDelegationStorageCollision",
                Severity::High,
                pc,
                format!("delegate writes low sequential storage slot {slot_desc}"),
            );
        }
        if self.ctx.is_initialize {
            let self_call = st.facts & FACT_SELF_CALL != 0;
            let sig_auth = st.facts & FACT_SIG_AUTH != 0;
            if !(self_call || sig_auth) {
                let detail = if st.facts & FACT_TX_ORIGIN_GUARD != 0 {
                    "initialize storage write guarded by tx.origin instead of CALLER==ADDRESS or ecrecover==ADDRESS"
                } else if st.facts & FACT_SELF_CALL_NEG != 0 {
                    "initialize storage write behind inverted CALLER==ADDRESS guard polarity"
                } else {
                    "initialize storage write lacks CALLER==ADDRESS or ecrecover==ADDRESS guard"
                };
                self.record(
                    "FrontrunnableEoaInitialize",
                    Severity::Critical,
                    pc,
                    detail.to_string(),
                );
            } else if !self_call && sig_auth && !st.replay_protected() {
                self.record(
                    "FrontrunnableEoaInitialize",
                    Severity::Critical,
                    pc,
                    format!(
                        "signature-authenticated initialize {}",
                        st.replay_gap_reason()
                    ),
                );
            }
        }
    }

    fn check_execute_call_auth(&mut self, pc: usize, st: &AbsState) {
        if !(self.ctx.is_execute || self.ctx.is_batch) {
            return;
        }
        let self_call = st.facts & FACT_SELF_CALL != 0;
        let entrypoint = st.facts & FACT_ENTRYPOINT != 0;
        let sig_auth = st.facts & FACT_SIG_AUTH != 0 && st.replay_protected();
        if !(self_call || entrypoint || sig_auth) {
            let detail = if st.facts & FACT_TX_ORIGIN_GUARD != 0 {
                "execution forwards call guarded by tx.origin instead of msg.sender/EntryPoint/signature"
                    .to_string()
            } else if st.facts & FACT_SELF_CALL_NEG != 0 {
                "execution forwards call behind inverted CALLER==ADDRESS guard polarity".to_string()
            } else if st.facts & FACT_ENTRYPOINT_NEG != 0 {
                "execution forwards call behind inverted EntryPoint caller guard polarity"
                    .to_string()
            } else if st.facts & FACT_SIG_AUTH != 0 && !st.replay_protected() {
                format!(
                    "signature-authenticated execution {}",
                    st.replay_gap_reason()
                )
            } else {
                "execution forwards CALL/DELEGATECALL without CALLER==ADDRESS, EntryPoint, or nonce+CHAINID ecrecover==ADDRESS auth".to_string()
            };
            self.record("MissingSelfCallOrSigAuth", Severity::Critical, pc, detail);
        }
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn push_u8(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push_u16(&mut self, value: u16) {
        self.op(0x61);
        self.raw(&value.to_be_bytes());
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.op(0x63);
        self.raw(&selector);
    }

    fn push_address(&mut self, address: [u8; 20]) {
        self.op(0x73);
        self.raw(&address);
    }

    fn push_entrypoint_v07(&mut self) {
        // Four leading zero bytes are omitted by solc: PUSH16 of the trailing 16 bytes.
        assert_eq!(&ENTRYPOINT_V07[..4], &[0, 0, 0, 0]);
        self.op(0x6f); // PUSH16
        self.raw(&ENTRYPOINT_V07[4..]);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        self.op(0x7f);
        self.raw(&word);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.raw(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn dispatcher(&mut self, handlers: &[([u8; 4], &str)]) {
        self.op(0x5f); // PUSH0
        self.op(0x35); // CALLDATALOAD
        self.push_u8(0xe0);
        self.op(0x1c); // SHR
        for (sel, label) in handlers {
            self.op(0x80); // DUP1
            self.push_selector(*sel);
            self.op(0x14); // EQ
            self.push_label(label);
            self.op(0x57); // JUMPI
        }
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd); // REVERT
    }

    fn emit_self_call_guard(&mut self, revert_label: &str) {
        self.op(0x33); // CALLER
        self.op(0x30); // ADDRESS
        self.op(0x14); // EQ
        self.op(0x15); // ISZERO
        self.push_label(revert_label);
        self.op(0x57); // JUMPI
    }

    fn emit_self_call_guard_reversed(&mut self, revert_label: &str) {
        self.op(0x30); // ADDRESS
        self.op(0x33); // CALLER
        self.op(0x14); // EQ
        self.op(0x15); // ISZERO
        self.push_label(revert_label);
        self.op(0x57); // JUMPI
    }

    fn emit_self_call_guard_jump_if_ok(&mut self, ok_label: &str) {
        self.op(0x33); // CALLER
        self.op(0x30); // ADDRESS
        self.op(0x14); // EQ
        self.push_label(ok_label);
        self.op(0x57); // JUMPI(ok)
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd); // REVERT
        self.label(ok_label);
    }

    fn emit_inverted_self_call_guard(&mut self, revert_label: &str) {
        self.op(0x33);
        self.op(0x30);
        self.op(0x14);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_origin_guard(&mut self, revert_label: &str) {
        self.op(0x32); // ORIGIN
        self.op(0x30); // ADDRESS
        self.op(0x14);
        self.op(0x15);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_entrypoint_guard(&mut self, entrypoint: [u8; 20], revert_label: &str) {
        self.op(0x33); // CALLER
        self.push_address(entrypoint);
        self.op(0x14);
        self.op(0x15);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_entrypoint_guard_reversed(&mut self, entrypoint: [u8; 20], revert_label: &str) {
        self.push_address(entrypoint);
        self.op(0x33); // CALLER
        self.op(0x14);
        self.op(0x15);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_entrypoint_guard_v07_push16(&mut self, revert_label: &str) {
        self.op(0x33); // CALLER
        self.push_entrypoint_v07();
        self.op(0x14);
        self.op(0x15);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_entrypoint_guard_jump_if_ok(&mut self, entrypoint: [u8; 20], ok_label: &str) {
        self.op(0x33); // CALLER
        self.push_address(entrypoint);
        self.op(0x14); // EQ
        self.push_label(ok_label);
        self.op(0x57); // JUMPI(ok)
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd); // REVERT
        self.label(ok_label);
    }

    fn emit_inverted_entrypoint_guard(&mut self, entrypoint: [u8; 20], revert_label: &str) {
        self.op(0x33); // CALLER
        self.push_address(entrypoint);
        self.op(0x14); // EQ
        self.push_label(revert_label);
        self.op(0x57); // JUMPI(revert)
    }

    fn emit_ecrecover_guard(&mut self, revert_label: &str) {
        // staticcall(gas, 0x01, 0, 0x80, 0, 0x20); require(ecrecover(...) == address(this))
        self.push_u8(0x20);
        self.push_u8(0x00);
        self.push_u8(0x80);
        self.push_u8(0x00);
        self.push_u8(0x01);
        self.push_u16(0xffff);
        self.op(0xfa); // STATICCALL
        self.op(0x50); // POP success
        self.push_u8(0x00);
        self.op(0x51); // MLOAD
        self.op(0x30); // ADDRESS
        self.op(0x14); // EQ
        self.op(0x15); // ISZERO
        self.push_label(revert_label);
        self.op(0x57); // JUMPI
    }

    fn emit_ecrecover_guard_inverted(&mut self, revert_label: &str) {
        self.push_u8(0x20);
        self.push_u8(0x00);
        self.push_u8(0x80);
        self.push_u8(0x00);
        self.push_u8(0x01);
        self.push_u16(0xffff);
        self.op(0xfa);
        self.op(0x50);
        self.push_u8(0x00);
        self.op(0x51);
        self.op(0x30);
        self.op(0x14);
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_chainid_and_nonce_sload(&mut self, nonce_slot: [u8; 32]) {
        self.op(0x46); // CHAINID
        self.op(0x50); // POP
        self.push_word(nonce_slot);
        self.op(0x54); // SLOAD nonce
        self.op(0x50); // POP
    }

    fn emit_nonce_sstore(&mut self, nonce_slot: [u8; 32]) {
        self.push_u8(0x01);
        self.push_word(nonce_slot);
        self.op(0x55); // SSTORE nonce
    }

    fn emit_nonpayable_guard(&mut self, ok_label: &str, revert_label: &str) {
        self.op(0x34); // CALLVALUE
        self.op(0x15); // ISZERO
        self.push_label(ok_label);
        self.op(0x57); // JUMPI
        self.push_label(revert_label);
        self.op(0x56); // JUMP
        self.label(ok_label);
    }

    fn emit_call_to_constant(&mut self, target: [u8; 20]) {
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_address(target);
        self.push_u16(0xffff);
        self.op(0xf1); // CALL
        self.op(0x50);
    }

    fn emit_staticcall_to_constant(&mut self, target: [u8; 20]) {
        self.push_u8(0x20); // retSize
        self.push_u8(0x00); // retOffset
        self.push_u8(0x00); // argsSize
        self.push_u8(0x00); // argsOffset
        self.push_address(target);
        self.push_u16(0xffff);
        self.op(0xfa); // STATICCALL
        self.op(0x50);
    }

    fn emit_delegatecall_to_calldata(&mut self) {
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x00);
        self.push_u8(0x04);
        self.op(0x35); // CALLDATALOAD target
        self.push_u16(0xffff);
        self.op(0xf4); // DELEGATECALL
        self.op(0x50);
    }

    fn emit_revert_block(&mut self, label: &str) {
        self.label(label);
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let bytes = u16::try_from(target)
                .expect("test code fits PUSH2")
                .to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn erc7201_slot(namespace: &str) -> [u8; 32] {
    let inner_hash_hex = evm_re::keccak256_hex(namespace.as_bytes());
    let inner = evm_re::decode_hex_bytecode(&inner_hash_hex).expect("valid keccak hex");
    let mut word = [0u8; 32];
    word.copy_from_slice(&inner);
    let minus_one = word_sub(&word, &Sym::const_u64(1).as_word().unwrap());
    let outer_hex = evm_re::keccak256_hex(&minus_one);
    let outer = evm_re::decode_hex_bytecode(&outer_hex).expect("valid keccak hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer);
    out[31] = 0; // & ~0xff
    out
}

fn detector_names(report: &SecurityReport) -> Vec<&str> {
    report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect()
}

fn has_detector(report: &SecurityReport, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

fn sample_entrypoint() -> [u8; 20] {
    ENTRYPOINT_V06
}

fn sample_target() -> [u8; 20] {
    [0x11; 20]
}

// ---------------------------------------------------------------------------
// Reusable bytecode fixtures
// ---------------------------------------------------------------------------

fn erc7201_self_call_smart_eoa() -> Vec<u8> {
    let namespaced = erc7201_slot("evm-atlas.research.smart_eoa");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x2a);
    asm.push_word(namespaced);
    asm.op(0x55); // SSTORE namespaced
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00); // STOP
    asm.emit_revert_block("revert");
    asm.finish()
}

fn entrypoint_ecrecover_smart_eoa() -> Vec<u8> {
    let nonce_slot = erc7201_slot("evm-atlas.research.nonce");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE_BATCH, "execute")]);
    asm.label("execute");
    asm.emit_nonpayable_guard("body", "revert");
    asm.label("body");
    asm.emit_chainid_and_nonce_sload(nonce_slot);
    asm.emit_ecrecover_guard("revert");
    asm.emit_nonce_sstore(nonce_slot);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    asm.finish()
}

fn execute_with_guard(guard: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    guard(&mut asm);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    asm.finish()
}

// ---------------------------------------------------------------------------
// Tests: selector verification and designation parser
// ---------------------------------------------------------------------------

fn keccak_selector(signature: &str) -> [u8; 4] {
    let hash = evm_re::keccak256_hex(signature.as_bytes());
    let bytes = evm_re::decode_hex_bytecode(&hash[2..10]).expect("selector hex");
    let mut out = [0u8; 4];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn selectors_match_self_contained_keccak() {
    assert_eq!(
        keccak_selector("execute(address,uint256,bytes)"),
        SEL_EXECUTE
    );
    assert_eq!(
        keccak_selector("executeBatch((address,uint256,bytes)[])"),
        SEL_EXECUTE_BATCH
    );
    assert_eq!(
        keccak_selector("initialize(address)"),
        SEL_INITIALIZE_ADDRESS
    );
    assert_eq!(keccak_selector("initialize()"), SEL_INITIALIZE_EMPTY);
    assert_eq!(keccak_selector("init(address)"), SEL_INIT_ADDRESS);
    assert_eq!(keccak_selector("init()"), SEL_INIT_EMPTY);
    assert_eq!(
        keccak_selector("isValidSignature(bytes32,bytes)"),
        [0x16, 0x26, 0xba, 0x7e]
    );
    assert_eq!(
        keccak_selector(
            "validateUserOp((address,uint256,bytes32,bytes,uint256,bytes,bytes),bytes32,uint256)"
        ),
        SEL_VALIDATE_USER_OP
    );
}

#[test]
fn designation_parses_active_delegate() {
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&[0xab; 20]);
    let report = parse_designation(&raw);
    assert_eq!(report.kind, DesignationKind::Active);
    assert_eq!(
        report.target.as_deref(),
        Some("0xabababababababababababababababababababab")
    );
    assert_eq!(report.byte_len, 23);
}

#[test]
fn designation_distinguishes_zero_address_revocation() {
    let raw = [
        0xef, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let report = parse_designation(&raw);
    assert_eq!(report.kind, DesignationKind::Revocation);
    assert!(report.target.is_none());
}

#[test]
fn designation_rejects_short_false_prefix() {
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&[0x11; 19]);
    let report = parse_designation(&raw);
    assert_eq!(report.kind, DesignationKind::FalsePrefix);
    assert_eq!(report.byte_len, 22);
}

#[test]
fn designation_rejects_long_false_prefix() {
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&[0x11; 21]);
    let report = parse_designation(&raw);
    assert_eq!(report.kind, DesignationKind::FalsePrefix);
    assert_eq!(report.byte_len, 24);
}

#[test]
fn designation_rejects_23_byte_non_prefix_and_empty() {
    let no_prefix = [
        0xef, 0x01, 0x01, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    ];
    assert_eq!(parse_designation(&no_prefix).kind, DesignationKind::None);
    assert_eq!(parse_designation(&[]).kind, DesignationKind::None);
    assert_eq!(parse_designation(&[0xef, 0x01]).kind, DesignationKind::None);
}

// ---------------------------------------------------------------------------
// Tests: clean negative controls
// ---------------------------------------------------------------------------

#[test]
fn clean_erc7201_self_call_smart_eoa_has_no_findings() {
    let raw = erc7201_self_call_smart_eoa();
    let report = analyze_security(&raw);
    assert!(report.classification.smart_eoa_delegate);
    assert!(report.classification.batch_executor);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_entrypoint_ecrecover_nonce_chainid_has_no_findings() {
    let raw = entrypoint_ecrecover_smart_eoa();
    let report = analyze_security(&raw);
    assert!(report.classification.smart_eoa_delegate);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_eip7702_revocation_has_no_findings() {
    let raw = [
        0xef, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let report = analyze_security(&raw);
    assert_eq!(report.designation.kind, DesignationKind::Revocation);
    assert!(!report.classification.smart_eoa_delegate);
    assert!(report.findings.is_empty());
}

#[test]
fn clean_regular_erc20_contract_has_no_findings() {
    let mut asm = Asm::new();
    asm.dispatcher(&[([0xa9, 0x05, 0x9c, 0xbb], "transfer")]);
    asm.label("transfer");
    // Deliberately write low slot to prove non-7702 contracts are not classified as delegates.
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert!(!report.classification.smart_eoa_delegate);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_erc7201_namespaced_write_is_distinct_from_low_slot() {
    let slot = erc7201_slot("evm-atlas.research.storage");
    let class = classify_slot(&Sym::Const(slot));
    assert!(matches!(
        class,
        SlotClass::Namespaced {
            kind: "erc7201_namespaced",
            ..
        }
    ));
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(slot);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_eip1967_and_custom_high_entropy_slots_are_not_low_slots() {
    let mut eip1967 = [0u8; 32];
    let bytes = hex::decode(EIP1967_IMPL_SLOT).expect("constant hex");
    eip1967.copy_from_slice(&bytes);
    let class1967 = classify_slot(&Sym::Const(eip1967));
    assert!(matches!(
        class1967,
        SlotClass::Namespaced {
            kind: "eip1967",
            ..
        }
    ));

    let custom = [0x5a; 32];
    let class_custom = classify_slot(&Sym::Const(custom));
    assert!(matches!(
        class_custom,
        SlotClass::Namespaced {
            kind: "custom_high_entropy",
            ..
        }
    ));

    let low = classify_slot(&Sym::const_u64(7));
    assert_eq!(
        low,
        SlotClass::LowSequential {
            slot: "0x7".to_string()
        }
    );
}

// ---------------------------------------------------------------------------
// Tests: UnnamespacedDelegationStorageCollision
// ---------------------------------------------------------------------------

#[test]
fn low_sequential_slot_delegate_flags_storage_collision() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x2a);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        detector_names(&report),
        vec!["UnnamespacedDelegationStorageCollision"]
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(report.findings[0].detail.contains("0x0"));
}

#[test]
fn low_slot_15_delegate_flags_storage_collision() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0xff);
    asm.push_u8(0x0f);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(has_detector(
        &report,
        "UnnamespacedDelegationStorageCollision"
    ));
    assert!(!has_detector(&report, "FrontrunnableEoaInitialize"));
}

#[test]
fn mapping_with_low_base_slot_flags_storage_collision() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x01); // value
    asm.op(0x5f);
    asm.op(0x35); // key = calldataload(0)
    asm.op(0x5f);
    asm.op(0x52); // mstore(0, key)
    asm.push_u8(0x03); // mapping base slot 3
    asm.push_u8(0x20);
    asm.op(0x52); // mstore(0x20, base)
    asm.push_u8(0x40);
    asm.op(0x5f);
    asm.op(0x20); // keccak256(0, 0x40)
    asm.op(0x55); // sstore(mapping slot, value)
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        detector_names(&report),
        vec!["UnnamespacedDelegationStorageCollision"]
    );
    assert!(report.findings[0].detail.contains("mapping"));
}

#[test]
fn mapping_with_erc7201_base_slot_is_not_flagged() {
    let base_slot = erc7201_slot("evm-atlas.research.balances");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x01);
    asm.op(0x5f);
    asm.op(0x35);
    asm.op(0x5f);
    asm.op(0x52);
    asm.push_word(base_slot);
    asm.push_u8(0x20);
    asm.op(0x52);
    asm.push_u8(0x40);
    asm.op(0x5f);
    asm.op(0x20);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests: FrontrunnableEoaInitialize
// ---------------------------------------------------------------------------

#[test]
fn unguarded_initialize_flags_frontrunnable_initialize() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "FrontrunnableEoaInitialize"));
    assert!(has_detector(
        &report,
        "UnnamespacedDelegationStorageCollision"
    ));
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.detector == "FrontrunnableEoaInitialize")
            .unwrap()
            .severity,
        Severity::Critical
    );
}

#[test]
fn init_selector_unguarded_flags_frontrunnable_initialize() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INIT_ADDRESS, "init")]);
    asm.label("init");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "FrontrunnableEoaInitialize"));
}

#[test]
fn initialize_guarded_by_self_call_is_clean() {
    let namespaced = erc7201_slot("evm-atlas.research.owner");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn initialize_guarded_by_ecrecover_address_is_clean() {
    let nonce_slot = erc7201_slot("evm-atlas.research.init_nonce");
    let namespaced = erc7201_slot("evm-atlas.research.owner");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_chainid_and_nonce_sload(nonce_slot);
    asm.emit_ecrecover_guard("revert");
    asm.emit_nonce_sstore(nonce_slot);
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn initialize_with_inverted_self_call_polarity_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_inverted_self_call_guard("revert");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "FrontrunnableEoaInitialize")
        .expect("frontrunnable initialize finding");
    assert!(finding.detail.contains("inverted"));
}

#[test]
fn initialize_with_tx_origin_guard_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_origin_guard("revert");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "FrontrunnableEoaInitialize")
        .expect("frontrunnable initialize finding");
    assert!(finding.detail.contains("tx.origin"));
}

// ---------------------------------------------------------------------------
// Tests: MissingSelfCallOrSigAuth
// ---------------------------------------------------------------------------

#[test]
fn unguarded_execute_flags_missing_auth() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert_eq!(detector_names(&report), vec!["MissingSelfCallOrSigAuth"]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unguarded_execute_batch_flags_missing_auth() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE_BATCH, "executeBatch")]);
    asm.label("executeBatch");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "MissingSelfCallOrSigAuth"));
}

#[test]
fn execute_with_self_call_guard_is_clean() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn execute_with_entrypoint_guard_is_clean() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_entrypoint_guard(sample_entrypoint(), "revert");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn execute_with_ecrecover_nonce_chainid_is_clean() {
    let raw = entrypoint_ecrecover_smart_eoa();
    let report = analyze_security(&raw);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn execute_ecrecover_without_chainid_is_flagged() {
    let nonce_slot = erc7201_slot("evm-atlas.research.nonce");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.push_word(nonce_slot);
    asm.op(0x54);
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(nonce_slot);
    asm.op(0x55);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("CHAINID"));
}

#[test]
fn execute_ecrecover_without_nonce_update_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.op(0x46); // CHAINID
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "MissingSelfCallOrSigAuth"));
}

#[test]
fn execute_with_inverted_self_call_guard_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_inverted_self_call_guard("revert");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("inverted"));
}

#[test]
fn execute_with_tx_origin_guard_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_origin_guard("revert");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("tx.origin"));
}

// ---------------------------------------------------------------------------
// Tests: UnsafeDelegatecallInSmartEoa
// ---------------------------------------------------------------------------

#[test]
fn calldata_controlled_delegatecall_flags_unsafe_delegatecall() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.emit_delegatecall_to_calldata();
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert_eq!(
        detector_names(&report),
        vec!["UnsafeDelegatecallInSmartEoa"]
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn constant_target_delegatecall_is_not_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.push_address(sample_target());
    asm.push_u16(0xffff);
    asm.op(0xf4);
    asm.op(0x50);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn unguarded_callvalue_batch_flags_unsafe_smart_eoa() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE_BATCH, "executeBatch")]);
    asm.label("executeBatch");
    asm.emit_self_call_guard("revert");
    asm.op(0x34); // CALLVALUE
    asm.op(0x50);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "UnsafeDelegatecallInSmartEoa"));
}

#[test]
fn guarded_callvalue_nonpayable_batch_is_clean() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE_BATCH, "executeBatch")]);
    asm.label("executeBatch");
    asm.emit_self_call_guard("revert");
    asm.emit_nonpayable_guard("body", "revert");
    asm.label("body");
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(!has_detector(&report, "UnsafeDelegatecallInSmartEoa"));
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests: deterministic report, malformed inputs, adversarial latency
// ---------------------------------------------------------------------------

#[test]
fn report_is_deterministic_json_and_roundtrips() {
    let raw = entrypoint_ecrecover_smart_eoa();
    let report_a = analyze_security(&raw);
    let report_b = analyze_security(&raw);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize report");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    let parsed: SecurityReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(parsed, report_a);
    assert!(json_a.contains("\"findings\": []"));
}

#[test]
fn malformed_truncated_and_unknown_bytecode_does_not_panic() {
    let fixtures: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x7f],
        vec![0x7f, 0x01, 0x02],
        vec![0xef, 0xfe, 0xff],
        vec![0x5b; 64],
        vec![0xfe; 1024],
        {
            let mut v = vec![0x63];
            v.extend_from_slice(&SEL_EXECUTE);
            v.extend_from_slice(&[0x14, 0x61, 0xff, 0xff, 0x57, 0x00]);
            v
        },
    ];
    for raw in fixtures {
        let report = analyze_security(&raw);
        assert!(serde_json::to_string(&report).is_ok());
    }
}

#[test]
fn adversarial_24kib_bytecode_respects_latency_bound() {
    const TARGET_LEN: usize = 24 * 1024;
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    while asm.code.len() + 32 < TARGET_LEN {
        // Bounded no-op padding plus conditional jumps to keep the CFG path-aware.
        asm.op(0x5f);
        asm.op(0x50);
        asm.op(0x36);
        asm.op(0x15);
        asm.push_label("keep_going");
        asm.op(0x57);
        asm.op(0x5f);
        asm.op(0x50);
        asm.label("keep_going");
    }
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let raw = asm.finish();
    assert!(
        raw.len() >= TARGET_LEN,
        "adversarial fixture too short: {}",
        raw.len()
    );

    let start = Instant::now();
    let report = analyze_security(&raw);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "24 KiB analyze took too long: {elapsed:?}"
    );
    assert!(report.byte_len >= TARGET_LEN);
    assert!(serde_json::to_string(&report).is_ok());
}

#[test]
fn adversarial_24kib_branch_bomb_is_bounded() {
    const TARGET_LEN: usize = 24 * 1024;
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    while asm.code.len() + 16 < TARGET_LEN {
        asm.op(0x36);
        asm.op(0x15);
        asm.push_label("branch_target");
        asm.op(0x57);
        asm.op(0x5f);
        asm.op(0x50);
        asm.label("branch_target");
    }
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let raw = asm.finish();
    let start = Instant::now();
    let report = analyze_security(&raw);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "24 KiB branch bomb took too long: {elapsed:?}"
    );
    assert!(report.exploration_truncated || report.states_explored > 0);
}

// ---------------------------------------------------------------------------
// Tests: red-team precision hardening regressions
// ---------------------------------------------------------------------------

#[test]
fn tstore_low_transient_slot_does_not_flag_storage_collision() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x2a);
    asm.op(0x5f);
    asm.op(0x5d); // TSTORE(0, 0x2a): ERC-1153 guard, transient storage
    asm.op(0x5f);
    asm.op(0x5c); // TLOAD(0)
    asm.op(0x50);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(report.classification.smart_eoa_delegate);
    assert!(
        report.findings.is_empty(),
        "TSTORE(0) must not be treated as persistent delegation storage: {:?}",
        report.findings
    );
}

#[test]
fn struct_field_add_erc7201_base_plus_offset_is_namespaced() {
    let base = erc7201_slot("evm-atlas.research.struct_fields");
    let symbolic_add = Sym::BinOp {
        op: "ADD",
        a: Box::new(Sym::Const(base)),
        b: Box::new(Sym::const_u64(1)),
    };
    assert!(matches!(
        classify_slot(&symbolic_add),
        SlotClass::Namespaced { .. }
    ));

    for calldata_offset in [false, true] {
        let mut asm = Asm::new();
        asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
        asm.label("execute");
        asm.emit_self_call_guard("revert");
        asm.push_u8(0x2a);
        asm.push_word(base);
        if calldata_offset {
            asm.op(0x5f);
            asm.op(0x35); // calldataload(0)
        } else {
            asm.push_u8(0x02);
        }
        asm.op(0x01); // ADD
        asm.op(0x55); // SSTORE(base + offset)
        asm.emit_call_to_constant(sample_target());
        asm.op(0x00);
        asm.emit_revert_block("revert");
        let report = analyze_security(&asm.finish());
        assert!(
            report.findings.is_empty(),
            "unexpected (calldata_offset={calldata_offset}): {:?}",
            report.findings
        );
    }
}

#[test]
fn mapping_with_zero_base_slot_flags_storage_collision() {
    for explicit_zero_base in [false, true] {
        let mut asm = Asm::new();
        asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
        asm.label("execute");
        asm.emit_self_call_guard("revert");
        asm.push_u8(0x01); // value
        asm.op(0x5f);
        asm.op(0x35); // key = calldataload(0)
        asm.op(0x5f);
        asm.op(0x52); // mstore(0, key)
        if explicit_zero_base {
            asm.op(0x5f); // value 0
            asm.push_u8(0x20);
            asm.op(0x52); // mstore(0x20, 0)
        }
        asm.push_u8(0x40);
        asm.op(0x5f);
        asm.op(0x20); // keccak256(0, 0x40) == mapping(key, base=0)
        asm.op(0x55);
        asm.op(0x00);
        asm.emit_revert_block("revert");
        let report = analyze_security(&asm.finish());
        assert_eq!(
            detector_names(&report),
            vec!["UnnamespacedDelegationStorageCollision"],
            "explicit_zero_base={explicit_zero_base}"
        );
        assert!(
            report.findings[0].detail.contains("mapping(base=0x0)"),
            "unexpected detail: {}",
            report.findings[0].detail
        );
    }
}

#[test]
fn entrypoint_v07_push16_guard_is_recognized() {
    let raw = execute_with_guard(|asm| asm.emit_entrypoint_guard_v07_push16("revert"));
    let report = analyze_security(&raw);
    assert!(
        report.findings.is_empty(),
        "PUSH16 EntryPoint v0.7 guard must be recognized: {:?}",
        report.findings
    );
}

#[test]
fn entrypoint_v06_v08_and_operand_symmetry_are_recognized() {
    let raw_v06 = execute_with_guard(|asm| asm.emit_entrypoint_guard(ENTRYPOINT_V06, "revert"));
    assert!(
        analyze_security(&raw_v06).findings.is_empty(),
        "v0.6 EntryPoint guard should be accepted"
    );
    let raw_v08_reversed =
        execute_with_guard(|asm| asm.emit_entrypoint_guard_reversed(ENTRYPOINT_V08, "revert"));
    assert!(
        analyze_security(&raw_v08_reversed).findings.is_empty(),
        "v0.8 reversed operand guard should be accepted"
    );
    let raw_jump_ok =
        execute_with_guard(|asm| asm.emit_entrypoint_guard_jump_if_ok(ENTRYPOINT_V06, "ok"));
    assert!(
        analyze_security(&raw_jump_ok).findings.is_empty(),
        "EntryPoint equality jump-if-ok polarity should be accepted"
    );
}

#[test]
fn non_entrypoint_constant_caller_guard_is_flagged() {
    let raw = execute_with_guard(|asm| asm.emit_entrypoint_guard([0x42; 20], "revert"));
    let report = analyze_security(&raw);
    assert!(
        has_detector(&report, "MissingSelfCallOrSigAuth"),
        "arbitrary constant caller must not be treated as ERC-4337 EntryPoint: {:?}",
        report.findings
    );
}

#[test]
fn inverted_entrypoint_polarity_is_flagged() {
    let raw =
        execute_with_guard(|asm| asm.emit_inverted_entrypoint_guard(ENTRYPOINT_V06, "revert"));
    let report = analyze_security(&raw);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("EntryPoint"));
}

#[test]
fn self_call_guard_operand_order_and_jump_if_ok_polarity_are_clean() {
    let raw_reversed = execute_with_guard(|asm| asm.emit_self_call_guard_reversed("revert"));
    assert!(
        analyze_security(&raw_reversed).findings.is_empty(),
        "ADDRESS; CALLER; EQ guard should be accepted"
    );
    let raw_jump_ok = execute_with_guard(|asm| asm.emit_self_call_guard_jump_if_ok("ok"));
    assert!(
        analyze_security(&raw_jump_ok).findings.is_empty(),
        "CALLER==ADDRESS jump-if-ok polarity should be accepted"
    );
}

#[test]
fn initialize_guard_after_sstore_is_flagged() {
    let namespaced = erc7201_slot("evm-atlas.research.late_guard");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55); // SSTORE happens before the guard
    asm.emit_self_call_guard("revert");
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        has_detector(&report, "FrontrunnableEoaInitialize"),
        "non-dominating guard after SSTORE must not count: {:?}",
        report.findings
    );
    assert!(!has_detector(
        &report,
        "UnnamespacedDelegationStorageCollision"
    ));
}

#[test]
fn execute_guard_after_call_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_call_to_constant(sample_target()); // CALL happens before the guard
    asm.emit_self_call_guard("revert");
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(
        has_detector(&report, "MissingSelfCallOrSigAuth"),
        "non-dominating guard after CALL must not count: {:?}",
        report.findings
    );
}

#[test]
fn origin_address_guard_reversed_operands_is_flagged() {
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.op(0x30); // ADDRESS
    asm.op(0x32); // ORIGIN
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("tx.origin"));
}

#[test]
fn initialize_ecrecover_without_chainid_is_flagged() {
    let nonce_slot = erc7201_slot("evm-atlas.research.init_nonce_no_chain");
    let namespaced = erc7201_slot("evm-atlas.research.owner_no_chain");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.push_word(nonce_slot);
    asm.op(0x54); // SLOAD nonce (no CHAINID)
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.emit_nonce_sstore(nonce_slot);
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "FrontrunnableEoaInitialize" && f.detail.contains("CHAINID"))
        .expect("initialize missing CHAINID finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn initialize_ecrecover_without_nonce_update_is_flagged() {
    let namespaced = erc7201_slot("evm-atlas.research.owner_no_nonce");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.op(0x46); // CHAINID
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "FrontrunnableEoaInitialize" && f.detail.contains("nonce"))
        .expect("initialize missing nonce finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn initialize_ecrecover_inverted_polarity_is_flagged() {
    let nonce_slot = erc7201_slot("evm-atlas.research.init_nonce_inverted");
    let namespaced = erc7201_slot("evm-atlas.research.owner_inverted");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    asm.label("initialize");
    asm.emit_chainid_and_nonce_sload(nonce_slot);
    asm.emit_ecrecover_guard_inverted("revert");
    asm.emit_nonce_sstore(nonce_slot);
    asm.push_u8(0x01);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "FrontrunnableEoaInitialize"));
}

#[test]
fn execute_ecrecover_with_different_slot_nonce_store_is_flagged() {
    let read_slot = erc7201_slot("evm-atlas.research.nonce_read");
    let write_slot = erc7201_slot("evm-atlas.research.nonce_write");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.op(0x46); // CHAINID
    asm.op(0x50);
    asm.push_word(read_slot);
    asm.op(0x54);
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(write_slot);
    asm.op(0x55);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("nonce"));
}

#[test]
fn execute_ecrecover_with_transient_nonce_is_flagged() {
    let nonce_slot = erc7201_slot("evm-atlas.research.transient_nonce");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.op(0x46); // CHAINID
    asm.op(0x50);
    asm.push_word(nonce_slot);
    asm.op(0x5c); // TLOAD nonce
    asm.op(0x50);
    asm.emit_ecrecover_guard("revert");
    asm.push_u8(0x01);
    asm.push_word(nonce_slot);
    asm.op(0x5d); // TSTORE nonce
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingSelfCallOrSigAuth")
        .expect("missing auth finding");
    assert!(finding.detail.contains("nonce"));
}

#[test]
fn execute_ecrecover_inverted_polarity_is_flagged() {
    let nonce_slot = erc7201_slot("evm-atlas.research.nonce_exec_inverted");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_chainid_and_nonce_sload(nonce_slot);
    asm.emit_ecrecover_guard_inverted("revert");
    asm.emit_nonce_sstore(nonce_slot);
    asm.emit_call_to_constant(sample_target());
    asm.op(0x00);
    asm.emit_revert_block("revert");
    let report = analyze_security(&asm.finish());
    assert!(has_detector(&report, "MissingSelfCallOrSigAuth"));
}

#[test]
fn is_valid_signature_staticcall_to_immutable_helper_is_clean() {
    let helper = [0x77; 20];
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_IS_VALID_SIGNATURE, "isValidSignature")]);
    asm.label("isValidSignature");
    asm.emit_staticcall_to_constant(helper);
    asm.op(0x00);
    let report = analyze_security(&asm.finish());
    assert!(report.classification.erc1271_signature);
    assert!(
        report.findings.is_empty(),
        "STATICCALL in isValidSignature must not be flagged: {:?}",
        report.findings
    );
}

#[test]
fn designation_rejects_ef0101_and_ef0001_eofv1() {
    let mut ef0101 = vec![0xef, 0x01, 0x01];
    ef0101.extend_from_slice(&[0x11; 20]);
    assert_eq!(parse_designation(&ef0101).kind, DesignationKind::None);
    let mut ef0001 = vec![0xef, 0x00, 0x01];
    ef0001.extend_from_slice(&[0x11; 20]);
    assert_eq!(parse_designation(&ef0001).kind, DesignationKind::None);
    let mut active = vec![0xef, 0x01, 0x00];
    active.extend_from_slice(&[0x22; 20]);
    let report = parse_designation(&active);
    assert_eq!(report.kind, DesignationKind::Active);
    assert_eq!(report.byte_len, 23);
}

#[test]
fn unreachable_data_section_with_vulnerable_bytes_does_not_flag() {
    let namespaced = erc7201_slot("evm-atlas.research.unreachable_data");
    let mut asm = Asm::new();
    asm.dispatcher(&[(SEL_EXECUTE, "execute")]);
    asm.label("execute");
    asm.emit_self_call_guard("revert");
    asm.push_u8(0x2a);
    asm.push_word(namespaced);
    asm.op(0x55);
    asm.op(0x00); // STOP: all following bytes are unreachable data
    asm.emit_revert_block("revert");
    let mut raw = asm.finish();

    let mut fake = Asm::new();
    fake.dispatcher(&[(SEL_INITIALIZE_ADDRESS, "initialize")]);
    fake.label("initialize");
    fake.push_u8(0x01);
    fake.push_u8(0x00);
    fake.op(0x55);
    fake.op(0x00);
    raw.extend_from_slice(&fake.finish());

    let report = analyze_security(&raw);
    assert!(report.classification.smart_eoa_delegate);
    assert!(report.classification.batch_executor);
    assert!(!report.classification.has_initialize);
    assert!(
        report.findings.is_empty(),
        "unreachable data section bytes must not trigger findings: {:?}",
        report.findings
    );
}

#[test]
fn cbor_metadata_with_fake_vulnerable_bytes_does_not_flag() {
    let mut raw = erc7201_self_call_smart_eoa();
    let fake = {
        let mut bytes = vec![0x63];
        bytes.extend_from_slice(&SEL_INITIALIZE_ADDRESS);
        bytes.extend_from_slice(&[
            0x14, 0x61, 0x00, 0x20, 0x57, 0x60, 0x01, 0x60, 0x00, 0x55, 0x00,
        ]);
        bytes
    };
    let mut payload = [0u8; 34];
    payload[..fake.len()].copy_from_slice(&fake);

    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]); // byte string(34)
    cbor.extend_from_slice(&payload);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = u16::try_from(cbor.len()).expect("metadata fits u16");
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&len.to_be_bytes());

    let (analysis, _, _) = evm_re::analyze_bytecode(&raw);
    assert!(analysis.metadata.is_some(), "metadata should be stripped");
    let report = analyze_security(&raw);
    assert!(
        report.findings.is_empty(),
        "CBOR metadata bytes must not trigger findings: {:?}",
        report.findings
    );
}
