//! Stage-3 research prototype: ERC-7201 namespace preimage resolver, semantic storage
//! variable-name inference, deterministic JSON storage-layout schema, and Solidity declarations.
//!
//! This file is intentionally self-contained (only the public `evm_re` API is reused) so it can
//! land independently of Wave-1 edits under `crates/evm-re/src/`.

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::opcode::decode_opcode;
use evm_re::proxy::detect_proxy;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// 1. EIP-7201 formula + canonical namespace dictionary
// ---------------------------------------------------------------------------

pub fn keccak256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

/// Subtract one as a wrapping 256-bit big-endian integer (including full borrow).
fn decrement_word256(mut word: [u8; 32]) -> [u8; 32] {
    for byte in word.iter_mut().rev() {
        if *byte == 0 {
            *byte = 0xff;
        } else {
            *byte -= 1;
            break;
        }
    }
    word
}

/// Apply the ERC-7201 outer hash and low-byte mask to an already-hashed inner digest.
fn erc7201_slot_from_inner(inner: [u8; 32]) -> [u8; 32] {
    let mut outer = keccak256_bytes(&decrement_word256(inner));
    // `& ~bytes32(uint256(0xff))`: clear the lowest 8 bits.
    outer[31] = 0;
    outer
}

/// Exact EIP-7201 formula:
/// `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`.
pub fn erc7201_slot(namespace_id: &str) -> [u8; 32] {
    erc7201_slot_from_inner(keccak256_bytes(namespace_id.as_bytes()))
}

pub fn word_to_hex(word: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(word))
}

pub fn erc7201_slot_hex(namespace_id: &str) -> String {
    word_to_hex(&erc7201_slot(namespace_id))
}

fn parse_const_word(hex_str: &str) -> [u8; 32] {
    let cleaned = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(cleaned).expect("static 32-byte hex constant");
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn word_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn word_to_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(tail))
}

#[derive(Debug, Clone, Copy)]
struct FieldDef {
    offset: u64,
    name: &'static str,
    ty: &'static str,
}

struct NamespaceDef {
    id: &'static str,
    fields: &'static [FieldDef],
}

const ERC20_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_balances",
        ty: "mapping(address => uint256)",
    },
    FieldDef {
        offset: 1,
        name: "_allowances",
        ty: "mapping(address => mapping(address => uint256))",
    },
    FieldDef {
        offset: 2,
        name: "_totalSupply",
        ty: "uint256",
    },
    FieldDef {
        offset: 3,
        name: "_name",
        ty: "string",
    },
    FieldDef {
        offset: 4,
        name: "_symbol",
        ty: "string",
    },
];

const ERC721_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_owners",
        ty: "mapping(uint256 => address)",
    },
    FieldDef {
        offset: 1,
        name: "_balances",
        ty: "mapping(address => uint256)",
    },
    FieldDef {
        offset: 2,
        name: "_tokenApprovals",
        ty: "mapping(uint256 => address)",
    },
    FieldDef {
        offset: 3,
        name: "_operatorApprovals",
        ty: "mapping(address => mapping(address => bool))",
    },
    FieldDef {
        offset: 4,
        name: "_name",
        ty: "string",
    },
    FieldDef {
        offset: 5,
        name: "_symbol",
        ty: "string",
    },
];

const ERC1155_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_balances",
        ty: "mapping(uint256 => mapping(address => uint256))",
    },
    FieldDef {
        offset: 1,
        name: "_operatorApprovals",
        ty: "mapping(address => mapping(address => bool))",
    },
];

const ERC4626_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_asset",
        ty: "address",
    },
    FieldDef {
        offset: 1,
        name: "_totalAssets",
        ty: "uint256",
    },
];

const OWNABLE_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_owner",
    ty: "address",
}];

const OWNABLE2STEP_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_pendingOwner",
    ty: "address",
}];

const ACCESS_CONTROL_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_roles",
    ty: "mapping(bytes32 => RoleData)",
}];

const PAUSABLE_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_paused",
    ty: "bool",
}];

const REENTRANCY_GUARD_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_reentrancyStatus",
    ty: "uint256",
}];

const INITIALIZABLE_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_initialized",
    ty: "uint64",
}];

const EIP712_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_hashedName",
        ty: "bytes32",
    },
    FieldDef {
        offset: 1,
        name: "_hashedVersion",
        ty: "bytes32",
    },
    FieldDef {
        offset: 2,
        name: "_name",
        ty: "string",
    },
    FieldDef {
        offset: 3,
        name: "_version",
        ty: "string",
    },
];

const ERC20_PERMIT_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_nonces",
    ty: "mapping(address => uint256)",
}];

const VOTES_FIELDS: &[FieldDef] = &[
    FieldDef {
        offset: 0,
        name: "_delegatee",
        ty: "mapping(address => address)",
    },
    FieldDef {
        offset: 1,
        name: "_delegateCheckpoints",
        ty: "mapping(address => Checkpoints.Trace208)",
    },
    FieldDef {
        offset: 2,
        name: "_totalCheckpoints",
        ty: "Checkpoints.Trace208",
    },
];

const NONCES_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_nonces",
    ty: "mapping(address => uint256)",
}];

const ERC721_URI_STORAGE_FIELDS: &[FieldDef] = &[FieldDef {
    offset: 0,
    name: "_tokenURIs",
    ty: "mapping(uint256 => string)",
}];

const NAMESPACE_DEFS: &[NamespaceDef] = &[
    NamespaceDef {
        id: "openzeppelin.storage.ERC20",
        fields: ERC20_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC721",
        fields: ERC721_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC1155",
        fields: ERC1155_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC4626",
        fields: ERC4626_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.Ownable",
        fields: OWNABLE_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.Ownable2Step",
        fields: OWNABLE2STEP_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.AccessControl",
        fields: ACCESS_CONTROL_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.Pausable",
        fields: PAUSABLE_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ReentrancyGuard",
        fields: REENTRANCY_GUARD_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.Initializable",
        fields: INITIALIZABLE_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.EIP712",
        fields: EIP712_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC20Permit",
        fields: ERC20_PERMIT_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.Votes",
        fields: VOTES_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.TimelockController",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.Governor",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.Nonces",
        fields: NONCES_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC721Enumerable",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC721URIStorage",
        fields: ERC721_URI_STORAGE_FIELDS,
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC1155Supply",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC165",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC2981",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.ERC2771Context",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.AccessManaged",
        fields: &[],
    },
    NamespaceDef {
        id: "openzeppelin.storage.UUPSUpgradeable",
        fields: &[],
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceFieldInfo {
    pub offset: u64,
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceRegistryEntry {
    pub id: String,
    pub base_slot: String,
    pub fields: Vec<NamespaceFieldInfo>,
}

/// Canonical OpenZeppelin v5 / DeFi ERC-7201 namespace dictionary with computed base slots.
pub fn namespace_registry() -> Vec<NamespaceRegistryEntry> {
    NAMESPACE_DEFS
        .iter()
        .map(|def| NamespaceRegistryEntry {
            id: def.id.to_string(),
            base_slot: erc7201_slot_hex(def.id),
            fields: def
                .fields
                .iter()
                .map(|f| NamespaceFieldInfo {
                    offset: f.offset,
                    name: f.name.to_string(),
                    ty: f.ty.to_string(),
                })
                .collect(),
        })
        .collect()
}

struct ResolvedNamespace {
    id: &'static str,
    base: [u8; 32],
    fields: &'static [FieldDef],
}

struct ExactSlotInfo {
    name: &'static str,
    ty: &'static str,
    confidence: f64,
    evidence: &'static str,
}

struct StorageDictionary {
    namespaces: Vec<ResolvedNamespace>,
    exact_slots: BTreeMap<[u8; 32], ExactSlotInfo>,
    known_bases: BTreeSet<[u8; 32]>,
}

enum DictionaryMatch {
    None,
    Exact(&'static str, &'static str, f64, &'static str),
    Namespace { ns_index: usize, offset: u64 },
}

impl StorageDictionary {
    fn build() -> Self {
        let namespaces: Vec<ResolvedNamespace> = NAMESPACE_DEFS
            .iter()
            .map(|def| ResolvedNamespace {
                id: def.id,
                base: erc7201_slot(def.id),
                fields: def.fields,
            })
            .collect();

        let mut exact_slots = BTreeMap::new();
        let exact_defs: &[(&str, &str, &str, f64, &str)] = &[
            (
                "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
                "eip1967.proxy.implementation",
                "address",
                0.99,
                "eip1967_slot_constant",
            ),
            (
                "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
                "eip1967.proxy.admin",
                "address",
                0.99,
                "eip1967_slot_constant",
            ),
            (
                "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
                "eip1967.proxy.beacon",
                "address",
                0.99,
                "eip1967_slot_constant",
            ),
            (
                "0x4910fdfa16fed3260ed0e7147f7cc6da11a60208b5b9406d12a635614ffd9143",
                "eip1967.proxy.rollback",
                "address",
                0.97,
                "eip1967_slot_constant",
            ),
            (
                "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
                "eip1822.proxiable",
                "bytes32",
                0.96,
                "eip1822_slot_constant",
            ),
            (
                "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
                "org.zeppelinos.proxy.implementation",
                "address",
                0.95,
                "zeppelinos_legacy_slot_constant",
            ),
            (
                "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
                "org.zeppelinos.proxy.admin",
                "address",
                0.95,
                "zeppelinos_legacy_slot_constant",
            ),
        ];
        for (hex_str, name, ty, confidence, evidence) in exact_defs {
            exact_slots.insert(
                parse_const_word(hex_str),
                ExactSlotInfo {
                    name,
                    ty,
                    confidence: *confidence,
                    evidence,
                },
            );
        }
        let known_bases = namespaces.iter().map(|ns| ns.base).collect();
        Self {
            namespaces,
            exact_slots,
            known_bases,
        }
    }

    fn lookup(&self, slot: &[u8; 32]) -> DictionaryMatch {
        if let Some(info) = self.exact_slots.get(slot) {
            return DictionaryMatch::Exact(info.name, info.ty, info.confidence, info.evidence);
        }
        for (idx, ns) in self.namespaces.iter().enumerate() {
            if slot == &ns.base {
                return DictionaryMatch::Namespace {
                    ns_index: idx,
                    offset: 0,
                };
            }
            if slot >= &ns.base {
                let delta = word_sub(slot, &ns.base);
                if let Some(offset) = word_to_u64(&delta)
                    && offset <= 64
                {
                    return DictionaryMatch::Namespace {
                        ns_index: idx,
                        offset,
                    };
                }
            }
        }
        DictionaryMatch::None
    }

    fn field(&self, ns_index: usize, offset: u64) -> Option<&'static FieldDef> {
        self.namespaces[ns_index]
            .fields
            .iter()
            .find(|f| f.offset == offset)
    }

    fn namespace_id(&self, ns_index: usize) -> &'static str {
        self.namespaces[ns_index].id
    }
}

// ---------------------------------------------------------------------------
// 2. Symbolic storage-access lifter (Solidity + Vyper mapping layouts)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MappingConvention {
    SolidityKeySlot,
    VyperSlotKey,
}

impl MappingConvention {
    fn as_str(self) -> &'static str {
        match self {
            MappingConvention::SolidityKeySlot => "solidity:keccak256(key,slot)",
            MappingConvention::VyperSlotKey => "vyper:keccak256(slot,key)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MappingSlot {
    base: [u8; 32],
    depth: u8,
    convention: MappingConvention,
    field_offset: [u8; 32],
}

impl MappingSlot {
    fn base_only(base: [u8; 32]) -> Self {
        Self {
            base,
            depth: 1,
            convention: MappingConvention::SolidityKeySlot,
            field_offset: [0u8; 32],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlotKey {
    Static([u8; 32]),
    Mapping(MappingSlot),
}

impl SlotKey {
    fn base_word(&self) -> [u8; 32] {
        match self {
            SlotKey::Static(word) => *word,
            SlotKey::Mapping(mapping) => mapping.base,
        }
    }

    fn mapping(&self) -> Option<&MappingSlot> {
        match self {
            SlotKey::Static(_) => None,
            SlotKey::Mapping(mapping) => Some(mapping),
        }
    }

    fn sort_key(&self) -> ([u8; 32], u8, u8, [u8; 32]) {
        match self {
            SlotKey::Static(word) => (*word, 0, 0, [0u8; 32]),
            SlotKey::Mapping(mapping) => (
                mapping.base,
                mapping.depth,
                match mapping.convention {
                    MappingConvention::SolidityKeySlot => 1,
                    MappingConvention::VyperSlotKey => 2,
                },
                mapping.field_offset,
            ),
        }
    }
}

#[derive(Clone, Debug)]
enum Val {
    Const([u8; 32]),
    Mapping(MappingSlot),
    Loaded(SlotKey),
    Unknown,
}

impl Val {
    fn as_const(&self) -> Option<&[u8; 32]> {
        match self {
            Val::Const(word) => Some(word),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RawAccess {
    readers: BTreeSet<String>,
    writers: BTreeSet<String>,
    read_count: usize,
    write_count: usize,
    write_consts: BTreeSet<[u8; 32]>,
    evidence: BTreeSet<String>,
}

impl RawAccess {
    fn add_selectors(target: &mut BTreeSet<String>, selectors: &BTreeSet<String>) {
        if selectors.is_empty() {
            target.insert("entry".to_string());
        } else {
            target.extend(selectors.iter().cloned());
        }
    }
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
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

fn word_and(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_not(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn word_shl(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u8;
    let mut out = [0u8; 32];
    for (i, dest) in out.iter_mut().enumerate() {
        let src_idx = i + byte_shift;
        let mut byte = if src_idx < 32 { value[src_idx] } else { 0 };
        byte <<= bit_shift;
        if bit_shift > 0 && src_idx + 1 < 32 {
            byte |= value[src_idx + 1] >> (8 - bit_shift);
        }
        *dest = byte;
    }
    out
}

fn word_shr(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u8;
    let mut out = [0u8; 32];
    for (i, dest) in out.iter_mut().enumerate() {
        let mut byte = if i >= byte_shift {
            value[i - byte_shift]
        } else {
            0
        };
        byte >>= bit_shift;
        if bit_shift > 0 && i > byte_shift {
            byte |= value[i - byte_shift - 1] << (8 - bit_shift);
        }
        *dest = byte;
    }
    out
}

fn val_into_slot(val: &Val) -> Option<SlotKey> {
    match val {
        Val::Const(word) => Some(SlotKey::Static(*word)),
        Val::Mapping(mapping) => Some(SlotKey::Mapping(mapping.clone())),
        Val::Loaded(slot) => Some(slot.clone()),
        Val::Unknown => None,
    }
}

fn pop_safe(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn record_evidence(accesses: &mut BTreeMap<SlotKey, RawAccess>, key: &SlotKey, text: String) {
    if let Some(entry) = accesses.get_mut(key) {
        entry.evidence.insert(text);
    }
}

fn record_read(
    accesses: &mut BTreeMap<SlotKey, RawAccess>,
    key: SlotKey,
    selectors: &BTreeSet<String>,
    block_pc: usize,
) {
    let entry = accesses.entry(key).or_default();
    RawAccess::add_selectors(&mut entry.readers, selectors);
    entry.read_count += 1;
    entry.evidence.insert(format!("sload_block:0x{block_pc:x}"));
}

fn record_write(
    accesses: &mut BTreeMap<SlotKey, RawAccess>,
    key: SlotKey,
    value: &Val,
    selectors: &BTreeSet<String>,
    block_pc: usize,
) {
    let entry = accesses.entry(key).or_default();
    RawAccess::add_selectors(&mut entry.writers, selectors);
    entry.write_count += 1;
    entry
        .evidence
        .insert(format!("sstore_block:0x{block_pc:x}"));
    if let Val::Const(word) = value {
        entry.write_consts.insert(*word);
    }
}

fn derive_mapping_from_memory(
    first_word: &Val,
    second_word: &Val,
    dict: &StorageDictionary,
) -> Option<MappingSlot> {
    // Nested Solidity mapping: keccak256(key2 || keccak256(key1 || base)).
    if let Val::Mapping(inner) = second_word {
        let mut nested = inner.clone();
        nested.depth = nested.depth.saturating_add(1);
        return Some(nested);
    }
    // Nested Vyper mapping: keccak256(keccak256(slot || key1) || key2).
    if let Val::Mapping(inner) = first_word {
        let mut nested = inner.clone();
        nested.depth = nested.depth.saturating_add(1);
        return Some(nested);
    }
    // Solidity 1D mapping: keccak256(key || base_slot).
    if let Val::Const(base) = second_word {
        if let Val::Const(first_const) = first_word
            && dict.known_bases.contains(first_const)
            && !dict.known_bases.contains(base)
        {
            return Some(MappingSlot {
                base: *first_const,
                depth: 1,
                convention: MappingConvention::VyperSlotKey,
                field_offset: [0u8; 32],
            });
        }
        return Some(MappingSlot::base_only(*base));
    }
    // Vyper 1D mapping: keccak256(base_slot || key).
    if let Val::Const(base) = first_word {
        return Some(MappingSlot {
            base: *base,
            depth: 1,
            convention: MappingConvention::VyperSlotKey,
            field_offset: [0u8; 32],
        });
    }
    None
}

fn lift_block(
    insns: &[Instruction],
    blk: &evm_re::cfg::BasicBlock,
    selectors: &BTreeSet<String>,
    dict: &StorageDictionary,
    accesses: &mut BTreeMap<SlotKey, RawAccess>,
) {
    let mut stack: Vec<Val> = Vec::with_capacity(32);
    let mut mem: BTreeMap<u64, Val> = BTreeMap::new();

    for insn in &insns[blk.insn_start..blk.insn_end] {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(Val::Const([0u8; 32])),
            0x60..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                stack.push(Val::Const(word));
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let len = stack.len();
                let val = if len > depth {
                    stack[len - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = pop_safe(&mut stack);
            }
            0x52 => {
                // MSTORE(offset, value)
                let offset = pop_safe(&mut stack);
                let value = pop_safe(&mut stack);
                if let Some(off) = offset.as_const().and_then(word_to_u64) {
                    mem.insert(off, value);
                }
            }
            0x51 => {
                // MLOAD(offset)
                let offset = pop_safe(&mut stack);
                let value = offset
                    .as_const()
                    .and_then(word_to_u64)
                    .and_then(|off| mem.get(&off).cloned())
                    .unwrap_or(Val::Unknown);
                stack.push(value);
            }
            0x20 => {
                // KECCAK256(offset, size)
                let offset = pop_safe(&mut stack);
                let size = pop_safe(&mut stack);
                let off_fits = offset.as_const().and_then(word_to_u64);
                let size_fits = size.as_const().and_then(word_to_u64);
                let mapping = if off_fits == Some(0) && size_fits == Some(0x40) {
                    let first = mem.get(&0).cloned().unwrap_or(Val::Unknown);
                    let second = mem.get(&0x20).cloned().unwrap_or(Val::Unknown);
                    derive_mapping_from_memory(&first, &second, dict)
                } else {
                    None
                };
                match mapping {
                    Some(mapping) => stack.push(Val::Mapping(mapping)),
                    None => stack.push(Val::Unknown),
                }
            }
            0x54 => {
                // SLOAD(slot)
                let slot_val = pop_safe(&mut stack);
                if let Some(slot) = val_into_slot(&slot_val) {
                    record_read(accesses, slot.clone(), selectors, blk.start_pc);
                    stack.push(Val::Loaded(slot));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x55 => {
                // SSTORE(slot, value)
                let slot_val = pop_safe(&mut stack);
                let value = pop_safe(&mut stack);
                if let Some(slot) = val_into_slot(&slot_val) {
                    record_write(accesses, slot, &value, selectors, blk.start_pc);
                }
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17
            | 0x18 | 0x1b | 0x1c => {
                let a = pop_safe(&mut stack);
                let b = pop_safe(&mut stack);
                let folded = fold_binary(byte, &a, &b);
                // Bitmask / bit-offset provenance on loaded scalar slots.
                match (&a, &b) {
                    (Val::Const(mask), Val::Loaded(slot))
                    | (Val::Loaded(slot), Val::Const(mask))
                        if byte == 0x16 =>
                    {
                        record_evidence(accesses, slot, format!("bitmask:{}", word_to_hex(mask)));
                    }
                    (Val::Const(shift), Val::Loaded(slot)) if byte == 0x1b || byte == 0x1c => {
                        if let Some(n) = word_to_u64(shift) {
                            record_evidence(accesses, slot, format!("bit_shift:{n}"));
                        }
                    }
                    (Val::Loaded(slot), Val::Const(shift)) if byte == 0x1b || byte == 0x1c => {
                        if let Some(n) = word_to_u64(shift) {
                            record_evidence(accesses, slot, format!("bit_shift:{n}"));
                        }
                    }
                    (Val::Loaded(slot), _) | (_, Val::Loaded(slot)) if byte == 0x14 => {
                        record_evidence(accesses, slot, "compared_equality".to_string());
                    }
                    _ => {}
                }
                match folded {
                    Some(val) => stack.push(val),
                    None => stack.push(Val::Unknown),
                }
            }
            0x15 | 0x19 => {
                let a = pop_safe(&mut stack);
                if let Val::Loaded(slot) = &a {
                    let tag = if byte == 0x15 {
                        "bool_test:iszero"
                    } else {
                        "bitwise_not"
                    };
                    record_evidence(accesses, slot, tag.to_string());
                    stack.push(if byte == 0x15 {
                        Val::Unknown
                    } else {
                        Val::Loaded(slot.clone())
                    });
                } else if byte == 0x19
                    && let Some(word) = a.as_const()
                {
                    stack.push(Val::Const(word_not(word)));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            _ => {
                let info = decode_opcode(byte);
                for _ in 0..info.inputs {
                    let _ = pop_safe(&mut stack);
                }
                for _ in 0..info.outputs {
                    stack.push(Val::Unknown);
                }
            }
        }
    }
}

fn fold_binary(op: u8, a: &Val, b: &Val) -> Option<Val> {
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        let result = match op {
            0x01 => word_add(x, y),
            0x02 => {
                if let (Some(xv), Some(yv)) = (word_to_u64(x), word_to_u64(y)) {
                    // Small products (e.g. array-length offsets) are folded exactly.
                    word_from_u64(xv.wrapping_mul(yv))
                } else {
                    return None;
                }
            }
            0x03 => word_sub(x, y),
            0x04 => {
                let (xv, yv) = (word_to_u64(x)?, word_to_u64(y)?);
                word_from_u64(xv.checked_div(yv).unwrap_or(0))
            }
            0x06 => {
                let (xv, yv) = (word_to_u64(x)?, word_to_u64(y)?);
                word_from_u64(xv.checked_rem(yv).unwrap_or(0))
            }
            0x16 => word_and(x, y),
            0x17 => word_or(x, y),
            0x18 => word_xor(x, y),
            0x1b => {
                let shift = word_to_u64(x)?;
                word_shl(y, shift)
            }
            0x1c => {
                let shift = word_to_u64(x)?;
                word_shr(y, shift)
            }
            _ => return None,
        };
        return Some(Val::Const(result));
    }
    // Mapping struct field offset: `mapping_slot + constant`.
    if op == 0x01 {
        let (mapping, constant) = match (a, b) {
            (Val::Mapping(mapping), Val::Const(constant))
            | (Val::Const(constant), Val::Mapping(mapping)) => (mapping, constant),
            _ => return None,
        };
        let mut out = mapping.clone();
        out.field_offset = word_add(&out.field_offset, constant);
        return Some(Val::Mapping(out));
    }
    // Preserve Loaded marker across bitwise operations for provenance collection.
    if matches!(op, 0x16 | 0x17 | 0x18 | 0x1b | 0x1c) {
        if let Val::Loaded(slot) = a {
            return Some(Val::Loaded(slot.clone()));
        }
        if let Val::Loaded(slot) = b {
            return Some(Val::Loaded(slot.clone()));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 3. Selector context, inference, dedup, schema & Solidity emitter
// ---------------------------------------------------------------------------

const KNOWN_SIGNATURES: &[&str] = &[
    "balanceOf(address)",
    "totalSupply()",
    "allowance(address,address)",
    "approve(address,uint256)",
    "transfer(address,uint256)",
    "transferFrom(address,address,uint256)",
    "owner()",
    "transferOwnership(address)",
    "renounceOwnership()",
    "paused()",
    "pause()",
    "unpause()",
    "nonces(address)",
    "ownerOf(uint256)",
    "tokenURI(uint256)",
    "getApproved(uint256)",
    "isApprovedForAll(address,address)",
    "setApprovalForAll(address,bool)",
    "name()",
    "symbol()",
    "decimals()",
    "implementation()",
    "admin()",
    "proxiableUUID()",
    "upgradeTo(address)",
    "upgradeToAndCall(address,bytes)",
    "changeAdmin(address)",
];

fn selector_hex(signature: &str) -> String {
    let hash = keccak256_bytes(signature.as_bytes());
    format!("0x{}", hex::encode(&hash[..4]))
}

fn known_signature_map() -> BTreeMap<String, &'static str> {
    KNOWN_SIGNATURES
        .iter()
        .map(|sig| (selector_hex(sig), *sig))
        .collect()
}

fn has_selector(context: &BTreeSet<String>, signature: &str) -> bool {
    context.contains(&selector_hex(signature))
}

fn bfs_reachable(
    entry: usize,
    adjacency: &BTreeMap<usize, BTreeSet<usize>>,
    max_blocks: usize,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    if adjacency.contains_key(&entry) {
        visited.insert(entry);
        queue.push_back(entry);
    }
    while let Some(pc) = queue.pop_front() {
        if visited.len() >= max_blocks {
            break;
        }
        if let Some(next) = adjacency.get(&pc) {
            for &target in next {
                if adjacency.contains_key(&target) && visited.insert(target) {
                    queue.push_back(target);
                }
            }
        }
    }
    visited
}

struct BlockContext {
    reachable: BTreeSet<usize>,
    block_selectors: BTreeMap<usize, BTreeSet<String>>,
    selector_external_call: BTreeMap<String, bool>,
}

fn build_block_context(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dict: &StorageDictionary,
) -> BlockContext {
    let dispatch = analyze_dispatch_and_events(insns, cfg);
    let mut entries: Vec<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
    entries.push(0);
    let cfa: CfaResult = run_rc_cfa(insns, cfg, &entries);

    let mut adjacency: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (&pc, blk) in &cfg.blocks {
        let mut targets = BTreeSet::new();
        for edge in &blk.edges {
            if cfg.blocks.contains_key(&edge.target_pc) {
                targets.insert(edge.target_pc);
            }
        }
        if let Some(dynamic) = cfa.resolved_dynamic_edges.get(&pc) {
            for &target in dynamic {
                if cfg.blocks.contains_key(&target) {
                    targets.insert(target);
                }
            }
        }
        adjacency.insert(pc, targets);
    }

    let mut reachable = bfs_reachable(0, &adjacency, 4096);
    let mut block_selectors: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut selector_external_call: BTreeMap<String, bool> = BTreeMap::new();

    for func in dispatch.functions.iter().take(256) {
        let reach = bfs_reachable(func.entry_pc, &adjacency, 2048);
        reachable.extend(reach.iter().copied());
        let mut has_external_call = false;
        for &block_pc in &reach {
            block_selectors
                .entry(block_pc)
                .or_default()
                .insert(func.selector.clone());
            if let Some(blk) = cfg.blocks.get(&block_pc) {
                for insn in &insns[blk.insn_start..blk.insn_end] {
                    if matches!(insn.opcode.byte, 0xf1 | 0xf2 | 0xf4 | 0xfa) {
                        has_external_call = true;
                    }
                }
            }
        }
        selector_external_call.insert(func.selector.clone(), has_external_call);
    }

    // Keep the dictionary alive for callers that want a sanity check on known bases.
    let _ = dict;

    BlockContext {
        reachable,
        block_selectors,
        selector_external_call,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageEntry {
    pub slot: String,
    pub offset: u64,
    #[serde(rename = "type")]
    pub storage_type: String,
    pub inferred_name: String,
    pub namespace_id: Option<String>,
    pub confidence: f64,
    pub readers: Vec<String>,
    pub writers: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageLayoutSchema {
    pub schema_version: String,
    pub storage: Vec<StorageEntry>,
    pub matched_namespaces: Vec<String>,
}

impl StorageLayoutSchema {
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("serialize storage layout schema")
    }

    pub fn emit_solidity_storage(&self) -> String {
        let mut out = String::new();
        out.push_str("// Recovered storage layout (evm-atlas schema v1)\n");
        out.push_str("abstract contract RecoveredStorageLayout {\n");
        let mut used_identifiers = BTreeSet::new();
        for entry in &self.storage {
            let mut ident = sanitize_identifier(&entry.inferred_name);
            if !used_identifiers.insert(ident.clone()) {
                let base = ident.clone();
                let mut suffix = 2u64;
                loop {
                    let candidate = format!("{base}_{suffix}");
                    if used_identifiers.insert(candidate.clone()) {
                        ident = candidate;
                        break;
                    }
                    suffix += 1;
                }
            }
            let ns = entry
                .namespace_id
                .as_ref()
                .map(|id| format!(" namespace={id}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "    {} internal {}; // slot {} offset {} confidence {:.2}{}",
                entry.storage_type, ident, entry.slot, entry.offset, entry.confidence, ns
            );
        }
        out.push_str("}\n");
        out
    }
}

fn sanitize_identifier(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 1);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn mapping_type_for_depth(depth: u8) -> String {
    let mut ty = "bytes32".to_string();
    for _ in 0..depth.max(1) {
        ty = format!("mapping(bytes32 => {ty})");
    }
    ty
}

struct Inferred {
    key: SlotKey,
    slot: String,
    offset: u64,
    ty: String,
    name: Option<String>,
    namespace_id: Option<String>,
    confidence: f64,
    readers: Vec<String>,
    writers: Vec<String>,
    evidence: BTreeSet<String>,
}

fn infer_entry(
    key: &SlotKey,
    raw: &RawAccess,
    dict: &StorageDictionary,
    known_sigs: &BTreeMap<String, &'static str>,
    selector_external_call: &BTreeMap<String, bool>,
) -> Inferred {
    let mapping = key.mapping();
    let depth = mapping.map_or(0, |m| m.depth);
    let base_word = key.base_word();
    let mut evidence = raw.evidence.clone();
    let all_context: BTreeSet<String> = raw
        .readers
        .iter()
        .chain(raw.writers.iter())
        .filter(|s| *s != "entry")
        .cloned()
        .collect();
    for selector in &all_context {
        if let Some(sig) = known_sigs.get(selector) {
            evidence.insert(format!("selector:{sig}"));
        }
    }
    if depth > 0 {
        evidence.insert(format!("mapping_depth:{depth}"));
    }
    if let Some(mapping) = mapping {
        evidence.insert(format!("mapping_layout:{}", mapping.convention.as_str()));
        if mapping.field_offset.iter().any(|&b| b != 0) {
            evidence.insert(format!(
                "struct_field_offset:{}",
                word_to_hex(&mapping.field_offset)
            ));
        }
    }

    let mut slot = compact_word_hex(&base_word);
    let mut offset = 0u64;
    let mut ty = if depth > 0 {
        mapping_type_for_depth(depth)
    } else {
        "uint256".to_string()
    };
    let mut name: Option<String> = None;
    let mut namespace_id: Option<String> = None;
    let mut confidence = 0.30;

    match dict.lookup(&base_word) {
        DictionaryMatch::Exact(exact_name, exact_ty, exact_conf, exact_ev) => {
            name = Some(exact_name.to_string());
            ty = exact_ty.to_string();
            confidence = exact_conf;
            evidence.insert(exact_ev.to_string());
        }
        DictionaryMatch::Namespace {
            ns_index,
            offset: field_offset,
        } => {
            let ns_id = dict.namespace_id(ns_index);
            namespace_id = Some(ns_id.to_string());
            offset = field_offset;
            let ns_base = dict.namespaces[ns_index].base;
            slot = compact_word_hex(&word_add(&ns_base, &word_from_u64(field_offset)));
            if let Some(field) = dict.field(ns_index, field_offset) {
                name = Some(field.name.to_string());
                ty = field.ty.to_string();
                if field.name == "_reentrancyStatus" {
                    evidence.insert("namespace_field_alias:_status".to_string());
                }
                confidence = 0.97;
            } else {
                name = Some(format!("field_{field_offset}"));
                confidence = 0.88;
            }
            evidence.insert(format!("erc7201_namespace:{ns_id}"));
            evidence.insert(format!("namespace_field_offset:{field_offset}"));
            // Exact known namespace slot without selector context is still very strong.
            if let Some(mapping) = mapping {
                evidence.insert(format!(
                    "namespace_mapping_base:{}",
                    word_to_hex(&mapping.base)
                ));
            }
        }
        DictionaryMatch::None => {
            // Classic layout semantic inference from selector context + mapping depth.
            if depth == 0 {
                // Ownable
                let owner_read = has_selector(&all_context, "owner()");
                let owner_write = has_selector(&all_context, "transferOwnership(address)")
                    || has_selector(&all_context, "renounceOwnership()");
                if owner_read || owner_write {
                    name = Some("_owner".to_string());
                    ty = "address".to_string();
                    confidence = if owner_read && owner_write {
                        0.94
                    } else {
                        0.86
                    };
                    evidence.insert("rule:ownable_owner".to_string());
                }
                // Pausable
                let paused_read = has_selector(&all_context, "paused()");
                let paused_write = has_selector(&all_context, "pause()")
                    || has_selector(&all_context, "unpause()");
                if paused_read || paused_write {
                    name = Some("_paused".to_string());
                    ty = "bool".to_string();
                    confidence = if paused_read && paused_write {
                        0.94
                    } else {
                        0.85
                    };
                    evidence.insert("rule:pausable_paused".to_string());
                    if raw
                        .evidence
                        .iter()
                        .any(|e| e.starts_with("bitmask:") || e.starts_with("bit_shift:"))
                    {
                        evidence.insert("access_pattern:bitmasked_bool".to_string());
                    }
                }
                // ERC-20 totalSupply
                if name.is_none() && has_selector(&raw.readers, "totalSupply()") {
                    name = Some("_totalSupply".to_string());
                    ty = "uint256".to_string();
                    confidence = 0.92;
                    evidence.insert("rule:erc20_total_supply".to_string());
                }
                // ReentrancyGuard status pattern (read + write of small status sentinels)
                let writes_status_sentinel = raw
                    .write_consts
                    .iter()
                    .any(|word| matches!(word_to_u64(word), Some(2) | Some(3)));
                let external_ctx = all_context
                    .iter()
                    .any(|sel| selector_external_call.get(sel).copied().unwrap_or(false));
                if name.is_none()
                    && raw.read_count > 0
                    && raw.write_count > 0
                    && writes_status_sentinel
                    && (external_ctx || raw.write_consts.len() >= 2)
                {
                    name = Some("_reentrancyStatus".to_string());
                    ty = "uint256".to_string();
                    confidence = if external_ctx { 0.84 } else { 0.76 };
                    evidence.insert("rule:reentrancy_guard_status".to_string());
                    evidence.insert("alias:_status".to_string());
                    if external_ctx {
                        evidence.insert("access_pattern:external_call_context".to_string());
                    }
                }
            } else {
                // Mapping-derived variables.
                let erc721_context = has_selector(&all_context, "ownerOf(uint256)");
                let operator_ctx = has_selector(&all_context, "isApprovedForAll(address,address)")
                    || has_selector(&all_context, "setApprovalForAll(address,bool)");
                let allowance_ctx = has_selector(&all_context, "allowance(address,address)")
                    || has_selector(&all_context, "approve(address,uint256)")
                    || has_selector(&all_context, "transferFrom(address,address,uint256)");
                let balances_ctx = has_selector(&all_context, "balanceOf(address)");
                let nonces_ctx = has_selector(&all_context, "nonces(address)");
                let owners_ctx = has_selector(&all_context, "ownerOf(uint256)");
                let token_approvals_ctx = has_selector(&all_context, "getApproved(uint256)");

                if operator_ctx && depth >= 2 {
                    name = Some("_operatorApprovals".to_string());
                    ty = if depth == 2 {
                        "mapping(address => mapping(address => bool))".to_string()
                    } else {
                        mapping_type_for_depth(depth)
                    };
                    confidence = 0.92;
                    evidence.insert("rule:erc721_operator_approvals".to_string());
                } else if allowance_ctx
                    && (depth >= 2 || has_selector(&all_context, "allowance(address,address)"))
                {
                    name = Some("_allowances".to_string());
                    ty = if depth == 2 {
                        "mapping(address => mapping(address => uint256))".to_string()
                    } else {
                        mapping_type_for_depth(depth)
                    };
                    confidence = if depth == 2 { 0.91 } else { 0.76 };
                    evidence.insert("rule:erc20_allowances".to_string());
                } else if nonces_ctx && depth == 1 {
                    name = Some("_nonces".to_string());
                    ty = "mapping(address => uint256)".to_string();
                    confidence = 0.91;
                    evidence.insert("rule:erc2612_nonces".to_string());
                } else if owners_ctx && depth == 1 {
                    name = Some("_owners".to_string());
                    ty = "mapping(uint256 => address)".to_string();
                    confidence = 0.91;
                    evidence.insert("rule:erc721_owners".to_string());
                } else if token_approvals_ctx && depth == 1 {
                    name = Some("_tokenApprovals".to_string());
                    ty = "mapping(uint256 => address)".to_string();
                    confidence = 0.88;
                    evidence.insert("rule:erc721_token_approvals".to_string());
                } else if balances_ctx && depth == 1 {
                    name = Some("_balances".to_string());
                    ty = "mapping(address => uint256)".to_string();
                    confidence = if erc721_context { 0.87 } else { 0.90 };
                    evidence.insert("rule:balance_mapping".to_string());
                } else {
                    ty = mapping_type_for_depth(depth);
                }
            }
        }
    }

    // Clamp confidence into [0.0, 1.0] and round to millesimal precision for stable JSON.
    let confidence = normalize_confidence(confidence);

    Inferred {
        key: key.clone(),
        slot,
        offset,
        ty,
        name,
        namespace_id,
        confidence,
        readers: raw.readers.iter().cloned().collect(),
        writers: raw.writers.iter().cloned().collect(),
        evidence,
    }
}

fn normalize_confidence(confidence: f64) -> f64 {
    if !confidence.is_finite() {
        return 0.0;
    }
    ((confidence.clamp(0.0, 1.0)) * 1000.0).round() / 1000.0
}

fn compact_word_hex(word: &[u8; 32]) -> String {
    match word_to_u64(word) {
        Some(v) => format!("0x{v:x}"),
        None => word_to_hex(word),
    }
}

fn dedupe_names_and_finalize(mut inferred_entries: Vec<Inferred>) -> StorageLayoutSchema {
    // Deterministic ordering: numeric slot bytes, mapping depth/convention, offset.
    inferred_entries.sort_by_key(|e| {
        let (word, depth, conv, field) = e.key.sort_key();
        (word, depth, conv, field, e.offset)
    });

    // Generic fallbacks get slot_0, slot_1, ... in sorted order.
    let mut fallback_index = 0usize;
    for entry in &mut inferred_entries {
        if entry.name.is_none() {
            entry.name = Some(format!("slot_{fallback_index}"));
            fallback_index += 1;
            entry.evidence.insert("rule:generic_fallback".to_string());
            entry.confidence = if entry.confidence.is_finite() {
                ((entry.confidence.clamp(0.0, 0.35)) * 1000.0).round() / 1000.0
            } else {
                0.0
            };
        }
    }

    // Deduplicate all identifiers globally (collision-free Solidity declarations).
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut storage = Vec::with_capacity(inferred_entries.len());
    let mut matched_namespaces = BTreeSet::new();
    for entry in inferred_entries {
        let mut name = entry
            .name
            .clone()
            .unwrap_or_else(|| format!("slot_{fallback_index}"));
        if used_names.contains(&name) {
            let base = name.clone();
            let mut suffix = 2u64;
            loop {
                let candidate = format!("{base}_{suffix}");
                if !used_names.contains(&candidate) {
                    used_names.insert(candidate.clone());
                    name = candidate;
                    break;
                }
                suffix += 1;
            }
        } else {
            used_names.insert(name.clone());
        }
        if let Some(ns) = &entry.namespace_id {
            matched_namespaces.insert(ns.clone());
        }
        storage.push(StorageEntry {
            slot: entry.slot,
            offset: entry.offset,
            storage_type: entry.ty,
            inferred_name: name,
            namespace_id: entry.namespace_id,
            confidence: entry.confidence,
            readers: entry.readers,
            writers: entry.writers,
            evidence: entry.evidence.into_iter().collect(),
        });
    }

    StorageLayoutSchema {
        schema_version: "evm-atlas.storage-layout.v1".to_string(),
        storage,
        matched_namespaces: matched_namespaces.into_iter().collect(),
    }
}

pub fn analyze_storage_slots(raw_bytecode: &[u8]) -> StorageLayoutSchema {
    if raw_bytecode.is_empty() {
        return StorageLayoutSchema {
            schema_version: "evm-atlas.storage-layout.v1".to_string(),
            storage: Vec::new(),
            matched_namespaces: Vec::new(),
        };
    }

    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    if insns.is_empty() {
        return StorageLayoutSchema {
            schema_version: "evm-atlas.storage-layout.v1".to_string(),
            storage: Vec::new(),
            matched_namespaces: Vec::new(),
        };
    }

    let cfg = ControlFlowGraph::build(&insns);
    let dict = StorageDictionary::build();
    let context = build_block_context(&insns, &cfg, &dict);
    let known_sigs = known_signature_map();

    // Reuse proxy detection as a cross-check hint; exact slot dictionary remains authoritative.
    let proxy = detect_proxy(raw_bytecode, &insns);
    let mut accesses: BTreeMap<SlotKey, RawAccess> = BTreeMap::new();
    for (&pc, blk) in &cfg.blocks {
        if !context.reachable.contains(&pc) {
            continue;
        }
        let empty = BTreeSet::new();
        let selectors = context.block_selectors.get(&pc).unwrap_or(&empty);
        lift_block(&insns, blk, selectors, &dict, &mut accesses);
    }

    let mut inferred = Vec::with_capacity(accesses.len());
    for (key, raw) in &accesses {
        let mut entry = infer_entry(
            key,
            raw,
            &dict,
            &known_sigs,
            &context.selector_external_call,
        );
        if !proxy.slots_to_probe.is_empty()
            && entry.evidence.iter().any(|e| e.contains("slot_constant"))
        {
            entry
                .evidence
                .insert("proxy_detector_corroborated".to_string());
        }
        inferred.push(entry);
    }

    dedupe_names_and_finalize(inferred)
}

// ---------------------------------------------------------------------------
// 4. Test-only miniature assembler + bytecode builders
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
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

    fn push_u64(&mut self, v: u64) {
        if v == 0 {
            self.op(0x5f); // PUSH0
            return;
        }
        let bytes = v.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let significant = &bytes[first..];
        self.op(0x5f + significant.len() as u8);
        self.code.extend_from_slice(significant);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        let first = word.iter().position(|&b| b != 0);
        match first {
            None => self.op(0x5f),
            Some(idx) => {
                let significant = &word[idx..];
                self.op(0x5f + significant.len() as u8);
                self.code.extend_from_slice(significant);
            }
        }
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push_label2(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(pc <= u16::MAX as usize, "test bytecode label fits PUSH2");
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b); // JUMPDEST
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self.labels.get(&label).expect("resolved test label");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn sel(signature: &str) -> [u8; 4] {
    let hash = keccak256_bytes(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn emit_dispatcher(asm: &mut Asm, funcs: &[(&str, [u8; 4])]) {
    // Selector extraction: CALLDATALOAD(0) >> 224
    asm.op(0x5f);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for (label, selector) in funcs {
        asm.op(0x80); // DUP1
        asm.push4(*selector);
        asm.op(0x14); // EQ
        asm.push_label2(label);
        asm.op(0x57); // JUMPI
    }
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd); // REVERT
}

fn emit_mapping_key(asm: &mut Asm, level: u8) {
    if level == 0 {
        asm.op(0x33); // CALLER
    } else {
        asm.push_u64(4);
        asm.op(0x35); // CALLDATALOAD(4)
    }
}

fn emit_mapping_access(
    asm: &mut Asm,
    base: [u8; 32],
    depth: u8,
    convention: MappingConvention,
    write_value: Option<u64>,
) {
    match convention {
        MappingConvention::SolidityKeySlot => {
            emit_mapping_key(asm, 0);
            asm.push_u64(0);
            asm.op(0x52); // mstore(0, key)
            asm.push_word(base);
            asm.push_u64(0x20);
            asm.op(0x52); // mstore(0x20, base)
            asm.push_u64(0x40);
            asm.push_u64(0);
            asm.op(0x20); // keccak256(0, 0x40)
            let mut current_depth = 1u8;
            while current_depth < depth {
                asm.push_u64(0x20);
                asm.op(0x52); // mstore(0x20, inner_hash)
                emit_mapping_key(asm, current_depth);
                asm.push_u64(0);
                asm.op(0x52); // mstore(0, key)
                asm.push_u64(0x40);
                asm.push_u64(0);
                asm.op(0x20);
                current_depth += 1;
            }
        }
        MappingConvention::VyperSlotKey => {
            asm.push_word(base);
            asm.push_u64(0);
            asm.op(0x52); // mstore(0, base)
            emit_mapping_key(asm, 0);
            asm.push_u64(0x20);
            asm.op(0x52); // mstore(0x20, key)
            asm.push_u64(0x40);
            asm.push_u64(0);
            asm.op(0x20); // keccak256(0, 0x40)
            let mut current_depth = 1u8;
            while current_depth < depth {
                asm.push_u64(0);
                asm.op(0x52); // mstore(0, inner_hash)
                emit_mapping_key(asm, current_depth);
                asm.push_u64(0x20);
                asm.op(0x52); // mstore(0x20, key)
                asm.push_u64(0x40);
                asm.push_u64(0);
                asm.op(0x20);
                current_depth += 1;
            }
        }
    }
    match write_value {
        Some(value) => {
            asm.push_u64(value);
            asm.op(0x90); // SWAP1 -> stack [value, slot]
            asm.op(0x55); // SSTORE(slot, value)
        }
        None => {
            asm.op(0x54); // SLOAD
            asm.op(0x50); // POP
        }
    }
}

fn emit_sload_word(asm: &mut Asm, word: [u8; 32]) {
    asm.push_word(word);
    asm.op(0x54);
    asm.op(0x50);
}

fn emit_sload_small(asm: &mut Asm, slot: u64) {
    asm.push_u64(slot);
    asm.op(0x54);
    asm.op(0x50);
}

fn emit_sstore_small(asm: &mut Asm, slot: u64, value: u64) {
    asm.push_u64(value);
    asm.push_u64(slot);
    asm.op(0x55);
}

fn emit_namespace_field_access(asm: &mut Asm, base: [u8; 32], offset: u64) {
    asm.push_word(base);
    if offset > 0 {
        asm.push_u64(offset);
        asm.op(0x01); // ADD
    }
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
}

fn emit_mapping_function_body(
    asm: &mut Asm,
    base: [u8; 32],
    depth: u8,
    convention: MappingConvention,
) {
    emit_mapping_access(asm, base, depth, convention, None);
    asm.op(0x00); // STOP
}

// ---------------------------------------------------------------------------
// 5. Tests
// ---------------------------------------------------------------------------

#[test]
fn erc7201_formula_matches_official_openzeppelin_v5_constants() {
    let official: &[(&str, &str)] = &[
        (
            "openzeppelin.storage.ERC20",
            "0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00",
        ),
        (
            "openzeppelin.storage.Ownable",
            "0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300",
        ),
        (
            "openzeppelin.storage.Initializable",
            "0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00",
        ),
        (
            "openzeppelin.storage.ERC721",
            "0x80bb2b638cc20bc4d0a60d66940f3ab4a00c1d7b313497ca82fb0b4ab0079300",
        ),
        (
            "openzeppelin.storage.ERC1155",
            "0x88be536d5240c274a3b1d3a1be54482fd9caa294f08c62a7cde569f49a3c4500",
        ),
        (
            "openzeppelin.storage.ERC4626",
            "0x0773e532dfede91f04b12a73d3d2acd361424f41f76b4fb79f090161e36b4e00",
        ),
        (
            "openzeppelin.storage.Ownable2Step",
            "0x237e158222e3e6968b72b9db0d8043aacf074ad9f650f0d1606b4d82ee432c00",
        ),
        (
            "openzeppelin.storage.AccessControl",
            "0x02dd7bc7dec4dceedda775e58dd541e08a116c6c53815c0bd028192f7b626800",
        ),
        (
            "openzeppelin.storage.Pausable",
            "0xcd5ed15c6e187e77e9aee88184c21f4f2182ab5827cb3b7e07fbedcd63f03300",
        ),
        (
            "openzeppelin.storage.ReentrancyGuard",
            "0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00",
        ),
        (
            "openzeppelin.storage.EIP712",
            "0xa16a46d94261c7517cc8ff89f61c0ce93598e3c849801011dee649a6a557d100",
        ),
        (
            "openzeppelin.storage.ERC20Permit",
            "0xaf60d85a97d8f3e46cfeb0a68113c6b55bb1bf14bb6170fc6ad221b6320dae00",
        ),
        (
            "openzeppelin.storage.Votes",
            "0xe8b26c30fad74198956032a3533d903385d56dd795af560196f9c78d4af40d00",
        ),
        (
            "openzeppelin.storage.TimelockController",
            "0x9a37c2aa9d186a0969ff8a8267bf4e07e864c2f2768f5040949e28a624fb3600",
        ),
        (
            "openzeppelin.storage.Governor",
            "0x7c712897014dbe49c045ef1299aa2d5f9e67e48eea4403efa21f1e0f3ac0cb00",
        ),
    ];
    assert!(official.len() >= 15);
    assert_eq!(
        erc7201_slot_hex("openzeppelin.storage.ERC20"),
        official[0].1
    );
    assert_eq!(
        erc7201_slot_hex("openzeppelin.storage.Ownable"),
        official[1].1
    );
    assert_eq!(
        erc7201_slot_hex("openzeppelin.storage.Initializable"),
        official[2].1
    );
    for (id, expected) in official {
        let computed = erc7201_slot_hex(id);
        assert_eq!(&computed, expected, "ERC-7201 slot mismatch for {id}");
        let word = erc7201_slot(id);
        assert_eq!(word[31], 0, "lowest byte must be cleared for {id}");
    }
    // Additional canonical namespaces present in the registry.
    let extra: &[(&str, &str)] = &[
        (
            "openzeppelin.storage.Nonces",
            "0x5ab42ced628888259c08ac98db1eb0cf702fc1501344311d8b100cd1bfe4bb00",
        ),
        (
            "openzeppelin.storage.ERC721Enumerable",
            "0x645e039705490088daad89bae25049a34f4a9072d398537b1ab2425f24cbed00",
        ),
        (
            "openzeppelin.storage.ERC721URIStorage",
            "0x0542a41881ee128a365a727b282c86fa859579490b9bb45aab8503648c8e7900",
        ),
        (
            "openzeppelin.storage.ERC1155Supply",
            "0x4a593662ee04d27b6a00ebb31be7fe0c102c2ade82a7c5d764f2df05dc4e2800",
        ),
        (
            "openzeppelin.storage.ERC165",
            "0xe7dc48d77ce5afd9f52461d54a45a9e95c3647536a22b51f121b0f857d4a2c00",
        ),
    ];
    for (id, expected) in extra {
        assert_eq!(
            &erc7201_slot_hex(id),
            expected,
            "extra namespace mismatch: {id}"
        );
    }
}

#[test]
fn namespace_registry_is_complete_and_deterministic() {
    let registry = namespace_registry();
    let ids: BTreeSet<&str> = registry.iter().map(|e| e.id.as_str()).collect();
    for required in [
        "openzeppelin.storage.ERC20",
        "openzeppelin.storage.ERC721",
        "openzeppelin.storage.ERC1155",
        "openzeppelin.storage.ERC4626",
        "openzeppelin.storage.Ownable",
        "openzeppelin.storage.Ownable2Step",
        "openzeppelin.storage.AccessControl",
        "openzeppelin.storage.Pausable",
        "openzeppelin.storage.ReentrancyGuard",
        "openzeppelin.storage.Initializable",
        "openzeppelin.storage.EIP712",
        "openzeppelin.storage.ERC20Permit",
        "openzeppelin.storage.Votes",
        "openzeppelin.storage.TimelockController",
        "openzeppelin.storage.Governor",
    ] {
        assert!(ids.contains(required), "missing namespace {required}");
    }
    assert_eq!(registry, namespace_registry());
    assert!(
        registry
            .iter()
            .all(|e| e.base_slot.starts_with("0x") && e.base_slot.len() == 66)
    );
}

#[test]
fn resolves_oz_v5_namespace_base_slot_from_bytecode() {
    let base = erc7201_slot("openzeppelin.storage.ERC20");
    let mut asm = Asm::new();
    emit_namespace_field_access(&mut asm, base, 0);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_balances");
    assert_eq!(
        entry.namespace_id.as_deref(),
        Some("openzeppelin.storage.ERC20")
    );
    assert_eq!(entry.offset, 0);
    assert_eq!(entry.slot, word_to_hex(&base));
    assert_eq!(entry.storage_type, "mapping(address => uint256)");
    assert!(entry.confidence >= 0.95 && entry.confidence <= 1.0);
    assert_eq!(
        schema.matched_namespaces,
        vec!["openzeppelin.storage.ERC20".to_string()]
    );
}

#[test]
fn resolves_oz_v5_namespace_base_plus_struct_field_offsets() {
    let base = erc7201_slot("openzeppelin.storage.ERC20");
    let base_plus = |k: u64| word_add(&base, &word_from_u64(k));
    let mut asm = Asm::new();
    // base + 0 via direct base, base + 1 via ADD folding, base + 2 via direct PUSH32.
    emit_namespace_field_access(&mut asm, base, 0);
    emit_namespace_field_access(&mut asm, base, 1);
    emit_sload_word(&mut asm, base_plus(2));
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    let by_offset: BTreeMap<u64, &StorageEntry> =
        schema.storage.iter().map(|e| (e.offset, e)).collect();
    assert_eq!(by_offset[&0].inferred_name, "_balances");
    assert_eq!(by_offset[&1].inferred_name, "_allowances");
    assert_eq!(by_offset[&2].inferred_name, "_totalSupply");
    assert_eq!(
        by_offset[&1].storage_type,
        "mapping(address => mapping(address => uint256))"
    );
    assert_eq!(by_offset[&2].storage_type, "uint256");
    for k in 0..=2u64 {
        let entry = by_offset[&k];
        assert_eq!(
            entry.namespace_id.as_deref(),
            Some("openzeppelin.storage.ERC20")
        );
        assert_eq!(entry.slot, word_to_hex(&base_plus(k)));
        assert!(
            entry
                .evidence
                .iter()
                .any(|e| e == &format!("namespace_field_offset:{k}"))
        );
    }
}

#[test]
fn resolves_more_oz_v5_namespaces_and_mappings() {
    let erc721 = erc7201_slot("openzeppelin.storage.ERC721");
    let access_control = erc7201_slot("openzeppelin.storage.AccessControl");
    let ownable = erc7201_slot("openzeppelin.storage.Ownable");
    let mut asm = Asm::new();
    // ERC721._owners (mapping at base+0)
    emit_mapping_access(
        &mut asm,
        word_add(&erc721, &word_from_u64(0)),
        1,
        MappingConvention::SolidityKeySlot,
        None,
    );
    // ERC721._operatorApprovals (nested mapping at base+3)
    emit_mapping_access(
        &mut asm,
        word_add(&erc721, &word_from_u64(3)),
        2,
        MappingConvention::SolidityKeySlot,
        None,
    );
    // AccessControl._roles (mapping at base+0)
    emit_mapping_access(
        &mut asm,
        access_control,
        1,
        MappingConvention::SolidityKeySlot,
        None,
    );
    // Ownable._owner (scalar)
    emit_namespace_field_access(&mut asm, ownable, 0);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    let pairs: BTreeSet<(&str, &str)> = schema
        .storage
        .iter()
        .map(|e| {
            (
                e.namespace_id.as_deref().unwrap_or(""),
                e.inferred_name.as_str(),
            )
        })
        .collect();
    assert!(pairs.contains(&("openzeppelin.storage.ERC721", "_owners")));
    assert!(pairs.contains(&("openzeppelin.storage.ERC721", "_operatorApprovals")));
    assert!(pairs.contains(&("openzeppelin.storage.AccessControl", "_roles")));
    assert!(pairs.contains(&("openzeppelin.storage.Ownable", "_owner")));
    assert_eq!(schema.matched_namespaces.len(), 3);
}

#[test]
fn infers_classic_erc20_storage_names_with_selector_context() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_balanceOf", sel("balanceOf(address)")),
            ("fn_transfer", sel("transfer(address,uint256)")),
            ("fn_totalSupply", sel("totalSupply()")),
            ("fn_allowance", sel("allowance(address,address)")),
            ("fn_approve", sel("approve(address,uint256)")),
        ],
    );
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_transfer");
    emit_mapping_access(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
        Some(1),
    );
    asm.op(0x00);
    asm.label("fn_totalSupply");
    emit_sload_small(&mut asm, 2);
    asm.op(0x00);
    asm.label("fn_allowance");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(1),
        2,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_approve");
    emit_mapping_access(
        &mut asm,
        word_from_u64(1),
        2,
        MappingConvention::SolidityKeySlot,
        Some(0),
    );
    asm.op(0x00);

    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    let names: BTreeSet<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["_balances", "_allowances", "_totalSupply"])
    );

    let balances = schema
        .storage
        .iter()
        .find(|e| e.inferred_name == "_balances")
        .unwrap();
    assert_eq!(balances.storage_type, "mapping(address => uint256)");
    assert_eq!(balances.slot, "0x0");
    assert!(
        balances
            .readers
            .contains(&selector_hex("balanceOf(address)"))
    );
    assert!(
        balances
            .writers
            .contains(&selector_hex("transfer(address,uint256)"))
    );
    assert!(balances.confidence >= 0.8 && balances.confidence <= 1.0);

    let allowances = schema
        .storage
        .iter()
        .find(|e| e.inferred_name == "_allowances")
        .unwrap();
    assert_eq!(
        allowances.storage_type,
        "mapping(address => mapping(address => uint256))"
    );
    assert!(
        allowances
            .readers
            .contains(&selector_hex("allowance(address,address)"))
    );
    assert!(
        allowances
            .writers
            .contains(&selector_hex("approve(address,uint256)"))
    );

    let total_supply = schema
        .storage
        .iter()
        .find(|e| e.inferred_name == "_totalSupply")
        .unwrap();
    assert_eq!(total_supply.storage_type, "uint256");
    assert_eq!(total_supply.slot, "0x2");
    assert!(
        total_supply
            .readers
            .contains(&selector_hex("totalSupply()"))
    );
    assert!(total_supply.confidence >= 0.85);
}

#[test]
fn infers_classic_ownable_owner() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_owner", sel("owner()")),
            ("fn_transferOwnership", sel("transferOwnership(address)")),
        ],
    );
    asm.label("fn_owner");
    emit_sload_small(&mut asm, 0);
    asm.op(0x00);
    asm.label("fn_transferOwnership");
    // Write an unknown value (calldata argument) into slot 0.
    asm.push_u64(4);
    asm.op(0x35);
    asm.push_u64(0);
    asm.op(0x55);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_owner");
    assert_eq!(entry.storage_type, "address");
    assert_eq!(entry.slot, "0x0");
    assert!(entry.readers.contains(&selector_hex("owner()")));
    assert!(
        entry
            .writers
            .contains(&selector_hex("transferOwnership(address)"))
    );
    assert!(entry.confidence >= 0.9 && entry.confidence <= 1.0);
    assert!(entry.evidence.iter().any(|e| e == "rule:ownable_owner"));
}

#[test]
fn infers_classic_pausable_paused_with_bitmask_access() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_paused", sel("paused()")),
            ("fn_pause", sel("pause()")),
            ("fn_unpause", sel("unpause()")),
        ],
    );
    asm.label("fn_paused");
    asm.push_u64(0);
    asm.op(0x54); // SLOAD
    asm.push_u64(1);
    asm.op(0x16); // AND 0x1
    asm.op(0x50); // POP
    asm.op(0x00);
    asm.label("fn_pause");
    emit_sstore_small(&mut asm, 0, 1);
    asm.op(0x00);
    asm.label("fn_unpause");
    emit_sstore_small(&mut asm, 0, 0);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_paused");
    assert_eq!(entry.storage_type, "bool");
    assert!(entry.evidence.iter().any(|e| e == "rule:pausable_paused"));
    assert!(entry.evidence.iter().any(|e| e.starts_with("bitmask:")));
    assert!(entry.readers.contains(&selector_hex("paused()")));
    assert!(entry.writers.contains(&selector_hex("pause()")));
}

#[test]
fn infers_erc2612_permit_nonces_mapping() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("fn_nonces", sel("nonces(address)"))]);
    asm.label("fn_nonces");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(5),
        1,
        MappingConvention::SolidityKeySlot,
    );
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_nonces");
    assert_eq!(entry.storage_type, "mapping(address => uint256)");
    assert_eq!(entry.slot, "0x5");
    assert!(entry.readers.contains(&selector_hex("nonces(address)")));
    assert!(entry.confidence >= 0.85);
}

#[test]
fn infers_reentrancy_guard_reentrancy_status() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("fn_deposit", sel("deposit()"))]);
    asm.label("fn_deposit");
    emit_sstore_small(&mut asm, 0, 1); // status = 1
    emit_sload_small(&mut asm, 0);
    // External CALL (7 zero inputs, one output popped).
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1);
    asm.op(0x50);
    emit_sstore_small(&mut asm, 0, 2); // status = 2
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_reentrancyStatus");
    assert_eq!(entry.storage_type, "uint256");
    assert!(
        entry
            .evidence
            .iter()
            .any(|e| e == "rule:reentrancy_guard_status")
    );
    assert!(entry.evidence.iter().any(|e| e.contains("_status")));
    assert!(entry.confidence >= 0.7 && entry.confidence <= 1.0);
}

#[test]
fn infers_erc721_owners_balances_and_approvals() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_ownerOf", sel("ownerOf(uint256)")),
            ("fn_balanceOf", sel("balanceOf(address)")),
            ("fn_getApproved", sel("getApproved(uint256)")),
            (
                "fn_isApprovedForAll",
                sel("isApprovedForAll(address,address)"),
            ),
        ],
    );
    asm.label("fn_ownerOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(1),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_getApproved");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(2),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_isApprovedForAll");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(3),
        2,
        MappingConvention::SolidityKeySlot,
    );
    let schema = analyze_storage_slots(&asm.finish());
    let names: BTreeSet<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "_owners",
            "_balances",
            "_tokenApprovals",
            "_operatorApprovals"
        ])
    );
    let owners = schema
        .storage
        .iter()
        .find(|e| e.inferred_name == "_owners")
        .unwrap();
    assert_eq!(owners.storage_type, "mapping(uint256 => address)");
    let operator = schema
        .storage
        .iter()
        .find(|e| e.inferred_name == "_operatorApprovals")
        .unwrap();
    assert_eq!(
        operator.storage_type,
        "mapping(address => mapping(address => bool))"
    );
}

#[test]
fn infers_eip1967_proxy_slots() {
    let impl_slot =
        parse_const_word("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");
    let admin_slot =
        parse_const_word("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103");
    let beacon_slot =
        parse_const_word("0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50");
    let mut asm = Asm::new();
    emit_sload_word(&mut asm, impl_slot);
    emit_sload_word(&mut asm, admin_slot);
    emit_sload_word(&mut asm, beacon_slot);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    let by_name: BTreeMap<&str, &StorageEntry> = schema
        .storage
        .iter()
        .map(|e| (e.inferred_name.as_str(), e))
        .collect();
    for name in [
        "eip1967.proxy.implementation",
        "eip1967.proxy.admin",
        "eip1967.proxy.beacon",
    ] {
        let entry = by_name.get(name).expect("eip1967 slot name");
        assert_eq!(entry.storage_type, "address");
        assert!(entry.confidence >= 0.95);
        assert!(entry.evidence.iter().any(|e| e.contains("eip1967")));
    }
    assert_eq!(
        by_name["eip1967.proxy.implementation"].slot,
        word_to_hex(&impl_slot)
    );
}

#[test]
fn recovers_vyper_slot_key_reversed_mapping_layout() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("fn_balanceOf", sel("balanceOf(address)"))]);
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::VyperSlotKey,
    );
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_balances");
    assert_eq!(entry.storage_type, "mapping(address => uint256)");
    assert_eq!(entry.slot, "0x0");
    assert!(
        entry
            .evidence
            .iter()
            .any(|e| e == "mapping_layout:vyper:keccak256(slot,key)"),
        "evidence: {:?}",
        entry.evidence
    );
    assert!(entry.readers.contains(&selector_hex("balanceOf(address)")));
}

#[test]
fn deduplicates_generic_fallback_slot_names() {
    let mut asm = Asm::new();
    emit_sload_small(&mut asm, 0);
    emit_sload_small(&mut asm, 1);
    emit_sload_small(&mut asm, 2);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    let names: Vec<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(names, vec!["slot_0", "slot_1", "slot_2"]);
    let unique: BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(unique.len(), 3, "identifiers must be collision-free");
    for entry in &schema.storage {
        assert!(entry.confidence >= 0.0 && entry.confidence <= 0.4);
        assert!(entry.evidence.iter().any(|e| e == "rule:generic_fallback"));
    }
}

#[test]
fn deduplicates_colliding_namespace_field_names() {
    let erc20 = erc7201_slot("openzeppelin.storage.ERC20");
    let erc721 = erc7201_slot("openzeppelin.storage.ERC721");
    let mut asm = Asm::new();
    // ERC20._balances (base+0) and ERC721._balances (base+1) both canonically infer "_balances".
    emit_namespace_field_access(&mut asm, erc20, 0);
    emit_namespace_field_access(&mut asm, erc721, 1);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 2);
    let names: BTreeSet<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(
        names.len(),
        2,
        "duplicate identifiers must be disambiguated"
    );
    assert!(names.contains("_balances"));
    assert!(names.contains("_balances_2"));
    let solidity = schema.emit_solidity_storage();
    assert_eq!(solidity.matches("internal _balances;").count(), 1);
    assert!(solidity.contains("internal _balances_2;"));
}

#[test]
fn handles_empty_and_stateless_bytecode() {
    let empty = analyze_storage_slots(&[]);
    assert!(empty.storage.is_empty());
    assert!(empty.matched_namespaces.is_empty());
    assert!(empty.to_json_pretty().contains("\"storage\": []"));
    assert!(empty.emit_solidity_storage().contains("abstract contract"));

    // Pure stateless computation: mstore(0, 42); return(0, 32) -- no SLOAD/SSTORE.
    let mut asm = Asm::new();
    asm.push_u64(42);
    asm.push_u64(0);
    asm.op(0x52);
    asm.push_u64(0x20);
    asm.push_u64(0);
    asm.op(0xf3);
    let stateless = analyze_storage_slots(&asm.finish());
    assert!(stateless.storage.is_empty());
    assert!(stateless.matched_namespaces.is_empty());
}

#[test]
fn ignores_data_section_push32_non_false_positive() {
    let namespace_slot = erc7201_slot("openzeppelin.storage.ERC20");
    let mut code = Vec::new();
    // Reachable code: PUSH0 POP STOP
    code.extend_from_slice(&[0x5f, 0x50, 0x00]);
    // Unreachable data section that contains a real-looking ERC-7201 PUSH32 + SLOAD.
    code.push(0x7f);
    code.extend_from_slice(&namespace_slot);
    code.extend_from_slice(&[0x54, 0x50, 0x00]);
    let schema = analyze_storage_slots(&code);
    assert!(
        schema.storage.is_empty(),
        "unreachable data-section PUSH32 must not produce storage entries: {:?}",
        schema.storage
    );
    assert!(schema.matched_namespaces.is_empty());
}

#[test]
fn handles_24kib_adversarial_bytecode_bounded() {
    let mut code = vec![0u8; 24 * 1024];
    let mut state = 0x9e3779b97f4a7c15u64;
    for byte in &mut code {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *byte = (state >> 33) as u8;
    }
    // Embed a reachable ERC-7201 slot near the beginning as well.
    let slot = erc7201_slot("openzeppelin.storage.Ownable");
    code.clear();
    code.extend_from_slice(&[0x7f]);
    code.extend_from_slice(&slot);
    code.extend_from_slice(&[0x54, 0x50, 0x00]);
    let mut state = 0x1234_5678_9abc_def0u64;
    while code.len() < 24 * 1024 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        code.push((state >> 38) as u8);
    }
    code.truncate(24 * 1024);

    let start = std::time::Instant::now();
    let schema = analyze_storage_slots(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 10,
        "adversarial 24 KiB analysis exceeded latency budget: {:?}",
        elapsed
    );
    assert!(
        schema
            .storage
            .iter()
            .all(|e| e.confidence >= 0.0 && e.confidence <= 1.0)
    );
    assert!(
        schema
            .storage
            .iter()
            .any(|e| e.inferred_name == "_owner"
                && e.evidence.iter().any(|ev| ev.contains("Ownable"))),
        "reachable Ownable namespace slot should still be recovered"
    );
}

#[test]
fn emits_deterministic_json_schema_and_solidity_declarations() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_balanceOf", sel("balanceOf(address)")),
            ("fn_totalSupply", sel("totalSupply()")),
        ],
    );
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_totalSupply");
    emit_sload_small(&mut asm, 2);
    asm.op(0x00);
    let code = asm.finish();

    let first = analyze_storage_slots(&code);
    let second = analyze_storage_slots(&code);
    assert_eq!(first, second);
    assert_eq!(first.to_json_pretty(), second.to_json_pretty());
    assert_eq!(
        first.emit_solidity_storage(),
        second.emit_solidity_storage()
    );

    let parsed: serde_json::Value = serde_json::from_str(&first.to_json_pretty()).unwrap();
    let storage = parsed["storage"].as_array().unwrap();
    assert_eq!(storage.len(), 2);
    for item in storage {
        for key in [
            "slot",
            "offset",
            "type",
            "inferred_name",
            "namespace_id",
            "confidence",
            "readers",
            "writers",
        ] {
            assert!(
                item.get(key).is_some(),
                "missing JSON schema key {key} in {item}"
            );
        }
    }
    // Hand-crafted dispatcher selectors should be sorted deterministically in the schema.
    let slots: Vec<&str> = storage
        .iter()
        .map(|v| v["slot"].as_str().unwrap())
        .collect();
    assert_eq!(slots, vec!["0x0", "0x2"]);

    let solidity = first.emit_solidity_storage();
    assert!(solidity.contains("mapping(address => uint256) internal _balances;"));
    assert!(solidity.contains("uint256 internal _totalSupply;"));
    assert!(solidity.contains("abstract contract RecoveredStorageLayout"));
}

#[test]
fn erc7201_slot_handles_256_bit_borrow_and_low_byte_mask() {
    // 0 - 1 wraps to all 0xff across every byte boundary.
    assert_eq!(decrement_word256([0u8; 32]), [0xffu8; 32]);

    let mut borrow_one = [0u8; 32];
    borrow_one[30] = 0x01;
    let mut expected_one = borrow_one;
    expected_one[30] = 0x00;
    expected_one[31] = 0xff;
    assert_eq!(decrement_word256(borrow_one), expected_one);

    let mut borrow_two = [0u8; 32];
    borrow_two[29] = 0x01;
    let mut expected_two = borrow_two;
    expected_two[29] = 0x00;
    expected_two[30] = 0xff;
    expected_two[31] = 0xff;
    assert_eq!(decrement_word256(borrow_two), expected_two);

    let mut no_borrow = [0u8; 32];
    no_borrow[31] = 0x05;
    let mut expected_no_borrow = no_borrow;
    expected_no_borrow[31] = 0x04;
    assert_eq!(decrement_word256(no_borrow), expected_no_borrow);

    let mut sample_inner = keccak256_bytes(b"erc7201-borrow-test");
    sample_inner[30] = 0;
    sample_inner[31] = 0;
    for inner in [[0u8; 32], borrow_one, borrow_two, sample_inner] {
        let slot = erc7201_slot_from_inner(inner);
        assert_eq!(slot[31], 0, "lowest byte must be cleared");
        let mut expected = keccak256_bytes(&decrement_word256(inner));
        expected[31] = 0;
        assert_eq!(slot, expected);
    }

    for id in [
        "openzeppelin.storage.ERC20",
        "openzeppelin.storage.Ownable",
        "openzeppelin.storage.Governor",
    ] {
        let via_inner = erc7201_slot_from_inner(keccak256_bytes(id.as_bytes()));
        assert_eq!(erc7201_slot(id), via_inner);
        assert_eq!(erc7201_slot_hex(id), word_to_hex(&via_inner));
        assert_eq!(erc7201_slot(id)[31], 0);
    }
}

#[test]
fn resolves_erc20_storage_all_fields_and_add_vs_direct_offsets() {
    let base = erc7201_slot("openzeppelin.storage.ERC20");
    let base_plus = |k: u64| word_add(&base, &word_from_u64(k));

    // Direct PUSH32(base + 2) and ADD(PUSH32(base), 2) must resolve identically.
    let mut direct_asm = Asm::new();
    emit_sload_word(&mut direct_asm, base_plus(2));
    direct_asm.op(0x00);
    let direct = analyze_storage_slots(&direct_asm.finish());

    let mut add_asm = Asm::new();
    emit_namespace_field_access(&mut add_asm, base, 2);
    add_asm.op(0x00);
    let added = analyze_storage_slots(&add_asm.finish());

    assert_eq!(direct.storage.len(), 1);
    assert_eq!(added.storage.len(), 1);
    assert_eq!(direct.storage, added.storage);
    assert_eq!(added.storage[0].offset, 2);
    assert_eq!(added.storage[0].inferred_name, "_totalSupply");
    assert_eq!(
        added.storage[0].namespace_id.as_deref(),
        Some("openzeppelin.storage.ERC20")
    );
    assert!(
        added.storage[0]
            .evidence
            .iter()
            .any(|e| e == "namespace_field_offset:2")
    );

    // All five ERC20Storage fields at base + 0..=4, alternating ADD and direct push.
    let mut asm = Asm::new();
    emit_namespace_field_access(&mut asm, base, 0);
    emit_sload_word(&mut asm, base_plus(1));
    emit_namespace_field_access(&mut asm, base, 2);
    emit_sload_word(&mut asm, base_plus(3));
    emit_namespace_field_access(&mut asm, base, 4);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 5);
    let expected = [
        (0u64, "_balances", "mapping(address => uint256)"),
        (
            1,
            "_allowances",
            "mapping(address => mapping(address => uint256))",
        ),
        (2, "_totalSupply", "uint256"),
        (3, "_name", "string"),
        (4, "_symbol", "string"),
    ];
    for (idx, (offset, name, ty)) in expected.iter().enumerate() {
        let entry = &schema.storage[idx];
        assert_eq!(entry.offset, *offset);
        assert_eq!(entry.inferred_name, *name);
        assert_eq!(entry.storage_type, *ty);
        assert_eq!(entry.slot, word_to_hex(&base_plus(*offset)));
        assert_eq!(
            entry.namespace_id.as_deref(),
            Some("openzeppelin.storage.ERC20")
        );
        assert!(entry.confidence >= 0.95 && entry.confidence <= 1.0);
    }
    assert_eq!(
        schema.matched_namespaces,
        vec!["openzeppelin.storage.ERC20".to_string()]
    );
}

#[test]
fn non_namespace_push32_slots_do_not_false_match_namespaces() {
    let base = erc7201_slot("openzeppelin.storage.ERC20");
    let below_base = word_sub(&base, &word_from_u64(1));
    let above_window = word_add(&base, &word_from_u64(65));
    let random_word =
        parse_const_word("0xdeadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef");
    let zero_tail_far =
        parse_const_word("0x00000000000000000000000000000000000000000000000000000000deadbe00");
    assert_ne!(below_base[31], 0);
    assert_ne!(above_window[31], 0);

    let mut asm = Asm::new();
    for word in [below_base, above_window, random_word, zero_tail_far] {
        emit_sload_word(&mut asm, word);
    }
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 4);
    assert!(schema.matched_namespaces.is_empty());
    for entry in &schema.storage {
        assert_eq!(entry.namespace_id, None);
        assert!(entry.inferred_name.starts_with("slot_"));
        assert!(
            !entry
                .evidence
                .iter()
                .any(|e| e.starts_with("erc7201_namespace:"))
        );
    }
}

#[test]
fn log3_transfer_topic_and_non_storage_constants_are_not_slots() {
    let transfer_topic =
        parse_const_word("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
    let topic_b =
        parse_const_word("0x0000000000000000000000000000000000000000000000000000000000001234");
    let topic_c =
        parse_const_word("0x0000000000000000000000000000000000000000000000000000000000005678");
    let eip1967_impl =
        parse_const_word("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");
    let ownable = erc7201_slot("openzeppelin.storage.Ownable");

    let mut asm = Asm::new();
    // Non-storage arithmetic: use a known slot constant as MSTORE payload only.
    asm.push_word(eip1967_impl);
    asm.push_u64(0);
    asm.op(0x52);
    // LOG3 with the canonical ERC-20/721 Transfer topic0.
    asm.push_word(topic_c);
    asm.push_word(topic_b);
    asm.push_word(transfer_topic);
    asm.push_u64(0x20);
    asm.push_u64(0);
    asm.op(0xa3);
    // The only real storage access in the block.
    emit_namespace_field_access(&mut asm, ownable, 0);
    asm.op(0x00);

    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 1);
    let entry = &schema.storage[0];
    assert_eq!(entry.inferred_name, "_owner");
    assert_eq!(entry.slot, word_to_hex(&ownable));
    assert_eq!(
        entry.namespace_id.as_deref(),
        Some("openzeppelin.storage.Ownable")
    );
    let forbidden = [
        word_to_hex(&transfer_topic),
        word_to_hex(&topic_b),
        word_to_hex(&topic_c),
        word_to_hex(&eip1967_impl),
    ];
    assert!(
        schema.storage.iter().all(|e| !forbidden.contains(&e.slot)),
        "LOG topics and non-storage constants must not leak as slots: {:?}",
        schema.storage
    );
}

#[test]
fn infers_erc721_mappings_with_realistic_selector_overlap() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_ownerOf", sel("ownerOf(uint256)")),
            ("fn_balanceOf", sel("balanceOf(address)")),
            ("fn_getApproved", sel("getApproved(uint256)")),
            (
                "fn_isApprovedForAll",
                sel("isApprovedForAll(address,address)"),
            ),
            (
                "fn_transferFrom",
                sel("transferFrom(address,address,uint256)"),
            ),
            ("fn_approve", sel("approve(address,uint256)")),
            (
                "fn_setApprovalForAll",
                sel("setApprovalForAll(address,bool)"),
            ),
        ],
    );
    asm.label("fn_ownerOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(1),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_getApproved");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(2),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_isApprovedForAll");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(3),
        2,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_transferFrom");
    emit_mapping_access(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
        None,
    );
    emit_mapping_access(
        &mut asm,
        word_from_u64(1),
        1,
        MappingConvention::SolidityKeySlot,
        Some(1),
    );
    asm.op(0x00);
    asm.label("fn_approve");
    emit_mapping_access(
        &mut asm,
        word_from_u64(2),
        1,
        MappingConvention::SolidityKeySlot,
        Some(1),
    );
    asm.op(0x00);
    asm.label("fn_setApprovalForAll");
    emit_mapping_access(
        &mut asm,
        word_from_u64(3),
        2,
        MappingConvention::SolidityKeySlot,
        Some(1),
    );
    asm.op(0x00);

    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 4);
    let names: Vec<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "_owners",
            "_balances",
            "_tokenApprovals",
            "_operatorApprovals"
        ],
        "ERC-721 slots must not collide or cross-name: {:?}",
        schema.storage
    );
    let by_name: BTreeMap<&str, &StorageEntry> = schema
        .storage
        .iter()
        .map(|e| (e.inferred_name.as_str(), e))
        .collect();
    assert_eq!(by_name["_owners"].slot, "0x0");
    assert_eq!(
        by_name["_owners"].storage_type,
        "mapping(uint256 => address)"
    );
    assert_eq!(by_name["_balances"].slot, "0x1");
    assert_eq!(
        by_name["_balances"].storage_type,
        "mapping(address => uint256)"
    );
    assert_eq!(by_name["_tokenApprovals"].slot, "0x2");
    assert_eq!(
        by_name["_tokenApprovals"].storage_type,
        "mapping(uint256 => address)"
    );
    assert_eq!(by_name["_operatorApprovals"].slot, "0x3");
    assert_eq!(
        by_name["_operatorApprovals"].storage_type,
        "mapping(address => mapping(address => bool))"
    );
    assert!(
        by_name["_owners"]
            .readers
            .contains(&selector_hex("ownerOf(uint256)"))
    );
    assert!(
        by_name["_operatorApprovals"]
            .readers
            .contains(&selector_hex("isApprovedForAll(address,address)"))
    );

    let json: serde_json::Value = serde_json::from_str(&schema.to_json_pretty()).unwrap();
    let storage = json["storage"].as_array().unwrap();
    assert!(
        storage
            .iter()
            .any(|v| v["inferred_name"] == "_operatorApprovals"
                && v["type"] == "mapping(address => mapping(address => bool))")
    );
    let solidity = schema.emit_solidity_storage();
    assert!(solidity.contains("mapping(uint256 => address) internal _owners;"));
    assert!(solidity.contains("mapping(address => uint256) internal _balances;"));
    assert!(
        solidity
            .contains("mapping(address => mapping(address => bool)) internal _operatorApprovals;")
    );
}

#[test]
fn deduplicates_repeated_semantic_hints_across_distinct_slots() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("fn_balanceOf", sel("balanceOf(address)"))]);
    asm.label("fn_balanceOf");
    for slot in 0..3u64 {
        emit_mapping_access(
            &mut asm,
            word_from_u64(slot),
            1,
            MappingConvention::SolidityKeySlot,
            None,
        );
    }
    asm.op(0x00);

    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    let names: Vec<&str> = schema
        .storage
        .iter()
        .map(|e| e.inferred_name.as_str())
        .collect();
    assert_eq!(names, vec!["_balances", "_balances_2", "_balances_3"]);
    assert_eq!(
        names.iter().copied().collect::<BTreeSet<_>>().len(),
        3,
        "schema identifiers must be unique"
    );
    for entry in &schema.storage {
        assert!(entry.evidence.iter().any(|e| e == "rule:balance_mapping"));
        assert_eq!(entry.storage_type, "mapping(address => uint256)");
    }

    let solidity = schema.emit_solidity_storage();
    let mut declared = Vec::new();
    for line in solidity.lines() {
        let trimmed = line.trim();
        if let Some(idx) = trimmed.find(" internal ") {
            let rest = &trimmed[idx + " internal ".len()..];
            if let Some(end) = rest.find(';') {
                declared.push(rest[..end].to_string());
            }
        }
    }
    assert_eq!(declared.len(), 3);
    assert_eq!(
        declared.iter().collect::<BTreeSet<_>>().len(),
        3,
        "Solidity declarations must be unique: {declared:?}"
    );
    assert_eq!(solidity.matches("internal _balances;").count(), 1);
    assert_eq!(solidity.matches("internal _balances_2;").count(), 1);
    assert_eq!(solidity.matches("internal _balances_3;").count(), 1);
    assert_eq!(
        solidity.matches('{').count(),
        solidity.matches('}').count(),
        "Solidity output braces must balance"
    );
}

#[test]
fn confidence_is_finite_and_bounded() {
    assert_eq!(normalize_confidence(f64::NAN), 0.0);
    assert_eq!(normalize_confidence(f64::INFINITY), 0.0);
    assert_eq!(normalize_confidence(f64::NEG_INFINITY), 0.0);
    assert_eq!(normalize_confidence(-0.5), 0.0);
    assert_eq!(normalize_confidence(1.5), 1.0);
    assert_eq!(normalize_confidence(0.87654), 0.877);

    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("fn_balanceOf", sel("balanceOf(address)")),
            ("fn_owner", sel("owner()")),
            ("fn_fallback", sel("mint()")),
        ],
    );
    asm.label("fn_balanceOf");
    emit_mapping_function_body(
        &mut asm,
        word_from_u64(0),
        1,
        MappingConvention::SolidityKeySlot,
    );
    asm.label("fn_owner");
    emit_sload_small(&mut asm, 5);
    asm.op(0x00);
    asm.label("fn_fallback");
    emit_sload_small(&mut asm, 9);
    asm.op(0x00);
    let schema = analyze_storage_slots(&asm.finish());
    assert_eq!(schema.storage.len(), 3);
    assert!(
        schema
            .storage
            .iter()
            .any(|e| e.evidence.iter().any(|ev| ev == "rule:generic_fallback"))
    );
    for entry in &schema.storage {
        assert!(
            entry.confidence.is_finite(),
            "confidence must never be NaN/Inf: {}",
            entry.confidence
        );
        assert!(entry.confidence >= 0.0 && entry.confidence <= 1.0);
        let json = serde_json::to_string(entry).unwrap();
        assert!(!json.contains("NaN"));
    }
}

#[test]
fn handles_24kib_contract_with_100_slots_under_200ms() {
    let mut asm = Asm::new();
    for slot in 0..100u64 {
        emit_sload_small(&mut asm, slot);
    }
    // Pad the reachable block to 24 KiB with stack-neutral PUSH0/POP pairs
    // (JUMPDESTs would split the CFG into thousands of basic blocks).
    while asm.code.len() < 24 * 1024 - 3 {
        asm.op(0x5f);
        asm.op(0x50);
    }
    while asm.code.len() < 24 * 1024 - 1 {
        asm.op(0x5b);
    }
    asm.op(0x00);
    let code = asm.finish();
    assert_eq!(code.len(), 24 * 1024);

    let start = std::time::Instant::now();
    let schema = analyze_storage_slots(&code);
    let elapsed = start.elapsed();
    assert_eq!(schema.storage.len(), 100);
    assert!(
        elapsed < std::time::Duration::from_millis(200),
        "100-slot 24 KiB analysis must stay under 200 ms debug, took {:?}",
        elapsed
    );
    assert_eq!(schema.storage[0].inferred_name, "slot_0");
    assert_eq!(schema.storage[99].inferred_name, "slot_99");
    for entry in &schema.storage {
        assert!(entry.confidence.is_finite());
        assert!(entry.confidence >= 0.0 && entry.confidence <= 1.0);
    }
    let solidity = schema.emit_solidity_storage();
    assert_eq!(
        solidity.matches('{').count(),
        solidity.matches('}').count(),
        "Solidity output braces must balance"
    );
    assert_eq!(solidity.matches(" internal ").count(), 100);
}
