//! Standalone Stage-3 decompiler quality & emitter round-trip benchmark.
//!
//! This integration test builds a synthetic 30-contract corpus spanning the compiler families
//! `evm-re` targets (Solidity legacy, Solidity `--via-ir`, Vyper, proxies/factories, raw assembly
//! and edge cases), scores `evm_re::analyze_bytecode` against explicit ground truth, audits
//! `evm_re::emit::emit_solidity_skeleton` output, and emits a deterministic JSON scorecard.
//!
//! The corpus includes red-team hardened edge cases: EIP-7702 delegation designators, Shanghai
//! `PUSH0` dispatchers, truncated/corrupted CBOR metadata trailers, ERC-7201 namespaced storage
//! with custom errors, and adversarial duplicate-selector dispatchers / signature maps.
//!
//! It intentionally lives outside `src/` so it is 100% conflict-free with engine changes.

use evm_re::emit::emit_solidity_skeleton;
use evm_re::proxy::ProxyKind;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Ground-truth corpus model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    SolidityLegacy,
    SolidityViaIr,
    Vyper,
    ProxyFactory,
    RawEdge,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Self::SolidityLegacy => "solidity_legacy",
            Self::SolidityViaIr => "solidity_via_ir",
            Self::Vyper => "vyper",
            Self::ProxyFactory => "proxy_factory",
            Self::RawEdge => "raw_assembly_edge",
        }
    }
}

#[derive(Clone, Debug)]
struct ContractCase {
    name: &'static str,
    family: Family,
    bytecode: Vec<u8>,
    functions: Vec<String>,
    events: Vec<String>,
    storage_slots: Vec<(String, bool)>,
    proxy_kind: ProxyKind,
    proxy_target: Option<String>,
    compiler: Option<String>,
    compiler_version: Option<String>,
    fallback: bool,
}

impl ContractCase {
    fn expected_selectors(&self) -> BTreeSet<String> {
        self.functions.iter().map(|s| selector_of(s)).collect()
    }

    fn expected_topics(&self) -> BTreeSet<String> {
        self.events.iter().map(|s| topic_of(s)).collect()
    }

    fn expected_storage(&self) -> BTreeSet<(String, bool)> {
        self.storage_slots.iter().cloned().collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn contract(
    name: &'static str,
    family: Family,
    bytecode: Vec<u8>,
    functions: &[&str],
    events: &[&str],
    storage_slots: &[(&str, bool)],
    proxy_kind: ProxyKind,
    proxy_target: Option<&str>,
    compiler: Option<(&str, &str)>,
    fallback: bool,
) -> ContractCase {
    ContractCase {
        name,
        family,
        bytecode,
        functions: functions.iter().map(|s| (*s).to_string()).collect(),
        events: events.iter().map(|s| (*s).to_string()).collect(),
        storage_slots: storage_slots
            .iter()
            .map(|(s, m)| ((*s).to_string(), *m))
            .collect(),
        proxy_kind,
        proxy_target: proxy_target.map(str::to_string),
        compiler: compiler.map(|(c, _)| c.to_string()),
        compiler_version: compiler.map(|(_, v)| v.to_string()),
        fallback,
    }
}

#[allow(clippy::too_many_arguments)]
fn contract_owned(
    name: &'static str,
    family: Family,
    bytecode: Vec<u8>,
    functions: Vec<String>,
    events: Vec<String>,
    storage_slots: Vec<(String, bool)>,
    proxy_kind: ProxyKind,
    proxy_target: Option<String>,
    compiler: Option<(String, String)>,
    fallback: bool,
) -> ContractCase {
    ContractCase {
        name,
        family,
        bytecode,
        functions,
        events,
        storage_slots,
        proxy_kind,
        proxy_target,
        compiler: compiler.as_ref().map(|(c, _)| c.clone()),
        compiler_version: compiler.map(|(_, v)| v),
        fallback,
    }
}

fn selector_of(signature: &str) -> String {
    let hash = keccak256_hex(signature.as_bytes());
    format!("0x{}", &hash[2..10])
}

fn topic_of(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())
}

fn sel4(signature: &str) -> [u8; 4] {
    let hex = selector_of(signature);
    let bytes = hex::decode(&hex[2..]).expect("selector hex");
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn topic32(signature: &str) -> [u8; 32] {
    let hex = topic_of(signature);
    let bytes = hex::decode(&hex[2..]).expect("topic hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn hex32(value: &str) -> [u8; 32] {
    let bytes = hex::decode(value.trim_start_matches("0x")).expect("32-byte hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Compute the standard ERC-7201 namespaced storage slot:
/// `keccak256(abi.encode(uint256(keccak256("erc7201:<id>")) - 1)) & ~bytes32(uint256(0xff))`.
fn erc7201_slot(namespace_id: &str) -> String {
    let id = format!("erc7201:{namespace_id}");
    let hash_hex = keccak256_hex(id.as_bytes());
    let mut preimage = hex::decode(&hash_hex[2..]).expect("keccak hex");
    for byte in preimage.iter_mut().rev() {
        if *byte == 0 {
            *byte = 0xff;
        } else {
            *byte -= 1;
            break;
        }
    }
    let encoded_hex = keccak256_hex(&preimage);
    let mut slot = hex::decode(&encoded_hex[2..]).expect("slot hex");
    slot[31] = 0; // & ~0xff
    format!("0x{}", hex::encode(slot))
}

// ---------------------------------------------------------------------------
// Tiny EVM bytecode builder with forward labels
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CodeBuilder {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl CodeBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push_u8(&mut self, value: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(value);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.code.push(0x5f);
        self
    }

    fn push4(&mut self, value: [u8; 4]) -> &mut Self {
        self.code.push(0x63);
        self.code.extend_from_slice(&value);
        self
    }

    fn push32(&mut self, value: [u8; 32]) -> &mut Self {
        self.code.push(0x7f);
        self.code.extend_from_slice(&value);
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        assert!(
            self.labels
                .insert(name.to_string(), self.code.len())
                .is_none(),
            "duplicate label {name}"
        );
        self.code.push(0x5b); // JUMPDEST
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.code.push(0x61); // PUSH2
        let offset = self.code.len();
        self.code.extend_from_slice(&[0u8, 0u8]);
        self.fixups.push((offset, name.to_string()));
        self
    }

    fn finish(mut self) -> Vec<u8> {
        assert!(self.code.len() <= u16::MAX as usize, "bytecode too large");
        for (offset, name) in self.fixups {
            let pc = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unresolved label {name}"));
            let bytes = (pc as u16).to_be_bytes();
            self.code[offset] = bytes[0];
            self.code[offset + 1] = bytes[1];
        }
        self.code
    }
}

fn body_label(index: usize) -> String {
    format!("body_{index}")
}

fn append_solc_metadata(mut code: Vec<u8>, major: u8, minor: u8, patch: u8) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]); // byte string(34)
    cbor.extend_from_slice(&[0x12; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.push(0x43); // byte string(3)
    cbor.extend_from_slice(&[major, minor, patch]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

fn append_vyper_map_metadata(mut code: Vec<u8>, minor: u8, patch: u8) -> Vec<u8> {
    let mut cbor = vec![
        0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83, 0x00, minor, patch,
    ];
    let len = cbor.len() as u16;
    code.append(&mut cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

fn append_vyper_array_metadata(mut code: Vec<u8>, minor: u8, patch: u8) -> Vec<u8> {
    let mut cbor = vec![0x83, 0x00, minor, patch];
    let len = cbor.len() as u16;
    code.append(&mut cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

fn append_vyper_map_metadata_with_immutables(
    mut code: Vec<u8>,
    minor: u8,
    patch: u8,
    immutable_slots: usize,
) -> Vec<u8> {
    code = append_vyper_map_metadata(code, minor, patch);
    code.extend(std::iter::repeat_n(0xab, immutable_slots * 32));
    code
}

// ---------------------------------------------------------------------------
// Reusable bytecode emitters
// ---------------------------------------------------------------------------

fn emit_solc_dispatch(
    cb: &mut CodeBuilder,
    selectors: &[[u8; 4]],
    small_calldata_label: &str,
    fallback_label: &str,
) {
    cb.push_u8(0x80);
    cb.push_u8(0x40);
    cb.op(0x52); // MSTORE(0x40, 0x80)
    cb.op(0x36); // CALLDATASIZE
    cb.push_u8(0x04);
    cb.op(0x10); // LT
    cb.push_label(small_calldata_label);
    cb.op(0x57); // JUMPI
    cb.push_u8(0x00);
    cb.op(0x35); // CALLDATALOAD
    cb.push_u8(0xe0);
    cb.op(0x1c); // SHR(224)
    for (index, selector) in selectors.iter().enumerate() {
        cb.op(0x80); // DUP1
        cb.push4(*selector);
        cb.op(0x14); // EQ
        cb.push_label(&body_label(index));
        cb.op(0x57); // JUMPI
    }
    cb.push_label(fallback_label);
    cb.op(0x56); // JUMP
}

fn emit_revert_tail(cb: &mut CodeBuilder) {
    cb.label("revert");
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0xfd); // REVERT
}

fn emit_stop(cb: &mut CodeBuilder) {
    cb.op(0x00);
}

fn emit_return_empty(cb: &mut CodeBuilder) {
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0xf3);
}

fn emit_sload_slot(cb: &mut CodeBuilder, slot: u8, use_push0: bool) {
    if use_push0 && slot == 0 {
        cb.push0();
    } else {
        cb.push_u8(slot);
    }
    cb.op(0x54); // SLOAD
    cb.op(0x50); // POP
}

fn emit_sstore_slot(cb: &mut CodeBuilder, slot: u8, value: u8) {
    cb.push_u8(value);
    cb.push_u8(slot);
    cb.op(0x55); // SSTORE
}

/// Solidity mapping layout: `keccak256(key || base_slot)`.
fn emit_solidity_mapping_sload(cb: &mut CodeBuilder, base_slot: u8, use_push0: bool) {
    cb.op(0x33); // CALLER (key)
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x52); // MSTORE(0x00, key)
    cb.push_u8(base_slot);
    cb.push_u8(0x20);
    cb.op(0x52); // MSTORE(0x20, base_slot)
    cb.push_u8(0x40); // size
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x20); // KECCAK256(0x00, 0x40)
    cb.op(0x54); // SLOAD
    cb.op(0x50); // POP
}

/// Nested Solidity mapping: the inner mapping hash becomes the outer mapping key.
fn emit_nested_mapping_sload(cb: &mut CodeBuilder, base_slot: u8, use_push0: bool) {
    emit_solidity_mapping_hash_result(cb, base_slot, use_push0);
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x52); // MSTORE(0x00, inner_hash)
    cb.push_u8(base_slot);
    cb.push_u8(0x20);
    cb.op(0x52); // MSTORE(0x20, base_slot)
    cb.push_u8(0x40);
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x20); // KECCAK256(0x00, 0x40)
    cb.op(0x54); // SLOAD
    cb.op(0x50); // POP
}

fn emit_solidity_mapping_hash_result(cb: &mut CodeBuilder, base_slot: u8, use_push0: bool) {
    cb.op(0x33); // CALLER
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x52); // MSTORE(0x00, key)
    cb.push_u8(base_slot);
    cb.push_u8(0x20);
    cb.op(0x52); // MSTORE(0x20, base_slot)
    cb.push_u8(0x40);
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x20); // KECCAK256(0x00, 0x40)
}

/// Vyper mapping layout: `keccak256(slot || key)`.
fn emit_vyper_mapping_sload(cb: &mut CodeBuilder, base_slot: u8) {
    cb.push_u8(base_slot);
    cb.push_u8(0x00);
    cb.op(0x52); // MSTORE(0x00, slot)
    cb.op(0x33); // CALLER (key)
    cb.push_u8(0x20);
    cb.op(0x52); // MSTORE(0x20, key)
    cb.push_u8(0x40);
    cb.push_u8(0x00);
    cb.op(0x20); // KECCAK256(0x00, 0x40)
    cb.op(0x54); // SLOAD
    cb.op(0x50); // POP
}

fn emit_event(cb: &mut CodeBuilder, signature: &str, arity: u8) {
    assert!((1..=4).contains(&arity));
    for _ in 1..arity {
        cb.push_u8(0x01); // indexed topic placeholder
    }
    cb.push32(topic32(signature));
    cb.push_u8(0x00); // size
    cb.push_u8(0x00); // offset
    cb.op(0xa0 + arity);
}

fn emit_scratch_custom_error(cb: &mut CodeBuilder, signature: &str) {
    cb.push4(sel4(signature));
    cb.push_u8(0xe0);
    cb.op(0x1b); // SHL(224)
    cb.push_u8(0x00);
    cb.op(0x52); // MSTORE(0x00, selector << 224)
    cb.push_u8(0x42);
    cb.push_u8(0x04);
    cb.op(0x52); // MSTORE(0x04, arg) in scratch space
    cb.push_u8(0x04); // size
    cb.push_u8(0x00); // offset
    cb.op(0xfd); // REVERT
}

fn standard_solc_contract(
    signatures: &[&str],
    mut emit_body: impl FnMut(&mut CodeBuilder, usize, &str),
) -> Vec<u8> {
    let selectors: Vec<[u8; 4]> = signatures.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch(&mut cb, &selectors, "revert", "revert");
    for (index, signature) in signatures.iter().enumerate() {
        cb.label(&body_label(index));
        emit_body(&mut cb, index, signature);
    }
    emit_revert_tail(&mut cb);
    cb.finish()
}

fn vyper_linear_contract(
    signatures: &[&str],
    use_push0: bool,
    preamble: bool,
    mut emit_body: impl FnMut(&mut CodeBuilder, usize, &str),
) -> Vec<u8> {
    let selectors: Vec<[u8; 4]> = signatures.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    if preamble {
        cb.push_u8(0x00);
        cb.op(0x15); // ISZERO
        cb.push_label("dispatch");
        cb.op(0x57); // constant-true skip-over-helpers JUMPI
    }
    cb.label("dispatch");
    if use_push0 {
        cb.push0();
    } else {
        cb.push_u8(0x00);
    }
    cb.op(0x35); // CALLDATALOAD
    cb.push_u8(0xe0);
    cb.op(0x1c); // SHR(224)
    for (index, selector) in selectors.iter().enumerate() {
        if index > 0 {
            cb.label(&format!("cmp_{index}"));
        }
        cb.op(0x80); // DUP1
        cb.push4(*selector);
        cb.op(0x14); // EQ
        cb.op(0x15); // ISZERO (inverted branch: jump when not equal)
        if index + 1 < selectors.len() {
            cb.push_label(&format!("cmp_{}", index + 1));
        } else {
            cb.push_label("revert");
        }
        cb.op(0x57); // JUMPI
        cb.label(&body_label(index));
        emit_body(&mut cb, index, signatures[index]);
    }
    emit_revert_tail(&mut cb);
    cb.finish()
}

enum PivotNode {
    Leaf {
        label: String,
        selector: [u8; 4],
        body_index: usize,
    },
    Branch {
        label: String,
        pivot: [u8; 4],
        left: String,
        right: String,
    },
}

fn build_pivot_tree(
    entries: &[(usize, [u8; 4])],
    counter: &mut usize,
    nodes: &mut Vec<PivotNode>,
) -> String {
    let label = format!("pivot_{}", *counter);
    *counter += 1;
    if entries.len() == 1 {
        let (body_index, selector) = entries[0];
        nodes.push(PivotNode::Leaf {
            label: label.clone(),
            selector,
            body_index,
        });
        return label;
    }
    let mid = entries.len() / 2;
    let pivot = entries[mid].1;
    let left = build_pivot_tree(&entries[..mid], counter, nodes);
    let right = build_pivot_tree(&entries[mid..], counter, nodes);
    nodes.push(PivotNode::Branch {
        label: label.clone(),
        pivot,
        left,
        right,
    });
    label
}

fn binary_pivot_contract(
    signatures: &[&str],
    mut emit_body: impl FnMut(&mut CodeBuilder, usize, &str),
) -> Vec<u8> {
    let entries: Vec<(usize, [u8; 4])> = signatures
        .iter()
        .enumerate()
        .map(|(index, sig)| (index, sel4(sig)))
        .collect();
    let mut counter = 0usize;
    let mut nodes = Vec::new();
    let root = build_pivot_tree(&entries, &mut counter, &mut nodes);

    let mut cb = CodeBuilder::new();
    emit_solc_dispatch_prefix_guard(&mut cb, "revert");
    cb.push0();
    cb.op(0x35); // CALLDATALOAD
    cb.push_u8(0xe0);
    cb.op(0x1c); // SHR(224)
    cb.push_label(&root);
    cb.op(0x56); // JUMP into binary-pivot tree

    for node in &nodes {
        match node {
            PivotNode::Leaf {
                label,
                selector,
                body_index,
            } => {
                cb.label(label);
                cb.op(0x80); // DUP1
                cb.push4(*selector);
                cb.op(0x14); // EQ
                cb.push_label(&body_label(*body_index));
                cb.op(0x57); // JUMPI
                cb.push_label("revert");
                cb.op(0x56);
            }
            PivotNode::Branch {
                label,
                pivot,
                left,
                right,
            } => {
                cb.label(label);
                cb.op(0x80); // DUP1
                cb.push4(*pivot);
                cb.op(0x10); // LT binary-search pivot
                cb.push_label(left);
                cb.op(0x57); // JUMPI
                cb.push_label(right);
                cb.op(0x56);
            }
        }
    }

    for (index, signature) in signatures.iter().enumerate() {
        cb.label(&body_label(index));
        emit_body(&mut cb, index, signature);
    }
    emit_revert_tail(&mut cb);
    cb.finish()
}

fn emit_solc_dispatch_prefix_guard(cb: &mut CodeBuilder, revert_label: &str) {
    cb.push_u8(0x80);
    cb.push_u8(0x40);
    cb.op(0x52);
    cb.op(0x36);
    cb.push_u8(0x04);
    cb.op(0x10);
    cb.push_label(revert_label);
    cb.op(0x57);
}

const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
const DIAMOND_STORAGE_SLOT: &str =
    "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn emit_proxy_fallback(cb: &mut CodeBuilder, implementation_slot: &str) {
    cb.label("fallback");
    cb.op(0x36); // CALLDATASIZE
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0x37); // CALLDATACOPY
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0x36); // CALLDATASIZE
    cb.push_u8(0x00);
    cb.push32(hex32(implementation_slot));
    cb.op(0x54); // SLOAD implementation
    cb.op(0x5a); // GAS
    cb.op(0xf4); // DELEGATECALL
    cb.op(0x3d); // RETURNDATASIZE
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0x3e); // RETURNDATACOPY
    cb.op(0x3d); // RETURNDATASIZE
    cb.push_u8(0x00);
    cb.op(0xf3); // RETURN
}

// ---------------------------------------------------------------------------
// 25-contract synthetic corpus
// ---------------------------------------------------------------------------

fn build_corpus() -> Vec<ContractCase> {
    let mut corpus = Vec::with_capacity(25);

    // ===== Solidity legacy (7) =====================================================

    // 1. ERC-20, solc 0.5.17
    let erc20_sigs = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "allowance(address,address)",
    ];
    let erc20_code = standard_solc_contract(&erc20_sigs, |cb, index, _| match index {
        0 => {
            emit_sload_slot(cb, 0, false);
            cb.push_u8(0x00);
            cb.push_u8(0x02);
            cb.op(0x03); // SUB
            emit_return_empty(cb);
        }
        1 => {
            emit_solidity_mapping_sload(cb, 1, false);
            emit_return_empty(cb);
        }
        2 | 3 => {
            emit_solidity_mapping_sload(cb, 1, false);
            emit_solidity_mapping_sload(cb, 2, false);
            emit_event(cb, "Transfer(address,address,uint256)", 3);
            emit_stop(cb);
        }
        4 => {
            emit_solidity_mapping_sload(cb, 2, false);
            emit_event(cb, "Approval(address,address,uint256)", 3);
            emit_stop(cb);
        }
        _ => {
            emit_solidity_mapping_sload(cb, 2, false);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "erc20_solc_0_5",
        Family::SolidityLegacy,
        append_solc_metadata(erc20_code, 0, 5, 17),
        &erc20_sigs,
        &[
            "Transfer(address,address,uint256)",
            "Approval(address,address,uint256)",
        ],
        &[("0x0", false), ("0x1", true), ("0x2", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.5.17")),
        false,
    ));

    // 2. ERC-721 + ERC-165, solc 0.6.12
    let erc721_sigs = [
        "name()",
        "symbol()",
        "tokenURI(uint256)",
        "ownerOf(uint256)",
        "balanceOf(address)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "getApproved(uint256)",
        "setApprovalForAll(address,bool)",
        "isApprovedForAll(address,address)",
        "supportsInterface(bytes4)",
    ];
    let erc721_code = standard_solc_contract(&erc721_sigs, |cb, index, _| match index {
        0 | 1 => {
            cb.push_u8(0x00);
            cb.push_u8(0x00);
            cb.op(0x52);
            emit_return_empty(cb);
        }
        2 | 3 => {
            emit_solidity_mapping_sload(cb, 2, false);
            emit_return_empty(cb);
        }
        4 => {
            emit_solidity_mapping_sload(cb, 1, false);
            emit_return_empty(cb);
        }
        5 => {
            emit_solidity_mapping_sload(cb, 2, false);
            emit_event(cb, "Transfer(address,address,uint256)", 3);
            emit_stop(cb);
        }
        6 => {
            emit_solidity_mapping_sload(cb, 3, false);
            emit_event(cb, "Approval(address,address,uint256)", 3);
            emit_stop(cb);
        }
        7 => {
            emit_solidity_mapping_sload(cb, 3, false);
            emit_return_empty(cb);
        }
        8 | 9 => {
            emit_solidity_mapping_sload(cb, 3, false);
            emit_event(cb, "ApprovalForAll(address,address,bool)", 3);
            emit_stop(cb);
        }
        _ => {
            cb.push_u8(0x01);
            cb.op(0x50);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "erc721_erc165_solc_0_6",
        Family::SolidityLegacy,
        append_solc_metadata(erc721_code, 0, 6, 12),
        &erc721_sigs,
        &[
            "Transfer(address,address,uint256)",
            "Approval(address,address,uint256)",
            "ApprovalForAll(address,address,bool)",
        ],
        &[("0x1", true), ("0x2", true), ("0x3", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.6.12")),
        false,
    ));

    // 3. Ownable Vault, solc 0.7.6
    let vault_sigs = [
        "owner()",
        "transferOwnership(address)",
        "renounceOwnership()",
        "deposit(uint256)",
        "withdraw(uint256)",
        "vaultBalance()",
    ];
    let vault_code = standard_solc_contract(&vault_sigs, |cb, index, _| match index {
        0 => {
            emit_sload_slot(cb, 0, false);
            emit_return_empty(cb);
        }
        1 => {
            emit_sstore_slot(cb, 0, 1);
            emit_event(cb, "OwnershipTransferred(address,address)", 3);
            emit_stop(cb);
        }
        2 => {
            emit_sstore_slot(cb, 0, 0);
            emit_stop(cb);
        }
        3 => {
            emit_sload_slot(cb, 1, false);
            emit_sstore_slot(cb, 1, 1);
            emit_event(cb, "Deposit(address,uint256)", 2);
            emit_stop(cb);
        }
        4 => {
            emit_sload_slot(cb, 1, false);
            emit_sstore_slot(cb, 1, 0);
            emit_event(cb, "Withdrawal(address,uint256)", 2);
            emit_stop(cb);
        }
        _ => {
            emit_sload_slot(cb, 1, false);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "ownable_vault_solc_0_7",
        Family::SolidityLegacy,
        append_solc_metadata(vault_code, 0, 7, 6),
        &vault_sigs,
        &[
            "OwnershipTransferred(address,address)",
            "Deposit(address,uint256)",
            "Withdrawal(address,uint256)",
        ],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.7.6")),
        false,
    ));

    // 4. Multi-event AMM Pair, solc 0.8.20
    let amm_sigs = [
        "token0()",
        "token1()",
        "getReserves()",
        "mint(address)",
        "burn(address)",
        "swap(uint256,uint256,address,bytes)",
        "sync()",
        "skim(address)",
    ];
    let amm_code = standard_solc_contract(&amm_sigs, |cb, index, _| match index {
        0 => {
            emit_sload_slot(cb, 2, false);
            emit_return_empty(cb);
        }
        1 => {
            emit_sload_slot(cb, 3, false);
            emit_return_empty(cb);
        }
        2 => {
            emit_sload_slot(cb, 0, false);
            emit_sload_slot(cb, 1, false);
            emit_return_empty(cb);
        }
        3 => {
            emit_sstore_slot(cb, 0, 1);
            emit_event(cb, "Mint(address,uint256,uint256)", 3);
            emit_stop(cb);
        }
        4 => {
            emit_sstore_slot(cb, 1, 1);
            emit_event(cb, "Burn(address,uint256,uint256)", 3);
            emit_stop(cb);
        }
        5 => {
            emit_sload_slot(cb, 0, false);
            emit_sload_slot(cb, 1, false);
            emit_event(
                cb,
                "Swap(address,uint256,uint256,uint256,uint256,address)",
                3,
            );
            emit_stop(cb);
        }
        6 => {
            emit_sload_slot(cb, 0, false);
            emit_event(cb, "Sync(uint112,uint112)", 2);
            emit_stop(cb);
        }
        _ => {
            emit_sload_slot(cb, 2, false);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "amm_pair_solc_0_8",
        Family::SolidityLegacy,
        append_solc_metadata(amm_code, 0, 8, 20),
        &amm_sigs,
        &[
            "Sync(uint112,uint112)",
            "Swap(address,uint256,uint256,uint256,uint256,address)",
            "Mint(address,uint256,uint256)",
            "Burn(address,uint256,uint256)",
        ],
        &[
            ("0x0", false),
            ("0x1", false),
            ("0x2", false),
            ("0x3", false),
        ],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // 5. Nested Mapping Allowance, solc 0.8.20
    let nested_sigs = [
        "allowance(address,address)",
        "approve(address,address,uint256)",
        "increaseAllowance(address,uint256)",
        "decreaseAllowance(address,uint256)",
    ];
    let nested_code = standard_solc_contract(&nested_sigs, |cb, index, _| match index {
        0 => {
            emit_nested_mapping_sload(cb, 2, false);
            emit_return_empty(cb);
        }
        1 => {
            emit_nested_mapping_sload(cb, 2, false);
            emit_event(cb, "Approval(address,address,uint256)", 3);
            emit_stop(cb);
        }
        2 | 3 => {
            emit_solidity_mapping_hash_result(cb, 2, false);
            cb.op(0x50); // POP
            emit_return_empty(cb);
        }
        _ => emit_stop(cb),
    });
    corpus.push(contract(
        "nested_mapping_allowance",
        Family::SolidityLegacy,
        append_solc_metadata(nested_code, 0, 8, 20),
        &nested_sigs,
        &["Approval(address,address,uint256)"],
        &[("0x2", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // 6. Custom-Error Contract, solc 0.8.20
    let custom_error_sigs = [
        "setValue(uint256)",
        "getValue()",
        "authorize(address)",
        "revoke(address)",
    ];
    let custom_error_code =
        standard_solc_contract(&custom_error_sigs, |cb, index, _| match index {
            0 => {
                emit_sstore_slot(cb, 0, 1);
                emit_stop(cb);
            }
            1 => {
                emit_sload_slot(cb, 0, false);
                emit_return_empty(cb);
            }
            2 => {
                emit_solidity_mapping_sload(cb, 1, false);
                emit_scratch_custom_error(cb, "CustomError(uint256)");
            }
            _ => {
                emit_solidity_mapping_sload(cb, 1, false);
                emit_scratch_custom_error(cb, "NotAuthorized(address)");
            }
        });
    corpus.push(contract(
        "custom_error_solc_0_8",
        Family::SolidityLegacy,
        append_solc_metadata(custom_error_code, 0, 8, 20),
        &custom_error_sigs,
        &[],
        &[("0x0", false), ("0x1", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // 7. Payable Deposit/Withdraw, solc 0.8.21
    let payable_sigs = [
        "deposit()",
        "withdraw(uint256)",
        "withdrawAll()",
        "balances(address)",
        "totalDeposited()",
    ];
    let payable_code = standard_solc_contract(&payable_sigs, |cb, index, _| match index {
        0 => {
            emit_solidity_mapping_sload(cb, 0, false);
            emit_event(cb, "Deposited(address,uint256)", 2);
            emit_stop(cb);
        }
        1 => {
            emit_solidity_mapping_sload(cb, 0, false);
            emit_sload_slot(cb, 1, false);
            emit_event(cb, "Withdrawn(address,uint256)", 2);
            emit_stop(cb);
        }
        2 => {
            emit_solidity_mapping_sload(cb, 0, false);
            emit_sstore_slot(cb, 1, 0);
            emit_event(cb, "Withdrawn(address,uint256)", 2);
            emit_stop(cb);
        }
        3 => {
            emit_solidity_mapping_sload(cb, 0, false);
            emit_return_empty(cb);
        }
        _ => {
            emit_sload_slot(cb, 1, false);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "payable_deposit_withdraw",
        Family::SolidityLegacy,
        append_solc_metadata(payable_code, 0, 8, 21),
        &payable_sigs,
        &["Deposited(address,uint256)", "Withdrawn(address,uint256)"],
        &[("0x0", true), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.21")),
        false,
    ));

    // ===== Solidity --via-ir / Yul optimizer (4) ==================================

    // 8. Binary-pivot dispatcher, solc 0.8.24 --via-ir
    let pivot_sigs = [
        "alpha(uint256)",
        "beta(address)",
        "gamma()",
        "delta(uint256,uint256)",
        "epsilon(address,uint256)",
        "zeta()",
        "eta(bytes32)",
        "theta(bool)",
    ];
    let pivot_code = binary_pivot_contract(&pivot_sigs, |cb, index, _| match index {
        0 | 3 | 4 => {
            emit_sstore_slot(cb, 0, 1);
            emit_event(cb, "Pivoted(uint256)", 2);
            emit_stop(cb);
        }
        1 | 6 => {
            emit_solidity_mapping_sload(cb, 1, true);
            emit_return_empty(cb);
        }
        _ => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "via_ir_binary_pivot",
        Family::SolidityViaIr,
        append_solc_metadata(pivot_code, 0, 8, 24),
        &pivot_sigs,
        &["Pivoted(uint256)"],
        &[("0x0", false), ("0x1", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.24")),
        false,
    ));

    // 9. Shared CALLVALUE helper, solc 0.8.25 --via-ir
    let callvalue_sigs = [
        "setFee(uint256)",
        "withdraw(uint256)",
        "pause()",
        "unpause()",
        "fee()",
    ];
    let callvalue_selectors: Vec<[u8; 4]> = callvalue_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch(&mut cb, &callvalue_selectors, "revert", "revert");
    for index in 0..callvalue_sigs.len() {
        cb.label(&body_label(index));
        cb.push_label(&format!("after_guard_{index}"));
        cb.push_label("callvalue_guard");
        cb.op(0x56); // jump to shared CALLVALUE guard, return PC on stack
    }
    for (index, _) in callvalue_sigs.iter().enumerate() {
        cb.label(&format!("after_guard_{index}"));
        match index {
            0 => {
                emit_sstore_slot(&mut cb, 0, 1);
                emit_event(&mut cb, "FeeUpdated(uint256)", 2);
                emit_stop(&mut cb);
            }
            1 => {
                emit_sload_slot(&mut cb, 1, true);
                emit_sstore_slot(&mut cb, 1, 0);
                emit_return_empty(&mut cb);
            }
            2 | 3 => emit_stop(&mut cb),
            _ => {
                emit_sload_slot(&mut cb, 0, true);
                emit_return_empty(&mut cb);
            }
        }
    }
    cb.label("callvalue_guard");
    cb.op(0x34); // CALLVALUE
    cb.op(0x15); // ISZERO
    cb.push_label("callvalue_ok");
    cb.op(0x57); // JUMPI
    cb.push0();
    cb.push0();
    cb.op(0xfd); // REVERT on non-zero value
    cb.label("callvalue_ok");
    cb.op(0x56); // dynamic return to after_guard_i
    emit_revert_tail(&mut cb);
    let callvalue_code = cb.finish();
    corpus.push(contract(
        "via_ir_shared_callvalue_helper",
        Family::SolidityViaIr,
        append_solc_metadata(callvalue_code, 0, 8, 25),
        &callvalue_sigs,
        &["FeeUpdated(uint256)"],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.25")),
        false,
    ));

    // 10. Scratch-space custom errors, solc 0.8.26 --via-ir
    let scratch_sigs = [
        "execute(bytes)",
        "cancel(bytes32)",
        "quote(uint256)",
        "settle()",
    ];
    let scratch_code = standard_solc_contract(&scratch_sigs, |cb, index, _| match index {
        0 => {
            emit_solidity_mapping_sload(cb, 1, true);
            emit_event(cb, "Executed(bytes32)", 2);
            emit_stop(cb);
        }
        1 => {
            emit_sstore_slot(cb, 0, 1);
            emit_scratch_custom_error(cb, "Cancelled(bytes32)");
        }
        2 => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
        _ => emit_scratch_custom_error(cb, "SettlementFailed(uint256)"),
    });
    corpus.push(contract(
        "via_ir_scratch_custom_errors",
        Family::SolidityViaIr,
        append_solc_metadata(scratch_code, 0, 8, 26),
        &scratch_sigs,
        &["Executed(bytes32)"],
        &[("0x0", false), ("0x1", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.26")),
        false,
    ));

    // 11. Cancun TLOAD/TSTORE lock + MCOPY buffer copy, solc 0.8.24 --via-ir
    let cancun_sigs = ["lock()", "unlock()", "copy(bytes)", "ping()", "owner()"];
    let cancun_code = standard_solc_contract(&cancun_sigs, |cb, index, _| match index {
        0 => {
            cb.push_u8(0x01);
            cb.push_u8(0x00);
            cb.op(0x5d); // TSTORE(0, 1)
            cb.push_u8(0x00);
            cb.op(0x5c); // TLOAD(0)
            cb.op(0x50); // POP
            emit_event(cb, "Locked(address)", 2);
            emit_stop(cb);
        }
        1 => {
            cb.push_u8(0x00);
            cb.push_u8(0x00);
            cb.op(0x5d); // TSTORE(0, 0)
            emit_stop(cb);
        }
        2 => {
            cb.push_u8(0x20);
            cb.push_u8(0x00);
            cb.push_u8(0x40);
            cb.op(0x5e); // MCOPY(0x40, 0x00, 0x20)
            emit_sstore_slot(cb, 1, 1);
            emit_return_empty(cb);
        }
        3 => {
            emit_sload_slot(cb, 1, true);
            emit_stop(cb);
        }
        _ => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "via_ir_cancun_tload_mcopy",
        Family::SolidityViaIr,
        append_solc_metadata(cancun_code, 0, 8, 24),
        &cancun_sigs,
        &["Locked(address)"],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.24")),
        false,
    ));

    // ===== Vyper (5) ===============================================================

    // 12. Vyper 0.2.12 linear dispatcher + constant-true helper skip
    let vyper02_sigs = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
    ];
    let vyper02_code =
        vyper_linear_contract(&vyper02_sigs, false, true, |cb, index, _| match index {
            0 => {
                emit_sload_slot(cb, 0, false);
                emit_return_empty(cb);
            }
            1 => {
                emit_sload_slot(cb, 1, false);
                emit_return_empty(cb);
            }
            _ => {
                emit_sstore_slot(cb, 1, 1);
                emit_event(cb, "Transfer(address,address,uint256)", 3);
                emit_stop(cb);
            }
        });
    corpus.push(contract(
        "vyper_0_2_linear_dispatcher",
        Family::Vyper,
        append_vyper_array_metadata(vyper02_code, 2, 12),
        &vyper02_sigs,
        &["Transfer(address,address,uint256)"],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("vyper", "0.2.12")),
        false,
    ));

    // 13. Vyper 0.3.7 SHR(224) selector extraction
    let vyper03_sigs = ["price()", "setPrice(uint256)", "oracle()"];
    let vyper03_code = standard_solc_contract(&vyper03_sigs, |cb, index, _| match index {
        0 => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
        1 => {
            emit_sstore_slot(cb, 0, 1);
            emit_event(cb, "PriceUpdated(uint256)", 2);
            emit_stop(cb);
        }
        _ => {
            emit_sload_slot(cb, 1, true);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "vyper_0_3_shr224_selector",
        Family::Vyper,
        append_vyper_map_metadata(vyper03_code, 3, 7),
        &vyper03_sigs,
        &["PriceUpdated(uint256)"],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("vyper", "0.3.7")),
        false,
    ));

    // 14. Vyper 0.3.10 CBOR metadata trailer + post-CBOR immutables
    let vyper0310_sigs = ["decode(bytes)", "config()", "factory()"];
    let vyper0310_code = standard_solc_contract(&vyper0310_sigs, |cb, index, _| match index {
        0 => {
            emit_solidity_mapping_sload(cb, 1, true);
            emit_event(cb, "Decoded(address)", 2);
            emit_stop(cb);
        }
        1 => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
        _ => {
            emit_sload_slot(cb, 2, true);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "vyper_0_3_10_cbor_immutables",
        Family::Vyper,
        append_vyper_map_metadata_with_immutables(vyper0310_code, 3, 10, 1),
        &vyper0310_sigs,
        &["Decoded(address)"],
        &[("0x0", false), ("0x1", true), ("0x2", false)],
        ProxyKind::None,
        None,
        Some(("vyper", "0.3.10")),
        false,
    ));

    // 15. Vyper 0.4.0 keccak256(slot, key) mapping layout
    let vyper04_map_sigs = [
        "shares(address)",
        "deposit(address,uint256)",
        "withdraw(address,uint256)",
    ];
    let vyper04_map_code = standard_solc_contract(&vyper04_map_sigs, |cb, index, _| match index {
        0 => {
            emit_vyper_mapping_sload(cb, 0);
            emit_return_empty(cb);
        }
        1 => {
            emit_vyper_mapping_sload(cb, 0);
            emit_sload_slot(cb, 1, true);
            emit_event(cb, "ShareChanged(address,uint256)", 2);
            emit_stop(cb);
        }
        _ => {
            emit_vyper_mapping_sload(cb, 0);
            emit_sstore_slot(cb, 1, 0);
            emit_event(cb, "ShareChanged(address,uint256)", 2);
            emit_stop(cb);
        }
    });
    corpus.push(contract(
        "vyper_0_4_keccak_mapping",
        Family::Vyper,
        append_vyper_map_metadata(vyper04_map_code, 4, 0),
        &vyper04_map_sigs,
        &["ShareChanged(address,uint256)"],
        &[("0x0", true), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("vyper", "0.4.0")),
        false,
    ));

    // 16. Vyper 0.4.0 nonreentrant storage + transient locks
    let vyper04_lock_sigs = ["enter()", "leave()", "locked()"];
    let vyper04_lock_code =
        standard_solc_contract(&vyper04_lock_sigs, |cb, index, _| match index {
            0 => {
                emit_sload_slot(cb, 0, true);
                emit_sstore_slot(cb, 0, 1);
                cb.push_u8(0x01);
                cb.push_u8(0x02);
                cb.op(0x5d); // transient lock slot 2
                emit_sload_slot(cb, 1, true);
                emit_event(cb, "Entered(address)", 2);
                emit_stop(cb);
            }
            1 => {
                cb.push_u8(0x00);
                cb.push_u8(0x02);
                cb.op(0x5d); // clear transient lock slot 2
                emit_sstore_slot(cb, 0, 0);
                emit_sload_slot(cb, 1, true);
                emit_stop(cb);
            }
            _ => {
                emit_sload_slot(cb, 0, true);
                emit_return_empty(cb);
            }
        });
    corpus.push(contract(
        "vyper_0_4_nonreentrant_locks",
        Family::Vyper,
        append_vyper_map_metadata(vyper04_lock_code, 4, 0),
        &vyper04_lock_sigs,
        &["Entered(address)"],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        Some(("vyper", "0.4.0")),
        false,
    ));

    // ===== Proxies & factories (5) =================================================

    // 17. EIP-1167 minimal proxy clone
    let mut minimal = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    let minimal_target = [0x42u8; 20];
    minimal.extend_from_slice(&minimal_target);
    minimal.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    corpus.push(contract(
        "proxy_eip1167_minimal",
        Family::ProxyFactory,
        minimal,
        &[],
        &[],
        &[],
        ProxyKind::Eip1167MinimalProxy,
        Some("0x4242424242424242424242424242424242424242"),
        None,
        false,
    ));

    // 18. EIP-1967 transparent/UUPS proxy
    let proxy1967_sigs = ["admin()", "implementation()", "upgradeTo(address)"];
    let proxy1967_selectors: Vec<[u8; 4]> = proxy1967_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch(&mut cb, &proxy1967_selectors, "fallback", "fallback");
    cb.label(&body_label(0));
    cb.push32(hex32(EIP1967_ADMIN_SLOT));
    cb.op(0x54);
    emit_return_empty(&mut cb);
    cb.label(&body_label(1));
    cb.push32(hex32(EIP1967_IMPL_SLOT));
    cb.op(0x54);
    emit_return_empty(&mut cb);
    cb.label(&body_label(2));
    cb.push32(hex32(EIP1967_IMPL_SLOT));
    cb.op(0x54);
    cb.op(0x50);
    emit_stop(&mut cb);
    emit_proxy_fallback(&mut cb, EIP1967_IMPL_SLOT);
    emit_revert_tail(&mut cb);
    let proxy1967_code = cb.finish();
    corpus.push(contract(
        "proxy_eip1967_transparent_uups",
        Family::ProxyFactory,
        append_solc_metadata(proxy1967_code, 0, 8, 22),
        &proxy1967_sigs,
        &[],
        &[(EIP1967_IMPL_SLOT, false), (EIP1967_ADMIN_SLOT, false)],
        ProxyKind::Eip1967TransparentOrUups,
        None,
        Some(("solc", "0.8.22")),
        true,
    ));

    // 19. EIP-1822 proxiable
    let proxy1822_sigs = ["proxiableUUID()", "implementation()"];
    let proxy1822_selectors: Vec<[u8; 4]> = proxy1822_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch(&mut cb, &proxy1822_selectors, "fallback", "fallback");
    cb.label(&body_label(0));
    cb.push32(hex32(EIP1822_PROXIABLE_SLOT));
    cb.op(0x54);
    emit_return_empty(&mut cb);
    cb.label(&body_label(1));
    cb.push32(hex32(EIP1822_PROXIABLE_SLOT));
    cb.op(0x54);
    emit_return_empty(&mut cb);
    emit_proxy_fallback(&mut cb, EIP1822_PROXIABLE_SLOT);
    emit_revert_tail(&mut cb);
    let proxy1822_code = cb.finish();
    corpus.push(contract(
        "proxy_eip1822_proxiable",
        Family::ProxyFactory,
        append_solc_metadata(proxy1822_code, 0, 8, 20),
        &proxy1822_sigs,
        &[],
        &[(EIP1822_PROXIABLE_SLOT, false)],
        ProxyKind::Eip1822Uups,
        None,
        Some(("solc", "0.8.20")),
        true,
    ));

    // 20. EIP-2535 Diamond router
    let diamond_sigs = [
        "facets()",
        "facetAddresses()",
        "facetFunctionSelectors(address)",
        "diamondCut((address,uint8,bytes4[])[],address,bytes)",
    ];
    let diamond_selectors: Vec<[u8; 4]> = diamond_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch(&mut cb, &diamond_selectors, "fallback", "fallback");
    for index in 0..diamond_sigs.len() {
        cb.label(&body_label(index));
        if index == 0 {
            emit_sload_slot(&mut cb, 0, true);
        } else if index == 3 {
            emit_event(&mut cb, "DiamondCut(uint256)", 2);
        }
        emit_return_empty(&mut cb);
    }
    // EIP-2535 diamond fallback forwards to a facet via DELEGATECALL read from diamond storage.
    emit_proxy_fallback(&mut cb, DIAMOND_STORAGE_SLOT);
    emit_revert_tail(&mut cb);
    let diamond_code = cb.finish();
    corpus.push(contract(
        "proxy_eip2535_diamond",
        Family::ProxyFactory,
        append_solc_metadata(diamond_code, 0, 8, 22),
        &diamond_sigs,
        &["DiamondCut(uint256)"],
        &[(DIAMOND_STORAGE_SLOT, false), ("0x0", false)],
        ProxyKind::Eip2535Diamond,
        None,
        Some(("solc", "0.8.22")),
        true,
    ));

    // 21. CREATE2 clone factory
    let factory_sigs = [
        "createClone(address)",
        "predictClone(address)",
        "cloneCount()",
    ];
    let factory_code = standard_solc_contract(&factory_sigs, |cb, index, _| match index {
        0 => {
            cb.push_u8(0x00);
            cb.push_u8(0x00);
            cb.push_u8(0x00);
            cb.op(0xf5); // CREATE2(value=0, offset=0, size=0, salt=0)
            cb.op(0x50);
            emit_event(cb, "CloneCreated(address,address)", 3);
            emit_sstore_slot(cb, 0, 1);
            emit_stop(cb);
        }
        1 => {
            emit_sload_slot(cb, 0, false);
            emit_return_empty(cb);
        }
        _ => {
            emit_sload_slot(cb, 0, false);
            emit_return_empty(cb);
        }
    });
    corpus.push(contract(
        "factory_create2_clones",
        Family::ProxyFactory,
        append_solc_metadata(factory_code, 0, 8, 20),
        &factory_sigs,
        &["CloneCreated(address,address)"],
        &[("0x0", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // ===== Raw assembly / Huff / edge cases (4) ====================================

    // 22. Minimal 1-selector Huff stub (no metadata)
    let huff_sig = "answer()";
    let mut cb = CodeBuilder::new();
    cb.push_u8(0x00);
    cb.op(0x35);
    cb.push_u8(0xe0);
    cb.op(0x1c);
    cb.op(0x80);
    cb.push4(sel4(huff_sig));
    cb.op(0x14);
    cb.push_label("answer_body");
    cb.op(0x57);
    cb.push0();
    cb.push0();
    cb.op(0xfd);
    cb.label("answer_body");
    emit_sload_slot(&mut cb, 0, false);
    emit_return_empty(&mut cb);
    let huff_code = cb.finish();
    corpus.push(contract(
        "huff_one_selector_stub",
        Family::RawEdge,
        huff_code,
        &[huff_sig],
        &[],
        &[("0x0", false)],
        ProxyKind::None,
        None,
        None,
        false,
    ));

    // 23. Fallback-only ETH forwarder
    let mut cb = CodeBuilder::new();
    cb.push_u8(0x80);
    cb.push_u8(0x40);
    cb.op(0x52);
    cb.op(0x36); // CALLDATASIZE
    cb.op(0x15); // ISZERO
    cb.push_label("receive_eth");
    cb.op(0x57);
    cb.op(0x36);
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0x37); // CALLDATACOPY
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0x36);
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.push_u8(0x00);
    cb.op(0xf1); // CALL(gas, dst=0, value=0, ...)
    cb.op(0x50);
    cb.op(0x00);
    cb.label("receive_eth");
    cb.op(0x00);
    let forwarder_code = cb.finish();
    corpus.push(contract(
        "fallback_only_eth_forwarder",
        Family::RawEdge,
        forwarder_code,
        &[],
        &[],
        &[],
        ProxyKind::None,
        None,
        None,
        true,
    ));

    // 24. Empty/stateless pure math library (solc 0.8.20 metadata, no selectors)
    let mut cb = CodeBuilder::new();
    cb.push_u8(0x02);
    cb.push_u8(0x03);
    cb.op(0x01); // ADD
    cb.push_u8(0x00);
    cb.op(0x52); // MSTORE(0, 5)
    cb.push_u8(0x20);
    cb.push_u8(0x00);
    cb.op(0xf3); // RETURN 32 bytes
    let pure_math_code = cb.finish();
    corpus.push(contract(
        "pure_math_stateless_library",
        Family::RawEdge,
        append_solc_metadata(pure_math_code, 0, 8, 20),
        &[],
        &[],
        &[],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // 25. High-selector-count dispatcher (64 selectors)
    let high_sigs: Vec<String> = (0..64).map(|i| format!("route_{i}(uint256)")).collect();
    let high_sig_refs: Vec<&str> = high_sigs.iter().map(String::as_str).collect();
    let high_code = standard_solc_contract(&high_sig_refs, |cb, index, _| {
        if index % 8 == 0 {
            emit_solidity_mapping_sload(cb, 5, true);
        } else if index % 8 == 1 {
            emit_sload_slot(cb, 0, true);
        }
        emit_return_empty(cb);
    });
    corpus.push(contract_owned(
        "high_selector_count_64",
        Family::RawEdge,
        append_solc_metadata(high_code, 0, 8, 24),
        high_sigs.clone(),
        Vec::new(),
        vec![("0x0".to_string(), false), ("0x5".to_string(), true)],
        ProxyKind::None,
        None,
        Some(("solc".to_string(), "0.8.24".to_string())),
        false,
    ));

    // ===== Red-team edge patterns (26-30) =========================================

    // 26. EIP-7702 23-byte EOA delegation designator: 0xef0100 || 20-byte target
    let mut eip7702_code = vec![0xef, 0x01, 0x00];
    let eip7702_target = [0x42u8; 20];
    eip7702_code.extend_from_slice(&eip7702_target);
    assert_eq!(eip7702_code.len(), 23);
    corpus.push(contract(
        "proxy_eip7702_delegation",
        Family::ProxyFactory,
        eip7702_code,
        &[],
        &[],
        &[],
        ProxyKind::Eip7702Delegation,
        Some("0x4242424242424242424242424242424242424242"),
        None,
        false,
    ));

    // 27. Shanghai PUSH0 (0x5f) prologue + PUSH0-based CALLDATALOAD dispatcher
    let shanghai_sigs = ["setValue(uint256)", "getValue()", "version()"];
    let shanghai_selectors: Vec<[u8; 4]> = shanghai_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    cb.push0();
    cb.push0();
    cb.op(0x52); // MSTORE(0x00, 0x00) scratch init using PUSH0
    cb.push_u8(0x80);
    cb.push_u8(0x40);
    cb.op(0x52); // MSTORE(0x40, 0x80)
    cb.op(0x36); // CALLDATASIZE
    cb.push_u8(0x04);
    cb.op(0x10); // LT
    cb.push_label("revert");
    cb.op(0x57);
    cb.push0();
    cb.op(0x35); // CALLDATALOAD(0) using PUSH0
    cb.push_u8(0xe0);
    cb.op(0x1c); // SHR(224)
    for (index, selector) in shanghai_selectors.iter().enumerate() {
        cb.op(0x80);
        cb.push4(*selector);
        cb.op(0x14);
        cb.push_label(&body_label(index));
        cb.op(0x57);
    }
    cb.push_label("revert");
    cb.op(0x56);
    cb.label(&body_label(0));
    cb.push_u8(0x04);
    cb.op(0x35); // CALLDATALOAD(4) argument
    cb.push0();
    cb.op(0x55); // SSTORE(0, arg)
    cb.op(0x00);
    cb.label(&body_label(1));
    cb.push0();
    cb.op(0x54); // SLOAD(0)
    cb.op(0x50);
    cb.push0();
    cb.push0();
    cb.op(0xf3);
    cb.label(&body_label(2));
    cb.push0();
    cb.push0();
    cb.op(0xf3);
    cb.label("revert");
    cb.push0();
    cb.push0();
    cb.op(0xfd);
    let shanghai_code = cb.finish();
    assert!(
        shanghai_code.contains(&0x5f),
        "Shanghai fixture must use PUSH0"
    );
    corpus.push(contract(
        "shanghai_push0_calldataload",
        Family::SolidityLegacy,
        append_solc_metadata(shanghai_code, 0, 8, 20),
        &shanghai_sigs,
        &[],
        &[("0x0", false)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.20")),
        false,
    ));

    // 28. Truncated CBOR payload with corrupted big-endian length bytes (0x7fff)
    let malformed_sigs = ["checkpoint()", "ping()"];
    let mut malformed_code = standard_solc_contract(&malformed_sigs, |cb, index, _| match index {
        0 => {
            emit_sload_slot(cb, 0, true);
            emit_return_empty(cb);
        }
        _ => emit_stop(cb),
    });
    let mut truncated_cbor = Vec::new();
    truncated_cbor.push(0xa2); // CBOR map(2)
    truncated_cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    truncated_cbor.extend_from_slice(&[0x58, 0x22]); // claims 34-byte string...
    truncated_cbor.extend_from_slice(&[0x11; 10]); // ...but truncated to 10 bytes
    malformed_code.extend_from_slice(&truncated_cbor);
    malformed_code.extend_from_slice(&[0x7f, 0xff]); // corrupted length > 1024 sanity bound
    corpus.push(contract(
        "malformed_cbor_metadata_trailer",
        Family::RawEdge,
        malformed_code,
        &malformed_sigs,
        &[],
        &[("0x0", false)],
        ProxyKind::None,
        None,
        None,
        false,
    ));

    // 29. ERC-7201 namespaced storage + deeply nested mapping + custom errors (--via-ir)
    let erc7201_namespace = erc7201_slot("evm-atlas.storage.governance");
    let erc7201_slot_bytes = hex32(&erc7201_namespace);
    let erc7201_sigs = [
        "namespaceValue()",
        "setNamespaceValue(uint256)",
        "nestedAllowance(address,address)",
        "executeNamespaced(bytes)",
        "namespaceGuard()",
    ];
    let erc7201_code = binary_pivot_contract(&erc7201_sigs, |cb, index, _| match index {
        0 => {
            cb.push32(erc7201_slot_bytes);
            cb.op(0x54); // SLOAD(namespaced slot)
            cb.op(0x50);
            emit_return_empty(cb);
        }
        1 => {
            cb.push_u8(0x04);
            cb.op(0x35); // CALLDATALOAD(4) value
            cb.push32(erc7201_slot_bytes);
            cb.op(0x55); // SSTORE(namespaced slot, value)
            emit_event(cb, "NamespaceValueUpdated(bytes32)", 2);
            emit_stop(cb);
        }
        2 => {
            emit_nested_mapping_sload(cb, 9, true);
            emit_return_empty(cb);
        }
        3 => {
            emit_nested_mapping_sload(cb, 9, true);
            emit_scratch_custom_error(cb, "NamespaceUnauthorized(address)");
        }
        _ => {
            emit_scratch_custom_error(cb, "NamespaceLocked()");
        }
    });
    corpus.push(contract(
        "erc7201_namespaced_storage_errors",
        Family::SolidityViaIr,
        append_solc_metadata(erc7201_code, 0, 8, 24),
        &erc7201_sigs,
        &["NamespaceValueUpdated(bytes32)"],
        &[(erc7201_namespace.as_str(), false), ("0x9", true)],
        ProxyKind::None,
        None,
        Some(("solc", "0.8.24")),
        false,
    ));

    // 30. Adversarial duplicate-selector dispatcher + decoy PUSH4 constants
    let adv_sigs = ["ping()", "pong(uint256)"];
    let adv_selectors: Vec<[u8; 4]> = adv_sigs.iter().map(|s| sel4(s)).collect();
    let mut cb = CodeBuilder::new();
    emit_solc_dispatch_prefix_guard(&mut cb, "revert");
    cb.push0();
    cb.op(0x35);
    cb.push_u8(0xe0);
    cb.op(0x1c);
    // Duplicate comparison for the first selector (analysis must deduplicate).
    for (selector, body_index) in [
        (adv_selectors[0], 0usize),
        (adv_selectors[0], 0usize),
        (adv_selectors[1], 1usize),
    ] {
        cb.op(0x80);
        cb.push4(selector);
        cb.op(0x14);
        cb.push_label(&body_label(body_index));
        cb.op(0x57);
    }
    cb.push_label("revert");
    cb.op(0x56);
    cb.label(&body_label(0));
    emit_sload_slot(&mut cb, 0, true);
    emit_return_empty(&mut cb);
    cb.label(&body_label(1));
    cb.push_u8(0x04);
    cb.op(0x35);
    cb.op(0x50);
    emit_sload_slot(&mut cb, 1, true);
    emit_return_empty(&mut cb);
    emit_revert_tail(&mut cb);
    let adv_code = cb.finish();
    corpus.push(contract(
        "adversarial_duplicate_selector_dispatch",
        Family::RawEdge,
        adv_code,
        &adv_sigs,
        &[],
        &[("0x0", false), ("0x1", false)],
        ProxyKind::None,
        None,
        None,
        false,
    ));

    assert_eq!(corpus.len(), 30, "corpus must contain exactly 30 contracts");
    corpus
}

// ---------------------------------------------------------------------------
// Scoring & JSON scorecard
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SetScore {
    precision: f64,
    recall: f64,
    f1: f64,
    tp: usize,
    fp: usize,
    fn_count: usize,
}

fn round6(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

fn score_sets<T: Ord>(expected: &BTreeSet<T>, actual: &BTreeSet<T>) -> SetScore {
    let tp = expected.intersection(actual).count();
    let fp = actual.difference(expected).count();
    let fn_count = expected.difference(actual).count();
    let precision_denom = tp + fp;
    let recall_denom = tp + fn_count;
    // Precision/recall convention: both-empty scores 1.0; one-empty/one-non-empty scores 0.0.
    // Using explicit integer denominators avoids any 0/0 NaN path.
    let precision = if precision_denom == 0 {
        if recall_denom == 0 { 1.0 } else { 0.0 }
    } else {
        tp as f64 / precision_denom as f64
    };
    let recall = if recall_denom == 0 {
        if precision_denom == 0 { 1.0 } else { 0.0 }
    } else {
        tp as f64 / recall_denom as f64
    };
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };
    debug_assert!(precision.is_finite(), "precision must be finite");
    debug_assert!(recall.is_finite(), "recall must be finite");
    debug_assert!(f1.is_finite(), "F1 must be finite");
    SetScore {
        precision: round6(precision),
        recall: round6(recall),
        f1: round6(f1),
        tp,
        fp,
        fn_count,
    }
}

fn proxy_kind_str(kind: &ProxyKind) -> &'static str {
    match kind {
        ProxyKind::None => "none",
        ProxyKind::Eip1167MinimalProxy => "eip1167_minimal_proxy",
        ProxyKind::Eip7702Delegation => "eip7702_delegation",
        ProxyKind::Eip1967TransparentOrUups => "eip1967_transparent_or_uups",
        ProxyKind::Eip1967BeaconProxy => "eip1967_beacon_proxy",
        ProxyKind::Eip1822Uups => "eip1822_uups",
        ProxyKind::ZeppelinOsLegacyProxy => "zeppelin_os_legacy_proxy",
        ProxyKind::Eip2535Diamond => "eip2535_diamond",
        ProxyKind::CustomDelegatecallProxy => "custom_delegatecall_proxy",
    }
}

#[derive(Clone)]
struct ContractEvaluation {
    case: ContractCase,
    analysis: evm_re::ContractAnalysis,
    selector_score: SetScore,
    storage_score: SetScore,
    event_score: SetScore,
    proxy_ok: bool,
    proxy_target_ok: bool,
    compiler_ok: bool,
    fallback_ok: bool,
}

fn evaluate_case(case: &ContractCase) -> ContractEvaluation {
    let (analysis, _, _) = analyze_bytecode(&case.bytecode);
    let recovered_selectors: BTreeSet<String> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();
    let recovered_topics: BTreeSet<String> = analysis
        .dispatch
        .events
        .iter()
        .map(|e| e.topic0.clone())
        .collect();
    let recovered_storage: BTreeSet<(String, bool)> = analysis
        .symbolic
        .storage_slots
        .iter()
        .map(|s| (s.slot.clone(), s.is_mapping))
        .collect();
    let selector_score = score_sets(&case.expected_selectors(), &recovered_selectors);
    let storage_score = score_sets(&case.expected_storage(), &recovered_storage);
    let event_score = score_sets(&case.expected_topics(), &recovered_topics);
    let proxy_ok = analysis.proxy.kind == case.proxy_kind;
    let proxy_target_ok = analysis.proxy.static_target == case.proxy_target;
    let compiler_ok = analysis
        .metadata
        .as_ref()
        .and_then(|m| m.compiler.as_deref())
        == case.compiler.as_deref()
        && analysis
            .metadata
            .as_ref()
            .and_then(|m| m.compiler_version.as_deref())
            == case.compiler_version.as_deref();
    let fallback_ok = analysis.dispatch.has_fallback_or_receive == case.fallback;
    ContractEvaluation {
        case: case.clone(),
        analysis,
        selector_score,
        storage_score,
        event_score,
        proxy_ok,
        proxy_target_ok,
        compiler_ok,
        fallback_ok,
    }
}

fn evaluate_corpus(corpus: &[ContractCase]) -> Vec<ContractEvaluation> {
    corpus.iter().map(evaluate_case).collect()
}

fn macro_scores(
    evaluations: &[ContractEvaluation],
) -> (SetScore, SetScore, SetScore, f64, f64, f64) {
    let avg = |f: fn(&ContractEvaluation) -> f64| {
        round6(evaluations.iter().map(f).sum::<f64>() / evaluations.len() as f64)
    };
    let selector = SetScore {
        precision: avg(|e| e.selector_score.precision),
        recall: avg(|e| e.selector_score.recall),
        f1: avg(|e| e.selector_score.f1),
        tp: evaluations.iter().map(|e| e.selector_score.tp).sum(),
        fp: evaluations.iter().map(|e| e.selector_score.fp).sum(),
        fn_count: evaluations.iter().map(|e| e.selector_score.fn_count).sum(),
    };
    let storage = SetScore {
        precision: avg(|e| e.storage_score.precision),
        recall: avg(|e| e.storage_score.recall),
        f1: avg(|e| e.storage_score.f1),
        tp: evaluations.iter().map(|e| e.storage_score.tp).sum(),
        fp: evaluations.iter().map(|e| e.storage_score.fp).sum(),
        fn_count: evaluations.iter().map(|e| e.storage_score.fn_count).sum(),
    };
    let events = SetScore {
        precision: avg(|e| e.event_score.precision),
        recall: avg(|e| e.event_score.recall),
        f1: avg(|e| e.event_score.f1),
        tp: evaluations.iter().map(|e| e.event_score.tp).sum(),
        fp: evaluations.iter().map(|e| e.event_score.fp).sum(),
        fn_count: evaluations.iter().map(|e| e.event_score.fn_count).sum(),
    };
    let proxy_accuracy = avg(|e| if e.proxy_ok { 1.0 } else { 0.0 });
    let compiler_accuracy = avg(|e| if e.compiler_ok { 1.0 } else { 0.0 });
    let fallback_accuracy = avg(|e| if e.fallback_ok { 1.0 } else { 0.0 });
    (
        selector,
        storage,
        events,
        proxy_accuracy,
        compiler_accuracy,
        fallback_accuracy,
    )
}

fn set_score_json(score: &SetScore) -> serde_json::Value {
    serde_json::json!({
        "precision": score.precision,
        "recall": score.recall,
        "f1": score.f1,
        "tp": score.tp,
        "fp": score.fp,
        "fn": score.fn_count,
    })
}

fn build_scorecard_json(corpus: &[ContractCase]) -> String {
    build_scorecard_json_with_latency(corpus, None)
}

const LATENCY_BUDGET_MS: u64 = 5_000;

fn build_scorecard_json_with_latency(corpus: &[ContractCase], latency_ms: Option<f64>) -> String {
    let evaluations = evaluate_corpus(corpus);
    let (selector, storage, events, proxy_acc, compiler_acc, fallback_acc) =
        macro_scores(&evaluations);
    let contracts: Vec<serde_json::Value> = evaluations
        .iter()
        .map(|e| {
            let recovered_selectors: Vec<&str> = e
                .analysis
                .dispatch
                .functions
                .iter()
                .map(|f| f.selector.as_str())
                .collect();
            serde_json::json!({
                "name": e.case.name,
                "family": e.case.family.label(),
                "expected_selectors": e.case.expected_selectors(),
                "recovered_selectors": recovered_selectors,
                "selector_score": set_score_json(&e.selector_score),
                "storage_score": set_score_json(&e.storage_score),
                "event_score": set_score_json(&e.event_score),
                "proxy_expected": proxy_kind_str(&e.case.proxy_kind),
                "proxy_detected": proxy_kind_str(&e.analysis.proxy.kind),
                "proxy_ok": e.proxy_ok,
                "proxy_target_ok": e.proxy_target_ok,
                "compiler_expected": e.case.compiler,
                "compiler_expected_version": e.case.compiler_version,
                "compiler_detected": e.analysis.metadata.as_ref().and_then(|m| m.compiler.clone()),
                "compiler_detected_version": e.analysis.metadata.as_ref().and_then(|m| m.compiler_version.clone()),
                "compiler_ok": e.compiler_ok,
                "fallback_ok": e.fallback_ok,
            })
        })
        .collect();

    let latency_record = latency_ms.map(|ms| (ms * 1000.0).round() / 1000.0);
    let scorecard = serde_json::json!({
        "schema": "evm-atlas-decompiler-eval-scorecard-v1",
        "corpus_size": corpus.len(),
        "latency_budget_ms": LATENCY_BUDGET_MS,
        "latency_ms": latency_record,
        "macro": {
            "selector": set_score_json(&selector),
            "storage": set_score_json(&storage),
            "events": set_score_json(&events),
            "proxy_accuracy": proxy_acc,
            "compiler_accuracy": compiler_acc,
            "fallback_accuracy": fallback_acc,
        },
        "contracts": contracts,
    });
    serde_json::to_string_pretty(&scorecard).expect("serialize scorecard")
}

fn build_name_maps(
    corpus: &[ContractCase],
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut fn_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ev_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for case in corpus {
        for signature in &case.functions {
            fn_names
                .entry(selector_of(signature))
                .or_default()
                .push(signature.clone());
        }
        for event in &case.events {
            ev_names
                .entry(topic_of(event))
                .or_default()
                .push(event.clone());
        }
    }
    for values in fn_names.values_mut().chain(ev_names.values_mut()) {
        values.sort();
        values.dedup();
    }
    // Exercise the multi-candidate alternative-signature path deterministically.
    for values in fn_names.values_mut() {
        if values.len() == 1 {
            values.push(format!("{}_alt", values[0]));
        }
    }
    (fn_names, ev_names)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn parse_emitter_function_selectors(case_name: &str, emitted: &str) -> Vec<String> {
    let mut selectors = Vec::new();
    for line in emitted.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("function ") {
            let (_, after) = rest
                .split_once("selector=")
                .unwrap_or_else(|| panic!("function line missing selector in {case_name}: {line}"));
            let selector: String = after
                .chars()
                .take_while(|c| c.is_ascii_hexdigit() || *c == 'x')
                .collect();
            assert!(
                selector.starts_with("0x") && selector.len() == 10,
                "malformed selector `{selector}` in {case_name}: {line}"
            );
            selectors.push(selector);
        }
    }
    selectors
}

fn assert_emitter_syntax_and_security(case_name: &str, emitted: &str) {
    let bytes = emitted.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<u8> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            assert!(closed, "unterminated block comment in {case_name}");
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                assert!(c != b'\n', "unterminated string literal in {case_name}");
                i += 1;
            }
            assert!(closed, "unterminated string literal in {case_name}");
            continue;
        }
        match b {
            b'{' | b'(' | b'[' => stack.push(b),
            b'}' | b')' | b']' => {
                let expected = match b {
                    b'}' => b'{',
                    b')' => b'(',
                    b']' => b'[',
                    _ => unreachable!(),
                };
                assert_eq!(
                    stack.pop(),
                    Some(expected),
                    "mismatched delimiter `{}` in {case_name}",
                    b as char
                );
            }
            _ => {}
        }
        i += 1;
    }
    assert!(
        stack.is_empty(),
        "unclosed delimiters {stack:?} in {case_name}"
    );
    for needle in ["Some(", "None", "Err(", "Ok(", "0x0x"] {
        assert!(
            !emitted.contains(needle),
            "emitter leak `{needle}` in {case_name}"
        );
    }
    assert!(
        !emitted
            .chars()
            .any(|c| matches!(c as u32, 0x00..=0x08 | 0x0b..=0x1f | 0x7f)),
        "raw control character in emitter output for {case_name}"
    );
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for selector in parse_emitter_function_selectors(case_name, emitted) {
        *counts.entry(selector).or_default() += 1;
    }
    for (selector, count) in counts {
        assert_eq!(
            count, 1,
            "duplicate function definition for selector {selector} in {case_name}"
        );
    }
}

#[test]
fn corpus_has_30_unique_contracts_across_all_families() {
    let corpus = build_corpus();
    assert_eq!(corpus.len(), 30);
    let names: BTreeSet<&str> = corpus.iter().map(|c| c.name).collect();
    assert_eq!(names.len(), 30, "contract names must be unique");
    let count = |family: Family| corpus.iter().filter(|c| c.family == family).count();
    assert_eq!(count(Family::SolidityLegacy), 8);
    assert_eq!(count(Family::SolidityViaIr), 5);
    assert_eq!(count(Family::Vyper), 5);
    assert_eq!(count(Family::ProxyFactory), 6);
    assert_eq!(count(Family::RawEdge), 6);
    let total_functions: usize = corpus.iter().map(|c| c.functions.len()).sum();
    assert!(total_functions >= 100, "corpus should cover many selectors");
}

fn assert_family_ground_truth(family: Family) {
    let corpus = build_corpus();
    let cases: Vec<&ContractCase> = corpus.iter().filter(|c| c.family == family).collect();
    assert!(!cases.is_empty());
    for case in cases {
        let eval = evaluate_case(case);
        let expected = case.expected_selectors();
        let actual: BTreeSet<String> = eval
            .analysis
            .dispatch
            .functions
            .iter()
            .map(|f| f.selector.clone())
            .collect();
        assert_eq!(
            actual,
            expected,
            "selector mismatch for {} ({})",
            case.name,
            family.label()
        );
        let expected_topics = case.expected_topics();
        let actual_topics: BTreeSet<String> = eval
            .analysis
            .dispatch
            .events
            .iter()
            .map(|e| e.topic0.clone())
            .collect();
        assert_eq!(
            actual_topics, expected_topics,
            "event mismatch for {}",
            case.name
        );
        assert!(eval.proxy_ok, "proxy kind mismatch for {}", case.name);
        assert!(
            eval.proxy_target_ok,
            "proxy target mismatch for {}",
            case.name
        );
        assert_eq!(
            eval.analysis
                .metadata
                .as_ref()
                .and_then(|m| m.compiler.as_deref()),
            case.compiler.as_deref(),
            "compiler mismatch for {}",
            case.name
        );
        assert_eq!(
            eval.analysis
                .metadata
                .as_ref()
                .and_then(|m| m.compiler_version.as_deref()),
            case.compiler_version.as_deref(),
            "compiler version mismatch for {}",
            case.name
        );
        assert_eq!(
            eval.analysis.dispatch.has_fallback_or_receive, case.fallback,
            "fallback flag mismatch for {}",
            case.name
        );
    }
}

#[test]
fn solidity_legacy_contracts_match_ground_truth() {
    assert_family_ground_truth(Family::SolidityLegacy);
}

#[test]
fn solidity_via_ir_contracts_match_ground_truth() {
    assert_family_ground_truth(Family::SolidityViaIr);
}

#[test]
fn vyper_contracts_match_ground_truth() {
    assert_family_ground_truth(Family::Vyper);
}

#[test]
fn proxy_and_factory_contracts_match_ground_truth() {
    assert_family_ground_truth(Family::ProxyFactory);
}

#[test]
fn raw_assembly_and_edge_contracts_match_ground_truth() {
    assert_family_ground_truth(Family::RawEdge);
}

#[test]
fn every_contract_recovers_exact_selector_set() {
    let corpus = build_corpus();
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let expected = case.expected_selectors();
        let actual: BTreeSet<String> = analysis
            .dispatch
            .functions
            .iter()
            .map(|f| f.selector.clone())
            .collect();
        assert_eq!(
            actual, expected,
            "exact selector set failed for {}",
            case.name
        );
        assert!(
            analysis
                .dispatch
                .functions
                .iter()
                .all(|f| f.selector.len() == 10),
            "selector format must be 0x + 8 hex for {}",
            case.name
        );
    }
}

#[test]
fn macro_selector_f1_floor_and_all_proxy_detection_exact() {
    let corpus = build_corpus();
    let evaluations = evaluate_corpus(&corpus);
    let (selector, storage, events, proxy_acc, compiler_acc, fallback_acc) =
        macro_scores(&evaluations);
    assert!(
        selector.f1 >= 0.95,
        "selector macro-F1 floor failed: {}",
        selector.f1
    );
    assert_eq!(selector.precision, 1.0, "selector macro precision");
    assert_eq!(selector.recall, 1.0, "selector macro recall");
    assert_eq!(proxy_acc, 1.0, "proxy detection accuracy must be 100%");
    assert_eq!(compiler_acc, 1.0, "compiler metadata accuracy must be 100%");
    assert_eq!(
        fallback_acc, 1.0,
        "fallback detection accuracy must be 100%"
    );
    assert!(
        storage.f1 >= 0.95,
        "storage macro-F1 below floor: {}",
        storage.f1
    );
    assert!(
        events.f1 >= 0.95,
        "events macro-F1 below floor: {}",
        events.f1
    );
    assert_eq!(events.precision, 1.0);
    assert_eq!(events.recall, 1.0);
    assert_eq!(
        storage.fp, 0,
        "storage analysis should not hallucinate slots"
    );
}

#[test]
fn proxy_detection_is_exact_and_static_targets_match() {
    let corpus = build_corpus();
    let proxies = [
        "proxy_eip1167_minimal",
        "proxy_eip7702_delegation",
        "proxy_eip1967_transparent_uups",
        "proxy_eip1822_proxiable",
        "proxy_eip2535_diamond",
        "factory_create2_clones",
    ];
    for name in proxies {
        let case = corpus
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing proxy case {name}"));
        let eval = evaluate_case(case);
        assert_eq!(
            eval.analysis.proxy.kind, case.proxy_kind,
            "proxy kind for {name}"
        );
        assert_eq!(
            eval.analysis.proxy.static_target, case.proxy_target,
            "static proxy target for {name}"
        );
    }
    // EIP-1967 proxy should expose both impl + admin slots to probe.
    let case = corpus
        .iter()
        .find(|c| c.name == "proxy_eip1967_transparent_uups")
        .expect("proxy case");
    let (analysis, _, _) = analyze_bytecode(&case.bytecode);
    assert!(analysis.proxy.has_delegatecall);
    assert!(
        analysis
            .proxy
            .slots_to_probe
            .iter()
            .any(|s| s == EIP1967_IMPL_SLOT)
    );
    assert!(
        analysis
            .proxy
            .slots_to_probe
            .iter()
            .any(|s| s == EIP1967_ADMIN_SLOT)
    );
    // EIP-2535 diamond must identify the facets() selector.
    assert_eq!(selector_of("facets()"), "0x7a0ed627");
}

#[test]
fn compiler_metadata_recovery_is_exact_across_families() {
    let corpus = build_corpus();
    let mut recovered_vyper = 0usize;
    let mut recovered_solc = 0usize;
    let mut recovered_none = 0usize;
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let meta = analysis.metadata.as_ref();
        assert_eq!(
            meta.and_then(|m| m.compiler.as_deref()),
            case.compiler.as_deref(),
            "compiler family for {}",
            case.name
        );
        assert_eq!(
            meta.and_then(|m| m.compiler_version.as_deref()),
            case.compiler_version.as_deref(),
            "compiler version for {}",
            case.name
        );
        match case.compiler.as_deref() {
            Some("solc") => recovered_solc += 1,
            Some("vyper") => recovered_vyper += 1,
            None => recovered_none += 1,
            other => panic!("unexpected compiler label {other:?}"),
        }
        if case.compiler.as_deref() == Some("vyper") {
            assert!(meta.is_some(), "vyper metadata missing for {}", case.name);
            assert!(
                meta.expect("vyper meta").tail_len >= 6,
                "vyper CBOR tail length for {}",
                case.name
            );
        }
    }
    assert_eq!(recovered_vyper, 5);
    assert_eq!(recovered_solc, 19);
    assert_eq!(recovered_none, 6);
}

#[test]
fn storage_and_event_recovery_metrics() {
    let corpus = build_corpus();
    let evaluations = evaluate_corpus(&corpus);
    // Static/Solidity mappings and events are recovered exactly; Vyper's
    // keccak256(slot, key) mapping is still an open recall gap captured by the scorecard.
    let vyper_mapping = evaluations
        .iter()
        .find(|e| e.case.name == "vyper_0_4_keccak_mapping")
        .expect("vyper mapping case");
    assert!(
        vyper_mapping.storage_score.recall < 1.0,
        "benchmark should surface the current Vyper mapping-layout gap"
    );
    assert_eq!(vyper_mapping.storage_score.fp, 0);
    for eval in &evaluations {
        if eval.case.name != "vyper_0_4_keccak_mapping" {
            assert_eq!(
                eval.storage_score.f1, 1.0,
                "storage F1 should be perfect for {}",
                eval.case.name
            );
        }
        assert_eq!(
            eval.event_score.f1, 1.0,
            "event F1 should be perfect for {}",
            eval.case.name
        );
    }
}

#[test]
fn emitter_balanced_delimiters_for_all_30_contracts() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let emitted = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        assert_emitter_syntax_and_security(case.name, &emitted);
        let opens = emitted.chars().filter(|&c| c == '{').count();
        assert!(
            opens >= 1,
            "emitted contract body missing for {}",
            case.name
        );
        let parsed_functions = parse_emitter_function_selectors(case.name, &emitted);
        assert_eq!(
            parsed_functions.len(),
            analysis.dispatch.functions.len(),
            "emitter function definition count mismatch for {}",
            case.name
        );
    }
}

#[test]
fn emitter_has_no_debug_leaks_or_control_characters() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    let empty_fn = BTreeMap::new();
    let empty_ev = BTreeMap::new();
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        for emitted in [
            emit_solidity_skeleton(&analysis, &fn_names, &ev_names),
            emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev),
        ] {
            assert_emitter_syntax_and_security(case.name, &emitted);
            assert!(
                !emitted.contains("Some(")
                    && !emitted.contains("None")
                    && !emitted.contains("0x0x"),
                "Rust Debug leak in emitter output for {}",
                case.name
            );
            assert!(
                !emitted.contains("Ok(") && !emitted.contains("Err("),
                "Result Debug leak in emitter output for {}",
                case.name
            );
            assert!(
                !emitted
                    .chars()
                    .any(|c| matches!(c as u32, 0x00..=0x08 | 0x0b..=0x1f)),
                "control character in emitter output for {}",
                case.name
            );
        }
    }
}

#[test]
fn emitter_contains_every_recovered_selector() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    let empty_fn = BTreeMap::new();
    let empty_ev = BTreeMap::new();
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let named = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        let unresolved = emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev);
        for function in &analysis.dispatch.functions {
            assert!(
                named.contains(&function.selector),
                "named emitter output missing selector {} for {}",
                function.selector,
                case.name
            );
            assert!(
                unresolved.contains(&function.selector),
                "unresolved emitter output missing selector {} for {}",
                function.selector,
                case.name
            );
        }
        for event in &analysis.dispatch.events {
            assert!(
                named.contains(&event.topic0),
                "named emitter output missing topic0 {} for {}",
                event.topic0,
                case.name
            );
        }
    }
}

#[test]
fn analysis_and_emitter_are_byte_identical_across_repeated_runs() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    for case in &corpus {
        let (analysis_a, insns_a, cfg_a) = analyze_bytecode(&case.bytecode);
        let (analysis_b, insns_b, cfg_b) = analyze_bytecode(&case.bytecode);
        assert_eq!(analysis_a.codehash, analysis_b.codehash);
        assert_eq!(analysis_a.instruction_count, analysis_b.instruction_count);
        assert_eq!(insns_a.len(), insns_b.len());
        assert_eq!(cfg_a.blocks.len(), cfg_b.blocks.len());
        assert_eq!(
            serde_json::to_string(&analysis_a).expect("serialize a"),
            serde_json::to_string(&analysis_b).expect("serialize b"),
            "analysis determinism failed for {}",
            case.name
        );
        let emitted_a = emit_solidity_skeleton(&analysis_a, &fn_names, &ev_names);
        let emitted_b = emit_solidity_skeleton(&analysis_b, &fn_names, &ev_names);
        let emitted_c = emit_solidity_skeleton(&analysis_a, &fn_names, &ev_names);
        assert_eq!(
            emitted_a, emitted_b,
            "emitter determinism failed for {}",
            case.name
        );
        assert_eq!(
            emitted_a, emitted_c,
            "emitter repeat-run determinism failed for {}",
            case.name
        );
    }
}

#[test]
fn json_scorecard_is_deterministic_valid_and_exported() {
    let corpus = build_corpus();
    let first = build_scorecard_json(&corpus);
    let second = build_scorecard_json(&corpus);
    assert_eq!(first, second, "scorecard JSON must be byte-deterministic");

    let parsed: serde_json::Value = serde_json::from_str(&first).expect("valid scorecard JSON");
    assert_eq!(parsed["schema"], "evm-atlas-decompiler-eval-scorecard-v1");
    assert_eq!(parsed["corpus_size"], 30);
    assert_eq!(parsed["latency_budget_ms"], LATENCY_BUDGET_MS);
    assert!(parsed["latency_ms"].is_null());
    assert_eq!(
        parsed["contracts"]
            .as_array()
            .expect("contracts array")
            .len(),
        30
    );
    assert!(parsed["macro"]["selector"]["f1"].as_f64().expect("f1") >= 0.95);
    assert_eq!(parsed["macro"]["proxy_accuracy"], 1.0);
    assert_eq!(parsed["macro"]["compiler_accuracy"], 1.0);

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).expect("create scorecard directory");
    let path = dir.join("decompiler_eval_scorecard.json");
    std::fs::write(&path, &first).expect("write scorecard");
    let on_disk = std::fs::read_to_string(&path).expect("read scorecard");
    assert_eq!(on_disk, first);
}

#[test]
fn debug_latency_budget_is_generous_and_records_exact_ms_in_scorecard() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    // Warm up once to avoid counting first-touch allocation noise.
    for case in corpus.iter().take(1) {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let _ = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    }
    let start = Instant::now();
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let emitted = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        assert!(!emitted.is_empty());
    }
    let elapsed = start.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    assert!(
        elapsed < Duration::from_millis(LATENCY_BUDGET_MS),
        "30-contract analyze+emit debug latency budget exceeded: {elapsed:?} (budget {LATENCY_BUDGET_MS}ms)"
    );

    let json = build_scorecard_json_with_latency(&corpus, Some(elapsed_ms));
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("latency scorecard JSON");
    assert_eq!(parsed["corpus_size"], 30);
    assert_eq!(parsed["latency_budget_ms"], LATENCY_BUDGET_MS);
    let recorded = parsed["latency_ms"]
        .as_f64()
        .expect("latency_ms must be recorded as a number");
    assert!(recorded.is_finite() && recorded >= 0.0);
    assert!(recorded < LATENCY_BUDGET_MS as f64);
    assert!(
        (recorded - elapsed_ms).abs() <= 0.001,
        "latency_ms must record exact milliseconds (recorded={recorded}, measured={elapsed_ms})"
    );

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).expect("create latency scorecard directory");
    let path = dir.join("decompiler_eval_latency_scorecard.json");
    std::fs::write(&path, &json).expect("write latency scorecard");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read latency scorecard"),
        json
    );
}

#[test]
fn malformed_and_truncated_bytecode_never_panics() {
    let corpus = build_corpus();
    let empty_fn = BTreeMap::new();
    let empty_ev = BTreeMap::new();
    for case in &corpus {
        let len = case.bytecode.len();
        let mut cuts = vec![0usize, 1, 2, 3, len / 4, len / 2, len.saturating_sub(1)];
        cuts.sort_unstable();
        cuts.dedup();
        for cut in cuts {
            let (analysis, _, _) = analyze_bytecode(&case.bytecode[..cut.min(len)]);
            let emitted = emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev);
            assert!(
                emitted.contains("contract Contract_"),
                "emitter must still produce a skeleton for truncated {}",
                case.name
            );
        }
    }
    // Completely arbitrary bytes must also be handled without panics.
    for seed in 0u8..32 {
        let bytes: Vec<u8> = (0u8..128)
            .map(|i| i.wrapping_mul(37).wrapping_add(seed))
            .collect();
        let (analysis, _, _) = analyze_bytecode(&bytes);
        let emitted = emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev);
        assert!(emitted.contains("contract Contract_"));
    }
    // Single-byte inputs across the entire opcode space must also never panic.
    for byte in 0u8..=255 {
        let (analysis, _, _) = analyze_bytecode(&[byte]);
        let emitted = emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev);
        assert!(emitted.contains("contract Contract_"));
    }
}

#[test]
fn scorer_handles_empty_and_partial_edge_cases_without_nan() {
    let set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_string()).collect() };
    let empty = BTreeSet::<String>::new();

    let both_empty = score_sets(&empty, &empty);
    assert_eq!(both_empty.tp, 0);
    assert_eq!(both_empty.fp, 0);
    assert_eq!(both_empty.fn_count, 0);
    assert_eq!(both_empty.precision, 1.0);
    assert_eq!(both_empty.recall, 1.0);
    assert_eq!(both_empty.f1, 1.0);
    assert!(both_empty.f1.is_finite());

    let expected_nonempty = set(&["a", "b"]);
    let expected_empty_actual_nonempty = score_sets(&empty, &expected_nonempty);
    assert_eq!(expected_empty_actual_nonempty.tp, 0);
    assert_eq!(expected_empty_actual_nonempty.fp, 2);
    assert_eq!(expected_empty_actual_nonempty.fn_count, 0);
    assert_eq!(expected_empty_actual_nonempty.precision, 0.0);
    assert_eq!(expected_empty_actual_nonempty.recall, 0.0);
    assert_eq!(expected_empty_actual_nonempty.f1, 0.0);
    assert!(expected_empty_actual_nonempty.f1.is_finite());

    let nonempty_expected_actual_empty = score_sets(&expected_nonempty, &empty);
    assert_eq!(nonempty_expected_actual_empty.tp, 0);
    assert_eq!(nonempty_expected_actual_empty.fp, 0);
    assert_eq!(nonempty_expected_actual_empty.fn_count, 2);
    assert_eq!(nonempty_expected_actual_empty.precision, 0.0);
    assert_eq!(nonempty_expected_actual_empty.recall, 0.0);
    assert_eq!(nonempty_expected_actual_empty.f1, 0.0);
    assert!(nonempty_expected_actual_empty.f1.is_finite());

    let partial = score_sets(&expected_nonempty, &set(&["b", "c"]));
    assert_eq!(partial.tp, 1);
    assert_eq!(partial.fp, 1);
    assert_eq!(partial.fn_count, 1);
    assert_eq!(partial.precision, 0.5);
    assert_eq!(partial.recall, 0.5);
    assert_eq!(partial.f1, 0.5);

    let perfect_precision = score_sets(&expected_nonempty, &set(&["a"]));
    assert_eq!(perfect_precision.precision, 1.0);
    assert_eq!(perfect_precision.recall, 0.5);
    assert_eq!(perfect_precision.f1, 0.666667);

    let perfect_recall = score_sets(&expected_nonempty, &set(&["a", "b", "c"]));
    assert_eq!(perfect_recall.precision, 0.666667);
    assert_eq!(perfect_recall.recall, 1.0);
    assert_eq!(perfect_recall.f1, 0.8);

    // F1 must always equal the exact harmonic mean of the unrounded precision/recall.
    let exact = score_sets(&set(&["a", "b", "c"]), &set(&["a", "d"]));
    let expected_f1 =
        round6(2.0 * exact.precision * exact.recall / (exact.precision + exact.recall));
    assert_eq!(exact.f1, expected_f1);
    for score in [
        both_empty,
        expected_empty_actual_nonempty,
        nonempty_expected_actual_empty,
        partial,
        perfect_precision,
        perfect_recall,
        exact,
    ] {
        assert!(score.precision.is_finite());
        assert!(score.recall.is_finite());
        assert!(score.f1.is_finite());
    }
}

#[test]
fn ground_truth_selectors_and_topics_are_unique_and_well_formed() {
    let corpus = build_corpus();
    for case in &corpus {
        let expected = case.expected_selectors();
        assert_eq!(
            expected.len(),
            case.functions.len(),
            "duplicate expected selector signature in {}",
            case.name
        );
        for selector in &expected {
            assert!(
                selector.len() == 10
                    && selector.starts_with("0x")
                    && selector[2..]
                        .chars()
                        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "malformed expected selector `{selector}` in {}",
                case.name
            );
        }
        let topics = case.expected_topics();
        assert_eq!(
            topics.len(),
            case.events.len(),
            "duplicate expected event signature in {}",
            case.name
        );
        for topic in &topics {
            assert!(
                topic.len() == 66
                    && topic.starts_with("0x")
                    && topic[2..]
                        .chars()
                        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "malformed expected topic0 `{topic}` in {}",
                case.name
            );
        }
        let storage = case.expected_storage();
        assert_eq!(
            storage.len(),
            case.storage_slots.len(),
            "duplicate expected storage slot in {}",
            case.name
        );
    }

    // Canonical ERC-20 selector constants prove the fixture encodes real ABI selectors,
    // not merely self-consistent synthetic hashes.
    for (signature, canonical_selector) in [
        ("totalSupply()", "0x18160ddd"),
        ("balanceOf(address)", "0x70a08231"),
        ("transfer(address,uint256)", "0xa9059cbb"),
        ("transferFrom(address,address,uint256)", "0x23b872dd"),
        ("approve(address,uint256)", "0x095ea7b3"),
        ("allowance(address,address)", "0xdd62ed3e"),
    ] {
        assert_eq!(
            selector_of(signature),
            canonical_selector,
            "canonical ERC-20 selector for {signature}"
        );
    }
    let erc20 = corpus
        .iter()
        .find(|c| c.name == "erc20_solc_0_5")
        .expect("ERC-20 contract");
    let erc20_expected = erc20.expected_selectors();
    for canonical_selector in [
        "0x18160ddd",
        "0x70a08231",
        "0xa9059cbb",
        "0x23b872dd",
        "0x095ea7b3",
        "0xdd62ed3e",
    ] {
        assert!(erc20_expected.contains(canonical_selector));
    }
    assert_eq!(selector_of("ownerOf(uint256)"), "0x6352211e");

    // The high-selector corpus entry must really dispatch 64 distinct selectors.
    let high = corpus
        .iter()
        .find(|c| c.name == "high_selector_count_64")
        .expect("64-selector contract");
    assert_eq!(high.functions.len(), 64);
    assert_eq!(high.expected_selectors().len(), 64);
    let eval = evaluate_case(high);
    assert_eq!(eval.selector_score.tp, 64);
    assert_eq!(eval.selector_score.fp, 0);
    assert_eq!(eval.selector_score.fn_count, 0);
    assert_eq!(eval.selector_score.f1, 1.0);
}

#[test]
fn new_edge_contracts_match_ground_truth() {
    let corpus = build_corpus();
    let edge_names = [
        "proxy_eip7702_delegation",
        "shanghai_push0_calldataload",
        "malformed_cbor_metadata_trailer",
        "erc7201_namespaced_storage_errors",
        "adversarial_duplicate_selector_dispatch",
    ];
    for name in edge_names {
        let case = corpus
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing edge contract {name}"));
        let eval = evaluate_case(case);
        let actual: BTreeSet<String> = eval
            .analysis
            .dispatch
            .functions
            .iter()
            .map(|f| f.selector.clone())
            .collect();
        assert_eq!(
            actual,
            case.expected_selectors(),
            "selector mismatch for {name}"
        );
        let actual_topics: BTreeSet<String> = eval
            .analysis
            .dispatch
            .events
            .iter()
            .map(|e| e.topic0.clone())
            .collect();
        assert_eq!(
            actual_topics,
            case.expected_topics(),
            "event mismatch for {name}"
        );
        assert_eq!(eval.selector_score.f1, 1.0, "selector F1 for {name}");
        assert_eq!(eval.storage_score.f1, 1.0, "storage F1 for {name}");
        assert_eq!(eval.event_score.f1, 1.0, "event F1 for {name}");
        assert!(eval.proxy_ok, "proxy kind mismatch for {name}");
        assert!(eval.proxy_target_ok, "proxy target mismatch for {name}");
        assert!(eval.compiler_ok, "compiler mismatch for {name}");
        assert!(eval.fallback_ok, "fallback mismatch for {name}");
    }
}

#[test]
fn standard_proxy_byte_patterns_are_exact() {
    let corpus = build_corpus();
    let case = |name: &str| -> &ContractCase {
        corpus
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing proxy case {name}"))
    };

    let minimal = case("proxy_eip1167_minimal");
    assert_eq!(minimal.bytecode.len(), 45);
    assert_eq!(
        &minimal.bytecode[..10],
        &[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]
    );
    assert_eq!(
        &minimal.bytecode[30..],
        &[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3
        ]
    );
    assert!(minimal.bytecode[10..30].iter().all(|&b| b == 0x42));
    let eval = evaluate_case(minimal);
    assert_eq!(eval.analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(
        eval.analysis.proxy.static_target.as_deref(),
        Some("0x4242424242424242424242424242424242424242")
    );

    let eip7702 = case("proxy_eip7702_delegation");
    assert_eq!(eip7702.bytecode.len(), 23);
    assert_eq!(&eip7702.bytecode[..3], &[0xef, 0x01, 0x00]);
    assert!(eip7702.bytecode[3..].iter().all(|&b| b == 0x42));
    let eval = evaluate_case(eip7702);
    assert_eq!(eval.analysis.proxy.kind, ProxyKind::Eip7702Delegation);
    assert_eq!(
        eval.analysis.proxy.static_target.as_deref(),
        Some("0x4242424242424242424242424242424242424242")
    );
    let (analysis, _, _) = analyze_bytecode(&eip7702.bytecode);
    let emitted = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert_emitter_syntax_and_security("proxy_eip7702_delegation", &emitted);

    let transparent = case("proxy_eip1967_transparent_uups");
    let impl_slot = hex32(EIP1967_IMPL_SLOT);
    let admin_slot = hex32(EIP1967_ADMIN_SLOT);
    assert!(
        transparent
            .bytecode
            .windows(32)
            .any(|w| w == impl_slot.as_slice())
    );
    assert!(
        transparent
            .bytecode
            .windows(32)
            .any(|w| w == admin_slot.as_slice())
    );
    let eval = evaluate_case(transparent);
    assert_eq!(
        eval.analysis.proxy.kind,
        ProxyKind::Eip1967TransparentOrUups
    );
    assert!(eval.analysis.proxy.has_delegatecall);

    let proxiable = case("proxy_eip1822_proxiable");
    let proxiable_slot = hex32(EIP1822_PROXIABLE_SLOT);
    assert!(
        proxiable
            .bytecode
            .windows(32)
            .any(|w| w == proxiable_slot.as_slice())
    );
    assert_eq!(proxiable.proxy_kind, ProxyKind::Eip1822Uups);
    assert_eq!(
        evaluate_case(proxiable).analysis.proxy.kind,
        ProxyKind::Eip1822Uups
    );

    let diamond = case("proxy_eip2535_diamond");
    let facets_selector = sel4("facets()");
    assert_eq!(facets_selector, [0x7a, 0x0e, 0xd6, 0x27]);
    assert!(diamond.bytecode.windows(4).any(|w| w == facets_selector));
    let eval = evaluate_case(diamond);
    assert_eq!(eval.analysis.proxy.kind, ProxyKind::Eip2535Diamond);
    assert!(eval.analysis.proxy.has_delegatecall);
}

#[test]
fn shanghai_and_via_ir_fixtures_use_expected_opcodes() {
    let corpus = build_corpus();
    let case = |name: &str| -> &ContractCase {
        corpus
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing opcode case {name}"))
    };

    let shanghai = case("shanghai_push0_calldataload");
    assert!(shanghai.bytecode.contains(&0x5f), "Shanghai uses PUSH0");
    assert!(
        shanghai.bytecode.contains(&0x35),
        "Shanghai fixture must CALLDATALOAD"
    );
    let eval = evaluate_case(shanghai);
    assert_eq!(eval.analysis.proxy.kind, ProxyKind::None);
    assert_eq!(eval.analysis.dispatch.functions.len(), 3);

    let pivot = case("via_ir_binary_pivot");
    assert!(pivot.bytecode.contains(&0x1c), "via-ir extracts via SHR");
    assert!(pivot.bytecode.contains(&0x10), "binary pivot uses LT");
    assert!(pivot.bytecode.contains(&0x5f), "via-ir uses PUSH0");

    let callvalue = case("via_ir_shared_callvalue_helper");
    assert!(callvalue.bytecode.contains(&0x34), "shared CALLVALUE guard");
    assert!(callvalue.bytecode.contains(&0x1c), "via-ir uses SHR");

    let scratch = case("via_ir_scratch_custom_errors");
    assert!(
        scratch.bytecode.contains(&0x1b),
        "custom error uses SHL(224)"
    );
    assert!(scratch.bytecode.contains(&0xfd), "custom error reverts");

    let cancun = case("via_ir_cancun_tload_mcopy");
    assert!(cancun.bytecode.contains(&0x5c), "Cancun TLOAD");
    assert!(cancun.bytecode.contains(&0x5d), "Cancun TSTORE");
    assert!(cancun.bytecode.contains(&0x5e), "Cancun MCOPY");

    let erc7201 = case("erc7201_namespaced_storage_errors");
    assert!(erc7201.bytecode.contains(&0x1c), "via-ir SHR selector");
    assert!(erc7201.bytecode.contains(&0x10), "binary pivot LT");
    assert!(erc7201.bytecode.contains(&0x1b), "custom error SHL");

    let vyper = case("vyper_0_4_keccak_mapping");
    let meta = analyze_bytecode(&vyper.bytecode).0.metadata;
    assert_eq!(
        meta.as_ref().and_then(|m| m.compiler.as_deref()),
        Some("vyper")
    );
    assert_eq!(
        meta.as_ref().and_then(|m| m.compiler_version.as_deref()),
        Some("0.4.0")
    );
    let vyper_mapping_pattern = [0x60, 0x00, 0x60, 0x00, 0x52, 0x33, 0x60, 0x20, 0x52];
    assert!(
        vyper
            .bytecode
            .windows(vyper_mapping_pattern.len())
            .any(|w| w == vyper_mapping_pattern),
        "Vyper mapping layout must keccak256(slot || key)"
    );
}

#[test]
fn malformed_cbor_metadata_recovers_gracefully_without_fake_metadata() {
    let corpus = build_corpus();
    let case = corpus
        .iter()
        .find(|c| c.name == "malformed_cbor_metadata_trailer")
        .expect("malformed metadata case");
    let (analysis, _, _) = analyze_bytecode(&case.bytecode);
    assert!(
        analysis.metadata.is_none(),
        "corrupted CBOR length must not be accepted"
    );
    assert_eq!(analysis.exec_len, case.bytecode.len());
    let eval = evaluate_case(case);
    assert_eq!(eval.selector_score.f1, 1.0);
    assert_eq!(eval.event_score.f1, 1.0);
    assert_eq!(eval.storage_score.f1, 1.0);
    let emitted = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert_emitter_syntax_and_security(case.name, &emitted);

    // Truncating or further corrupting the malformed trailer must stay panic-free.
    let len = case.bytecode.len();
    for cut in [
        len.saturating_sub(1),
        len.saturating_sub(2),
        len.saturating_sub(3),
    ] {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode[..cut]);
        let emitted = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
        assert_emitter_syntax_and_security("malformed_cbor_truncated", &emitted);
    }
    for corrupted_len in [[0x00, 0x04], [0x04, 0x01], [0xff, 0xff], [0x7f, 0xff]] {
        let mut bytes = case.bytecode.clone();
        let n = bytes.len();
        bytes[n - 2..].copy_from_slice(&corrupted_len);
        let (analysis, _, _) = analyze_bytecode(&bytes);
        let emitted = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
        assert_emitter_syntax_and_security("malformed_cbor_length", &emitted);
    }
}

#[test]
fn erc7201_namespaced_storage_and_custom_errors_are_exact() {
    let corpus = build_corpus();
    let case = corpus
        .iter()
        .find(|c| c.name == "erc7201_namespaced_storage_errors")
        .expect("ERC-7201 case");
    let expected_slot = erc7201_slot("evm-atlas.storage.governance");
    assert!(expected_slot.starts_with("0x") && expected_slot.len() == 66);
    assert_eq!(expected_slot, expected_slot.to_lowercase());
    let eval = evaluate_case(case);
    assert!(
        eval.analysis
            .symbolic
            .storage_slots
            .iter()
            .any(|s| s.slot == expected_slot && !s.is_mapping),
        "ERC-7201 namespaced slot missing"
    );
    assert!(
        eval.analysis
            .symbolic
            .storage_slots
            .iter()
            .any(|s| s.slot == "0x9" && s.is_mapping),
        "nested ERC-7201 mapping slot missing"
    );
    assert!(
        !eval
            .analysis
            .symbolic
            .storage_slots
            .iter()
            .any(|s| s.slot == "0x4" && !s.is_mapping),
        "scratch custom-error memory must not be reported as storage"
    );
    assert_eq!(eval.storage_score.tp, 2);
    assert_eq!(eval.storage_score.fp, 0);
    assert_eq!(eval.storage_score.fn_count, 0);
    assert_eq!(eval.event_score.f1, 1.0);
    assert_eq!(
        eval.analysis
            .dispatch
            .events
            .iter()
            .map(|e| e.topic0.clone())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([topic_of("NamespaceValueUpdated(bytes32)")])
    );
    let emitted = emit_solidity_skeleton(&eval.analysis, &BTreeMap::new(), &BTreeMap::new());
    assert_emitter_syntax_and_security(case.name, &emitted);
}

#[test]
fn adversarial_signature_maps_produce_clean_deterministic_emitter_output() {
    let corpus = build_corpus();
    let case = corpus
        .iter()
        .find(|c| c.name == "adversarial_duplicate_selector_dispatch")
        .expect("adversarial dispatch case");
    let (analysis, _, _) = analyze_bytecode(&case.bytecode);
    let empty_fn = BTreeMap::new();
    let empty_ev = BTreeMap::new();

    let mut malicious_fn: BTreeMap<String, Vec<String>> = BTreeMap::new();
    malicious_fn.insert(
        "0xdeadbeef".to_string(),
        vec![
            "evil() {\n\t\u{0007}\"".to_string(),
            "Some(Err(0x0x)) }".to_string(),
            "}; // wormhole".to_string(),
        ],
    );
    malicious_fn.insert(
        "not-a-selector".to_string(),
        vec!["/* unterminated comment".to_string()],
    );
    let mut malicious_ev: BTreeMap<String, Vec<String>> = BTreeMap::new();
    malicious_ev.insert(
        "0xdeadbeef".to_string(),
        vec!["Evil\u{0000}Event()".to_string()],
    );

    let malicious_out = emit_solidity_skeleton(&analysis, &malicious_fn, &malicious_ev);
    assert_emitter_syntax_and_security("adversarial_unknown_signature_map", &malicious_out);
    assert_eq!(
        malicious_out,
        emit_solidity_skeleton(&analysis, &malicious_fn, &malicious_ev),
        "emitter must be deterministic for adversarial maps"
    );
    for selector in case.expected_selectors() {
        assert!(
            malicious_out.contains(&selector),
            "unseen adversarial map must not hide selector {selector}"
        );
    }

    let empty_out = emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev);
    assert_emitter_syntax_and_security("adversarial_empty_signature_map", &empty_out);
    assert_eq!(
        empty_out,
        emit_solidity_skeleton(&analysis, &empty_fn, &empty_ev)
    );
    let mut clean_fn: BTreeMap<String, Vec<String>> = BTreeMap::new();
    clean_fn.insert(
        selector_of("ping()"),
        vec!["ping()".to_string(), "ping_alt()".to_string()],
    );
    let mut clean_ev: BTreeMap<String, Vec<String>> = BTreeMap::new();
    clean_ev.insert(topic_of("Pinged()"), vec!["Pinged()".to_string()]);
    let named_out = emit_solidity_skeleton(&analysis, &clean_fn, &clean_ev);
    assert_emitter_syntax_and_security("adversarial_clean_signature_map", &named_out);
    assert!(named_out.contains("function ping()"));
    assert_eq!(
        named_out,
        emit_solidity_skeleton(&analysis, &clean_fn, &clean_ev)
    );

    // Empty analysis plus adversarial maps must still emit only the safe skeleton.
    let (empty_analysis, _, _) = analyze_bytecode(&[]);
    let empty_contract_out = emit_solidity_skeleton(&empty_analysis, &malicious_fn, &malicious_ev);
    assert_emitter_syntax_and_security("adversarial_empty_contract", &empty_contract_out);
}

#[test]
fn emitter_never_emits_duplicate_function_definitions_for_same_selector() {
    let corpus = build_corpus();
    let (fn_names, ev_names) = build_name_maps(&corpus);
    for case in &corpus {
        let (analysis, _, _) = analyze_bytecode(&case.bytecode);
        let emitted = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        let selectors = parse_emitter_function_selectors(case.name, &emitted);
        assert_eq!(
            selectors.len(),
            analysis.dispatch.functions.len(),
            "function definition count mismatch for {}",
            case.name
        );
        let unique: BTreeSet<&str> = selectors.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            selectors.len(),
            "duplicate function definition for the same selector in {}",
            case.name
        );
    }

    let adversarial = corpus
        .iter()
        .find(|c| c.name == "adversarial_duplicate_selector_dispatch")
        .expect("adversarial dispatch case");
    let eval = evaluate_case(adversarial);
    assert_eq!(
        eval.analysis.dispatch.functions.len(),
        2,
        "duplicate selector branches must be deduplicated"
    );
    let emitted = emit_solidity_skeleton(&eval.analysis, &fn_names, &ev_names);
    let selectors = parse_emitter_function_selectors(adversarial.name, &emitted);
    assert_eq!(selectors.len(), 2);
    assert_eq!(
        selectors.into_iter().collect::<BTreeSet<_>>().len(),
        2,
        "each selector must have exactly one function definition"
    );
}

#[test]
fn scorecard_schema_and_per_contract_fields_are_complete() {
    let corpus = build_corpus();
    let json = build_scorecard_json(&corpus);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("scorecard JSON");
    let top_keys: BTreeSet<&str> = parsed
        .as_object()
        .expect("top-level object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_keys,
        BTreeSet::from([
            "schema",
            "corpus_size",
            "latency_budget_ms",
            "latency_ms",
            "macro",
            "contracts",
        ])
    );
    assert_eq!(parsed["schema"], "evm-atlas-decompiler-eval-scorecard-v1");
    assert_eq!(parsed["corpus_size"], 30);
    assert_eq!(parsed["latency_budget_ms"], LATENCY_BUDGET_MS);
    for metric in ["selector", "storage", "events"] {
        for field in ["precision", "recall", "f1", "tp", "fp", "fn"] {
            assert!(
                parsed["macro"][metric].get(field).is_some(),
                "macro.{metric}.{field} missing"
            );
        }
        for score_field in ["precision", "recall", "f1"] {
            let value = parsed["macro"][metric][score_field]
                .as_f64()
                .unwrap_or_else(|| panic!("macro.{metric}.{score_field} must be numeric"));
            assert!(
                value.is_finite(),
                "macro.{metric}.{score_field} must be finite"
            );
        }
    }
    let contracts = parsed["contracts"].as_array().expect("contracts array");
    assert_eq!(contracts.len(), 30);
    for contract in contracts {
        for field in [
            "name",
            "family",
            "expected_selectors",
            "recovered_selectors",
            "selector_score",
            "storage_score",
            "event_score",
            "proxy_expected",
            "proxy_detected",
            "proxy_ok",
            "proxy_target_ok",
            "compiler_expected",
            "compiler_expected_version",
            "compiler_detected",
            "compiler_detected_version",
            "compiler_ok",
            "fallback_ok",
        ] {
            assert!(contract.get(field).is_some(), "contract.{field} missing");
        }
        for score_key in ["selector_score", "storage_score", "event_score"] {
            for field in ["precision", "recall", "f1", "tp", "fp", "fn"] {
                assert!(
                    contract[score_key].get(field).is_some(),
                    "contract.{score_key}.{field} missing"
                );
            }
            for field in ["precision", "recall", "f1"] {
                assert!(
                    contract[score_key][field]
                        .as_f64()
                        .is_some_and(f64::is_finite),
                    "contract.{score_key}.{field} must be a finite number"
                );
            }
        }
    }
    assert_eq!(build_scorecard_json(&corpus), json);
}
