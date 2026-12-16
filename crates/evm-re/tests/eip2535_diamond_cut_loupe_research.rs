//! Stage-3 research auditor for EIP-2535 Diamonds.
//!
//! Self-contained, bounded, reachable-only and polarity-aware detectors for:
//! - Unprotected `diamondCut` upgrade (`diamondCut` = `0x1f931c1c`)
//! - Arbitrary `_init` `DELEGATECALL`
//! - Missing facet code-existence check
//! - Diamond fallback missing zero-facet revert
//!
//! Keccak-256 is used to verify every selector, event topic and the canonical
//! `LibDiamond` storage slot.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::metadata::strip_metadata;
use evm_re::selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

const SELECTOR_DIAMOND_CUT: [u8; 4] = [0x1f, 0x93, 0x1c, 0x1c];
const SELECTOR_FACETS: [u8; 4] = [0x7a, 0x0e, 0xd6, 0x27];
const SELECTOR_FACET_FUNCTION_SELECTORS: [u8; 4] = [0xad, 0xfc, 0xa1, 0x5e];
const SELECTOR_FACET_ADDRESSES: [u8; 4] = [0x52, 0xef, 0x6b, 0x2c];
const SELECTOR_FACET_ADDRESS: [u8; 4] = [0xcd, 0xff, 0xac, 0xc6];

const DIAMOND_CUT_SIGNATURE: &str = "diamondCut((address,uint8,bytes4[])[],address,bytes)";
const DIAMOND_CUT_EVENT_SIGNATURE: &str = "DiamondCut((address,uint8,bytes4[])[],address,bytes)";
const LIB_DIAMOND_STORAGE_KEY: &str = "diamond.standard.diamond.storage";

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn diamond_storage_slot() -> [u8; 32] {
    keccak256(LIB_DIAMOND_STORAGE_KEY.as_bytes())
}

fn hex32(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn hex4(bytes: &[u8; 4]) -> String {
    format!("0x{}", hex::encode(bytes))
}

// ---------------------------------------------------------------------------
// Minimal deterministic bytecode assembler (PUSH2 label fixups only).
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

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push2_label(&mut self, name: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0x00, 0x00]);
        self.fixups.push((pos, name.to_string()));
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&value);
    }

    fn push32(&mut self, value: &[u8; 32]) {
        self.op(0x7f);
        self.code.extend_from_slice(value);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.op(0x5f + bytes.len() as u8); // PUSH1..PUSH32
        self.code.extend_from_slice(bytes);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("unresolved label: {label}"));
            assert!(target <= u16::MAX as usize);
            self.code[*pos] = (target >> 8) as u8;
            self.code[*pos + 1] = target as u8;
        }
        self.code
    }
}

fn emit_load_cd_word(asm: &mut Asm, offset: u8) {
    asm.push1(offset);
    asm.op(0x35); // CALLDATALOAD
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], &str)], fallback: &str) {
    asm.push1(0x00);
    asm.op(0x35); // CALLDATALOAD
    asm.push1(0xe0);
    asm.op(0x1c); // SHR -> selector
    for (selector, label) in entries {
        asm.op(0x80); // DUP1
        asm.push4(*selector);
        asm.op(0x14); // EQ
        asm.push2_label(label);
        asm.op(0x57); // JUMPI
    }
    asm.op(0x50); // POP selector
    asm.push2_label(fallback);
    asm.op(0x56); // JUMP
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardMode {
    Valid,
    Missing,
    Inverted,
    InvertedGt,
    NonDominating,
}

fn with_non_dominating<F>(asm: &mut Asm, prefix: &str, emit_guard: F)
where
    F: FnOnce(&mut Asm, &str),
{
    let branch_label = format!("{prefix}_nd_branch");
    let merge_label = format!("{prefix}_nd_merge");
    emit_load_cd_word(asm, 0x00);
    asm.push1(0x2a);
    asm.op(0x14); // EQ
    asm.push2_label(&branch_label);
    asm.op(0x57); // JUMPI
    asm.push2_label(&merge_label);
    asm.op(0x56); // JUMP
    asm.label(&branch_label);
    asm.op(0x5b);
    emit_guard(asm, &format!("{prefix}_nd"));
    asm.push2_label(&merge_label);
    asm.op(0x56);
    asm.label(&merge_label);
    asm.op(0x5b);
}

fn emit_owner_guard(asm: &mut Asm, mode: GuardMode, prefix: &str) {
    match mode {
        GuardMode::Missing => {}
        GuardMode::NonDominating => {
            with_non_dominating(asm, prefix, |a, p| {
                emit_owner_guard(a, GuardMode::Valid, p);
            });
        }
        GuardMode::Valid => {
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            asm.push32(&diamond_storage_slot());
            asm.op(0x54); // SLOAD owner
            asm.op(0x33); // CALLER
            asm.op(0x14); // EQ
            asm.push2_label(&ok_label);
            asm.op(0x57); // JUMPI to ok when equal
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd); // REVERT
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        GuardMode::Inverted | GuardMode::InvertedGt => {
            // Owner equality jumps to REVERT, non-owner falls through -> inverted.
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            asm.push32(&diamond_storage_slot());
            asm.op(0x54);
            asm.op(0x33);
            asm.op(0x14);
            asm.push2_label(&revert_label);
            asm.op(0x57);
            asm.push2_label(&ok_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
    }
}

fn emit_const_owner_guard(asm: &mut Asm, owner_immediate: &[u8], prefix: &str) {
    let ok_label = format!("{prefix}_ok");
    asm.push_bytes(owner_immediate);
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.push2_label(&ok_label);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label(&ok_label);
    asm.op(0x5b);
}

fn emit_origin_guard(asm: &mut Asm, prefix: &str) {
    let ok_label = format!("{prefix}_ok");
    asm.op(0x32); // ORIGIN (must never count as CALLER auth)
    asm.push32(&diamond_storage_slot());
    asm.op(0x54); // SLOAD
    asm.op(0x14); // EQ
    asm.push2_label(&ok_label);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label(&ok_label);
    asm.op(0x5b);
}

fn emit_extcodesize_guard(
    asm: &mut Asm,
    cd_offset: u8,
    mode: GuardMode,
    prefix: &str,
    gt_zero: bool,
) {
    match mode {
        GuardMode::Missing => {}
        GuardMode::NonDominating => {
            with_non_dominating(asm, prefix, |a, p| {
                emit_extcodesize_guard(a, cd_offset, GuardMode::Valid, p, gt_zero);
            });
        }
        GuardMode::Valid if gt_zero => {
            // GT(EXTCODESIZE(addr), 0) -> OK, otherwise revert.
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            asm.push0();
            emit_load_cd_word(asm, cd_offset);
            asm.op(0x3b); // EXTCODESIZE
            asm.op(0x11); // GT: top=size > second=0
            asm.push2_label(&ok_label);
            asm.op(0x57);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        GuardMode::Valid => {
            // ISZERO(EXTCODESIZE(addr)) -> REVERT.
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            emit_load_cd_word(asm, cd_offset);
            asm.op(0x3b); // EXTCODESIZE
            asm.op(0x15); // ISZERO
            asm.push2_label(&revert_label);
            asm.op(0x57);
            asm.push2_label(&ok_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        GuardMode::Inverted => {
            // ISZERO(EXTCODESIZE(addr)) -> OK (rejects real code, allows EOA).
            let ok_label = format!("{prefix}_ok");
            emit_load_cd_word(asm, cd_offset);
            asm.op(0x3b);
            asm.op(0x15);
            asm.push2_label(&ok_label);
            asm.op(0x57);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        GuardMode::InvertedGt => {
            // GT(EXTCODESIZE(addr), 0) -> REVERT (rejects real code, allows EOA).
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            asm.push0();
            emit_load_cd_word(asm, cd_offset);
            asm.op(0x3b);
            asm.op(0x11); // GT: top=size > second=0
            asm.push2_label(&revert_label);
            asm.op(0x57);
            asm.push2_label(&ok_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusMode {
    Valid,
    Missing,
    Inverted,
    NonDominating,
}

fn emit_delegatecall_status_check(asm: &mut Asm, mode: StatusMode, prefix: &str) {
    match mode {
        StatusMode::Missing => {
            asm.op(0x50); // POP ok
        }
        StatusMode::Valid => {
            // ISZERO(ok) -> REVERT.
            let ok_label = format!("{prefix}_ok");
            let revert_label = format!("{prefix}_rev");
            asm.op(0x15); // ISZERO
            asm.push2_label(&revert_label);
            asm.op(0x57);
            asm.push2_label(&ok_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        StatusMode::Inverted => {
            // ISZERO(ok) -> OK; success reverts.
            let ok_label = format!("{prefix}_ok");
            asm.op(0x15);
            asm.push2_label(&ok_label);
            asm.op(0x57);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
        }
        StatusMode::NonDominating => {
            // Check status only on one branch; an unguarded path reaches STOP.
            let branch_label = format!("{prefix}_nd_branch");
            let merge_label = format!("{prefix}_nd_merge");
            let revert_label = format!("{prefix}_nd_rev");
            let ok_label = format!("{prefix}_nd_ok");
            emit_load_cd_word(asm, 0x00);
            asm.push1(0x2a);
            asm.op(0x14);
            asm.push2_label(&branch_label);
            asm.op(0x57);
            asm.push2_label(&merge_label);
            asm.op(0x56);
            asm.label(&branch_label);
            asm.op(0x5b);
            asm.op(0x15); // ISZERO(ok)
            asm.push2_label(&revert_label);
            asm.op(0x57);
            asm.push2_label(&ok_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(&ok_label);
            asm.op(0x5b);
            asm.push2_label(&merge_label);
            asm.op(0x56);
            asm.label(&merge_label);
            asm.op(0x5b);
            asm.op(0x50); // POP ok
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZeroFacetMode {
    ValidIsZero,
    Missing,
    InvertedIsZero,
    ValidEqZero,
    ValidBareTruthy,
    ValidPackedAndIsZero,
    ValidPackedAndBareTruthy,
    PackedAndMissing,
    PackedAndInvertedIsZero,
}

fn emit_fallback(asm: &mut Asm, mode: ZeroFacetMode) {
    asm.label("fallback");
    asm.op(0x5b); // JUMPDEST

    // Reserve delegatecall argument slots (retSize, retOffset, inSize, inOffset).
    asm.push0();
    asm.push0();
    asm.push0();
    asm.push0();

    // selector = calldataload(0) >> 224
    asm.push1(0x00);
    asm.op(0x35);
    asm.push1(0xe0);
    asm.op(0x1c);
    // selector << 224
    asm.push1(0xe0);
    asm.op(0x1b); // SHL: value=selector, shift=0xe0
    asm.push0();
    asm.op(0x52); // MSTORE(0, selector << 224)

    // mapping slot marker at memory 0x20
    asm.push32(&keccak256(b"evm-atlas.diamond.facets"));
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, marker)

    // slot = keccak256(memory[0..0x40])
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(offset=0, size=0x40)
    asm.op(0x54); // SLOAD -> facet (possibly packed word)

    let packed = matches!(
        mode,
        ZeroFacetMode::ValidPackedAndIsZero
            | ZeroFacetMode::ValidPackedAndBareTruthy
            | ZeroFacetMode::PackedAndMissing
            | ZeroFacetMode::PackedAndInvertedIsZero
    );
    if packed {
        // LibDiamond packs facetAddress in the low 160 bits of the mapping word.
        asm.push_bytes(&[0xffu8; 20]);
        asm.op(0x16); // AND(word, 0xffff...ffff) -> address
    }

    match mode {
        ZeroFacetMode::Missing | ZeroFacetMode::PackedAndMissing => {}
        ZeroFacetMode::ValidIsZero | ZeroFacetMode::ValidPackedAndIsZero => {
            let ok_label = "fb_zero_ok";
            asm.op(0x80); // DUP1 facet
            asm.op(0x15); // ISZERO
            asm.push2_label("fb_zero_rev");
            asm.op(0x57);
            asm.push2_label(ok_label);
            asm.op(0x56);
            asm.label("fb_zero_rev");
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(ok_label);
            asm.op(0x5b);
        }
        ZeroFacetMode::InvertedIsZero | ZeroFacetMode::PackedAndInvertedIsZero => {
            let ok_label = "fb_inv_ok";
            asm.op(0x80);
            asm.op(0x15);
            asm.push2_label(ok_label);
            asm.op(0x57);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(ok_label);
            asm.op(0x5b);
        }
        ZeroFacetMode::ValidEqZero => {
            let ok_label = "fb_eq_ok";
            asm.op(0x80);
            asm.push0();
            asm.op(0x14); // EQ(facet, 0)
            asm.push2_label("fb_eq_rev");
            asm.op(0x57);
            asm.push2_label(ok_label);
            asm.op(0x56);
            asm.label("fb_eq_rev");
            asm.op(0x5b);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(ok_label);
            asm.op(0x5b);
        }
        ZeroFacetMode::ValidBareTruthy | ZeroFacetMode::ValidPackedAndBareTruthy => {
            let ok_label = "fb_bare_ok";
            asm.op(0x80);
            asm.push2_label(ok_label);
            asm.op(0x57);
            asm.push0();
            asm.push0();
            asm.op(0xfd);
            asm.label(ok_label);
            asm.op(0x5b);
        }
    }

    asm.op(0x5a); // GAS
    asm.op(0xf4); // DELEGATECALL
    asm.op(0x50); // POP ok
    asm.op(0x00); // STOP
}

#[derive(Clone, Debug)]
struct DiamondConfig {
    owner: GuardMode,
    facet_check: GuardMode,
    facet_gt_zero: bool,
    facet_check_after_sstore: bool,
    owner_guard_after_sstore: bool,
    init_check: GuardMode,
    init_gt_zero: bool,
    init_guard_on_nonzero_branch: bool,
    status: StatusMode,
    include_delegatecall: bool,
    include_sstore: bool,
    emit_event: bool,
    fallback_zero: ZeroFacetMode,
    loupe_count: usize,
    decoy_owner_guard_in_other_function: bool,
}

impl Default for DiamondConfig {
    fn default() -> Self {
        Self {
            owner: GuardMode::Valid,
            facet_check: GuardMode::Valid,
            facet_gt_zero: false,
            facet_check_after_sstore: false,
            owner_guard_after_sstore: false,
            init_check: GuardMode::Valid,
            init_gt_zero: false,
            init_guard_on_nonzero_branch: false,
            status: StatusMode::Valid,
            include_delegatecall: true,
            include_sstore: true,
            emit_event: true,
            fallback_zero: ZeroFacetMode::ValidIsZero,
            loupe_count: 4,
            decoy_owner_guard_in_other_function: false,
        }
    }
}

fn build_diamond(cfg: &DiamondConfig) -> Vec<u8> {
    let mut asm = Asm::new();

    let mut entries: Vec<([u8; 4], &str)> = vec![(SELECTOR_DIAMOND_CUT, "diamondCut")];
    let loupe = [
        (SELECTOR_FACETS, "facets"),
        (SELECTOR_FACET_FUNCTION_SELECTORS, "facetFunctionSelectors"),
        (SELECTOR_FACET_ADDRESSES, "facetAddresses"),
        (SELECTOR_FACET_ADDRESS, "facetAddress"),
    ];
    for (sel, label) in loupe.iter().take(cfg.loupe_count) {
        entries.push((*sel, *label));
    }
    if cfg.decoy_owner_guard_in_other_function {
        entries.push(([0xa9, 0x05, 0x9c, 0xbb], "decoyTransfer"));
    }

    emit_dispatcher(&mut asm, &entries, "fallback");

    asm.label("diamondCut");
    asm.op(0x5b);
    if !cfg.owner_guard_after_sstore {
        emit_owner_guard(&mut asm, cfg.owner, "dc_owner");
    }
    if !cfg.facet_check_after_sstore {
        emit_extcodesize_guard(
            &mut asm,
            0x80,
            cfg.facet_check,
            "dc_facet",
            cfg.facet_gt_zero,
        );
    }
    if cfg.include_sstore {
        emit_load_cd_word(&mut asm, 0x80);
        asm.push1(0x01);
        asm.op(0x55); // SSTORE
    }
    if cfg.owner_guard_after_sstore {
        emit_owner_guard(&mut asm, cfg.owner, "dc_owner");
    }
    if cfg.facet_check_after_sstore {
        emit_extcodesize_guard(
            &mut asm,
            0x80,
            cfg.facet_check,
            "dc_facet",
            cfg.facet_gt_zero,
        );
    }
    if cfg.emit_event {
        asm.push32(&keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes()));
        asm.push0();
        asm.push0();
        asm.op(0xa1); // LOG1
    }
    if cfg.include_delegatecall {
        if cfg.init_guard_on_nonzero_branch {
            // if (_init == address(0)) skip the optional init DELEGATECALL entirely.
            emit_load_cd_word(&mut asm, 0x24);
            asm.op(0x15); // ISZERO(_init)
            asm.push2_label("dc_init_skip");
            asm.op(0x57);
        }
        emit_extcodesize_guard(&mut asm, 0x24, cfg.init_check, "dc_init", cfg.init_gt_zero);
        asm.push0();
        asm.push0();
        asm.push0();
        asm.push0();
        emit_load_cd_word(&mut asm, 0x24); // _init
        asm.op(0x5a); // GAS
        asm.op(0xf4); // DELEGATECALL
        emit_delegatecall_status_check(&mut asm, cfg.status, "dc_status");
        if cfg.init_guard_on_nonzero_branch {
            asm.label("dc_init_skip");
            asm.op(0x5b);
        }
    }
    asm.op(0x00); // STOP

    for (sel, label) in loupe.iter().take(cfg.loupe_count) {
        let _ = sel;
        asm.label(label);
        asm.op(0x5b);
        asm.push0();
        asm.push0();
        asm.op(0xf3); // RETURN
    }

    if cfg.decoy_owner_guard_in_other_function {
        asm.label("decoyTransfer");
        asm.op(0x5b);
        emit_owner_guard(&mut asm, GuardMode::Valid, "decoy_owner");
        emit_load_cd_word(&mut asm, 0x80);
        asm.push1(0x02);
        asm.op(0x55); // SSTORE
        asm.op(0x00);
    }

    emit_fallback(&mut asm, cfg.fallback_zero);
    asm.finish()
}

fn build_plain_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let entries = [
        ([0xa9, 0x05, 0x9c, 0xbb], "transfer"),
        ([0x70, 0xa0, 0x82, 0x31], "balanceOf"),
        ([0x18, 0x16, 0x0d, 0xdd], "totalSupply"),
    ];
    emit_dispatcher(&mut asm, &entries, "erc_fallback");
    for label in ["transfer", "balanceOf", "totalSupply"] {
        asm.label(label);
        asm.op(0x5b);
        asm.push0();
        asm.push0();
        asm.op(0xf3);
    }
    asm.label("erc_fallback");
    asm.op(0x5b);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.finish()
}

fn wrap_with_cbor_metadata(exec: &[u8], payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 0xff);
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.extend_from_slice(&[0x64]); // text(4)
    cbor.extend_from_slice(b"ipfs");
    if payload.len() < 24 {
        cbor.push(0x40 | payload.len() as u8);
    } else {
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
    }
    cbor.extend_from_slice(payload);
    let mut out = exec.to_vec();
    out.extend_from_slice(&cbor);
    let len = cbor.len() as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Symbolic expression tracking + bounded must-dataflow analysis.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    Caller,
    Origin,
    CalldataLoad(Box<Expr>),
    ExtCodeSize(Box<Expr>),
    Sload(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Shr(Box<Expr>, Box<Expr>),
    Shl(Box<Expr>, Box<Expr>),
    KeccakSig,
    Keccak,
    DelegateCallOk(usize),
    Unknown,
}

fn const_word(v: u64) -> Expr {
    let mut b = [0u8; 32];
    b[24..32].copy_from_slice(&v.to_be_bytes());
    Expr::Const(b)
}

fn as_u64(e: &Expr) -> Option<u64> {
    let Expr::Const(b) = e else {
        return None;
    };
    if b[..24].iter().any(|&x| x != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&b[24..]);
    Some(u64::from_be_bytes(tail))
}

fn is_zero_const(e: &Expr) -> bool {
    matches!(e, Expr::Const(b) if b.iter().all(|&x| x == 0))
}

/// Non-zero 160-bit address literal (PUSH15..PUSH20 and similar) usable as an immutable owner.
fn is_valid_owner_const(e: &Expr) -> bool {
    let Expr::Const(b) = e else {
        return false;
    };
    b[..12].iter().all(|&x| x == 0) && b[12..].iter().any(|&x| x != 0)
}

fn mk_bin(
    a: Expr,
    b: Expr,
    ctor: fn(Box<Expr>, Box<Expr>) -> Expr,
    fold: fn(u64, u64) -> u64,
) -> Expr {
    if let (Some(x), Some(y)) = (as_u64(&a), as_u64(&b)) {
        const_word(fold(x, y))
    } else {
        ctor(Box::new(a), Box::new(b))
    }
}

fn mk_eq(a: Expr, b: Expr) -> Expr {
    if let (Some(x), Some(y)) = (as_u64(&a), as_u64(&b)) {
        return const_word(u64::from(x == y));
    }
    Expr::Eq(Box::new(a), Box::new(b))
}

fn mk_iszero(a: Expr) -> Expr {
    if let Some(x) = as_u64(&a) {
        return const_word(u64::from(x == 0));
    }
    Expr::IsZero(Box::new(a))
}

fn contains_cd_offset(e: &Expr, offset: u64) -> bool {
    match e {
        Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::KeccakSig
        | Expr::Keccak
        | Expr::DelegateCallOk(_)
        | Expr::Unknown => false,
        Expr::CalldataLoad(inner) => {
            (as_u64(inner) == Some(offset)) || contains_cd_offset(inner, offset)
        }
        Expr::ExtCodeSize(a) | Expr::Sload(a) | Expr::IsZero(a) => contains_cd_offset(a, offset),
        Expr::Eq(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Sub(a, b)
        | Expr::Xor(a, b)
        | Expr::And(a, b)
        | Expr::Add(a, b)
        | Expr::Or(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b) => contains_cd_offset(a, offset) || contains_cd_offset(b, offset),
    }
}

fn contains_caller(e: &Expr) -> bool {
    match e {
        Expr::Caller => true,
        Expr::Const(_)
        | Expr::Origin
        | Expr::CalldataLoad(_)
        | Expr::KeccakSig
        | Expr::Keccak
        | Expr::DelegateCallOk(_)
        | Expr::Unknown => false,
        Expr::ExtCodeSize(a) | Expr::Sload(a) | Expr::IsZero(a) => contains_caller(a),
        Expr::Eq(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Sub(a, b)
        | Expr::Xor(a, b)
        | Expr::And(a, b)
        | Expr::Add(a, b)
        | Expr::Or(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b) => contains_caller(a) || contains_caller(b),
    }
}

fn contains_origin(e: &Expr) -> bool {
    match e {
        Expr::Origin => true,
        Expr::Const(_)
        | Expr::Caller
        | Expr::CalldataLoad(_)
        | Expr::KeccakSig
        | Expr::Keccak
        | Expr::DelegateCallOk(_)
        | Expr::Unknown => false,
        Expr::ExtCodeSize(a) | Expr::Sload(a) | Expr::IsZero(a) => contains_origin(a),
        Expr::Eq(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Sub(a, b)
        | Expr::Xor(a, b)
        | Expr::And(a, b)
        | Expr::Add(a, b)
        | Expr::Or(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b) => contains_origin(a) || contains_origin(b),
    }
}

fn contains_sload(e: &Expr) -> bool {
    match e {
        Expr::Sload(_) => true,
        Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::CalldataLoad(_)
        | Expr::KeccakSig
        | Expr::Keccak
        | Expr::DelegateCallOk(_)
        | Expr::Unknown => false,
        Expr::ExtCodeSize(a) | Expr::IsZero(a) => contains_sload(a),
        Expr::Eq(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Sub(a, b)
        | Expr::Xor(a, b)
        | Expr::And(a, b)
        | Expr::Add(a, b)
        | Expr::Or(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b) => contains_sload(a) || contains_sload(b),
    }
}

fn contains_selector_extract(e: &Expr) -> bool {
    match e {
        Expr::Shr(value, shift) => {
            (matches!(value.as_ref(), Expr::CalldataLoad(inner) if is_zero_const(inner))
                && as_u64(shift) == Some(224))
                || contains_selector_extract(value)
                || contains_selector_extract(shift)
        }
        Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::CalldataLoad(_)
        | Expr::KeccakSig
        | Expr::Keccak
        | Expr::DelegateCallOk(_)
        | Expr::Unknown => false,
        Expr::ExtCodeSize(a) | Expr::Sload(a) | Expr::IsZero(a) => contains_selector_extract(a),
        Expr::Eq(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Sub(a, b)
        | Expr::Xor(a, b)
        | Expr::And(a, b)
        | Expr::Add(a, b)
        | Expr::Shl(a, b)
        | Expr::Or(a, b) => contains_selector_extract(a) || contains_selector_extract(b),
    }
}

fn is_facet_lookup(e: &Expr) -> bool {
    match e {
        Expr::Sload(slot) => {
            matches!(slot.as_ref(), Expr::KeccakSig) || contains_selector_extract(slot)
        }
        Expr::And(a, b) => is_facet_lookup(a) || is_facet_lookup(b),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardKind {
    Owner,
    ExtCodeSizeFacet,
    ExtCodeSizeInit,
    FacetNonZero,
    DelegateCallStatus(usize),
}

fn extcodesize_kind(addr: &Expr) -> GuardKind {
    if contains_cd_offset(addr, 0x24) {
        GuardKind::ExtCodeSizeInit
    } else {
        GuardKind::ExtCodeSizeFacet
    }
}

fn eq_args_kind(a: &Expr, b: &Expr) -> Option<(GuardKind, bool)> {
    // Returns (kind, equality_true_satisfies_guard).
    let caller_owner_like = |caller_side: &Expr, owner_side: &Expr| {
        contains_caller(caller_side)
            && (contains_sload(owner_side) || is_valid_owner_const(owner_side))
            && !contains_origin(caller_side)
            && !contains_origin(owner_side)
    };
    if caller_owner_like(a, b) || caller_owner_like(b, a) {
        return Some((GuardKind::Owner, true));
    }
    if let Expr::ExtCodeSize(addr) = a
        && is_zero_const(b)
    {
        return Some((extcodesize_kind(addr), false));
    }
    if let Expr::ExtCodeSize(addr) = b
        && is_zero_const(a)
    {
        return Some((extcodesize_kind(addr), false));
    }
    if is_facet_lookup(a) && is_zero_const(b) {
        return Some((GuardKind::FacetNonZero, false));
    }
    if is_facet_lookup(b) && is_zero_const(a) {
        return Some((GuardKind::FacetNonZero, false));
    }
    None
}

fn classify_guard(expr: &Expr) -> Option<(GuardKind, bool)> {
    match expr {
        Expr::IsZero(inner) => {
            let (kind, satisfies) = classify_guard(inner)?;
            Some((kind, !satisfies))
        }
        Expr::Eq(a, b) => eq_args_kind(a, b),
        Expr::Xor(a, b) | Expr::Sub(a, b) => {
            let (kind, eq_true_satisfies) = eq_args_kind(a, b)?;
            Some((kind, !eq_true_satisfies))
        }
        Expr::Gt(a, b) => {
            if let Expr::ExtCodeSize(addr) = a.as_ref()
                && is_zero_const(b)
            {
                return Some((extcodesize_kind(addr), true));
            }
            if is_facet_lookup(a) && is_zero_const(b) {
                return Some((GuardKind::FacetNonZero, true));
            }
            None
        }
        Expr::Lt(a, b) => {
            if is_zero_const(a)
                && let Expr::ExtCodeSize(addr) = b.as_ref()
            {
                return Some((extcodesize_kind(addr), true));
            }
            if is_zero_const(a) && is_facet_lookup(b) {
                return Some((GuardKind::FacetNonZero, true));
            }
            None
        }
        Expr::ExtCodeSize(addr) => Some((extcodesize_kind(addr), true)),
        Expr::DelegateCallOk(pc) => Some((GuardKind::DelegateCallStatus(*pc), true)),
        // Bare-truthy / ISZERO checks over a selector-indexed SLOAD, including the
        // packed `AND(SLOAD(keccak(...)), 0xffff...ffff)` facet-address mask used by LibDiamond.
        expr if is_facet_lookup(expr) => Some((GuardKind::FacetNonZero, true)),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct GuardFlags {
    owner: bool,
    facet_code: bool,
    init_code: bool,
    facet_nonzero: bool,
}

impl GuardFlags {
    fn merge(self, other: Self) -> Self {
        Self {
            owner: self.owner && other.owner,
            facet_code: self.facet_code && other.facet_code,
            init_code: self.init_code && other.init_code,
            facet_nonzero: self.facet_nonzero && other.facet_nonzero,
        }
    }

    fn set(&mut self, kind: GuardKind) {
        match kind {
            GuardKind::Owner => self.owner = true,
            GuardKind::ExtCodeSizeFacet => self.facet_code = true,
            GuardKind::ExtCodeSizeInit => self.init_code = true,
            GuardKind::FacetNonZero => self.facet_nonzero = true,
            GuardKind::DelegateCallStatus(_) => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FlowState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    flags: GuardFlags,
    checked_calls: BTreeSet<usize>,
}

impl FlowState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            flags: GuardFlags::default(),
            checked_calls: BTreeSet::new(),
        }
    }

    fn merge(&mut self, other: &Self) {
        if self.stack.len() == other.stack.len() {
            for (a, b) in self.stack.iter_mut().zip(other.stack.iter()) {
                if a != b {
                    *a = Expr::Unknown;
                }
            }
        } else {
            self.stack.clear();
        }
        let keys: BTreeSet<u64> = self.mem.keys().chain(other.mem.keys()).copied().collect();
        let mut merged = BTreeMap::new();
        for k in keys {
            let a = self.mem.get(&k);
            let b = other.mem.get(&k);
            let value = match (a, b) {
                (Some(x), Some(y)) if x == y => x.clone(),
                _ => Expr::Unknown,
            };
            merged.insert(k, value);
        }
        self.mem = merged;
        self.flags = self.flags.merge(other.flags);
        self.checked_calls = self
            .checked_calls
            .intersection(&other.checked_calls)
            .copied()
            .collect();
    }
}

impl PartialEq for GuardFlags {
    fn eq(&self, other: &Self) -> bool {
        self.owner == other.owner
            && self.facet_code == other.facet_code
            && self.init_code == other.init_code
            && self.facet_nonzero == other.facet_nonzero
    }
}
impl Eq for GuardFlags {}

fn pop_or_unknown(state: &mut FlowState) -> Expr {
    state.stack.pop().unwrap_or(Expr::Unknown)
}

fn push(state: &mut FlowState, e: Expr) {
    if state.stack.len() < 256 {
        state.stack.push(e);
    }
}

#[derive(Clone, Debug)]
struct SStoreSink {
    block_pc: usize,
    pc: usize,
    flags: GuardFlags,
}

#[derive(Clone, Debug)]
struct DelegateCallSink {
    block_pc: usize,
    pc: usize,
    target: Expr,
    flags: GuardFlags,
    status_checked: bool,
}

#[derive(Clone, Debug, Default)]
struct BlockExec {
    out_state: FlowState,
    branch_cond: Option<Expr>,
    sstores: Vec<SStoreSink>,
    delegatecalls: Vec<DelegateCallSink>,
}

impl Default for FlowState {
    fn default() -> Self {
        Self::new()
    }
}

fn execute_block(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    block_pc: usize,
    input: &FlowState,
    collect_sinks: bool,
) -> BlockExec {
    let Some(blk) = cfg.blocks.get(&block_pc) else {
        return BlockExec {
            out_state: input.clone(),
            ..BlockExec::default()
        };
    };
    let mut state = input.clone();
    let mut branch_cond = None;
    let mut sstores = Vec::new();
    let mut delegatecalls = Vec::new();

    for insn in &insns[blk.insn_start..blk.insn_end] {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => push(&mut state, const_word(0)),
            0x60..=0x7f => {
                if let Some(w) = insn.imm_as_word32() {
                    push(&mut state, Expr::Const(w));
                } else {
                    push(&mut state, Expr::Unknown);
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Expr::Unknown
                };
                push(&mut state, val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = state.stack.pop();
            }
            0x33 => push(&mut state, Expr::Caller),
            0x32 => push(&mut state, Expr::Origin),
            0x35 => {
                let off = pop_or_unknown(&mut state);
                push(&mut state, Expr::CalldataLoad(Box::new(off)));
            }
            0x3b => {
                let addr = pop_or_unknown(&mut state);
                push(&mut state, Expr::ExtCodeSize(Box::new(addr)));
            }
            0x54 => {
                let slot = pop_or_unknown(&mut state);
                push(&mut state, Expr::Sload(Box::new(slot)));
            }
            0x55 => {
                let _key = pop_or_unknown(&mut state);
                let _val = pop_or_unknown(&mut state);
                if collect_sinks {
                    sstores.push(SStoreSink {
                        block_pc,
                        pc: insn.pc,
                        flags: state.flags,
                    });
                }
            }
            0x15 => {
                let a = pop_or_unknown(&mut state);
                push(&mut state, mk_iszero(a));
            }
            0x14 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                push(&mut state, mk_eq(a, b));
            }
            0x11 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                let e = if let (Some(x), Some(y)) = (as_u64(&a), as_u64(&b)) {
                    const_word(u64::from(x > y))
                } else {
                    Expr::Gt(Box::new(a), Box::new(b))
                };
                push(&mut state, e);
            }
            0x10 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                let e = if let (Some(x), Some(y)) = (as_u64(&a), as_u64(&b)) {
                    const_word(u64::from(x < y))
                } else {
                    Expr::Lt(Box::new(a), Box::new(b))
                };
                push(&mut state, e);
            }
            0x03 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                let e = if a == b {
                    const_word(0)
                } else {
                    mk_bin(a, b, Expr::Sub, |x, y| x.wrapping_sub(y))
                };
                push(&mut state, e);
            }
            0x18 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                let e = if a == b {
                    const_word(0)
                } else {
                    mk_bin(a, b, Expr::Xor, |x, y| x ^ y)
                };
                push(&mut state, e);
            }
            0x16 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                push(&mut state, mk_bin(a, b, Expr::And, |x, y| x & y));
            }
            0x17 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                push(&mut state, mk_bin(a, b, Expr::Or, |x, y| x | y));
            }
            0x01 => {
                let a = pop_or_unknown(&mut state);
                let b = pop_or_unknown(&mut state);
                push(
                    &mut state,
                    mk_bin(a, b, Expr::Add, |x, y| x.wrapping_add(y)),
                );
            }
            0x1c => {
                // SHR: top = shift, second = value.
                let shift = pop_or_unknown(&mut state);
                let value = pop_or_unknown(&mut state);
                let e = if let (Some(v), Some(s)) = (as_u64(&value), as_u64(&shift)) {
                    if s >= 64 {
                        const_word(0)
                    } else {
                        const_word(v >> s)
                    }
                } else {
                    Expr::Shr(Box::new(value), Box::new(shift))
                };
                push(&mut state, e);
            }
            0x1b => {
                // SHL: top = shift, second = value.
                let shift = pop_or_unknown(&mut state);
                let value = pop_or_unknown(&mut state);
                let e = if let (Some(v), Some(s)) = (as_u64(&value), as_u64(&shift)) {
                    if s >= 64 {
                        const_word(0)
                    } else {
                        const_word(v << s)
                    }
                } else {
                    Expr::Shl(Box::new(value), Box::new(shift))
                };
                push(&mut state, e);
            }
            0x52 => {
                // MSTORE: top = offset, second = value.
                let off = pop_or_unknown(&mut state);
                let val = pop_or_unknown(&mut state);
                if let Some(o) = as_u64(&off)
                    && o <= 0x4000
                {
                    state.mem.insert(o, val);
                }
            }
            0x51 => {
                let off = pop_or_unknown(&mut state);
                let val = as_u64(&off)
                    .and_then(|o| state.mem.get(&o).cloned())
                    .unwrap_or(Expr::Unknown);
                push(&mut state, val);
            }
            0x20 => {
                // KECCAK256: top = offset, second = size.
                let off = pop_or_unknown(&mut state);
                let size = pop_or_unknown(&mut state);
                let has_selector = match (as_u64(&off), as_u64(&size)) {
                    (Some(o), Some(s)) => state
                        .mem
                        .range(o..o.saturating_add(s))
                        .any(|(_, v)| contains_selector_extract(v)),
                    _ => state.mem.values().any(contains_selector_extract),
                };
                push(
                    &mut state,
                    if has_selector {
                        Expr::KeccakSig
                    } else {
                        Expr::Keccak
                    },
                );
            }
            0xf4 => {
                // DELEGATECALL: stack pops gas, addr, inOffset, inSize, retOffset, retSize.
                let _gas = pop_or_unknown(&mut state);
                let addr = pop_or_unknown(&mut state);
                for _ in 0..4 {
                    let _ = pop_or_unknown(&mut state);
                }
                if collect_sinks {
                    delegatecalls.push(DelegateCallSink {
                        block_pc,
                        pc: insn.pc,
                        target: addr,
                        flags: state.flags,
                        status_checked: false,
                    });
                }
                push(&mut state, Expr::DelegateCallOk(insn.pc));
            }
            0x56 => {
                let _target = pop_or_unknown(&mut state);
            }
            0x57 => {
                let _target = pop_or_unknown(&mut state);
                let cond = pop_or_unknown(&mut state);
                branch_cond = Some(cond);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = state.stack.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    push(&mut state, Expr::Unknown);
                }
            }
        }
    }

    BlockExec {
        out_state: state,
        branch_cond,
        sstores,
        delegatecalls,
    }
}

fn block_reaches_revert(cfg: &ControlFlowGraph, target_pc: usize) -> bool {
    let mut current = target_pc;
    for _ in 0..3 {
        let Some(blk) = cfg.blocks.get(&current) else {
            return false;
        };
        if blk.ends_with_revert {
            return true;
        }
        if blk.edges.len() == 1
            && matches!(blk.edges[0].kind, EdgeKind::Jump | EdgeKind::Fallthrough)
        {
            current = blk.edges[0].target_pc;
        } else {
            break;
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
struct FlowResult {
    sstores: Vec<SStoreSink>,
    delegatecalls: Vec<DelegateCallSink>,
}

const MAX_FLOW_UPDATES: usize = 4096;

fn compute_guard_transfer(
    cfg: &ControlFlowGraph,
    blk: &evm_re::cfg::BasicBlock,
    branch_cond: Option<&Expr>,
) -> Option<(bool, GuardKind)> {
    let cond = branch_cond?;
    let true_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc)?;
    let false_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc)?;
    let (kind, satisfies_true) = classify_guard(cond)?;
    let true_rev = block_reaches_revert(cfg, true_pc);
    let false_rev = block_reaches_revert(cfg, false_pc);
    if satisfies_true && !true_rev && false_rev {
        Some((true, kind))
    } else if !satisfies_true && !false_rev && true_rev {
        Some((false, kind))
    } else {
        None
    }
}

fn apply_guard_to_edge(
    out: &mut FlowState,
    edge_kind: &EdgeKind,
    guard_transfer: Option<(bool, GuardKind)>,
) {
    let is_true = *edge_kind == EdgeKind::ConditionalJumpTrue;
    if let Some((guarded_true, kind)) = guard_transfer
        && is_true == guarded_true
    {
        out.flags.set(kind);
        if let GuardKind::DelegateCallStatus(call_pc) = kind {
            out.checked_calls.insert(call_pc);
        }
    }
}

fn analyze_flow(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> FlowResult {
    let mut entry_states: BTreeMap<usize, FlowState> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut pending: BTreeSet<usize> = BTreeSet::new();

    if !cfg.blocks.contains_key(&entry_pc) {
        return FlowResult::default();
    }
    entry_states.insert(entry_pc, FlowState::new());
    queue.push_back(entry_pc);
    pending.insert(entry_pc);

    let mut updates = 0usize;
    while let Some(block_pc) = queue.pop_front() {
        pending.remove(&block_pc);
        if updates >= MAX_FLOW_UPDATES {
            break;
        }
        updates += 1;
        let input = entry_states.get(&block_pc).cloned().unwrap_or_default();
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let exec = execute_block(insns, cfg, block_pc, &input, false);

        let guard_transfer = compute_guard_transfer(cfg, blk, exec.branch_cond.as_ref());

        for edge in &blk.edges {
            let mut out = exec.out_state.clone();
            apply_guard_to_edge(&mut out, &edge.kind, guard_transfer);
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            let changed = match entry_states.get_mut(&target) {
                Some(existing) => {
                    let before = existing.clone();
                    existing.merge(&out);
                    *existing != before
                }
                None => {
                    entry_states.insert(target, out);
                    true
                }
            };
            if changed && !pending.contains(&target) {
                pending.insert(target);
                queue.push_back(target);
            }
        }
    }

    let mut result = FlowResult::default();
    for (&block_pc, state) in &entry_states {
        let exec = execute_block(insns, cfg, block_pc, state, true);
        let mut live_edges: Vec<FlowState> = Vec::new();
        if let Some(blk) = cfg.blocks.get(&block_pc) {
            let guard_transfer = compute_guard_transfer(cfg, blk, exec.branch_cond.as_ref());
            for edge in &blk.edges {
                if !block_reaches_revert(cfg, edge.target_pc) {
                    let mut out = exec.out_state.clone();
                    apply_guard_to_edge(&mut out, &edge.kind, guard_transfer);
                    live_edges.push(out);
                }
            }
        }
        result.sstores.extend(exec.sstores);
        for mut sink in exec.delegatecalls {
            sink.status_checked = !live_edges.is_empty()
                && live_edges
                    .iter()
                    .all(|st| st.checked_calls.contains(&sink.pc));
            result.delegatecalls.push(sink);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Report model + auditor.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Critical,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    id: String,
    severity: Severity,
    title: String,
    detail: String,
    pc: Option<usize>,
    missing_guards: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LoupeReport {
    facets: bool,
    facet_function_selectors: bool,
    facet_addresses: bool,
    facet_address: bool,
    coverage_count: u8,
    coverage: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DiamondAuditReport {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    is_diamond: bool,
    diamond_cut_selector_present: bool,
    diamond_cut_event_present: bool,
    libdiamond_storage_slot_referenced: bool,
    loupe: LoupeReport,
    findings: Vec<Finding>,
}

const MAX_REACHABLE_BLOCKS: usize = 32_768;

fn reachable_instruction_pcs(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatch: &DispatchAnalysis,
) -> BTreeSet<usize> {
    let mut reachable_blocks = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
    for f in &dispatch.functions {
        reachable_blocks.extend(cfg.reachable_from(f.entry_pc, MAX_REACHABLE_BLOCKS));
    }
    for &pc in &dispatch.dispatcher_blocks {
        reachable_blocks.extend(cfg.reachable_from(pc, MAX_REACHABLE_BLOCKS));
    }
    let mut pcs = BTreeSet::new();
    for block_pc in reachable_blocks {
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for idx in blk.insn_start..blk.insn_end {
            if let Some(insn) = insns.get(idx) {
                pcs.insert(insn.pc);
            }
        }
    }
    pcs
}

fn selector_present(
    insns: &[Instruction],
    reachable_pcs: &BTreeSet<usize>,
    selector: [u8; 4],
) -> bool {
    insns.iter().any(|i| {
        reachable_pcs.contains(&i.pc)
            && i.opcode.byte == 0x63
            && i.imm_as_selector4() == Some(selector)
    })
}

fn word32_present(insns: &[Instruction], reachable_pcs: &BTreeSet<usize>, word: &[u8; 32]) -> bool {
    insns
        .iter()
        .any(|i| reachable_pcs.contains(&i.pc) && i.opcode.byte == 0x7f && i.imm_word32_eq(word))
}

trait ImmWord32Eq {
    fn imm_word32_eq(&self, word: &[u8; 32]) -> bool;
}

impl ImmWord32Eq for Instruction {
    fn imm_word32_eq(&self, word: &[u8; 32]) -> bool {
        self.immediate.as_slice() == word.as_slice()
    }
}

fn audit_diamond(raw: &[u8]) -> DiamondAuditReport {
    let (exec_slice, _metadata) = strip_metadata(raw);
    let insns = evm_re::disasm::disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch: DispatchAnalysis = analyze_dispatch_and_events(&insns, &cfg);
    let reachable_pcs = reachable_instruction_pcs(&insns, &cfg, &dispatch);

    let diamond_cut_selector_present =
        selector_present(&insns, &reachable_pcs, SELECTOR_DIAMOND_CUT);
    let facets = selector_present(&insns, &reachable_pcs, SELECTOR_FACETS);
    let facet_function_selectors =
        selector_present(&insns, &reachable_pcs, SELECTOR_FACET_FUNCTION_SELECTORS);
    let facet_addresses = selector_present(&insns, &reachable_pcs, SELECTOR_FACET_ADDRESSES);
    let facet_address = selector_present(&insns, &reachable_pcs, SELECTOR_FACET_ADDRESS);
    let coverage_count = [
        facets,
        facet_function_selectors,
        facet_addresses,
        facet_address,
    ]
    .into_iter()
    .filter(|x| *x)
    .count() as u8;

    let event_topic = keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes());
    let diamond_cut_event_present = dispatch
        .events
        .iter()
        .any(|e| reachable_pcs.contains(&e.pc) && e.topic0 == hex32(&event_topic))
        || word32_present(&insns, &reachable_pcs, &event_topic);
    let libdiamond_storage_slot_referenced =
        word32_present(&insns, &reachable_pcs, &diamond_storage_slot());

    let is_diamond =
        diamond_cut_selector_present || coverage_count > 0 || libdiamond_storage_slot_referenced;

    let mut findings: Vec<Finding> = Vec::new();

    let diamond_cut_pc = dispatch
        .functions
        .iter()
        .find(|f| f.selector == hex4(&SELECTOR_DIAMOND_CUT))
        .map(|f| f.entry_pc);

    if let Some(entry_pc) = diamond_cut_pc {
        let flow = analyze_flow(&insns, &cfg, entry_pc);

        // 1. UnprotectedDiamondCutUpgrade
        if let Some(sink) = flow
            .sstores
            .iter()
            .filter(|s| !s.flags.owner)
            .min_by_key(|s| (s.pc, s.block_pc))
        {
            findings.push(Finding {
                id: "UnprotectedDiamondCutUpgrade".to_string(),
                severity: Severity::Critical,
                title: "Unprotected diamondCut upgrade".to_string(),
                detail: "diamondCut mutates facet storage without a dominating, polarity-correct CALLER owner check".to_string(),
                pc: Some(sink.pc),
                missing_guards: vec!["owner_check".to_string()],
            });
        }

        // 2. ArbitraryDiamondInitDelegatecall
        let init_missing: Vec<&DelegateCallSink> = flow
            .delegatecalls
            .iter()
            .filter(|sink| {
                // In diamondCut every DELEGATECALL is the optional _init hook.
                let mut missing = Vec::new();
                if !sink.flags.owner {
                    missing.push("owner_check");
                }
                if !sink.flags.init_code {
                    missing.push("extcodesize_init_check");
                }
                if !sink.status_checked {
                    missing.push("delegatecall_status_check");
                }
                !missing.is_empty()
            })
            .collect();
        if let Some(sink) = init_missing.iter().min_by_key(|s| (s.pc, s.block_pc)) {
            let mut missing = Vec::new();
            if !sink.flags.owner {
                missing.push("owner_check".to_string());
            }
            if !sink.flags.init_code {
                missing.push("extcodesize_init_check".to_string());
            }
            if !sink.status_checked {
                missing.push("delegatecall_status_check".to_string());
            }
            findings.push(Finding {
                id: "ArbitraryDiamondInitDelegatecall".to_string(),
                severity: Severity::Critical,
                title: "Unsafe diamondCut _init DELEGATECALL".to_string(),
                detail: "diamondCut DELEGATECALL to _init lacks all required dominating guards (owner, EXTCODESIZE(_init)>0, return status check)".to_string(),
                pc: Some(sink.pc),
                missing_guards: missing,
            });
        }

        // 3. MissingFacetCodeExistenceCheck
        if let Some(sink) = flow
            .sstores
            .iter()
            .filter(|s| !s.flags.facet_code)
            .min_by_key(|s| (s.pc, s.block_pc))
        {
            findings.push(Finding {
                id: "MissingFacetCodeExistenceCheck".to_string(),
                severity: Severity::High,
                title: "Missing facet code-existence check".to_string(),
                detail: "diamondCut writes facet addresses to storage without a dominating EXTCODESIZE(facet)>0 check".to_string(),
                pc: Some(sink.pc),
                missing_guards: vec!["extcodesize_facet_check".to_string()],
            });
        }
    }

    // 4. DiamondFallbackMissingZeroFacetRevert
    // Trace dispatcher/fallback from PC 0 but ignore blocks belonging to dispatched functions.
    if cfg.blocks.contains_key(&0) {
        let diamond_cut_blocks: BTreeSet<usize> = diamond_cut_pc
            .map(|pc| cfg.reachable_from(pc, 2048))
            .unwrap_or_default();
        let flow0 = analyze_flow(&insns, &cfg, 0);
        if let Some(sink) = flow0
            .delegatecalls
            .iter()
            .filter(|s| {
                !diamond_cut_blocks.contains(&s.block_pc)
                    && is_facet_lookup(&s.target)
                    && !s.flags.facet_nonzero
            })
            .min_by_key(|s| (s.pc, s.block_pc))
        {
            findings.push(Finding {
                id: "DiamondFallbackMissingZeroFacetRevert".to_string(),
                severity: Severity::High,
                title: "Diamond fallback lacks zero-facet revert".to_string(),
                detail: "fallback DELEGATECALLs to a storage lookup facet without a dominating, polarity-correct nonzero/zero revert check".to_string(),
                pc: Some(sink.pc),
                missing_guards: vec!["nonzero_facet_check".to_string()],
            });
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.pc.cmp(&b.pc))
    });

    DiamondAuditReport {
        codehash: evm_re::keccak256_hex(raw),
        raw_len: raw.len(),
        exec_len: exec_slice.len(),
        is_diamond,
        diamond_cut_selector_present,
        diamond_cut_event_present,
        libdiamond_storage_slot_referenced,
        loupe: LoupeReport {
            facets,
            facet_function_selectors,
            facet_addresses,
            facet_address,
            coverage_count,
            coverage: format!("{coverage_count}/4"),
        },
        findings,
    }
}

fn finding_ids(report: &DiamondAuditReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

fn assert_no_findings(report: &DiamondAuditReport) {
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn keccak_verifies_eip2535_selectors() {
    assert_eq!(selector_of(DIAMOND_CUT_SIGNATURE), SELECTOR_DIAMOND_CUT);
    assert_eq!(hex4(&SELECTOR_DIAMOND_CUT), "0x1f931c1c");
    assert_eq!(selector_of("facets()"), SELECTOR_FACETS);
    assert_eq!(hex4(&SELECTOR_FACETS), "0x7a0ed627");
    assert_eq!(
        selector_of("facetFunctionSelectors(address)"),
        SELECTOR_FACET_FUNCTION_SELECTORS
    );
    assert_eq!(hex4(&SELECTOR_FACET_FUNCTION_SELECTORS), "0xadfca15e");
    assert_eq!(selector_of("facetAddresses()"), SELECTOR_FACET_ADDRESSES);
    assert_eq!(hex4(&SELECTOR_FACET_ADDRESSES), "0x52ef6b2c");
    assert_eq!(selector_of("facetAddress(bytes4)"), SELECTOR_FACET_ADDRESS);
    assert_eq!(hex4(&SELECTOR_FACET_ADDRESS), "0xcdffacc6");
}

#[test]
fn keccak_verifies_diamond_cut_event_topic() {
    let topic = keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes());
    assert_eq!(
        hex32(&topic),
        "0x8faa70878671ccd212d20771b795c50af8fd3ff6cf27f4bde57e5d4de0aeb673"
    );
}

#[test]
fn keccak_verifies_libdiamond_storage_slot() {
    assert_eq!(
        hex32(&diamond_storage_slot()),
        "0xc8fcad8db84d3cc18b4c41d551ea0ee66dd599cde068d998e57d5e09332c131c"
    );
}

#[test]
fn clean_diamond_has_no_findings() {
    let code = build_diamond(&DiamondConfig::default());
    let report = audit_diamond(&code);
    assert_no_findings(&report);
    assert!(report.is_diamond);
    assert!(report.diamond_cut_selector_present);
}

#[test]
fn clean_diamond_reports_loupe_4_of_4() {
    let code = build_diamond(&DiamondConfig::default());
    let report = audit_diamond(&code);
    assert_eq!(report.loupe.coverage, "4/4");
    assert_eq!(report.loupe.coverage_count, 4);
    assert!(report.loupe.facets);
    assert!(report.loupe.facet_function_selectors);
    assert!(report.loupe.facet_addresses);
    assert!(report.loupe.facet_address);
}

#[test]
fn clean_diamond_reports_event_and_storage_slot() {
    let code = build_diamond(&DiamondConfig::default());
    let report = audit_diamond(&code);
    assert!(report.diamond_cut_event_present);
    assert!(report.libdiamond_storage_slot_referenced);
}

#[test]
fn partial_loupe_coverage_is_reported_deterministically() {
    let code = build_diamond(&DiamondConfig {
        loupe_count: 2,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert_eq!(report.loupe.coverage, "2/4");
    assert!(report.loupe.facets);
    assert!(report.loupe.facet_function_selectors);
    assert!(!report.loupe.facet_addresses);
    assert!(!report.loupe.facet_address);
    assert_no_findings(&report);
}

#[test]
fn unprotected_diamond_cut_is_critical() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let ids = finding_ids(&report);
    assert!(ids.contains(&"UnprotectedDiamondCutUpgrade"));
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "UnprotectedDiamondCutUpgrade")
        .unwrap();
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.missing_guards, vec!["owner_check"]);
}

#[test]
fn origin_only_auth_does_not_protect_diamond_cut() {
    let cfg = DiamondConfig {
        owner: GuardMode::Missing,
        ..DiamondConfig::default()
    };
    let mut asm = Asm::new();
    let entries = vec![(SELECTOR_DIAMOND_CUT, "diamondCut")];
    emit_dispatcher(&mut asm, &entries, "fallback");
    asm.label("diamondCut");
    asm.op(0x5b);
    emit_origin_guard(&mut asm, "dc_origin");
    emit_extcodesize_guard(&mut asm, 0x80, cfg.facet_check, "dc_facet", false);
    emit_load_cd_word(&mut asm, 0x80);
    asm.push1(0x01);
    asm.op(0x55);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    emit_fallback(&mut asm, cfg.fallback_zero);
    let raw = asm.finish();
    let report = audit_diamond(&raw);
    assert!(finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn inverted_owner_polarity_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::Inverted,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn non_dominating_owner_guard_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::NonDominating,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn decoy_owner_guard_in_other_function_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::Missing,
        decoy_owner_guard_in_other_function: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let ids = finding_ids(&report);
    assert!(ids.contains(&"UnprotectedDiamondCutUpgrade"));
    // Decoy function itself is protected; only diamondCut findings should be present plus
    // possibly missing facet check is intentionally protected in base config.
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.id == "UnprotectedDiamondCutUpgrade")
            .count(),
        1
    );
}

#[test]
fn libdiamond_storage_offset_owner_guard_is_accepted() {
    let mut asm = Asm::new();
    let entries = vec![(SELECTOR_DIAMOND_CUT, "diamondCut")];
    emit_dispatcher(&mut asm, &entries, "fallback");
    asm.label("diamondCut");
    asm.op(0x5b);
    // owner = SLOAD(DIAMOND_STORAGE + 0x04) (contractOwner field offset style)
    let ok_label = "off_owner_ok";
    asm.push32(&diamond_storage_slot());
    asm.push1(0x04);
    asm.op(0x01); // ADD
    asm.op(0x54); // SLOAD
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.push2_label(ok_label);
    asm.op(0x57);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.label(ok_label);
    asm.op(0x5b);
    emit_extcodesize_guard(&mut asm, 0x80, GuardMode::Valid, "off_facet", false);
    emit_load_cd_word(&mut asm, 0x80);
    asm.push1(0x01);
    asm.op(0x55);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    emit_fallback(&mut asm, ZeroFacetMode::ValidIsZero);
    let raw = asm.finish();
    let report = audit_diamond(&raw);
    assert!(report.libdiamond_storage_slot_referenced);
    assert!(!finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn non_dominating_delegatecall_status_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        status: StatusMode::NonDominating,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "delegatecall_status_check")
    );
}

#[test]
fn clean_owner_guard_prevents_unprotected_finding() {
    let code = build_diamond(&DiamondConfig::default());
    let report = audit_diamond(&code);
    assert!(!finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn missing_owner_on_init_delegatecall_is_critical() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert!(finding.missing_guards.iter().any(|g| g == "owner_check"));
}

#[test]
fn missing_extcodesize_init_check_is_critical() {
    let code = build_diamond(&DiamondConfig {
        init_check: GuardMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "extcodesize_init_check")
    );
}

#[test]
fn missing_delegatecall_status_check_is_critical() {
    let code = build_diamond(&DiamondConfig {
        status: StatusMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "delegatecall_status_check")
    );
}

#[test]
fn inverted_delegatecall_status_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        status: StatusMode::Inverted,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"ArbitraryDiamondInitDelegatecall"));
}

#[test]
fn inverted_init_extcodesize_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        init_check: GuardMode::Inverted,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "extcodesize_init_check")
    );
}

#[test]
fn non_dominating_init_extcodesize_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        init_check: GuardMode::NonDominating,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "extcodesize_init_check")
    );
}

#[test]
fn gt_zero_init_extcodesize_check_is_accepted() {
    let code = build_diamond(&DiamondConfig {
        init_gt_zero: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(!finding_ids(&report).contains(&"ArbitraryDiamondInitDelegatecall"));
}

#[test]
fn missing_facet_code_check_is_high() {
    let code = build_diamond(&DiamondConfig {
        facet_check: GuardMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "MissingFacetCodeExistenceCheck")
        .expect("facet code finding");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.missing_guards, vec!["extcodesize_facet_check"]);
}

#[test]
fn inverted_facet_code_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        facet_check: GuardMode::Inverted,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"MissingFacetCodeExistenceCheck"));
}

#[test]
fn non_dominating_facet_code_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        facet_check: GuardMode::NonDominating,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"MissingFacetCodeExistenceCheck"));
}

#[test]
fn gt_zero_facet_code_check_is_accepted() {
    let code = build_diamond(&DiamondConfig {
        facet_gt_zero: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(!finding_ids(&report).contains(&"MissingFacetCodeExistenceCheck"));
}

#[test]
fn fallback_missing_zero_facet_revert_is_high() {
    let code = build_diamond(&DiamondConfig {
        fallback_zero: ZeroFacetMode::Missing,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "DiamondFallbackMissingZeroFacetRevert")
        .expect("fallback finding");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.missing_guards, vec!["nonzero_facet_check"]);
}

#[test]
fn fallback_inverted_zero_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        fallback_zero: ZeroFacetMode::InvertedIsZero,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"DiamondFallbackMissingZeroFacetRevert"));
}

#[test]
fn fallback_eq_zero_revert_and_bare_truthy_checks_are_accepted() {
    for mode in [ZeroFacetMode::ValidEqZero, ZeroFacetMode::ValidBareTruthy] {
        let code = build_diamond(&DiamondConfig {
            fallback_zero: mode,
            ..DiamondConfig::default()
        });
        let report = audit_diamond(&code);
        assert!(
            !finding_ids(&report).contains(&"DiamondFallbackMissingZeroFacetRevert"),
            "mode {mode:?} should be accepted"
        );
    }
}

#[test]
fn plain_erc20_is_not_a_diamond_and_has_no_findings() {
    let code = build_plain_erc20();
    let report = audit_diamond(&code);
    assert_no_findings(&report);
    assert!(!report.is_diamond);
    assert_eq!(report.loupe.coverage, "0/4");
}

#[test]
fn cbor_metadata_anti_spoof() {
    let exec = build_plain_erc20();
    let mut fake = Vec::new();
    fake.extend_from_slice(&[0x63]);
    fake.extend_from_slice(&SELECTOR_DIAMOND_CUT);
    fake.extend_from_slice(&[0x7f]);
    fake.extend_from_slice(&diamond_storage_slot());
    fake.extend_from_slice(&[0x7f]);
    fake.extend_from_slice(&keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes()));
    while fake.len() < 64 {
        fake.push(0x55);
    }
    let raw = wrap_with_cbor_metadata(&exec, &fake);
    assert!(raw.len() > exec.len());
    assert!(strip_metadata(&raw).1.is_some());
    let report = audit_diamond(&raw);
    assert_no_findings(&report);
    assert!(!report.diamond_cut_selector_present);
    assert!(!report.is_diamond);
    assert!(!report.libdiamond_storage_slot_referenced);
    assert!(!report.diamond_cut_event_present);
}

#[test]
fn deterministic_json_report_is_stable() {
    let code = build_diamond(&DiamondConfig {
        owner: GuardMode::Missing,
        facet_check: GuardMode::Missing,
        fallback_zero: ZeroFacetMode::Missing,
        status: StatusMode::Missing,
        ..DiamondConfig::default()
    });
    let r1 = audit_diamond(&code);
    let r2 = audit_diamond(&code);
    let j1 = serde_json::to_string_pretty(&r1).unwrap();
    let j2 = serde_json::to_string_pretty(&r2).unwrap();
    assert_eq!(j1, j2);
    assert!(j1.contains("\"UnprotectedDiamondCutUpgrade\""));
    assert!(j1.contains("\"ArbitraryDiamondInitDelegatecall\""));
    assert!(j1.contains("\"MissingFacetCodeExistenceCheck\""));
    assert!(j1.contains("\"DiamondFallbackMissingZeroFacetRevert\""));
}

#[test]
fn unreachable_vulnerable_code_is_not_flagged() {
    // Plain ERC20 plus an unreachable raw diamondCut/SSTORE/delegatecall body after STOP.
    let mut asm = Asm::new();
    let entries = vec![([0xa9, 0x05, 0x9c, 0xbb], "transfer")];
    emit_dispatcher(&mut asm, &entries, "fb");
    asm.label("transfer");
    asm.op(0x5b);
    asm.push0();
    asm.push0();
    asm.op(0xf3);
    asm.label("fb");
    asm.op(0x5b);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    // Unreachable code containing diamondCut selector and unsafe operations.
    asm.label("dead");
    asm.op(0x5b);
    emit_load_cd_word(&mut asm, 0x80);
    asm.push1(0x01);
    asm.op(0x55);
    asm.push32(&diamond_storage_slot());
    asm.op(0x54);
    asm.op(0x5a);
    asm.op(0xf4);
    asm.op(0x00);
    // Append the selector only in an unreachable PUSH4 after STOP.
    asm.push4(SELECTOR_DIAMOND_CUT);
    asm.op(0x50);
    asm.op(0x00);
    let raw = asm.finish();
    let report = audit_diamond(&raw);
    // Selector presence scan is executable-code based, but diamondCut is not dispatched and no
    // finding should be emitted because no reachable function/fallback performs the unsafe ops.
    let ids = finding_ids(&report);
    assert!(!ids.contains(&"UnprotectedDiamondCutUpgrade"));
    assert!(!ids.contains(&"ArbitraryDiamondInitDelegatecall"));
    assert!(!ids.contains(&"MissingFacetCodeExistenceCheck"));
    assert!(!ids.contains(&"DiamondFallbackMissingZeroFacetRevert"));
}

#[test]
fn adversarial_24kib_latency_bounded() {
    // Build a reachable ~24 KiB diamondCut body: valid guards, SSTORE, DELEGATECALL plus a long
    // straight-line sequence of benign stack operations.
    let mut asm = Asm::new();
    let entries = vec![
        (SELECTOR_DIAMOND_CUT, "diamondCut"),
        (SELECTOR_FACETS, "facets"),
        (SELECTOR_FACET_FUNCTION_SELECTORS, "facetFunctionSelectors"),
        (SELECTOR_FACET_ADDRESSES, "facetAddresses"),
        (SELECTOR_FACET_ADDRESS, "facetAddress"),
    ];
    emit_dispatcher(&mut asm, &entries, "fallback");
    asm.label("diamondCut");
    asm.op(0x5b);
    emit_owner_guard(&mut asm, GuardMode::Valid, "adv_owner");
    emit_extcodesize_guard(&mut asm, 0x80, GuardMode::Valid, "adv_facet", false);
    emit_load_cd_word(&mut asm, 0x80);
    asm.push1(0x01);
    asm.op(0x55);
    emit_extcodesize_guard(&mut asm, 0x24, GuardMode::Valid, "adv_init", false);
    while asm.code.len() < 24 * 1024 {
        asm.push0();
        asm.op(0x50); // PUSH0; POP
    }
    asm.push0();
    asm.push0();
    asm.push0();
    asm.push0();
    emit_load_cd_word(&mut asm, 0x24);
    asm.op(0x5a);
    asm.op(0xf4);
    emit_delegatecall_status_check(&mut asm, StatusMode::Valid, "adv_status");
    asm.op(0x00);
    for label in [
        "facets",
        "facetFunctionSelectors",
        "facetAddresses",
        "facetAddress",
    ] {
        asm.label(label);
        asm.op(0x5b);
        asm.push0();
        asm.push0();
        asm.op(0xf3);
    }
    emit_fallback(&mut asm, ZeroFacetMode::ValidIsZero);
    let raw = asm.finish();
    assert!(raw.len() >= 24 * 1024);

    let started = Instant::now();
    let report = audit_diamond(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "audit took {:?} on {} bytes",
        elapsed,
        raw.len()
    );
    assert_no_findings(&report);
}

#[test]
fn eip1967_proxy_fallback_is_not_flagged_as_missing_zero_facet() {
    let mut eip1967_impl_slot = [0u8; 32];
    eip1967_impl_slot.copy_from_slice(
        &hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").unwrap(),
    );
    for masked in [false, true] {
        let mut asm = Asm::new();
        // Standard EIP-1967 proxy fallback: SLOAD(implSlot) -> DELEGATECALL, no selector lookup.
        asm.push0();
        asm.push0();
        asm.push0();
        asm.push0();
        asm.push32(&eip1967_impl_slot);
        asm.op(0x54); // SLOAD implementation
        if masked {
            asm.push_bytes(&[0xffu8; 20]);
            asm.op(0x16); // AND(address mask)
        }
        asm.op(0x5a); // GAS
        asm.op(0xf4); // DELEGATECALL
        asm.op(0x50); // POP ok
        asm.op(0x00); // STOP
        let raw = asm.finish();
        let report = audit_diamond(&raw);
        assert_no_findings(&report);
        assert!(!report.is_diamond);
    }
}

#[test]
fn packed_and_masked_fallback_zero_check_is_accepted() {
    for mode in [
        ZeroFacetMode::ValidPackedAndIsZero,
        ZeroFacetMode::ValidPackedAndBareTruthy,
    ] {
        let code = build_diamond(&DiamondConfig {
            fallback_zero: mode,
            ..DiamondConfig::default()
        });
        let report = audit_diamond(&code);
        assert_no_findings(&report);
    }
}

#[test]
fn packed_and_masked_fallback_missing_or_inverted_zero_check_still_flags() {
    for mode in [
        ZeroFacetMode::PackedAndMissing,
        ZeroFacetMode::PackedAndInvertedIsZero,
    ] {
        let code = build_diamond(&DiamondConfig {
            fallback_zero: mode,
            ..DiamondConfig::default()
        });
        let report = audit_diamond(&code);
        assert!(
            finding_ids(&report).contains(&"DiamondFallbackMissingZeroFacetRevert"),
            "mode {mode:?} should still flag: {:?}",
            report.findings
        );
    }
}

#[test]
fn diamond_cut_init_zero_early_exit_clears() {
    let code = build_diamond(&DiamondConfig {
        init_guard_on_nonzero_branch: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert_no_findings(&report);
}

#[test]
fn diamond_cut_init_zero_early_exit_still_flags_missing_init_or_status() {
    for (cfg, expected_guard) in [
        (
            DiamondConfig {
                init_guard_on_nonzero_branch: true,
                init_check: GuardMode::Missing,
                ..DiamondConfig::default()
            },
            "extcodesize_init_check",
        ),
        (
            DiamondConfig {
                init_guard_on_nonzero_branch: true,
                status: StatusMode::Missing,
                ..DiamondConfig::default()
            },
            "delegatecall_status_check",
        ),
    ] {
        let report = audit_diamond(&build_diamond(&cfg));
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
            .unwrap_or_else(|| panic!("expected init finding for {expected_guard}"));
        assert!(
            finding.missing_guards.iter().any(|g| g == expected_guard),
            "missing_guards={:?} expected {expected_guard}",
            finding.missing_guards
        );
    }
}

#[test]
fn inverted_gt_init_extcodesize_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        init_check: GuardMode::InvertedGt,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
        .expect("init delegatecall finding");
    assert!(
        finding
            .missing_guards
            .iter()
            .any(|g| g == "extcodesize_init_check")
    );
}

#[test]
fn inverted_gt_facet_extcodesize_check_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        facet_check: GuardMode::InvertedGt,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"MissingFacetCodeExistenceCheck"));
}

#[test]
fn facet_code_check_after_sstore_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        facet_check_after_sstore: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    let ids = finding_ids(&report);
    assert!(ids.contains(&"MissingFacetCodeExistenceCheck"));
    assert!(!ids.contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn owner_guard_after_sstore_is_rejected() {
    let code = build_diamond(&DiamondConfig {
        owner_guard_after_sstore: true,
        ..DiamondConfig::default()
    });
    let report = audit_diamond(&code);
    assert!(finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"));
}

#[test]
fn push15_to_push20_constant_owner_guards_are_accepted() {
    for len in 15usize..=20 {
        let mut owner_addr = [0u8; 20];
        for (i, b) in owner_addr[20 - len..].iter_mut().enumerate() {
            *b = 0x11 + ((i + len) as u8);
        }
        let mut asm = Asm::new();
        let entries = vec![(SELECTOR_DIAMOND_CUT, "diamondCut")];
        emit_dispatcher(&mut asm, &entries, "fallback");
        asm.label("diamondCut");
        asm.op(0x5b);
        emit_const_owner_guard(&mut asm, &owner_addr[20 - len..], "const_owner");
        emit_extcodesize_guard(&mut asm, 0x80, GuardMode::Valid, "const_facet", false);
        emit_load_cd_word(&mut asm, 0x80);
        asm.push1(0x01);
        asm.op(0x55);
        asm.push0();
        asm.push0();
        asm.op(0xfd);
        emit_fallback(&mut asm, ZeroFacetMode::ValidIsZero);
        let raw = asm.finish();
        let report = audit_diamond(&raw);
        assert!(report.diamond_cut_selector_present);
        assert!(
            !finding_ids(&report).contains(&"UnprotectedDiamondCutUpgrade"),
            "PUSH{len} owner guard should be accepted: {:?}",
            report.findings
        );
    }
}

#[test]
fn diamond_cut_granular_tri_condition_guards() {
    for (cfg, expected_guard) in [
        (
            DiamondConfig {
                init_check: GuardMode::Missing,
                ..DiamondConfig::default()
            },
            "extcodesize_init_check",
        ),
        (
            DiamondConfig {
                status: StatusMode::Missing,
                ..DiamondConfig::default()
            },
            "delegatecall_status_check",
        ),
    ] {
        let report = audit_diamond(&build_diamond(&cfg));
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "ArbitraryDiamondInitDelegatecall")
            .unwrap_or_else(|| panic!("expected init finding for {expected_guard}"));
        assert_eq!(finding.missing_guards, vec![expected_guard.to_string()]);
    }
}

#[test]
fn cbor_metadata_anti_spoof_loupe_topic_and_slot() {
    let exec = build_plain_erc20();
    let mut fake = Vec::new();
    for selector in [
        SELECTOR_DIAMOND_CUT,
        SELECTOR_FACETS,
        SELECTOR_FACET_FUNCTION_SELECTORS,
        SELECTOR_FACET_ADDRESSES,
        SELECTOR_FACET_ADDRESS,
    ] {
        fake.push(0x63); // PUSH4
        fake.extend_from_slice(&selector);
    }
    fake.push(0x7f);
    fake.extend_from_slice(&keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes()));
    fake.push(0x7f);
    fake.extend_from_slice(&diamond_storage_slot());
    while fake.len() < 128 {
        fake.push(0x00);
    }
    let raw = wrap_with_cbor_metadata(&exec, &fake);
    assert!(raw.len() > exec.len());
    let report = audit_diamond(&raw);
    assert_no_findings(&report);
    assert!(!report.is_diamond);
    assert_eq!(report.loupe.coverage, "0/4");
    assert_eq!(report.loupe.coverage_count, 0);
    assert!(!report.diamond_cut_selector_present);
    assert!(!report.diamond_cut_event_present);
    assert!(!report.libdiamond_storage_slot_referenced);
}

#[test]
fn unreachable_data_bytes_do_not_spoof_loupe_topic_or_slot() {
    let mut raw = build_plain_erc20();
    for selector in [
        SELECTOR_DIAMOND_CUT,
        SELECTOR_FACETS,
        SELECTOR_FACET_FUNCTION_SELECTORS,
        SELECTOR_FACET_ADDRESSES,
        SELECTOR_FACET_ADDRESS,
    ] {
        raw.push(0x63); // PUSH4 selector in unreachable code after terminal REVERT.
        raw.extend_from_slice(&selector);
        raw.push(0x50); // POP
    }
    raw.push(0x7f);
    raw.extend_from_slice(&keccak256(DIAMOND_CUT_EVENT_SIGNATURE.as_bytes()));
    raw.push(0x7f);
    raw.extend_from_slice(&diamond_storage_slot());
    raw.push(0xa1); // unreachable LOG1
    raw.push(0x00);
    let report = audit_diamond(&raw);
    assert_no_findings(&report);
    assert!(!report.is_diamond);
    assert_eq!(report.loupe.coverage, "0/4");
    assert_eq!(report.loupe.coverage_count, 0);
    assert!(!report.diamond_cut_selector_present);
    assert!(!report.diamond_cut_event_present);
    assert!(!report.libdiamond_storage_slot_referenced);
}
