//! Stage-3 research prototype: normalized EVM bytecode structural similarity & MinHash clustering.
//!
//! Self-contained integration test/prototype built on `evm_re`'s metadata stripper, linear
//! disassembler, and CFG builder. It implements:
//! - width-agnostic PUSH normalization (`PUSH0..PUSH32` -> one canonical token),
//! - deterministic structural `norm_hash` (keccak256 over normalized tokens),
//! - exact k-gram (k=5) shingle Jaccard similarity,
//! - a deterministic 64-lane MinHash signature and Jaccard estimate,
//! - a small banded LSH `SimilarityIndex` for approximate near-clone lookup.

#![deny(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use tiny_keccak::{Hasher, Keccak};

/// Shingle window length for k-gram structural fingerprints.
pub const KGRAM_K: usize = 5;
/// Number of MinHash lanes (fixed-size signature).
pub const MINHASH_LEN: usize = 64;
/// Number of LSH bands; `MINHASH_LEN` must be divisible by this.
pub const LSH_BANDS: usize = 16;
/// Rows per LSH band.
pub const LSH_ROWS: usize = MINHASH_LEN / LSH_BANDS;

/// Canonical width-agnostic token for all PUSH families (`PUSH0..=PUSH32`).
///
/// `0x60` is the PUSH1 opcode byte; non-PUSH opcodes never occupy `0x5f..=0x7f`, so this
/// token cannot collide with a preserved non-PUSH opcode byte.
pub const PUSH_IMM_TOKEN: u8 = 0x60;

/// Compact structural control-flow summary derived from `ControlFlowGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgSummary {
    pub blocks: usize,
    pub edges: usize,
    pub valid_jumpdests: usize,
    pub dynamic_jump_blocks: usize,
}

/// Deterministic structural fingerprint of a runtime bytecode blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralFingerprint {
    pub raw_len: usize,
    pub exec_len: usize,
    pub normalized_tokens: Vec<u8>,
    pub norm_hash: [u8; 32],
    pub shingles: Vec<u64>,
    pub minhash: [u64; MINHASH_LEN],
    pub cfg: CfgSummary,
}

impl StructuralFingerprint {
    /// Exact Jaccard similarity over the k-gram shingle sets.
    pub fn exact_jaccard(&self, other: &Self) -> f64 {
        exact_jaccard(&self.shingles, &other.shingles)
    }

    /// MinHash-estimated Jaccard similarity.
    pub fn estimated_jaccard(&self, other: &Self) -> f64 {
        minhash_jaccard(&self.minhash, &other.minhash)
    }
}

fn keccak256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

/// Deterministic splitmix64 mixer.
pub fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Normalize decoded instructions into a byte stream: every PUSH width collapses to
/// `PUSH_IMM_TOKEN`; all non-PUSH opcode bytes are preserved exactly.
pub fn normalize_instructions(insns: &[Instruction]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insns.len());
    for insn in insns {
        if insn.opcode.is_push() {
            out.push(PUSH_IMM_TOKEN);
        } else {
            out.push(insn.opcode.byte);
        }
    }
    out
}

fn shingle_hash(window: &[u8]) -> u64 {
    let mut h =
        0x9e37_79b9_7f4a_7c15u64 ^ (window.len() as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    for &byte in window {
        h = splitmix64(h ^ u64::from(byte));
    }
    h
}

/// Compute the sorted, deduplicated k-gram shingle set.
///
/// Empty token streams produce no shingles. Non-empty streams shorter than `KGRAM_K` produce a
/// single domain-separated shingle over the whole stream, so two different non-empty streams
/// remain distinguishable.
pub fn compute_shingles(tokens: &[u8]) -> Vec<u64> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut set = BTreeSet::new();
    if tokens.len() < KGRAM_K {
        set.insert(shingle_hash(tokens));
    } else {
        for window in tokens.windows(KGRAM_K) {
            set.insert(shingle_hash(window));
        }
    }
    set.into_iter().collect()
}

fn minhash_seed(rank: usize) -> u64 {
    splitmix64(0x517c_c1b7_2722_0a95u64.wrapping_add((rank as u64).wrapping_mul(0x9e37_79b9)))
}

fn compute_minhash(shingles: &[u64]) -> [u64; MINHASH_LEN] {
    let mut signature = [u64::MAX; MINHASH_LEN];
    if shingles.is_empty() {
        return signature;
    }
    let seeds: [u64; MINHASH_LEN] = std::array::from_fn(minhash_seed);
    for &shingle in shingles {
        for (slot, &seed) in signature.iter_mut().zip(seeds.iter()) {
            let value = splitmix64(shingle ^ seed);
            if value < *slot {
                *slot = value;
            }
        }
    }
    signature
}

/// Exact Jaccard similarity for sorted, deduplicated shingle sets.
pub fn exact_jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut intersection) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                intersection += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - intersection;
    intersection as f64 / union as f64
}

/// MinHash Jaccard estimate between two 64-lane signatures.
pub fn minhash_jaccard(a: &[u64; MINHASH_LEN], b: &[u64; MINHASH_LEN]) -> f64 {
    let a_empty = a.iter().all(|&lane| lane == u64::MAX);
    let b_empty = b.iter().all(|&lane| lane == u64::MAX);
    if a_empty && b_empty {
        return 1.0;
    }
    if a_empty || b_empty {
        return 0.0;
    }
    let equal = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    equal as f64 / MINHASH_LEN as f64
}

/// Build a `StructuralFingerprint` from raw runtime bytecode.
pub fn fingerprint_bytecode(raw_bytecode: &[u8]) -> StructuralFingerprint {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let normalized_tokens = normalize_instructions(&insns);
    let norm_hash = keccak256_bytes(&normalized_tokens);
    let shingles = compute_shingles(&normalized_tokens);
    let minhash = compute_minhash(&shingles);

    let edges = cfg.blocks.values().map(|block| block.edges.len()).sum();
    let cfg_summary = CfgSummary {
        blocks: cfg.blocks.len(),
        edges,
        valid_jumpdests: cfg.valid_jumpdests.len(),
        dynamic_jump_blocks: cfg.dynamic_jump_blocks.len(),
    };

    StructuralFingerprint {
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        normalized_tokens,
        norm_hash,
        shingles,
        minhash,
        cfg: cfg_summary,
    }
}

fn band_keys(signature: &[u64; MINHASH_LEN]) -> [u64; LSH_BANDS] {
    std::array::from_fn(|band| {
        let start = band * LSH_ROWS;
        let mut h = splitmix64(0x6a09_e667_f3bc_c909u64 ^ band as u64);
        for &lane in &signature[start..start + LSH_ROWS] {
            h = splitmix64(h ^ lane);
        }
        h
    })
}

#[derive(Debug, Clone)]
struct IndexedFingerprint {
    id: String,
    minhash: [u64; MINHASH_LEN],
}

/// Small in-memory banded-LSH index over MinHash signatures.
#[derive(Debug, Default)]
pub struct SimilarityIndex {
    entries: Vec<IndexedFingerprint>,
    buckets: HashMap<u64, Vec<usize>>,
}

impl SimilarityIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a fingerprint under `id`; returns its internal entry index.
    pub fn insert(&mut self, id: impl Into<String>, fp: &StructuralFingerprint) -> usize {
        let entry_index = self.entries.len();
        for key in band_keys(&fp.minhash) {
            self.buckets.entry(key).or_default().push(entry_index);
        }
        self.entries.push(IndexedFingerprint {
            id: id.into(),
            minhash: fp.minhash,
        });
        entry_index
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return candidate entries with MinHash-estimated similarity `>= min_jaccard`.
    ///
    /// Results are sorted by descending similarity, then ascending id, for deterministic output.
    pub fn query_similar(
        &self,
        fp: &StructuralFingerprint,
        min_jaccard: f64,
    ) -> Vec<(String, f64)> {
        let mut candidate_indices = BTreeSet::new();
        for key in band_keys(&fp.minhash) {
            if let Some(bucket) = self.buckets.get(&key) {
                candidate_indices.extend(bucket.iter().copied());
            }
        }

        let mut hits = Vec::new();
        for index in candidate_indices {
            let entry = &self.entries[index];
            let similarity = minhash_jaccard(&fp.minhash, &entry.minhash);
            if similarity >= min_jaccard {
                hits.push((entry.id.clone(), similarity));
            }
        }
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        hits
    }
}

#[cfg(test)]
fn assert_close(actual: f64, expected: f64, tolerance: f64) {
    assert!(
        (actual - expected).abs() <= tolerance,
        "expected {expected} +/- {tolerance}, got {actual}"
    );
}

/// Encode a PUSH1..PUSH32 instruction for `imm`.
fn push_imm(out: &mut Vec<u8>, imm: &[u8]) {
    assert!((1..=32).contains(&imm.len()));
    out.push(0x5f + imm.len() as u8);
    out.extend_from_slice(imm);
}

fn solc_metadata_tail(ipfs_seed: u8, version: [u8; 3]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]); // bytes(34)
    for i in 0..34u8 {
        cbor.push(ipfs_seed.wrapping_mul(37).wrapping_add(i.wrapping_mul(13)));
    }
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, version[0], version[1], version[2]]);
    let length = u16::try_from(cbor.len()).expect("synthetic CBOR metadata fits in u16");
    let mut tail = cbor;
    tail.extend_from_slice(&length.to_be_bytes());
    tail
}

fn owner_for(family: u8, variant: u8) -> [u8; 20] {
    let mut out = [0u8; 20];
    let mut lane = 0x1234_5678_9abc_def0u64
        ^ (u64::from(family) << 32)
        ^ u64::from(variant).wrapping_mul(0x0000_0001_9e37_79b9);
    for chunk in out.chunks_mut(8) {
        lane = splitmix64(lane);
        let bytes = lane.to_be_bytes();
        let len = chunk.len();
        chunk.copy_from_slice(&bytes[..len]);
    }
    out
}

fn selector_for(family: u8, index: usize) -> [u8; 4] {
    let value = 0x63a2_0000u32 ^ (u32::from(family) << 16) ^ (index as u32).wrapping_mul(0x9e37);
    value.to_be_bytes()
}

const ERC20_SELECTORS: [[u8; 4]; 12] = [
    [0xa9, 0x05, 0x9c, 0xbb],
    [0x23, 0xb8, 0x72, 0xdd],
    [0x09, 0x5e, 0xa7, 0xb3],
    [0x70, 0xa0, 0x82, 0x31],
    [0x18, 0x16, 0x0d, 0xdd],
    [0xdd, 0x62, 0xed, 0x3e],
    [0x06, 0xfd, 0xde, 0x03],
    [0x95, 0xd8, 0x9b, 0x41],
    [0x31, 0x3c, 0xe5, 0x67],
    [0x08, 0x18, 0x12, 0xfc],
    [0x39, 0x50, 0x93, 0x14],
    [0x27, 0x0f, 0xeb, 0xed],
];

/// Build a synthetic ERC-20-like runtime bytecode with an embedded PUSH20 owner immutable
/// and a Solidity CBOR metadata tail. `extra_functions` adds dispatcher entries and bodies.
fn erc20_like(owner: [u8; 20], ipfs_seed: u8, extra_functions: usize) -> Vec<u8> {
    let mut code = Vec::new();
    // Free-memory pointer prologue and nonpayable callvalue guard.
    code.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52]);
    code.extend_from_slice(&[0x34, 0x80, 0x15]);
    push_imm(&mut code, &[0x00, 0x2a]);
    code.push(0x57);
    push_imm(&mut code, &[0x00]);
    code.extend_from_slice(&[0x80, 0xfd]);

    let total_functions = ERC20_SELECTORS.len() + extra_functions;
    let dispatcher_selectors = ERC20_SELECTORS
        .iter()
        .copied()
        .chain((ERC20_SELECTORS.len()..total_functions).map(|index| selector_for(0, index)));
    for (index, selector) in dispatcher_selectors.enumerate() {
        code.push(0x80); // DUP1
        push_imm(&mut code, &selector);
        code.push(0x14); // EQ
        let destination = 0x0100u16.wrapping_add((index as u16).wrapping_mul(0x18));
        push_imm(&mut code, &destination.to_be_bytes());
        code.push(0x57); // JUMPI
    }
    // Fallback revert and an embedded owner immutable (PUSH20).
    code.extend_from_slice(&[0x60, 0x00, 0x80, 0xfd]);
    push_imm(&mut code, &owner);
    code.push(0x31); // BALANCE

    for index in 0..total_functions {
        let destination = 0x0100u16.wrapping_add((index as u16).wrapping_mul(0x18));
        push_imm(&mut code, &destination.to_be_bytes());
        code.push(0x56); // JUMP
        code.push(0x5b); // JUMPDEST
        code.extend_from_slice(&[0x60, 0x04, 0x35]); // PUSH1 4 CALLDATALOAD
        let slot = (index as u8).wrapping_add(0x10);
        match index % 4 {
            0 => {
                code.extend_from_slice(&[0x54, 0x80, 0x15]); // SLOAD DUP1 ISZERO
                push_imm(&mut code, &[0x00]);
                code.push(0x57);
                code.extend_from_slice(&[
                    0x60, 0x20, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
                ]);
            }
            1 => {
                code.extend_from_slice(&[0x33, 0x14]); // CALLER EQ
                push_imm(&mut code, &[0x00]);
                code.extend_from_slice(&[0x57, 0x55, 0x00]); // JUMPI SSTORE STOP
            }
            2 => {
                code.extend_from_slice(&[0x60, slot, 0x54, 0x60, 0x00, 0x55]);
                code.extend_from_slice(&[0xa3, 0x00]); // LOG3 STOP
            }
            _ => {
                code.extend_from_slice(&[0x01, 0x90, 0x50]); // ADD SWAP1 POP
                code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03, 0x50]); // PUSH1 1 SWAP1 SUB POP
            }
        }
        code.extend_from_slice(&[0x5b, 0x00]); // trailing JUMPDEST STOP
    }
    code.push(0x5b);
    push_imm(&mut code, &owner);
    code.extend_from_slice(&[0x31, 0x50, 0x00]);
    code.extend_from_slice(&solc_metadata_tail(ipfs_seed, [0, 8, 26]));
    code
}

/// Standard EIP-1167 minimal-proxy runtime bytecode.
fn eip1167_minimal_clone(target: [u8; 20]) -> Vec<u8> {
    let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    code.extend_from_slice(&target);
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

/// Build a synthetic storage-vault-like runtime bytecode structurally unrelated to ERC-20.
fn storage_vault_like(guardian: [u8; 20], ipfs_seed: u8) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x5b, 0x60, 0x04, 0x35, 0x54, 0x80, 0x15]);
    push_imm(&mut code, &[0x00, 0x40]);
    code.push(0x57);
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x5b, 0x80, 0x60, 0x00, 0x55]);
    code.extend_from_slice(&[
        0x60, 0x00, 0x5b, 0x81, 0x60, 0x00, 0x55, 0x80, 0x60, 0x01, 0x01,
    ]);
    code.extend_from_slice(&[0x80, 0x60, 0x00, 0x54, 0x10, 0x60, 0x21, 0x57, 0x50, 0x00]);
    code.push(0x5b);
    push_imm(&mut code, &guardian);
    code.extend_from_slice(&[0x54, 0x50, 0x5b, 0x60, 0x00, 0x35, 0x60, 0x00, 0x5b, 0x56]);
    code.extend_from_slice(&solc_metadata_tail(ipfs_seed, [0, 8, 26]));
    code
}

/// Synthetic family contract for scale tests: same family + different variants differ only in
/// embedded immutable bytes and metadata; different families have distinct token streams.
fn synthetic_contract(family: u8, variant: u8) -> Vec<u8> {
    let owner = owner_for(family, variant);
    let operations = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0a, 0x10, 0x11, 0x18];
    let family_op = operations[usize::from(family) % operations.len()];
    let function_count = 4 + usize::from(family % 4);

    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52]);
    // Family-specific marker run of a non-PUSH opcode.
    for _ in 0..=family {
        code.push(family_op);
    }
    for index in 0..function_count {
        code.push(0x80);
        push_imm(&mut code, &selector_for(family, index));
        code.extend_from_slice(&[0x14, 0x60, 0x00, 0x57]);
    }
    code.extend_from_slice(&[0x60, 0x00, 0x80, 0xfd]);
    push_imm(&mut code, &owner);
    code.extend_from_slice(&[0x31, 0x50]);

    for index in 0..function_count {
        code.push(0x5b);
        code.extend_from_slice(&[0x60, 0x04, 0x35, family_op]);
        let slot = (index as u8).wrapping_add(0x20);
        code.extend_from_slice(&[0x60, slot, 0x54, 0x80, 0x60, 0x00, 0x55, 0x50, 0x00]);
    }
    code.push(0x5b);
    push_imm(&mut code, &owner);
    code.extend_from_slice(&[0x31, 0x50, 0x00]);
    code.extend_from_slice(&solc_metadata_tail(
        family.wrapping_mul(31).wrapping_add(variant),
        [0, 8, 26],
    ));
    code
}

#[test]
fn immutable_patched_clones_share_norm_hash_and_jaccard_one() {
    let original = erc20_like([0x11; 20], 0x21, 0);
    let patched = erc20_like([0x22; 20], 0x42, 0);

    let (original_exec, original_meta) = strip_metadata(&original);
    let (patched_exec, patched_meta) = strip_metadata(&patched);
    assert_eq!(
        original_meta.as_ref().and_then(|m| m.compiler.as_deref()),
        Some("solc")
    );
    assert_eq!(
        patched_meta.as_ref().and_then(|m| m.compiler.as_deref()),
        Some("solc")
    );
    assert!(original_exec.len() < original.len());
    assert!(patched_exec.len() < patched.len());

    assert_ne!(keccak256_hex(&original), keccak256_hex(&patched));

    let fp_original = fingerprint_bytecode(&original);
    let fp_patched = fingerprint_bytecode(&patched);

    assert_eq!(fp_original.norm_hash, fp_patched.norm_hash);
    assert_eq!(
        fp_original.norm_hash,
        keccak256_bytes(&fp_original.normalized_tokens)
    );
    assert_eq!(fp_original.shingles, fp_patched.shingles);
    assert_eq!(fp_original.minhash, fp_patched.minhash);
    assert_eq!(fp_original.cfg, fp_patched.cfg);

    assert_eq!(fp_original.raw_len, original.len());
    assert_eq!(fp_original.exec_len, original_exec.len());
    assert!(fp_original.cfg.blocks > 0);
    assert!(fp_original.cfg.edges > 0);
    assert!(fp_original.cfg.valid_jumpdests > 0);
    assert!(fp_original.cfg.dynamic_jump_blocks <= fp_original.cfg.blocks);

    assert_close(fp_original.exact_jaccard(&fp_patched), 1.0, 1e-12);
    assert_close(fp_original.estimated_jaccard(&fp_patched), 1.0, 1e-12);
}

#[test]
fn minor_patch_variant_has_high_similarity_and_is_indexed() {
    let base = erc20_like(owner_for(3, 0), 0x07, 0);
    let patched = erc20_like(owner_for(3, 1), 0x19, 1);

    let fp_base = fingerprint_bytecode(&base);
    let fp_patched = fingerprint_bytecode(&patched);

    assert_ne!(fp_base.norm_hash, fp_patched.norm_hash);
    let exact = fp_base.exact_jaccard(&fp_patched);
    let estimated = fp_base.estimated_jaccard(&fp_patched);
    assert!(exact > 0.75, "minor patch Jaccard too low: {exact}");
    assert_close(estimated, exact, 0.15);

    let mut index = SimilarityIndex::new();
    index.insert("base", &fp_base);
    let unrelated = fingerprint_bytecode(&storage_vault_like(owner_for(9, 0), 0x55));
    index.insert("unrelated", &unrelated);
    assert_eq!(index.len(), 2);
    assert!(!index.is_empty());

    let hits = index.query_similar(&fp_patched, 0.5);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "base");
    assert_close(hits[0].1, exact, 0.15);
}

#[test]
fn unrelated_contracts_are_not_falsely_clustered() {
    let erc20 = fingerprint_bytecode(&erc20_like(owner_for(0, 0), 0x11, 0));
    let minimal_clone = fingerprint_bytecode(&eip1167_minimal_clone([0xab; 20]));
    let vault = fingerprint_bytecode(&storage_vault_like([0xcd; 20], 0x33));

    let fingerprints = [
        ("erc20", &erc20),
        ("clone", &minimal_clone),
        ("vault", &vault),
    ];
    for (i, (name_a, fp_a)) in fingerprints.iter().enumerate() {
        for (name_b, fp_b) in &fingerprints[i + 1..] {
            let exact = fp_a.exact_jaccard(fp_b);
            let estimated = fp_a.estimated_jaccard(fp_b);
            assert!(
                exact < 0.25,
                "unrelated pair {name_a}/{name_b} exact Jaccard too high: {exact}"
            );
            assert!(
                estimated < 0.25,
                "unrelated pair {name_a}/{name_b} estimated Jaccard too high: {estimated}"
            );
        }
    }

    let mut index = SimilarityIndex::new();
    for (name, fp) in fingerprints {
        index.insert(name, fp);
    }
    for (name, fp) in fingerprints {
        let hits = index.query_similar(fp, 0.35);
        assert_eq!(
            hits.len(),
            1,
            "unexpected cross-cluster hits for {name}: {hits:?}"
        );
        assert_eq!(hits[0].0, name);
    }
}

#[test]
fn scale_index_clusters_families_deterministically_and_fast() {
    let started = Instant::now();

    let mut raw_hashes = BTreeSet::new();
    let mut contracts = Vec::with_capacity(100);
    for family in 0..10u8 {
        for variant in 0..10u8 {
            let raw = synthetic_contract(family, variant);
            assert!(raw_hashes.insert(keccak256_hex(&raw)));
            let fp = fingerprint_bytecode(&raw);
            contracts.push((family, variant, raw, fp));
        }
    }
    assert_eq!(raw_hashes.len(), 100);

    // Determinism: recomputing from the same bytecode yields identical artifacts.
    for (_, _, raw, fp) in &contracts {
        let recomputed = fingerprint_bytecode(raw);
        assert_eq!(fp.norm_hash, recomputed.norm_hash);
        assert_eq!(fp.shingles, recomputed.shingles);
        assert_eq!(fp.minhash, recomputed.minhash);
    }

    // Family stability: all variants share norm_hash/shingles/minhash; families differ.
    let unique_norm_hashes: BTreeSet<[u8; 32]> =
        contracts.iter().map(|(_, _, _, fp)| fp.norm_hash).collect();
    assert_eq!(unique_norm_hashes.len(), 10);

    let mut index = SimilarityIndex::new();
    assert!(index.is_empty());
    for (family, variant, _, fp) in &contracts {
        index.insert(format!("f{family}-v{variant}"), fp);
    }
    assert_eq!(index.len(), 100);

    for (family, _, _, fp) in &contracts {
        let expected_prefix = format!("f{family}-");
        let hits = index.query_similar(fp, 0.75);
        assert_eq!(
            hits.len(),
            10,
            "family {family} expected 10 same-family hits, got {}",
            hits.len()
        );
        for (id, similarity) in &hits {
            assert!(
                id.starts_with(&expected_prefix),
                "cross-family hit {id} for family {family}"
            );
            assert_close(*similarity, 1.0, 1e-12);
        }
    }

    let first_hits = index.query_similar(&contracts[0].3, 0.75);
    let second_hits = index.query_similar(&contracts[0].3, 0.75);
    assert_eq!(first_hits, second_hits);

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "scale test took {elapsed:?} (expected < 100 ms in debug)"
    );
}

#[test]
fn boundary_inputs_are_safe_and_well_defined() {
    let empty = fingerprint_bytecode(&[]);
    let empty_repeat = fingerprint_bytecode(&[]);
    let stop = fingerprint_bytecode(&[0x00]);
    let truncated_push32 = fingerprint_bytecode(&[0x7f, 0xaa, 0xbb]);
    let push0 = fingerprint_bytecode(&[0x5f]);
    let push1 = fingerprint_bytecode(&[0x60, 0x01]);
    let mut push32_raw = vec![0x7f];
    push32_raw.extend_from_slice(&[0xee; 32]);
    let push32 = fingerprint_bytecode(&push32_raw);

    assert!(empty.normalized_tokens.is_empty());
    assert!(empty.shingles.is_empty());
    assert_eq!(empty.cfg.blocks, 0);
    assert_eq!(empty.norm_hash, empty_repeat.norm_hash);
    assert_eq!(empty.minhash, empty_repeat.minhash);

    assert_close(empty.exact_jaccard(&empty), 1.0, 1e-12);
    assert_close(empty.estimated_jaccard(&empty), 1.0, 1e-12);
    assert_close(empty.exact_jaccard(&stop), 0.0, 1e-12);
    assert_close(empty.estimated_jaccard(&stop), 0.0, 1e-12);
    assert_close(empty.exact_jaccard(&truncated_push32), 0.0, 1e-12);
    assert_close(empty.estimated_jaccard(&truncated_push32), 0.0, 1e-12);

    assert_eq!(stop.normalized_tokens, vec![0x00]);
    assert_eq!(stop.shingles.len(), 1);
    assert_eq!(truncated_push32.normalized_tokens, vec![PUSH_IMM_TOKEN]);
    assert_eq!(truncated_push32.shingles.len(), 1);
    assert_eq!(truncated_push32.cfg.blocks, 1);

    // PUSH widths are normalized away: PUSH0, PUSH1 and PUSH32 all map to one token.
    assert_eq!(push0.normalized_tokens, vec![PUSH_IMM_TOKEN]);
    assert_eq!(push1.normalized_tokens, vec![PUSH_IMM_TOKEN]);
    assert_eq!(push32.normalized_tokens, vec![PUSH_IMM_TOKEN]);
    assert_eq!(push0.norm_hash, push1.norm_hash);
    assert_eq!(push1.norm_hash, push32.norm_hash);
}
