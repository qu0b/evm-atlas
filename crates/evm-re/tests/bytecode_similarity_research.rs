//! Stage-3 research prototype: normalized EVM bytecode structural similarity & MinHash clustering.
//!
//! Self-contained integration test/prototype built on `evm_re`'s metadata stripper, linear
//! disassembler, and CFG builder. It implements:
//! - width-agnostic PUSH normalization: jump targets, addresses, and wide immutables collapse to
//!   one canonical PUSH token, while small structural constants (up to 4 bytes, e.g. selectors,
//!   memory offsets, arithmetic constants) keep their value as a separate constant token,
//! - deterministic structural `norm_hash` (keccak256 over normalized tokens),
//! - exact k-gram (k=5) shingle Jaccard similarity,
//! - a deterministic 64-lane MinHash signature and Jaccard estimate,
//! - a small banded LSH `SimilarityIndex` plus canonical union-find clustering.

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
/// Normalized tokens live in a `u64` namespace so they cannot collide with opcode bytes:
/// - `0..=0xff`: preserved non-PUSH opcode byte,
/// - `PUSH_IMM_TOKEN` (`0x100`): every PUSH opcode, regardless of width,
/// - `CONST_TOKEN_BASE + value`: small preserved PUSH immediate value.
pub const PUSH_IMM_TOKEN: u64 = 0x100;

/// Base for preserved small structural PUSH constant tokens (`value <= 0xffff_ffff`).
pub const CONST_TOKEN_BASE: u64 = 1u64 << 32;

/// Maximum PUSH immediate width whose value is treated as a small structural constant.
///
/// PUSH1..PUSH4 cover function selectors, memory sizes, storage slots, and small arithmetic
/// constants. Wider pushes are treated as opaque addresses, hashes, or immutables. Jump targets
/// are erased contextually regardless of width.
pub const MAX_PRESERVED_PUSH_BYTES: usize = 4;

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
    pub normalized_tokens: Vec<u64>,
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

/// Normalize decoded instructions into a structural token stream.
///
/// Every PUSH family emits `PUSH_IMM_TOKEN`. Small PUSH values (`<= 4` declared bytes) are
/// additionally emitted as a `CONST_TOKEN_BASE + value` token unless the push immediately feeds
/// a JUMP/JUMPI (a static jump target). Wide pushes (addresses, hashes, immutables) and jump
/// targets are therefore width- and value-agnostic, while small structural constants stay
/// distinguishable.
pub fn normalize_instructions(insns: &[Instruction]) -> Vec<u64> {
    let mut out = Vec::with_capacity(insns.len());
    for (index, insn) in insns.iter().enumerate() {
        if insn.opcode.is_push() {
            out.push(PUSH_IMM_TOKEN);
            let followed_by_jump = insns
                .get(index + 1)
                .is_some_and(|next| matches!(next.opcode.byte, 0x56 | 0x57));
            let width = insn.immediate.len();
            if !followed_by_jump
                && width <= MAX_PRESERVED_PUSH_BYTES
                && let Some(value) = insn.imm_as_u64()
            {
                out.push(CONST_TOKEN_BASE + value);
            }
        } else {
            out.push(u64::from(insn.opcode.byte));
        }
    }
    out
}

fn shingle_hash(window: &[u64]) -> u64 {
    let mut h = splitmix64(
        0x243f_6a88_85a3_08d3u64 ^ (window.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
    );
    for &token in window {
        h = splitmix64(h ^ token.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    }
    h
}

/// Compute the sorted, deduplicated k-gram shingle set.
///
/// Empty token streams produce no shingles. Non-empty streams shorter than `KGRAM_K` produce a
/// single domain-separated shingle over the whole stream, so two different non-empty streams
/// remain distinguishable.
pub fn compute_shingles(tokens: &[u64]) -> Vec<u64> {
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

/// Full-width odd step separating per-lane seeds; never zero, avoids small-rank collisions.
const MINHASH_SEED_STEP: u64 = 0x9e37_79b9_7f4a_7c15;
const MINHASH_SEED_BASE: u64 = 0x517c_c1b7_2722_0a95;

fn minhash_seed(rank: usize) -> u64 {
    // Odd step is invertible mod 2^64, so distinct ranks < 2^64 map to distinct inputs and,
    // because splitmix64 is a bijection, distinct lane seeds.
    splitmix64(MINHASH_SEED_BASE.wrapping_add((rank as u64).wrapping_mul(MINHASH_SEED_STEP)))
}

/// Per-lane MinHash value. `0` is reserved as the empty-shingle signature sentinel, so the
/// mixed value is mapped away from `0`; this is a single-value (1-in-2^64) remap, not modulo
/// reduction, and keeps non-empty signatures structurally unable to resemble the empty sentinel.
fn minhash_value(shingle: u64, seed: u64) -> u64 {
    splitmix64(shingle ^ seed).max(1)
}

/// True if `signature` represents an empty shingle set (all lanes are the reserved `0` sentinel).
pub fn minhash_is_empty(signature: &[u64; MINHASH_LEN]) -> bool {
    signature.iter().all(|&lane| lane == 0)
}

fn compute_minhash(shingles: &[u64]) -> [u64; MINHASH_LEN] {
    let mut signature = [0u64; MINHASH_LEN];
    if shingles.is_empty() {
        return signature;
    }
    let seeds: [u64; MINHASH_LEN] = std::array::from_fn(minhash_seed);
    for &shingle in shingles {
        for (slot, &seed) in signature.iter_mut().zip(seeds.iter()) {
            let value = minhash_value(shingle, seed);
            if *slot == 0 || value < *slot {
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
    let a_empty = minhash_is_empty(a);
    let b_empty = minhash_is_empty(b);
    if a_empty && b_empty {
        return 1.0;
    }
    if a_empty || b_empty {
        return 0.0;
    }
    let equal = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    equal as f64 / MINHASH_LEN as f64
}

fn hash_normalized_tokens(tokens: &[u64]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tokens.len() * 8);
    for &token in tokens {
        buf.extend_from_slice(&token.to_le_bytes());
    }
    keccak256_bytes(&buf)
}

/// Build a `StructuralFingerprint` from raw runtime bytecode.
pub fn fingerprint_bytecode(raw_bytecode: &[u8]) -> StructuralFingerprint {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let normalized_tokens = normalize_instructions(&insns);
    let norm_hash = hash_normalized_tokens(&normalized_tokens);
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

#[derive(Debug)]
struct UnionFind {
    parent: Vec<usize>,
    size: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            size: vec![1; len],
        }
    }

    fn find(&mut self, mut node: usize) -> usize {
        while self.parent[node] != node {
            self.parent[node] = self.parent[self.parent[node]];
            node = self.parent[node];
        }
        node
    }

    fn union(&mut self, a: usize, b: usize) {
        let root_a = self.find(a);
        let root_b = self.find(b);
        if root_a == root_b {
            return;
        }
        let (small, large) = if self.size[root_a] < self.size[root_b] {
            (root_a, root_b)
        } else {
            (root_b, root_a)
        };
        self.parent[small] = large;
        self.size[large] += self.size[small];
    }
}

/// Cluster fingerprints using LSH candidates + union-find.
///
/// The returned clusters are canonical: members are sorted lexicographically and clusters are
/// sorted by their member list, so the result is independent of input/insertion order (assuming
/// unique ids). Pairs are linked when they share at least one LSH band and their MinHash-estimated
/// Jaccard similarity is `>= min_jaccard`.
pub fn cluster_fingerprints(
    items: &[(String, StructuralFingerprint)],
    min_jaccard: f64,
) -> Vec<Vec<String>> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&(String, StructuralFingerprint)> = items.iter().collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0));

    let mut index = SimilarityIndex::new();
    for item in &ordered {
        index.insert(item.0.clone(), &item.1);
    }

    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
    for item in &ordered {
        let id = &item.0;
        for (other, _similarity) in index.query_similar(&item.1, min_jaccard) {
            if other != *id {
                let edge = if *id < other {
                    (id.clone(), other)
                } else {
                    (other, id.clone())
                };
                edges.insert(edge);
            }
        }
    }

    let id_to_index: BTreeMap<&str, usize> = ordered
        .iter()
        .enumerate()
        .map(|(index, item)| (item.0.as_str(), index))
        .collect();
    let mut union_find = UnionFind::new(ordered.len());
    for (left, right) in &edges {
        if let (Some(&left_idx), Some(&right_idx)) = (
            id_to_index.get(left.as_str()),
            id_to_index.get(right.as_str()),
        ) {
            union_find.union(left_idx, right_idx);
        }
    }

    let mut components: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (index, item) in ordered.iter().enumerate() {
        let root = union_find.find(index);
        components.entry(root).or_default().push(item.0.clone());
    }
    let mut clusters: Vec<Vec<String>> = components.into_values().collect();
    for cluster in &mut clusters {
        cluster.sort();
    }
    clusters.sort();
    clusters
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
        hash_normalized_tokens(&fp_original.normalized_tokens)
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

    assert_eq!(empty.minhash, [0u64; MINHASH_LEN]);
    assert!(minhash_is_empty(&empty.minhash));
    assert!(!minhash_is_empty(&stop.minhash));

    // Small PUSH values keep their constant token; wide/truncated PUSH32 is opaque.
    assert_eq!(
        push0.normalized_tokens,
        vec![PUSH_IMM_TOKEN, CONST_TOKEN_BASE]
    );
    assert_eq!(
        push1.normalized_tokens,
        vec![PUSH_IMM_TOKEN, CONST_TOKEN_BASE + 1]
    );
    assert_eq!(push32.normalized_tokens, vec![PUSH_IMM_TOKEN]);
    assert_ne!(push0.norm_hash, push1.norm_hash);
    assert_ne!(push1.norm_hash, push32.norm_hash);

    // Width-agnostic for equal numeric values: PUSH0 == PUSH1 0x00.
    let push1_zero = fingerprint_bytecode(&[0x60, 0x00]);
    assert_eq!(push0.normalized_tokens, push1_zero.normalized_tokens);
    assert_eq!(push0.norm_hash, push1_zero.norm_hash);
    assert_close(push0.exact_jaccard(&push1_zero), 1.0, 1e-12);

    // Every truncated PUSH opcode (PUSH0..PUSH32 with missing trailing bytes) is safe.
    for opcode in 0x5fu8..=0x7f {
        let truncated = fingerprint_bytecode(&[opcode]);
        assert!(truncated.normalized_tokens.contains(&PUSH_IMM_TOKEN));
        assert_close(truncated.exact_jaccard(&truncated), 1.0, 1e-12);
        assert_close(truncated.estimated_jaccard(&truncated), 1.0, 1e-12);
    }
}

fn naive_jaccard(a: &[u64], b: &[u64]) -> f64 {
    let set_a: HashSet<u64> = a.iter().copied().collect();
    let set_b: HashSet<u64> = b.iter().copied().collect();
    if set_a.is_empty() && set_b.is_empty() {
        return 1.0;
    }
    if set_a.is_empty() || set_b.is_empty() {
        return 0.0;
    }
    let intersection = set_a.intersection(&set_b).count();
    let union = set_a.len() + set_b.len() - intersection;
    intersection as f64 / union as f64
}

fn vyper_like_runtime(marker: u8) -> Vec<u8> {
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    code.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, marker, 0x54, 0x50, 0x60, 0x00, 0xf3]);
    code
}

fn vyper_metadata_map(version: [u8; 3]) -> Vec<u8> {
    let mut tail = vec![0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83];
    tail.extend_from_slice(&version);
    let length = u16::try_from(tail.len()).expect("synthetic Vyper CBOR metadata fits in u16");
    tail.extend_from_slice(&length.to_be_bytes());
    tail
}

fn vyper_legacy_array_metadata(version: [u8; 3]) -> Vec<u8> {
    let mut tail = vec![0x83];
    tail.extend_from_slice(&version);
    let length = u16::try_from(tail.len()).expect("synthetic Vyper CBOR metadata fits in u16");
    tail.extend_from_slice(&length.to_be_bytes());
    tail
}

/// Bytecode with one preserved small structural constant at the start, followed by enough
/// straight-line instructions that changing the constant only perturbs a few k-gram windows.
fn constant_contract(constant: u8) -> Vec<u8> {
    let mut code = vec![0x60, 0x04, 0x35, 0x60, constant, 0x01];
    for index in 0..24u8 {
        let value = index.wrapping_mul(37).wrapping_add(11);
        code.extend_from_slice(&[0x60, value, 0x01, 0x50]);
    }
    code.extend_from_slice(&[0x60, 0x00, 0xf3]);
    code
}

/// Bytecode embedding a 32-byte immutable word through PUSH32.
fn immutable_word_contract(word: [u8; 32]) -> Vec<u8> {
    let mut code = vec![0x60, 0x04, 0x35];
    push_imm(&mut code, &word);
    code.extend_from_slice(&[0x01, 0x60, 0x00, 0x55, 0x00]);
    code
}

#[test]
fn solidity_cbor_metadata_invariance_across_ipfs_hashes() {
    let owner = owner_for(11, 3);
    let first = erc20_like(owner, 0x01, 0);
    let second = erc20_like(owner, 0xfe, 0);
    assert_ne!(keccak256_hex(&first), keccak256_hex(&second));

    let (first_exec, first_meta) = strip_metadata(&first);
    let (second_exec, second_meta) = strip_metadata(&second);
    let first_meta = first_meta.expect("first solc metadata should parse");
    let second_meta = second_meta.expect("second solc metadata should parse");
    assert_eq!(first_meta.compiler.as_deref(), Some("solc"));
    assert_eq!(second_meta.compiler.as_deref(), Some("solc"));
    assert_ne!(first_meta.ipfs_hex, second_meta.ipfs_hex);
    assert_eq!(first_exec, second_exec);
    assert_eq!(first_meta.offset, second_meta.offset);

    let fp_first = fingerprint_bytecode(&first);
    let fp_second = fingerprint_bytecode(&second);
    assert_eq!(fp_first.norm_hash, fp_second.norm_hash);
    assert_eq!(fp_first.shingles, fp_second.shingles);
    assert_eq!(fp_first.minhash, fp_second.minhash);
    assert_close(fp_first.exact_jaccard(&fp_second), 1.0, 1e-12);
    assert_close(fp_first.estimated_jaccard(&fp_second), 1.0, 1e-12);
}

#[test]
fn vyper_metadata_and_immutable_trailers_are_stripped() {
    let runtime = vyper_like_runtime(0x09);
    let metadata = vyper_metadata_map([0, 3, 10]);

    let mut first = runtime.clone();
    first.extend_from_slice(&metadata);
    first.extend_from_slice(&[0x11; 32]);
    let mut second = runtime.clone();
    second.extend_from_slice(&metadata);
    second.extend_from_slice(&[0x22; 32]);

    let (first_exec, first_meta) = strip_metadata(&first);
    let (second_exec, second_meta) = strip_metadata(&second);
    let first_meta = first_meta.expect("Vyper metadata with immutable trailer should parse");
    let second_meta = second_meta.expect("Vyper metadata with immutable trailer should parse");
    assert_eq!(first_meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(first_meta.compiler_version.as_deref(), Some("0.3.10"));
    assert_eq!(first_exec, runtime.as_slice());
    assert_eq!(second_exec, runtime.as_slice());
    assert_eq!(first_meta.offset, runtime.len());
    assert_eq!(first_meta.tail_len, metadata.len() + 32);
    assert_eq!(second_meta.tail_len, metadata.len() + 32);
    assert_ne!(first, second);

    let fp_first = fingerprint_bytecode(&first);
    let fp_second = fingerprint_bytecode(&second);
    assert_eq!(fp_first.exec_len, runtime.len());
    assert_eq!(fp_first.norm_hash, fp_second.norm_hash);
    assert_close(fp_first.exact_jaccard(&fp_second), 1.0, 1e-12);
    assert_close(fp_first.estimated_jaccard(&fp_second), 1.0, 1e-12);

    // Legacy Vyper top-level CBOR array metadata (e.g. [0, 2, 4] / [0, 3, 10]).
    let mut legacy_first = runtime.clone();
    legacy_first.extend_from_slice(&vyper_legacy_array_metadata([0, 2, 4]));
    let mut legacy_second = runtime.clone();
    legacy_second.extend_from_slice(&vyper_legacy_array_metadata([0, 3, 10]));
    let (legacy_exec, legacy_meta) = strip_metadata(&legacy_first);
    let legacy_meta = legacy_meta.expect("legacy Vyper array metadata should parse");
    assert_eq!(legacy_meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(legacy_exec, runtime.as_slice());
    let legacy_fp = fingerprint_bytecode(&legacy_first);
    let legacy_second_fp = fingerprint_bytecode(&legacy_second);
    assert_eq!(legacy_fp.norm_hash, legacy_second_fp.norm_hash);
    assert_close(legacy_fp.exact_jaccard(&legacy_second_fp), 1.0, 1e-12);
}

#[test]
fn immutable_addresses_and_words_are_normalized_away() {
    let mut first = Vec::new();
    push_imm(&mut first, &[0x11; 20]);
    first.extend_from_slice(&[0x31, 0x50, 0x00]);
    let mut second = Vec::new();
    push_imm(&mut second, &[0x22; 20]);
    second.extend_from_slice(&[0x31, 0x50, 0x00]);

    let fp_first = fingerprint_bytecode(&first);
    let fp_second = fingerprint_bytecode(&second);
    assert_eq!(fp_first.norm_hash, fp_second.norm_hash);
    assert_close(fp_first.exact_jaccard(&fp_second), 1.0, 1e-12);

    let word_a = fingerprint_bytecode(&immutable_word_contract([0xaa; 32]));
    let word_b = fingerprint_bytecode(&immutable_word_contract([0xbb; 32]));
    let word_zero = fingerprint_bytecode(&immutable_word_contract([0x00; 32]));
    assert_eq!(word_a.norm_hash, word_b.norm_hash);
    assert_eq!(word_a.norm_hash, word_zero.norm_hash);
    assert_close(word_a.exact_jaccard(&word_b), 1.0, 1e-12);
    assert_close(word_a.estimated_jaccard(&word_zero), 1.0, 1e-12);
}

#[test]
fn small_constants_are_preserved_while_jump_targets_are_normalized() {
    let base = fingerprint_bytecode(&constant_contract(0x21));
    let modified = fingerprint_bytecode(&constant_contract(0x22));
    assert_ne!(base.norm_hash, modified.norm_hash);
    let exact = base.exact_jaccard(&modified);
    let estimated = base.estimated_jaccard(&modified);
    assert!(
        (0.6..=0.95).contains(&exact),
        "modified constant Jaccard expected in 0.6..=0.95, got {exact}"
    );
    assert_close(estimated, exact, 0.15);

    // Same layout except the jump target immediate points at a different JUMPDEST PC.
    let jump_first = fingerprint_bytecode(&[0x60, 0x03, 0x56, 0x5b, 0x00, 0x5b, 0x00]);
    let jump_second = fingerprint_bytecode(&[0x60, 0x05, 0x56, 0x5b, 0x00, 0x5b, 0x00]);
    assert_eq!(jump_first.norm_hash, jump_second.norm_hash);
    assert_close(jump_first.exact_jaccard(&jump_second), 1.0, 1e-12);
    assert_close(jump_first.estimated_jaccard(&jump_second), 1.0, 1e-12);
}

#[test]
fn minhash_invariants_symmetry_reflexivity_range_and_no_nan() {
    let samples = [
        fingerprint_bytecode(&[]),
        fingerprint_bytecode(&[0x00]),
        fingerprint_bytecode(&[0xfd]),
        fingerprint_bytecode(&erc20_like(owner_for(0, 0), 0x10, 0)),
        fingerprint_bytecode(&erc20_like(owner_for(0, 1), 0x20, 1)),
        fingerprint_bytecode(&storage_vault_like(owner_for(2, 0), 0x30)),
        fingerprint_bytecode(&eip1167_minimal_clone([0xab; 20])),
        fingerprint_bytecode(&constant_contract(0x21)),
        fingerprint_bytecode(&synthetic_contract(3, 4)),
    ];

    for fp in &samples {
        let exact_self = fp.exact_jaccard(fp);
        let estimated_self = fp.estimated_jaccard(fp);
        assert_close(exact_self, 1.0, 1e-12);
        assert_close(estimated_self, 1.0, 1e-12);
        assert!(exact_self.is_finite() && (0.0..=1.0).contains(&exact_self));
        assert!(estimated_self.is_finite() && (0.0..=1.0).contains(&estimated_self));
        assert!(!estimated_self.is_nan());
    }

    for (i, left) in samples.iter().enumerate() {
        for right in &samples[i..] {
            let exact_ab = left.exact_jaccard(right);
            let exact_ba = right.exact_jaccard(left);
            let estimated_ab = left.estimated_jaccard(right);
            let estimated_ba = right.estimated_jaccard(left);
            assert_close(exact_ab, exact_ba, 0.0);
            assert_close(estimated_ab, estimated_ba, 0.0);
            assert!(!exact_ab.is_nan() && !estimated_ab.is_nan());
            assert!((0.0..=1.0).contains(&exact_ab));
            assert!((0.0..=1.0).contains(&estimated_ab));
        }
    }
}

#[test]
fn minhash_lanes_are_independent_and_non_degenerate() {
    let seeds: BTreeSet<u64> = (0..MINHASH_LEN).map(minhash_seed).collect();
    assert_eq!(seeds.len(), MINHASH_LEN);
    assert!(seeds.iter().all(|&seed| seed != 0));
    assert_ne!(MINHASH_SEED_STEP, 0);
    assert_eq!(MINHASH_SEED_STEP & 1, 1);

    let fp = fingerprint_bytecode(&erc20_like(owner_for(1, 2), 0x44, 1));
    assert!(!minhash_is_empty(&fp.minhash));
    assert!(fp.minhash.iter().all(|&lane| lane != 0));
    let distinct_lanes: BTreeSet<u64> = fp.minhash.iter().copied().collect();
    assert!(
        distinct_lanes.len() >= MINHASH_LEN / 2,
        "lanes look degenerate: only {} distinct values",
        distinct_lanes.len()
    );

    // Disjoint singleton shingle sets cannot share any lane under a bijective per-lane mix.
    let stop = fingerprint_bytecode(&[0x00]);
    let revert = fingerprint_bytecode(&[0xfd]);
    assert_eq!(
        stop.minhash
            .iter()
            .zip(revert.minhash.iter())
            .filter(|(a, b)| a == b)
            .count(),
        0
    );
    assert_close(stop.estimated_jaccard(&revert), 0.0, 0.0);
}

#[test]
fn minhash_calibrates_to_exact_jaccard_on_deterministic_corpus() {
    let mut corpus = Vec::new();
    for family in 0..4u8 {
        for variant in 0..3u8 {
            corpus.push(fingerprint_bytecode(&synthetic_contract(family, variant)));
        }
    }
    for extra in 0..3usize {
        corpus.push(fingerprint_bytecode(&erc20_like(
            owner_for(7, extra as u8),
            0x20u8.wrapping_add(extra as u8),
            extra,
        )));
    }
    for constant in 0x21..=0x25u8 {
        corpus.push(fingerprint_bytecode(&constant_contract(constant)));
    }
    for variant in 0..2u8 {
        corpus.push(fingerprint_bytecode(&storage_vault_like(
            owner_for(4, variant),
            0x60u8.wrapping_add(variant),
        )));
    }
    corpus.push(fingerprint_bytecode(&eip1167_minimal_clone([0x11; 20])));
    corpus.push(fingerprint_bytecode(&[0x00]));
    corpus.push(fingerprint_bytecode(&[0xfd]));

    let mut pair_count = 0usize;
    let mut total_abs_error = 0.0f64;
    let mut max_abs_error = 0.0f64;

    for (i, left) in corpus.iter().enumerate() {
        for right in &corpus[i + 1..] {
            let exact = left.exact_jaccard(right);
            let naive = naive_jaccard(&left.shingles, &right.shingles);
            assert_close(exact, naive, 1e-12);
            assert_close(right.exact_jaccard(left), exact, 0.0);

            let estimated = left.estimated_jaccard(right);
            assert_close(right.estimated_jaccard(left), estimated, 0.0);
            assert!(estimated.is_finite() && (0.0..=1.0).contains(&estimated));

            let abs_error = (estimated - exact).abs();
            total_abs_error += abs_error;
            max_abs_error = max_abs_error.max(abs_error);
            pair_count += 1;
        }
    }

    assert!(pair_count > 100, "corpus too small: {pair_count} pairs");
    let mean_abs_error = total_abs_error / pair_count as f64;
    assert!(
        mean_abs_error <= 0.08,
        "MinHash mean absolute error too high: {mean_abs_error}"
    );
    assert!(
        max_abs_error <= 0.25,
        "MinHash max absolute error beyond expected 64-lane bound: {max_abs_error}"
    );
}

#[test]
fn short_and_empty_bytecodes_do_not_false_match() {
    let empty = fingerprint_bytecode(&[]);
    let stop = fingerprint_bytecode(&[0x00]);
    let revert = fingerprint_bytecode(&[0xfd]);
    let invalid = fingerprint_bytecode(&[0xfe]);
    let jumpdest = fingerprint_bytecode(&[0x5b]);
    let push1_one = fingerprint_bytecode(&[0x60, 0x01]);
    let push1_zero = fingerprint_bytecode(&[0x60, 0x00]);
    let push0 = fingerprint_bytecode(&[0x5f]);
    let two_byte = fingerprint_bytecode(&[0x60, 0x01, 0x60]);

    assert_close(empty.exact_jaccard(&empty), 1.0, 1e-12);
    assert_close(empty.estimated_jaccard(&empty), 1.0, 1e-12);
    assert_close(push0.exact_jaccard(&push1_zero), 1.0, 1e-12);
    assert_close(push0.estimated_jaccard(&push1_zero), 1.0, 1e-12);

    let distinct = [
        ("empty", &empty),
        ("stop", &stop),
        ("revert", &revert),
        ("invalid", &invalid),
        ("jumpdest", &jumpdest),
        ("push1_one", &push1_one),
        ("push1_zero", &push1_zero),
        ("two_byte", &two_byte),
    ];
    for (i, (name_a, fp_a)) in distinct.iter().enumerate() {
        for (name_b, fp_b) in &distinct[i + 1..] {
            assert_close(fp_a.exact_jaccard(fp_b), 0.0, 0.0);
            assert_close(fp_a.estimated_jaccard(fp_b), 0.0, 1e-12);
            assert!(
                fp_a.exact_jaccard(fp_b) < 0.35,
                "{name_a}/{name_b} should not match"
            );
        }
    }

    let items: Vec<(String, StructuralFingerprint)> = distinct
        .iter()
        .map(|(name, fp)| ((*name).to_string(), (*fp).clone()))
        .collect();
    let clusters = cluster_fingerprints(&items, 0.35);
    assert_eq!(clusters.len(), distinct.len());
    assert!(clusters.iter().all(|cluster| cluster.len() == 1));
}

#[test]
fn eip1167_proxies_separate_from_real_contracts() {
    let proxy_a = fingerprint_bytecode(&eip1167_minimal_clone([0x11; 20]));
    let proxy_b = fingerprint_bytecode(&eip1167_minimal_clone([0x99; 20]));
    let erc20 = fingerprint_bytecode(&erc20_like(owner_for(0, 0), 0x11, 0));
    let vault = fingerprint_bytecode(&storage_vault_like(owner_for(5, 0), 0x22));
    let stop = fingerprint_bytecode(&[0x00]);
    let revert = fingerprint_bytecode(&[0xfd]);

    // Different targets share the same EIP-1167 clone template (true-positive clone family).
    assert_eq!(proxy_a.norm_hash, proxy_b.norm_hash);
    assert_close(proxy_a.exact_jaccard(&proxy_b), 1.0, 1e-12);
    assert_close(proxy_a.estimated_jaccard(&proxy_b), 1.0, 1e-12);

    for (name, other) in [
        ("erc20", &erc20),
        ("vault", &vault),
        ("stop", &stop),
        ("revert", &revert),
    ] {
        let exact = proxy_a.exact_jaccard(other);
        let estimated = proxy_a.estimated_jaccard(other);
        assert!(exact < 0.35, "proxy vs {name} exact similarity {exact}");
        assert!(
            estimated < 0.35,
            "proxy vs {name} estimated similarity {estimated}"
        );
    }

    let items = vec![
        ("proxy_a".to_string(), proxy_a),
        ("proxy_b".to_string(), proxy_b),
        ("erc20".to_string(), erc20),
        ("vault".to_string(), vault),
        ("stop".to_string(), stop),
        ("revert".to_string(), revert),
    ];
    let clusters = cluster_fingerprints(&items, 0.35);
    assert_eq!(
        clusters,
        vec![
            vec!["erc20".to_string()],
            vec!["proxy_a".to_string(), "proxy_b".to_string()],
            vec!["revert".to_string()],
            vec!["stop".to_string()],
            vec!["vault".to_string()],
        ]
    );
}

#[test]
fn shuffled_insertion_cluster_determinism() {
    let mut items = Vec::new();
    for family in 0..8u8 {
        for variant in 0..4u8 {
            items.push((
                format!("f{family}-v{variant}"),
                fingerprint_bytecode(&synthetic_contract(family, variant)),
            ));
        }
    }
    let mut expected: Vec<Vec<String>> = (0..8u8)
        .map(|family| {
            let mut members: Vec<String> = (0..4u8)
                .map(|variant| format!("f{family}-v{variant}"))
                .collect();
            members.sort();
            members
        })
        .collect();
    expected.sort();

    let original = cluster_fingerprints(&items, 0.75);
    assert_eq!(original, expected);

    let mut reversed = items.clone();
    reversed.reverse();
    assert_eq!(cluster_fingerprints(&reversed, 0.75), expected);

    let mut shuffled = items.clone();
    let mut state = 0x0123_4567_89ab_cdefu64;
    for i in (1..shuffled.len()).rev() {
        state = splitmix64(state);
        let j = (state as usize) % (i + 1);
        shuffled.swap(i, j);
    }
    assert_ne!(
        shuffled.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        items.iter().map(|(id, _)| id).collect::<Vec<_>>()
    );
    assert_eq!(cluster_fingerprints(&shuffled, 0.75), expected);

    // LSH query results (including tie-breaking) are identical across insertion orders.
    let mut index_original = SimilarityIndex::new();
    for (id, fp) in &items {
        index_original.insert(id.clone(), fp);
    }
    let mut index_shuffled = SimilarityIndex::new();
    for (id, fp) in &shuffled {
        index_shuffled.insert(id.clone(), fp);
    }
    let query_fp = &items[13].1;
    assert_eq!(
        index_original.query_similar(query_fp, 0.75),
        index_shuffled.query_similar(query_fp, 0.75)
    );
}

#[test]
fn adversarial_24kib_bytecode_is_safe_and_fast() {
    const STRESS_LEN: usize = 24 * 1024;
    let started = Instant::now();

    // 24 KiB of repeated JUMPDEST opcodes: maximal basic-block count.
    let jumpdests = vec![0x5bu8; STRESS_LEN];
    let jumpdest_fp = fingerprint_bytecode(&jumpdests);
    assert_eq!(jumpdest_fp.raw_len, STRESS_LEN);
    assert_eq!(jumpdest_fp.exec_len, STRESS_LEN);
    assert_eq!(jumpdest_fp.normalized_tokens.len(), STRESS_LEN);
    assert_eq!(jumpdest_fp.shingles.len(), 1);
    assert!(!minhash_is_empty(&jumpdest_fp.minhash));
    assert_eq!(jumpdest_fp.cfg.blocks, STRESS_LEN);
    assert_eq!(jumpdest_fp.cfg.valid_jumpdests, STRESS_LEN);
    assert_eq!(jumpdest_fp.cfg.edges, STRESS_LEN - 1);

    // 24 KiB of repeated PUSH1 0x00 POP: small deduplicated shingle set, one straight-line block.
    let mut push_pop = Vec::with_capacity(STRESS_LEN);
    while push_pop.len() + 3 <= STRESS_LEN {
        push_pop.extend_from_slice(&[0x60, 0x00, 0x50]);
    }
    assert_eq!(push_pop.len(), STRESS_LEN);
    let push_pop_fp = fingerprint_bytecode(&push_pop);
    assert_eq!(push_pop_fp.normalized_tokens.len(), STRESS_LEN);
    assert!(!push_pop_fp.shingles.is_empty());
    assert!(push_pop_fp.shingles.len() <= 3);
    assert_eq!(push_pop_fp.cfg.blocks, 1);
    assert_close(push_pop_fp.exact_jaccard(&push_pop_fp), 1.0, 1e-12);

    // Deterministic pseudo-random 24 KiB including invalid opcodes and truncated PUSH tails.
    let mut pseudo_random = Vec::with_capacity(STRESS_LEN);
    let mut state = 0xdead_beef_cafe_f00du64;
    for _ in 0..STRESS_LEN {
        state = splitmix64(state);
        pseudo_random.push((state >> 24) as u8);
    }
    let random_fp = fingerprint_bytecode(&pseudo_random);
    assert_eq!(random_fp.raw_len, STRESS_LEN);
    assert!(random_fp.estimated_jaccard(&random_fp).is_finite());
    assert_close(random_fp.exact_jaccard(&random_fp), 1.0, 1e-12);

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "24 KiB stress fingerprints took {elapsed:?}"
    );
}
