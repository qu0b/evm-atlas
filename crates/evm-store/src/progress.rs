//! Zero-duplication contract index references, deterministic segment rollup, and overarching
//! decompilation progress reporting.
//!
//! Combines:
//! - Canonical on-chain contract index references (e.g., Xatu, Sourcify, RPC, or bucket blobs)
//! - Upstream Sourcify verified references (zero duplicated source code)
//! - Deterministically verified decompilation/source submissions (`T0`..`T3`)
//!
//! into a single deduplicated `codehash -> best_tier` global progress report (`index/progress.json`)
//! and content-addressed segment manifest (`index/manifest.json`).

use crate::verify::{VerificationTier, is_allowed_submission_license, sha256_hex};
use crate::{AtlasStore, normalize_address, normalize_hex_lower};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// External canonical pointer for a runtime bytecode blob (avoids duplicating Xatu/Sourcify data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BytecodeRef {
    Xatu {
        network: String,
        table: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partition: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
    },
    Sourcify {
        chain_id: u64,
        address: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        match_type: Option<String>,
    },
    Rpc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        block_number: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tx_hash: Option<String>,
    },
    Blob {
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cid: Option<String>,
    },
}

impl BytecodeRef {
    pub fn source_name(&self) -> &'static str {
        match self {
            Self::Xatu { .. } => "xatu",
            Self::Sourcify { .. } => "sourcify",
            Self::Rpc { .. } => "rpc",
            Self::Blob { .. } => "blob",
        }
    }
}

/// One row of an indexed-contract segment (`segments/indexed/*.ndjson[.zst]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedContractRef {
    #[serde(default = "default_chain_id")]
    pub chain_id: u64,
    pub address: String,
    pub codehash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_number: Option<u64>,
    pub bytecode_ref: BytecodeRef,
}

/// One row of an upstream Sourcify reference segment (`segments/sourcify-refs/*.ndjson[.zst]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcifyRef {
    #[serde(default = "default_chain_id")]
    pub chain_id: u64,
    pub address: String,
    pub codehash: String,
    pub match_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_cid: Option<String>,
}

/// One row of a promoted verified-submission segment (`segments/submissions/*.ndjson[.zst]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedSubmissionRecord {
    pub codehash: String,
    pub tier: VerificationTier,
    pub submitter: String,
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector_f1: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    Indexed,
    SourcifyRefs,
    Submissions,
}

/// Content-addressed manifest entry for one verified segment file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentManifestEntry {
    pub kind: SegmentKind,
    pub path: String,
    pub sha256: String,
    pub content_sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub row_count: u64,
    pub unique_codehashes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

/// Complete content-addressed manifest (`index/manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentManifest {
    pub schema_version: u32,
    pub segments: Vec<SegmentManifestEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockCoverage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_block: Option<u64>,
    pub ranges: Vec<[u64; 2]>,
    pub gaps: Vec<[u64; 2]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCount {
    pub unique_codehashes: u64,
    pub addresses: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierBreakdown {
    pub sourcify_ref: TierCount,
    pub bytecode_exact: TierCount,
    pub bytecode_exec_match: TierCount,
    pub revm_equivalent: TierCount,
    pub candidate_compiled: TierCount,
    pub unresolved: TierCount,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProgressTotals {
    pub unique_codehashes: u64,
    pub total_addresses: u64,
    pub unverified_unique_codehashes: u64,
    pub covered_unique_codehashes: u64,
    pub covered_addresses: u64,
    pub unique_coverage_pct: f64,
    pub address_coverage_pct: f64,
    pub unverified_backlog_covered_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEntry {
    pub name: String,
    pub unique_codehashes: u64,
    pub addresses: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupStats {
    pub duplicate_submissions_skipped: u64,
    pub sourcify_superseded_submissions_skipped: u64,
    pub unindexed_submissions_skipped: u64,
}

/// Global or local overarching decompilation progress report (`index/progress.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressReport {
    pub schema_version: u32,
    pub chain_id: u64,
    pub indexed_blocks: BlockCoverage,
    pub totals: ProgressTotals,
    pub tiers: TierBreakdown,
    pub by_bytecode_source: BTreeMap<String, u64>,
    pub contributors: Vec<AttributionEntry>,
    pub models: Vec<AttributionEntry>,
    pub dedup_stats: DedupStats,
}

fn default_chain_id() -> u64 {
    1
}

fn round4(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    (val * 10_000.0).round() / 10_000.0
}

fn pct(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        round4((num as f64 / den as f64) * 100.0)
    }
}

fn is_valid_codehash(norm: &str) -> bool {
    norm.len() == 66 && norm.starts_with("0x") && norm[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn collect_segment_files(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for input in inputs {
        if input.is_file() {
            files.push(input.clone());
        } else if input.is_dir() {
            collect_dir_recursive(input, &mut files)?;
        } else {
            bail!("segment path does not exist: {}", input.display());
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn collect_dir_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_dir_recursive(&path, out)?;
        } else if is_ndjson_segment(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_ndjson_segment(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !name.starts_with('.')
        && (name.ends_with(".ndjson")
            || name.ends_with(".jsonl")
            || name.ends_with(".ndjson.zst")
            || name.ends_with(".jsonl.zst"))
}

fn read_segment_bytes(path: &Path) -> Result<(Vec<u8>, String, String, u64)> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let transport_sha256 = sha256_hex(&raw);
    let compressed_bytes = raw.len() as u64;
    let is_zst = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".zst"));
    let decompressed = if is_zst {
        zstd::stream::decode_all(raw.as_slice())
            .with_context(|| format!("failed to zstd-decode {}", path.display()))?
    } else {
        raw
    };
    let content_sha256 = sha256_hex(&decompressed);
    Ok((
        decompressed,
        transport_sha256,
        content_sha256,
        compressed_bytes,
    ))
}

fn compute_block_coverage(blocks: &BTreeSet<u64>) -> BlockCoverage {
    let Some(&min_block) = blocks.first() else {
        return BlockCoverage::default();
    };
    let Some(&max_block) = blocks.last() else {
        return BlockCoverage::default();
    };
    let mut ranges: Vec<[u64; 2]> = Vec::new();
    let mut iter = blocks.iter().copied();
    let mut start = iter.next().unwrap();
    let mut prev = start;
    for b in iter {
        if b == prev.saturating_add(1) {
            prev = b;
        } else {
            ranges.push([start, prev]);
            start = b;
            prev = b;
        }
    }
    ranges.push([start, prev]);

    let mut gaps = Vec::new();
    for win in ranges.windows(2) {
        let gap_start = win[0][1].saturating_add(1);
        let gap_end = win[1][0].saturating_sub(1);
        if gap_start <= gap_end {
            gaps.push([gap_start, gap_end]);
        }
    }

    BlockCoverage {
        min_block: Some(min_block),
        max_block: Some(max_block),
        ranges,
        gaps,
    }
}

#[derive(Debug, Clone)]
struct CodehashState {
    tier: VerificationTier,
    submitter: Option<String>,
    model: Option<String>,
}

/// Deterministically roll up indexed contract refs, Sourcify refs, and verified submissions
/// into a deduplicated [`ProgressReport`] and content-addressed [`SegmentManifest`].
pub fn rollup_segments(
    indexed_inputs: &[PathBuf],
    sourcify_inputs: &[PathBuf],
    submission_inputs: &[PathBuf],
    chain_id: u64,
) -> Result<(ProgressReport, SegmentManifest)> {
    let indexed_files = collect_segment_files(indexed_inputs)?;
    let sourcify_files = collect_segment_files(sourcify_inputs)?;
    let submission_files = collect_segment_files(submission_inputs)?;

    let mut manifest_entries = Vec::new();
    // codehash -> set of unique addresses pointing to it
    let mut codehash_addresses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // address -> (codehash, bytecode_source) to ensure each address is counted once cleanly
    let mut address_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut blocks: BTreeSet<u64> = BTreeSet::new();
    let mut states: BTreeMap<String, CodehashState> = BTreeMap::new();
    let mut dedup_stats = DedupStats::default();

    // 1. Indexed contract references (Xatu / Sourcify / RPC / Blob)
    for path in &indexed_files {
        let (decompressed, sha256, content_sha256, compressed_bytes) = read_segment_bytes(path)?;
        let text = std::str::from_utf8(&decompressed)
            .with_context(|| format!("non-UTF-8 segment {}", path.display()))?;
        let mut row_count = 0u64;
        let mut seg_codehashes = BTreeSet::new();
        let mut seg_min_blk: Option<u64> = None;
        let mut seg_max_blk: Option<u64> = None;

        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let row: IndexedContractRef = serde_json::from_str(line).with_context(|| {
                format!(
                    "invalid IndexedContractRef at {}:{}",
                    path.display(),
                    line_no + 1
                )
            })?;
            if row.chain_id != chain_id {
                continue;
            }
            let ch = normalize_hex_lower(&row.codehash);
            if !is_valid_codehash(&ch) {
                bail!(
                    "invalid codehash {:?} at {}:{}",
                    row.codehash,
                    path.display(),
                    line_no + 1
                );
            }
            let addr = normalize_address(&row.address);
            if let Some(b) = row.block_number {
                blocks.insert(b);
                seg_min_blk = Some(seg_min_blk.map_or(b, |m| m.min(b)));
                seg_max_blk = Some(seg_max_blk.map_or(b, |m| m.max(b)));
            }
            let source_name = row.bytecode_ref.source_name().to_string();
            if let Some((prev_ch, _)) = address_map.insert(addr.clone(), (ch.clone(), source_name))
                && prev_ch != ch
                && let Some(prev_set) = codehash_addresses.get_mut(&prev_ch)
            {
                prev_set.remove(&addr);
            }
            codehash_addresses
                .entry(ch.clone())
                .or_default()
                .insert(addr);
            states.entry(ch.clone()).or_insert(CodehashState {
                tier: VerificationTier::Unresolved,
                submitter: None,
                model: None,
            });
            seg_codehashes.insert(ch);
            row_count += 1;
        }

        manifest_entries.push(SegmentManifestEntry {
            kind: SegmentKind::Indexed,
            path: path.to_string_lossy().into_owned(),
            sha256,
            content_sha256,
            compressed_bytes,
            uncompressed_bytes: decompressed.len() as u64,
            row_count,
            unique_codehashes: seg_codehashes.len() as u64,
            min_block: seg_min_blk,
            max_block: seg_max_blk,
            cid: None,
        });
    }

    // 2. Sourcify verified references (Tier S — zero source duplication)
    for path in &sourcify_files {
        let (decompressed, sha256, content_sha256, compressed_bytes) = read_segment_bytes(path)?;
        let text = std::str::from_utf8(&decompressed)
            .with_context(|| format!("non-UTF-8 segment {}", path.display()))?;
        let mut row_count = 0u64;
        let mut seg_codehashes = BTreeSet::new();

        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let row: SourcifyRef = serde_json::from_str(line).with_context(|| {
                format!("invalid SourcifyRef at {}:{}", path.display(), line_no + 1)
            })?;
            if row.chain_id != chain_id {
                continue;
            }
            let ch = normalize_hex_lower(&row.codehash);
            if !is_valid_codehash(&ch) {
                bail!(
                    "invalid codehash {:?} at {}:{}",
                    row.codehash,
                    path.display(),
                    line_no + 1
                );
            }
            let addr = normalize_address(&row.address);
            address_map
                .entry(addr.clone())
                .or_insert_with(|| (ch.clone(), "sourcify".to_string()));
            codehash_addresses
                .entry(ch.clone())
                .or_default()
                .insert(addr);
            states.insert(
                ch.clone(),
                CodehashState {
                    tier: VerificationTier::SourcifyRef,
                    submitter: None,
                    model: None,
                },
            );
            seg_codehashes.insert(ch);
            row_count += 1;
        }

        manifest_entries.push(SegmentManifestEntry {
            kind: SegmentKind::SourcifyRefs,
            path: path.to_string_lossy().into_owned(),
            sha256,
            content_sha256,
            compressed_bytes,
            uncompressed_bytes: decompressed.len() as u64,
            row_count,
            unique_codehashes: seg_codehashes.len() as u64,
            min_block: None,
            max_block: None,
            cid: None,
        });
    }

    // 3. Verified decompilation / source submissions (T0..T3; never duplicate Sourcify or lower tiers)
    for path in &submission_files {
        let (decompressed, sha256, content_sha256, compressed_bytes) = read_segment_bytes(path)?;
        let text = std::str::from_utf8(&decompressed)
            .with_context(|| format!("non-UTF-8 segment {}", path.display()))?;
        let mut row_count = 0u64;
        let mut seg_codehashes = BTreeSet::new();

        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let row: VerifiedSubmissionRecord = serde_json::from_str(line).with_context(|| {
                format!(
                    "invalid VerifiedSubmissionRecord at {}:{}",
                    path.display(),
                    line_no + 1
                )
            })?;
            let ch = normalize_hex_lower(&row.codehash);
            if !is_valid_codehash(&ch) {
                bail!(
                    "invalid codehash {:?} at {}:{}",
                    row.codehash,
                    path.display(),
                    line_no + 1
                );
            }
            if !is_allowed_submission_license(&row.license) {
                bail!(
                    "disallowed license {:?} at {}:{}",
                    row.license,
                    path.display(),
                    line_no + 1
                );
            }
            if matches!(
                row.tier,
                VerificationTier::Unresolved | VerificationTier::SourcifyRef
            ) {
                bail!(
                    "invalid submission tier {:?} at {}:{} (submissions must be T0..T3)",
                    row.tier,
                    path.display(),
                    line_no + 1
                );
            }
            row_count += 1;
            seg_codehashes.insert(ch.clone());

            let Some(current) = states.get_mut(&ch) else {
                dedup_stats.unindexed_submissions_skipped += 1;
                continue;
            };
            if current.tier == VerificationTier::SourcifyRef {
                dedup_stats.sourcify_superseded_submissions_skipped += 1;
                continue;
            }
            if row.tier.rank() <= current.tier.rank() {
                dedup_stats.duplicate_submissions_skipped += 1;
                continue;
            }
            current.tier = row.tier;
            current.submitter = Some(row.submitter);
            current.model = row.model;
        }

        manifest_entries.push(SegmentManifestEntry {
            kind: SegmentKind::Submissions,
            path: path.to_string_lossy().into_owned(),
            sha256,
            content_sha256,
            compressed_bytes,
            uncompressed_bytes: decompressed.len() as u64,
            row_count,
            unique_codehashes: seg_codehashes.len() as u64,
            min_block: None,
            max_block: None,
            cid: None,
        });
    }

    let report = finalize_progress(
        chain_id,
        &blocks,
        &codehash_addresses,
        &address_map,
        &states,
        dedup_stats,
    );
    let manifest = SegmentManifest {
        schema_version: 1,
        segments: manifest_entries,
    };
    Ok((report, manifest))
}

fn finalize_progress(
    chain_id: u64,
    blocks: &BTreeSet<u64>,
    codehash_addresses: &BTreeMap<String, BTreeSet<String>>,
    address_map: &BTreeMap<String, (String, String)>,
    states: &BTreeMap<String, CodehashState>,
    dedup_stats: DedupStats,
) -> ProgressReport {
    let mut tiers = TierBreakdown::default();
    let mut contributors_acc: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut models_acc: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for (ch, st) in states {
        let addr_count = codehash_addresses
            .get(ch)
            .map_or(0u64, |set| set.len() as u64);
        let bucket = match st.tier {
            VerificationTier::SourcifyRef => &mut tiers.sourcify_ref,
            VerificationTier::BytecodeExact => &mut tiers.bytecode_exact,
            VerificationTier::BytecodeExecMatch => &mut tiers.bytecode_exec_match,
            VerificationTier::RevmEquivalent => &mut tiers.revm_equivalent,
            VerificationTier::CandidateCompiled => &mut tiers.candidate_compiled,
            VerificationTier::Unresolved => &mut tiers.unresolved,
        };
        bucket.unique_codehashes += 1;
        bucket.addresses += addr_count;

        if let Some(sub) = &st.submitter {
            let entry = contributors_acc.entry(sub.clone()).or_default();
            entry.0 += 1;
            entry.1 += addr_count;
        }
        if let Some(model) = &st.model {
            let entry = models_acc.entry(model.clone()).or_default();
            entry.0 += 1;
            entry.1 += addr_count;
        }
    }

    let mut by_bytecode_source: BTreeMap<String, u64> = BTreeMap::new();
    for (_, src) in address_map.values() {
        *by_bytecode_source.entry(src.clone()).or_default() += 1;
    }

    let unique_codehashes = states.len() as u64;
    let total_addresses = address_map.len() as u64;
    let covered_unique_codehashes =
        unique_codehashes.saturating_sub(tiers.unresolved.unique_codehashes);
    let covered_addresses = total_addresses.saturating_sub(tiers.unresolved.addresses);
    let unverified_unique_codehashes =
        unique_codehashes.saturating_sub(tiers.sourcify_ref.unique_codehashes);
    let decompiled_non_sourcify =
        covered_unique_codehashes.saturating_sub(tiers.sourcify_ref.unique_codehashes);

    let totals = ProgressTotals {
        unique_codehashes,
        total_addresses,
        unverified_unique_codehashes,
        covered_unique_codehashes,
        covered_addresses,
        unique_coverage_pct: pct(covered_unique_codehashes, unique_codehashes),
        address_coverage_pct: pct(covered_addresses, total_addresses),
        unverified_backlog_covered_pct: pct(decompiled_non_sourcify, unverified_unique_codehashes),
    };

    let mut contributors: Vec<AttributionEntry> = contributors_acc
        .into_iter()
        .map(|(name, (unique_codehashes, addresses))| AttributionEntry {
            name,
            unique_codehashes,
            addresses,
        })
        .collect();
    contributors.sort_by(|a, b| {
        b.unique_codehashes
            .cmp(&a.unique_codehashes)
            .then_with(|| b.addresses.cmp(&a.addresses))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut models: Vec<AttributionEntry> = models_acc
        .into_iter()
        .map(|(name, (unique_codehashes, addresses))| AttributionEntry {
            name,
            unique_codehashes,
            addresses,
        })
        .collect();
    models.sort_by(|a, b| {
        b.unique_codehashes
            .cmp(&a.unique_codehashes)
            .then_with(|| b.addresses.cmp(&a.addresses))
            .then_with(|| a.name.cmp(&b.name))
    });

    ProgressReport {
        schema_version: 1,
        chain_id,
        indexed_blocks: compute_block_coverage(blocks),
        totals,
        tiers,
        by_bytecode_source,
        contributors,
        models,
        dedup_stats,
    }
}

impl AtlasStore {
    /// Compute an overarching [`ProgressReport`] directly from the local SQLite store
    /// (`bytecodes`, `addresses`, `verified_ground_truth`, and `decompilations`).
    pub fn progress_report(&self) -> Result<ProgressReport> {
        let mut codehash_addresses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut address_map: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut blocks: BTreeSet<u64> = BTreeSet::new();
        let mut states: BTreeMap<String, CodehashState> = BTreeMap::new();

        {
            let mut stmt = self.conn.prepare("SELECT codehash FROM bytecodes")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for row in rows {
                let ch = normalize_hex_lower(&row?);
                codehash_addresses.entry(ch.clone()).or_default();
                states.entry(ch).or_insert(CodehashState {
                    tier: VerificationTier::Unresolved,
                    submitter: None,
                    model: None,
                });
            }
        }

        {
            let mut stmt = self
                .conn
                .prepare("SELECT address, codehash, block_number, source FROM addresses")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (addr_raw, ch_raw, blk_opt, src) = row?;
                let addr = normalize_address(&addr_raw);
                let ch = normalize_hex_lower(&ch_raw);
                if let Some(b) = blk_opt
                    && b >= 0
                {
                    blocks.insert(b as u64);
                }
                address_map.insert(addr.clone(), (ch.clone(), src));
                codehash_addresses
                    .entry(ch.clone())
                    .or_default()
                    .insert(addr);
                states.entry(ch).or_insert(CodehashState {
                    tier: VerificationTier::Unresolved,
                    submitter: None,
                    model: None,
                });
            }
        }

        {
            let mut stmt = self
                .conn
                .prepare("SELECT codehash FROM verified_ground_truth")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for row in rows {
                let ch = normalize_hex_lower(&row?);
                if let Some(st) = states.get_mut(&ch) {
                    st.tier = VerificationTier::SourcifyRef;
                }
            }
        }

        let mut dedup_stats = DedupStats::default();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT codehash, pass_name, model FROM decompilations ORDER BY created_at ASC, codehash ASC")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (ch_raw, pass_name, model) = row?;
                let ch = normalize_hex_lower(&ch_raw);
                let tier = infer_local_pass_tier(&pass_name);
                let Some(st) = states.get_mut(&ch) else {
                    dedup_stats.unindexed_submissions_skipped += 1;
                    continue;
                };
                if st.tier == VerificationTier::SourcifyRef {
                    dedup_stats.sourcify_superseded_submissions_skipped += 1;
                    continue;
                }
                if tier.rank() <= st.tier.rank() {
                    dedup_stats.duplicate_submissions_skipped += 1;
                    continue;
                }
                st.tier = tier;
                st.model = Some(model);
            }
        }

        Ok(finalize_progress(
            1,
            &blocks,
            &codehash_addresses,
            &address_map,
            &states,
            dedup_stats,
        ))
    }
}

fn infer_local_pass_tier(pass_name: &str) -> VerificationTier {
    let lower = pass_name.to_ascii_lowercase();
    if lower.contains("exact") || lower.contains("t0") {
        VerificationTier::BytecodeExact
    } else if lower.contains("exec") || lower.contains("t1") {
        VerificationTier::BytecodeExecMatch
    } else if lower.contains("revm") || lower.contains("t2") {
        VerificationTier::RevmEquivalent
    } else {
        VerificationTier::CandidateCompiled
    }
}

fn ascii_bar(pct_val: f64, width: usize) -> String {
    let clamped = if pct_val.is_finite() {
        pct_val.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(width - filled))
}

/// Render a concise, deterministic ASCII overarching progress dashboard for terminal output.
pub fn render_progress_summary(report: &ProgressReport) -> String {
    let t = &report.totals;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "evm-atlas overarching progress (chain_id={})",
        report.chain_id
    );
    let _ = writeln!(
        out,
        "  Unique codehashes : {} {:6.2}% ({}/{})",
        ascii_bar(t.unique_coverage_pct, 24),
        t.unique_coverage_pct,
        t.covered_unique_codehashes,
        t.unique_codehashes,
    );
    let _ = writeln!(
        out,
        "  Deployed addresses: {} {:6.2}% ({}/{})",
        ascii_bar(t.address_coverage_pct, 24),
        t.address_coverage_pct,
        t.covered_addresses,
        t.total_addresses,
    );
    let non_sourcify_done = t
        .covered_unique_codehashes
        .saturating_sub(report.tiers.sourcify_ref.unique_codehashes);
    let _ = writeln!(
        out,
        "  Unverified backlog: {} {:6.2}% ({}/{})",
        ascii_bar(t.unverified_backlog_covered_pct, 24),
        t.unverified_backlog_covered_pct,
        non_sourcify_done,
        t.unverified_unique_codehashes,
    );

    if let (Some(min_b), Some(max_b)) = (
        report.indexed_blocks.min_block,
        report.indexed_blocks.max_block,
    ) {
        let _ = writeln!(
            out,
            "  Indexed blocks    : {}..={} ({} range(s), {} gap(s))",
            min_b,
            max_b,
            report.indexed_blocks.ranges.len(),
            report.indexed_blocks.gaps.len()
        );
    }

    let _ = writeln!(out, "\nTier breakdown:");
    let rows = [
        (
            VerificationTier::SourcifyRef,
            "sourcify_ref (ref only)",
            &report.tiers.sourcify_ref,
        ),
        (
            VerificationTier::BytecodeExact,
            "bytecode_exact",
            &report.tiers.bytecode_exact,
        ),
        (
            VerificationTier::BytecodeExecMatch,
            "bytecode_exec_match",
            &report.tiers.bytecode_exec_match,
        ),
        (
            VerificationTier::RevmEquivalent,
            "revm_equivalent",
            &report.tiers.revm_equivalent,
        ),
        (
            VerificationTier::CandidateCompiled,
            "candidate_compiled",
            &report.tiers.candidate_compiled,
        ),
        (
            VerificationTier::Unresolved,
            "unresolved",
            &report.tiers.unresolved,
        ),
    ];
    for (tier, label, count) in rows {
        let _ = writeln!(
            out,
            "  [{}] {:<24} {:>10} codehashes | {:>12} addresses",
            tier.short_tag(),
            label,
            count.unique_codehashes,
            count.addresses
        );
    }

    if !report.by_bytecode_source.is_empty() {
        let _ = writeln!(out, "\nBytecode index sources (addresses):");
        for (src, count) in &report.by_bytecode_source {
            let _ = writeln!(out, "  {src:<16} {count}");
        }
    }

    if !report.contributors.is_empty() {
        let _ = writeln!(out, "\nTop contributors (winning non-Sourcify codehashes):");
        for c in report.contributors.iter().take(10) {
            let _ = writeln!(
                out,
                "  {:<24} {:>8} codehashes | {:>10} addresses",
                c.name, c.unique_codehashes, c.addresses
            );
        }
    }

    if !report.models.is_empty() {
        let _ = writeln!(out, "\nModels (winning non-Sourcify codehashes):");
        for m in report.models.iter().take(10) {
            let _ = writeln!(
                out,
                "  {:<24} {:>8} codehashes | {:>10} addresses",
                m.name, m.unique_codehashes, m.addresses
            );
        }
    }

    if report.dedup_stats.duplicate_submissions_skipped > 0
        || report.dedup_stats.sourcify_superseded_submissions_skipped > 0
        || report.dedup_stats.unindexed_submissions_skipped > 0
    {
        let _ = writeln!(
            out,
            "\nDeduplication: duplicate={} sourcify_superseded={} unindexed={}",
            report.dedup_stats.duplicate_submissions_skipped,
            report.dedup_stats.sourcify_superseded_submissions_skipped,
            report.dedup_stats.unindexed_submissions_skipped
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::keccak256_hex;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "evm_atlas_progress_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rollup_merges_xatu_sourcify_and_tiered_submissions_without_double_counting() {
        let root = temp_dir("rollup");
        let ch_sourcify = keccak256_hex(b"contract_sourcify");
        let ch_exact = keccak256_hex(b"contract_exact");
        let ch_exec = keccak256_hex(b"contract_exec");
        let ch_dark = keccak256_hex(b"contract_dark");
        let ch_unindexed = keccak256_hex(b"contract_unindexed");

        // Xatu indexed segment (.ndjson.zst): 5 addresses across 4 unique codehashes
        let indexed_rows = [
            IndexedContractRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000001".into(),
                codehash: ch_sourcify.clone(),
                block_number: Some(100),
                bytecode_ref: BytecodeRef::Xatu {
                    network: "mainnet".into(),
                    table: "canonical_execution_contracts".into(),
                    partition: Some("2024-01-01".into()),
                    url: None,
                },
            },
            IndexedContractRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000002".into(),
                codehash: ch_exact.clone(),
                block_number: Some(101),
                bytecode_ref: BytecodeRef::Xatu {
                    network: "mainnet".into(),
                    table: "canonical_execution_contracts".into(),
                    partition: Some("2024-01-01".into()),
                    url: None,
                },
            },
            // Clone of ch_exact at a second address -> address multiplier!
            IndexedContractRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000003".into(),
                codehash: ch_exact.clone(),
                block_number: Some(105),
                bytecode_ref: BytecodeRef::Xatu {
                    network: "mainnet".into(),
                    table: "canonical_execution_contracts".into(),
                    partition: Some("2024-01-01".into()),
                    url: None,
                },
            },
            IndexedContractRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000004".into(),
                codehash: ch_exec.clone(),
                block_number: Some(106),
                bytecode_ref: BytecodeRef::Xatu {
                    network: "mainnet".into(),
                    table: "canonical_execution_contracts".into(),
                    partition: Some("2024-01-01".into()),
                    url: None,
                },
            },
            IndexedContractRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000005".into(),
                codehash: ch_dark.clone(),
                block_number: Some(107),
                bytecode_ref: BytecodeRef::Xatu {
                    network: "mainnet".into(),
                    table: "canonical_execution_contracts".into(),
                    partition: Some("2024-01-01".into()),
                    url: None,
                },
            },
        ];
        let indexed_ndjson = indexed_rows
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let indexed_path = root.join("indexed.ndjson.zst");
        fs::write(
            &indexed_path,
            zstd::stream::encode_all(indexed_ndjson.as_bytes(), 3).unwrap(),
        )
        .unwrap();

        // Sourcify ref segment (.ndjson)
        let sourcify_path = root.join("sourcify.ndjson");
        fs::write(
            &sourcify_path,
            serde_json::to_string(&SourcifyRef {
                chain_id: 1,
                address: "0x0000000000000000000000000000000000000001".into(),
                codehash: ch_sourcify.clone(),
                match_type: "exact_match".into(),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.26".into()),
                metadata_cid: None,
            })
            .unwrap(),
        )
        .unwrap();

        // Submissions segment: includes Sourcify-superseded, upgrade T3 -> T0, duplicate T1, and unindexed
        let subs = [
            // Superseded by Sourcify ref
            VerifiedSubmissionRecord {
                codehash: ch_sourcify,
                tier: VerificationTier::BytecodeExact,
                submitter: "alice".into(),
                license: "MIT".into(),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.26".into()),
                pass_name: None,
                model: None,
                selector_f1: Some(1.0),
                artifact_sha256: None,
            },
            // First T3 candidate for ch_exact, then upgraded to T0 exact match
            VerifiedSubmissionRecord {
                codehash: ch_exact.clone(),
                tier: VerificationTier::CandidateCompiled,
                submitter: "bob".into(),
                license: "MIT".into(),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.26".into()),
                pass_name: None,
                model: Some("model-a".into()),
                selector_f1: Some(0.9),
                artifact_sha256: None,
            },
            VerifiedSubmissionRecord {
                codehash: ch_exact.clone(),
                tier: VerificationTier::BytecodeExact,
                submitter: "alice".into(),
                license: "MIT OR Apache-2.0".into(),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.26".into()),
                pass_name: None,
                model: Some("model-b".into()),
                selector_f1: Some(1.0),
                artifact_sha256: None,
            },
            // Lower-tier duplicate after T0 -> skipped
            VerifiedSubmissionRecord {
                codehash: ch_exact,
                tier: VerificationTier::BytecodeExecMatch,
                submitter: "carol".into(),
                license: "CC0-1.0".into(),
                compiler: None,
                compiler_version: None,
                pass_name: None,
                model: None,
                selector_f1: Some(1.0),
                artifact_sha256: None,
            },
            // T1 exec match for ch_exec
            VerifiedSubmissionRecord {
                codehash: ch_exec,
                tier: VerificationTier::BytecodeExecMatch,
                submitter: "bob".into(),
                license: "Apache-2.0".into(),
                compiler: Some("solc".into()),
                compiler_version: Some("0.8.26".into()),
                pass_name: None,
                model: Some("model-a".into()),
                selector_f1: Some(1.0),
                artifact_sha256: None,
            },
            // Unindexed codehash -> skipped
            VerifiedSubmissionRecord {
                codehash: ch_unindexed,
                tier: VerificationTier::BytecodeExact,
                submitter: "dave".into(),
                license: "MIT".into(),
                compiler: None,
                compiler_version: None,
                pass_name: None,
                model: None,
                selector_f1: None,
                artifact_sha256: None,
            },
        ];
        let subs_path = root.join("submissions.ndjson");
        fs::write(
            &subs_path,
            subs.iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();

        let (report, manifest) =
            rollup_segments(&[indexed_path], &[sourcify_path], &[subs_path], 1).unwrap();

        assert_eq!(manifest.segments.len(), 3);
        assert_eq!(report.totals.unique_codehashes, 4);
        assert_eq!(report.totals.total_addresses, 5);
        assert_eq!(report.totals.covered_unique_codehashes, 3);
        assert_eq!(report.totals.covered_addresses, 4);
        assert_eq!(report.totals.unique_coverage_pct, 75.0);
        assert_eq!(report.totals.address_coverage_pct, 80.0);
        assert_eq!(report.totals.unverified_unique_codehashes, 3);
        assert_eq!(report.totals.unverified_backlog_covered_pct, 66.6667);

        assert_eq!(report.tiers.sourcify_ref.unique_codehashes, 1);
        assert_eq!(report.tiers.bytecode_exact.unique_codehashes, 1);
        assert_eq!(report.tiers.bytecode_exact.addresses, 2); // clone multiplier!
        assert_eq!(report.tiers.bytecode_exec_match.unique_codehashes, 1);
        assert_eq!(report.tiers.unresolved.unique_codehashes, 1);

        assert_eq!(report.indexed_blocks.ranges, vec![[100, 101], [105, 107]]);
        assert_eq!(report.indexed_blocks.gaps, vec![[102, 104]]);
        assert_eq!(report.by_bytecode_source.get("xatu"), Some(&5));
        assert_eq!(
            report.dedup_stats.sourcify_superseded_submissions_skipped,
            1
        );
        assert_eq!(report.dedup_stats.duplicate_submissions_skipped, 1);
        assert_eq!(report.dedup_stats.unindexed_submissions_skipped, 1);

        let rendered = render_progress_summary(&report);
        assert!(rendered.contains("75.00% (3/4)"));
        assert!(rendered.contains("80.00% (4/5)"));
        assert!(rendered.contains("alice"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn local_sqlite_progress_report_tracks_ground_truth_and_decompilations() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let c1 = [0x60, 0x01, 0x00];
        let c2 = [0x60, 0x02, 0x00];
        let c3 = [0x60, 0x03, 0x00];
        let a1 = store
            .upsert_bytecode(
                &c1,
                Some("0x1111111111111111111111111111111111111111"),
                Some(10),
                "rpc",
                None,
            )
            .unwrap();
        let a2 = store
            .upsert_bytecode(
                &c2,
                Some("0x2222222222222222222222222222222222222222"),
                Some(11),
                "rpc",
                None,
            )
            .unwrap();
        store
            .upsert_bytecode(
                &c2,
                Some("0x2222222222222222222222222222222222222223"),
                Some(12),
                "rpc",
                None,
            )
            .unwrap();
        store
            .upsert_bytecode(
                &c3,
                Some("0x3333333333333333333333333333333333333333"),
                Some(13),
                "rpc",
                None,
            )
            .unwrap();

        // Mark c1 as Sourcify verified ground truth
        store
            .conn
            .execute(
                "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json) VALUES (?1, 'sourcify', '[]')",
                [&a1.codehash],
            )
            .unwrap();
        // Mark c2 as decompiled T0 exact match
        store
            .conn
            .execute(
                "INSERT INTO decompilations (codehash, pass_name, model, source_code) VALUES (?1, 't0_exact', 'test-model', 'contract C {}')",
                [&a2.codehash],
            )
            .unwrap();

        let report = store.progress_report().unwrap();
        assert_eq!(report.totals.unique_codehashes, 3);
        assert_eq!(report.totals.total_addresses, 4);
        assert_eq!(report.totals.covered_unique_codehashes, 2);
        assert_eq!(report.totals.covered_addresses, 3);
        assert_eq!(report.tiers.sourcify_ref.unique_codehashes, 1);
        assert_eq!(report.tiers.bytecode_exact.unique_codehashes, 1);
        assert_eq!(report.tiers.bytecode_exact.addresses, 2);
        assert_eq!(report.tiers.unresolved.unique_codehashes, 1);
    }
}
