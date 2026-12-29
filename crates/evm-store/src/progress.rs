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

use crate::segment::{
    Address, Codehash, NO_ADDRESS, Row, collect_segment_files, parse_codehash, read_segment,
};
use crate::verify::{NotChecked, VerificationTier};
use crate::{AtlasStore, MAINNET, chain_of_addresses};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;

mod unresolved;
pub use unresolved::{
    Clones, UnindexedContract, Unresolved, UnresolvedContract, render_unresolved,
    unresolved_in_segments,
};

/// External canonical pointer for a runtime bytecode blob (avoids duplicating Xatu/Sourcify data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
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

    /// Every text with its name.
    pub(crate) fn texts(&self) -> [(&'static str, Option<&String>); 4] {
        const NONE: (&str, Option<&String>) = ("", None);
        match self {
            Self::Xatu {
                network,
                table,
                partition,
                url,
            } => [
                ("network", Some(network)),
                ("table", Some(table)),
                ("partition", partition.as_ref()),
                ("url", url.as_ref()),
            ],
            Self::Sourcify {
                chain_id: _,
                address,
                match_type,
            } => [
                ("address", Some(address)),
                ("match_type", match_type.as_ref()),
                NONE,
                NONE,
            ],
            Self::Rpc {
                block_number: _,
                tx_hash,
            } => [("tx_hash", tx_hash.as_ref()), NONE, NONE, NONE],
            Self::Blob { sha256, url, cid } => [
                ("sha256", Some(sha256)),
                ("url", url.as_ref()),
                ("cid", cid.as_ref()),
                NONE,
            ],
        }
    }
}

/// One row of an indexed-contract segment (`segments/indexed/*.ndjson[.zst]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Digest of the published bundle, see [`crate::verify::SubmissionBundle::published`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// What the tier says nothing about, as in the report. Whoever reads a segment has no report, and
    /// would take the comments of an exact match for proven. Absent in records of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_checked: Option<Vec<NotChecked>>,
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
    /// Everything between the listed gaps, so the omitted ones are inside these ranges.
    pub ranges: Vec<[u64; 2]>,
    /// The longest gaps, at most [`MAX_LISTED_GAPS`], in the order of the blocks.
    pub gaps: Vec<[u64; 2]>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_gaps: u64,
    /// Number of blocks in the omitted gaps.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_gap_blocks: u64,
}

/// Many blocks create no contract, so an index of all of them has more than a million gaps. The
/// report is a summary that is fetched as a whole, and must not grow with the chain.
const MAX_LISTED_GAPS: usize = 1000;

fn is_zero(n: &u64) -> bool {
    *n == 0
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

fn compute_block_coverage(blocks: &BTreeSet<u64>) -> BlockCoverage {
    let (Some(&min_block), Some(&max_block)) = (blocks.first(), blocks.last()) else {
        return BlockCoverage::default();
    };
    let mut gaps: Vec<[u64; 2]> = blocks
        .iter()
        .zip(blocks.iter().skip(1))
        .filter(|&(before, after)| after - before > 1)
        .map(|(before, after)| [before + 1, after - 1])
        .collect();

    let mut omitted = Vec::new();
    if gaps.len() > MAX_LISTED_GAPS {
        gaps.sort_unstable_by_key(|&[first, last]| (Reverse(last - first), first));
        omitted = gaps.split_off(MAX_LISTED_GAPS);
        gaps.sort_unstable();
    }

    let mut ranges = Vec::with_capacity(gaps.len() + 1);
    let mut start = min_block;
    for &[first, last] in &gaps {
        ranges.push([start, first - 1]);
        start = last + 1;
    }
    ranges.push([start, max_block]);

    BlockCoverage {
        min_block: Some(min_block),
        max_block: Some(max_block),
        ranges,
        gaps,
        omitted_gaps: omitted.len() as u64,
        omitted_gap_blocks: omitted.iter().map(|[first, last]| last - first + 1).sum(),
    }
}

struct CodehashState {
    codehash: Codehash,
    tier: VerificationTier,
    submitter: Option<String>,
    model: Option<String>,
    addresses: u64,
}

/// How much a row says about which code an address has now, in rising order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    Reference,
    Indexed,
    IndexedInBlock,
}

impl Evidence {
    fn indexed(block: Option<u64>) -> Self {
        match block {
            Some(_) => Self::IndexedInBlock,
            None => Self::Indexed,
        }
    }
}

/// What one row says about the code at an address. There can be tens of millions of these, so they
/// have 40 bytes: codehash and source are positions in the tables of [`Rollup`], and the block is
/// split into halves, high one first, which orders like the number and needs no padding.
#[derive(Debug, Clone)]
struct Sighting {
    address: Address,
    block: [u32; 2],
    codehash: u32,
    source: u32,
    evidence: Evidence,
}

impl Sighting {
    fn block_number(&self) -> Option<u64> {
        let [high, low] = self.block.map(u64::from);
        (self.evidence == Evidence::IndexedInBlock).then_some(high << 32 | low)
    }
}

/// How many rows are collected before the superseded ones are dropped for the first time. Small in
/// tests, so that they cover it.
const FIRST_COMPACTION: usize = if cfg!(test) { 64 } else { 1 << 20 };

/// Everything known so far, by address and codehash.
struct Rollup {
    codehash_ids: HashMap<Codehash, u32>,
    codehashes: Vec<CodehashState>,
    /// Each source with the number of its addresses.
    sources: Vec<(String, u64)>,
    /// Can have several rows for one address until [`Rollup::compact`]. A hash table would need
    /// about three times the memory: part of it is empty, and it exists twice while it grows.
    sightings: Vec<Sighting>,
    compact_at: usize,
    blocks: BTreeSet<u64>,
    dedup_stats: DedupStats,
}

impl Rollup {
    fn new() -> Self {
        Self {
            codehash_ids: HashMap::new(),
            codehashes: Vec::new(),
            sources: Vec::new(),
            sightings: Vec::new(),
            compact_at: FIRST_COMPACTION,
            blocks: BTreeSet::new(),
            dedup_stats: DedupStats::default(),
        }
    }

    fn see_codehash(&mut self, codehash: Codehash) -> u32 {
        *self.codehash_ids.entry(codehash).or_insert_with(|| {
            self.codehashes.push(CodehashState {
                codehash,
                tier: VerificationTier::Unresolved,
                submitter: None,
                model: None,
                addresses: 0,
            });
            (self.codehashes.len() - 1) as u32
        })
    }

    fn see_source(&mut self, source: &str) -> u32 {
        let known = self.sources.iter().position(|(name, _)| name == source);
        known.unwrap_or_else(|| {
            self.sources.push((source.to_string(), 0));
            self.sources.len() - 1
        }) as u32
    }

    /// One more address. Unlike [`Rollup::see_address`], this keeps no row, so the caller has to
    /// know that the address did not count yet.
    fn count_address(&mut self, codehash: u32, source: u32) {
        self.codehashes[codehash as usize].addresses += 1;
        self.sources[source as usize].1 += 1;
    }

    fn see_address(
        &mut self,
        address: Address,
        evidence: Evidence,
        block: Option<u64>,
        codehash: u32,
        source: &str,
    ) {
        self.blocks.extend(block);
        let source = self.see_source(source);
        let block = block.unwrap_or(0);
        self.sightings.push(Sighting {
            address,
            block: [(block >> 32) as u32, block as u32],
            codehash,
            source,
            evidence,
        });
        if self.sightings.len() >= self.compact_at {
            self.compact();
            // Twice what is left, so that sorting stays a small part of the work.
            self.compact_at = FIRST_COMPACTION.max(2 * self.sightings.len());
        }
    }

    /// Keep one row per address. An address has one code, although it can get another one
    /// (`CREATE2` after `SELFDESTRUCT`, EIP-7702). The newest indexed row counts. Without an
    /// indexed row, a Sourcify reference does. Rows that contradict each other in the same block
    /// are ordered by content, so the result does not depend on the order of the files.
    fn compact(&mut self) {
        let (codehashes, sources) = (&self.codehashes, &self.sources);
        let by_content = |a: &Sighting, b: &Sighting| -> Ordering {
            let codehash = |s: &Sighting| &codehashes[s.codehash as usize].codehash;
            let source = |s: &Sighting| &sources[s.source as usize].0;
            codehash(a)
                .cmp(codehash(b))
                .then_with(|| source(a).cmp(source(b)))
        };
        // The row that counts comes first, and `dedup_by` keeps the first one.
        self.sightings.sort_unstable_by(|a, b| {
            a.address
                .cmp(&b.address)
                .then_with(|| (b.evidence, b.block).cmp(&(a.evidence, a.block)))
                .then_with(|| by_content(b, a))
        });
        self.sightings
            .dedup_by(|next, kept| next.address == kept.address);
    }

    fn see_submission(
        &mut self,
        codehash: Codehash,
        tier: VerificationTier,
        submitter: Option<String>,
        model: Option<String>,
    ) {
        let Some(&id) = self.codehash_ids.get(&codehash) else {
            self.dedup_stats.unindexed_submissions_skipped += 1;
            return;
        };
        let current = &mut self.codehashes[id as usize];
        if current.tier == VerificationTier::SourcifyRef {
            self.dedup_stats.sourcify_superseded_submissions_skipped += 1;
        } else if tier.rank() <= current.tier.rank() {
            self.dedup_stats.duplicate_submissions_skipped += 1;
        } else {
            current.tier = tier;
            current.submitter = submitter;
            current.model = model;
        }
    }

    fn finish(mut self, chain_id: u64) -> ProgressReport {
        self.compact();
        for sighting in std::mem::take(&mut self.sightings) {
            self.count_address(sighting.codehash, sighting.source);
        }

        let mut tiers = TierBreakdown::default();
        let mut contributors: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut models: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for state in &self.codehashes {
            let bucket = match state.tier {
                VerificationTier::SourcifyRef => &mut tiers.sourcify_ref,
                VerificationTier::BytecodeExact => &mut tiers.bytecode_exact,
                VerificationTier::BytecodeExecMatch => &mut tiers.bytecode_exec_match,
                VerificationTier::RevmEquivalent => &mut tiers.revm_equivalent,
                VerificationTier::CandidateCompiled => &mut tiers.candidate_compiled,
                VerificationTier::Unresolved => &mut tiers.unresolved,
            };
            bucket.unique_codehashes += 1;
            bucket.addresses += state.addresses;
            for (name, totals) in [
                (&state.submitter, &mut contributors),
                (&state.model, &mut models),
            ] {
                if let Some(name) = name {
                    let total = totals.entry(name.clone()).or_default();
                    total.0 += 1;
                    total.1 += state.addresses;
                }
            }
        }

        let unique_codehashes = self.codehashes.len() as u64;
        let total_addresses = self.sources.iter().map(|(_, count)| count).sum();
        let covered_unique_codehashes = unique_codehashes - tiers.unresolved.unique_codehashes;
        let covered_addresses = total_addresses - tiers.unresolved.addresses;
        let unverified_unique_codehashes = unique_codehashes - tiers.sourcify_ref.unique_codehashes;
        let decompiled_non_sourcify =
            covered_unique_codehashes - tiers.sourcify_ref.unique_codehashes;
        ProgressReport {
            schema_version: 1,
            chain_id,
            indexed_blocks: compute_block_coverage(&self.blocks),
            totals: ProgressTotals {
                unique_codehashes,
                total_addresses,
                unverified_unique_codehashes,
                covered_unique_codehashes,
                covered_addresses,
                unique_coverage_pct: pct(covered_unique_codehashes, unique_codehashes),
                address_coverage_pct: pct(covered_addresses, total_addresses),
                unverified_backlog_covered_pct: pct(
                    decompiled_non_sourcify,
                    unverified_unique_codehashes,
                ),
            },
            tiers,
            by_bytecode_source: self
                .sources
                .into_iter()
                .filter(|(_, count)| *count > 0)
                .collect(),
            contributors: attribution(contributors),
            models: attribution(models),
            dedup_stats: self.dedup_stats,
        }
    }
}

fn attribution(totals: BTreeMap<String, (u64, u64)>) -> Vec<AttributionEntry> {
    let mut entries: Vec<AttributionEntry> = totals
        .into_iter()
        .map(|(name, (unique_codehashes, addresses))| AttributionEntry {
            name,
            unique_codehashes,
            addresses,
        })
        .collect();
    entries.sort_by(|a, b| {
        b.unique_codehashes
            .cmp(&a.unique_codehashes)
            .then_with(|| b.addresses.cmp(&a.addresses))
            .then_with(|| a.name.cmp(&b.name))
    });
    entries
}

/// Deterministically roll up indexed contract refs, Sourcify refs, and verified submissions
/// into a deduplicated [`ProgressReport`] and content-addressed [`SegmentManifest`].
///
/// Rows of other chains are checked, but do not count. The manifest describes whole files.
pub fn rollup_segments(
    indexed_inputs: &[PathBuf],
    sourcify_inputs: &[PathBuf],
    submission_inputs: &[PathBuf],
    chain_id: u64,
) -> Result<(ProgressReport, SegmentManifest)> {
    let (rollup, manifest) =
        read_segments(indexed_inputs, sourcify_inputs, submission_inputs, chain_id)?;
    Ok((rollup.finish(chain_id), manifest))
}

fn read_segments(
    indexed_inputs: &[PathBuf],
    sourcify_inputs: &[PathBuf],
    submission_inputs: &[PathBuf],
    chain_id: u64,
) -> Result<(Rollup, SegmentManifest)> {
    let mut rollup = Rollup::new();
    let mut segments = Vec::new();
    // Submissions come last: they only count for codehashes that are known by then.
    for (inputs, kind) in [
        (indexed_inputs, SegmentKind::Indexed),
        (sourcify_inputs, SegmentKind::SourcifyRefs),
        (submission_inputs, SegmentKind::Submissions),
    ] {
        for path in collect_segment_files(inputs)? {
            segments.push(read_segment(&path, kind, |row| match row {
                Row::Indexed {
                    chain_id: chain,
                    address,
                    codehash,
                    block_number,
                    source,
                } if chain == chain_id => {
                    let codehash = rollup.see_codehash(codehash);
                    rollup.see_address(
                        address,
                        Evidence::indexed(block_number),
                        block_number,
                        codehash,
                        source,
                    );
                }
                Row::Sourcify {
                    chain_id: chain,
                    address,
                    codehash,
                } if chain == chain_id => {
                    let id = rollup.see_codehash(codehash);
                    rollup.codehashes[id as usize].tier = VerificationTier::SourcifyRef;
                    if address != NO_ADDRESS {
                        rollup.see_address(address, Evidence::Reference, None, id, "sourcify");
                    }
                }
                Row::Submission { codehash, record } => rollup.see_submission(
                    codehash,
                    record.tier,
                    Some(record.submitter),
                    record.model,
                ),
                Row::Indexed { .. } | Row::Sourcify { .. } => {}
            })?);
        }
    }
    let manifest = SegmentManifest {
        schema_version: 1,
        segments,
    };
    Ok((rollup, manifest))
}

impl AtlasStore {
    /// Compute an overarching [`ProgressReport`] directly from the local SQLite store
    /// (`bytecodes`, `addresses`, `verified_ground_truth`, and `decompilations`).
    pub fn progress_report(&self) -> Result<ProgressReport> {
        // One snapshot for all tables, because another process may be adding contracts.
        let _snapshot = self.conn.unchecked_transaction()?;
        let mut rollup = Rollup::new();

        let mut stmt = self.conn.prepare("SELECT codehash FROM bytecodes")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            rollup.see_codehash(parse_codehash(row.get_ref(0)?.as_str()?)?);
        }

        // The address is the key of this table, so each row is another one, and none has to be kept.
        let mut stmt = self
            .conn
            .prepare("SELECT codehash, block_number, source FROM addresses")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let codehash = rollup.see_codehash(parse_codehash(row.get_ref(0)?.as_str()?)?);
            let block = row.get::<_, Option<i64>>(1)?;
            rollup
                .blocks
                .extend(block.and_then(|b| u64::try_from(b).ok()));
            let source = rollup.see_source(row.get_ref(2)?.as_str()?);
            rollup.count_address(codehash, source);
        }

        let mut stmt = self.conn.prepare(
            "SELECT codehash FROM verified_ground_truth WHERE source_provider GLOB 'sourcify*'",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id = rollup.see_codehash(parse_codehash(row.get_ref(0)?.as_str()?)?);
            rollup.codehashes[id as usize].tier = VerificationTier::SourcifyRef;
        }

        let mut stmt = self.conn.prepare(
            "SELECT codehash, pass_name, model FROM decompilations \
             ORDER BY created_at ASC, codehash ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            rollup.see_submission(
                parse_codehash(row.get_ref(0)?.as_str()?)?,
                infer_local_pass_tier(row.get_ref(1)?.as_str()?),
                None,
                Some(row.get(2)?),
            );
        }

        Ok(rollup.finish(chain_of_addresses(&self.conn)?.unwrap_or(MAINNET)))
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

/// Reports also come from a URL (`progress show --url`), and a terminal obeys control characters.
fn printable(name: &str) -> String {
    name.replace(char::is_control, "\u{fffd}")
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
    // The lines above count candidates as covered. A source whose functions do nothing gets T3 if it
    // has the right selectors, so say how much of the coverage is no more than that.
    let candidates = report.tiers.candidate_compiled.unique_codehashes;
    if candidates > 0 {
        let candidates_pct = pct(candidates, t.unique_codehashes);
        let _ = writeln!(
            out,
            "  Of these, T3 only : {} {candidates_pct:6.2}% ({candidates}/{}) same interface, \
             behavior not compared",
            ascii_bar(candidates_pct, 24),
            t.unique_codehashes,
        );
    }

    if let (Some(min_b), Some(max_b)) = (
        report.indexed_blocks.min_block,
        report.indexed_blocks.max_block,
    ) {
        // Each omitted gap splits one of the listed ranges.
        let omitted = report.indexed_blocks.omitted_gaps;
        let _ = writeln!(
            out,
            "  Indexed blocks    : {}..={} ({} range(s), {} gap(s))",
            min_b,
            max_b,
            (report.indexed_blocks.ranges.len() as u64).saturating_add(omitted),
            (report.indexed_blocks.gaps.len() as u64).saturating_add(omitted),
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
            let _ = writeln!(out, "  {:<16} {count}", printable(src));
        }
    }

    if !report.contributors.is_empty() {
        let _ = writeln!(out, "\nTop contributors (winning non-Sourcify codehashes):");
        for c in report.contributors.iter().take(10) {
            let _ = writeln!(
                out,
                "  {:<24} {:>8} codehashes | {:>10} addresses",
                printable(&c.name),
                c.unique_codehashes,
                c.addresses
            );
        }
    }

    if !report.models.is_empty() {
        let _ = writeln!(out, "\nModels (winning non-Sourcify codehashes):");
        for m in report.models.iter().take(10) {
            let _ = writeln!(
                out,
                "  {:<24} {:>8} codehashes | {:>10} addresses",
                printable(&m.name),
                m.unique_codehashes,
                m.addresses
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
    use std::fs;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "evm_atlas_progress_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Blocks with `count` gaps between them, of 1 to 1,500 blocks in mixed order.
    fn blocks_with_gaps(count: u64) -> BTreeSet<u64> {
        let mut block = 1_000;
        let mut blocks = BTreeSet::from([block]);
        for i in 0..count {
            block += 2 + i * 7 % 1_500;
            blocks.insert(block);
        }
        blocks
    }

    #[test]
    fn block_coverage_lists_the_longest_gaps_and_counts_the_others() {
        for count in [0, 1, 999, 1_000, 1_001, 5_000] {
            let blocks = blocks_with_gaps(count);
            let coverage = compute_block_coverage(&blocks);
            let (min, max) = (coverage.min_block.unwrap(), coverage.max_block.unwrap());
            let size = |[first, last]: &[u64; 2]| last - first + 1;

            assert_eq!(coverage.gaps.len() as u64, count.min(1_000));
            assert_eq!(coverage.omitted_gaps, count.saturating_sub(1_000));

            // Ranges and gaps take turns and cover every block once.
            assert_eq!(coverage.ranges.len(), coverage.gaps.len() + 1);
            let mut next = min;
            for (i, range) in coverage.ranges.iter().enumerate() {
                for part in [Some(range), coverage.gaps.get(i)].into_iter().flatten() {
                    assert_eq!(part[0], next);
                    assert!(part[1] >= part[0]);
                    next = part[1] + 1;
                }
            }
            assert_eq!(next, max + 1);

            // Listed gaps have no indexed block, and the numbers account for all others.
            let listed: u64 = coverage.gaps.iter().map(size).sum();
            assert!(
                coverage
                    .gaps
                    .iter()
                    .all(|&[first, last]| blocks.range(first..=last).next().is_none())
            );
            assert_eq!(
                blocks.len() as u64 + listed + coverage.omitted_gap_blocks,
                max - min + 1
            );

            // No omitted gap is longer than a listed one.
            let mut all: Vec<u64> = (0..count).map(|i| 1 + i * 7 % 1_500).collect();
            all.sort_unstable_by_key(|&n| Reverse(n));
            all.truncate(1_000);
            assert_eq!(listed, all.iter().sum::<u64>());

            let json = serde_json::to_string_pretty(&coverage).unwrap();
            assert!(json.len() < 150_000, "{} bytes", json.len());
            assert_eq!(json.contains("omitted"), count > 1_000);
            assert_eq!(
                serde_json::from_str::<BlockCoverage>(&json).unwrap(),
                coverage
            );
        }
    }

    #[test]
    fn block_coverage_accepts_every_block_number() {
        assert_eq!(
            compute_block_coverage(&BTreeSet::new()),
            BlockCoverage::default()
        );
        let coverage = compute_block_coverage(&BTreeSet::from([0, u64::MAX]));
        assert_eq!(coverage.ranges, [[0, 0], [u64::MAX, u64::MAX]]);
        assert_eq!(coverage.gaps, [[1, u64::MAX - 1]]);
    }

    #[test]
    fn summary_counts_omitted_gaps() {
        let mut rollup = Rollup::new();
        rollup.blocks = blocks_with_gaps(5_000);
        let mut report = rollup.finish(1);
        let summary = render_progress_summary(&report);
        assert!(
            summary.contains("(5001 range(s), 5000 gap(s))"),
            "{summary}"
        );

        // A report can come from anywhere.
        report.indexed_blocks.omitted_gaps = u64::MAX;
        render_progress_summary(&report);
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
                not_checked: None,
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
                not_checked: None,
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
                not_checked: None,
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
                not_checked: None,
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
                not_checked: None,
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
                not_checked: None,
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
        assert!(rendered.contains("duplicate=1 sourcify_superseded=1 unindexed=1"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rows_of_other_chains_are_listed_but_do_not_count() {
        let root = temp_dir("chains");
        let mut inputs = Vec::new();
        for (name, more) in [
            (
                "indexed",
                r#""bytecode_ref":{"kind":"rpc"},"block_number":7"#,
            ),
            ("sourcify", r#""match_type":"match""#),
        ] {
            let (address, codehash) = ("11".repeat(20), "22".repeat(32));
            let row = format!(
                r#"{{"chain_id":10,"address":"0x{address}","codehash":"0x{codehash}",{more}}}"#
            );
            inputs.push([root.join(format!("{name}.ndjson"))]);
            fs::write(&inputs.last().unwrap()[0], row).unwrap();
        }
        let roll_up = |chain| rollup_segments(&inputs[0], &inputs[1], &[], chain).unwrap();
        let (report, manifest) = roll_up(1);
        assert_eq!(report, Rollup::new().finish(1));
        assert_eq!(manifest.segments.len(), 2);
        assert!(manifest.segments.iter().all(|s| s.row_count == 1));
        assert_eq!(roll_up(10).0.totals.covered_addresses, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_contract_is_credited_to_the_first_submission_of_its_best_tier() {
        use VerificationTier::{BytecodeExact, BytecodeExecMatch, CandidateCompiled};
        let mut rollup = Rollup::new();
        // Two addresses have the last contract.
        for (address, code) in [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 5)] {
            let id = rollup.see_codehash([code; 32]);
            rollup.see_address([address; 20], Evidence::Indexed, None, id, "rpc");
        }
        for (code, tier, name) in [
            (1, CandidateCompiled, "zoe"),
            (1, BytecodeExact, "bob"),
            (1, BytecodeExact, "eve"),
            (1, BytecodeExecMatch, "eve"),
            (2, BytecodeExecMatch, "bob"),
            (3, BytecodeExact, "zoe"),
            (4, BytecodeExact, "alice"),
            (5, CandidateCompiled, "carl"),
        ] {
            let model = Some(format!("model of {name}"));
            rollup.see_submission([code; 32], tier, Some(name.into()), model);
        }
        let report = rollup.finish(1);
        // Most contracts first, then most addresses, then by name.
        let expected = [
            ("bob", 2, 2),
            ("carl", 1, 2),
            ("alice", 1, 1),
            ("zoe", 1, 1),
        ];
        let credited = |entries: &[AttributionEntry], prefix: &str| {
            let expected = expected.map(|(name, unique_codehashes, addresses)| AttributionEntry {
                name: format!("{prefix}{name}"),
                unique_codehashes,
                addresses,
            });
            assert_eq!(entries, expected);
        };
        credited(&report.contributors, "");
        credited(&report.models, "model of ");
        assert_eq!(report.dedup_stats.duplicate_submissions_skipped, 2);
    }

    #[test]
    fn the_summary_leaves_out_what_is_empty() {
        let shown = render_progress_summary(&Rollup::new().finish(1));
        for heading in ["sources", "contributors", "Models", "Deduplication"] {
            assert!(!shown.contains(heading), "{shown}");
        }
        assert!(!shown.contains('#'), "{shown}");
    }

    #[test]
    fn stored_code_without_an_address_counts_as_a_contract() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let code = [0x60, 0x01, 0x00];
        store
            .upsert_bytecode(&code, None, None, "rpc", None)
            .unwrap();
        let totals = store.progress_report().unwrap().totals;
        assert_eq!((totals.unique_codehashes, totals.total_addresses), (1, 0));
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

    #[test]
    fn the_first_of_two_equal_results_in_a_catalog_is_credited() {
        for (code, times) in [
            (1, ["2026-01-02", "2026-01-01"]),
            (2, ["2026-01-01", "2026-01-02"]),
        ] {
            let mut store = AtlasStore::open_in_memory().unwrap();
            let contract = store
                .upsert_bytecode(&[0x60, code, 0x00], None, None, "rpc", None)
                .unwrap();
            for (model, time) in times.iter().enumerate() {
                store
                    .conn
                    .execute(
                        "INSERT INTO decompilations (codehash, pass_name, model, source_code, created_at) \
                         VALUES (?1, 't0_exact', ?2, 'contract C {}', ?3)",
                        (&contract.codehash, format!("model {model}"), time),
                    )
                    .unwrap();
            }
            let report = store.progress_report().unwrap();
            let credited: Vec<&str> = report.models.iter().map(|m| m.name.as_str()).collect();
            let first = times.iter().position(|t| *t == "2026-01-01").unwrap();
            assert_eq!(credited, [format!("model {first}")]);
            assert_eq!(report.dedup_stats.duplicate_submissions_skipped, 1);
        }
    }

    /// Roll up `(address, block, code)` rows, one file each, and `(address, code)` references.
    fn roll_up(indexed: &[(u8, Option<u64>, u8)], refs: &[(u8, u8)]) -> ProgressReport {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = temp_dir(&format!("addresses_{n}"));
        let address = |a: u8| format!("0x{}", hex::encode([a; 20]));
        let codehash = |c: u8| format!("0x{}", hex::encode([c; 32]));
        let mut inputs = [vec![], vec![]];
        for (i, &(a, block_number, c)) in indexed.iter().enumerate() {
            let row = IndexedContractRef {
                chain_id: 1,
                address: address(a),
                codehash: codehash(c),
                block_number,
                bytecode_ref: BytecodeRef::Rpc {
                    block_number,
                    tx_hash: None,
                },
            };
            inputs[0].push((format!("i{i}.ndjson"), serde_json::to_string(&row)));
        }
        for (i, &(a, c)) in refs.iter().enumerate() {
            let row = SourcifyRef {
                chain_id: 1,
                address: address(a),
                codehash: codehash(c),
                match_type: "match".into(),
                compiler: None,
                compiler_version: None,
                metadata_cid: None,
            };
            inputs[1].push((format!("s{i}.ndjson"), serde_json::to_string(&row)));
        }
        let [indexed, refs] = inputs.map(|files| -> Vec<PathBuf> {
            files
                .into_iter()
                .map(|(name, row)| {
                    fs::write(root.join(&name), row.unwrap()).unwrap();
                    root.join(name)
                })
                .collect()
        });
        let (report, _) = rollup_segments(&indexed, &refs, &[], 1).unwrap();
        let _ = fs::remove_dir_all(&root);

        // Every address counts in exactly one tier and one source.
        let t = &report.tiers;
        assert_eq!(
            t.sourcify_ref.addresses + t.unresolved.addresses,
            report.totals.total_addresses
        );
        assert_eq!(
            report.by_bytecode_source.values().sum::<u64>(),
            report.totals.total_addresses
        );
        assert_eq!(report.totals.covered_addresses, t.sourcify_ref.addresses);
        report
    }

    #[test]
    fn an_address_counts_once_with_its_newest_code() {
        // Redeployed: code 1, later code 2, which is verified (by a reference without address).
        let rows = [(9, None, 1), (9, Some(5), 1), (9, Some(8), 2)];
        let report = roll_up(&rows, &[(0, 2)]);
        assert_eq!(report.totals.total_addresses, 1);
        assert_eq!(report.totals.covered_addresses, 1);
        assert_eq!(report.totals.unique_codehashes, 2);
        // The other way round, only code that is gone is verified.
        let report = roll_up(&rows, &[(0, 1)]);
        assert_eq!(report.totals.covered_addresses, 0);
        assert_eq!(report.totals.covered_unique_codehashes, 1);
    }

    #[test]
    fn a_reference_adds_an_address_only_if_the_index_does_not_have_it() {
        // The index says that address 9 has other code than the reference claims.
        let report = roll_up(&[(9, None, 1)], &[(9, 2)]);
        assert_eq!(report.totals.total_addresses, 1);
        assert_eq!(report.totals.covered_addresses, 0);
        assert_eq!(report.by_bytecode_source["rpc"], 1);

        let report = roll_up(&[(9, None, 1)], &[(8, 1)]);
        assert_eq!(report.totals.covered_addresses, 2);
        assert_eq!(report.by_bytecode_source["sourcify"], 1);

        // References without a known address are no addresses, however many there are.
        let report = roll_up(&[(9, None, 1)], &[(0, 2), (0, 3)]);
        assert_eq!(report.totals.total_addresses, 1);
        assert_eq!(report.totals.covered_unique_codehashes, 2);
    }

    #[test]
    fn the_report_does_not_depend_on_the_order_of_the_files() {
        // Includes contradictions: two codes in one block, and two references for one address.
        let mut indexed = vec![
            (1, Some(5), 1),
            (1, Some(7), 2),
            (1, Some(7), 3),
            (1, None, 4),
            (2, None, 5),
            (2, None, 6),
            (3, Some(1), 1),
        ];
        let mut refs = vec![(1, 1), (4, 2), (4, 5), (0, 6), (3, 3)];
        let expected = roll_up(&indexed, &refs);
        for _ in 0..indexed.len() {
            indexed.rotate_left(1);
            refs.rotate_left(1);
            assert_eq!(roll_up(&indexed, &refs), expected);
            indexed.reverse();
            assert_eq!(roll_up(&indexed, &refs), expected);
            indexed.reverse();
        }
    }

    /// The rows of one address arrive far apart and in any order. Compares with the obvious way to
    /// do this, a table with the best row of each address.
    #[test]
    fn dropping_superseded_rows_early_changes_nothing() {
        const ADDRESSES: u64 = 300;
        let mut state = 1u64;
        let mut random = |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        // The halves of a block number are compared separately, so some differ only in one half.
        let blocks = [
            0,
            1,
            7,
            1 << 32,
            (1 << 32) + 7,
            7 << 32,
            u64::MAX - 1,
            u64::MAX,
        ];
        // In another order than their names have.
        let sources = ["xatu", "rpc", "sourcify", "blob"];

        let mut rollup = Rollup::new();
        let mut best = HashMap::new();
        for _ in 0..20_000 {
            let n = random(ADDRESSES);
            let mut address = [0; 20];
            address[12..].copy_from_slice(&n.to_be_bytes());
            let codehash = [random(40) as u8; 32];
            // Some addresses only have references, some never a block, and some only block 0.
            let indexed = n % 4 > 0 && random(4) > 0;
            let choices = [0, 0, 1, 8][(n % 4) as usize];
            let block =
                (indexed && choices > 0 && random(4) > 0).then(|| blocks[random(choices) as usize]);
            let (evidence, source) = if indexed {
                (Evidence::indexed(block), sources[random(4) as usize])
            } else {
                (Evidence::Reference, "sourcify")
            };

            let id = rollup.see_codehash(codehash);
            rollup.see_address(address, evidence, block, id, source);
            let row = (indexed, block, codehash, source);
            let current = best.entry(address).or_insert(row);
            *current = row.max(*current);

            // The memory depends on the number of addresses, not on the number of rows.
            assert!(rollup.sightings.len() < FIRST_COMPACTION.max(2 * best.len()));
        }
        assert_eq!(best.len() as u64, ADDRESSES);

        rollup.compact();
        let kept: Vec<_> = rollup
            .sightings
            .iter()
            .map(|s| {
                let block = (u64::from(s.block[0]) << 32) | u64::from(s.block[1]);
                let row = (
                    s.evidence != Evidence::Reference,
                    (s.evidence == Evidence::IndexedInBlock).then_some(block),
                    rollup.codehashes[s.codehash as usize].codehash,
                    rollup.sources[s.source as usize].0.as_str(),
                );
                (s.address, row)
            })
            .collect();
        let mut expected: Vec<_> = best.into_iter().collect();
        expected.sort_unstable();
        assert_eq!(kept, expected);
    }

    /// Mainnet has about 70 million addresses, so every 8 bytes here are half a gigabyte.
    #[test]
    fn a_sighting_has_40_bytes() {
        assert_eq!(size_of::<Sighting>(), 40);
    }

    /// Selectors alone make a T3, so a summary has to tell such coverage from proven code. Reports
    /// that were published before have the same `tiers`, and need no new field.
    #[test]
    fn the_summary_says_how_much_coverage_is_only_t3() {
        let report = |tiers: &[VerificationTier]| {
            let mut rollup = Rollup::new();
            for (byte, &tier) in (1u8..).zip(tiers) {
                let id = rollup.see_codehash([byte; 32]);
                rollup.see_address([byte; 20], Evidence::Indexed, None, id, "rpc");
                rollup.see_submission([byte; 32], tier, None, None);
            }
            render_progress_summary(&rollup.finish(1))
        };
        use VerificationTier::*;
        let line = |shown: &str| {
            let mut lines = shown.lines().filter(|l| l.contains("T3 only"));
            let line = lines.next().map(str::to_string);
            assert_eq!(lines.next(), None);
            line
        };

        let mixed = report(&[
            BytecodeExact,
            CandidateCompiled,
            CandidateCompiled,
            Unresolved,
        ]);
        assert!(mixed.contains("75.00% (3/4)"), "{mixed}");
        let shown = line(&mixed).expect("candidates are not mentioned");
        assert!(shown.contains("50.00% (2/4)"), "{shown}");
        assert!(shown.contains("behavior not compared"), "{shown}");

        // Nothing to warn about, whatever the other tiers are.
        for proven in [
            &[BytecodeExact, BytecodeExecMatch, RevmEquivalent, Unresolved][..],
            &[Unresolved],
            &[],
        ] {
            assert_eq!(line(&report(proven)), None);
        }
    }

    #[test]
    fn names_from_a_report_cannot_control_the_terminal() {
        let name = "a\u{1b}[2J\nb\u{9b}c";
        let entry = AttributionEntry {
            name: name.into(),
            unique_codehashes: 1,
            addresses: 1,
        };
        let mut report = Rollup::new().finish(1);
        report.contributors = vec![entry.clone()];
        report.models = vec![entry];
        report.by_bytecode_source = BTreeMap::from([(name.into(), 1)]);
        let shown = render_progress_summary(&report);
        assert!(!shown.contains(|c: char| c.is_control() && c != '\n'));
        assert_eq!(shown.matches("a\u{fffd}[2J\u{fffd}b\u{fffd}c").count(), 3);
    }
}
