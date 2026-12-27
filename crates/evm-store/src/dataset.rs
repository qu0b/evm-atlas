//! Segment exporters, deterministic segment verifiers, and the staging-to-segments promoter.
//!
//! Designed so external contributor authentication/upload tools (e.g. a presigned S3/R2 bucket
//! CLI) only write untrusted artifacts into `staging/`, while `evm-atlas dataset promote`
//! deterministically verifies and promotes valid segments into immutable `segments/` and
//! regenerates `index/manifest.json` + `index/progress.json`.

use crate::progress::{
    BytecodeRef, IndexedContractRef, ProgressReport, SegmentKind, SegmentManifest,
    SegmentManifestEntry, SourcifyRef, VerifiedSubmissionRecord, rollup_segments,
};
use crate::verify::{
    Compilers, SubmissionBundle, VerificationTier, is_allowed_submission_license, sha256_hex,
    verify_submission_with_compiler,
};
use crate::{AtlasStore, normalize_address, normalize_hex_lower};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Options for exporting indexed contract references from local SQLite.
#[derive(Debug, Clone)]
pub struct ExportIndexedOptions {
    pub chain_id: u64,
    /// When `"xatu"`, rows default to `BytecodeRef::Xatu`; otherwise inferred from SQLite `source`.
    pub ref_kind: String,
    pub xatu_network: String,
    pub xatu_table: String,
}

impl Default for ExportIndexedOptions {
    fn default() -> Self {
        Self {
            chain_id: 1,
            ref_kind: "auto".to_string(),
            xatu_network: "mainnet".to_string(),
            xatu_table: "canonical_execution_contracts".to_string(),
        }
    }
}

/// Options for running the staging -> immutable segments -> index promoter.
#[derive(Debug, Clone)]
pub struct PromoteOptions {
    pub staging_dir: PathBuf,
    pub segments_dir: PathBuf,
    pub index_dir: PathBuf,
    pub db_path: Option<PathBuf>,
    /// Compilers for staged bundles. A bundle without one for its language is never accepted,
    /// because nothing connects its sources to the bytecode.
    pub compilers: Compilers,
    pub chain_id: u64,
}

/// Structured summary returned by [`promote_staging`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionSummary {
    pub staged_bundles_checked: u64,
    pub bundles_accepted: u64,
    pub bundles_rejected: u64,
    pub bundles_skipped_duplicate: u64,
    pub rejected_details: Vec<RejectedBundle>,
    pub segments_promoted: u64,
    pub segments_rejected: u64,
    pub manifest_path: String,
    pub progress_path: String,
    pub progress: ProgressReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedBundle {
    pub path: String,
    pub reason: String,
}

fn is_valid_codehash(norm: &str) -> bool {
    norm.len() == 66 && norm.starts_with("0x") && norm[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn write_ndjson_segment(out_path: &Path, ndjson_bytes: &[u8]) -> Result<(String, String, u64)> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let content_sha256 = sha256_hex(ndjson_bytes);
    let is_zst = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".zst"));
    let payload = if is_zst {
        zstd::stream::encode_all(ndjson_bytes, 3).context("failed to zstd-encode segment")?
    } else {
        ndjson_bytes.to_vec()
    };
    let transport_sha256 = sha256_hex(&payload);
    let compressed_bytes = payload.len() as u64;
    fs::write(out_path, &payload)
        .with_context(|| format!("failed to write segment {}", out_path.display()))?;
    Ok((transport_sha256, content_sha256, compressed_bytes))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let body = format!("{}\n", serde_json::to_string_pretty(value)?);
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).with_context(|| format!("failed to write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

/// Export zero-duplication [`IndexedContractRef`] rows from SQLite to `.ndjson` or `.ndjson.zst`.
pub fn export_indexed_segment(
    store: &AtlasStore,
    out_path: &Path,
    opts: &ExportIndexedOptions,
) -> Result<SegmentManifestEntry> {
    let mut stmt = store.conn.prepare(
        "SELECT address, chain_id, codehash, block_number, source \
         FROM addresses WHERE chain_id = ?1 ORDER BY address ASC",
    )?;
    let rows = stmt.query_map([opts.chain_id as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;

    let mut lines = Vec::new();
    let mut unique_codehashes = BTreeSet::new();
    let mut min_block: Option<u64> = None;
    let mut max_block: Option<u64> = None;

    for row in rows {
        let (addr_raw, chain_id_raw, ch_raw, blk_opt, src) = row?;
        let address = normalize_address(&addr_raw);
        let codehash = normalize_hex_lower(&ch_raw);
        let block_number = blk_opt.and_then(|b| (b >= 0).then_some(b as u64));
        if let Some(b) = block_number {
            min_block = Some(min_block.map_or(b, |m| m.min(b)));
            max_block = Some(max_block.map_or(b, |m| m.max(b)));
        }

        let use_kind = if opts.ref_kind.eq_ignore_ascii_case("auto") {
            src.as_str()
        } else {
            opts.ref_kind.as_str()
        };
        let bytecode_ref = match use_kind.to_ascii_lowercase().as_str() {
            "xatu" => BytecodeRef::Xatu {
                network: opts.xatu_network.clone(),
                table: opts.xatu_table.clone(),
                partition: None,
                url: None,
            },
            "sourcify" => BytecodeRef::Sourcify {
                chain_id: chain_id_raw as u64,
                address: address.clone(),
                match_type: None,
            },
            _ => BytecodeRef::Rpc {
                block_number,
                tx_hash: None,
            },
        };

        let rec = IndexedContractRef {
            chain_id: chain_id_raw as u64,
            address,
            codehash: codehash.clone(),
            block_number,
            bytecode_ref,
        };
        lines.push(serde_json::to_string(&rec)?);
        unique_codehashes.insert(codehash);
    }

    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let (sha256, content_sha256, compressed_bytes) =
        write_ndjson_segment(out_path, body.as_bytes())?;

    Ok(SegmentManifestEntry {
        kind: SegmentKind::Indexed,
        path: out_path.to_string_lossy().into_owned(),
        sha256,
        content_sha256,
        compressed_bytes,
        uncompressed_bytes: body.len() as u64,
        row_count: lines.len() as u64,
        unique_codehashes: unique_codehashes.len() as u64,
        min_block,
        max_block,
        cid: None,
    })
}

/// Export zero-source-duplication [`SourcifyRef`] rows from SQLite `verified_ground_truth`.
pub fn export_sourcify_refs_segment(
    store: &AtlasStore,
    out_path: &Path,
    chain_id: u64,
) -> Result<SegmentManifestEntry> {
    let mut stmt = store.conn.prepare(
        "SELECT COALESCE(a.address, ''), v.codehash, COALESCE(v.match_type, 'match'), \
                v.compiler, v.compiler_version \
         FROM verified_ground_truth v \
         LEFT JOIN addresses a ON a.codehash = v.codehash AND a.chain_id = ?1 \
         ORDER BY v.codehash ASC, a.address ASC",
    )?;
    let rows = stmt.query_map([chain_id as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;

    let mut lines = Vec::new();
    let mut unique_codehashes = BTreeSet::new();

    for row in rows {
        let (addr_raw, ch_raw, match_type, compiler, compiler_version) = row?;
        let codehash = normalize_hex_lower(&ch_raw);
        let address = if addr_raw.is_empty() {
            "0x0000000000000000000000000000000000000000".to_string()
        } else {
            normalize_address(&addr_raw)
        };
        let rec = SourcifyRef {
            chain_id,
            address,
            codehash: codehash.clone(),
            match_type,
            compiler,
            compiler_version,
            metadata_cid: None,
        };
        lines.push(serde_json::to_string(&rec)?);
        unique_codehashes.insert(codehash);
    }

    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let (sha256, content_sha256, compressed_bytes) =
        write_ndjson_segment(out_path, body.as_bytes())?;

    Ok(SegmentManifestEntry {
        kind: SegmentKind::SourcifyRefs,
        path: out_path.to_string_lossy().into_owned(),
        sha256,
        content_sha256,
        compressed_bytes,
        uncompressed_bytes: body.len() as u64,
        row_count: lines.len() as u64,
        unique_codehashes: unique_codehashes.len() as u64,
        min_block: None,
        max_block: None,
        cid: None,
    })
}

/// Deterministically verify a `.ndjson` or `.ndjson.zst` segment file and return its manifest entry.
pub fn verify_segment_file(path: &Path, kind: SegmentKind) -> Result<SegmentManifestEntry> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let sha256 = sha256_hex(&raw);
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
    let text = std::str::from_utf8(&decompressed)
        .with_context(|| format!("non-UTF-8 segment {}", path.display()))?;

    let mut row_count = 0u64;
    let mut unique_codehashes = BTreeSet::new();
    let mut min_block: Option<u64> = None;
    let mut max_block: Option<u64> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        match kind {
            SegmentKind::Indexed => {
                let rec: IndexedContractRef = serde_json::from_str(line).with_context(|| {
                    format!(
                        "invalid IndexedContractRef at {}:{}",
                        path.display(),
                        idx + 1
                    )
                })?;
                let ch = normalize_hex_lower(&rec.codehash);
                if !is_valid_codehash(&ch) {
                    bail!(
                        "invalid codehash {:?} at {}:{}",
                        rec.codehash,
                        path.display(),
                        idx + 1
                    );
                }
                if let Some(b) = rec.block_number {
                    min_block = Some(min_block.map_or(b, |m| m.min(b)));
                    max_block = Some(max_block.map_or(b, |m| m.max(b)));
                }
                unique_codehashes.insert(ch);
            }
            SegmentKind::SourcifyRefs => {
                let rec: SourcifyRef = serde_json::from_str(line).with_context(|| {
                    format!("invalid SourcifyRef at {}:{}", path.display(), idx + 1)
                })?;
                let ch = normalize_hex_lower(&rec.codehash);
                if !is_valid_codehash(&ch) {
                    bail!(
                        "invalid codehash {:?} at {}:{}",
                        rec.codehash,
                        path.display(),
                        idx + 1
                    );
                }
                unique_codehashes.insert(ch);
            }
            SegmentKind::Submissions => {
                let rec: VerifiedSubmissionRecord =
                    serde_json::from_str(line).with_context(|| {
                        format!(
                            "invalid VerifiedSubmissionRecord at {}:{}",
                            path.display(),
                            idx + 1
                        )
                    })?;
                let ch = normalize_hex_lower(&rec.codehash);
                if !is_valid_codehash(&ch) {
                    bail!(
                        "invalid codehash {:?} at {}:{}",
                        rec.codehash,
                        path.display(),
                        idx + 1
                    );
                }
                if !is_allowed_submission_license(&rec.license) {
                    bail!(
                        "disallowed license {:?} at {}:{}",
                        rec.license,
                        path.display(),
                        idx + 1
                    );
                }
                if matches!(
                    rec.tier,
                    VerificationTier::Unresolved | VerificationTier::SourcifyRef
                ) {
                    bail!(
                        "invalid submission tier {:?} at {}:{}",
                        rec.tier,
                        path.display(),
                        idx + 1
                    );
                }
                unique_codehashes.insert(ch);
            }
        }
        row_count += 1;
    }

    Ok(SegmentManifestEntry {
        kind,
        path: path.to_string_lossy().into_owned(),
        sha256,
        content_sha256,
        compressed_bytes,
        uncompressed_bytes: decompressed.len() as u64,
        row_count,
        unique_codehashes: unique_codehashes.len() as u64,
        min_block,
        max_block,
        cid: None,
    })
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn copy_content_addressed_zst(src: &Path, dest_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest_dir)?;
    let raw = fs::read(src)?;
    let is_zst = src
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".zst"));
    let payload = if is_zst {
        raw
    } else {
        zstd::stream::encode_all(raw.as_slice(), 3)?
    };
    let sha = sha256_hex(&payload);
    let dest = dest_dir.join(format!("{sha}.ndjson.zst"));
    if !dest.exists() {
        fs::write(&dest, &payload)?;
    }
    Ok(dest)
}

/// Run the full deterministic promoter pipeline:
/// 1. Verify staged `indexed/` and `sourcify-refs/` segments and promote content-addressed `.ndjson.zst` files.
/// 2. Recompile every staged `SubmissionBundle` JSON and compare it with `--db`,
///    promoting accepted records into `segments/submissions/<sha256>.ndjson.zst`.
/// 3. Roll up all `segments/` into atomic `index/manifest.json` and `index/progress.json`.
pub fn promote_staging(opts: &PromoteOptions) -> Result<PromotionSummary> {
    opts.compilers.check()?;
    let indexed_dest = opts.segments_dir.join("indexed");
    let sourcify_dest = opts.segments_dir.join("sourcify-refs");
    let submissions_dest = opts.segments_dir.join("submissions");
    fs::create_dir_all(&indexed_dest)?;
    fs::create_dir_all(&sourcify_dest)?;
    fs::create_dir_all(&submissions_dest)?;
    fs::create_dir_all(&opts.index_dir)?;

    let mut segments_promoted = 0u64;
    let mut segments_rejected = 0u64;
    let mut rejected_details = Vec::new();

    // 1. Promote verified staged indexed and sourcify-refs segments.
    //    Invalid staged segments are rejected individually so one bad upload cannot DoS promotion.
    //    A staged submissions segment is always rejected: its rows state their own tier, and only
    //    step 2 may assign one.
    for (sub_dir, kind, dest_dir) in [
        ("indexed", SegmentKind::Indexed, &indexed_dest),
        ("sourcify-refs", SegmentKind::SourcifyRefs, &sourcify_dest),
        ("submissions", SegmentKind::Submissions, &submissions_dest),
    ] {
        let mut files = Vec::new();
        collect_files_recursive(&opts.staging_dir.join(sub_dir), &mut files)?;
        for file in files {
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name.ends_with(".ndjson")
                || name.ends_with(".jsonl")
                || name.ends_with(".ndjson.zst")
                || name.ends_with(".jsonl.zst"))
            {
                continue;
            }
            let verified = if kind == SegmentKind::Submissions {
                Err(anyhow::anyhow!(
                    "submission records cannot be staged; stage the SubmissionBundle under bundles/"
                ))
            } else {
                verify_segment_file(&file, kind)
            };
            match verified {
                Ok(_) => {
                    copy_content_addressed_zst(&file, dest_dir)?;
                    segments_promoted += 1;
                }
                Err(err) => {
                    segments_rejected += 1;
                    rejected_details.push(RejectedBundle {
                        path: file.to_string_lossy().into_owned(),
                        reason: format!("invalid staged segment: {err}"),
                    });
                }
            }
        }
    }

    // Load already-covered codehash tiers from promoted segments so we skip writing redundant
    // submission segments for already-Sourcify-verified or equal/higher-tier codehashes.
    let existing_tiers =
        load_existing_best_tiers(&sourcify_dest, &submissions_dest, opts.chain_id)?;

    // 2. Deterministically verify staged SubmissionBundle JSON files under staging/bundles/ (or staging/candidates/)
    let mut bundle_files = Vec::new();
    collect_files_recursive(&opts.staging_dir.join("bundles"), &mut bundle_files)?;
    collect_files_recursive(&opts.staging_dir.join("candidates"), &mut bundle_files)?;
    bundle_files.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("json"));
    bundle_files.sort();
    bundle_files.dedup();

    let store = match &opts.db_path {
        Some(p) => Some(AtlasStore::open(p)?),
        None => None,
    };

    let mut staged_bundles_checked = 0u64;
    let mut bundles_accepted = 0u64;
    let mut bundles_rejected = 0u64;
    let mut bundles_skipped_duplicate = 0u64;
    let mut promoted_records = Vec::new();
    let mut best_tier_seen = existing_tiers;

    for bundle_path in bundle_files {
        staged_bundles_checked += 1;
        let raw = match fs::read(&bundle_path) {
            Ok(b) => b,
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: format!("read error: {err}"),
                });
                continue;
            }
        };
        let artifact_sha256 = sha256_hex(&raw);
        let bundle: SubmissionBundle = match serde_json::from_slice(&raw) {
            Ok(b) => b,
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: format!("invalid SubmissionBundle JSON: {err}"),
                });
                continue;
            }
        };

        let Some(ref st) = store else {
            bundles_rejected += 1;
            rejected_details.push(RejectedBundle {
                path: bundle_path.to_string_lossy().into_owned(),
                reason: "no --db store configured to resolve target runtime bytecode".to_string(),
            });
            continue;
        };

        // Nothing a bundle can achieve beats these, so do not spend a compilation on it.
        if best_tier_seen
            .get(&normalize_hex_lower(&bundle.codehash))
            .is_some_and(|t| t.rank() >= VerificationTier::BytecodeExact.rank())
        {
            bundles_skipped_duplicate += 1;
            continue;
        }

        if let Err(option) = opts.compilers.select(&bundle) {
            bundles_rejected += 1;
            rejected_details.push(RejectedBundle {
                path: bundle_path.to_string_lossy().into_owned(),
                reason: format!("no {option} configured to recompile the submitted sources"),
            });
            continue;
        }

        let target_contract = match st.get_by_codehash(&bundle.codehash) {
            Ok(Some(c)) => c,
            Ok(None) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: format!("target codehash {} not found in store", bundle.codehash),
                });
                continue;
            }
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: format!("store lookup failed: {err}"),
                });
                continue;
            }
        };

        match verify_submission_with_compiler(
            &bundle,
            &target_contract.raw_bytecode,
            &opts.compilers,
        ) {
            Ok(report) if report.accepted => {
                if let Some(tier) = report.tier {
                    let prev_rank = best_tier_seen
                        .get(&report.target_codehash)
                        .copied()
                        .unwrap_or(VerificationTier::Unresolved)
                        .rank();
                    if tier.rank() <= prev_rank {
                        bundles_skipped_duplicate += 1;
                        continue;
                    }
                    best_tier_seen.insert(report.target_codehash.clone(), tier);
                    bundles_accepted += 1;
                    promoted_records.push(VerifiedSubmissionRecord {
                        codehash: report.target_codehash,
                        tier,
                        submitter: bundle.submitter,
                        license: bundle.license,
                        compiler: Some(bundle.compiler),
                        compiler_version: report.recompiled_with,
                        pass_name: bundle.pass_name,
                        model: bundle.model,
                        selector_f1: Some(report.selector_f1),
                        artifact_sha256: Some(artifact_sha256),
                    });
                } else {
                    bundles_rejected += 1;
                    rejected_details.push(RejectedBundle {
                        path: bundle_path.to_string_lossy().into_owned(),
                        reason: "verification produced no tier".to_string(),
                    });
                }
            }
            Ok(report) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: report.reason,
                });
            }
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(RejectedBundle {
                    path: bundle_path.to_string_lossy().into_owned(),
                    reason: err.to_string(),
                });
            }
        }
    }

    if !promoted_records.is_empty() {
        let mut lines = Vec::with_capacity(promoted_records.len());
        for rec in &promoted_records {
            lines.push(serde_json::to_string(rec)?);
        }
        let mut body = lines.join("\n");
        body.push('\n');
        let compressed = zstd::stream::encode_all(body.as_bytes(), 3)?;
        let sha = sha256_hex(&compressed);
        let dest = submissions_dest.join(format!("{sha}.ndjson.zst"));
        if !dest.exists() {
            fs::write(&dest, &compressed)?;
        }
        segments_promoted += 1;
    }

    // 3. Roll up entire segments/ tree into index/manifest.json + index/progress.json
    let (progress, mut manifest): (ProgressReport, SegmentManifest) = rollup_segments(
        &[indexed_dest],
        &[sourcify_dest],
        &[submissions_dest],
        opts.chain_id,
    )?;

    // Normalize manifest segment paths to portable bucket-relative keys (`segments/<kind>/<file>`)
    // so published index/manifest.json never leaks local runner filesystem paths.
    for entry in &mut manifest.segments {
        let p = Path::new(&entry.path);
        if let Ok(rel) = p.strip_prefix(&opts.segments_dir) {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            entry.path = format!("segments/{rel_posix}");
        }
    }

    let manifest_path = opts.index_dir.join("manifest.json");
    let progress_path = opts.index_dir.join("progress.json");
    write_json_atomic(&manifest_path, &manifest)?;
    write_json_atomic(&progress_path, &progress)?;

    Ok(PromotionSummary {
        staged_bundles_checked,
        bundles_accepted,
        bundles_rejected,
        bundles_skipped_duplicate,
        rejected_details,
        segments_promoted,
        segments_rejected,
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        progress_path: progress_path.to_string_lossy().into_owned(),
        progress,
    })
}

fn load_existing_best_tiers(
    sourcify_dir: &Path,
    submissions_dir: &Path,
    chain_id: u64,
) -> Result<std::collections::BTreeMap<String, VerificationTier>> {
    let mut tiers = std::collections::BTreeMap::new();

    let mut sourcify_files = Vec::new();
    collect_files_recursive(sourcify_dir, &mut sourcify_files)?;
    for path in sourcify_files {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !(name.ends_with(".ndjson")
            || name.ends_with(".jsonl")
            || name.ends_with(".ndjson.zst")
            || name.ends_with(".jsonl.zst"))
        {
            continue;
        }
        let raw = fs::read(&path)?;
        let bytes = if name.ends_with(".zst") {
            zstd::stream::decode_all(raw.as_slice())?
        } else {
            raw
        };
        let text = std::str::from_utf8(&bytes)?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<SourcifyRef>(trimmed)
                && row.chain_id == chain_id
            {
                tiers.insert(
                    normalize_hex_lower(&row.codehash),
                    VerificationTier::SourcifyRef,
                );
            }
        }
    }

    let mut sub_files = Vec::new();
    collect_files_recursive(submissions_dir, &mut sub_files)?;
    for path in sub_files {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !(name.ends_with(".ndjson")
            || name.ends_with(".jsonl")
            || name.ends_with(".ndjson.zst")
            || name.ends_with(".jsonl.zst"))
        {
            continue;
        }
        let raw = fs::read(&path)?;
        let bytes = if name.ends_with(".zst") {
            zstd::stream::decode_all(raw.as_slice())?
        } else {
            raw
        };
        let text = std::str::from_utf8(&bytes)?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<VerifiedSubmissionRecord>(trimmed) {
                let ch = normalize_hex_lower(&row.codehash);
                let prev = tiers
                    .get(&ch)
                    .copied()
                    .unwrap_or(VerificationTier::Unresolved);
                if row.tier.rank() > prev.rank() {
                    tiers.insert(ch, row.tier);
                }
            }
        }
    }

    Ok(tiers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::keccak256_hex;
    use std::collections::BTreeMap;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "evm_atlas_dataset_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_solc() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py")
    }

    /// Source for [`fake_solc`] that "compiles" to `runtime`.
    fn solc_output(name: &str, runtime: &[u8]) -> String {
        let metadata = r#"{"compiler":{"version":"0.8.26+commit.8a97fa7a"}}"#;
        serde_json::json!({"contracts": {"B.sol": {name: {
            "metadata": metadata,
            "evm": {"deployedBytecode": {"object": hex::encode(runtime)}},
        }}}})
        .to_string()
    }

    #[cfg(unix)]
    #[test]
    fn export_verify_and_promote_end_to_end() {
        let root = temp_dir("promote");
        let db_path = root.join("atlas.db");
        let code_a = [0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let code_b = [0x60, 0x03, 0x60, 0x04, 0x01, 0x00];

        {
            let mut store = AtlasStore::open(&db_path).unwrap();
            let a = store
                .upsert_bytecode(
                    &code_a,
                    Some("0x1111111111111111111111111111111111111111"),
                    Some(1000),
                    "xatu",
                    None,
                )
                .unwrap();
            store
                .upsert_bytecode(
                    &code_b,
                    Some("0x2222222222222222222222222222222222222222"),
                    Some(1001),
                    "xatu",
                    None,
                )
                .unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json, match_type) VALUES (?1, 'sourcify', '[]', 'exact_match')",
                    [&a.codehash],
                )
                .unwrap();

            // Export indexed + sourcify-refs directly into staging/
            let staging_indexed = root.join("staging/indexed/batch1.ndjson.zst");
            let idx_entry = export_indexed_segment(
                &store,
                &staging_indexed,
                &ExportIndexedOptions {
                    chain_id: 1,
                    ref_kind: "xatu".into(),
                    xatu_network: "mainnet".into(),
                    xatu_table: "canonical_execution_contracts".into(),
                },
            )
            .unwrap();
            assert_eq!(idx_entry.row_count, 2);
            assert_eq!(idx_entry.unique_codehashes, 2);

            let staging_sourcify = root.join("staging/sourcify-refs/s1.ndjson.zst");
            let src_entry = export_sourcify_refs_segment(&store, &staging_sourcify, 1).unwrap();
            assert_eq!(src_entry.row_count, 1);

            // Verify exported segments
            assert_eq!(
                verify_segment_file(&staging_indexed, SegmentKind::Indexed)
                    .unwrap()
                    .content_sha256,
                idx_entry.content_sha256
            );
            assert_eq!(
                verify_segment_file(&staging_sourcify, SegmentKind::SourcifyRefs)
                    .unwrap()
                    .content_sha256,
                src_entry.content_sha256
            );
        }

        // Stage one valid T0 bundle for code_b and one invalid bundle (bad license)
        let bundles_dir = root.join("staging/bundles");
        fs::create_dir_all(&bundles_dir).unwrap();
        let valid_bundle = SubmissionBundle {
            schema_version: 1,
            codehash: keccak256_hex(&code_b),
            submitter: "alice".into(),
            license: "MIT OR Apache-2.0".into(),
            language: "solidity".into(),
            compiler: "solc".into(),
            compiler_version: "0.8.26".into(),
            evm_version: Some("cancun".into()),
            optimizer_runs: Some(200),
            via_ir: false,
            sources: BTreeMap::from([("B.sol".into(), solc_output("B", &code_b))]),
            contract_name: Some("B".into()),
            compiler_settings: None,
            immutable_ranges: vec![],
            compiled_runtime_hex: String::new(),
            pass_name: Some("recompile".into()),
            model: Some("model-1".into()),
        };
        fs::write(
            bundles_dir.join("valid.json"),
            serde_json::to_vec_pretty(&valid_bundle).unwrap(),
        )
        .unwrap();

        let mut bad_bundle = valid_bundle;
        bad_bundle.license = "Proprietary".into();
        fs::write(
            bundles_dir.join("bad_license.json"),
            serde_json::to_vec_pretty(&bad_bundle).unwrap(),
        )
        .unwrap();

        let summary = promote_staging(&PromoteOptions {
            staging_dir: root.join("staging"),
            segments_dir: root.join("segments"),
            index_dir: root.join("index"),
            db_path: Some(db_path),
            compilers: Compilers {
                solc: Some(fake_solc()),
                vyper: None,
            },
            chain_id: 1,
        })
        .unwrap();

        assert_eq!(summary.staged_bundles_checked, 2);
        assert_eq!(summary.bundles_accepted, 1);
        assert_eq!(summary.bundles_rejected, 1);
        assert_eq!(summary.segments_promoted, 3);
        assert_eq!(summary.progress.totals.unique_codehashes, 2);
        assert_eq!(summary.progress.totals.covered_unique_codehashes, 2);
        assert_eq!(summary.progress.totals.unique_coverage_pct, 100.0);
        assert_eq!(summary.progress.tiers.sourcify_ref.unique_codehashes, 1);
        assert_eq!(summary.progress.tiers.bytecode_exact.unique_codehashes, 1);
        assert!(root.join("index/progress.json").is_file());
        assert!(root.join("index/manifest.json").is_file());

        // Verify published manifest uses portable bucket-relative keys (no local runner paths!)
        let manifest: SegmentManifest =
            serde_json::from_str(&fs::read_to_string(root.join("index/manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest.segments.len(), 3);
        for seg in &manifest.segments {
            assert!(
                seg.path.starts_with("segments/"),
                "manifest path leaked local filesystem prefix: {}",
                seg.path
            );
            assert!(!seg.path.contains("/tmp/"));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_compiler_that_cannot_be_started_is_not_the_fault_of_the_bundles() {
        let root = temp_dir("promote_no_compiler");
        let missing = Some(root.join("missing"));
        for (name, solc, vyper) in [
            ("solc", missing.clone(), None),
            ("vyper", None, missing.clone()),
        ] {
            let err = promote_staging(&PromoteOptions {
                staging_dir: root.join("staging"),
                segments_dir: root.join("segments"),
                index_dir: root.join("index"),
                db_path: None,
                compilers: Compilers { solc, vyper },
                chain_id: 1,
            })
            .unwrap_err();
            assert!(err.to_string().contains(&format!("cannot run {name}")));
            assert!(!root.join("segments").exists());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn promoter_isolates_corrupt_staged_segments_and_skips_sourcify_duplicates() {
        let root = temp_dir("promote_hardening");
        let db_path = root.join("atlas.db");
        let code_sourcify = [0x60, 0x0a, 0x00];
        let code_new = [0x60, 0x0b, 0x00];

        {
            let mut store = AtlasStore::open(&db_path).unwrap();
            let a = store
                .upsert_bytecode(
                    &code_sourcify,
                    Some("0x1111111111111111111111111111111111111111"),
                    Some(500),
                    "xatu",
                    None,
                )
                .unwrap();
            store
                .upsert_bytecode(
                    &code_new,
                    Some("0x2222222222222222222222222222222222222222"),
                    Some(501),
                    "xatu",
                    None,
                )
                .unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json, match_type) VALUES (?1, 'sourcify', '[]', 'exact_match')",
                    [&a.codehash],
                )
                .unwrap();

            export_indexed_segment(
                &store,
                &root.join("staging/indexed/good.ndjson.zst"),
                &ExportIndexedOptions::default(),
            )
            .unwrap();
            export_sourcify_refs_segment(
                &store,
                &root.join("staging/sourcify-refs/s.ndjson.zst"),
                1,
            )
            .unwrap();
        }

        // Plant a poisoned/corrupt staged segment alongside the valid one!
        fs::write(
            root.join("staging/indexed/poisoned.ndjson"),
            "{not valid json\n",
        )
        .unwrap();

        // Stage a duplicate bundle for the ALREADY Sourcify-verified codehash
        let bundles_dir = root.join("staging/bundles");
        fs::create_dir_all(&bundles_dir).unwrap();
        let dup_bundle = SubmissionBundle {
            schema_version: 1,
            codehash: keccak256_hex(&code_sourcify),
            submitter: "bob".into(),
            license: "MIT".into(),
            language: "solidity".into(),
            compiler: "solc".into(),
            compiler_version: "0.8.26".into(),
            evm_version: None,
            optimizer_runs: None,
            via_ir: false,
            sources: BTreeMap::from([("A.sol".into(), "contract A {}".into())]),
            contract_name: Some("A".into()),
            compiler_settings: None,
            immutable_ranges: vec![],
            compiled_runtime_hex: format!("0x{}", hex::encode(code_sourcify)),
            pass_name: None,
            model: None,
        };
        fs::write(
            bundles_dir.join("dup_sourcify.json"),
            serde_json::to_vec_pretty(&dup_bundle).unwrap(),
        )
        .unwrap();

        let summary = promote_staging(&PromoteOptions {
            staging_dir: root.join("staging"),
            segments_dir: root.join("segments"),
            index_dir: root.join("index"),
            db_path: Some(db_path),
            compilers: Compilers::default(),
            chain_id: 1,
        })
        .unwrap();

        // Poisoned staged segment was rejected without blocking valid segments!
        assert_eq!(summary.segments_promoted, 2);
        assert_eq!(summary.segments_rejected, 1);
        // Sourcify-superseded bundle was skipped before writing any redundant submission segment!
        assert_eq!(summary.bundles_accepted, 0);
        assert_eq!(summary.bundles_skipped_duplicate, 1);
        assert_eq!(
            fs::read_dir(root.join("segments/submissions"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(summary.progress.totals.unique_codehashes, 2);
        assert_eq!(summary.progress.tiers.sourcify_ref.unique_codehashes, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tier_is_never_taken_from_the_submitter() {
        let root = temp_dir("promote_untrusted");
        let db_path = root.join("atlas.db");
        let code = [0x60, 0x0c, 0x00];
        let codehash = {
            let mut store = AtlasStore::open(&db_path).unwrap();
            let address = Some("0x3333333333333333333333333333333333333333");
            let contract = store
                .upsert_bytecode(&code, address, Some(7), "xatu", None)
                .unwrap();
            let indexed = root.join("staging/indexed/i.ndjson");
            export_indexed_segment(&store, &indexed, &ExportIndexedOptions::default()).unwrap();
            contract.codehash
        };
        // A well-formed record that claims the highest tier.
        let record = serde_json::json!({
            "codehash": codehash, "tier": "bytecode_exact", "submitter": "mallory", "license": "MIT",
        });
        fs::create_dir_all(root.join("staging/submissions")).unwrap();
        fs::write(
            root.join("staging/submissions/claim.ndjson"),
            format!("{record}\n"),
        )
        .unwrap();
        // A bundle whose "compiled" bytecode is a copy of the target, with unrelated source.
        let copy = serde_json::json!({
            "schema_version": 1, "codehash": codehash, "submitter": "mallory", "license": "MIT",
            "language": "solidity", "compiler": "solc", "compiler_version": "0.8.26",
            "sources": {"A.sol": "contract A {}"}, "compiled_runtime_hex": hex::encode(code),
        });
        fs::create_dir_all(root.join("staging/bundles")).unwrap();
        fs::write(root.join("staging/bundles/copy.json"), copy.to_string()).unwrap();

        let summary = promote_staging(&PromoteOptions {
            staging_dir: root.join("staging"),
            segments_dir: root.join("segments"),
            index_dir: root.join("index"),
            db_path: Some(db_path),
            compilers: Compilers::default(),
            chain_id: 1,
        })
        .unwrap();
        assert_eq!(summary.segments_promoted, 1);
        assert_eq!(summary.segments_rejected, 1);
        assert_eq!(summary.bundles_accepted, 0);
        assert_eq!(summary.bundles_rejected, 1);
        let reasons: Vec<&str> = summary
            .rejected_details
            .iter()
            .map(|r| r.reason.as_str())
            .collect();
        assert!(reasons[0].contains("cannot be staged"), "{reasons:?}");
        assert!(reasons[1].contains("--solc"), "{reasons:?}");
        assert_eq!(summary.progress.totals.covered_unique_codehashes, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
