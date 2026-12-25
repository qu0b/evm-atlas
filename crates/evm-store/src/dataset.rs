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
use crate::segment::{
    NO_ADDRESS, Row, TempFile, collect_segment_files, parent_dir, promote_segment, read_segment,
    write_segment,
};
use crate::verify::{
    Compilers, SubmissionBundle, VerificationTier, sha256_hex, shorten,
    verify_submission_with_compiler,
};
use crate::{AtlasStore, normalize_address, normalize_hex_lower};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

/// Reasons can quote what a submitter wrote, at any length.
fn rejected(path: &Path, reason: impl AsRef<str>) -> RejectedBundle {
    RejectedBundle {
        path: path.to_string_lossy().into_owned(),
        reason: shorten(reason.as_ref()),
    }
}

/// Largest staged bundle, about ten times the largest one of a verified contract seen so far.
const MAX_BUNDLE_BYTES: u64 = 16 << 20;

fn read_bundle(path: &Path) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take(MAX_BUNDLE_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("bundle is larger than {MAX_BUNDLE_BYTES} bytes");
    }
    Ok(raw)
}

/// How often a promotion saves accepted records, checked before each bundle. Every save adds a
/// segment.
const SAVE_INTERVAL: Duration = Duration::from_secs(300);

/// Write the records to a new segment, and return how many segments that added.
fn save_records(records: &mut Vec<VerifiedSubmissionRecord>, dest: &Path) -> Result<u64> {
    if records.is_empty() {
        return Ok(0);
    }
    write_segment(dest, SegmentKind::Submissions, records.iter().map(Ok))?;
    records.clear();
    Ok(1)
}

/// Replace `path` with `value` as JSON. Readers and other writers never see an incomplete file.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let (temp, mut file) = TempFile::create(parent_dir(path))?;
    file.write_all(format!("{}\n", serde_json::to_string_pretty(value)?).as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    temp.rename(path)
}

/// Wait until no other promotion updates the index in `index_dir`, and keep others waiting until
/// the returned file is closed.
fn lock_index(index_dir: &Path) -> Result<fs::File> {
    let path = index_dir.join(".promote.lock");
    let context = || format!("failed to lock {}", path.display());
    let file = fs::File::create(&path).with_context(context)?;
    match file.lock() {
        Err(err) if err.kind() != ErrorKind::Unsupported => Err(err).with_context(context),
        _ => Ok(file),
    }
}

/// Export zero-duplication [`IndexedContractRef`] rows from SQLite to `.ndjson` or `.ndjson.zst`.
pub fn export_indexed_segment(
    store: &AtlasStore,
    out_path: &Path,
    opts: &ExportIndexedOptions,
) -> Result<SegmentManifestEntry> {
    let ref_kind = opts.ref_kind.to_ascii_lowercase();
    if !["auto", "xatu", "sourcify", "rpc"].contains(&ref_kind.as_str()) {
        bail!("unknown reference kind {:?}", opts.ref_kind);
    }
    let mut stmt = store.conn.prepare(
        "SELECT address, codehash, block_number, source \
         FROM addresses WHERE chain_id = ?1 ORDER BY address ASC",
    )?;
    let rows = stmt.query_map([opts.chain_id as i64], |r| {
        let address = normalize_address(&r.get::<_, String>(0)?);
        let block_number = r
            .get::<_, Option<i64>>(2)?
            .and_then(|b| u64::try_from(b).ok());
        let source: String = r.get(3)?;
        let kind = match ref_kind.as_str() {
            "auto" => source.to_ascii_lowercase(),
            kind => kind.to_string(),
        };
        Ok(IndexedContractRef {
            chain_id: opts.chain_id,
            codehash: normalize_hex_lower(&r.get::<_, String>(1)?),
            block_number,
            bytecode_ref: match kind.as_str() {
                "xatu" => BytecodeRef::Xatu {
                    network: opts.xatu_network.clone(),
                    table: opts.xatu_table.clone(),
                    partition: None,
                    url: None,
                },
                "sourcify" => BytecodeRef::Sourcify {
                    chain_id: opts.chain_id,
                    address: address.clone(),
                    match_type: None,
                },
                _ => BytecodeRef::Rpc {
                    block_number,
                    tx_hash: None,
                },
            },
            address,
        })
    })?;
    write_segment(
        out_path,
        SegmentKind::Indexed,
        rows.map(|row| row.map_err(Into::into)),
    )
}

/// Export zero-source-duplication [`SourcifyRef`] rows from SQLite `verified_ground_truth`. Ground
/// truth from elsewhere (contracts compiled for a test catalog, for example) is not on Sourcify.
/// `full_match` and `partial_match` are Sourcify's former names for `exact_match` and `match`.
pub fn export_sourcify_refs_segment(
    store: &AtlasStore,
    out_path: &Path,
    chain_id: u64,
) -> Result<SegmentManifestEntry> {
    let mut stmt = store.conn.prepare(
        "SELECT COALESCE(a.address, ''), v.codehash, \
                CASE v.match_type WHEN 'full_match' THEN 'exact_match' \
                                  WHEN 'partial_match' THEN 'match' \
                                  ELSE COALESCE(v.match_type, 'match') END, \
                v.compiler, v.compiler_version \
         FROM verified_ground_truth v \
         LEFT JOIN addresses a ON a.codehash = v.codehash AND a.chain_id = ?1 \
         WHERE v.source_provider GLOB 'sourcify*' \
         ORDER BY v.codehash ASC, a.address ASC",
    )?;
    let rows = stmt.query_map([chain_id as i64], |r| {
        let address: String = r.get(0)?;
        Ok(SourcifyRef {
            chain_id,
            address: if address.is_empty() {
                format!("0x{}", hex::encode(NO_ADDRESS))
            } else {
                normalize_address(&address)
            },
            codehash: normalize_hex_lower(&r.get::<_, String>(1)?),
            match_type: r.get(2)?,
            compiler: r.get(3)?,
            compiler_version: r.get(4)?,
            metadata_cid: None,
        })
    })?;
    write_segment(
        out_path,
        SegmentKind::SourcifyRefs,
        rows.map(|row| row.map_err(Into::into)),
    )
}

/// Deterministically verify a `.ndjson` or `.ndjson.zst` segment file and return its manifest entry.
pub fn verify_segment_file(path: &Path, kind: SegmentKind) -> Result<SegmentManifestEntry> {
    read_segment(path, kind, |_| {})
}

fn collect_bundle_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_bundle_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
    Ok(())
}

/// Run the full deterministic promoter pipeline:
/// 1. Verify staged `indexed/` and `sourcify-refs/` segments and promote content-addressed `.ndjson.zst` files.
/// 2. Recompile every staged `SubmissionBundle` JSON and compare it with `--db`,
///    promoting accepted records into `segments/submissions/<sha256>.ndjson.zst`.
/// 3. Roll up all `segments/` into atomic `index/manifest.json` and `index/progress.json`.
///
/// Step 2 can take hours. It saves its results every few minutes, and the next run does not repeat
/// what was saved. Promotions into the same `segments/` may overlap; only step 3 waits for others.
pub fn promote_staging(opts: &PromoteOptions) -> Result<PromotionSummary> {
    promote_staging_saving_every(opts, SAVE_INTERVAL)
}

fn promote_staging_saving_every(
    opts: &PromoteOptions,
    save_interval: Duration,
) -> Result<PromotionSummary> {
    opts.compilers.check()?;
    let store = opts
        .db_path
        .as_deref()
        .map(AtlasStore::open_existing)
        .transpose()?;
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
        let staged = opts.staging_dir.join(sub_dir);
        if !staged.exists() {
            continue;
        }
        for file in collect_segment_files(&[staged])? {
            let promoted = if kind == SegmentKind::Submissions {
                Err(anyhow::anyhow!(
                    "submission records cannot be staged; stage the SubmissionBundle under bundles/"
                ))
            } else {
                promote_segment(&file, kind, dest_dir)?
            };
            match promoted {
                Ok(_) => segments_promoted += 1,
                Err(err) => {
                    segments_rejected += 1;
                    rejected_details
                        .push(rejected(&file, format!("invalid staged segment: {err:#}")));
                }
            }
        }
    }

    // Load already-covered codehash tiers from promoted segments so we skip writing redundant
    // submission segments for already-Sourcify-verified or equal/higher-tier codehashes.
    let (mut best_tier_seen, mut proven_artifacts) =
        load_existing_submissions(&sourcify_dest, &submissions_dest, opts.chain_id)?;

    // 2. Deterministically verify staged SubmissionBundle JSON files under staging/bundles/ (or staging/candidates/)
    let mut bundle_files = Vec::new();
    collect_bundle_files(&opts.staging_dir.join("bundles"), &mut bundle_files)?;
    collect_bundle_files(&opts.staging_dir.join("candidates"), &mut bundle_files)?;
    bundle_files.sort();
    bundle_files.dedup();

    let mut staged_bundles_checked = 0u64;
    let mut bundles_accepted = 0u64;
    let mut bundles_rejected = 0u64;
    let mut bundles_skipped_duplicate = 0u64;
    let mut promoted_records = Vec::new();
    let mut last_save = Instant::now();

    for bundle_path in bundle_files {
        if last_save.elapsed() >= save_interval {
            segments_promoted += save_records(&mut promoted_records, &submissions_dest)?;
            last_save = Instant::now();
        }
        staged_bundles_checked += 1;
        let raw = match read_bundle(&bundle_path) {
            Ok(b) => b,
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(&bundle_path, format!("read error: {err}")));
                continue;
            }
        };
        let artifact_sha256 = sha256_hex(&raw);
        // The same sources and settings give the same result again.
        if proven_artifacts.contains(&artifact_sha256) {
            bundles_skipped_duplicate += 1;
            continue;
        }
        let bundle: SubmissionBundle = match serde_json::from_slice(&raw) {
            Ok(b) => b,
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(
                    &bundle_path,
                    format!("invalid SubmissionBundle JSON: {err}"),
                ));
                continue;
            }
        };

        let Some(ref st) = store else {
            bundles_rejected += 1;
            rejected_details.push(rejected(
                &bundle_path,
                "no --db store configured to resolve target runtime bytecode",
            ));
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
            rejected_details.push(rejected(
                &bundle_path,
                format!("no {option} configured to recompile the submitted sources"),
            ));
            continue;
        }

        let target_contract = match st.get_by_codehash(&bundle.codehash) {
            Ok(Some(c)) => c,
            Ok(None) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(
                    &bundle_path,
                    format!("target codehash {} not found in store", bundle.codehash),
                ));
                continue;
            }
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(
                    &bundle_path,
                    format!("store lookup failed: {err}"),
                ));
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
                    if is_proven(tier) {
                        proven_artifacts.insert(artifact_sha256.clone());
                    }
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
                    rejected_details.push(rejected(&bundle_path, "verification produced no tier"));
                }
            }
            Ok(report) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(&bundle_path, report.reason));
            }
            Err(err) => {
                bundles_rejected += 1;
                rejected_details.push(rejected(&bundle_path, err.to_string()));
            }
        }
    }

    segments_promoted += save_records(&mut promoted_records, &submissions_dest)?;

    // 3. Roll up entire segments/ tree into index/manifest.json + index/progress.json. Another
    //    promotion may have added segments, and must not replace this index with an older one.
    let _lock = lock_index(&opts.index_dir)?;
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

/// Whether a bundle with this tier can be skipped when it is staged again. A T3 candidate cannot: a
/// later version of the verifier may understand why its bytecode differs.
fn is_proven(tier: VerificationTier) -> bool {
    tier.rank() >= VerificationTier::BytecodeExecMatch.rank()
}

/// The best tier of each promoted codehash, and the digests of the bundles that proved one.
fn load_existing_submissions(
    sourcify_dir: &Path,
    submissions_dir: &Path,
    chain_id: u64,
) -> Result<(BTreeMap<String, VerificationTier>, BTreeSet<String>)> {
    let mut tiers = BTreeMap::new();
    let mut proven_artifacts = BTreeSet::new();
    for (dir, kind) in [
        (sourcify_dir, SegmentKind::SourcifyRefs),
        (submissions_dir, SegmentKind::Submissions),
    ] {
        for path in collect_segment_files(&[dir.to_path_buf()])? {
            read_segment(&path, kind, |row| {
                let (codehash, tier) = match row {
                    Row::Sourcify {
                        chain_id: chain,
                        codehash,
                        ..
                    } if chain == chain_id => (codehash, VerificationTier::SourcifyRef),
                    Row::Submission { codehash, record } => {
                        if is_proven(record.tier) {
                            proven_artifacts.extend(record.artifact_sha256);
                        }
                        (codehash, record.tier)
                    }
                    _ => return,
                };
                let best = tiers
                    .entry(format!("0x{}", hex::encode(codehash)))
                    .or_insert(tier);
                if tier.rank() > best.rank() {
                    *best = tier;
                }
            })?;
        }
    }
    Ok((tiers, proven_artifacts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::keccak256_hex;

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

    /// Every text of a bundle that is published. One bundle must not stop the others.
    #[cfg(unix)]
    #[test]
    fn a_bundle_cannot_break_the_segment_it_would_be_written_to() {
        let root = temp_dir("promote_texts");
        let db_path = root.join("atlas.db");
        let codes = [[0x60, 0x0d, 0x00], [0x60, 0x0e, 0x00]];
        {
            let mut store = AtlasStore::open(&db_path).unwrap();
            for (i, code) in codes.iter().enumerate() {
                let address = format!("0x{}", hex::encode([i as u8 + 1; 20]));
                store
                    .upsert_bytecode(code, Some(&address), Some(7), "xatu", None)
                    .unwrap();
            }
            let indexed = root.join("staging/indexed/i.ndjson");
            export_indexed_segment(&store, &indexed, &ExportIndexedOptions::default()).unwrap();
        }
        let bundles = root.join("staging/bundles");
        fs::create_dir_all(&bundles).unwrap();
        // As long as allowed: 255 bytes.
        let longest = "\u{20ac}".repeat(85);
        let bundle = |code: &[u8], field: &str, text: &str| {
            let mut bundle = serde_json::json!({
                "schema_version": 1, "codehash": keccak256_hex(code), "submitter": longest,
                "license": "MIT", "language": "solidity", "compiler": longest,
                "compiler_version": "0.8.26", "pass_name": longest, "model": longest,
                "sources": {"B.sol": solc_output("B", code)},
            });
            bundle[field] = text.into();
            bundle.to_string()
        };
        fs::write(
            bundles.join("good.json"),
            bundle(&codes[0], "license", "MIT"),
        )
        .unwrap();
        // The start of each text is valid, so only its length or the line break can be the reason.
        let fields = [
            ("submitter", "eve"),
            ("license", "MIT"),
            ("compiler", "solc"),
            ("compiler_version", "0.8.26"),
            ("pass_name", "lift"),
            ("model", "m"),
        ];
        for (field, valid) in fields {
            for (kind, tail) in [("long", " ".repeat(70_000)), ("control", "\n".into())] {
                fs::write(
                    bundles.join(format!("{field}-{kind}.json")),
                    bundle(&codes[1], field, &format!("{valid}{tail}")),
                )
                .unwrap();
            }
        }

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
        assert_eq!(summary.bundles_accepted, 1);
        assert_eq!(summary.bundles_rejected, 2 * fields.len() as u64);
        for rejected in &summary.rejected_details {
            assert!(rejected.reason.contains("control characters"));
        }
        assert_eq!(summary.progress.totals.covered_unique_codehashes, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn finished_work_is_saved_during_a_promotion_and_not_repeated() {
        let root = temp_dir("promote_resume");
        let db_path = root.join("atlas.db");
        // PUSH32 <immutable> STOP
        let immutable = |value: u8, end: u8| [&[0x7f][..], &[value; 32], &[end]].concat();
        // A dispatcher with one function. `value` is not an immutable.
        let dispatcher = |value: u8| {
            let mut code = hex::decode("5f3560e01c63aabbccdd14600f57005b6000").unwrap();
            code[17] = value;
            code.push(0x00);
            code
        };
        let targets = [
            immutable(1, 0x00),
            immutable(2, 0xfe),
            dispatcher(3),
            vec![0x60, 0x0f, 0x00],
        ];
        {
            let mut store = AtlasStore::open(&db_path).unwrap();
            for (i, code) in targets.iter().enumerate() {
                let address = format!("0x{}", hex::encode([i as u8 + 1; 20]));
                store
                    .upsert_bytecode(code, Some(&address), Some(7), "xatu", None)
                    .unwrap();
            }
            let indexed = root.join("staging/indexed/i.ndjson");
            export_indexed_segment(&store, &indexed, &ExportIndexedOptions::default()).unwrap();
        }
        let output = |runtime: &[u8], immutables: serde_json::Value| {
            let mut output: serde_json::Value =
                serde_json::from_str(&solc_output("B", runtime)).unwrap();
            output["contracts"]["B.sol"]["B"]["evm"]["deployedBytecode"]["immutableReferences"] =
                immutables;
            output.to_string()
        };
        let bundles = root.join("staging/bundles");
        fs::create_dir_all(&bundles).unwrap();
        let stage = |name: &str, target: &[u8], submitter: &str, source: &str| {
            let bundle = serde_json::json!({
                "schema_version": 1, "codehash": keccak256_hex(target), "submitter": submitter,
                "license": "MIT", "language": "solidity", "compiler": "solc",
                "compiler_version": "0.8.26", "sources": {"B.sol": source},
            });
            fs::write(bundles.join(name), bundle.to_string()).unwrap();
        };
        let open = serde_json::json!({"1": [{"start": 1, "length": 32}]});
        let first = output(&immutable(0, 0x00), open.clone());
        stage("1-t1.json", &targets[0], "alice", &first);
        stage(
            "2-t1.json",
            &targets[1],
            "alice",
            &output(&immutable(0, 0xfe), open),
        );
        stage(
            "3-t3.json",
            &targets[2],
            "alice",
            &output(&dispatcher(4), serde_json::json!({})),
        );
        stage(
            "4-t0.json",
            &targets[3],
            "alice",
            &output(&targets[3], serde_json::json!({})),
        );
        fs::copy(bundles.join("1-t1.json"), bundles.join("5-copy.json")).unwrap();

        let promote = |segments: &str, solc: PathBuf, save_interval: Duration| {
            let opts = PromoteOptions {
                staging_dir: root.join("staging"),
                segments_dir: root.join(segments),
                index_dir: root.join("index"),
                db_path: Some(db_path.clone()),
                compilers: Compilers {
                    solc: Some(solc),
                    vyper: None,
                },
                chain_id: 1,
            };
            promote_staging_saving_every(&opts, save_interval).unwrap()
        };
        let bundle_counts = |s: &PromotionSummary| {
            (
                s.bundles_accepted,
                s.bundles_skipped_duplicate,
                s.bundles_rejected,
            )
        };

        // One segment of submissions at the end, or one for each: the result is the same.
        let at_the_end = promote("at-the-end", fake_solc(), Duration::MAX);
        let each = promote("each", fake_solc(), Duration::ZERO);
        for (summary, segments) in [(&at_the_end, 1), (&each, 4)] {
            assert_eq!(bundle_counts(summary), (4, 1, 0));
            assert_eq!(summary.segments_promoted, 1 + segments);
            let tiers = &summary.progress.tiers;
            assert_eq!(tiers.bytecode_exact.unique_codehashes, 1);
            assert_eq!(tiers.bytecode_exec_match.unique_codehashes, 2);
            assert_eq!(tiers.candidate_compiled.unique_codehashes, 1);
        }
        assert_eq!(at_the_end.progress, each.progress);

        // This directory has no compiler, so every bundle that would be compiled is rejected: T3,
        // which may do better with a later version, and the same contract from somebody else, which
        // may be an exact match.
        stage("6-other.json", &targets[0], "bob", &first);
        let no_compilers = root.join("no-compilers");
        fs::create_dir_all(&no_compilers).unwrap();
        for segments in ["at-the-end", "each"] {
            let again = promote(segments, no_compilers.clone(), SAVE_INTERVAL);
            assert_eq!(bundle_counts(&again), (0, 4, 2));
            for (rejected, name) in again
                .rejected_details
                .iter()
                .zip(["3-t3.json", "6-other.json"])
            {
                assert!(rejected.path.ends_with(name), "{rejected:?}");
                assert!(
                    rejected.reason.contains("no solc 0.8.26 in"),
                    "{rejected:?}"
                );
            }
            assert_eq!(again.progress, at_the_end.progress);
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Contributors have separate staging directories, so promotions may overlap. The index must
    /// describe every segment as soon as all of them are done.
    #[test]
    fn promotions_that_overlap_leave_a_complete_index() {
        const RUNS: usize = 8;
        let root = temp_dir("overlap");
        for round in 0..5 {
            let dir = root.join(round.to_string());
            let start = std::sync::Barrier::new(RUNS);
            std::thread::scope(|scope| {
                for run in 1..=RUNS {
                    let (dir, start) = (&dir, &start);
                    scope.spawn(move || {
                        let staging_dir = dir.join(format!("staging-{run}"));
                        let row = IndexedContractRef {
                            chain_id: 1,
                            address: format!("0x{run:040x}"),
                            codehash: format!("0x{run:064x}"),
                            block_number: Some(run as u64),
                            bytecode_ref: BytecodeRef::Rpc {
                                block_number: None,
                                tx_hash: None,
                            },
                        };
                        let segment = staging_dir.join("indexed/rows.ndjson");
                        write_segment(&segment, SegmentKind::Indexed, [Ok(row)].into_iter())
                            .unwrap();
                        start.wait();
                        promote_staging(&PromoteOptions {
                            staging_dir,
                            segments_dir: dir.join("segments"),
                            index_dir: dir.join("index"),
                            db_path: None,
                            compilers: Compilers::default(),
                            chain_id: 1,
                        })
                        .unwrap();
                    });
                }
            });
            let read = |name: &str| fs::read(dir.join("index").join(name)).unwrap();
            let manifest: SegmentManifest = serde_json::from_slice(&read("manifest.json")).unwrap();
            assert_eq!(manifest.segments.len(), RUNS);
            let progress: ProgressReport = serde_json::from_slice(&read("progress.json")).unwrap();
            let (expected, _) = rollup_segments(&[dir.join("segments")], &[], &[], 1).unwrap();
            assert_eq!(progress, expected);
            assert_eq!(expected.by_bytecode_source["rpc"], RUNS as u64);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_huge_bundle_is_not_loaded_and_a_reason_does_not_repeat_it() {
        let root = temp_dir("promote_huge");
        let bundles = root.join("staging/bundles");
        fs::create_dir_all(&bundles).unwrap();
        // Holes in the file: it takes no space.
        let file = |name: &str, len: u64| {
            let path = bundles.join(name);
            fs::File::create(&path).unwrap().set_len(len).unwrap();
            path
        };
        let largest = file("a-largest.json", MAX_BUNDLE_BYTES);
        assert_eq!(
            read_bundle(&largest).unwrap().len() as u64,
            MAX_BUNDLE_BYTES
        );
        file("b-too-large.json", MAX_BUNDLE_BYTES + 1);
        file("c-huge.json", 1 << 40);
        // The error message quotes the wrong value.
        let long = serde_json::json!({ "schema_version": "x".repeat(1_000_000) });
        fs::write(bundles.join("d-quoted.json"), long.to_string()).unwrap();

        let summary = promote_staging(&PromoteOptions {
            staging_dir: root.join("staging"),
            segments_dir: root.join("segments"),
            index_dir: root.join("index"),
            db_path: None,
            compilers: Compilers::default(),
            chain_id: 1,
        })
        .unwrap();
        assert_eq!(summary.bundles_rejected, 4);
        let reasons: Vec<&str> = summary
            .rejected_details
            .iter()
            .map(|rejected| rejected.reason.as_str())
            .collect();
        assert!(reasons[0].contains("invalid SubmissionBundle JSON"));
        assert!(reasons[1].contains("bundle is larger than"));
        assert!(reasons[2].contains("bundle is larger than"));
        assert!(reasons[3].contains("xxx") && reasons[3].ends_with(" [...]"));
        assert!(reasons[3].len() < 5000);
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

    #[test]
    fn only_ground_truth_from_sourcify_is_a_sourcify_reference() {
        let root = temp_dir("providers");
        let mut store = AtlasStore::open_in_memory().unwrap();
        let truth = [
            ("sourcify", Some("full_match")),
            ("sourcify_v2", Some("partial_match")),
            ("sourcify_v2", Some("exact_match")),
            ("sourcify_export", None),
            ("generated", Some("exact_match")),
        ];
        for (i, (provider, match_type)) in truth.into_iter().enumerate() {
            let address = format!("0x{}", hex::encode([i as u8 + 1; 20]));
            let contract = store
                .upsert_bytecode(&[0x60, i as u8, 0x00], Some(&address), None, "rpc", None)
                .unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json, match_type) VALUES (?1, ?2, '[]', ?3)",
                    (contract.codehash.as_str(), provider, match_type),
                )
                .unwrap();
        }
        let out = root.join("refs.ndjson");
        let refs = export_sourcify_refs_segment(&store, &out, 1).unwrap();
        assert_eq!(refs.row_count, 4);
        let exported = fs::read_to_string(&out).unwrap();
        for (name, count) in [("exact_match", 2), ("match", 2)] {
            let field = format!(r#""match_type":"{name}""#);
            assert_eq!(exported.matches(&field).count(), count, "{name}");
        }
        let report = store.progress_report().unwrap();
        assert_eq!(report.tiers.sourcify_ref.unique_codehashes, 4);
        assert_eq!(report.tiers.unresolved.unique_codehashes, 1);

        // Anything else says that the contract is not verified, or is unknown. Do not publish it.
        store
            .conn
            .execute(
                "UPDATE verified_ground_truth SET match_type = 'mismatch' WHERE match_type = 'full_match'",
                [],
            )
            .unwrap();
        let err = export_sourcify_refs_segment(&store, &out, 1).unwrap_err();
        assert!(format!("{err:#}").contains("mismatch"));
        assert_eq!(fs::read_to_string(&out).unwrap(), exported);

        // A typo must not turn into another kind of reference.
        let opts = ExportIndexedOptions {
            ref_kind: "xatuu".into(),
            ..Default::default()
        };
        let out = root.join("indexed.ndjson");
        assert!(export_indexed_segment(&store, &out, &opts).is_err());
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
