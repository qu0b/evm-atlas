use evm_store::AtlasStore;
use evm_store::dataset::PromotionSummary;
use evm_store::progress::{
    BytecodeRef, IndexedContractRef, ProgressReport, SegmentManifest, SourcifyRef,
};
use evm_store::verify::{
    ImmutableRange, SubmissionBundle, VerificationReport, VerificationTier, keccak256_hex,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_evm-atlas")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "evm_atlas_cli_progress_verify_{label}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal dispatcher bytecode with a single function selector (`0x12345678`) and optional CBOR tail.
fn make_single_selector_contract(
    sel: [u8; 4],
    extra_nop_count: usize,
    cbor_salt: Option<u8>,
) -> Vec<u8> {
    // PUSH1 0x00 CALLDATALOAD PUSH1 0xe0 SHR PUSH4 <sel> EQ PUSH2 <body_pc> JUMPI PUSH1 0x00 DUP1 REVERT
    // <nop padding> JUMPDEST STOP
    let body_pc = (1 + 1 + 1 + 2 + 1 + 5 + 1 + 3 + 1 + 2 + 1 + 1 + extra_nop_count) as u16;
    let mut code = vec![
        0x60,
        0x00, // PUSH1 0x00
        0x35, // CALLDATALOAD
        0x60,
        0xe0, // PUSH1 0xe0
        0x1c, // SHR
        0x63,
        sel[0],
        sel[1],
        sel[2],
        sel[3], // PUSH4 sel
        0x14,   // EQ
        0x61,
        (body_pc >> 8) as u8,
        (body_pc & 0xff) as u8, // PUSH2 body_pc
        0x57,                   // JUMPI
        0x60,
        0x00, // PUSH1 0x00
        0x80, // DUP1
        0xfd, // REVERT
    ];
    code.extend(std::iter::repeat_n(0x5b, extra_nop_count));
    code.push(0x5b); // JUMPDEST
    code.push(0x00); // STOP
    if let Some(salt) = cbor_salt {
        let mut cbor = [
            0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20, salt, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, 0x00, 0x33,
        ];
        cbor[10] = salt;
        code.extend_from_slice(&cbor);
    }
    code
}

#[test]
fn verify_submission_promotes_t0_t1_t3_and_rejects_bad_submissions() {
    let root = temp_dir("verify_tiers");
    let target = make_single_selector_contract([0xa9, 0x05, 0x9c, 0xbb], 4, Some(0x11));
    let target_ch = keccak256_hex(&target);
    let target_hex = format!("0x{}", hex::encode(&target));

    // In a directory that does not exist yet.
    let records_path = root.join("records/promoted.ndjson");

    // 1. T0 exact match via --bytecode + --record-out
    let sub_t0 = SubmissionBundle {
        schema_version: 1,
        codehash: target_ch.clone(),
        submitter: "alice".into(),
        license: "MIT OR Apache-2.0".into(),
        language: "solidity".into(),
        compiler: "solc".into(),
        compiler_version: "0.8.26".into(),
        evm_version: Some("cancun".into()),
        optimizer_runs: Some(200),
        via_ir: false,
        sources: BTreeMap::from([("Token.sol".into(), "contract Token {}".into())]),
        contract_name: Some("Token".into()),
        compiler_settings: None,
        immutable_ranges: vec![],
        compiled_runtime_hex: target_hex.clone(),
        pass_name: Some("recompile".into()),
        model: Some("model-x".into()),
    };
    let sub_t0_path = root.join("sub_t0.json");
    fs::write(&sub_t0_path, serde_json::to_vec_pretty(&sub_t0).unwrap()).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_t0_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
            "--record-out",
            records_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: VerificationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report.accepted);
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
    // Nothing was compiled, and the report must not look as if it was.
    assert_eq!(report.recompiled_with, None);
    assert!(String::from_utf8_lossy(&out.stderr).contains("pass --solc"));

    // 2. T1 executable match (different CBOR salt) via --db lookup
    let db_path = root.join("atlas.db");
    {
        let mut store = AtlasStore::open(&db_path).unwrap();
        store
            .upsert_bytecode(
                &target,
                Some("0x1111111111111111111111111111111111111111"),
                Some(20_000_000),
                "xatu",
                None,
            )
            .unwrap();
    }
    let compiled_t1 = make_single_selector_contract([0xa9, 0x05, 0x9c, 0xbb], 4, Some(0x99));
    let mut sub_t1 = sub_t0.clone();
    sub_t1.compiled_runtime_hex = format!("0x{}", hex::encode(&compiled_t1));
    let sub_t1_path = root.join("sub_t1.json");
    fs::write(&sub_t1_path, serde_json::to_vec_pretty(&sub_t1).unwrap()).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_t1_path.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report_t1: VerificationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report_t1.accepted);
    assert_eq!(report_t1.tier, Some(VerificationTier::BytecodeExecMatch));

    // 3. T3 compiled candidate (different length/code, matching recovered selector)
    let compiled_t3 = make_single_selector_contract([0xa9, 0x05, 0x9c, 0xbb], 12, None);
    let mut sub_t3 = sub_t0.clone();
    sub_t3.compiled_runtime_hex = format!("0x{}", hex::encode(&compiled_t3));
    let sub_t3_path = root.join("sub_t3.json");
    fs::write(&sub_t3_path, serde_json::to_vec_pretty(&sub_t3).unwrap()).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_t3_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report_t3: VerificationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report_t3.accepted);
    assert_eq!(report_t3.tier, Some(VerificationTier::CandidateCompiled));
    assert_eq!(report_t3.selector_f1, 1.0);

    // 4. Reject non-permissive license
    let mut sub_bad_lic = sub_t0.clone();
    sub_bad_lic.license = "GPL-3.0".into();
    let sub_bad_lic_path = root.join("sub_bad_lic.json");
    fs::write(
        &sub_bad_lic_path,
        serde_json::to_vec_pretty(&sub_bad_lic).unwrap(),
    )
    .unwrap();
    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_bad_lic_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 5. Reject mismatched ABI/bytecode + reject wildcard immutable mask
    let compiled_wrong = make_single_selector_contract([0xde, 0xad, 0xbe, 0xef], 10, None);
    let mut sub_wrong = sub_t0.clone();
    sub_wrong.compiled_runtime_hex = format!("0x{}", hex::encode(&compiled_wrong));
    let sub_wrong_path = root.join("sub_wrong.json");
    fs::write(
        &sub_wrong_path,
        serde_json::to_vec_pretty(&sub_wrong).unwrap(),
    )
    .unwrap();
    for (format, shown) in [
        (&["--json"][..], "\"accepted\": false"),
        (&[], "verify-submission: REJECTED\n"),
    ] {
        let out = Command::new(cli_bin())
            .args(["verify-submission", "--submission"])
            .arg(&sub_wrong_path)
            .args(["--bytecode", &target_hex])
            .args(format)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(shown), "{stdout}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("submission rejected: "), "{stderr}");
        assert!(!stderr.contains("warning"), "{stderr}");
    }

    let mut sub_wildcard = sub_t0;
    sub_wildcard.compiled_runtime_hex = format!("0x{}", hex::encode(&compiled_t1));
    sub_wildcard.immutable_ranges = vec![ImmutableRange {
        offset: 0,
        len: 26,
        label: Some("too_wide".into()),
    }];
    let sub_wildcard_path = root.join("sub_wildcard.json");
    fs::write(
        &sub_wildcard_path,
        serde_json::to_vec_pretty(&sub_wildcard).unwrap(),
    )
    .unwrap();
    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_wildcard_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // Verify promoted record was appended and feeds directly into `progress rollup`
    let indexed_path = root.join("xatu_indexed.ndjson.zst");
    let ch_sourcify = keccak256_hex(b"sourcify_only_contract");
    let indexed_lines = [
        serde_json::to_string(&IndexedContractRef {
            chain_id: 1,
            address: "0x1111111111111111111111111111111111111111".into(),
            codehash: target_ch.clone(),
            block_number: Some(20_000_000),
            bytecode_ref: BytecodeRef::Xatu {
                network: "mainnet".into(),
                table: "canonical_execution_contracts".into(),
                partition: None,
                url: None,
            },
        })
        .unwrap(),
        serde_json::to_string(&IndexedContractRef {
            chain_id: 1,
            address: "0x2222222222222222222222222222222222222222".into(),
            codehash: target_ch,
            block_number: Some(20_000_001),
            bytecode_ref: BytecodeRef::Xatu {
                network: "mainnet".into(),
                table: "canonical_execution_contracts".into(),
                partition: None,
                url: None,
            },
        })
        .unwrap(),
        serde_json::to_string(&IndexedContractRef {
            chain_id: 1,
            address: "0x3333333333333333333333333333333333333333".into(),
            codehash: ch_sourcify.clone(),
            block_number: Some(20_000_002),
            bytecode_ref: BytecodeRef::Xatu {
                network: "mainnet".into(),
                table: "canonical_execution_contracts".into(),
                partition: None,
                url: None,
            },
        })
        .unwrap(),
    ]
    .join("\n");
    fs::write(
        &indexed_path,
        zstd::stream::encode_all(indexed_lines.as_bytes(), 3).unwrap(),
    )
    .unwrap();

    let sourcify_path = root.join("sourcify_refs.ndjson");
    fs::write(
        &sourcify_path,
        serde_json::to_string(&SourcifyRef {
            chain_id: 1,
            address: "0x3333333333333333333333333333333333333333".into(),
            codehash: ch_sourcify,
            match_type: "exact_match".into(),
            compiler: Some("solc".into()),
            compiler_version: Some("0.8.26".into()),
            metadata_cid: None,
        })
        .unwrap(),
    )
    .unwrap();

    let progress_json = root.join("index/progress.json");
    let manifest_json = root.join("index/manifest.json");
    let out = Command::new(cli_bin())
        .args([
            "progress",
            "rollup",
            "--indexed",
            indexed_path.to_str().unwrap(),
            "--sourcify",
            sourcify_path.to_str().unwrap(),
            "--submissions",
            records_path.to_str().unwrap(),
            "--out",
            progress_json.to_str().unwrap(),
            "--manifest-out",
            manifest_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("100.00% (2/2)"));
    assert!(stdout.contains("100.00% (3/3)"));

    let saved: ProgressReport =
        serde_json::from_str(&fs::read_to_string(&progress_json).unwrap()).unwrap();
    assert_eq!(saved.totals.unique_codehashes, 2);
    assert_eq!(saved.totals.total_addresses, 3);
    assert_eq!(saved.tiers.sourcify_ref.unique_codehashes, 1);
    assert_eq!(saved.tiers.bytecode_exact.unique_codehashes, 1);
    assert_eq!(saved.tiers.bytecode_exact.addresses, 2);

    let manifest: SegmentManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_json).unwrap()).unwrap();
    assert_eq!(manifest.segments.len(), 3);
    assert_ne!(
        manifest.segments[0].sha256,
        manifest.segments[0].content_sha256
    );

    // `progress show --file` and `progress show --db`
    let show_file = Command::new(cli_bin())
        .args([
            "progress",
            "show",
            "--file",
            progress_json.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_file.status.success());
    let reloaded: ProgressReport = serde_json::from_slice(&show_file.stdout).unwrap();
    assert_eq!(reloaded, saved);

    let show_db = Command::new(cli_bin())
        .args(["progress", "show", "--db", db_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(show_db.status.success());
    assert!(String::from_utf8_lossy(&show_db.stdout).contains("(0/1)"));

    let show_both = Command::new(cli_bin())
        .args(["progress", "show", "--db", db_path.to_str().unwrap()])
        .args(["--file", progress_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!show_both.status.success());
    assert!(String::from_utf8_lossy(&show_both.stderr).contains("at most one of --db"));

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn verify_submission_with_mock_solc_and_dataset_promote_end_to_end() {
    use evm_store::progress::SegmentManifestEntry;
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("mock_solc_promote");

    // Target contract with a 20-byte immutable address at offset 6..26 (> 80B total exec len)
    let mut target_exec = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x73];
    target_exec.extend_from_slice(&[0xaa; 20]);
    target_exec.extend_from_slice(&[0x50, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    target_exec.extend_from_slice(&[0x00; 64]);

    let mut compiled_exec = target_exec.clone();
    for b in &mut compiled_exec[6..26] {
        *b = 0x00; // unpopulated immutable placeholder emitted by solc
    }

    let compiled_hex = hex::encode(&compiled_exec);
    let target_hex = format!("0x{}", hex::encode(&target_exec));
    let target_ch = keccak256_hex(&target_exec);

    // Mock solc binary reading --standard-json from stdin and emitting deployedBytecode + immutableReferences
    let fake_solc = root.join("fake-solc");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, sys
assert "--standard-json" in sys.argv[1:]
req = json.load(sys.stdin)
sources = req.get("sources", {{}})
if any("SYNTAX_ERROR" in v.get("content", "") for v in sources.values()):
    print(json.dumps({{"errors": [{{"severity": "error", "formattedMessage": "ParserError: SYNTAX_ERROR"}}]}}))
    sys.exit(0)
print(json.dumps({{
    "contracts": {{
        "Vault.sol": {{
            "Vault": {{
                "metadata": json.dumps({{"compiler": {{"version": "0.8.26+commit.8a97fa7a"}}}}),
                "evm": {{
                    "deployedBytecode": {{
                        "object": "{compiled_hex}",
                        "immutableReferences": {{
                            "42": [{{"start": 6, "length": 20}}]
                        }}
                    }}
                }}
            }}
        }}
    }}
}}))
"#
    );
    fs::write(&fake_solc, script).unwrap();
    let mut perms = fs::metadata(&fake_solc).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_solc, perms).unwrap();

    // 1. Live --solc verification with empty compiled_runtime_hex and empty immutable_ranges
    let bundle = SubmissionBundle {
        schema_version: 1,
        codehash: target_ch.clone(),
        submitter: "alice".into(),
        license: "MIT OR Apache-2.0".into(),
        language: "solidity".into(),
        compiler: "solc".into(),
        compiler_version: "0.8.26".into(),
        evm_version: Some("cancun".into()),
        optimizer_runs: Some(200),
        via_ir: false,
        sources: BTreeMap::from([("Vault.sol".into(), "contract Vault {}".into())]),
        contract_name: Some("Vault".into()),
        compiler_settings: None,
        immutable_ranges: vec![],
        compiled_runtime_hex: String::new(),
        pass_name: Some("solc-recompile".into()),
        model: Some("model-z".into()),
    };
    let bundle_path = root.join("staging/bundles/vault.json");
    fs::create_dir_all(bundle_path.parent().unwrap()).unwrap();
    fs::write(&bundle_path, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            bundle_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
            "--solc",
            fake_solc.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: VerificationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(rep.accepted);
    assert_eq!(rep.tier, Some(VerificationTier::BytecodeExecMatch));
    assert_eq!(rep.masked_bytes, 20);
    assert_eq!(
        rep.recompiled_with.as_deref(),
        Some("0.8.26+commit.8a97fa7a")
    );
    assert_eq!(
        rep.immutable_values["immutable_42"],
        format!("0x{}", "aa".repeat(20))
    );

    // 2. Path traversal in source filename is rejected before invoking solc
    let mut bad_path_bundle = bundle.clone();
    bad_path_bundle.sources = BTreeMap::from([("../escape.sol".into(), "contract X {}".into())]);
    let bad_path_file = root.join("bad_path.json");
    fs::write(
        &bad_path_file,
        serde_json::to_vec_pretty(&bad_path_bundle).unwrap(),
    )
    .unwrap();
    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            bad_path_file.to_str().unwrap(),
            "--bytecode",
            &target_hex,
            "--solc",
            fake_solc.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 3. Compiler error is rejected cleanly
    let mut err_bundle = bundle;
    err_bundle.sources = BTreeMap::from([("Vault.sol".into(), "SYNTAX_ERROR".into())]);
    let err_file = root.join("staging/bundles/syntax_err.json");
    fs::write(&err_file, serde_json::to_vec_pretty(&err_bundle).unwrap()).unwrap();

    // 4. Populate local SQLite DB with target + a Sourcify contract, export segments via CLI,
    //    verify segments, and run `evm-atlas dataset promote --solc` end-to-end!
    let db_path = root.join("atlas.db");
    let sourcify_code = [0x60, 0x42, 0x00];
    {
        let mut store = AtlasStore::open(&db_path).unwrap();
        store
            .upsert_bytecode(
                &target_exec,
                Some("0x1111111111111111111111111111111111111111"),
                Some(21_000_000),
                "xatu",
                None,
            )
            .unwrap();
        store
            .upsert_bytecode(
                &target_exec,
                Some("0x1111111111111111111111111111111111111112"),
                Some(21_000_001),
                "xatu",
                None,
            )
            .unwrap();
        store
            .upsert_bytecode(
                &sourcify_code,
                Some("0x2222222222222222222222222222222222222222"),
                Some(21_000_002),
                "xatu",
                None,
            )
            .unwrap();
    }

    let staged_indexed = root.join("staging/indexed/xatu.ndjson.zst");
    let out = Command::new(cli_bin())
        .args([
            "dataset",
            "export-indexed",
            "--db",
            db_path.to_str().unwrap(),
            "--ref-kind",
            "xatu",
            "--out",
            staged_indexed.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let idx_entry: SegmentManifestEntry = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(idx_entry.row_count, 3);
    assert_eq!(idx_entry.unique_codehashes, 2);

    let out = Command::new(cli_bin())
        .args([
            "dataset",
            "verify-segment",
            "--kind",
            "indexed",
            staged_indexed.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let verified_entry: SegmentManifestEntry = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verified_entry.content_sha256, idx_entry.content_sha256);

    let staged_sourcify = root.join("staging/sourcify-refs/s.ndjson.zst");
    let out = Command::new(cli_bin())
        .args([
            "dataset",
            "export-sourcify-refs",
            "--db",
            db_path.to_str().unwrap(),
            "--out",
            staged_sourcify.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(cli_bin())
        .args([
            "dataset",
            "promote",
            "--staging",
            root.join("staging").to_str().unwrap(),
            "--segments",
            root.join("segments").to_str().unwrap(),
            "--index",
            root.join("index").to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--solc",
            fake_solc.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: PromotionSummary = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary.staged_bundles_checked, 2);
    assert_eq!(summary.bundles_accepted, 1);
    assert_eq!(summary.bundles_rejected, 1);
    assert_eq!(summary.progress.totals.unique_codehashes, 2);
    assert_eq!(summary.progress.totals.total_addresses, 3);
    assert_eq!(
        summary.progress.tiers.bytecode_exec_match.unique_codehashes,
        1
    );
    assert_eq!(summary.progress.tiers.bytecode_exec_match.addresses, 2);
    assert_eq!(summary.progress.tiers.unresolved.unique_codehashes, 1);
    assert_eq!(summary.progress.totals.address_coverage_pct, 66.6667);

    let _ = fs::remove_dir_all(&root);
}

/// Each of these entries kept the promoter busy forever.
#[cfg(unix)]
#[test]
fn staged_links_and_pipes_do_not_stop_a_promotion() {
    use std::os::unix::fs::symlink;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let root = temp_dir("staged_links");
    let staging = root.join("staging");
    fs::create_dir_all(staging.join("indexed")).unwrap();
    fs::create_dir_all(staging.join("bundles")).unwrap();
    let row = IndexedContractRef {
        chain_id: 1,
        address: format!("0x{}", "11".repeat(20)),
        codehash: format!("0x{}", "22".repeat(32)),
        block_number: Some(1),
        bytecode_ref: BytecodeRef::Rpc {
            block_number: Some(1),
            tx_hash: None,
        },
    };
    fs::write(
        staging.join("indexed/good.ndjson"),
        serde_json::to_string(&row).unwrap(),
    )
    .unwrap();
    symlink("/dev/zero", staging.join("indexed/zero.ndjson")).unwrap();
    symlink(".", staging.join("bundles/loop1")).unwrap();
    symlink(".", staging.join("bundles/loop2")).unwrap();
    fs::write(root.join("secret"), "\"do-not-quote-this\"").unwrap();
    symlink("../../secret", staging.join("bundles/secret.json")).unwrap();
    for pipe in ["indexed/pipe.ndjson", "bundles/pipe.json"] {
        let made = Command::new("mkfifo").arg(staging.join(pipe)).status();
        assert!(made.unwrap().success());
    }

    let mut child = Command::new(cli_bin())
        .args(["dataset", "promote", "--json", "--staging"])
        .arg(&staging)
        .arg("--segments")
        .arg(root.join("segments"))
        .arg("--index")
        .arg(root.join("index"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("the promotion does not end");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let summary: PromotionSummary = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary.segments_promoted, 1);
    assert_eq!(summary.progress.totals.unique_codehashes, 1);
    let mut rejected: Vec<(&str, &str)> = summary
        .rejected_details
        .iter()
        .map(|r| (r.path.rsplit('/').next().unwrap(), r.reason.as_str()))
        .collect();
    rejected.sort_unstable();
    let link = "symbolic links cannot be staged";
    assert_eq!(
        rejected,
        [
            ("loop1", format!("read error: {link}").as_str()),
            ("loop2", format!("read error: {link}").as_str()),
            ("pipe.json", "read error: not a regular file"),
            ("pipe.ndjson", "invalid staged segment: not a regular file"),
            ("secret.json", format!("read error: {link}").as_str()),
            (
                "zero.ndjson",
                format!("invalid staged segment: {link}").as_str()
            ),
        ]
    );

    let _ = fs::remove_dir_all(&root);
}

/// Nobody can tell whether the contributor or the promoter's own machine is the reason, and what
/// was not read can be good.
#[cfg(unix)]
#[test]
fn staged_files_that_cannot_be_read_stay_staged() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("unreadable");
    let staging = root.join("staging");
    let row = |i: u8| {
        serde_json::json!({
            "chain_id": 1, "address": hex::encode([i; 20]), "codehash": hex::encode([i; 32]),
            "block_number": 1, "bytecode_ref": {"kind": "rpc", "block_number": 1, "tx_hash": null},
        })
        .to_string()
    };
    let unreadable = ["alice", "bob/indexed", "bundles/b.json", "indexed/b.ndjson"];
    // At the top of a volume, and only root can read it.
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir(staging.join("lost+found")).unwrap();
    let set_lost_and_found = |mode: u32| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(staging.join("lost+found"), mode).unwrap();
    };
    set_lost_and_found(0o000);
    for (path, content) in [
        ("alice/indexed/a.ndjson", row(1)),
        ("bob/indexed/a.ndjson", row(2)),
        ("bundles/b.json", "{}".to_string()),
        ("indexed/a.ndjson", row(3)),
        ("indexed/b.ndjson", row(4)),
    ] {
        let path = staging.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    let set_mode = |files: u32, directories: u32| {
        for path in unreadable.map(|path| staging.join(path)) {
            let mode = if path.is_dir() { directories } else { files };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    let promote = |more: &[&str]| {
        Command::new(cli_bin())
            .args(["dataset", "promote", "--staging"])
            .arg(&staging)
            .arg("--segments")
            .arg(root.join("segments"))
            .arg("--index")
            .arg(root.join("index"))
            .args(more)
            .output()
            .unwrap()
    };
    let summary = |out: &std::process::Output| -> PromotionSummary {
        serde_json::from_slice(&out.stdout).unwrap()
    };
    set_mode(0o000, 0o000);
    // Permissions do not stop root.
    if fs::read(staging.join("indexed/b.ndjson")).is_err() {
        let out = promote(&["--json"]);
        assert_eq!(out.status.code(), Some(1));
        let first = summary(&out);
        assert_eq!(first.rejected_details, []);
        let mut not_checked = Vec::new();
        for file in &first.not_checked_details {
            let path = std::path::Path::new(&file.path)
                .strip_prefix(&staging)
                .unwrap();
            not_checked.push(path.to_str().unwrap());
            assert!(file.reason.contains("os error 13"), "{file:?}");
        }
        not_checked.sort_unstable();
        assert_eq!(not_checked, unreadable);
        assert_eq!((first.segments_promoted, first.segments_rejected), (1, 0));
        assert_eq!(
            (first.segments_not_checked, first.bundles_not_checked),
            (2, 1)
        );
        let message = String::from_utf8(out.stderr).unwrap();
        assert!(
            message.contains("4 staged files or directories"),
            "{message}"
        );
        let text = String::from_utf8(promote(&[]).stdout).unwrap();
        assert!(
            text.contains("segments: promoted=1 rejected=0 not_checked=2"),
            "{text}"
        );
    }

    set_mode(0o644, 0o755);
    let out = promote(&["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let second = summary(&out);
    assert_eq!(second.segments_promoted, 4);
    assert_eq!(second.progress.totals.total_addresses, 4);
    // Only what a file says can refuse it.
    let [rejected] = &second.rejected_details[..] else {
        panic!("{second:?}");
    };
    assert!(rejected.reason.contains("invalid SubmissionBundle JSON"));
    set_lost_and_found(0o755);
    let _ = fs::remove_dir_all(&root);
}

/// Directories can be nested as deep as a path may be long, about 2,000 levels.
#[cfg(unix)]
#[test]
fn deep_staging_directories_do_not_need_an_open_file_each() {
    let root = temp_dir("deep");
    let mut dir = root.join("staging/indexed");
    dir.extend(["d"; 200]);
    fs::create_dir_all(&dir).unwrap();
    let row = serde_json::json!({
        "chain_id": 1, "address": "11".repeat(20), "codehash": "22".repeat(32), "block_number": 1,
        "bytecode_ref": {"kind": "rpc", "block_number": 1, "tx_hash": null},
    });
    fs::write(dir.join("a.ndjson"), row.to_string()).unwrap();
    let out = Command::new("sh")
        .args(["-c", r#"ulimit -n 64 && exec "$@""#, "sh", cli_bin()])
        .args(["dataset", "promote", "--json", "--staging"])
        .arg(root.join("staging"))
        .arg("--segments")
        .arg(root.join("segments"))
        .arg("--index")
        .arg(root.join("index"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let summary: PromotionSummary = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary.segments_promoted, 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn promote_confirms_references_only_with_a_database() {
    let root = temp_dir("confirm_refs");
    let db = root.join("atlas.db");
    let code = [0x60, 0x01, 0x00];
    AtlasStore::open(&db)
        .unwrap()
        .upsert_bytecode(&code, Some(&"11".repeat(20)), Some(7), "rpc", None)
        .unwrap();
    // Well-formed, but this contract is not verified.
    let claim = serde_json::json!({
        "address": "11".repeat(20), "codehash": keccak256_hex(&code), "match_type": "exact_match",
    });
    fs::create_dir_all(root.join("staging/sourcify-refs")).unwrap();
    fs::write(
        root.join("staging/sourcify-refs/claim.ndjson"),
        claim.to_string(),
    )
    .unwrap();
    let promote = |out: &str, more: &[&str]| {
        Command::new(cli_bin())
            .args(["dataset", "promote", "--json", "--staging"])
            .arg(root.join("staging"))
            .arg("--segments")
            .arg(root.join(out).join("segments"))
            .arg("--index")
            .arg(root.join(out).join("index"))
            .args(more)
            .output()
            .unwrap()
    };
    let without_db = promote("a", &["--confirm-refs"]);
    assert!(!without_db.status.success());
    assert!(String::from_utf8_lossy(&without_db.stderr).contains("--db"));
    assert!(!root.join("a").exists());

    let db = db.to_str().unwrap();
    for (out, flags, covered) in [
        ("b", &["--db", db][..], 1),
        ("c", &["--db", db, "--confirm-refs"][..], 0),
    ] {
        let run = promote(out, flags);
        assert!(run.status.success());
        let summary: PromotionSummary = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(summary.segments_promoted, covered);
        assert_eq!(summary.segments_rejected, 1 - covered);
        assert_eq!(summary.progress.totals.covered_unique_codehashes, covered);
    }
    let _ = fs::remove_dir_all(&root);
}

/// Serve one request: an HTTP header, then `body` again and again until the client hangs up or has
/// `limit` bytes. Returns the URL and how many bytes were sent.
fn serve_once(
    status: &'static str,
    body: Vec<u8>,
    limit: usize,
) -> (String, std::thread::JoinHandle<usize>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/progress.json", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = BufReader::new(stream.try_clone().unwrap()).lines();
        while !request.next().unwrap().unwrap().is_empty() {}
        stream
            .write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").as_bytes())
            .unwrap();
        let mut sent = 0;
        while sent < limit && stream.write_all(&body).is_ok() {
            sent += body.len();
        }
        sent
    });
    (url, server)
}

#[test]
fn progress_unresolved_lists_what_to_work_on_first() {
    let root = temp_dir("unresolved");
    let contract = make_single_selector_contract([0x12, 0x34, 0x56, 0x78], 3, Some(1));
    let other = make_single_selector_contract([0x12, 0x34, 0x56, 0x78], 9, None);
    let verified = make_single_selector_contract([0xaa; 4], 0, None);
    let decompiled = make_single_selector_contract([0xbb; 4], 0, None);
    // Of the contract at 0x1111.., which is `contract`, and of one that is not in the index.
    let [clone, stranger] = ["11", "ee"].map(|byte| {
        let target = byte.repeat(20);
        let code = format!("363d3d373d3d3d363d73{target}5af43d82803e903d91602b57fd5bf3");
        evm_re::decode_hex_bytecode(&code).unwrap()
    });
    let db = root.join("atlas.db");
    let mut store = AtlasStore::open(&db).unwrap();
    for code in [&contract, &other, &verified, &clone, &stranger] {
        store
            .upsert_bytecode(code, None, None, "rpc", None)
            .unwrap();
    }
    drop(store);

    let address = |digit: u64| format!("0x{}", digit.to_string().repeat(40));
    let row = |digit: u64, code: &[u8], more: &str| {
        let (address, codehash) = (address(digit), keccak256_hex(code));
        format!("{{\"address\":\"{address}\",\"codehash\":\"{codehash}\",{more}}}\n")
    };
    let indexed = root.join("indexed.ndjson");
    let codes = [
        &contract,
        &other,
        &other,
        &verified,
        &clone,
        &clone,
        &clone,
        &decompiled,
        &stranger,
    ];
    let rows = (1..).zip(codes).map(|(digit, code)| {
        let more = format!("\"block_number\":{digit}00,\"bytecode_ref\":{{\"kind\":\"rpc\"}}");
        row(digit, code, &more)
    });
    fs::write(&indexed, rows.collect::<String>()).unwrap();
    let sourcify = root.join("sourcify.ndjson");
    fs::write(&sourcify, row(4, &verified, "\"match_type\":\"match\"")).unwrap();
    let submissions = root.join("submissions.ndjson");
    let record = format!(
        r#"{{"codehash":"{}","tier":"candidate_compiled","submitter":"a","license":"MIT"}}"#,
        keccak256_hex(&decompiled)
    );
    fs::write(&submissions, record).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(cli_bin())
            .args(["progress", "unresolved", "--indexed"])
            .arg(&indexed)
            .arg("--sourcify")
            .arg(&sourcify)
            .arg("--submissions")
            .arg(&submissions)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let json = |args: &[&str]| -> serde_json::Value {
        serde_json::from_str(&run(&[args, &["--json"]].concat())).unwrap()
    };

    // The clones come first until the catalog says what they are.
    let expected = serde_json::json!({
        "codehash": keccak256_hex(&clone), "addresses": 3, "clones": 0,
        "address": address(5), "block_number": 500,
    });
    let list = json(&["--limit", "1"]);
    assert_eq!(list["contracts"], serde_json::json!([expected]));
    assert_eq!(list["unresolved"]["unique_codehashes"], 4);
    assert_eq!(list.get("clones"), None);
    let other_chain = json(&["--chain-id", "10"]);
    assert_eq!(other_chain["chain_id"], 10);
    assert_eq!(other_chain["contracts"], serde_json::json!([]));

    let db = db.to_str().unwrap();
    let list = json(&["--db", db]);
    let expected = serde_json::json!({
        "chain_id": 1,
        "unresolved": {"unique_codehashes": 2, "addresses": 3},
        "programs": 2,
        "clones": {
            "unique_codehashes": 2, "addresses": 4, "of_unindexed": 1,
            "unindexed": [{"address": format!("0x{}", "ee".repeat(20)), "clones": 1}],
        },
        "contracts": [
            {
                "codehash": keccak256_hex(&contract), "contracts": 1, "addresses": 1, "clones": 3,
                "address": address(1), "block_number": 100,
                "bytes": contract.len(), "functions": 1,
            },
            {
                "codehash": keccak256_hex(&other), "contracts": 1, "addresses": 2, "clones": 0,
                "address": address(2), "block_number": 200,
                "bytes": other.len(), "functions": 1,
            },
        ],
    });
    assert_eq!(list, expected);

    let table = run(&["--db", db]);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 11, "{table}");
    assert!(lines[1].contains("2 clones that the catalog knows, at 4 addresses"));
    assert!(lines[2].contains("The contracts are 2 programs"));
    assert_eq!(lines[10].trim(), format!("1  0x{}", "ee".repeat(20)));
    for (line, code, digit, counts) in [(5, &contract, 1, "1 1 3"), (6, &other, 2, "1 2 0")] {
        let shown: Vec<&str> = lines[line].split_whitespace().collect();
        let (bytes, codehash, address) = (code.len(), keccak256_hex(code), address(digit));
        assert_eq!(
            shown.join(" "),
            format!("{counts} {bytes} 1 {codehash} {address} {digit}00")
        );
    }
    let table = run(&["--limit", "1"]);
    assert!(table.contains("Clones are among them"), "{table}");
    // Without a catalog, nobody knows how many contracts are the same program.
    let last: Vec<&str> = table.lines().last().unwrap().split_whitespace().collect();
    assert_eq!(last[..3], ["-", "3", "0"], "{table}");
    let _ = fs::remove_dir_all(&root);
}

/// A factory gives each of its contracts other immutables, so each has another hash. The same source proves them.
#[test]
fn progress_unresolved_lists_the_contracts_of_a_factory_once() {
    let root = temp_dir("unresolved-programs");
    let pool = |immutable: u8| {
        let mut code = make_single_selector_contract([0xcc; 4], 1, None);
        code.extend([&[0x7f][..], &[immutable; 32], &[0x50, 0x00]].concat());
        code
    };
    let alone = make_single_selector_contract([0xdd; 4], 0, None);
    let (db, indexed) = (root.join("atlas.db"), root.join("indexed.ndjson"));
    let mut store = AtlasStore::open(&db).unwrap();
    // The catalog has contracts that are not in the index, and pools among them count for nothing.
    for code in [make_single_selector_contract([0xee; 4], 0, None), pool(9)] {
        store
            .upsert_bytecode(&code, None, None, "rpc", None)
            .unwrap();
    }
    let mut rows = String::new();
    // Each pool has one address, and the contract that is alone has three.
    let codes = [
        &alone,
        &alone,
        &alone,
        &pool(1),
        &pool(2),
        &pool(3),
        &pool(4),
        &pool(5),
    ]
    .map(Clone::clone);
    for (digit, code) in (1..).zip(&codes) {
        let (address, codehash) = (digit.to_string().repeat(40), keccak256_hex(code));
        rows += &format!(
            "{{\"address\":\"0x{address}\",\"codehash\":\"{codehash}\",\"block_number\":{digit},\"bytecode_ref\":{{\"kind\":\"rpc\"}}}}\n"
        );
        store
            .upsert_bytecode(code, None, None, "rpc", None)
            .unwrap();
    }
    drop(store);
    fs::write(&indexed, rows).unwrap();
    // Somebody verified the last one.
    let submissions = root.join("submissions.ndjson");
    let verified = keccak256_hex(&codes[7]);
    let record = |tier: &str| {
        let record = format!(
            r#"{{"codehash":"{verified}","tier":"{tier}","submitter":"a","license":"MIT"}}"#
        );
        fs::write(&submissions, record).unwrap();
    };
    let run = |args: &[&str]| {
        let out = Command::new(cli_bin())
            .args(["progress", "unresolved", "--indexed"])
            .arg(&indexed)
            .arg("--submissions")
            .arg(&submissions)
            .args(["--db", db.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };

    record("bytecode_exec_match");
    let list: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert_eq!(list["unresolved"]["unique_codehashes"], 5);
    assert_eq!(list["programs"], 2);
    // All four pools without a source are at one address each, so the first codehash stands for them.
    let first = codes[3..7].iter().map(|code| keccak256_hex(code)).min();
    let first = first.unwrap();
    let digit = 1 + (3..7).find(|&i| keccak256_hex(&codes[i]) == first).unwrap();
    let expected = serde_json::json!([
        {
            "codehash": first, "contracts": 4, "source_of": verified, "addresses": 4, "clones": 0,
            "address": format!("0x{}", digit.to_string().repeat(40)), "block_number": digit,
            "bytes": codes[3].len(), "functions": 1,
        },
        {
            "codehash": keccak256_hex(&alone), "contracts": 1, "addresses": 3, "clones": 0,
            "address": format!("0x{}", "1".repeat(40)), "block_number": 1,
            "bytes": alone.len(), "functions": 1,
        },
    ]);
    assert_eq!(list["contracts"], expected);
    let table = run(&[]);
    let source = format!("most likely proven by the source of {verified}");
    let lines: Vec<&str> = table.lines().map(str::trim).collect();
    assert!(
        lines[5].starts_with("4          4          0") && lines[6] == source,
        "{table}"
    );

    // A candidate says nothing about the source of the others.
    record("candidate_compiled");
    let list: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert_eq!(list["contracts"][0]["contracts"], 4);
    assert_eq!(list["contracts"][0].get("source_of"), None);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn progress_show_reads_a_report_from_a_url_but_not_an_endless_one() {
    let root = temp_dir("show_url");
    let indexed = root.join("indexed.ndjson");
    let row = |n: u64| {
        format!(
            "{{\"chain_id\":1,\"address\":\"0x{n:040x}\",\"codehash\":\"0x{n:064x}\",\
             \"block_number\":{},\"bytecode_ref\":{{\"kind\":\"rpc\"}}}}\n",
            n * 2
        )
    };
    // Every second block: 2,999 gaps, more than a report lists.
    fs::write(&indexed, (1..=3_000).map(row).collect::<String>()).unwrap();
    let report = root.join("progress.json");
    let rollup = Command::new(cli_bin())
        .args(["progress", "rollup", "--indexed"])
        .arg(&indexed)
        .arg("--out")
        .arg(&report)
        .output()
        .unwrap();
    assert!(rollup.status.success(), "{rollup:?}");
    let body = fs::read(&report).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["indexed_blocks"]["omitted_gaps"], 1_999);
    assert_eq!(parsed["indexed_blocks"]["omitted_gap_blocks"], 1_999);

    let show = |url: &str| {
        Command::new(cli_bin())
            .args(["progress", "show", "--url", url])
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap()
    };
    let len = body.len();
    let (url, server) = serve_once("200 OK", body, len);
    let shown = show(&url);
    assert!(shown.status.success(), "{shown:?}");
    assert_eq!(shown.stdout, rollup.stdout);
    let text = String::from_utf8(shown.stdout).unwrap();
    assert!(text.contains("(3000 range(s), 2999 gap(s))"), "{text}");
    server.join().unwrap();

    // Spaces are valid at the start of a JSON text, so only the size can stop this one.
    let limit = 256 << 20;
    let (url, server) = serve_once("200 OK", vec![b' '; 1 << 20], limit);
    let refused = show(&url);
    assert!(!refused.status.success());
    let message = String::from_utf8(refused.stderr).unwrap();
    assert!(message.contains("larger than 16777216 bytes"), "{message}");
    assert!(server.join().unwrap() < limit);

    // A URL that signs a private object works until it expires, so no message may repeat it.
    let (text, text_server) = serve_once("200 OK", b"no report".to_vec(), 1);
    let (expired, expired_server) = serve_once("403 Forbidden", b"expired".to_vec(), 1);
    let closed = "http://127.0.0.1:1/progress.json".to_string();
    for (url, cause) in [
        (text, "invalid ProgressReport"),
        (expired, "403 Forbidden"),
        (closed, "failed to fetch"),
    ] {
        let failed = show(&format!("{url}?signature=SECRET"));
        assert!(!failed.status.success());
        let message = String::from_utf8(failed.stderr).unwrap();
        assert!(message.contains(cause), "{message}");
        assert!(message.contains(&url), "{message}");
        assert!(!message.contains("SECRET"), "{message}");
    }
    text_server.join().unwrap();
    expired_server.join().unwrap();
    let _ = fs::remove_dir_all(&root);
}

/// An exit code of 0 would tell whoever cleans up `staging/` that every bundle was judged.
#[cfg(unix)]
#[test]
fn promote_fails_after_its_work_if_the_machine_could_not_check_a_bundle() {
    let root = temp_dir("not_checked");
    let bundles = root.join("staging/bundles");
    fs::create_dir_all(&bundles).unwrap();
    let db = root.join("atlas.db");
    let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let mut store = AtlasStore::open(&db).unwrap();
    let codehash = store
        .upsert_bytecode(&code, None, None, "rpc", None)
        .unwrap()
        .codehash;
    drop(store);
    let bundle = serde_json::json!({
        "schema_version": 1, "codehash": codehash, "submitter": "someone", "license": "MIT",
        "language": "solidity", "compiler": "solc", "compiler_version": "0.8.26",
        "sources": {"A.sol": "contract A {}"},
    });
    fs::write(bundles.join("a.json"), bundle.to_string()).unwrap();

    let promote = |more: &[&str]| {
        Command::new(cli_bin())
            .args(["dataset", "promote", "--solc", "true"])
            .args(more)
            .arg("--staging")
            .arg(root.join("staging"))
            .arg("--segments")
            .arg(root.join("segments"))
            .arg("--index")
            .arg(root.join("index"))
            .arg("--db")
            .arg(&db)
            .env("TMPDIR", root.join("missing"))
            .output()
            .unwrap()
    };
    let out = promote(&["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["bundles_not_checked"], 1);
    assert_eq!(summary["bundles_rejected"], 0);
    assert!(root.join("index/progress.json").is_file());
    let message = String::from_utf8(out.stderr).unwrap();
    for part in [
        "1 staged files or directories were neither accepted nor rejected",
        "a.json",
        "os error 2",
    ] {
        assert!(message.contains(part), "{message}");
    }
    let out = promote(&[]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("rejected=0 not_checked=1"), "{text}");
    let _ = fs::remove_dir_all(&root);
}

/// Staging expires after a promotion. Whoever only has `segments/` must be able to check a claim.
#[cfg(unix)]
#[test]
fn a_promoted_bundle_can_be_verified_again_without_staging() {
    let root = temp_dir("kept_bundle");
    let bundles = root.join("staging/alice/bundles");
    fs::create_dir_all(&bundles).unwrap();
    let solc = root.join("solc");
    let output = r#"{"contracts": {"A.sol": {"A": {"metadata": "{\"compiler\":{\"version\":\"0.8.26+commit.8a97fa7a\"}}", "evm": {"deployedBytecode": {"object": "608060405200"}}}}}}"#;
    let script = format!("#!/bin/sh\n[ \"$1\" = --version ] || cat > /dev/null\necho '{output}'\n");
    fs::write(&solc, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&solc, fs::Permissions::from_mode(0o755)).unwrap();

    let db = root.join("atlas.db");
    let mut store = AtlasStore::open(&db).unwrap();
    let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let stored = store.upsert_bytecode(&code, None, None, "rpc", None);
    let codehash = stored.unwrap().codehash;
    drop(store);
    let bundle = |source: &str| {
        serde_json::json!({
            "schema_version": 1, "codehash": codehash, "submitter": "alice", "license": "MIT",
            "language": "solidity", "compiler": "solc", "compiler_version": "0.8.26",
            "sources": {"A.sol": source},
        })
        .to_string()
    };
    let source = "// SPDX-License-Identifier: MIT\ncontract A { /* the work of a contributor */ }";
    fs::write(bundles.join("a.json"), bundle(source)).unwrap();
    let foreign = "// SPDX-License-Identifier: BUSL-1.1\ncontract A {}";
    fs::write(bundles.join("0-foreign.json"), bundle(foreign)).unwrap();

    let out = Command::new(cli_bin())
        .args(["dataset", "promote", "--staging"])
        .arg(root.join("staging"))
        .arg("--segments")
        .arg(root.join("segments"))
        .arg("--index")
        .arg(root.join("index"))
        .arg("--db")
        .arg(&db)
        .arg("--solc")
        .arg(&solc)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("accepted=1 skipped_duplicate=0 rejected=1"));
    fs::remove_dir_all(root.join("staging")).unwrap();

    let kept: Vec<_> = fs::read_dir(root.join("segments/bundles"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(kept.len(), 1);
    let read = |json: &str| serde_json::from_str::<SubmissionBundle>(json).unwrap();
    let kept_json = fs::read_to_string(&kept[0]).unwrap();
    assert_eq!(read(&kept_json), read(&bundle(source)));
    // The digest is that of the published file, so everybody can check it.
    let name = format!(
        "{}.json",
        evm_store::verify::sha256_hex(kept_json.as_bytes())
    );
    assert_eq!(kept[0].file_name().unwrap().to_str(), Some(&name[..]));
    let out = Command::new(cli_bin())
        .args(["verify-submission", "--json", "--submission"])
        .arg(&kept[0])
        .arg("--db")
        .arg(&db)
        .arg("--solc")
        .arg(&solc)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["tier"], "bytecode_exact", "{report}");

    // If the bundle gets lost, nobody can do that any more, and the next promotion says so.
    let line = format!("without a published bundle: 1 contracts, the first is {codehash}");
    let promote = || {
        let out = Command::new(cli_bin())
            .current_dir(&root)
            .args(["dataset", "promote", "--staging", "staging"])
            .args(["--segments", "segments", "--index", "index"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(!promote().contains("published bundle"));
    fs::remove_file(&kept[0]).unwrap();
    let text = promote();
    assert!(text.contains(&line), "{text}");
    let _ = fs::remove_dir_all(&root);
}
