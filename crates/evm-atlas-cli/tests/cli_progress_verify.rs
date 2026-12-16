use evm_store::AtlasStore;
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

    let records_path = root.join("promoted.ndjson");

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
    let out = Command::new(cli_bin())
        .args([
            "verify-submission",
            "--submission",
            sub_wrong_path.to_str().unwrap(),
            "--bytecode",
            &target_hex,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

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

    let _ = fs::remove_dir_all(&root);
}
