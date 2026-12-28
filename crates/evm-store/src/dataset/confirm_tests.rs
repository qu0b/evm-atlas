use super::super::{
    ExportIndexedOptions, PromoteOptions, PromotionSummary, export_indexed_segment,
    export_sourcify_refs_segment, promote_staging,
};
use crate::AtlasStore;
use crate::segment::collect_segment_files;
use crate::verify::{Compilers, keccak256_hex};
use anyhow::Result;
use serde_json::{Value, json};
use std::fs;
use std::num::NonZeroUsize;
use std::path::PathBuf;

const VERIFIED: [u8; 3] = [0x60, 0x01, 0x00];
const UNVERIFIED: [u8; 3] = [0x60, 0x02, 0x00];
/// Compiled for a test catalog, so it has ground truth that is not from Sourcify.
const GENERATED: [u8; 3] = [0x60, 0x03, 0x00];

fn address(n: u8) -> String {
    format!("0x{}", hex::encode([n; 20]))
}

fn indexed(n: u8, code: &[u8], block: Option<u64>) -> Value {
    json!({
        "address": address(n), "codehash": keccak256_hex(code), "block_number": block,
        "bytecode_ref": {"kind": "rpc"},
    })
}

fn sourcify(address: &str, code: &[u8]) -> Value {
    json!({"address": address, "codehash": keccak256_hex(code), "match_type": "match"})
}

/// Address 1 has verified code since block 100, 2 unverified code since an unknown block, 3 the
/// generated contract, and 4 the verified code on chain 5.
struct Setup(PathBuf);

impl Setup {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "evm_atlas_confirm_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut store = AtlasStore::open(&root.join("atlas.db")).unwrap();
        for (n, code, block) in [
            (1, VERIFIED, Some(100)),
            (2, UNVERIFIED, None),
            (3, GENERATED, Some(100)),
            (4, VERIFIED, Some(100)),
        ] {
            store
                .upsert_bytecode(&code, Some(&address(n)), block, "rpc", None)
                .unwrap();
        }
        for (code, provider) in [(VERIFIED, "sourcify_v2"), (GENERATED, "generated")] {
            store
                .conn
                .execute(
                    "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json) \
                     VALUES (?1, ?2, '[]')",
                    [keccak256_hex(&code).as_str(), provider],
                )
                .unwrap();
        }
        store
            .conn
            .execute(
                "UPDATE addresses SET chain_id = 5 WHERE address = ?1",
                [address(4)],
            )
            .unwrap();
        Self(root)
    }

    fn stage(&self, kind: &str, name: &str, rows: &[Value]) {
        let dir = self.0.join("staging").join(kind);
        fs::create_dir_all(&dir).unwrap();
        let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
        fs::write(dir.join(format!("{name}.ndjson")), text).unwrap();
    }

    fn promote(&self, out: &str, confirm_refs: bool, with_db: bool) -> Result<PromotionSummary> {
        promote_staging(&PromoteOptions {
            staging_dir: self.0.join("staging"),
            segments_dir: self.0.join(out).join("segments"),
            index_dir: self.0.join(out).join("index"),
            db_path: with_db.then(|| self.0.join("atlas.db")),
            compilers: Compilers::default(),
            jobs: NonZeroUsize::MIN,
            confirm_refs,
            withdrawn: Vec::new(),
            chain_id: 1,
        })
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn only_references_that_the_catalog_confirms_are_promoted() {
    let setup = Setup::new("rows");
    let no_address = format!("0x{}", "00".repeat(20));
    let mut other_chain = indexed(1, &VERIFIED, Some(100));
    other_chain["chain_id"] = 5.into();
    let mut on_chain_5 = indexed(4, &VERIFIED, Some(100));
    on_chain_5["chain_id"] = 5.into();
    let mut upper_case = indexed(1, &VERIFIED, Some(100));
    upper_case["codehash"] = keccak256_hex(&VERIFIED)[2..].to_uppercase().into();

    let true_rows = [
        ("indexed", "same", indexed(1, &VERIFIED, Some(100))),
        ("indexed", "earlier", indexed(1, &VERIFIED, Some(99))),
        ("indexed", "no-block", indexed(1, &VERIFIED, None)),
        ("indexed", "both-no-block", indexed(2, &UNVERIFIED, None)),
        ("indexed", "chain-5", on_chain_5),
        ("indexed", "upper-case", upper_case),
        ("sourcify-refs", "known", sourcify(&address(1), &VERIFIED)),
        (
            "sourcify-refs",
            "no-address",
            sourcify(&no_address, &VERIFIED),
        ),
    ];
    let later = "at a block as late";
    let false_rows = [
        ("indexed", "later", indexed(1, &VERIFIED, Some(101)), later),
        (
            "indexed",
            "last",
            indexed(1, &VERIFIED, Some(u64::MAX)),
            later,
        ),
        (
            "indexed",
            "block-unknown",
            indexed(2, &UNVERIFIED, Some(1)),
            later,
        ),
        (
            "indexed",
            "other-code",
            indexed(1, &UNVERIFIED, Some(100)),
            "other code",
        ),
        (
            "indexed",
            "new-address",
            indexed(9, &VERIFIED, Some(100)),
            "does not know",
        ),
        ("indexed", "wrong-chain", other_chain, "does not know"),
        (
            "indexed",
            "chain-left-out",
            indexed(4, &VERIFIED, Some(100)),
            "does not know",
        ),
        (
            "sourcify-refs",
            "unverified",
            sourcify(&address(2), &UNVERIFIED),
            "no Sourcify match",
        ),
        (
            "sourcify-refs",
            "hidden",
            sourcify(&no_address, &UNVERIFIED),
            "no Sourcify match",
        ),
        (
            "sourcify-refs",
            "generated",
            sourcify(&address(3), &GENERATED),
            "no Sourcify match",
        ),
        (
            "sourcify-refs",
            "unknown-code",
            sourcify(&no_address, &[0xfe]),
            "no Sourcify match",
        ),
        (
            "sourcify-refs",
            "elsewhere",
            sourcify(&address(2), &VERIFIED),
            "other code",
        ),
    ];
    for (kind, name, row) in &true_rows {
        setup.stage(kind, &format!("true-{name}"), std::slice::from_ref(row));
    }
    for (kind, name, row, _) in &false_rows {
        // A true row in front does not help.
        let first = true_rows.iter().find(|(k, ..)| k == kind).unwrap();
        let rows = [first.2.clone(), row.clone()];
        setup.stage(kind, &format!("false-{name}"), &rows);
    }

    let summary = setup.promote("checked", true, true).unwrap();
    assert_eq!(summary.segments_promoted, true_rows.len() as u64);
    assert_eq!(summary.segments_rejected, false_rows.len() as u64);
    for (_, name, _, reason) in &false_rows {
        let file = format!("false-{name}.ndjson");
        let rejected = summary
            .rejected_details
            .iter()
            .find(|rejected| rejected.path.ends_with(&file))
            .unwrap_or_else(|| panic!("{name} was promoted"));
        assert!(rejected.reason.contains(reason), "{rejected:?}");
        assert!(rejected.reason.contains(":2"), "{rejected:?}");
    }
    // Refused segments leave nothing behind, so the next rollup cannot find them either.
    let segments = collect_segment_files(&[setup.0.join("checked/segments")]).unwrap();
    assert_eq!(segments.len(), true_rows.len());
    assert_eq!(summary.progress.indexed_blocks.max_block, Some(100));
    assert_eq!(summary.progress.totals.covered_unique_codehashes, 1);
    assert_eq!(summary.progress.tiers.unresolved.unique_codehashes, 1);

    // The check is optional: these rows have a valid form.
    let believed = setup.promote("believed", false, true).unwrap();
    assert_eq!(believed.segments_rejected, 0);
    assert_eq!(believed.progress.indexed_blocks.max_block, Some(u64::MAX));
}

#[test]
fn everything_exported_from_the_catalog_is_confirmed_by_it() {
    let setup = Setup::new("export");
    let store = AtlasStore::open(&setup.0.join("atlas.db")).unwrap();
    for chain_id in [1, 5] {
        let opts = ExportIndexedOptions {
            chain_id,
            ..Default::default()
        };
        let file = |kind: &str| {
            setup
                .0
                .join(format!("staging/{kind}/{chain_id}.ndjson.zst"))
        };
        export_indexed_segment(&store, &file("indexed"), &opts).unwrap();
        export_sourcify_refs_segment(&store, &file("sourcify-refs"), chain_id).unwrap();
    }
    let checked = setup.promote("checked", true, true).unwrap();
    assert_eq!(
        (checked.segments_promoted, checked.segments_rejected),
        (4, 0)
    );
    let believed = setup.promote("believed", false, true).unwrap();
    assert_eq!(checked.progress, believed.progress);
}

#[test]
fn references_cannot_be_confirmed_without_a_catalog() {
    let setup = Setup::new("no_db");
    let err = setup.promote("out", true, false).unwrap_err();
    assert!(err.to_string().contains("--db"), "{err}");
    assert!(!setup.0.join("out").exists());
}

#[test]
fn a_damaged_catalog_is_not_the_fault_of_a_reference() {
    let setup = Setup::new("damaged");
    setup.stage("indexed", "true", &[indexed(1, &VERIFIED, Some(100))]);
    let set_block = |block: &str| {
        let sql = "UPDATE addresses SET block_number = ?1 WHERE address = ?2";
        let store = AtlasStore::open(&setup.0.join("atlas.db")).unwrap();
        store.conn.execute(sql, [block, &address(1)]).unwrap();
    };
    set_block("no number");
    let err = format!("{:#}", setup.promote("out", true, true).unwrap_err());
    assert!(err.contains("could not check"), "{err}");
    assert!(err.contains("true.ndjson"), "{err}");
    let segments = || collect_segment_files(&[setup.0.join("out/segments")]).unwrap();
    assert_eq!(segments(), [] as [PathBuf; 0]);

    // Nothing is lost: the same file is promoted once the catalog is repaired.
    set_block("100");
    let summary = setup.promote("out", true, true).unwrap();
    assert_eq!(
        (summary.segments_promoted, summary.segments_rejected),
        (1, 0)
    );
}
