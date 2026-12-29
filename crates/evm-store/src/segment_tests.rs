use super::*;
use crate::progress::{BytecodeRef, rollup_segments};
use crate::sha256::{sha256_bytes, sha256_hex};
use serde_json::{Value, json};
use std::collections::BTreeSet;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "evm_atlas_segment_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn row(i: u32) -> IndexedContractRef {
    let hash = |label: &str| hex::encode(sha256_bytes(format!("{label}{i}").as_bytes()));
    IndexedContractRef {
        chain_id: 1,
        address: format!("0x{}", &hash("address")[..40]),
        codehash: format!("0x{}", hash("code")),
        block_number: Some(1000 + u64::from(i)),
        bytecode_ref: BytecodeRef::Xatu {
            network: "mainnet".into(),
            table: "canonical_execution_contracts".into(),
            partition: None,
            url: None,
        },
    }
}

fn ndjson(rows: u32) -> Vec<u8> {
    (0..rows)
        .flat_map(|i| (serde_json::to_string(&row(i)).unwrap() + "\n").into_bytes())
        .collect()
}

/// As our own segments are compressed.
fn zstd(bytes: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    compress(bytes, &mut packed).unwrap();
    packed
}

fn verify(path: &Path) -> Result<SegmentManifestEntry> {
    verify_segment(path, SegmentKind::Indexed)
}

fn valid_row(kind: SegmentKind) -> Value {
    let codehash = format!("0x{}", "ab".repeat(32));
    let address = format!("0x{}", "cd".repeat(20));
    match kind {
        SegmentKind::Indexed => {
            json!({"chain_id": 1, "address": address, "codehash": codehash, "bytecode_ref": {"kind": "rpc"}})
        }
        SegmentKind::SourcifyRefs => {
            json!({"chain_id": 1, "address": address, "codehash": codehash, "match_type": "match"})
        }
        SegmentKind::Submissions => {
            json!({"codehash": codehash, "tier": "bytecode_exact", "submitter": "a", "license": "MIT"})
        }
    }
}

#[test]
fn the_entry_describes_the_file() {
    let dir = TempDir::new("entry");
    let body = [ndjson(40), b"\n  \r\n".to_vec(), ndjson(3)].concat();
    let packed = zstd(&body);
    for (name, bytes) in [("a.ndjson", &body), ("a.ndjson.zst", &packed)] {
        let entry = verify(&dir.file(name, bytes)).unwrap();
        assert_eq!(entry.sha256, sha256_hex(bytes));
        assert_eq!(entry.content_sha256, sha256_hex(&body));
        assert_eq!(entry.compressed_bytes, bytes.len() as u64);
        assert_eq!(entry.uncompressed_bytes, body.len() as u64);
        assert_eq!((entry.row_count, entry.unique_codehashes), (43, 40));
        assert_eq!((entry.min_block, entry.max_block), (Some(1000), Some(1039)));
    }
    // The last row does not need a newline, and a file can consist of several frames.
    let unterminated = &body[..body.len() - 1];
    assert_eq!(
        verify(&dir.file("b.ndjson", unterminated))
            .unwrap()
            .row_count,
        43
    );
    let frames = [zstd(&ndjson(2)), zstd(&ndjson(5))].concat();
    let entry = verify(&dir.file("c.ndjson.zst", &frames)).unwrap();
    assert_eq!(entry.row_count, 7);
    assert_eq!(entry.sha256, sha256_hex(&frames));
}

/// Whatever verification refuses must not reach `segments/`, where it would break every rollup.
#[test]
fn verification_promotion_and_rollup_refuse_the_same_rows() {
    let codehash = "0x".to_string() + &"ab".repeat(32);
    let address = "0x".to_string() + &"cd".repeat(20);
    let (indexed, refs, submissions) = (
        SegmentKind::Indexed,
        SegmentKind::SourcifyRefs,
        SegmentKind::Submissions,
    );
    let cases = [
        (indexed, "address", json!("hello"), false),
        (indexed, "address", json!(address[..41]), false),
        (indexed, "address", json!(address.clone() + "00"), false),
        (
            indexed,
            "address",
            json!("0x+".to_string() + &address[3..]),
            false,
        ),
        (indexed, "address", json!("é".repeat(20)), false),
        (indexed, "address", json!(address.to_uppercase()), true),
        (indexed, "address", json!(address[2..]), true),
        (indexed, "codehash", json!(address), false),
        (indexed, "codehash", json!(""), false),
        (indexed, "codehash", json!(codehash.to_uppercase()), true),
        (indexed, "codehash", json!(codehash[2..]), true),
        (indexed, "codehash", json!(format!(" {codehash}\n")), true),
        (indexed, "codehash", json!(format!("0x{codehash}")), false),
        (
            indexed,
            "codehash",
            json!(format!("0x{}", &codehash[4..])),
            false,
        ),
        (
            indexed,
            "codehash",
            json!(format!("0x{}é", &codehash[4..])),
            false,
        ),
        (indexed, "block_number", json!(-1), false),
        (indexed, "block_number", json!(u64::MAX), true),
        (indexed, "bytecode_ref", json!({"kind": "guess"}), false),
        // A row of another chain does not count, but has to be valid all the same.
        (indexed, "chain_id", json!(10), true),
        (refs, "address", json!("0x"), false),
        (refs, "codehash", json!("0x12"), false),
        (refs, "match_type", json!("exact_match"), true),
        (refs, "match_type", json!("mismatch"), false),
        (refs, "match_type", json!(""), false),
        (refs, "match_type", Value::Null, false),
        (submissions, "tier", json!("sourcify_ref"), false),
        (submissions, "tier", json!("unresolved"), false),
        (submissions, "license", json!("BUSL-1.1"), false),
        (submissions, "codehash", json!("0x12"), false),
        (submissions, "submitter", json!(" "), false),
        (submissions, "submitter", json!("a b"), true),
        (submissions, "artifact_sha256", Value::Null, true),
        (submissions, "artifact_sha256", json!(codehash[2..]), true),
        (submissions, "artifact_sha256", json!(codehash), false),
        (submissions, "artifact_sha256", json!(codehash[3..]), false),
        (
            submissions,
            "artifact_sha256",
            json!(codehash[2..].to_uppercase()),
            false,
        ),
        (submissions, "artifact_sha256", json!(""), false),
        // Copies of a source have no place in a reference, whatever the field is called.
        (indexed, "sources", json!({"A.sol": "contract A {}"}), false),
        (refs, "sources", json!({"A.sol": "contract A {}"}), false),
        (refs, "contract A {}", Value::Null, false),
        (submissions, "sources", json!("contract A {}"), false),
        (refs, "compiler", Value::Null, true),
    ];
    let dir = TempDir::new("same_rows");
    let dest = TempDir::new("same_rows_dest");
    for (i, (kind, field, value, ok)) in cases.into_iter().enumerate() {
        let mut row = valid_row(kind);
        row[field] = value;
        // The bad row is not the first one.
        let path = dir.file(
            &format!("{i}.ndjson"),
            format!("{}\n{row}\n", valid_row(kind)).as_bytes(),
        );
        let before = dest.names();

        let verified = verify_segment(&path, kind);
        let promoted = promote_segment(&dir.0, &path, kind, &dest.0, |_| Ok(())).unwrap();
        let mut inputs = [vec![], vec![], vec![]];
        inputs[kind as usize] = vec![path];
        let rolled_up = rollup_segments(&inputs[0], &inputs[1], &inputs[2], 1);

        assert_eq!(verified.is_ok(), ok, "verify {row}");
        assert_eq!(promoted.is_ok(), ok, "promote {row}");
        assert_eq!(rolled_up.is_ok(), ok, "rollup {row}");
        if let Err(err) = verified {
            assert!(format!("{err:#}").contains(&format!("{i}.ndjson:2")));
            assert_eq!(dest.names(), before, "{row}");
        }
    }
}

#[test]
fn every_text_of_a_row_is_short() {
    let bytecode_refs = [
        json!({"kind": "xatu", "network": "", "table": "", "partition": "", "url": ""}),
        json!({"kind": "sourcify", "chain_id": 1, "address": "", "match_type": ""}),
        json!({"kind": "rpc", "block_number": 1, "tx_hash": ""}),
        json!({"kind": "blob", "sha256": "", "url": "", "cid": ""}),
    ];
    let texts = [
        ("a".repeat(MAX_RECORD_TEXT_LEN), true),
        ("a".repeat(MAX_RECORD_TEXT_LEN + 1), false),
        ("contract A {\n}".to_string(), false),
    ];
    let mut checked = 0;
    for (text, ok) in texts {
        for bytecode_ref in &bytecode_refs {
            let mut row = valid_row(SegmentKind::Indexed);
            for (name, value) in bytecode_ref.as_object().unwrap() {
                if value != "" {
                    continue;
                }
                row["bytecode_ref"] = bytecode_ref.clone();
                row["bytecode_ref"][name] = json!(text);
                let parsed = parse_row(SegmentKind::Indexed, row.to_string().as_bytes());
                assert_eq!(parsed.is_ok(), ok, "{row}");
                checked += 1;
            }
            row["bytecode_ref"] = bytecode_ref.clone();
            row["bytecode_ref"]["code"] = json!("0x00");
            assert!(parse_row(SegmentKind::Indexed, row.to_string().as_bytes()).is_err());
        }
        for name in ["compiler", "compiler_version", "metadata_cid"] {
            let mut row = valid_row(SegmentKind::SourcifyRefs);
            row[name] = json!(text);
            let parsed = parse_row(SegmentKind::SourcifyRefs, row.to_string().as_bytes());
            assert_eq!(parsed.is_ok(), ok, "{row}");
        }
        for name in [
            "submitter",
            "compiler",
            "compiler_version",
            "pass_name",
            "model",
        ] {
            let mut row = valid_row(SegmentKind::Submissions);
            row[name] = json!(text);
            let parsed = parse_row(SegmentKind::Submissions, row.to_string().as_bytes());
            assert_eq!(parsed.is_ok(), ok, "{row}");
        }
    }
    assert_eq!(checked, 3 * 10);
    // Blanks around a license are ignored, however many there are.
    for (blanks, ok) in [(1, true), (MAX_RECORD_TEXT_LEN, false)] {
        let mut row = valid_row(SegmentKind::Submissions);
        row["license"] = json!("MIT".to_string() + &" ".repeat(blanks));
        let parsed = parse_row(SegmentKind::Submissions, row.to_string().as_bytes());
        assert_eq!(parsed.is_ok(), ok, "{row}");
    }
}

/// Processes in two containers can have the same id, and then try the same names.
#[test]
fn temporary_files_of_other_processes_are_left_alone() {
    let dir = TempDir::new("same_pid");
    let name = |n: u32| format!(".segment-{}-{n}.tmp", std::process::id());
    for n in 0..3 {
        dir.file(&name(n), b"theirs");
    }
    let (temp, mut file) = TempFile::create(&dir.0).unwrap();
    file.write_all(b"ours").unwrap();
    let renamed = dir.0.join("out");
    temp.rename(&renamed).unwrap();
    let (theirs, _) = TempFile::create(&dir.0).unwrap();

    let (dropped, _) = TempFile::create(&dir.0).unwrap();
    let removed = dropped.0.clone();
    drop(dropped);
    assert!(!removed.exists() && theirs.0.exists());
    assert_eq!(fs::read(&renamed).unwrap(), b"ours");
    for n in 0..3 {
        assert_eq!(fs::read(dir.0.join(name(n))).unwrap(), b"theirs");
    }

    let (failing, _) = TempFile::create(&dir.0).unwrap();
    let left = failing.0.clone();
    assert!(failing.rename(&dir.0.join("missing/out")).is_err());
    assert!(!left.exists());
}

/// Renaming would replace what has the name already.
#[test]
fn a_new_file_never_takes_the_place_of_another() {
    let dir = TempDir::new("new_name");
    let write = |text: &str, name: &str| {
        let (temp, mut file) = TempFile::create(&dir.0).unwrap();
        file.write_all(text.as_bytes()).unwrap();
        temp.rename_new(&dir.0.join(name))
    };
    assert!(write("ours", "out").unwrap());
    assert!(!write("theirs", "out").unwrap());
    assert_eq!(fs::read(dir.0.join("out")).unwrap(), b"ours");
    fs::create_dir(dir.0.join("directory")).unwrap();
    assert!(!write("ours", "directory").unwrap());
    assert!(write("ours", "missing/out").is_err());
    let mut expected = vec!["directory", "out"];
    #[cfg(unix)]
    {
        // Leads nowhere, so there seems to be no file.
        std::os::unix::fs::symlink("nowhere", dir.0.join("link")).unwrap();
        assert!(!write("ours", "link").unwrap());
        expected.insert(1, "link");
    }
    assert_eq!(dir.names(), expected);

    // Of several at the same time only one has the name, with all that it wrote.
    for round in 0..25 {
        let name = format!("race{round}");
        let texts: Vec<String> = (0..8).map(|n| n.to_string().repeat(9_000)).collect();
        let is_first: Vec<bool> = std::thread::scope(|scope| {
            let all = texts.iter().map(|text| {
                let (write, name) = (&write, &name);
                scope.spawn(move || write(text, name).unwrap())
            });
            let all: Vec<_> = all.collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert_eq!(is_first.iter().filter(|first| **first).count(), 1);
        let winner = is_first.iter().position(|first| *first).unwrap();
        assert!(fs::read_to_string(dir.0.join(name)).unwrap() == texts[winner]);
    }
    assert_eq!(dir.names().len(), expected.len() + 25);
}

/// Everything but an old temporary file stays, whatever it looks like.
#[test]
fn only_old_temporary_files_are_abandoned() {
    let dir = TempDir::new("abandoned");
    let now = std::time::SystemTime::now();
    let hours = |n: u64| Duration::from_secs(n * 60 * 60);
    let hash = "ab".repeat(32);
    let files = [
        (".segment-1-0.tmp", now - hours(25), false),
        (".segment-4194304-12.tmp", now - hours(1000), false),
        (".segment-1-1.tmp", now - hours(23), true),
        (".segment-1-2.tmp", now + hours(48), true),
        (&format!("{hash}.ndjson.zst"), now - hours(1000), true),
        (&format!("{hash}.json"), now - hours(1000), true),
        (".promote.lock", now - hours(1000), true),
        ("segment-1-0.tmp", now - hours(1000), true),
        (".segment-1-0.tmp.zst", now - hours(1000), true),
        (".segment-1-0", now - hours(1000), true),
        (".segment-1.tmp", now - hours(1000), true),
        (".segment--.tmp", now - hours(1000), true),
        (".segment-1-.tmp", now - hours(1000), true),
        (".segment-1-0-0.tmp", now - hours(1000), true),
        (".segment-my-notes.tmp", now - hours(1000), true),
    ];
    for (name, modified, _) in files {
        let file = File::create(dir.0.join(name)).unwrap();
        file.set_modified(modified).unwrap();
    }

    remove_abandoned(&dir.0);
    for (name, _, stays) in files {
        assert_eq!(dir.0.join(name).exists(), stays, "{name}");
    }
    remove_abandoned(&dir.0.join("missing"));

    // The names above are those that are really used.
    let (temp, _file) = TempFile::create(&dir.0).unwrap();
    assert!(is_temp_name(temp.0.file_name().unwrap().to_str().unwrap()));
}

/// As soon as a file has its final name, others can take the old one, and must be able to keep it.
#[test]
fn a_temporary_name_can_be_used_again_at_once() {
    let dir = TempDir::new("reused");
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let dir = &dir.0;
            scope.spawn(move || {
                let target = dir.join(format!("out{thread}"));
                for i in 0..100 {
                    let text = format!("{thread} {i}");
                    let (temp, mut file) = TempFile::create(dir).unwrap();
                    file.write_all(text.as_bytes()).unwrap();
                    temp.rename(&target).unwrap();
                    assert_eq!(fs::read_to_string(&target).unwrap(), text);
                }
            });
        }
    });
    assert_eq!(dir.names().len(), 4);
}

#[test]
fn damaged_files_are_errors_and_never_a_panic() {
    let dir = TempDir::new("damaged");
    let packed = zstd(&ndjson(20));
    for len in 0..packed.len() {
        let cut = dir.file("cut.ndjson.zst", &packed[..len]);
        assert!(verify(&cut).is_err(), "{len}");
    }
    let garbage = [packed.as_slice(), b"garbage"].concat();
    assert!(verify(&dir.file("tail.ndjson.zst", &garbage)).is_err());
    assert!(verify(&dir.file("plain.ndjson.zst", &ndjson(1))).is_err());
    assert!(verify(&dir.file("packed.ndjson", &packed)).is_err());
    assert!(verify(&dir.file("deep.ndjson", "[".repeat(50_000).as_bytes())).is_err());
    assert!(verify(&dir.file("utf8.ndjson", b"{\"address\":\"\xff\"}\n")).is_err());
    assert!(verify(&dir.0).is_err());
    assert!(verify(&dir.0.join("missing.ndjson")).is_err());
}

/// Every bit of a file with this content, flipped one at a time: how many variants are accepted.
fn accepted_with_a_flipped_bit(path: &Path, content: &[u8]) -> usize {
    let mut damaged = content.to_vec();
    (0..content.len() * 8)
        .filter(|bit| {
            damaged[bit / 8] ^= 1 << (bit % 8);
            fs::write(path, &damaged).unwrap();
            damaged[bit / 8] ^= 1 << (bit % 8);
            verify(path).is_ok()
        })
        .count()
}

#[test]
fn a_file_named_after_its_hash_is_only_read_with_that_content() {
    let dir = TempDir::new("named");
    let plain = ndjson(1);
    let packed = zstd(&plain);
    for (content, extension) in [(&plain, "ndjson"), (&packed, "ndjson.zst")] {
        // Rows and frames have no checksum, so only the name shows the damage.
        let other_name = dir.0.join(format!("batch.{extension}"));
        assert!(accepted_with_a_flipped_bit(&other_name, content) > content.len());
        let named = dir.0.join(format!("{}.{extension}", sha256_hex(content)));
        assert_eq!(accepted_with_a_flipped_bit(&named, content), 0);
        fs::write(&named, content).unwrap();
        assert_eq!(verify(&named).unwrap().sha256, sha256_hex(content));
    }

    // All rows are valid, but one is missing, or somebody added one.
    for (rows, extension) in [(2, "ndjson"), (4, "jsonl")] {
        let name = format!("{}.{extension}", sha256_hex(&ndjson(3)));
        let err = verify(&dir.file(&name, &ndjson(rows))).unwrap_err();
        let err = err.to_string();
        assert!(err.contains("is damaged") && err.contains(&name), "{err}");
    }

    // These do not state a digest.
    let digest = sha256_hex(b"something else");
    for name in [
        &digest[1..],
        &format!("{digest}0"),
        &digest.replace(|c: char| c.is_ascii_digit(), "g"),
        &format!("batch-{digest}"),
    ] {
        verify(&dir.file(&format!("{name}.ndjson"), &plain)).unwrap();
    }
}

/// An upload that ends between two rows, or a mirror with a damaged file.
#[test]
fn promotion_and_rollup_refuse_a_file_with_the_hash_of_another() {
    let (staging, dest) = (TempDir::new("hash_staging"), TempDir::new("hash_dest"));
    let name = format!("{}.ndjson", sha256_hex(&ndjson(5)));
    let promote = |rows| {
        let staged = staging.file(&name, &ndjson(rows));
        promote_segment(&staging.0, &staged, SegmentKind::Indexed, &dest.0, |_| {
            Ok(())
        })
        .unwrap()
    };
    assert!(promote(4).unwrap_err().to_string().contains("is damaged"));
    assert!(dest.names().is_empty());
    let entry = promote(5).unwrap();

    let rollup = || rollup_segments(std::slice::from_ref(&dest.0), &[], &[], 1);
    assert_eq!(rollup().unwrap().0.totals.total_addresses, 5);
    fs::write(&entry.path, zstd(&ndjson(4))).unwrap();
    assert!(rollup().unwrap_err().to_string().contains("is damaged"));
    // Staging it again repairs it.
    promote(5).unwrap();
    assert_eq!(rollup().unwrap().0.totals.total_addresses, 5);
}

#[test]
fn rows_and_expansion_are_limited() {
    let dir = TempDir::new("limits");
    let mut long = ndjson(1);
    long.pop();
    long.resize(MAX_ROW_BYTES - 1, b' ');
    long.push(b'\n');
    assert_eq!(verify(&dir.file("a.ndjson", &long)).unwrap().row_count, 1);
    long.insert(0, b' ');
    let err = verify(&dir.file("b.ndjson", &long)).unwrap_err();
    assert!(err.to_string().contains("row is longer"), "{err}");

    let blank = [vec![b' '; 9_999], b"\n".to_vec()]
        .concat()
        .repeat(2 * FREE_EXPANSION_BYTES as usize / 10_000);
    let packed = zstd(&blank);
    assert!(packed.len() < 10_000);
    // Neither padding nor leaving out the compression pays for it.
    let padding = [skippable_header(40_000), vec![0; 40_000]].concat();
    let padded = [&padding[..], &packed].concat();
    let blocks = empty_blocks(&blank);
    assert!(padded.len().min(blocks.len()) as u64 * MAX_EXPANSION > blank.len() as u64);
    for (name, bytes) in [
        ("c.ndjson.zst", &packed),
        ("c_padded.ndjson.zst", &padded),
        ("c_blocks.ndjson.zst", &blocks),
        ("c.ndjson", &blank),
    ] {
        let err = format!("{:#}", verify(&dir.file(name, bytes)).unwrap_err());
        assert!(err.contains("expands more than"), "{name}: {err}");
    }
    // A rollup refuses it as well, and nobody reads all of a longer one first.
    let err = read_segment(&dir.0.join("c.ndjson.zst"), SegmentKind::Indexed, |_| {});
    let err = format!("{:#}", err.unwrap_err());
    assert!(err.contains("expands more than"), "{err}");
    let long = dir.file("long.ndjson", &blank.repeat(4));
    let err = format!("{:#}", verify(&long).unwrap_err());
    assert!(
        err.contains("rows up to") && err.contains("expands"),
        "{err}"
    );
    // Up to the free size nothing is refused, however the file was written.
    let few = &blank[..FREE_EXPANSION_BYTES as usize / 10_000 * 10_000];
    verify(&dir.file("d.ndjson", few)).unwrap();
    verify(&dir.file("d.ndjson.zst", &zstd(few))).unwrap();

    // Real rows are far from the limit, even if they only differ in the address.
    let mut rows = Vec::new();
    for i in 0..5_000 {
        let same_code = IndexedContractRef {
            address: row(i).address,
            ..row(0)
        };
        serde_json::to_writer(&mut rows, &same_code).unwrap();
        rows.push(b'\n');
    }
    assert!((rows.len() / zstd(&rows).len()) as u64 * 10 < MAX_EXPANSION);
}

/// Rows that only differ in the address, of which the last `random` bytes are.
fn same_code(count: u32, random: usize) -> Vec<u8> {
    let mut addresses: Vec<String> = (0..count)
        .map(|i| row(i).address[2..2 + 2 * random].to_string())
        .collect();
    // Exports are sorted, which saves the most.
    addresses.sort();
    let mut rows = Vec::new();
    for address in addresses {
        let row = IndexedContractRef {
            address: format!("0x{address:0>40}"),
            block_number: None,
            bytecode_ref: BytecodeRef::Rpc {
                block_number: None,
                tx_hash: None,
            },
            ..row(0)
        };
        serde_json::to_writer(&mut rows, &row).unwrap();
        rows.push(b'\n');
    }
    rows
}

/// Compress `content` into a frame with many empty blocks at its start, which are zeros.
fn empty_blocks(content: &[u8]) -> Vec<u8> {
    // Magic number, no checksum and no size, window of 8 MiB.
    let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0, 0x68];
    frame.extend(vec![0; 3 * 20_000]);
    let packed = zstd(content);
    // The blocks of the original follow its header: magic number, descriptor, window.
    assert_eq!(packed[4], 0, "neither a size nor a checksum");
    frame.extend(&packed[6..]);
    assert_eq!(zstd::stream::decode_all(&frame[..]).unwrap(), content);
    frame
}

#[test]
fn rows_without_an_address_of_their_own_are_refused() {
    let dir = TempDir::new("invented");
    // The rows cost more memory than bytes, so they must not get as far as a rollup.
    let mut counting = Vec::new();
    for i in 1..=5_000 {
        let invented = IndexedContractRef {
            address: format!("0x{i:040x}"),
            codehash: format!("0x{i:064x}"),
            ..row(0)
        };
        serde_json::to_writer(&mut counting, &invented).unwrap();
        counting.push(b'\n');
    }
    let few_random_bytes = same_code(5_000, 4);
    // So few that this only shows at the end of the file.
    let some = counting.split_inclusive(|&b| b == b'\n').take(900);
    let some = some.collect::<Vec<_>>().concat();
    for (name, rows) in [
        ("counting", &counting),
        ("few", &few_random_bytes),
        ("some", &some),
    ] {
        let packed = dir.file(&format!("{name}.ndjson.zst"), &zstd(rows));
        // Bytes without content do not pay for rows, wherever they are.
        let padding = [skippable_header(40_000), vec![0; 40_000]].concat();
        let padded = [&padding[..], &zstd(rows)].concat();
        assert!(padded.len() as u64 >= MIN_ROW_BYTES * 5_000);
        let padded = dir.file(&format!("{name}_padded.ndjson.zst"), &padded);
        let blocks = dir.file(&format!("{name}_blocks.ndjson.zst"), &empty_blocks(rows));
        // A plain file is as large as its rows, but it would be published compressed.
        let plain = dir.file(&format!("{name}.ndjson"), rows);
        for file in [&packed, &padded, &blocks, &plain] {
            let err = format!("{:#}", verify(file).unwrap_err());
            assert!(err.contains("take less than 8 compressed bytes"), "{err}");
        }
        let dest = dir.0.join("dest");
        for staged in [packed, padded, blocks, plain] {
            promote_segment(&dir.0, &staged, SegmentKind::Indexed, &dest, |_| Ok(()))
                .unwrap()
                .unwrap_err();
            assert!(!dest.exists(), "refused before anything is copied");
        }
        // A plain file that is trusted, such as an own export, is not measured.
        let plain = dir.0.join(format!("{name}.ndjson"));
        read_segment(&plain, SegmentKind::Indexed, |_| {}).unwrap();
    }

    // It is refused as soon as this shows, not after all rows were collected.
    let seen = |name: &str, origin| {
        let mut seen = 0;
        let path = dir.0.join(name);
        read_named_segment(&path, SegmentKind::Indexed, origin, |_| seen += 1).unwrap_err();
        seen
    };
    let bare = seen("counting.ndjson.zst", Origin::Trusted);
    let padded = seen("counting_padded.ndjson.zst", Origin::Unverified);
    let plain = seen("counting.ndjson", Origin::Unverified);
    assert!(
        bare.max(padded).max(plain) < 5_000 / 2,
        "{bare} {padded} {plain}"
    );
}

/// Whoever checks a segment before staging it gets the answer of `promote`, near the limits as well.
#[test]
fn verification_and_promotion_agree_on_every_form_of_a_file() {
    let dir = TempDir::new("agree");
    let dest = dir.0.join("dest");
    let mut contents = Vec::new();
    for count in [1, 30, 900, 1_300] {
        for random in [1, 4, 5, 6, 7, 20] {
            contents.push(same_code(count, random));
        }
    }
    let rows = same_code(10, 20);
    // What a file may have beyond the free size depends on what its rows take.
    let limit = FREE_EXPANSION_BYTES as usize + MAX_EXPANSION as usize * zstd(&rows).len();
    for blank in [limit - limit / 20, limit + limit / 20] {
        contents.push([&vec![b'\n'; blank - rows.len()][..], &rows].concat());
    }
    let padding = [skippable_header(60_000), vec![0; 60_000]].concat();
    let mut outcomes = [0; 2];
    for (i, content) in contents.iter().enumerate() {
        let packed = zstd(content);
        let mut accepted = BTreeSet::new();
        for (name, bytes) in [
            ("a.ndjson", content),
            ("a.ndjson.zst", &packed),
            ("front.ndjson.zst", &[&padding[..], &packed].concat()),
            ("end.ndjson.zst", &[&packed[..], &padding].concat()),
            ("blocks.ndjson.zst", &empty_blocks(content)),
        ] {
            let path = dir.file(name, bytes);
            let promoted =
                promote_segment(&dir.0, &path, SegmentKind::Indexed, &dest, |_| Ok(())).unwrap();
            accepted.extend([verify(&path).is_ok(), promoted.is_ok()]);
        }
        let row_count = content.split(|&b| b == b'\n').filter(|row| !row.is_empty());
        let compressed = packed.len() as u64;
        let expected = MIN_ROW_BYTES * row_count.count() as u64 <= compressed
            && content.len() as u64 <= FREE_EXPANSION_BYTES + MAX_EXPANSION * compressed;
        outcomes[usize::from(expected)] += 1;
        assert_eq!(accepted, BTreeSet::from([expected]), "content {i}");
    }
    assert!(outcomes.iter().all(|&n| n >= 5), "{outcomes:?}");
}

#[test]
fn honest_rows_are_far_from_the_fewest_bytes() {
    let dir = TempDir::new("honest");
    for count in [1, 2, 10, 100, 1_000] {
        let rows = same_code(count, 20);
        // The highest level, because contributors may use it.
        let packed = zstd::stream::encode_all(&rows[..], 19).unwrap();
        assert!(packed.len() as u64 > 2 * MIN_ROW_BYTES * u64::from(count));
        for (name, bytes) in [("a.ndjson.zst", &packed), ("a.ndjson", &rows)] {
            let entry = verify(&dir.file(name, bytes)).unwrap();
            assert_eq!(entry.row_count, u64::from(count));
        }
    }
    // The shortest rows there are, in more than one block of zstd: most of them are read before the
    // encoder returns the bytes that they take.
    let mut rows = Vec::new();
    for i in 0..2_000 {
        let (address, codehash) = (&row(i).address[2..], &row(0).codehash[2..]);
        writeln!(
            rows,
            r#"{{"chain_id":1,"address":"{address}","codehash":"{codehash}","bytecode_ref":{{"kind":"rpc"}}}}"#
        )
        .unwrap();
    }
    assert!(rows.len() / 2_000 >= 160 && rows.len() > 2 << 17);
    for (name, bytes) in [("short.ndjson.zst", &zstd(&rows)), ("short.ndjson", &rows)] {
        let entry = verify(&dir.file(name, bytes)).unwrap();
        assert_eq!(entry.row_count, 2_000);
    }
}

#[test]
fn a_segment_gets_its_name_only_when_it_is_complete() {
    let dir = TempDir::new("atomic");
    let path = dir.file("out.ndjson.zst", b"previous");
    let bad = IndexedContractRef {
        address: "hello".into(),
        ..row(1)
    };
    let failures: [Vec<Result<IndexedContractRef>>; 2] = [
        vec![Ok(row(0)), Ok(bad)],
        vec![Ok(row(0)), Err(anyhow::anyhow!("database error"))],
    ];
    for rows in failures {
        assert!(write_segment(&path, SegmentKind::Indexed, rows.into_iter()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"previous");
        assert_eq!(dir.names(), ["out.ndjson.zst"]);
    }

    let rows = || (0..9).map(|i| Ok(row(i)));
    let entry = write_segment(&path, SegmentKind::Indexed, rows()).unwrap();
    assert_eq!(verify(&path).unwrap(), entry);
    let plain = write_segment(&dir.0.join("out.ndjson"), SegmentKind::Indexed, rows()).unwrap();
    assert_eq!(fs::read(dir.0.join("out.ndjson")).unwrap(), ndjson(9));
    assert_eq!(plain.content_sha256, entry.content_sha256);
    let named = write_segment(&dir.0, SegmentKind::Indexed, rows()).unwrap();
    assert_eq!(named.sha256, entry.sha256);
    let name = format!("{}.ndjson.zst", entry.sha256);
    assert_eq!(dir.names(), [&name, "out.ndjson", "out.ndjson.zst"]);
}

#[test]
fn promotion_repairs_a_segment_that_an_earlier_run_left_incomplete() {
    let staging = TempDir::new("repair_staging");
    let dest = TempDir::new("repair_dest");
    let packed = zstd(&ndjson(30));
    let staged = staging.file("a.ndjson.zst", &packed);
    let name = format!("{}.ndjson.zst", sha256_hex(&packed));
    dest.file(&name, &packed[..packed.len() / 2]);

    promote_segment(&staging.0, &staged, SegmentKind::Indexed, &dest.0, |_| {
        Ok(())
    })
    .unwrap()
    .unwrap();
    assert_eq!(dest.names(), std::slice::from_ref(&name));
    assert_eq!(fs::read(dest.0.join(&name)).unwrap(), packed);

    // The same rows without compression.
    let plain = staging.file("a.ndjson", &ndjson(30));
    let entry = promote_segment(
        &staging.0,
        &plain,
        SegmentKind::Indexed,
        &dest.0,
        |_| Ok(()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(verify(Path::new(&entry.path)).unwrap(), entry);
    assert_eq!(entry.content_sha256, sha256_hex(&ndjson(30)));
}

#[test]
fn only_segment_files_are_collected() {
    let dir = TempDir::new("collect");
    fs::create_dir(dir.0.join("sub")).unwrap();
    for name in [
        "b.ndjson",
        "a.jsonl.zst",
        "sub/c.ndjson.zst",
        "sub/d.jsonl",
        "x.json",
        "x.zst",
        ".hidden.ndjson",
        ".segment-1-0.tmp",
        "ndjson",
    ] {
        dir.file(name, b"");
    }
    let files = collect_segment_files(&[dir.0.clone(), dir.0.join("b.ndjson")]).unwrap();
    let names: Vec<_> = files
        .iter()
        .map(|f| f.strip_prefix(&dir.0).unwrap())
        .collect();
    assert_eq!(
        names,
        ["a.jsonl.zst", "b.ndjson", "sub/c.ndjson.zst", "sub/d.jsonl"].map(Path::new)
    );
    assert!(collect_segment_files(&[dir.0.join("missing")]).is_err());
}

/// Entries that no contributor may use to stop a promotion or to read other files.
#[cfg(unix)]
#[test]
fn staged_links_and_special_files_are_listed_but_never_opened() {
    use std::os::unix::fs::symlink;

    let root = TempDir::new("staged_links");
    let root = &root.0;
    let staged = root.join("staged");
    fs::create_dir_all(staged.join("alice/2026")).unwrap();
    fs::write(root.join("outside.ndjson"), "").unwrap();
    fs::create_dir(root.join("elsewhere")).unwrap();
    fs::write(root.join("elsewhere/hidden.ndjson"), "").unwrap();
    for good in ["a.ndjson", "alice/2026/b.jsonl.zst"] {
        fs::write(staged.join(good), "").unwrap();
    }
    for ignored in ["README.md", "alice/.hidden.ndjson"] {
        fs::write(staged.join(ignored), "").unwrap();
    }
    // Two links to their own directory have 2^40 paths before the system gives up.
    symlink(".", staged.join("loop1")).unwrap();
    symlink(".", staged.join("loop2")).unwrap();
    symlink("../elsewhere", staged.join("dir")).unwrap();
    symlink("../outside.ndjson", staged.join("alice/file.ndjson")).unwrap();
    symlink("/dev/zero", staged.join("zero.ndjson")).unwrap();
    symlink("nowhere", staged.join("dangling")).unwrap();
    // Opening it would wait for a writer. A socket would do as well, but only below a short path.
    let made = std::process::Command::new("mkfifo")
        .arg(staged.join("pipe.ndjson"))
        .status();
    assert!(made.unwrap().success());

    let files = collect_staged_files(&staged, is_segment_name).unwrap();
    let (good, bad): (Vec<_>, Vec<_>) = files.iter().partition(|f| open_staged(&staged, f).is_ok());
    let names = |files: Vec<&PathBuf>| -> Vec<String> {
        let name = |f: &PathBuf| f.strip_prefix(&staged).unwrap().display().to_string();
        files.into_iter().map(name).collect()
    };
    assert_eq!(names(good), ["a.ndjson", "alice/2026/b.jsonl.zst"]);
    assert_eq!(
        names(bad),
        [
            "alice/file.ndjson",
            "dangling",
            "dir",
            "loop1",
            "loop2",
            "pipe.ndjson",
            "zero.ndjson"
        ]
    );

    // A path may be longer than the system accepts, if it was made step by step. A directory
    // without permissions fails in the same way, but not for root.
    let deep = root.join("deep");
    fs::create_dir(&deep).unwrap();
    fs::write(deep.join("good.ndjson"), "").unwrap();
    let made = std::process::Command::new("sh")
        .args([
            "-c",
            r#"for i in $(seq 25); do mkdir "$1" && cd -P "$1" || exit 1; done"#,
            "sh",
        ])
        .arg("d".repeat(200))
        .current_dir(&deep)
        .status();
    assert!(made.unwrap().success());
    let files = collect_staged_files(&deep, is_segment_name).unwrap();
    assert_eq!(files.len(), 2);
    let too_long = open_staged(&deep, &files[0]).unwrap_err();
    assert!(!mark_host_fault(too_long).is::<HostFault>());
    assert_eq!(files[1], deep.join("good.ndjson"));
    assert!(collect_segment_files(std::slice::from_ref(&deep)).is_err());

    // The directory of a kind can be a link as well.
    let link = root.join("indexed");
    symlink("elsewhere", &link).unwrap();
    assert_eq!(
        collect_staged_files(&link, is_segment_name).unwrap(),
        std::slice::from_ref(&link)
    );
    assert!(open_staged(root, &link).is_err());
    assert!(
        collect_staged_files(&root.join("missing"), is_segment_name)
            .unwrap()
            .is_empty()
    );

    // Whoever runs a rollup chose its inputs, and may link them.
    let linked = collect_segment_files(std::slice::from_ref(&link)).unwrap();
    assert_eq!(linked, [link.join("hidden.ndjson")]);
}

/// Frame that a zstd decoder skips.
fn skippable_header(len: u32) -> Vec<u8> {
    [0x184D_2A50_u32.to_le_bytes(), len.to_le_bytes()].concat()
}

#[test]
fn nothing_is_copied_before_the_staged_segment_passed_every_check() {
    let staging = TempDir::new("sparse_staging");
    let row = ndjson(1);
    let packed = zstd(&row);
    let limit = FREE_OVERHEAD_BYTES as usize;
    let skipped = [skippable_header(2 * limit as u32), vec![0; 2 * limit]].concat();
    // The files get a hole of 1 GiB at the end, which needs no space.
    for (name, start, reason) in [
        ("zeros.ndjson", Vec::new(), "row is longer"),
        ("row.ndjson", row.clone(), "row is longer"),
        ("zeros.ndjson.zst", Vec::new(), "failed to read"),
        ("row.ndjson.zst", packed.clone(), "failed to read"),
        ("skipped.ndjson.zst", skipped, "without content"),
        (
            "row_skipped.ndjson.zst",
            [packed.clone(), skippable_header(u32::MAX)].concat(),
            "without content",
        ),
    ] {
        let staged = staging.file(name, &start);
        let file = File::options().write(true).open(&staged).unwrap();
        file.set_len(1 << 30).unwrap();
        let dest = staging.0.join("dest");
        let err = promote_segment(&staging.0, &staged, SegmentKind::Indexed, &dest, |_| Ok(()))
            .unwrap()
            .unwrap_err();
        assert!(format!("{err:#}").contains(reason), "{name}: {err:#}");
        assert!(!dest.exists(), "{name}");
        fs::remove_file(staged).unwrap();
    }
}

#[test]
fn unusual_but_honest_compression_is_accepted() {
    let dir = TempDir::new("frames");
    // One frame per row costs the most, and tools like `pzstd` write small skippable frames.
    let mut packed = Vec::new();
    for i in 0..500 {
        packed.extend(skippable_header(4));
        packed.extend([0; 4]);
        packed.extend(zstd(
            &(serde_json::to_string(&row(i)).unwrap() + "\n").into_bytes(),
        ));
    }
    assert!(packed.len() < ndjson(500).len());
    let staged = dir.file("a.ndjson.zst", &packed);
    let dest = dir.0.join("dest");
    let entry = promote_segment(&dir.0, &staged, SegmentKind::Indexed, &dest, |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(entry.content_sha256, sha256_hex(&ndjson(500)));
    assert_eq!(fs::read(&entry.path).unwrap(), zstd(&ndjson(500)));
}

#[test]
fn only_the_content_of_a_staged_segment_is_published() {
    let staging = TempDir::new("content_staging");
    let dest = TempDir::new("content_dest");
    // More than one block of zstd.
    let rows = ndjson(3000);
    let secret = b"contract Licensed {}";
    let hidden = [&skippable_header(secret.len() as u32), &secret[..]].concat();
    let (first, second) = rows.split_at(rows.len() / 2);
    let level = |level| zstd::stream::encode_all(&rows[..], level).unwrap();
    let files = [
        ("plain.ndjson", rows.clone()),
        ("fast.ndjson.zst", level(1)),
        ("small.ndjson.zst", level(19)),
        ("before.ndjson.zst", [&hidden[..], &level(3)].concat()),
        ("behind.ndjson.zst", [&level(3)[..], &hidden].concat()),
        (
            "between.ndjson.zst",
            [&zstd(first)[..], &hidden, &zstd(second)].concat(),
        ),
    ];
    // What `dataset export-indexed` writes keeps its name.
    let exported = staging.0.join("exported.ndjson.zst");
    let entries = (0..3000).map(|i| Ok(row(i)));
    let exported = write_segment(&exported, SegmentKind::Indexed, entries).unwrap();
    assert_eq!(exported.content_sha256, sha256_hex(&rows));
    let staged = files.map(|(name, bytes)| staging.file(name, &bytes));
    for staged in staged.iter().chain([&PathBuf::from(&exported.path)]) {
        let entry = promote_segment(
            &staging.0,
            staged,
            SegmentKind::Indexed,
            &dest.0,
            |_| Ok(()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(entry.sha256, exported.sha256, "{}", staged.display());
    }
    let name = format!("{}.ndjson.zst", exported.sha256);
    assert_eq!(dest.names(), std::slice::from_ref(&name));
    let published = fs::read(dest.0.join(&name)).unwrap();
    assert_eq!(published, zstd(&rows));
}

/// Otherwise a segment that is staged again gets published twice.
#[test]
fn the_same_rows_get_the_same_name_at_any_size() {
    let dir = TempDir::new("names");
    let (exports, dest) = (dir.0.join("exports"), dir.0.join("dest"));
    fs::create_dir(&exports).unwrap();
    // One row, less than one block of `zstd` (128 KiB), and more than one.
    for count in [1, 100, 1_000] {
        let content = ndjson(count);
        assert_eq!(content.len() > 128 << 10, count == 1_000);
        let rows = (0..count).map(|i| Ok(row(i)));
        let exported = write_segment(&exports, SegmentKind::Indexed, rows).unwrap();
        for (name, bytes) in [
            ("plain.ndjson", content.clone()),
            // With the size of the content in front of it, and other settings for small ones.
            (
                "sized.ndjson.zst",
                zstd::bulk::compress(&content, 3).unwrap(),
            ),
            ("all.ndjson.zst", zstd::encode_all(&content[..], 3).unwrap()),
        ] {
            let staged = dir.file(name, &bytes);
            let promoted =
                promote_segment(&dir.0, &staged, SegmentKind::Indexed, &dest, |_| Ok(()));
            let promoted = promoted.unwrap().unwrap();
            assert_eq!(promoted.sha256, exported.sha256, "{name}, {count} rows");
        }
    }
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 3);
}

#[test]
fn a_copy_that_cannot_be_kept_is_not_the_fault_of_the_segment() {
    let staging = TempDir::new("kept_staging");
    let staged = staging.file("a.ndjson", &ndjson(3));
    let dest = staging.0.join("dest");
    let promote = || promote_segment(&staging.0, &staged, SegmentKind::Indexed, &dest, |_| Ok(()));
    let taken = dest.join(format!("{}.ndjson.zst", sha256_hex(&zstd(&ndjson(3)))));
    fs::create_dir_all(taken.join("not empty")).unwrap();
    let err = format!("{:#}", promote().unwrap_err());
    assert!(err.contains("could not check"), "{err}");
    fs::remove_dir_all(&taken).unwrap();
    assert_eq!(promote().unwrap().unwrap().path, taken.to_str().unwrap());
}

/// Whoever cleans up `staging/` deletes what was refused, so its contributor would lose a good file.
#[test]
fn an_error_of_the_system_does_not_refuse_a_staged_file() {
    let dest = TempDir::new("unread_dest");
    let refuse = |staging: &Path, name: &str| {
        let staged = staging.join(name);
        let promoted = promote_segment(staging, &staged, SegmentKind::Indexed, &dest.0, |_| Ok(()));
        promoted.unwrap().unwrap_err()
    };
    let staging = TempDir::new("unread");
    let gone = refuse(&staging.0, "gone.ndjson");
    assert!(gone.is::<HostFault>(), "{gone:#}");

    // A regular file, but nothing is mapped at the start of the memory that it shows.
    #[cfg(target_os = "linux")]
    {
        let err = refuse(Path::new("/proc/self"), "mem");
        assert!(err.is::<HostFault>(), "{err:#}");
        assert!(format!("{err:#}").contains("os error 5"), "{err:#}");
    }

    // Listed because it could not be read, which has changed since then.
    fs::create_dir(staging.0.join("dir")).unwrap();
    let err = open_staged(&staging.0, &staging.0.join("dir")).unwrap_err();
    assert!(err.is::<HostFault>(), "{err:#}");
    // One entry that cannot be looked at does not hide the others. Windows says that a path below a
    // file does not exist.
    let below_a_file = staging.file("row.ndjson", b"{}\n").join("a.ndjson");
    let listed = collect_staged_files(&below_a_file, is_segment_name).unwrap();
    assert_eq!(listed.is_empty(), cfg!(windows), "{listed:?}");

    // The decoder's errors have the same type as those of the system.
    let mut damaged = zstd(&ndjson(3));
    damaged.truncate(damaged.len() - 4);
    staging.file("cut.ndjson.zst", &damaged);
    staging.file("text.ndjson.zst", &ndjson(3));
    for name in ["cut.ndjson.zst", "text.ndjson.zst", "row.ndjson"] {
        let err = refuse(&staging.0, name);
        assert!(!err.is::<HostFault>(), "{name}: {err:#}");
    }
    assert_eq!(dest.names(), Vec::<String>::new());
}

#[test]
fn only_errors_of_the_system_are_host_faults() {
    let from = |err: io::Error| mark_host_fault(anyhow::Error::from(err).context("failed to read"));
    // EIO, EACCES, EMFILE, and ESTALE on Linux; on other systems other errors of theirs.
    for code in [5, 13, 24, 116] {
        let err = from(io::Error::from_raw_os_error(code));
        assert!(err.is::<HostFault>(), "{err:#}");
        // Marked once, however often it is passed on.
        let text = format!("{err:#}");
        assert_eq!(format!("{:#}", mark_host_fault(err)), text);
    }
    for err in [
        io::Error::other("Unknown frame descriptor"),
        io::ErrorKind::UnexpectedEof.into(),
        io::ErrorKind::InvalidData.into(),
    ] {
        assert!(!from(err).is::<HostFault>());
    }
    assert!(!mark_host_fault(anyhow::anyhow!("not a regular file")).is::<HostFault>());
    // No later run can open such a path either, so it must not wait for one forever.
    #[cfg(unix)]
    {
        let err = fs::symlink_metadata("d".repeat(300)).unwrap_err();
        assert!(!from(err).is::<HostFault>());
    }
}

#[test]
fn a_source_that_cannot_be_read_is_not_an_error_of_the_copy() {
    struct Failing(u8);
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(io::ErrorKind::Interrupted.into()),
                2 => {
                    buf[0] = b'x';
                    Ok(1)
                }
                _ => Err(io::Error::other("damaged")),
            }
        }
    }
    let mut source = Source {
        reader: Failing(0),
        error: None,
    };
    let mut copy = Vec::new();
    compress(&mut source, &mut copy).unwrap();
    assert_eq!(zstd::stream::decode_all(&copy[..]).unwrap(), b"x");
    assert_eq!(source.error.unwrap().to_string(), "damaged");
}

#[test]
fn the_limit_on_overhead_grows_with_the_content() {
    let dir = TempDir::new("large");
    let mut state = 1u64;
    let mut noise = || {
        state = state.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
        char::from(b'0' + (state >> 58) as u8)
    };
    // Text that hardly compresses, so that few rows are enough.
    let mut rows = Vec::new();
    for i in 0..1_000 {
        let mut row = serde_json::to_value(row(i)).unwrap();
        for name in ["network", "table", "partition", "url"] {
            let text: String = (0..MAX_RECORD_TEXT_LEN).map(|_| noise()).collect();
            row["bytecode_ref"][name] = text.into();
        }
        rows.extend((row.to_string() + "\n").into_bytes());
    }
    let packed = zstd(&rows);
    assert!(packed.len() as u64 > FREE_OVERHEAD_BYTES * 17 / 16);
    let entry = verify(&dir.file("a.ndjson.zst", &packed)).unwrap();
    assert_eq!(entry.row_count, 1_000);
}

#[test]
fn a_disk_that_is_full_before_the_last_rows_is_an_error() {
    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // One row fits into the buffer, so it is only written at the end.
    assert!(write_rows(Full, [Ok(row(0))].into_iter()).is_err());
}
