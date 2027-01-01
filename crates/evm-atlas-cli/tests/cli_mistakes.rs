//! One mistake in a command: a path with a typo, another chain, a wrong line in a file. The answer
//! must not look like a result, and it must say what was wrong.

use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let name = format!("evm-atlas-mistakes-{tag}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn has(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }

    /// Exit code, stdout, and stderr of a command in this directory.
    fn run(&self, command: &str) -> (Option<i32>, String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args(command.split(' '))
            .current_dir(&self.0)
            .env_remove("EVM_ATLAS_SIGS_DB")
            .output()
            .unwrap();
        let [stdout, stderr] =
            [output.stdout, output.stderr].map(|text| String::from_utf8(text).unwrap());
        (output.status.code(), stdout, stderr)
    }

    /// Stdout of a command that has nothing to say on stderr.
    fn succeeds(&self, command: &str) -> String {
        let (code, stdout, stderr) = self.run(command);
        assert_eq!((code, stderr.as_str()), (Some(0), ""), "{command}");
        stdout
    }

    /// Stderr of a command that fails.
    fn fails(&self, command: &str) -> String {
        let (code, stdout, stderr) = self.run(command);
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{command}");
        stderr
    }

    /// Stderr of a command that succeeds all the same.
    fn warns(&self, command: &str) -> String {
        let (code, _, stderr) = self.run(command);
        assert_eq!(code, Some(0), "{command}: {stderr}");
        stderr
    }

    /// `atlas.db` with a contract of chain 1, and its segment in `indexed/`.
    fn with_contract(self) -> Self {
        self.write("rows.jsonl", &row(1));
        self.succeeds("ingest-jsonl rows.jsonl --db atlas.db");
        self.succeeds("dataset export-indexed --db atlas.db --out indexed/a.ndjson");
        self
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn row(address: u32) -> String {
    format!(r#"{{"address":"0x{address:040x}","bytecode":"0x600160005500"}}"#) + "\n"
}

/// `ingest-jsonl` refuses the chain as well.
#[test]
fn an_export_for_another_chain_is_refused() {
    let dir = TempDir::new("chain").with_contract();
    dir.write("none.jsonl", "");
    dir.succeeds("ingest-jsonl none.jsonl --db empty.db");
    for (kind, rows) in [("indexed", 1), ("sourcify-refs", 0)] {
        let export = format!("dataset export-{kind} --out out.ndjson");
        let stderr = dir.fails(&format!("{export} --db atlas.db --chain-id 10"));
        let reason = "the catalog has contracts of chain 1, not of chain 10";
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!dir.has("out.ndjson"), "{kind}");

        let stdout = dir.succeeds(&format!("{export} --db atlas.db"));
        assert!(stdout.contains(&format!("rows={rows} ")), "{stdout}");
        // A catalog without an address is not about any chain yet.
        let stdout = dir.succeeds(&format!("{export} --db empty.db --chain-id 10"));
        assert!(stdout.contains("rows=0 "), "{stdout}");
        std::fs::remove_file(dir.0.join("out.ndjson")).unwrap();
    }
}

#[test]
fn a_dump_that_is_not_there_leaves_no_catalog_behind() {
    let dir = TempDir::new("dump");
    let stderr = dir.fails("ingest-jsonl typo.jsonl --db new/atlas.db");
    assert!(stderr.contains("failed to open typo.jsonl"), "{stderr}");
    assert!(!dir.has("new"));
}

/// Only the catalog refuses an address, and rows reach it in batches of 1,024.
#[test]
fn a_row_that_cannot_be_stored_is_named_by_its_line() {
    let dir = TempDir::new("line");
    let wrong = r#"{"address":"0x22","bytecode":"0x6001"}"#;
    let many: String = (1..=1030).map(row).collect();
    for (before, line) in [("", 1), ("\n", 2), (&row(1), 2), (&many, 1031)] {
        dir.write("rows.jsonl", &format!("{before}{wrong}\n{}", row(2)));
        let stderr = dir.fails("ingest-jsonl rows.jsonl --db atlas.db");
        let place = format!(" row on line {line}\n");
        assert!(stderr.contains(&place), "{stderr}");
        assert!(stderr.contains(r#"invalid address "0x22""#), "{stderr}");
    }
}

#[test]
fn an_import_without_a_signature_shows_what_it_read() {
    let dir = TempDir::new("signatures");
    dir.write("sigs.txt", "mint(uint)\nburn(uint256 amount)\n");
    let stderr = dir.fails("import-signatures sigs.txt --sigs-db sigs.redb");
    for part in [
        "2 lines, 2 rejected",
        "mint(uint)",
        "burn(uint256 amount)",
        "transfer(address,uint256)",
    ] {
        assert!(stderr.contains(part), "{part}: {stderr}");
    }
    dir.write("sigs.txt", "\n");
    let stderr = dir.fails("import-signatures sigs.txt --sigs-db sigs.redb");
    assert!(stderr.ends_with("0 lines, 0 rejected\n"), "{stderr}");
    assert!(!dir.has("sigs.redb"));
}

#[test]
fn progress_over_nothing_says_why() {
    let dir = TempDir::new("progress").with_contract();
    let stdout = dir.succeeds("progress rollup --indexed indexed");
    assert!(stdout.contains("(0/1)"), "{stdout}");

    let stderr = dir.warns("progress rollup --indexed indexed --chain-id 10");
    assert_eq!(stderr, "note: none of the 1 rows is about chain 10\n");

    // An export can have any name, but a directory is only searched for those of segments.
    dir.succeeds("dataset export-indexed --db atlas.db --out other/rows.txt");
    let stderr = dir.warns("progress rollup --indexed other");
    assert!(stderr.starts_with("note: --indexed and --sourcify have no rows"));
}

/// Copying an empty bucket creates no directory, so this is no error.
#[test]
fn a_promotion_without_staged_files_says_if_the_directory_is_missing() {
    let dir = TempDir::new("staging");
    let promote = "dataset promote --segments segments --index index --staging";
    let stderr = dir.warns(&format!("{promote} stagin"));
    assert_eq!(
        stderr,
        "note: there is no directory stagin, so nothing is staged\n"
    );
    std::fs::create_dir(dir.0.join("staging")).unwrap();
    dir.succeeds(&format!("{promote} staging"));
}
