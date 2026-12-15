//! Data-driven fixture harness: one trial per `tests/fixtures/<area>/<slug>.toml`, plus
//! self-tests for the assembler and the harness rules. See `tests/README.md`.

mod common;

use common::{asm::assemble, fixture};
use evm_re::disasm::disassemble;
use libtest_mimic::{Arguments, Failed, Trial};
use std::path::{Path, PathBuf};

fn main() {
    let args = Arguments::from_args();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut paths = Vec::new();
    collect_toml(&root, &mut paths);
    paths.sort();

    let mut trials: Vec<Trial> = paths
        .into_iter()
        .map(|path| {
            let rel = path.strip_prefix(&root).expect("under fixtures root");
            let id = rel.with_extension("").to_string_lossy().replace('\\', "/");
            Trial::test(format!("fixture::{id}"), move || {
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                fixture::run(&id, &text).map_err(Failed::from)
            })
        })
        .collect();
    trials.extend(self_tests());
    libtest_mimic::run(&args, trials).exit();
}

fn collect_toml(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_toml(&path, out);
        } else if path.extension().is_some_and(|e| e == "toml") {
            out.push(path);
        }
    }
}

fn check(ok: bool, msg: impl FnOnce() -> String) -> Result<(), Failed> {
    if ok { Ok(()) } else { Err(msg().into()) }
}

/// Assert that `fixture::run` fails with a message containing every needle.
fn expect_rejected(id: &str, text: &str, needles: &[&str]) -> Result<(), Failed> {
    match fixture::run(id, text) {
        Ok(()) => Err(format!("fixture `{id}` passed but must fail").into()),
        Err(e) => check(needles.iter().all(|n| e.contains(n)), || {
            format!("error {e:?} lacks one of {needles:?}")
        }),
    }
}

const GETTER: &str = r#"
asm = """
    PUSH0
    CALLDATALOAD
    PUSH1 0xe0
    SHR
    PUSH4 0x18160ddd
    EQ
    PUSH @get
    JUMPI
    PUSH0
    DUP1
    REVERT
get: JUMPDEST
    PUSH0
    SLOAD
    PUSH0
    MSTORE
    PUSH1 0x20
    PUSH0
    RETURN
"""
"#;

fn self_tests() -> Vec<Trial> {
    vec![
        Trial::test("asm::round_trips_through_disassembler", || {
            let code = assemble(
                "start: JUMPDEST ; comment\n\
                 PUSH @end\n PUSH1 0x4\n PUSH 0x0001\n push32 0xff\n PUSH0\n\
                 .bytes 0xfe 0x00\nend:\n JUMPDEST\n PUSH3 @start",
            )?;
            let got: Vec<(usize, &str, String)> = disassemble(&code)
                .iter()
                .map(|i| (i.pc, i.opcode.name, hex::encode(&i.immediate)))
                .collect();
            let want = vec![
                (0, "JUMPDEST", String::new()),
                (1, "PUSH2", "002d".to_string()),
                (4, "PUSH1", "04".into()),
                (6, "PUSH2", "0001".into()),
                (9, "PUSH32", format!("{}ff", "00".repeat(31))),
                (42, "PUSH0", String::new()),
                (43, "INVALID", String::new()),
                (44, "STOP", String::new()),
                (45, "JUMPDEST", String::new()),
                (46, "PUSH3", "000000".into()),
            ];
            check(got == want, || format!("expected {want:?}\n got {got:?}"))
        }),
        Trial::test("asm::every_named_opcode_round_trips", || {
            for byte in 0..=255u8 {
                let op = evm_re::opcode::decode_opcode(byte);
                if op.name == "UNKNOWN" {
                    continue;
                }
                let src = if op.immediate_len > 0 {
                    format!("{} 0x{}", op.name, "ab".repeat(op.immediate_len.into()))
                } else {
                    op.name.to_string()
                };
                let code = assemble(&src)?;
                let insns = disassemble(&code);
                check(insns.len() == 1 && insns[0].opcode.byte == byte, || {
                    format!("`{src}` assembled to {}", hex::encode(&code))
                })?;
            }
            Ok(())
        }),
        Trial::test("asm::rejects_bad_input", || {
            for (src, needle) in [
                ("PUSH @nowhere", "undefined label `nowhere`"),
                ("FOO", "unknown mnemonic `FOO`"),
                ("PUSH1 0x0100", "does not fit in PUSH1"),
                ("PUSH33 0x01", "unknown mnemonic"),
                // Implicit width comes from the literal, so it needs the same 32-byte cap.
                (
                    format!("PUSH 0x{}", "ab".repeat(33)).as_str(),
                    "PUSH takes at most 32",
                ),
                (
                    format!("PUSH 0x00{}", "ab".repeat(32)).as_str(),
                    "PUSH takes at most 32",
                ),
                (
                    format!("PUSH 0x{}", "ab".repeat(300)).as_str(),
                    "PUSH takes at most 32",
                ),
                ("a:\na:", "duplicate label `a`"),
                ("ADD 0x01", "takes no arguments"),
                ("PUSH1 12", "expected 0x-prefixed hex"),
                (".bytes 0xzz", "bad hex"),
            ] {
                match assemble(src) {
                    Ok(code) => return Err(format!("`{src}` assembled to {code:?}").into()),
                    Err(e) => check(e.contains(needle), || format!("`{src}`: {e}"))?,
                }
            }
            let max = assemble(&format!("PUSH 0x{}", "ab".repeat(32)))?;
            check(max == [&[0x7f][..], &[0xab; 32]].concat(), || {
                format!("{max:02x?}")
            })
        }),
        Trial::test("self_test::unknown_expect_key_fails", || {
            let text =
                format!("id = \"x/a\"\ndescription = \"d\"\n{GETTER}\n[expect]\nselectorz = []\n");
            expect_rejected("x/a", &text, &["unknown field `selectorz`"])
        }),
        Trial::test("self_test::unknown_top_level_key_fails", || {
            let text = format!(
                "id = \"x/a\"\ndescription = \"d\"\nbytecode = \"0x00\"\n{GETTER}\n\
                 [expect]\nselectors = [\"0x18160ddd\"]\n"
            );
            expect_rejected("x/a", &text, &["unknown field `bytecode`"])
        }),
        Trial::test("self_test::id_must_match_path", || {
            let text = format!(
                "id = \"dispatch/old-name\"\ndescription = \"d\"\n{GETTER}\n\
                 [expect]\nselectors = [\"0x18160ddd\"]\n"
            );
            expect_rejected(
                "dispatch/new-name",
                &text,
                &["set id = \"dispatch/new-name\""],
            )
        }),
        Trial::test("self_test::empty_expect_fails", || {
            let text = format!("id = \"x/a\"\ndescription = \"d\"\n{GETTER}\n[expect]\n");
            expect_rejected("x/a", &text, &["[expect] asserts nothing"])
        }),
        Trial::test("self_test::closed_known_gap_fails", || {
            let text = format!(
                "id = \"x/a\"\ndescription = \"d\"\n{GETTER}\n\
                 [expect]\nselectors = [\"0x18160ddd\"]\n\
                 [[known_gaps]]\nreason = \"unguarded getter is payable\"\n\
                 [known_gaps.expect]\nfunctions = [{{ selector = \"0x18160ddd\", mutability = \"payable\" }}]\n"
            );
            expect_rejected(
                "x/a",
                &text,
                &["known gap `unguarded getter is payable` now passes", "move"],
            )
        }),
        Trial::test("self_test::open_known_gap_passes", || {
            let text = format!(
                "id = \"x/a\"\ndescription = \"d\"\n{GETTER}\n\
                 [expect]\nselectors = [\"0x18160ddd\"]\n\
                 [[known_gaps]]\nreason = \"pretend it is pure\"\n\
                 [known_gaps.expect]\nfunctions = [{{ selector = \"0x18160ddd\", mutability = \"pure\" }}]\n"
            );
            fixture::run("x/a", &text).map_err(Failed::from)
        }),
        Trial::test("self_test::wrong_selector_prints_expected_and_got", || {
            let text = format!(
                "id = \"x/a\"\ndescription = \"d\"\n{GETTER}\n[expect]\nselectors = [\"0xa9059cbb\"]\n"
            );
            expect_rejected(
                "x/a",
                &text,
                &["selectors: expected [\"0xa9059cbb\"], got [\"0x18160ddd\"]"],
            )
        }),
        Trial::test("self_test::hex_and_asm_are_exclusive", || {
            let text = format!(
                "id = \"x/a\"\ndescription = \"d\"\nhex = \"0x00\"\n{GETTER}\n\
                 [expect]\nselectors = [\"0x18160ddd\"]\n"
            );
            expect_rejected("x/a", &text, &["exactly one of `hex` or `asm`"])
        }),
    ]
}
