//! `new-submission` makes a file that the unchanged promoter accepts from what a build tool has.
//!
//! The stand-in compiler prints one of two outputs: the second one if its input names `extra.sol`.
#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const CODE: &str = "6001600255600035600055";
const OTHER_CODE: &str = "6001600355600035600055";
const ADDRESS: &str = "0x1111111111111111111111111111111111111111";

struct TempDir(PathBuf);

impl TempDir {
    /// A catalog with one contract, and a compiler that prints `output`, or `with_extra`.
    fn new(tag: &str, output: &Value, with_extra: &Value) -> Self {
        let name = format!("evm-atlas-new-submission-{tag}-{}", std::process::id());
        let dir = Self(std::env::temp_dir().join(name));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        let row = json!({"address": ADDRESS, "bytecode": format!("0x{CODE}"), "block_number": 1});
        dir.write("rows.jsonl", &row.to_string());
        let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
        let (plain, extra) = (
            dir.write("plain.json", &output.to_string()),
            dir.write("extra.json", &with_extra.to_string()),
        );
        let compiler = format!(
            "#!/bin/sh\ninput=$(cat)\ncase $input in *extra.sol*) cat '{}';; *) cat '{}';; esac\n",
            extra.display(),
            plain.display()
        );
        let compiler = dir.write("compiler", &compiler);
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn write(&self, file: &str, content: &str) -> PathBuf {
        let path = self.0.join(file);
        fs::write(&path, content).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    /// Runs `new-submission`, and returns what it wrote and printed, or its error.
    fn submit(&self, input: &str, more: &[&str]) -> Result<(Value, String), String> {
        let out = self.0.join("staging/alice/bundles/token.json");
        let _ = fs::remove_file(&out);
        let mut args = vec!["new-submission", input, "--db", "atlas.db"];
        args.extend(["--submitter", "alice", "--license", "MIT"]);
        args.extend(["--out", out.to_str().unwrap()]);
        if !more.contains(&"--codehash") {
            args.extend(["--address", ADDRESS]);
        }
        if !more.contains(&"--vyper") {
            args.extend(["--solc", "./compiler"]);
        }
        args.extend(more);
        let done = self.run(&args);
        if done.status.success() {
            let written = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
            Ok((written, String::from_utf8(done.stdout).unwrap()))
        } else {
            assert!(!out.exists(), "a file was written in spite of the error");
            Err(String::from_utf8(done.stderr).unwrap())
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What solc prints for a contract whose metadata names `sources`.
fn solc_output(code: &str, sources: &[&str]) -> Value {
    let sources = Value::from_iter(sources.iter().map(|name| (*name, json!({}))));
    let metadata = json!({"compiler": {"version": "0.8.28+commit.7893614a"}, "sources": sources});
    json!({"contracts": {"src/Token.sol": {"Token": {
        "metadata": metadata.to_string(),
        "evm": {"deployedBytecode": {"object": code}},
    }}}})
}

/// The input that a build tool gives to the compiler.
fn input(files: &[(&str, &str)]) -> Value {
    let sources = files
        .iter()
        .map(|(name, content)| (*name, json!({"content": content})));
    json!({
        "language": "Solidity",
        "sources": Value::from_iter(sources),
        "settings": {
            "optimizer": {"enabled": true, "runs": 777},
            "remappings": ["math/=lib/math/"],
            "outputSelection": {"*": {"*": ["*"]}},
        },
    })
}

fn names(submission: &Value) -> Vec<&str> {
    let sources = submission["sources"].as_object().unwrap();
    sources.keys().map(String::as_str).collect()
}

const TOKEN: (&str, &str) = ("src/Token.sol", "contract Token {}");
const MATH: (&str, &str) = ("lib/math/Math.sol", "library Math {}");

#[test]
fn a_build_becomes_a_submission_that_is_promoted() {
    let right = solc_output(CODE, &[TOKEN.0, MATH.0]);
    let dir = TempDir::new("build", &right, &right);
    // A file of the same project that has nothing to do with the contract and must not be published.
    let other = ("src/Other.sol", "// SPDX-License-Identifier: UNLICENSED\n");
    let input = input(&[TOKEN, MATH, other]);
    let build = json!({"solcLongVersion": "0.8.28", "input": input, "output": {"contracts": {}}});
    dir.write("build-info.json", &build.to_string());

    let (submission, shown) = dir.submit("build-info.json", &[]).unwrap();
    assert_eq!(names(&submission), [MATH.0, TOKEN.0]);
    assert!(shown.contains("files: 2 of 3"), "{shown}");
    assert!(!shown.contains("Other"), "{shown}");
    assert!(shown.contains("not checked: the constructor"), "{shown}");
    let mut settings = input["settings"].clone();
    settings.as_object_mut().unwrap().remove("outputSelection");
    assert_eq!(submission["compiler_settings"], settings);
    assert_eq!(submission["compiler_version"], "0.8.28");
    assert_eq!(submission["compiler"], "solc");

    let promoted = dir.run(&[
        "dataset",
        "promote",
        "--staging",
        "staging",
        "--segments",
        "segments",
        "--index",
        "index",
        "--db",
        "atlas.db",
        "--solc",
        "./compiler",
        "--json",
    ]);
    let summary: Value = serde_json::from_slice(&promoted.stdout).unwrap();
    assert_eq!(summary["bundles_accepted"], 1, "{summary}");
    // What was written is what is published.
    let written = fs::read(dir.0.join("staging/alice/bundles/token.json")).unwrap();
    let digest = evm_store::verify::sha256_hex(&written);
    let published = dir.0.join(format!("segments/bundles/{digest}.json"));
    assert_eq!(fs::read(published).unwrap(), written);

    // The same with the input alone, which does not say which version it is for.
    dir.write("input.json", &input.to_string());
    let error = dir.submit("input.json", &[]).unwrap_err();
    assert!(error.contains("--compiler-version"), "{error}");
    let codehash = evm_store::verify::keccak256_hex(&hex::decode(CODE).unwrap());
    let options = ["--compiler-version", "0.8.28", "--codehash", &codehash];
    assert_eq!(dir.submit("input.json", &options).unwrap().0, submission);
}

/// Hardhat 3 gives the files other names in the input than everywhere else.
#[test]
fn a_contract_can_have_the_name_that_hardhat_shows() {
    let file = "project/src/Token.sol";
    let mut output = solc_output(CODE, &[file]);
    let contract = output["contracts"][TOKEN.0].take();
    output["contracts"] = json!({ file: contract });
    let dir = TempDir::new("hardhat", &output, &json!({}));
    let build = json!({
        "_format": "hh3-sol-build-info-1",
        "solcLongVersion": "0.8.28",
        "userSourceNameMap": {TOKEN.0: file},
        "input": input(&[(file, TOKEN.1)]),
    });
    dir.write("build-info.json", &build.to_string());
    let submit = |contract: &str| dir.submit("build-info.json", &["--contract", contract]);
    for (given, expected) in [
        ("src/Token.sol:Token", "project/src/Token.sol:Token"),
        ("project/src/Token.sol:Token", "project/src/Token.sol:Token"),
        ("Token", "Token"),
        (":Token", ":Token"),
    ] {
        let (submission, _) = submit(given).unwrap();
        assert_eq!(submission["contract_name"], expected);
    }
    let error = submit("Token.sol:Token").unwrap_err();
    let expected = r#"no file "Token.sol", only project/src/Token.sol"#;
    assert!(error.contains(expected), "{error}");
}

/// With `viaIR`, the code can depend on a file that the metadata does not name.
#[test]
fn a_file_that_only_changes_the_code_stays() {
    let names_token = |code| solc_output(code, &[TOKEN.0]);
    let dir = TempDir::new("extra", &names_token(OTHER_CODE), &names_token(CODE));
    let extra = ("src/extra.sol", "uint constant X = 1;");
    let build = json!({"solcLongVersion": "0.8.28", "input": input(&[TOKEN, extra])});
    dir.write("build.json", &build.to_string());
    let (submission, _) = dir.submit("build.json", &[]).unwrap();
    assert_eq!(names(&submission), [TOKEN.0, extra.0]);
}

/// If the code is another one with and without them, the other files of a project are still not needed.
#[test]
fn a_candidate_has_no_other_files_either() {
    // `totalSupply()` returns a constant. The compiler makes another one, so only the selector fits.
    let code = |n: u8| format!("5f3560e01c6318160ddd146011575f5ffd5b60{n:02x}5f5260205ff3");
    let names_token = |n| solc_output(&code(n), &[TOKEN.0]);
    let dir = TempDir::new("candidate", &names_token(2), &names_token(3));
    let row = json!({"address": "0x2222222222222222222222222222222222222222", "bytecode": code(1)});
    dir.write("rows.jsonl", &row.to_string());
    let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
    assert!(done.status.success(), "{done:?}");
    let extra = ("src/extra.sol", "contract Other {}");
    let build = json!({"solcLongVersion": "0.8.28", "input": input(&[TOKEN, extra])});
    dir.write("build.json", &build.to_string());
    let codehash = evm_store::verify::keccak256_hex(&hex::decode(code(1)).unwrap());
    let (submission, shown) = dir
        .submit("build.json", &["--codehash", &codehash])
        .unwrap();
    assert!(shown.contains("T3"), "{shown}");
    assert!(
        shown.contains("not checked: what the functions do"),
        "{shown}"
    );
    assert_eq!(names(&submission), [TOKEN.0]);
}

/// Whoever submits the source of somebody else has to know that they may. `--license` is what they say, and a
/// file without a license does not confirm it.
#[test]
fn files_without_a_license_are_counted() {
    let output = solc_output(CODE, &[TOKEN.0, MATH.0]);
    let dir = TempDir::new("no-license", &output, &output);
    for (of_token, of_math, without) in [("", "", 2), ("MIT", "", 1), ("MIT", "CC0-1.0", 0)] {
        let [token, math] = [(TOKEN, of_token), (MATH, of_math)].map(|((_, text), license)| {
            let line = format!("// SPDX-License-Identifier: {license}\n");
            format!("{}{text}", if license.is_empty() { "" } else { &line })
        });
        let input = input(&[(TOKEN.0, &token), (MATH.0, &math)]);
        let build = json!({"solcLongVersion": "0.8.28", "input": input});
        dir.write("build.json", &build.to_string());
        let (_, shown) = dir.submit("build.json", &[]).unwrap();
        let notice = format!("publish this as MIT, because {without} of 2 files name no license");
        assert_eq!(shown.contains(&notice), without > 0, "{shown}");
        assert_eq!(shown.contains("no license"), without > 0, "{shown}");
        let (_, json) = dir.submit("build.json", &["--json"]).unwrap();
        let json: Value = serde_json::from_str(&json).unwrap();
        let expected = if without > 0 {
            json!(without)
        } else {
            Value::Null
        };
        assert_eq!(json["files_without_license"], expected);
    }
}

/// Two functions that return a number: `totalSupply()` and `decimals()`.
fn two_functions(supply: u8, decimals: u8) -> String {
    format!(
        "5f3560e01c806318160ddd14601c578063313ce567146025575f5ffd\
         5b60{supply:02x}5f5260205ff35b60{decimals:02x}5f5260205ff3"
    )
}

/// Whoever writes a source for a contract that nobody has one for needs many attempts. The report only had
/// the first byte that differs, which is mostly a selector or the place of a jump.
#[test]
fn an_author_learns_where_the_code_is_another_one() {
    let code = two_functions;
    let start = |tag: &str, compiled: &str, via_ir: bool| {
        let mut output = solc_output(compiled, &[TOKEN.0]);
        // The compiler says how the functions are called in the source, one of them with a wrong type here.
        let metadata = &mut output["contracts"]["src/Token.sol"]["Token"]["metadata"];
        let mut with_abi: Value = serde_json::from_str(metadata.as_str().unwrap()).unwrap();
        with_abi["output"]["abi"] = json!([
            {"type": "function", "name": "supply", "inputs": []},
            {"type": "function", "name": "digits", "inputs": [{"type": "uint8 storage"}]},
        ]);
        *metadata = with_abi.to_string().into();
        let dir = TempDir::new(tag, &output, &output);
        let address = "0x2222222222222222222222222222222222222222";
        let row = json!({"address": address, "bytecode": code(1, 18)});
        dir.write("rows.jsonl", &row.to_string());
        let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
        let mut input = input(&[TOKEN]);
        input["settings"]["viaIR"] = via_ir.into();
        dir.write("input.json", &input.to_string());
        move |more: &[&str]| {
            let args = [
                "new-submission",
                "input.json",
                "--db",
                "atlas.db",
                "--address",
            ];
            let who = [
                "--submitter",
                "alice",
                "--license",
                "MIT",
                "--out",
                "out.json",
            ];
            let how = ["--compiler-version", "0.8.28", "--solc", "./compiler"];
            let done = dir.run(&[&args[..], &[address], &who, &how, more].concat());
            let text = |bytes| String::from_utf8(bytes).unwrap();
            (done.status.code(), text(done.stdout), text(done.stderr))
        }
    };

    // Accepted as a candidate, with one function that is not right yet.
    let run = start("compared", &code(1, 6), false);
    let (status, shown, _) = run(&[]);
    assert_eq!(status, Some(0), "{shown}");
    for line in [
        "compared with the contract, 30 of 31 instructions are the same",
        "functions, same instructions: 0x18160ddd",
        "functions, different: 0x313ce567",
        "at 0x0026, in your code at 0x0026, in 0x313ce567",
        "contract: PUSH1 0x12",
        "yours:    PUSH1 0x06",
    ] {
        assert!(shown.contains(line), "{line:?} is not in {shown}");
    }
    assert!(!shown.contains("settings of the compiler"), "{shown}");
    assert!(!shown.contains("mine-name"), "{shown}");
    let (_, json, _) = run(&["--json"]);
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["tier"], "candidate_compiled");
    let comparison = &json["comparison"];
    assert_eq!(comparison["same_functions"], json!(["0x18160ddd"]));
    assert_eq!(comparison["different_functions"], json!(["0x313ce567"]));
    assert_eq!(
        comparison["differences"][0]["target"],
        json!(["PUSH1 0x12"])
    );

    // Refused, because no selector is right. Then the author needs it most.
    let supply = &evm_store::verify::keccak256_hex(b"supply()")[2..10];
    let run = start(
        "compared-refused",
        &code(1, 6)
            .replace("313ce567", "11111111")
            .replace("18160ddd", supply),
        false,
    );
    let (status, shown, error) = run(&[]);
    assert_eq!(status, Some(1));
    assert!(
        error.contains("it would be rejected: bytecode mismatch"),
        "{error}"
    );
    for line in [
        "functions, only in the contract: 0x18160ddd 0x313ce567",
        &format!("functions, only in your code: 0x{supply}=supply() 0x11111111"),
        "0x18160ddd has the same instructions as your supply(), only the name is another one",
        "0x313ce567 is compared with your 0x11111111, because they are alike",
        "at 0x0026, in your code at 0x0026, in 0x313ce567",
        "If nobody knows the name of one: evm-atlas mine-name 0x18160ddd 'supply()'",
    ] {
        assert!(shown.contains(line), "{line:?} is not in {shown}");
    }
    let (status, json, error) = run(&["--json"]);
    assert_eq!(status, Some(1));
    assert!(error.contains("it would be rejected"), "{error}");
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["accepted"], false);
    assert_eq!(
        json["comparison"]["missing_functions"],
        json!(["0x18160ddd", "0x313ce567"])
    );
    let supply = format!("0x{supply}");
    assert_eq!(
        json["comparison"]["extra_names"],
        json!({&supply: "supply()"})
    );
    assert_eq!(
        json["comparison"]["other_names"],
        json!([
            {"target": "0x18160ddd", "compiled": supply, "signature": "supply()", "is_same": true, "same_percent": 100},
            {"target": "0x313ce567", "compiled": "0x11111111", "is_same": false, "same_percent": 85},
        ])
    );

    // The first draft of a function can have so little in common with it that nobody knows if it is meant.
    let draft = code(1, 6).replace("60065f5260205ff3", "3460015500000000");
    let draft = draft.replace("313ce567", "11111111");
    let run = start("compared-guess", &draft, false);
    let (_, shown, _) = run(&[]);
    for line in [
        "compared with the contract, 7 of 7 instructions are the same",
        "0x313ce567 is compared with your 0x11111111, but that is a guess: only 16 % of their instructions are the same",
        "yours:    CALLVALUE; PUSH1 0x01; SSTORE; STOP",
    ] {
        assert!(shown.contains(line), "{line:?} is not in {shown}");
    }
    // If that is so for all of them, there is no number to give.
    let draft = draft.replace("60015f5260205ff3", "3360025500000000");
    let run = start(
        "compared-guesses",
        &draft.replace("18160ddd", "22222222"),
        false,
    );
    let (_, shown, _) = run(&[]);
    let line = "compared with the contract, nothing is certain yet: no function has the same name";
    assert!(shown.starts_with(line), "{shown}");

    // The names matter more there.
    assert!(!shown.contains("viaIR"), "{shown}");
    let run = start(
        "compared-ir",
        &code(1, 18).replace("18160ddd", &supply[2..]),
        true,
    );
    let (_, shown, _) = run(&[]);
    assert!(shown.contains("With viaIR, a wrong name alone"), "{shown}");

    // As long as no function is ready for its name, there is no finished command.
    let run = start(
        "compared-early",
        &code(2, 6).replace("18160ddd", &supply[2..]),
        false,
    );
    let (_, shown, _) = run(&[]);
    for line in [
        "0x18160ddd is compared with your supply(), because they are alike",
        "evm-atlas mine-name SELECTOR 'NAME(TYPES)'",
    ] {
        assert!(shown.contains(line), "{line:?} is not in {shown}");
    }

    // The same code: nothing to compare.
    let run = start("compared-same", &code(1, 18), false);
    let (status, shown, _) = run(&[]);
    assert_eq!(status, Some(0));
    assert!(!shown.contains("compared with"), "{shown}");
    let (_, json, _) = run(&["--json"]);
    assert!(!json.contains("comparison"), "{json}");
}

/// An instruction alone does not say what to change. The compiler knows which part of the source each one
/// comes from, and only the comparison asks for that.
#[test]
fn an_author_learns_which_line_to_change() {
    const SOURCE: &str = "contract Token {\n    uint8 digits = 6; // \u{1b}[2J\n}\n";
    let dir = TempDir::new("lines", &json!({}), &json!({}));
    let address = "0x2222222222222222222222222222222222222222";
    let row = json!({"address": address, "bytecode": two_functions(1, 18)});
    dir.write("rows.jsonl", &row.to_string());
    let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
    assert!(done.status.success(), "{done:?}");
    let build = input(&[("src/Token.sol", SOURCE)]);
    dir.write("input.json", &build.to_string());

    // All of the code belongs to the contract, but for the number, which is the instruction 25.
    let output = |digits: u8| {
        let mut output = solc_output(&two_functions(1, digits), &[TOKEN.0]);
        output["sources"] = json!({TOKEN.0: {"id": 0}});
        output
    };
    let number = SOURCE.find('6').unwrap();
    let whole = SOURCE.len() - 1;
    let map = format!("0:{whole}:0:-:0{};{number}:1;0:{whole}", ";".repeat(24));
    let with_map = |digits: u8, map: &str| {
        let mut output = output(digits);
        let code = &mut output["contracts"][TOKEN.0]["Token"]["evm"]["deployedBytecode"];
        code["sourceMap"] = map.into();
        output
    };
    // Prints the second output, and notes that, if it is asked for a map.
    let run = |plain: &Value, asked: &Value, more: &[&str]| {
        dir.write("plain.json", &plain.to_string());
        dir.write("asked.json", &asked.to_string());
        let _ = fs::remove_file(dir.0.join("asked"));
        let files = dir.0.display();
        let compiler = format!(
            "#!/bin/sh\ncase $(cat) in *evm.deployedBytecode.sourceMap*) echo x >> '{files}/asked'; cat '{files}/asked.json';; \
             *) cat '{files}/plain.json';; esac\n"
        );
        dir.write("compiler", &compiler);
        let mut args = vec!["new-submission", "input.json", "--db", "atlas.db"];
        args.extend(["--address", address, "--submitter", "alice"]);
        args.extend(["--license", "MIT", "--out", "out.json"]);
        args.extend(["--compiler-version", "0.8.28", "--solc", "./compiler"]);
        args.extend(more);
        let done = dir.run(&args);
        let asked = fs::read_to_string(dir.0.join("asked")).unwrap_or_default();
        assert!(done.status.success(), "{done:?}");
        let shown = String::from_utf8(done.stdout).unwrap();
        (shown, asked.lines().count())
    };

    let (shown, asked) = run(&output(6), &with_map(6, &map), &[]);
    assert_eq!(asked, 1);
    let line = "yours:    PUSH1 0x06\n    source:   src/Token.sol:2:20: uint8 digits = 6; // \u{fffd}[2J\n";
    assert!(shown.contains(line), "{line:?} is not in {shown}");
    let (shown, _) = run(&output(6), &with_map(6, &map), &["--json"]);
    let json: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(
        json["comparison"]["differences"][0]["source"],
        json!({
            "file": "src/Token.sol",
            "line": 2,
            "column": 20,
            "text": "uint8 digits = 6; // \u{1b}[2J",
        })
    );

    // A compiler that knows no map, or that fails if it is asked for one: the comparison is there all the same.
    let failed = json!({"errors": [{"severity": "error", "message": "no such output"}]});
    for (asked_for, expected) in [(output(6), 1), (failed, 1)] {
        let (shown, asked) = run(&output(6), &asked_for, &[]);
        assert_eq!(asked, expected);
        assert!(shown.contains("yours:    PUSH1 0x06\n"), "{shown}");
        assert!(!shown.contains("source: "), "{shown}");
    }

    // The same code: there is nothing to explain, so nobody asks.
    let (shown, asked) = run(&output(18), &with_map(18, &map), &[]);
    assert_eq!((shown.contains("source: "), asked), (false, 0), "{shown}");
}

/// Another release of the compiler can write the same code. Only the metadata behind it is not the same then,
/// and it says which release made the contract.
#[test]
fn an_author_learns_which_release_made_the_contract() {
    let digest = |byte: &str| byte.repeat(32);
    let named = |byte: &str, release: &str| {
        format!(
            "a2646970667358221220{}64736f6c6343{release}0033",
            digest(byte)
        )
    };
    let code = two_functions(1, 18);
    let output = solc_output(&format!("{code}{}", named("11", "00081c")), &[TOKEN.0]);
    let dir = TempDir::new("release", &output, &output);
    dir.write("input.json", &input(&[TOKEN]).to_string());
    let shown_for = |contract: &str| {
        let row =
            json!({"address": "0x2222222222222222222222222222222222222222", "bytecode": contract});
        dir.write("rows.jsonl", &row.to_string());
        let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
        let codehash = evm_store::verify::keccak256_hex(&hex::decode(contract).unwrap());
        let args = ["--codehash", &codehash, "--compiler-version", "0.8.28"];
        dir.submit("input.json", &args).unwrap().1
    };
    let unnamed = format!("a165627a7a72305820{}0029", digest("22"));
    let cases = [
        (
            named("22", "000812"),
            "ipfs, solc 0.8.18",
            "Compile with release 0.8.18. If",
        ),
        (
            unnamed,
            "bzzr0",
            "Compile with release 0.4.7 to 0.5.8, which",
        ),
        (String::new(), "none", "the settings under `metadata`"),
    ];
    let elsewhere = "They are in another order, or there is something else";
    for (metadata, in_words, advice) in cases {
        let shown = shown_for(&format!("{code}{metadata}"));
        for line in [
            "31 of 31 instructions are the same",
            &format!("the metadata behind the code is another one\n    contract: {in_words}\n"),
            "    yours:    ipfs, solc 0.8.28\n",
            advice,
        ] {
            assert!(shown.contains(line), "{line:?} is not in {shown}");
        }
        assert!(!shown.contains(elsewhere), "{shown}");
    }

    // The same release and more code that no function gets to: the reason is not the metadata.
    let shown = shown_for(&format!("{code}fe00{}", named("22", "00081c")));
    assert!(shown.contains(elsewhere), "{shown}");
    assert!(!shown.contains("the metadata behind the code"), "{shown}");
    // The same metadata but for the digest of the source: this is the contract.
    let shown = shown_for(&format!("{code}{}", named("22", "00081c")));
    assert!(!shown.contains("compared with"), "{shown}");
}

/// The settings of a build can name directories of the machine that it ran on.
#[test]
fn no_directory_of_the_machine_is_published() {
    let right = solc_output(CODE, &[TOKEN.0]);
    let dir = TempDir::new("paths", &right, &right);
    let source = ("src/Token.sol", "import \"/abs/A.sol\"; contract Token {}");
    let write = |remappings: &[&str], libraries: Value| {
        let mut input = input(&[source]);
        input["settings"]["remappings"] = json!(remappings);
        input["settings"]["libraries"] = libraries;
        let build = json!({"solcLongVersion": "0.8.28", "input": input});
        dir.write("build.json", &build.to_string());
        dir.submit("build.json", &[]).unwrap()
    };
    // `/abs/` is in the source already, and the empty name of a file stands for every file.
    let used = ["math/=lib/math/", "lib/a:b/=lib/b/", "all=", "/abs/=lib/"];
    let unused = [
        "/srv/acme/:foo/=lib/foo/",
        "foo/=/srv/acme/foo/",
        "/srv/acme/=lib/",
        "foo/=../acme/foo/",
        "foo/=D:/acme/foo/",
        "foo/=file:///srv/acme/foo/",
        // solc splits at the first colon.
        "lib:/srv/acme/:foo/=lib/foo/",
        "foo/=D:\\acme\\foo\\",
        "D:\\acme\\:foo/=lib/foo/",
    ];
    let library = json!({"L": ADDRESS});
    let (submission, shown) = write(
        &[&used[..], &unused[..]].concat(),
        json!({"src/B.sol": library, "": library, "/srv/acme/B.sol": library}),
    );
    let settings = &submission["compiler_settings"];
    assert_eq!(settings["remappings"], json!(used));
    assert_eq!(
        settings["libraries"],
        json!({"src/B.sol": library, "": library})
    );
    assert!(!submission.to_string().contains("acme"), "{submission}");
    for text in unused.iter().chain(&["/srv/acme/B.sol"]) {
        assert!(
            shown.contains(&format!("this machine: {text}\n")),
            "{shown}"
        );
    }
    assert_eq!(shown.matches("this machine").count(), unused.len() + 1);

    // The form of metadata files.
    let flat = json!({"src/B.sol:L": ADDRESS, "/srv/acme/B.sol:L": ADDRESS});
    let (submission, _) = write(&[], flat);
    let settings = &submission["compiler_settings"];
    assert_eq!(settings["libraries"], json!({"src/B.sol:L": ADDRESS}));
}

/// Truffle, dapp, and others give the compiler names with the whole path.
#[test]
fn sources_can_have_absolute_names_in_the_build() {
    let output = solc_output(CODE, &[TOKEN.0, "node_modules/@math/Math.sol", "@oz/A.sol"]);
    let dir = TempDir::new("absolute", &output, &output);
    let build = |files: &[&str]| {
        let files: Vec<_> = files.iter().map(|name| (*name, "// a file\n")).collect();
        let mut input = input(&files);
        input["settings"]["remappings"] = json!(["@math/=/srv/acme/token/node_modules/@math/"]);
        input["settings"]["libraries"] = json!({"/srv/acme/token/src/Token.sol": {"L": ADDRESS}});
        let build = json!({"solcLongVersion": "0.8.28", "input": input});
        dir.write("build.json", &build.to_string());
    };
    let files = [
        "/srv/acme/token/node_modules/@math/Math.sol",
        "/srv/acme/token/src/Token.sol",
        "@oz/A.sol",
    ];
    build(&files);
    let contract = ["--contract", "/srv/acme/token/src/Token.sol:Token"];
    let (submission, shown) = dir.submit("build.json", &contract).unwrap();
    assert_eq!(
        names(&submission),
        ["@oz/A.sol", "node_modules/@math/Math.sol", TOKEN.0]
    );
    assert_eq!(submission["contract_name"], "src/Token.sol:Token");
    let settings = &submission["compiler_settings"];
    assert_eq!(
        settings["remappings"],
        json!(["@math/=node_modules/@math/"])
    );
    assert_eq!(settings["libraries"], json!({TOKEN.0: {"L": ADDRESS}}));
    assert!(!submission.to_string().contains("acme"), "{submission}");
    let line = "directory of this machine: /srv/acme/token/\n";
    assert_eq!(shown.matches(line).count(), 1, "{shown}");

    let promote = "dataset promote --staging staging --segments segments --index index \
                   --db atlas.db --solc ./compiler --json";
    let promoted = dir.run(&promote.split_whitespace().collect::<Vec<_>>());
    let summary: Value = serde_json::from_slice(&promoted.stdout).unwrap();
    assert_eq!(summary["bundles_accepted"], 1, "{summary}");

    // One of these names would be the name of another file.
    build(&[
        "/srv/acme/token/src/Token.sol",
        "/srv/acme/token/a.sol",
        "a.sol",
    ]);
    let error = dir.submit("build.json", &contract).unwrap_err();
    assert!(
        error.contains("invalid source path \"/srv/acme/token/"),
        "{error}"
    );
}

/// Only a file that is not published imports the directory, so its remapping goes with it.
#[test]
fn no_directory_stays_for_a_file_that_is_left_out() {
    let test = (
        "test/Token.t.sol",
        "import \"/srv/acme/A.sol\"; contract Test {}",
    );
    let mut input = input(&[TOKEN, test]);
    input["settings"]["remappings"] = json!(["math/=lib/math/", "/srv/acme/=lib/"]);
    // Until 0.4.13, the metadata names all files, and the verifier has to try which ones are needed.
    for version in ["0.8.28", "0.4.13"] {
        let mut output = solc_output(CODE, &[TOKEN.0]);
        let mut metadata = json!({"compiler": {"version": version}, "sources": {TOKEN.0: {}}});
        if version == "0.4.13" {
            metadata["sources"][test.0] = json!({});
        }
        output["contracts"][TOKEN.0]["Token"]["metadata"] = metadata.to_string().into();
        let dir = TempDir::new(&format!("dropped-{version}"), &output, &output);
        let build = json!({"solcLongVersion": version, "input": input});
        dir.write("build.json", &build.to_string());
        let (submission, shown) = dir.submit("build.json", &[]).unwrap();
        assert_eq!(names(&submission), [TOKEN.0], "{version}");
        let remappings = &submission["compiler_settings"]["remappings"];
        assert_eq!(remappings, &json!(["math/=lib/math/"]), "{version}");
        assert!(shown.contains("this machine: /srv/acme/=lib/\n"), "{shown}");
    }
}

/// A compiler that does not say which files it used has to run several times to find out. A license can
/// only decide after that.
#[test]
fn a_license_only_matters_if_the_contract_needs_the_file() {
    for (language, version) in [
        ("Solidity", "0.8.28"),
        ("Solidity", "0.4.13"),
        ("Vyper", "0.4.3"),
    ] {
        let is_vyper = language == "Vyper";
        let contract = if is_vyper { "src/Token.vy" } else { TOKEN.0 };
        let (needed, other) = ("src/extra.sol", "src/Other.sol");
        let mut artifact = json!({"evm": {"deployedBytecode": {"object": CODE}}});
        if !is_vyper {
            let mut sources = json!({contract: {}, needed: {}});
            if version == "0.4.13" {
                sources[other] = json!({});
            }
            let metadata = json!({"compiler": {"version": version}, "sources": sources});
            artifact["metadata"] = metadata.to_string().into();
        }
        let output = json!({
            "compiler": format!("vyper-{version}"),
            "contracts": {contract: {"Token": artifact}},
        });
        // Without the file that it needs, the stand-in has no contract.
        let dir = TempDir::new(&format!("license-{version}"), &json!({}), &output);
        let submit = |license_of_needed: &str| {
            let source = |license: &str| json!({"content": format!("{license}\n")});
            let gpl = "# SPDX-License-Identifier: GPL-3.0";
            let build = json!({"solcLongVersion": version, "input": {
                "language": language,
                "sources": {
                    contract: source("# import extra"),
                    needed: source(license_of_needed),
                    other: source(gpl),
                },
            }});
            dir.write("build.json", &build.to_string());
            let options = if is_vyper {
                &["--vyper", "./compiler"][..]
            } else {
                &[]
            };
            dir.submit("build.json", options)
        };
        let (submission, shown) = submit("# SPDX-License-Identifier: MIT").unwrap();
        assert_eq!(names(&submission), [contract, needed], "{version}");
        assert!(shown.contains("files: 2 of 3"), "{version}: {shown}");
        // The message is about the file that is in the way.
        let error = submit("# SPDX-License-Identifier: GPL-2.0").unwrap_err();
        assert!(error.contains("GPL-2.0"), "{version}: {error}");
        assert!(!error.contains("GPL-3.0"), "{version}: {error}");
    }
}

#[test]
fn a_source_file_becomes_a_submission() {
    let output = |file: &str, release: &str| {
        let mut output = solc_output(CODE, &[file]);
        let contract = output["contracts"][TOKEN.0].take();
        output["contracts"] = json!({ file: contract });
        let output = output.to_string().replace("0.8.28", release);
        serde_json::from_str::<Value>(&output).unwrap()
    };
    let dir = TempDir::new("file", &output("Token.sol", "0.8.17"), &json!({}));
    dir.write("Token.sol", TOKEN.1);
    let options = ["--compiler-version", "0.8.17", "--optimizer-runs", "9"];
    let path = dir.0.join("Token.sol");
    let made_by = ["--pass-name", "lift", "--model", "m", "--via-ir"];
    let (submission, _) = dir
        .submit(path.to_str().unwrap(), &[&options[..], &made_by].concat())
        .unwrap();
    assert_eq!(submission["sources"], json!({"Token.sol": TOKEN.1}));
    assert_eq!(submission["optimizer_runs"], 9);
    assert_eq!(submission["via_ir"], true);
    assert_eq!(submission["pass_name"], "lift");
    assert_eq!(submission["model"], "m");
    assert_eq!(submission.get("compiler_settings"), None);

    // This contract has no metadata. A later release writes none if it is told so, and whoever verifies the
    // submission has to know.
    dir.write("plain.json", &output("Token.sol", "0.8.28").to_string());
    let options = ["--compiler-version", "0.8.28", "--optimizer-runs", "9"];
    let (submission, _) = dir
        .submit("Token.sol", &[&options[..], &["--via-ir"]].concat())
        .unwrap();
    let settings = json!({
        "optimizer": {"enabled": true, "runs": 9},
        "viaIR": true,
        "metadata": {"appendCBOR": false, "bytecodeHash": "none"},
    });
    assert_eq!(submission["compiler_settings"], settings);
    assert_eq!(submission.get("optimizer_runs"), None);
    assert_eq!(submission["via_ir"], false);

    let vyper = json!({"compiler": "vyper-0.4.3", "contracts": {"Token.vy": {"Token": {
        "evm": {"deployedBytecode": {"object": format!("0x{CODE}")}},
    }}}});
    let dir = TempDir::new("vyper", &vyper, &json!({}));
    dir.write("Token.vy", "x: uint256\n");
    let options = ["--compiler-version", "0.4.3", "--vyper", "./compiler"];
    let (submission, _) = dir.submit("Token.vy", &options).unwrap();
    assert_eq!(submission["language"], "vyper");
    assert_eq!(submission["compiler"], "vyper");

    // Vyper does not say which files it used, so the verifier has to find out.
    let file = json!({"content": "x: uint256\n"});
    let input = json!({
        "language": "Vyper",
        "sources": {"Token.vy": file, "Other.vy": file},
        "settings": {"search_paths": [".", "/srv/acme", "lib"]},
    });
    dir.write("input.json", &input.to_string());
    // The one that is in the catalog, although `Other.vy` comes first.
    let (found, shown) = dir.submit("input.json", &options).unwrap();
    assert_eq!(found["contract_name"], "Token.vy:Token");
    assert_eq!(names(&found), ["Token.vy"]);
    assert!(shown.contains("files: 1 of 2"), "{shown}");
    let options = [
        &options[..],
        &["--contract", "Token", "--evm-version", "paris"],
    ]
    .concat();
    let version = dir
        .submit("Token.vy", &options)
        .map(|(s, _)| s["evm_version"].clone());
    assert_eq!(version, Ok(json!("paris")));
    let (submission, shown) = dir.submit("input.json", &options[..6]).unwrap();
    assert_eq!(names(&submission), ["Token.vy"]);
    assert!(shown.contains("files: 1 of 2"), "{shown}");
    let paths = &submission["compiler_settings"]["search_paths"];
    assert_eq!(paths, &json!([".", "lib"]));
}

/// Most contracts say which release made them, and it is the first one to try.
#[test]
fn the_contract_names_the_release_to_compile_with() {
    // `{"solc": 0.8.28}` behind the last instruction of the code.
    let code = format!("{CODE}00a164736f6c634300081c000a");
    let dir = TempDir::new("named", &solc_output(&code, &[TOKEN.0]), &json!({}));
    let ingest = |address: &str, code: &str| {
        let row = json!({"address": address, "bytecode": format!("0x{code}"), "block_number": 1});
        dir.write("named.jsonl", &row.to_string());
        let done = dir.run(&["ingest-jsonl", "named.jsonl", "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
    };
    let named = "0x2222222222222222222222222222222222222222";
    ingest(named, &code);
    dir.write("input.json", &input(&[TOKEN]).to_string());
    dir.write("Token.vy", "x: uint256\n");
    let submit_with = |solc: &str, file: &str, address: &str, more: &[&str]| {
        let out = dir.0.join("named.json");
        let _ = fs::remove_file(&out);
        let args = [
            &["new-submission", file, "--db", "atlas.db", "--address"][..],
            &[address, "--solc", solc, "--vyper", "./compiler"],
            &["--submitter", "alice", "--license", "MIT"],
            &["--out", "named.json", "--json"],
            more,
        ];
        let done = dir.run(&args.concat());
        let written = fs::read(&out).map(|json| serde_json::from_slice::<Value>(&json).unwrap());
        // Nothing but the report is in the output for scripts.
        if written.is_ok() {
            serde_json::from_slice::<Value>(&done.stdout).unwrap();
        }
        (written.ok(), String::from_utf8(done.stderr).unwrap())
    };
    let submit =
        |file: &str, address: &str, more: &[&str]| submit_with("./compiler", file, address, more);

    let (submission, notes) = submit("input.json", named, &[]);
    assert_eq!(submission.unwrap()["compiler_version"], "0.8.28");
    let note = "compiling with 0.8.28, the release that the contract names";
    assert!(notes.contains(note), "{notes}");

    // Whoever says it knows better, and so does the file of a build.
    let given = ["--compiler-version", "0.8.27"];
    let (submission, notes) = submit("input.json", named, &given);
    assert_eq!(submission, None);
    assert!(notes.contains("0.8.27") && !notes.contains(note), "{notes}");
    let build = json!({"solcLongVersion": "0.8.27", "input": input(&[TOKEN])});
    dir.write("build-info.json", &build.to_string());
    let (submission, notes) = submit("build-info.json", named, &[]);
    assert_eq!(submission, None);
    assert!(notes.contains("0.8.27") && !notes.contains(note), "{notes}");

    // A release of solc says nothing about one of Vyper, and some contracts name none. Then it is that of the
    // only compiler, if it says so.
    for (file, address) in [("Token.vy", named), ("input.json", ADDRESS)] {
        let (submission, notes) = submit(file, address, &[]);
        assert_eq!(submission, None);
        assert!(notes.contains("the contract names no release"), "{notes}");
        assert!(notes.contains("does not say which release"), "{notes}");
    }

    // Anybody can write anything behind the code, and with a directory of compilers the release becomes a part
    // of a path. This one names `0.8.28/../x`, with an escape sequence behind it.
    let release = "0.8.28/../x\u{1b}[2J";
    let cbor = [
        &b"\xa1\x64solc"[..],
        &[0x60 + release.len() as u8],
        release.as_bytes(),
    ]
    .concat();
    let len = [0, cbor.len() as u8];
    let hostile = "0x3333333333333333333333333333333333333333";
    let code = [&hex::decode(CODE).unwrap()[..], &[0], &cbor, &len].concat();
    ingest(hostile, &hex::encode(code));
    let (submission, notes) = submit_with(".", "input.json", hostile, &[]);
    assert_eq!(submission, None);
    let shown = "compiling with 0.8.28/../x\u{fffd}[2J, the release that the contract names";
    assert!(notes.contains(shown), "{notes:?}");
    assert!(notes.contains("invalid compiler_version"), "{notes:?}");
    assert!(!notes.contains('\u{1b}'), "{notes:?}");
}

/// Nobody knows how the contract was compiled: it names no release, and never says which settings.
#[test]
fn release_and_settings_are_found() {
    let output = |release: &str, code: &str| {
        let output = solc_output(code, &["Token.sol"]).to_string();
        let output = output.replace("src/Token.sol", "Token.sol");
        output.replace("0.8.28", release)
    };
    let dir = TempDir::new("search", &json!({}), &json!({}));
    fs::create_dir(dir.0.join("compilers")).unwrap();
    // Only 0.8.17 with 1,000 runs makes the code of the contract.
    for (release, code) in [("0.8.16", OTHER_CODE), ("0.8.17", CODE)] {
        let (right, wrong) = (
            dir.write(&format!("{release}.json"), &output(release, code)),
            dir.write("wrong.json", &output(release, "600760085500")),
        );
        let wrong_name = right.with_extension("wrong.json");
        fs::rename(wrong, &wrong_name).unwrap();
        let compiler = format!(
            "#!/bin/sh\ncase $(cat) in *'\"runs\":1000}}'*) cat '{}';; *) cat '{}';; esac\n",
            right.display(),
            wrong_name.display()
        );
        let compiler = dir.write(&format!("compilers/solc-{release}"), &compiler);
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    }
    dir.write("Token.sol", TOKEN.1);
    let submit = |file: &str, more: &[&str]| {
        let out = dir.0.join("found.json");
        let _ = fs::remove_file(&out);
        let address = ["--address", ADDRESS];
        let is_given = more.contains(&"--address");
        let args = [
            &["new-submission", file, "--db", "atlas.db"][..],
            &["--solc", "compilers", "--submitter", "alice"],
            &["--license", "MIT", "--out", "found.json"],
            if is_given { &[] } else { &address },
            more,
        ];
        let done = dir.run(&args.concat());
        let written = fs::read(&out).map(|json| serde_json::from_slice::<Value>(&json).unwrap());
        let text = |bytes| String::from_utf8(bytes).unwrap();
        let code = done.status.code();
        (written.ok(), text(done.stdout), text(done.stderr), code)
    };

    let (submission, report, notes, _) = submit("Token.sol", &["--find-settings", "--json"]);
    let submission = submission.expect(&notes);
    assert_eq!(submission["compiler_version"], "0.8.17");
    assert_eq!(submission["optimizer_runs"], 1000);
    assert!(notes.contains("the contract names no release"), "{notes}");
    let options = "--compiler-version 0.8.17 --optimizer-runs 1000";
    assert!(notes.contains(&format!("(100 %): {options}\n")), "{notes}");
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["tier"], "bytecode_exact");
    let found = &report["found_settings"];
    assert_eq!(found["compiler_version"], "0.8.17");
    assert_eq!(found["optimizer_runs"], 1000);
    assert_eq!(found["alike_percent"], 100);

    // With these options there is nothing to search, and the result is the same.
    let options: Vec<&str> = options.split(' ').collect();
    let (again, _, notes, _) = submit("Token.sol", &options);
    assert_eq!(again.as_ref(), Some(&submission));
    assert!(!notes.contains("ways to compile"), "{notes}");
    // Without the option, only the release is searched, because it is needed. No release makes this code
    // without the optimizer, and nothing says that the settings were tried.
    let (none, shown, notes, _) = submit("Token.sol", &[]);
    assert_eq!(none, None);
    assert!(notes.contains("ways to compile"), "{notes}");
    assert!(!notes.contains("--optimizer-runs"), "{notes}");
    assert!(
        shown.contains("To try the usual ones: --find-settings"),
        "{shown}"
    );
    // Whoever has tried them learns nothing from that.
    let other = "0x4444444444444444444444444444444444444444";
    let row = json!({"address": other, "bytecode": "0x3050305030503050305000", "block_number": 1});
    dir.write("other.jsonl", &row.to_string());
    let done = dir.run(&["ingest-jsonl", "other.jsonl", "--db", "atlas.db"]);
    assert!(done.status.success(), "{done:?}");
    let (_, shown, notes, _) = submit("Token.sol", &["--find-settings", "--address", other]);
    assert!(notes.contains("ways to compile"), "{notes}");
    assert!(shown.contains("may be wrong"), "{shown}");
    assert!(!shown.contains("--find-settings"), "{shown}");

    // It is this or that, not both.
    for option in [&["--via-ir"][..], &["--optimizer-runs", "9"]] {
        let (_, _, notes, code) = submit("Token.sol", &[&["--find-settings"], option].concat());
        assert_eq!(code, Some(2), "{notes}");
    }
    dir.write("input.json", &input(&[TOKEN]).to_string());
    let (_, _, notes, _) = submit("input.json", &["--find-settings"]);
    assert!(notes.contains("nothing to find"), "{notes}");
}

/// A project has many contracts, and whoever only has an address does not know which one it is.
#[test]
fn the_contract_is_found_in_a_project() {
    let mut output = solc_output(CODE, &[TOKEN.0]);
    let math = solc_output(OTHER_CODE, &[MATH.0])["contracts"][TOKEN.0]["Token"].take();
    output["contracts"][MATH.0] = json!({"Math": math, "IMath": solc_output("", &[])});
    let dir = TempDir::new("project", &output, &json!({}));
    dir.write("input.json", &input(&[MATH, TOKEN]).to_string());
    let version = ["--compiler-version", "0.8.28"];
    let submit = |more: &[&str]| dir.submit("input.json", &[&version, more].concat());
    let (submission, report) = submit(&["--json"]).unwrap();
    assert_eq!(submission["contract_name"], "src/Token.sol:Token");
    assert_eq!(names(&submission), [TOKEN.0]);
    let report: Value = serde_json::from_str(&report).unwrap();
    let found = &report["found_settings"];
    assert_eq!(found["contract_name"], "src/Token.sol:Token");
    assert_eq!(found["alike_percent"], 100);
    // With the option from the note it is the same submission, and there is nothing to find.
    let (again, report) = submit(&["--json", "--contract", "src/Token.sol:Token"]).unwrap();
    assert_eq!(again, submission);
    assert!(!report.contains("found_settings"), "{report}");
    // Whoever says which one it is gets that one.
    let error = submit(&["--contract", "Math"]).unwrap_err();
    assert!(error.contains("it would be rejected"), "{error}");
    assert!(!error.contains("most like"), "{error}");
    // If there is none of this name, those that there are can be read. An interface has no code.
    let error = submit(&["--contract", "Tokn"]).unwrap_err();
    let missing = "there is no Tokn with code in the sources";
    assert!(error.contains(missing), "{error}");
    let names = "--contract can be lib/math/Math.sol:Math, src/Token.sol:Token\n";
    assert!(error.contains(names), "{error}");

    // No contract in the sources is this one, and the note shows it. The name is one word for a shell.
    let mut files = output["contracts"].take();
    files[TOKEN.0]["Token"]["evm"]["deployedBytecode"]["object"] = "00".into();
    let math = files[MATH.0].take();
    let odd = "it's $(x)/M.sol";
    let output = json!({"contracts": {TOKEN.0: files[TOKEN.0], odd: math}});
    let dir = TempDir::new("odd", &output, &json!({}));
    let sources = [(odd, MATH.1), TOKEN];
    dir.write("input.json", &input(&sources).to_string());
    let error = dir.submit("input.json", &version).unwrap_err();
    let note = "note: of the contracts in the sources, this one is most like the contract (";
    assert!(error.starts_with(note), "{error}");
    assert!(
        error.contains(r"%): --contract 'it'\''s $(x)/M.sol:Math'"),
        "{error}"
    );
}

/// Foundry gives interfaces to Vyper in a section of their own.
#[test]
fn an_interface_of_vyper_is_in_the_submission() {
    let output = json!({"compiler": "vyper-0.4.3", "contracts": {"src/Token.vy": {"Token": {
        "evm": {"deployedBytecode": {"object": format!("0x{CODE}")}},
    }}}});
    // The stand-in only knows the contract if it gets the file with the ABI.
    let dir = TempDir::new("interfaces", &json!({}), &output);
    let build = json!({
        "_format": "ethers-rs-sol-build-info-1",
        "solcLongVersion": "0.4.3",
        "input": {
            "language": "Vyper",
            "sources": {"src/Token.vy": {"content": "import extra\n"}},
            "interfaces": {
                "src/extra.sol.json": {"abi": []},
                "src/IUnused.vyi": {"content": "# nobody imports this\n"},
            },
            "settings": {"evmVersion": "cancun", "search_paths": ["", "src"]},
        },
    });
    dir.write("build-info.json", &build.to_string());
    let options = ["--vyper", "./compiler"];
    let (submission, _) = dir.submit("build-info.json", &options).unwrap();
    let sources = json!({"src/Token.vy": "import extra\n", "src/extra.sol.json": "[]"});
    assert_eq!(submission["sources"], sources);
    let settings = json!({"evmVersion": "cancun", "search_paths": ["", "src"]});
    assert_eq!(submission["compiler_settings"], settings);
}

/// It says which contract it is for and which version made it, and has some settings of 0.5 in a form that
/// Vyper does not read.
#[test]
fn what_vyper_exports_needs_no_more_options() {
    let output = json!({"compiler": "vyper-0.5.0b1", "contracts": {"src/Token.vy": {"Token": {
        "evm": {"deployedBytecode": {"object": format!("0x{CODE}")}},
    }}}});
    let dir = TempDir::new("solc_json", &output, &output);
    let export = |settings: Value| {
        let sources = json!({
            "src/Token.vy": {"content": "import ledger\n", "sha256sum": "00"},
            "src/ledger.vy": {"content": "# a module\n", "sha256sum": "00"},
        });
        let mut export = json!({
            "language": "Vyper",
            "sources": sources,
            "settings": {"outputSelection": {"src/Token.vy": ["*"]}, "search_paths": ["src"]},
            "compiler_version": "v0.5.0b1+commit.577d2534",
            "integrity": "00",
        });
        let given = settings.as_object().unwrap().clone();
        export["settings"].as_object_mut().unwrap().extend(given);
        dir.write("export.json", &export.to_string());
        dir.submit("export.json", &["--vyper", "./compiler"])
    };
    let (submission, _) = export(json!({
        "evmVersion": "cancun",
        "disable_static_exceptions": true,
        "venom_flags": {
            "level": "gas",
            "disable_inlining": true,
            "disable_cse": false,
            "disable_sccp": false,
            "disable_load_elimination": false,
            "disable_dead_store_elimination": false,
            "disable_algebraic_optimization": false,
            "disable_branch_optimization": false,
            "disable_assert_elimination": false,
            "disable_mem2var": false,
            "disable_simplify_cfg": false,
            "disable_remove_unused_variables": false,
            "inline_threshold": 15,
        },
    }))
    .unwrap();
    assert_eq!(submission["contract_name"], "src/Token.vy:Token");
    assert_eq!(submission["compiler_version"], "v0.5.0b1+commit.577d2534");
    let settings = json!({
        "evmVersion": "cancun",
        "search_paths": ["src"],
        "disableStaticExceptions": true,
        "venom": {
            "disableInlining": true,
            "disableCSE": false,
            "disableSCCP": false,
            "disableLoadElimination": false,
            "disableDeadStoreElimination": false,
            "disableAlgebraicOptimization": false,
            "disableBranchOptimization": false,
            "disableAssertElimination": false,
            "disableMem2Var": false,
            "disableSimplifyCFG": false,
            "disableRemoveUnusedVariables": false,
            "inlineThreshold": 15,
        },
    });
    assert_eq!(submission["compiler_settings"], settings);

    // Ignoring one would compile something else without a word.
    let error = export(json!({"venom_flags": {"disable_all": true}})).unwrap_err();
    assert!(error.contains("disable_all"), "{error}");
    // Two contracts are none, so the code says which one it is.
    let both = json!({"src/Token.vy": ["*"], "src/ledger.vy": ["*"]});
    let (submission, _) = export(json!({"outputSelection": both})).unwrap();
    assert_eq!(submission["contract_name"], "src/Token.vy:Token");
    let (submission, _) = export(json!({})).unwrap();
    let settings = json!({"search_paths": ["src"]});
    assert_eq!(submission["compiler_settings"], settings);
}

#[test]
fn nothing_is_written_that_would_not_be_accepted() {
    let right = solc_output(CODE, &[TOKEN.0]);
    let dir = TempDir::new("refused", &solc_output(OTHER_CODE, &[TOKEN.0]), &right);
    let version = ["--compiler-version", "0.8.28"];
    let refused = |content: Value, more: &[&str], reason: &str| {
        dir.write("input.json", &content.to_string());
        let options = [&version[..], more].concat();
        let error = dir.submit("input.json", &options).unwrap_err();
        assert!(error.contains(reason), "{reason:?} is not in {error}");
    };
    refused(
        input(&[TOKEN]),
        &[],
        "it would be rejected: bytecode mismatch",
    );
    let gpl = (TOKEN.0, "// SPDX-License-Identifier: GPL-3.0\n");
    refused(input(&[gpl]), &[], "GPL-3.0");
    let linked = json!({"language": "Solidity", "sources": {"A.sol": {"urls": ["ipfs://x"]}}});
    refused(linked, &[], "no content for \"A.sol\"");
    refused(
        json!({"language": "Yul", "sources": {"A.yul": {"content": "{}"}}}),
        &[],
        "\"yul\"",
    );
    // What Foundry writes without the option.
    let short = json!({"id": "1", "source_id_to_path": {"0": TOKEN.0}, "language": "Solidity"});
    refused(short, &[], "forge build --build-info");
    refused(json!([]), &[], "is no compiler input");
    let unknown = ["--codehash", "0x00"];
    refused(
        input(&[TOKEN]),
        &unknown,
        "atlas.db has no bytecode for 0x00",
    );
    refused(
        input(&[TOKEN]),
        &["--optimizer-runs", "1"],
        "optimizer_runs",
    );

    // It has the right code, but `promote` takes no bundle with so many values.
    let dir = TempDir::new("large", &right, &json!({}));
    let mut large = input(&[TOKEN]);
    large["settings"]["remappings"] = vec!["a=b"; 1 << 17].into();
    dir.write("input.json", &large.to_string());
    let error = dir.submit("input.json", &version).unwrap_err();
    assert!(error.contains("JSON values"), "{error}");
}
