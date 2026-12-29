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

/// Some imports give a file a name like this one in the build. No submission can have it.
#[test]
fn a_name_only_matters_if_the_contract_needs_the_file() {
    let odd = ("lib/../extra.sol", "library Extra {}");
    let project = input(&[TOKEN, odd]).to_string();
    let version = ["--compiler-version", "0.8.28"];
    // The stand-in prints its second output as long as the input has that file.
    let without = solc_output(CODE, &[TOKEN.0]);
    let dir = TempDir::new("unused-name", &without, &json!({}));
    dir.write("input.json", &project);
    let (submission, shown) = dir.submit("input.json", &version).unwrap();
    assert_eq!(names(&submission), [TOKEN.0]);
    assert!(shown.contains("files: 1 of 2"), "{shown}");

    let with = solc_output(CODE, &[TOKEN.0, odd.0]);
    for without in [json!({}), solc_output(OTHER_CODE, &[TOKEN.0])] {
        let dir = TempDir::new("needed-name", &without, &with);
        dir.write("input.json", &project);
        let error = dir.submit("input.json", &version).unwrap_err();
        assert!(
            error.contains("invalid source path \"lib/../extra.sol\""),
            "{error}"
        );
    }
}

#[test]
fn a_source_file_becomes_a_submission() {
    let output = |file: &str| {
        let mut output = solc_output(CODE, &[file]);
        let contract = output["contracts"][TOKEN.0].take();
        output["contracts"] = json!({ file: contract });
        output
    };
    let dir = TempDir::new("file", &output("Token.sol"), &json!({}));
    dir.write("Token.sol", TOKEN.1);
    let options = ["--compiler-version", "0.8.28", "--optimizer-runs", "9"];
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
    let error = dir.submit("input.json", &options).unwrap_err();
    assert!(error.contains("--contract"), "{error}");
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
    // Two contracts are none.
    let both = json!({"src/Token.vy": ["*"], "src/ledger.vy": ["*"]});
    let error = export(json!({"outputSelection": both})).unwrap_err();
    assert!(error.contains("--contract"), "{error}");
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
