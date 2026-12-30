use super::*;

/// The outputs are those of real compilers.
#[test]
fn the_version_is_read_from_what_a_compiler_prints() {
    for (output, version) in [
        (
            "solc, the solidity compiler commandline interface\n\
             Version: 0.8.28+commit.7893614a.Linux.g++\n",
            Some("0.8.28+commit.7893614a.Linux.g++"),
        ),
        (
            "solc, the solidity compiler commandline interface\n\
             Version: 0.5.3-nightly.2018.12.20+commit.245ec29c.Linux.g++\n",
            Some("0.5.3-nightly.2018.12.20+commit.245ec29c.Linux.g++"),
        ),
        (
            "solar 0.3.1+commit.a849fe3d\nSolidity Version: 0.8.39\n\
             Solc-Compatible Version: 0.8.39+commit.a849fe3d.solar.0.3.1\n\
             Build Profile: dist\n",
            Some("0.8.39+commit.a849fe3d.solar.0.3.1"),
        ),
        (
            "Version: 0.2.1-91a6b35f/.-Emscripten/clang/int linked to libethereum-\n",
            Some("0.2.1-91a6b35f/.-Emscripten/clang/int"),
        ),
        ("0.3.10+commit.91361694\n", Some("0.3.10+commit.91361694")),
        ("0.4.1b4+commit.4507d2a6\n", Some("0.4.1b4+commit.4507d2a6")),
        // Nothing to compare with, so this says nothing about the compiler.
        ("", None),
        ("Version:", None),
        ("GNU bash, version 5.2.21(1)-release", None),
        ("42", None),
        ("..", None),
    ] {
        assert_eq!(printed_version(output), version, "{output:?}");
    }
}

/// What real compilers print, and the versions that Sourcify has for contracts compiled with them.
#[test]
fn a_release_is_recognized_in_every_spelling() {
    let same = [
        (
            "0.8.28+commit.7893614a.Linux.g++",
            "v0.8.28+commit.7893614a",
        ),
        ("0.8.28+commit.7893614a", " 0.8.28 "),
        ("0.1.0beta16+commit.5e4a94a", "0.1.0-beta.16+commit.5e4a94a"),
        ("0.1.0beta17", "0.1.0b17"),
        ("0.4.1b4+commit.4507d2a6", "0.4.1-beta.4"),
        ("0.4.0rc6", "0.4.0-rc.6"),
        (
            "0.5.3-nightly.2018.12.20+commit.245ec29c.Linux.g++",
            "0.5.3-nightly.2018.12.20+commit.245ec29c",
        ),
        // Before 0.4.0. Some builds do not know their commit.
        ("0.1.3-0/.-/clang/int", "0.1.3+commit.028f561d"),
        (
            "0.3.6-3fc68da5/Release-Emscripten/clang",
            "0.3.6+commit.3fc68da",
        ),
        ("0.3.6-3fc68da5/Release-Linux/g++/Interpreter", "0.3.6"),
        (
            "0.3.5-48238c9f/Release-Emscripten/clang/Interpreter",
            "0.3.5-nightly.2016.7.1+commit.48238c9",
        ),
        (
            "0.8.39+commit.a849fe3d.solar.0.3.1",
            "0.8.39+commit.a849fe3d.solar.0.3.1",
        ),
    ];
    for (printed, wants) in same {
        assert!(is_release(printed, wants), "{printed} is {wants}");
    }
    let different = [
        ("0.8.28+commit.7893614a", "0.8.2"),
        ("0.8.2+commit.661d1103", "0.8.28"),
        ("0.1.0beta17", "0.1.0-beta.16"),
        ("0.1.0beta17", "0.1.0"),
        ("0.1.0", "0.1.0-beta.17"),
        ("0.1.0b1", "0.1.0a1"),
        ("0.4.0rc6", "0.4.0b6"),
        // The same digits, in other places.
        ("0.2.0-nightly.2016.1.13", "0.2.0-nightly.2016.11.3"),
        ("0.1.13", "0.11.3"),
        ("0.3.6-3fc68da5/Release-Linux/g++", "0.3.5+commit.5f97274a"),
        (
            "0.3.5-0/Release-Emscripten/clang",
            "0.3.5-nightly.2016.7.1+commit.48238c9",
        ),
        (
            "0.3.5-5f97274a/Release-Linux/g++",
            "0.3.5-nightly.2016.7.1+commit.48238c9",
        ),
        ("0.3.5-48238c9f/Release-Linux/g++", "0.3.5-nightly.2016.7.1"),
        (
            "0.3.5-48238c9f/Release-Linux/g++",
            "0.3.5-nightly.2016.7.1+commit.",
        ),
        // Too short to tell two commits apart.
        (
            "0.3.5-48238c9f/Release-Linux/g++",
            "0.3.5-nightly.2016.7.1+commit.48238c",
        ),
        // Two compilers that are compatible, and two versions of one of them.
        (
            "0.8.39+commit.12345678",
            "0.8.39+commit.a849fe3d.solar.0.3.1",
        ),
        (
            "0.8.39+commit.a849fe3d.solar.0.3.1",
            "0.8.39+commit.12345678",
        ),
        (
            "0.8.38+commit.e7a91fc7.solar.0.3.0",
            "0.8.38+commit.a2b44354.solar.0.3.0-dev",
        ),
        // solc before 0.4.0 prints another form.
        (
            "0.3.6-3fc68da5/Release-Emscripten/clang",
            "0.3.6+commit.3fc68da.solar.0.3.1",
        ),
        ("", "0.8.28"),
    ];
    for (printed, wants) in different {
        assert!(!is_release(printed, wants), "{printed} is not {wants}");
    }
}

#[test]
fn the_language_and_version_tell_which_compiler_it_is() {
    for (language, version, name) in [
        ("solidity", "0.8.28", "solc"),
        ("Solidity", "0.8.28+commit.7893614a", "solc"),
        ("solidity", "0.8.39+commit.a849fe3d.solar.0.3.1", "solar"),
        ("Vyper", "0.3.10+commit.91361694", "vyper"),
        // Nothing runs for it, so nothing is known.
        ("fe", "26.1.0", "said"),
    ] {
        let submission: SubmissionBundle = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "codehash": "", "submitter": "a", "license": "MIT",
            "language": language, "compiler": "said", "compiler_version": version, "sources": {},
        }))
        .unwrap();
        assert_eq!(submission.compiler_name(), name, "{language} {version}");
    }
}

#[test]
fn a_contract_name_without_a_file_names_no_file() {
    for (contract_name, file, name) in [
        (None, None, None),
        (Some("A"), None, Some("A")),
        (Some(":A"), None, Some("A")),
        (Some("a/B.sol:A"), Some("a/B.sol"), Some("A")),
        // Only an empty path is none. This one is a path that no source can have.
        (Some(" :A"), Some(" "), Some("A")),
        (
            Some("https://example.org/B.sol:A"),
            Some("https://example.org/B.sol"),
            Some("A"),
        ),
        (Some("B.sol:"), Some("B.sol"), Some("")),
    ] {
        let submission = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "codehash": "", "submitter": "alice", "license": "MIT",
            "language": "solidity", "compiler": "solc", "compiler_version": "0.3.6",
            "sources": {}, "contract_name": contract_name,
        }))
        .unwrap();
        assert_eq!(wanted_contract(&submission), (file, name));
    }
}

#[cfg(unix)]
mod with_fake_compiler {
    use super::*;
    use crate::verify::{
        SubmissionBundle, compile_submission_with_solc, compile_submission_with_vyper,
    };
    use serde_json::json;
    use std::os::unix::fs::symlink;

    const NO_OUTPUT: &str = "fail with message of length:3";

    fn submission(language: &str, version: &str, content: &str) -> SubmissionBundle {
        serde_json::from_value(json!({
            "schema_version": 1, "codehash": "", "submitter": "alice", "license": "MIT",
            "language": language, "compiler": "", "compiler_version": version,
            "sources": {"A.vy": content},
        }))
        .unwrap()
    }

    /// A directory with one compiler. `prints` is what it answers to `--version`.
    fn directory(root: &Path, file: &str, prints: Option<&str>) -> PathBuf {
        let _ = fs::remove_dir_all(root);
        fs::create_dir_all(root).unwrap();
        let name = file.split('-').next().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        symlink(fixtures.join(format!("fake-{name}.py")), root.join(file)).unwrap();
        if let Some(prints) = prints {
            fs::write(root.join("version"), prints).unwrap();
        }
        root.to_path_buf()
    }

    /// Whether the submission is blamed for a compilation that fails, and why it failed.
    fn is_rejected(submission: &SubmissionBundle, compilers: &Path) -> (bool, String) {
        let compile = match submission.language.as_str() {
            "vyper" => compile_submission_with_vyper(submission, compilers, |_| true),
            _ => compile_submission_with_solc(submission, compilers, &[]),
        };
        let err = compile.unwrap_err();
        (!err.is::<HostFault>(), format!("{err:#}"))
    }

    #[test]
    fn a_submission_is_only_rejected_by_a_compiler_that_works_and_has_its_version() {
        let root = std::env::temp_dir().join(format!("evm-atlas-fault-{}", std::process::id()));
        let errors = |compiler: &str| {
            json!({
                "compiler": compiler,
                "errors": [{"severity": "error", "message": "undeclared identifier"}],
            })
            .to_string()
        };
        for (language, file, version, own, other) in [
            (
                "solidity",
                "solc-0.8.26",
                "v0.8.26+commit.8a97fa7a",
                "Version: 0.8.26+commit.8a97fa7a.Linux.g++",
                "Version: 0.8.28+commit.7893614a.Linux.g++",
            ),
            // Runs without `--standard-json`.
            (
                "solidity",
                "solc-0.4.10",
                "0.4.10",
                "Version: 0.4.10+commit.f0d539ae.Linux.g++",
                "Version: 0.4.11+commit.68ef5810.Linux.g++",
            ),
            (
                "vyper",
                "vyper-0.3.10",
                "0.3.10+commit.91361694",
                "0.3.10+commit.91361694",
                "0.3.9+commit.66b96705",
            ),
        ] {
            for has_output in [false, true] {
                // The stand-in for the old version has output for everything, but not a valid one.
                let answers = has_output || version == "0.4.10";
                for (prints, names, rejected) in [
                    (Some(own), "vyper-0.3.10", true),
                    // A wrapper may not support `--version`, or print something else.
                    (None, "vyper-0.3.10", true),
                    (Some("broken"), "vyper-0.3.10", answers),
                    // Vyper names its release next to its errors as well.
                    (Some(other), "vyper-0.3.9", false),
                ] {
                    let content = match has_output {
                        true => errors(names),
                        false => NO_OUTPUT.to_string(),
                    };
                    let submission = submission(language, version, &content);
                    let compilers = directory(&root, file, prints);
                    let (is_rejected, reason) = is_rejected(&submission, &compilers);
                    let case = format!("{file}, {content:.20}, prints {prints:?}: {reason}");
                    assert_eq!(is_rejected, rejected, "{case}");
                    if prints == Some(other) {
                        assert!(reason.contains(" is 0."), "{case}");
                    } else if !rejected {
                        // What it says about itself is the more useful message.
                        assert!(reason.contains("does not start"), "{case}");
                    }
                }
            }
        }

        // Vyper has already said that it is another release, so it does not matter if it can be asked.
        let submission_of = |names| submission("vyper", "0.3.10", &errors(names));
        for (names, rejected) in [("vyper-0.3.10", true), ("vyper-0.3.9", false)] {
            let compilers = directory(&root, "vyper-0.3.10", None);
            let (is_rejected, reason) = is_rejected(&submission_of(names), &compilers);
            assert_eq!(is_rejected, rejected, "{names}: {reason}");
        }

        // Not made for this machine, or never finished downloading.
        fs::write(root.join("solc-0.8.27"), "").unwrap();
        let (is_rejected, reason) = is_rejected(&submission("solidity", "0.8.27", ""), &root);
        assert!(!is_rejected, "{reason}");
        assert!(reason.contains("not even with --version"), "{reason}");
        let _ = fs::remove_dir_all(&root);
    }

    /// Solar has the release numbers of solc. Taking one for the other would reject good sources.
    #[test]
    fn solar_and_solc_can_be_in_one_directory() {
        let root = std::env::temp_dir().join(format!("evm-atlas-solar-{}", std::process::id()));
        let compiled = |version: &str| {
            let metadata = json!({"compiler": {"version": version}}).to_string();
            let object = json!({"object": "6001", "linkReferences": {}});
            let contract = json!({"metadata": metadata, "evm": {"deployedBytecode": object}});
            json!({"sources": {"A.vy": {}}, "contracts": {"A.vy": {"A": contract}}}).to_string()
        };
        let (solc, solar) = (
            "0.8.39+commit.12345678",
            "0.8.39+commit.a849fe3d.solar.0.3.1",
        );
        for (version, file, other) in [
            (solar, "solar-0.8.39", "solc-0.8.39"),
            (solc, "solc-0.8.39", "solar-0.8.39"),
        ] {
            let submission = submission("solidity", version, &compiled(version));
            let compilers = directory(&root, "solc-0.8.39", None);
            fs::rename(compilers.join("solc-0.8.39"), compilers.join(file)).unwrap();
            let result = compile_submission_with_solc(&submission, &compilers, &[]).unwrap();
            assert_eq!(result.compiler_version, version);
            // The other one is not used instead.
            fs::rename(compilers.join(file), compilers.join(other)).unwrap();
            let (is_rejected, reason) = is_rejected(&submission, &compilers);
            assert!(
                !is_rejected && reason.contains(file.split('-').next().unwrap()),
                "{reason}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Nobody can make a compiler look broken by what they submit.
    #[test]
    fn a_submission_that_makes_the_compiler_fail_is_rejected() {
        let solc = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py");
        for content in [
            json!({"signal": [6, "/"]}).to_string(),
            json!({"signal": [11, "/"]}).to_string(),
            NO_OUTPUT.to_string(),
            "no JSON".to_string(),
            String::new(),
        ] {
            let (is_rejected, reason) =
                is_rejected(&submission("solidity", "0.8.26", &content), &solc);
            assert!(is_rejected, "{content}: {reason}");
        }
    }
}
