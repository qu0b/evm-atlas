use super::*;

/// The outputs are those of real compilers.
#[test]
fn the_release_is_read_from_what_a_compiler_prints() {
    for (output, release) in [
        (
            "solc, the solidity compiler commandline interface\n\
             Version: 0.8.28+commit.7893614a.Linux.g++\n",
            Some("0.8.28"),
        ),
        (
            "solc, the solidity compiler commandline interface\n\
             Version: 0.5.3-nightly.2018.12.20+commit.245ec29c.Linux.g++\n",
            Some("0.5.3-nightly.2018.12.20"),
        ),
        ("0.3.10+commit.91361694\n", Some("0.3.10")),
        ("0.4.1b4+commit.4507d2a6\n", Some("0.4.1b4")),
        // Nothing to compare with, so this says nothing about the compiler.
        ("", None),
        ("Version:", None),
        ("GNU bash, version 5.2.21(1)-release", None),
        ("42", None),
        ("..", None),
    ] {
        assert_eq!(printed_release(output), release, "{output:?}");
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
            _ => compile_submission_with_solc(submission, compilers, |_| true),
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
            // The stand-in for the old version has output for everything, but not a valid one.
            let contents = [NO_OUTPUT.to_string(), errors("vyper-0.3.10")];
            for (content, answers) in contents.iter().zip([version == "0.4.10", true]) {
                let submission = submission(language, version, content);
                for (prints, rejected) in [
                    (Some(own), true),
                    // A wrapper may not support `--version`, or print something else.
                    (None, true),
                    (Some("broken"), answers),
                    (Some(other), false),
                ] {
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

        // Not made for this machine, or never finished downloading.
        fs::write(root.join("solc-0.8.27"), "").unwrap();
        let (is_rejected, reason) = is_rejected(&submission("solidity", "0.8.27", ""), &root);
        assert!(!is_rejected, "{reason}");
        assert!(reason.contains("not even with --version"), "{reason}");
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
