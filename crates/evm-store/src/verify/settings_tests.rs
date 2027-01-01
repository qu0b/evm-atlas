//! The stand-in compiler writes the number of its release, each setting, and what the source says into the
//! code, so that each way to compile has its own.
use super::*;
use crate::verify::{keccak256_hex, sha256_hex, verify_project};
use serde_json::json;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

/// `// 0.8 | 1 2 3` is a source that only 0.8 compiles, to these numbers. With `| late` behind it, only the
/// code without the optimizer shows the release, and with `| later`, only that of 0.8.11 the EVM version as well.
/// `1 2 & 3 & -` are three contracts called A, B, and C, and the last one has no code. With `| creates`, each has
/// the digest of a contract that it creates. With this or with `| metadata`, there is metadata behind the code.
const COMPILER: &str = r#"#!/usr/bin/env python3
import hashlib, json, os, sys
release = os.path.basename(sys.argv[0]).split("-")[1]
if "--version" in sys.argv:
    print("Version: " + open(os.path.dirname(sys.argv[0]) + "/version").read())
    sys.exit()
job = json.loads(sys.stdin.read())
settings = job["settings"]
allowed, body = job["sources"]["A.sol"]["content"].strip("/ \n").split(" | ")[:2]
optimizer = settings["optimizer"]
runs = optimizer["runs"] if optimizer["enabled"] else 0
known = ["byzantium", "istanbul", "london", "paris", "shanghai"]
evm = settings.get("evmVersion", known[-1])
patch = int(release.split(".")[2])
with open(os.path.dirname(sys.argv[0]) + "/log", "a") as log:
    log.write(f"{release} {runs} {settings.get('evmVersion')} {settings.get('viaIR', False)}\n")
hides = job["sources"]["A.sol"]["content"].split()[-1]
def fail(message):
    print(json.dumps({"errors": [{"severity": "error", "message": message}]}))
    sys.exit()
if not release.startswith(allowed):
    fail("Source file requires different compiler version")
if evm not in known:
    fail("Invalid EVM version requested.")
if body == "typo":
    fail("Expected ';' but got '}'")
if hides == "deep" and not settings.get("viaIR"):
    fail("Stack too deep.")
if hides == "deeper" and not (settings.get("viaIR") and patch < 11):
    fail("Stack too deep.")
if hides == "chainid" and settings.get("evmVersion") != "istanbul":
    fail("chainid is only available for istanbul")
def push(number):
    return "60%02x" % number
# The same for all runs in between, as with a real compiler.
steps = sum(runs >= step for step in (1, 100, 1000, 100000))
# In some contracts, releases only differ if the optimizer is off, and EVM versions only in one release.
if hides in ("late", "later") and runs:
    patch = 198
if hides == "later" and patch != 11:
    evm = known[-1]
head = push(patch // 2) * 4 + push(16 + steps) * 4 + push(32 + known.index(evm)) * 4
head += push(48 + settings.get("viaIR", False)) * 4
def code(numbers):
    if numbers == "-":
        return ""
    code = head + "".join(map(push, map(int, numbers.split())))
    if hides == "fine":
        # As in a real contract, many decisions depend on the runs, and each one at another number.
        code += "".join(push(step % 251) + push(runs >= step) for step in range(510, 1000, 10))
    if hides == "creates":
        digest = hashlib.sha256(job["sources"]["A.sol"]["content"].encode()).hexdigest()
        code += "00a165627a7a72305820" + digest + "0029"
    code += "00"
    if hides == "old":
        # Up to 0.5.8, the digest covers the release, but nothing names it.
        return code + "a165627a7a72305820" + hashlib.sha256(release.encode()).hexdigest() + "0029"
    asked = settings.get("metadata", {})
    if hides not in ("creates", "metadata") or not asked.get("appendCBOR", True):
        return code
    # As solc does it: an INVALID in front, and the digest only if nobody turned it off.
    version = "64736f6c63430008%02x" % int(release.split(".")[2])
    if asked.get("bytecodeHash") == "none":
        return code + "fea1" + version + "000a"
    if asked.get("bytecodeHash") == "bzzr1":
        return code + "fea265627a7a72315820" + "99" * 32 + version + "0032"
    return code + "fea2646970667358221220" + "99" * 32 + version + "0033"
metadata = json.dumps({"compiler": {"version": release + "+commit.00000000"}, "sources": {"A.sol": {}}})
print(json.dumps({"contracts": {"A.sol": {
    name: {"metadata": metadata, "evm": {"deployedBytecode": {"object": code(numbers)}}}
    for name, numbers in zip("ABC", body.split(" & "))}}}))
"#;

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str, releases: &[&str]) -> Self {
        let name = format!("evm-atlas-settings-{tag}-{}", std::process::id());
        let dir = Self(std::env::temp_dir().join(name));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        let compiler = dir.0.join("compiler.py");
        fs::write(&compiler, COMPILER).unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        for release in releases {
            symlink(&compiler, dir.0.join(format!("solc-{release}"))).unwrap();
        }
        dir
    }

    fn compilers(&self) -> Compilers {
        Compilers {
            solc: Some(self.0.clone()),
            vyper: None,
        }
    }

    /// How often a compiler ran, and with what.
    fn log(&self) -> Vec<String> {
        let log = fs::read_to_string(self.0.join("log")).unwrap_or_default();
        log.lines().map(str::to_string).collect()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn push(number: u8) -> [u8; 2] {
    [0x60, number]
}

/// What the stand-in makes of `body`: half of its patch number, the step of the runs, the position of the EVM
/// version, and viaIR.
fn code(numbers: [u8; 4], body: &[u8]) -> Vec<u8> {
    let [patch, steps, evm, via_ir] = numbers;
    let head = [patch, 16 + steps, 32 + evm, 48 + via_ir];
    let head = head.iter().flat_map(|&number| [push(number); 4]).flatten();
    let body = body.iter().flat_map(|&number| push(number));
    head.chain(body).chain([0]).collect()
}

fn submission(target: &[u8], source: &str) -> SubmissionBundle {
    serde_json::from_value(json!({
        "schema_version": 1, "codehash": keccak256_hex(target), "submitter": "alice", "license": "MIT",
        "language": "solidity", "compiler": "", "compiler_version": "",
        "sources": {"A.sol": source},
    }))
    .unwrap()
}

const ALL: Unknown = Unknown {
    release: true,
    settings: true,
};
const RELEASES: [&str; 5] = ["0.7.6", "0.8.0", "0.8.10", "0.8.11", "0.8.20"];

/// Every setting is wrong at the start, and the source is a draft with one wrong number.
#[test]
fn release_and_settings_are_found_for_a_draft() {
    let dir = Directory::new("draft", &RELEASES);
    // 0.8.10 and 0.8.11 make the same code. 1,000 to 99,999 runs do as well.
    let target = code([5, 3, 1, 1], &[1, 2, 3, 4]);
    let mut draft = submission(&target, "// 0.8 | 1 2 9 4");
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!(found.compiler_version, "0.8.11");
    assert_eq!(found.equal_releases, ["0.8.10"]);
    assert_eq!(found.optimizer_runs, Some(1_000));
    assert_eq!(found.evm_version.as_deref(), Some("istanbul"));
    assert!(found.via_ir);
    // One wrong number of 21 instructions is in 3 of the 18 runs of each code.
    assert_eq!(found.alike_percent, 83);
    assert!(found.refused > 0, "{found:?}");
    // That is what will be verified.
    assert_eq!(draft.compiler_version, "0.8.11");
    assert_eq!(draft.optimizer_runs, Some(1_000));
    assert_eq!(draft.evm_version.as_deref(), Some("istanbul"));
    assert!(draft.via_ir);
    // No way is tried twice, and only a few of all.
    let mut log = dir.log();
    let runs = log.len();
    assert_eq!(runs, found.compiled + found.refused);
    log.sort();
    log.dedup();
    assert_eq!(log.len(), runs);
    assert!(runs < 100, "{runs}");
    // Other settings do not help a release that the sources are not for.
    let excluded = log.iter().filter(|run| run.starts_with("0.7.6 "));
    assert_eq!(excluded.count(), 1, "{log:?}");
}

/// All releases make the same code as long as the settings are wrong, so the first choice is one by chance.
#[test]
fn a_release_is_looked_for_again_with_better_settings() {
    let dir = Directory::new("again", &RELEASES);
    let target = code([5, 0, 1, 0], &[1, 2]);
    let mut draft = submission(&target, "// 0.8 | 1 2 3 | late");
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!(found.compiler_version, "0.8.11");
    assert_eq!(found.equal_releases, ["0.8.10"]);
    assert_eq!(found.optimizer_runs, None);
    assert_eq!(found.evm_version.as_deref(), Some("istanbul"));

    // The EVM version was tried with the wrong release at first, where it changes nothing.
    let mut draft = submission(&target, "// 0.8 | 1 2 3 | later");
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!(found.compiler_version, "0.8.11");
    assert_eq!(found.optimizer_runs, None);
    assert_eq!(found.evm_version.as_deref(), Some("istanbul"));
}

/// Some sources do not compile with the settings that most contracts have.
#[test]
fn a_source_can_need_a_setting() {
    let dir = Directory::new("needs", &RELEASES);
    let target = code([10, 2, 1, 1], &[1, 2]);
    for (needs, evm, via_ir) in [("deep", None, true), ("chainid", Some("istanbul"), false)] {
        let mut draft = submission(&target, &format!("// 0.8.20 | 1 2 3 | {needs}"));
        let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
        assert_eq!(found.compiler_version, "0.8.20");
        assert_eq!(found.optimizer_runs, Some(200));
        let expected = if needs == "deep" {
            Some("istanbul")
        } else {
            evm
        };
        assert_eq!(found.evm_version.as_deref(), expected, "{needs}");
        assert!(found.via_ir || !via_ir, "{needs}");
    }
}

/// The newest release answers for all that say the same. If a setting helps there, or if the stack is too deep,
/// an older one can still be the right one.
#[test]
fn an_older_release_can_need_a_setting() {
    let dir = Directory::new("older", &["0.8.10", "0.8.20"]);
    let target = code([5, 2, 1, 1], &[1, 2]);
    for needs in ["deep", "chainid", "deeper"] {
        let mut draft = submission(&target, &format!("// 0.8 | 1 2 3 | {needs}"));
        let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
        assert_eq!(found.compiler_version, "0.8.10", "{needs}");
        assert_eq!(found.evm_version.as_deref(), Some("istanbul"), "{needs}");
        assert!(found.via_ir, "{needs}");
    }
}

/// No setting repairs a typo. With solc, one of 99 releases is asked for that, and not each of them.
#[test]
fn a_typo_is_tried_with_all_settings_of_one_release() {
    let dir = Directory::new("typo", &RELEASES);
    let target = code([5, 2, 4, 0], &[1]);
    let mut draft = submission(&target, "// 0. | typo");
    let error = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap_err();
    let error = format!("{error:#}");
    let expected = "none of 22 ways to compile the sources works, this is what 0.8.20 says: ";
    assert!(error.starts_with(expected), "{error}");
    let mut log = dir.log();
    log.retain(|run| !run.starts_with("0.8.20 "));
    log.sort();
    let once = |release: &str| format!("{release} 200 None False");
    assert_eq!(log, ["0.7.6", "0.8.0", "0.8.10", "0.8.11"].map(once));
}

/// Any number of runs can be the right one, not only one of the list.
#[test]
fn runs_are_found_between_those_of_the_list() {
    let dir = Directory::new("runs", &["0.8.20"]);
    let steps = (510..1000).step_by(10);
    let steps = steps.flat_map(|step| [push((step % 251) as u8), push((690 >= step).into())]);
    let mut target = code([10, 2, 4, 0], &[1, 2]);
    target.pop();
    target.extend(steps.flatten().chain([0]));
    let mut draft = submission(&target, "// 0.8 | 1 3 | fine");
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    let runs = found.optimizer_runs.unwrap();
    assert!((690..700).contains(&runs), "{runs}");
    assert!(dir.log().len() < 70, "{}", dir.log().len());
}

/// Without the optimizer there are no runs, and the default of the EVM version stays unnamed.
#[test]
fn defaults_are_found_as_well() {
    let dir = Directory::new("defaults", &RELEASES);
    let target = code([0, 0, 4, 0], &[1, 2]);
    let mut draft = submission(&target, "// 0.8 | 1 2 3");
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!(found.compiler_version, "0.8.0");
    assert_eq!(found.equal_releases, [""; 0]);
    let settings = (found.optimizer_runs, found.via_ir, found.evm_version);
    assert_eq!(settings, (None, false, None));
}

/// The settings are wrong at first, and still the contract is the right one of several.
#[test]
fn the_contract_is_found_among_those_in_the_sources() {
    let dir = Directory::new("contract", &RELEASES);
    let target = code([5, 3, 1, 1], &[1, 2, 3, 4]);
    let source = "// 0.8 | 7 8 9 7 & 1 2 9 4 & -";
    let mut draft = submission(&target, source);
    let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!(found.contract_name.as_deref(), Some("A.sol:B"));
    assert_eq!(draft.contract_name.as_deref(), Some("A.sol:B"));
    assert_eq!(found.compiler_version, "0.8.11");
    assert_eq!(found.optimizer_runs, Some(1_000));
    assert_eq!(found.evm_version.as_deref(), Some("istanbul"));
    assert_eq!((found.via_ir, found.alike_percent), (true, 83));
    // The compiler gives all contracts at once.
    assert_eq!(dir.log().len(), found.compiled + found.refused);

    // If only the contract is unknown, one compilation is enough, and nothing else changes.
    let nothing_else = Unknown {
        release: false,
        settings: false,
    };
    let search = |source: &str, contract: Option<&str>| {
        let _ = fs::remove_file(dir.0.join("log"));
        let mut draft = submission(&target, source);
        draft.compiler_version = "0.8.11".into();
        (draft.optimizer_runs, draft.via_ir) = (Some(1_000), true);
        draft.contract_name = contract.map(Into::into);
        let found = find_settings(&mut draft, &target, &dir.compilers(), nothing_else);
        let found = found.map(|found| (found.contract_name, found.alike_percent));
        (found, draft.contract_name, dir.log().len())
    };
    let (found, used, runs) = search(source, None);
    // The EVM version is another one now, which is in 7 of the 18 runs, and the wrong number is in 3.
    assert_eq!(found.unwrap(), (Some("A.sol:B".into()), 44));
    assert_eq!((used.as_deref(), runs), (Some("A.sol:B"), 1));
    // The first one of two that are the same.
    let (found, ..) = search("// 0.8 | 7 & 1 2 & 1 2", None);
    assert_eq!(found.unwrap().0.as_deref(), Some("A.sol:B"));
    // There is nothing to say if there is only one, or if somebody has said it.
    let (found, used, _) = search("// 0.8 | 1 2 & -", None);
    assert_eq!((found.unwrap().0, used), (None, None));
    let (found, used, _) = search(source, Some("A"));
    assert_eq!((found.unwrap().0, used.as_deref()), (None, Some("A")));

    // The error is the one of the compiler, without a word about ways.
    let (found, ..) = search("// 0.8 | -", None);
    let error = format!("{:#}", found.unwrap_err());
    assert_eq!(error, "there is no contract with code in the sources");
    let (found, ..) = search(source, Some("Vualt"));
    let error = format!("{:#}", found.unwrap_err());
    assert_eq!(error, "there is no Vualt with code in the sources");
    let (found, ..) = search("// 0.8 | typo", None);
    let error = format!("{:#}", found.unwrap_err());
    assert!(error.starts_with("solc compilation failed"), "{error}");

    // No setting helps against a wrong name, but the names that there are can be read.
    fs::remove_file(dir.0.join("log")).unwrap();
    let mut draft = submission(&target, source);
    draft.contract_name = Some("Vualt".into());
    find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap_err();
    assert_eq!(dir.log().len(), RELEASES.len());
    draft.compiler_version = "0.8.11".into();
    let names = contract_names(&draft, &dir.compilers()).unwrap();
    assert_eq!(names, ["A.sol:A", "A.sol:B"]);
}

/// A contract that creates another one has its digest of the source, which is not the one of the target. To
/// know that it is one, the compiler has to run again.
#[test]
fn a_contract_that_creates_another_one_is_proven() {
    let dir = Directory::new("creates", &["0.8.20"]);
    let digest = |byte| [&b"\xa1\x65bzzr0\x58\x20"[..], &[byte; 32], &[0, 0x29, 0]].concat();
    let with_own = |kind: &str| {
        let own = [&[0xfe][..], &metadata(kind, 7)].concat();
        [&code([10, 2, 4, 0], &[1, 2])[..], &digest(7), &own].concat()
    };
    let target = with_own("ipfs");
    // What is compiled again has the same kind of metadata.
    let other = with_own("bzzr1");
    let mut draft = submission(&other, "// 0.8 | 1 2 | creates");
    let found = find_settings(&mut draft, &other, &dir.compilers(), ALL).unwrap();
    assert_eq!((found.compiled, found.alike_percent), (1, 100));
    fs::remove_file(dir.0.join("log")).unwrap();
    for (source, contract) in [("5 & 1 2 & 2 1", Some("A.sol:B")), ("1 2", None)] {
        let mut draft = submission(&target, &format!("// 0.8 | {source} | creates"));
        let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
        assert_eq!(found.contract_name.as_deref(), contract);
        assert_eq!((found.compiled, found.alike_percent), (1, 100), "{source}");
    }
    // Two more compilations for each source. Other code is not worth any.
    assert_eq!(dir.log().len(), 6);
    let mut draft = submission(&target, "// 0.8.20 | 5 & 1 3 | creates");
    draft.compiler_version = "0.8.20".into();
    let unknown = Unknown {
        release: false,
        settings: false,
    };
    find_settings(&mut draft, &target, &dir.compilers(), unknown).unwrap();
    assert_eq!(dir.log().len(), 7);
}

/// `# 1 2 | 3 4` is a contract with two functions, which both begin with the number of the release. 0.3.7 writes
/// the second one first, unless there are certain variables in its environment. Other files are no contracts. One
/// with `transient` in it needs another EVM version than the usual one, which 0.3.7 does not know, and one with
/// `@version` at its end is for a single release. An `immutable` in it is behind the code, and its value is unknown.
const VYPER: &str = r##"#!/usr/bin/env python3
import json, os, sys
directory = os.path.dirname(sys.argv[0])
release = os.path.basename(sys.argv[0]).split("-")[1]
with open(directory + "/log", "a") as log:
    log.write(f"{release} {sys.argv[1:]}\n")
if "--version" in sys.argv:
    print(release)
    sys.exit()
job = json.loads(sys.stdin.read())
[file] = job["settings"]["outputSelection"]
output = {"compiler": "vyper-" + release}
source = job["sources"][file]["content"]
evm = job["settings"].get("evmVersion", "shanghai")
version = source.split("@version ")[-1] if "@version" in source else release
if version != release:
    message = f'Version specification "{version}" is not compatible with compiler version "{release}"'
    output["errors"] = [{"severity": "error", "message": message}]
elif evm == "cancun" and release == "0.3.7":
    output["errors"] = [{"severity": "error", "message": "Invalid EVM version"}]
elif "transient" in source and evm != "cancun":
    message = "`transient` is not available pre-cancun"
    output["errors"] = [{"severity": "error", "message": message}]
elif source.startswith("# "):
    patch = release.split(".")[2]
    contract = source[2:].split("\n")[0]
    functions = [[patch, *function.split()] for function in contract.split("|")]
    if release == "0.3.7" and "ORDER_4" not in os.environ:
        functions.reverse()
    code = "".join("".join("60%02x" % int(n) for n in f) + "00" for f in functions)
    name = file.split("/")[-1].removesuffix(".vy")
    layout = {"code_layout": {"a": {"offset": 0, "length": 32}} if "immutable" in source else {}}
    output["contracts"] = {file: {name: {"evm": {"deployedBytecode": {"object": code}}, "layout": layout}}}
else:
    output["errors"] = [{"severity": "error", "message": "this is no contract"}]
print(json.dumps(output))
"##;

/// In a project of Vyper, each file can be the contract.
#[test]
fn the_contract_of_vyper_is_one_of_the_files() {
    let dir = Directory::new("vyper", &[]);
    for release in ["0.3.7", "0.3.10"] {
        let compiler = dir.0.join(format!("vyper-{release}"));
        fs::write(&compiler, VYPER).unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let compilers = Compilers {
        solc: None,
        vyper: Some(dir.0.clone()),
    };
    let search = |target: &[u8], files: &[(&str, &str)]| {
        let _ = fs::remove_file(dir.0.join("log"));
        let mut draft = submission(target, "");
        draft.language = "vyper".into();
        let files = files
            .iter()
            .map(|(file, text)| (file.to_string(), text.to_string()));
        draft.sources = files.collect();
        let found = find_settings(&mut draft, target, &compilers, ALL);
        found.map(|found| (found, draft, dir.log().len()))
    };
    let functions = |functions: [&[u8]; 2]| {
        let functions = functions.map(|body| {
            let body = [7].iter().chain(body).flat_map(|&number| push(number));
            body.chain([0]).collect::<Vec<u8>>()
        });
        functions.concat()
    };
    let project = [
        ("I.vy", "interface"),
        ("lib/Math.vy", "# 9 9 9 | 9 9 9"),
        ("Token.vy", "# 1 2 3 | 4 5 6"),
        ("notes.md", "# 1 2 3 | 4 5 6"),
    ];
    // The search does not look for the order of the functions, which is another one. It compiles each of three
    // files with each release, and the best one for each EVM version. No compiler starts again only to say which
    // release it is, not even for the interface, which is an error.
    let target = functions([&[1, 2, 3], &[4, 5, 6]]);
    let (found, submission, runs) = search(&target, &project).unwrap();
    assert_eq!(submission.contract_name.as_deref(), Some("Token.vy:Token"));
    assert_eq!(found.contract_name, submission.contract_name);
    assert_eq!(found.compiler_version, "0.3.7");
    assert_eq!(runs, 2 * 3 + EVM_VERSIONS.len());
    assert_eq!(runs, found.compiled + found.refused);
    // The verifier finds the order in the fifth compilation.
    let (used, report) = verify_project(&submission, &target, &compilers).unwrap();
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
    assert_eq!(used.sources.keys().collect::<Vec<_>>(), ["Token.vy"]);

    // A draft with a wrong number has the same length. A single file is not named.
    let mut target = functions([&[1, 2, 3], &[4, 5, 8]]);
    let (found, draft, runs) = search(&target, &project[2..]).unwrap();
    assert_eq!(found.compiler_version, "0.3.7");
    assert_eq!((found.contract_name, draft.contract_name), (None, None));
    assert_eq!(runs, 2 + EVM_VERSIONS.len());

    // A release that the source names is tried first, and there is nothing to find behind a proof. With a wrong number,
    // the others are asked once each, although the source is not for them.
    for release in target.chunks_exact_mut(9) {
        release[1] = 10;
    }
    let pinned = |body| format!("# 1 2 3 | 4 5 {body}\n# @version 0.3.10");
    let with_value = [&target[..], &[7; 32]].concat();
    for (target, body, expected) in [
        (&target, "8", 1),
        (&with_value, "8\na: immutable(uint256)", 1),
        (&target, "9", 2 + EVM_VERSIONS.len()),
    ] {
        let (found, _, runs) = search(target, &[("Token.vy", &pinned(body))]).unwrap();
        assert_eq!(found.compiler_version, "0.3.10");
        assert_eq!(runs, expected, "{body}");
    }

    // No EVM version helps against an error in the source, and each release would need a second for every one.
    let error = search(&target, &project[..1]).unwrap_err();
    assert!(
        format!("{error:#}").contains("this is no contract"),
        "{error:#}"
    );
    assert_eq!(dir.log().len(), 2);

    // Unless Vyper says that it is about the EVM version. Then all are tried, but only for this file.
    let mut target = functions([&[1, 2, 3], &[4, 5, 6]]);
    for release in target.chunks_exact_mut(9) {
        release[1] = 10;
    }
    let transient = ("Token.vy", "# 1 2 3 | 4 5 6\nx: transient(uint256)");
    let (found, draft, runs) = search(&target, &[project[0], transient]).unwrap();
    assert_eq!(found.compiler_version, "0.3.10");
    assert_eq!(draft.contract_name.as_deref(), Some("Token.vy:Token"));
    assert_eq!(draft.evm_version.as_deref(), Some("cancun"));
    assert_eq!(found.alike_percent, 100);
    assert_eq!((found.compiled, runs), (1, 2 * 2 + 2 * EVM_VERSIONS.len()));
    assert_eq!(runs, found.compiled + found.refused);
}

/// A release is given up for a file if it does not take it for a reason that no setting changes. One that has compiled
/// it takes it, whatever it says about another EVM version.
#[test]
fn a_release_is_only_given_up_if_nothing_helps() {
    let way = |release: &str, file: &str, evm_version| Way {
        file: Some(file.into()),
        release: release.into(),
        runs: None,
        via_ir: false,
        evm_version,
    };
    let mut draft = submission(&[], "");
    draft.language = "vyper".into();
    let compilers = Compilers {
        solc: None,
        vyper: None,
    };
    let given_up = |reason: &'static str, compiled: Option<Way>, next: Way| {
        let rating = Rating {
            proven: None,
            alike: 0,
        };
        let rated = compiled.map(|way| Rated {
            way,
            contract: None,
            rating,
        });
        let search = Search {
            submission: &draft,
            target: &[],
            compilers: &compilers,
            unknown: ALL,
            tried: HashSet::new(),
            rated: rated.into_iter().collect(),
            refused: vec![(way("0.3.10", "A", None), Error::msg(reason))],
        };
        search.is_refused_for_good(&next)
    };
    let next = || way("0.3.10", "A", Some("paris"));
    let wrong = "Storage variable 'totl' has not been declared";
    assert!(given_up(wrong, None, next()));
    assert!(!given_up(
        "`transient` is not available pre-cancun",
        None,
        next()
    ));
    assert!(!given_up(wrong, None, way("0.3.10", "B", None)));
    assert!(!given_up(wrong, None, way("0.3.9", "A", None)));
    assert!(!given_up(
        wrong,
        Some(way("0.3.10", "A", Some("london"))),
        next()
    ));
    assert!(given_up(wrong, Some(way("0.3.10", "B", None)), next()));
}

/// Nothing is left to find once the code is the same.
#[test]
fn a_proof_ends_the_search() {
    let dir = Directory::new("proof", &RELEASES);
    let target = code([10, 2, 4, 0], &[1, 2]);
    let mut right = submission(&target, "// 0. | 1 2");
    let found = find_settings(&mut right, &target, &dir.compilers(), ALL).unwrap();
    assert_eq!((found.compiled, found.alike_percent), (5, 100));
    assert_eq!(found.compiler_version, "0.8.20");
    assert_eq!(dir.log().len(), 5);
}

/// Two releases can make the same instructions, and only the digest behind them shows which one it was. So the one
/// that the source names is tried first, but the search only ends there if nothing is different.
#[test]
fn a_release_that_the_source_names_can_be_another_one() {
    let releases = ["0.5.1", "0.5.6", "0.5.7", "0.5.8"];
    let dir = Directory::new("named", &releases);
    for (made_by, runs) in [("0.5.6", releases.len()), ("0.5.7", 1)] {
        let digest = hex::decode(sha256_hex(made_by.as_bytes())).unwrap();
        let behind = [&b"\xa1\x65bzzr0\x58\x20"[..], &digest, &[0, 0x29]].concat();
        let target = [&code([3, 2, 4, 0], &[1, 2])[..], &behind].concat();
        let mut right = submission(&target, "// 0. | 1 2 | ^0.5.7 old");
        let _ = fs::remove_file(dir.0.join("log"));
        let found = find_settings(&mut right, &target, &dir.compilers(), ALL).unwrap();
        assert_eq!(found.compiler_version, made_by);
        assert_eq!(dir.log().len(), runs, "{made_by}");
        let report = verify_project(&right, &target, &dir.compilers()).unwrap().1;
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
        // The other one has the same instructions, and is a proof as well.
        right.compiler_version = "0.5.7".into();
        let report = verify_project(&right, &target, &dir.compilers()).unwrap().1;
        assert!(report.tier >= Some(VerificationTier::BytecodeExecMatch));
    }
}

/// What is known stays as it is.
#[test]
fn only_what_is_unknown_changes() {
    let dir = Directory::new("known", &RELEASES);
    let target = code([5, 2, 1, 0], &[1, 2]);
    // The release of the contract is another one, but the author has said which one it is.
    let mut draft = submission(&target, "// 0. | 1 2");
    draft.compiler_version = "0.8.20".into();
    let unknown = Unknown {
        release: false,
        ..ALL
    };
    let found = find_settings(&mut draft, &target, &dir.compilers(), unknown).unwrap();
    assert_eq!(found.compiler_version, "0.8.20");
    assert_eq!(found.evm_version.as_deref(), Some("istanbul"));
    assert!(dir.log().iter().all(|run| run.starts_with("0.8.20 ")));

    // The settings are given, right or wrong.
    let _ = fs::remove_file(dir.0.join("log"));
    let mut draft = submission(&target, "// 0. | 1 2");
    draft.compiler_settings =
        serde_json::from_value(json!({"optimizer": {"enabled": true, "runs": 7}})).unwrap();
    let unknown = Unknown {
        settings: false,
        ..ALL
    };
    let given = draft.compiler_settings.clone();
    let found = find_settings(&mut draft, &target, &dir.compilers(), unknown).unwrap();
    assert_eq!(found.compiler_version, "0.8.11");
    assert_eq!((found.optimizer_runs, found.evm_version), (None, None));
    assert_eq!(draft.compiler_settings, given);
    assert_eq!(dir.log().len(), RELEASES.len());
    assert!(dir.log().iter().all(|run| run.contains(" 7 None ")));
    let error = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap_err();
    assert!(error.to_string().contains("nothing to find"), "{error}");

    // The same if they are given one by one.
    let mut draft = submission(&target, "// 0. | 1 2");
    (draft.optimizer_runs, draft.via_ir) = (Some(9), true);
    let found = find_settings(&mut draft, &target, &dir.compilers(), unknown).unwrap();
    assert_eq!((found.optimizer_runs, found.via_ir), (Some(9), true));
    assert_eq!((draft.optimizer_runs, draft.via_ir), (Some(9), true));
}

/// A digest without a release behind it was only written by the releases from 0.4.7 to 0.5.8.
#[test]
fn metadata_says_which_releases_are_possible() {
    let releases = ["0.4.6", "0.4.7", "0.5.8", "0.5.9", "0.8.20"];
    let dir = Directory::new("metadata", &releases);
    let digest = [&b"\xa1\x65bzzr0\x58\x20"[..], &[7; 32], &[0, 0x29]].concat();
    let target = [&code([9, 2, 4, 0], &[1])[..], &digest].concat();
    let old = Unknown {
        settings: false,
        ..ALL
    };
    let mut draft = submission(&target, "// 0. | 1");
    draft.compiler_settings =
        serde_json::from_value(json!({"optimizer": {"enabled": true, "runs": 200}})).unwrap();
    find_settings(&mut draft, &target, &dir.compilers(), old).unwrap();
    let mut tried: Vec<String> = dir.log().iter().map(|run| run[..5].to_string()).collect();
    tried.sort();
    assert_eq!(tried, ["0.5.8"], "0.4.7 has no --standard-json");
    let possible = super::releases(&draft, &target, &dir.compilers()).unwrap();
    assert_eq!(possible, ["0.5.8", "0.4.7"]);

    let newer = Directory::new("newer", &["0.8.20"]);
    let error = find_settings(&mut draft, &target, &newer.compilers(), old).unwrap_err();
    let error = error.to_string();
    assert!(error.contains("no solc from 0.4.7 to 0.5.8"), "{error}");
}

/// What 0.8.20 writes behind the code: the release, and a digest in front of it if there is one.
fn metadata(digest: &str, byte: u8) -> Vec<u8> {
    let version = "64736f6c6343000814";
    let digest = match digest {
        "ipfs" => format!("a2646970667358221220{}", hex::encode([byte; 32])),
        "bzzr1" => format!("a265627a7a72315820{}", hex::encode([byte; 32])),
        _ => "a1".into(),
    };
    let cbor = hex::decode(digest + version).unwrap();
    let len = u8::try_from(cbor.len()).unwrap();
    [&cbor[..], &[0, len]].concat()
}

/// The code shows which metadata solc wrote. Nothing else of the settings changes with it.
#[test]
fn metadata_is_of_the_same_kind_as_in_the_target() {
    let bzzr0 = [&b"\xa1\x65bzzr0\x58\x20"[..], &[7; 32], &[0, 0x29]].concat();
    let nothing = json!({"appendCBOR": false, "bytecodeHash": "none"});
    let only_release = json!({"bytecodeHash": "none"});
    let cases = [
        (vec![], "0.8.18", Some(&nothing)),
        (vec![], "0.8.28+commit.7893614a", Some(&nothing)),
        (vec![], "0.8.39+commit.a849fe3d.solar.0.3.1", Some(&nothing)),
        // These always write some, and the first one never does.
        (vec![], "0.8.17", None),
        (vec![], "0.4.6", None),
        (metadata("", 0), "0.8.20", Some(&only_release)),
        (metadata("", 0), "0.6.0", Some(&only_release)),
        (metadata("", 0), "0.5.17", None),
        (
            metadata("bzzr1", 7),
            "0.8.20",
            Some(&json!({"bytecodeHash": "bzzr1"})),
        ),
        (metadata("bzzr1", 7), "0.5.17", None),
        (metadata("ipfs", 7), "0.8.20", None),
        (bzzr0, "0.8.20", None),
    ];
    for (behind, release, expected) in cases {
        let target = [&code([1, 2, 3, 0], &[1])[..], &[0xfe], &behind].concat();
        let mut given = submission(&target, "");
        given.compiler_version = release.into();
        let plain = json!({"optimizer": {"enabled": false}});
        let all = json!({
            "optimizer": {"enabled": true, "runs": 9}, "evmVersion": "paris", "viaIR": true,
        });
        for (runs, evm_version, mut settings) in
            [(None, None, plain), (Some(9), Some("paris"), all)]
        {
            given.optimizer_runs = runs;
            given.evm_version = evm_version.map(str::to_string);
            given.via_ir = runs.is_some();
            let like_target = given.clone().with_metadata_like(&target);
            let Some(expected) = expected else {
                assert_eq!(like_target, given, "{release}");
                continue;
            };
            settings["metadata"] = expected.clone();
            assert_eq!(json!(like_target.compiler_settings), settings, "{release}");
            // These would be an error next to the settings.
            let input = crate::verify::build_solc_standard_json(&like_target).unwrap();
            assert_eq!(&input["settings"]["metadata"], expected);
        }
        // Whoever gives settings knows what is under `metadata`. Vyper has no such thing.
        given = submission(&target, "");
        given.compiler_version = release.into();
        given.compiler_settings = serde_json::from_value(json!({"viaIR": true})).unwrap();
        assert_eq!(given.clone().with_metadata_like(&target), given);
        given.compiler_settings = None;
        given.language = "vyper".into();
        assert_eq!(given.clone().with_metadata_like(&target), given);
    }
}

/// Without metadata, there is no `INVALID` in front of it either. So this is no proof unless solc writes the same.
#[test]
fn a_contract_without_metadata_is_proven() {
    let dir = Directory::new("none", &["0.8.17", "0.8.20"]);
    let only_release = [&[0xfe][..], &metadata("", 0)].concat();
    for behind in [vec![], only_release] {
        let target = [&code([10, 3, 4, 0], &[1, 2])[..], &behind].concat();
        let mut draft = submission(&target, "// 0.8 | 1 2 | metadata");
        let found = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap();
        assert_eq!(found.compiler_version, "0.8.20");
        assert_eq!(
            (found.optimizer_runs, found.alike_percent),
            (Some(1000), 100)
        );
        assert_eq!(
            draft.compiler_settings, None,
            "only the options were searched"
        );
        let tier = |submission: &SubmissionBundle| {
            let verified = verify_project(submission, &target, &dir.compilers());
            verified.unwrap().1.tier
        };
        let proven = Some(VerificationTier::BytecodeExact);
        assert_eq!(tier(&draft.clone().with_metadata_like(&target)), proven);
        assert_ne!(tier(&draft), proven);
    }
}

/// solc wrote no metadata before 0.4.7, and can leave it out since 0.8.18. The others make the same code here, but
/// never this contract.
#[test]
fn a_contract_without_metadata_is_from_a_release_that_can_leave_it_out() {
    let dir = Directory::new("without", &["0.8.10", "0.8.17", "0.8.18"]);
    let mut target = code([7, 2, 4, 0], &[1, 2]);
    let search = |target: &[u8]| {
        let mut draft = submission(target, "// 0. | 1 2 3 | late");
        let found = find_settings(&mut draft, target, &dir.compilers(), ALL).unwrap();
        (found.compiler_version, found.equal_releases.join(" "))
    };
    // With the optimizer, no release shows. The newest one comes first, whatever the others are.
    target[..8].copy_from_slice(&[push(99); 4].concat());
    assert_eq!(search(&target), ("0.8.18".into(), "0.8.17 0.8.10".into()));
    let names_itself = [
        &target[..],
        &hex::decode("a164736f6c634300080a000a").unwrap(),
    ]
    .concat();
    let older = Directory::new("without-new", &["0.8.10", "0.8.17"]);
    let releases = |target: &[u8]| {
        let draft = submission(target, "");
        super::releases(&draft, target, &older.compilers()).unwrap()
    };
    assert_eq!(releases(&names_itself), ["0.8.17", "0.8.10"]);
    fs::copy(older.0.join("compiler.py"), older.0.join("solc-0.4.6")).unwrap();
    assert_eq!(releases(&target), ["0.4.6", "0.8.17", "0.8.10"]);
    assert_eq!(releases(&names_itself), ["0.8.17", "0.8.10", "0.4.6"]);
}

fn compiled(runtime: Vec<u8>) -> CompiledRuntime {
    CompiledRuntime {
        runtime,
        open_ranges: Vec::new(),
        embedded_digests: Vec::new(),
        compiler_version: String::new(),
        without_digest: false,
        maybe_unused: Vec::new(),
        names_used_files: false,
        signatures: Default::default(),
    }
}

/// Where a block or a text is does not matter, but what is there does.
#[test]
fn places_do_not_count_and_what_is_there_does() {
    // Jumps to a block, copies `text` from behind the code, and ends. `before` moves both.
    let program = |before: &[u8], text: &[u8]| {
        let (block, data) = (before.len() as u8 + 3, before.len() as u8 + 13);
        let jump = [
            &[0x60, block, 0x56],
            &[0x5b, 0x60, 4, 0x60, data, 0x5f, 0x39][..],
        ]
        .concat();
        [before, &jump, &[0x5f, 0x5f, 0xf3], text].concat()
    };
    let target = program(&[], b"abcd");
    let alike = |code: Vec<u8>| super::alike(&target, &compiled(code));
    assert_eq!(alike(target.clone()), 1_000_000);
    // Two more instructions in front: 11 and 9 runs, all 9 are the same.
    assert_eq!(alike(program(&[0x30, 0x50], b"abcd")), 2 * 9_000_000 / 20);
    // Another text is another push in front of the copy, and another end of the code.
    let other = alike(program(&[], b"abce"));
    assert!(other < 2 * 9_000_000 / 20, "{other}");
}

/// Code that only has more of the same is no better.
#[test]
fn too_much_code_counts_as_well() {
    let block: Vec<u8> = (1..=8).flat_map(push).collect();
    let alike = |target: &[u8], code: Vec<u8>| super::alike(target, &compiled(code));
    let twice = [&block[..], &block].concat();
    // 5 runs in one, 13 in the other, and 5 are in both.
    let expected = 2 * 5_000_000 / 18;
    assert_eq!(alike(&block, twice.clone()), expected);
    assert_eq!(alike(&twice, block.clone()), expected);
    // Less than one run, or nothing at all.
    for few in [&[][..], &[0x60, 1, 0]] {
        assert_eq!(alike(few, few.to_vec()), 0);
        assert_eq!(alike(few, block.clone()), 0);
    }
}

/// The other releases only say that the source is not for them.
#[test]
fn the_error_of_the_right_release_is_shown() {
    let dir = Directory::new("errors", &RELEASES);
    let target = code([5, 2, 4, 0], &[1]);
    let search = |source: &str| {
        let mut draft = submission(&target, source);
        let before = serde_json::to_value(&draft).unwrap();
        let error = find_settings(&mut draft, &target, &dir.compilers(), ALL).unwrap_err();
        assert_eq!(serde_json::to_value(&draft).unwrap(), before);
        format!("{error:#}")
    };
    let error = search("// 0.7 | typo");
    // The other releases are not for this source, and 0.7.6 has no better answer with any setting.
    assert!(error.contains("none of 22 ways"), "{error}");
    assert!(error.contains("Expected ';'"), "{error}");
    let error = search("// 0.9 | 1");
    assert!(error.contains("different compiler version"), "{error}");
}

/// One compiler is the one to use, whatever it is called.
#[test]
fn a_single_compiler_says_which_release_it_is() {
    let dir = Directory::new("single", &["0.8.11"]);
    let says = |version: &str| fs::write(dir.0.join("version"), version).unwrap();
    says("0.8.11+commit.d7f03943.Linux.g++\n");
    let compilers = Compilers {
        solc: Some(dir.0.join("solc-0.8.11")),
        vyper: None,
    };
    let target = code([5, 2, 4, 0], &[1]);
    let mut draft = submission(&target, "// 0.8 | 1");
    let found = find_settings(&mut draft, &target, &compilers, ALL).unwrap();
    // What is published says nothing about the machine.
    assert_eq!(draft.compiler_version, "0.8.11");
    assert_eq!((found.compiled, found.alike_percent), (1, 100));
    let binary = dir.0.join("solc-0.8.11");
    for (printed, version) in [
        ("0.3.5-48238c9f/Release-Linux/g++/Interpreter", "0.3.5"),
        (
            "0.8.29-nightly.2025.1.1+commit.0a1b2c3d.Linux.g++",
            "0.8.29-nightly.2025.1.1",
        ),
        // Solar has the release numbers of solc.
        (
            "0.8.39+commit.a849fe3d.solar.0.3.1",
            "0.8.39+commit.a849fe3d.solar.0.3.1",
        ),
    ] {
        says(printed);
        assert_eq!(installed(&binary, "solc").unwrap(), [version]);
    }

    says("unknown\n");
    let error = find_settings(&mut draft, &target, &compilers, ALL).unwrap_err();
    assert!(error.to_string().contains("which release"), "{error}");
}

/// Every layout that the verifier reads, and nothing else in the directory.
#[test]
fn installed_releases_are_listed() {
    let dir = Directory::new("installed", &["0.8.9", "0.8.10", "0.8.x", "nightly"]);
    for directory in ["solc-0.7.6", "0.6.12", "v0.5.17", "0.4.26", "v0.4.25"] {
        fs::create_dir_all(dir.0.join(directory)).unwrap();
    }
    for file in [
        "solc-0.7.6/solc-0.7.6",
        "0.6.12/solc-0.6.12",
        "v0.5.17/solc",
    ] {
        fs::write(dir.0.join(file), "").unwrap();
    }
    fs::write(dir.0.join("vyper-0.4.3"), "").unwrap();
    // One release can be there twice.
    fs::create_dir_all(dir.0.join("0.8.9")).unwrap();
    fs::write(dir.0.join("0.8.9/solc-0.8.9"), "").unwrap();
    assert_eq!(
        installed(&dir.0, "solc").unwrap(),
        ["0.8.10", "0.8.9", "0.7.6", "0.6.12", "0.5.17"]
    );
    assert_eq!(installed(&dir.0, "vyper").unwrap(), ["0.4.3"]);
}
