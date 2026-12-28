//! `tests/fixtures/creation/*.json` are unmodified outputs of real compilers for a contract whose
//! constructor stores the sender as the owner, and takes an argument. With solc, it also creates a
//! contract and calls a library. Next to them is what the same compilers make of the same source with
//! another line end, and with another owner.

use super::*;
use crate::verify::compiler::Part;
use crate::verify::solc::{digests_in_creation_code, read_solc_output, with_digests};
use crate::verify::{ImmutableRange, sha256_hex, solc, solc_before_json, vyper};
use serde_json::{Value, json};
use std::ops::Range;

const FIXTURES: &[&str] = &[
    include_str!("../../tests/fixtures/creation/solc-0.4.8.json"),
    include_str!("../../tests/fixtures/creation/solc-0.4.26.json"),
    include_str!("../../tests/fixtures/creation/solc-0.8.28.json"),
    include_str!("../../tests/fixtures/creation/solc-0.8.28-via-ir.json"),
    include_str!("../../tests/fixtures/creation/vyper-0.3.10.json"),
    include_str!("../../tests/fixtures/creation/vyper-0.4.3.json"),
];
const LIBRARY: &str = "library_src/Vault.sol:Doubler";
const ARGUMENT: [u8; 32] = [7; 32];

struct Case(Value);

fn cases() -> impl Iterator<Item = Case> {
    let fixtures = FIXTURES.iter();
    fixtures.map(|f| Case(serde_json::from_str(f).unwrap()))
}

impl Case {
    fn name(&self) -> String {
        format!("{} {}", self.0["compiler_version"], self.0["settings"])
    }

    fn is_vyper(&self) -> bool {
        self.0["file"] == "src/Vault.vy"
    }

    fn submission(&self) -> SubmissionBundle {
        let language = if self.is_vyper() { "vyper" } else { "solidity" };
        serde_json::from_value(json!({
            "schema_version": 1, "codehash": "", "submitter": "alice", "license": "MIT",
            "language": language, "compiler": language, "contract_name": "Vault",
            "compiler_version": self.0["compiler_version"],
            "compiler_settings": self.0["settings"],
            "sources": { self.0["file"].as_str().unwrap(): self.0["source"] },
        }))
        .unwrap()
    }

    fn compiled(&self, part: Part) -> CompiledRuntime {
        let (submission, output) = (self.submission(), &self.0["output"]);
        let text = output.to_string();
        if self.is_vyper() {
            vyper::read_vyper_output(&submission, text.as_bytes(), part)
        } else if self.0["compiler_version"] == "0.4.8" {
            solc_before_json::read_output(&submission, text.as_bytes(), part)
        } else {
            read_solc_output(&submission, output, part)
        }
        .unwrap()
    }

    /// The creation code with the digests that a second compilation confirms.
    fn with_digests(&self) -> CompiledRuntime {
        let compiled = self.compiled(Part::Creation);
        let changed = CompiledRuntime {
            runtime: self.on_chain("other_white_space").creation,
            ..compiled.clone()
        };
        let digests = if self.is_vyper() {
            Vec::from_iter(vyper::integrity_digest(&compiled.runtime))
        } else {
            digests_in_creation_code(&compiled, compiled.runtime.len())
        };
        with_digests(compiled, &changed, digests)
    }

    /// What a chain has if somebody creates the contract of `source`, or of another one in the fixture.
    fn on_chain(&self, source: &str) -> Deployed {
        let output = &self.0["output"]["contracts"];
        let artifact = &output[self.0["file"].as_str().unwrap()]["Vault"]["evm"];
        let object = |part: Part| match (source, output["Vault"]["bin"].is_string(), part) {
            ("source", true, Part::Runtime) => &output["Vault"]["bin-runtime"],
            ("source", true, Part::Creation) => &output["Vault"]["bin"],
            ("source", false, _) => &artifact[part.key()]["object"],
            _ => &self.0[source][part.key()],
        };
        let mut runtime = linked(object(Part::Runtime));
        for r in self.compiled(Part::Runtime).open_ranges {
            if r.label.is_some_and(|label| label.starts_with("immutable")) {
                runtime.resize(runtime.len().max(r.offset + r.len), 0);
                runtime[r.offset..r.offset + r.len].fill(0x22);
            }
        }
        Deployed {
            runtime,
            creation: linked(object(Part::Creation)),
        }
    }

    fn compare(
        &self,
        compiled: &CompiledRuntime,
        runtime: &[u8],
        creation: &[u8],
    ) -> CreationReport {
        let expected = self.compiled(Part::Runtime);
        let returned = Returned::new(&self.submission(), &expected, runtime).unwrap();
        compare(creation, compiled, &returned)
    }
}

struct Deployed {
    runtime: Vec<u8>,
    creation: Vec<u8>,
}

/// The bytes of compiled code with the address 0x1111.. for the library.
fn linked(object: &Value) -> Vec<u8> {
    let mut digits = object
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string();
    while let Some(at) = digits.find("__") {
        digits.replace_range(at..at + 40, &"11".repeat(20));
    }
    hex::decode(digits).unwrap()
}

fn with_argument(creation: &[u8]) -> Vec<u8> {
    [creation, &ARGUMENT].concat()
}

#[test]
fn a_constructor_matches_and_its_arguments_are_reported() {
    for case in cases() {
        let on_chain = case.on_chain("source");
        let compiled = case.compiled(Part::Creation);
        let ran = with_argument(&on_chain.creation);
        let libraries = if case.is_vyper() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(LIBRARY.to_string(), format!("0x{}", "11".repeat(20)))])
        };
        let expected = CreationReport {
            matches: true,
            confirms: Vec::new(),
            first_mismatch_offset: None,
            constructor_arguments: format!("0x{}", "07".repeat(32)),
            library_values: libraries,
            source_digests: BTreeMap::new(),
        };
        let report = case.compare(&compiled, &on_chain.runtime, &ran);
        assert_eq!(report, expected, "{}", case.name());

        let without = case.compare(&compiled, &on_chain.runtime, &on_chain.creation);
        assert!(without.matches && without.constructor_arguments.is_empty());
    }
}

/// The same `codehash`, or one that only differs in the digest of the source, and another owner.
#[test]
fn another_constructor_does_not_match() {
    for case in cases() {
        let on_chain = case.on_chain("other_constructor");
        let name = case.name();
        let ran = with_argument(&on_chain.creation);
        assert_eq!(
            case.is_vyper(),
            on_chain.runtime == case.on_chain("source").runtime,
            "{name}"
        );
        let report = case.compare(&case.with_digests(), &on_chain.runtime, &ran);
        let runtime = case.compiled(Part::Runtime).runtime.len();
        let constructor = on_chain.creation.len() - runtime;
        assert!(!report.matches, "{name}");
        assert!(
            report.first_mismatch_offset.unwrap() < constructor,
            "{name}"
        );
        assert_eq!(report.constructor_arguments, "", "{name}");
    }
}

/// A digest counts only if it changes with the source, and then it is in the report.
#[test]
fn only_confirmed_digests_can_differ_and_they_are_reported() {
    for case in cases() {
        let (name, on_chain) = (case.name(), case.on_chain("other_white_space"));
        let plain = case.compiled(Part::Creation);
        let compiled = case.with_digests();
        let ran = with_argument(&on_chain.creation);
        let report = case.compare(&compiled, &on_chain.runtime, &ran);
        assert!(report.matches, "{name}");

        // The one in the runtime code is in the report about that code.
        let start = position(&plain.runtime, &case.compiled(Part::Runtime).runtime);
        let mut only_here = compiled.embedded_digests.clone();
        only_here.retain(|digest| !start.contains(&digest.start));
        let expected = usize::from(case.0["compiler_version"] != "0.3.10");
        assert_eq!(only_here.len(), expected, "{name}");
        let digests = only_here.iter().map(|digest| {
            let value = hex::encode(&on_chain.creation[digest.clone()]);
            (digest.start, format!("0x{value}"))
        });
        assert_eq!(report.source_digests, digests.collect(), "{name}");
        if expected == 1 {
            let report = case.compare(&plain, &on_chain.runtime, &ran);
            assert_eq!(report.first_mismatch_offset, Some(only_here[0].start));
        }
    }
}

fn position(code: &[u8], part: &[u8]) -> Range<usize> {
    let part = &part[..part.len().min(code.len())];
    let found = (0..code.len()).find(|&at| code[at..].starts_with(part));
    found.map_or(0..0, |at| at..at + part.len())
}

/// Also the zeros that the constructor replaces with an immutable, and the address of the library,
/// which has to be the same everywhere.
#[test]
fn every_other_byte_is_compared() {
    for case in cases() {
        let on_chain = case.on_chain("source");
        let compiled = case.with_digests();
        let start = position(&compiled.runtime, &case.compiled(Part::Runtime).runtime);
        let mut free = vec![false; compiled.runtime.len()];
        for i in compiled.embedded_digests.iter().cloned().flatten() {
            free[i] = !start.contains(&i);
        }
        let mut ran = with_argument(&on_chain.creation);
        for i in 0..free.len() {
            ran[i] ^= 0x01;
            let report = case.compare(&compiled, &on_chain.runtime, &ran);
            assert_eq!(report.matches, free[i], "{} byte {i}", case.name());
            assert_eq!(report.source_digests.len(), usize::from(free[i]));
            ran[i] ^= 0x01;
        }
        assert!(case.compare(&compiled, &on_chain.runtime, &ran).matches);
    }
}

/// Somebody can give the creation code of a second contract with the same source, and with other
/// comments or another library.
#[test]
fn creation_code_of_another_contract_does_not_match() {
    for case in cases().filter(|case| !case.is_vyper()) {
        let (one, other) = (case.on_chain("source"), case.on_chain("other_white_space"));
        let (name, compiled) = (case.name(), case.with_digests());
        let matches =
            |runtime: &[u8], creation: &[u8]| case.compare(&compiled, runtime, creation).matches;
        assert!(matches(&one.runtime, &one.creation), "{name}");
        assert!(matches(&other.runtime, &other.creation), "{name}");
        assert!(!matches(&one.runtime, &other.creation), "{name}");
        assert!(!matches(&other.runtime, &one.creation), "{name}");

        let library = |r: &&ImmutableRange| r.label.as_deref() == Some(LIBRARY);
        let mut relinked = one.runtime.clone();
        for r in case
            .compiled(Part::Runtime)
            .open_ranges
            .iter()
            .filter(library)
        {
            relinked[r.offset..r.offset + r.len].fill(0x33);
        }
        assert_ne!(relinked, one.runtime);
        assert!(!matches(&relinked, &one.creation), "{name}");
    }
}

/// Since 0.4.20, the code of a library contains its own address, which is zero until it is created.
#[test]
fn a_library_gets_its_own_address_when_it_is_created() {
    let case = cases().nth(1).unwrap();
    let mut submission = case.submission();
    submission.contract_name = Some("Doubler".into());
    let compiled = |part| read_solc_output(&submission, &case.0["output"], part).unwrap();
    let (runtime, creation) = (compiled(Part::Runtime), compiled(Part::Creation));
    let own = &runtime.open_ranges[0];
    assert_eq!(own.label.as_deref(), Some("library_address"));

    let mut target = runtime.runtime.clone();
    target[own.offset..own.offset + own.len].fill(0x44);
    let returned = Returned::new(&submission, &runtime, &target).unwrap();
    let mut ran = creation.runtime.clone();
    let expected = CreationReport {
        matches: true,
        ..CreationReport::default()
    };
    assert_eq!(compare(&ran, &creation, &returned), expected);

    let start = position(&ran, &runtime.runtime).start + own.offset;
    ran[start..start + own.len].fill(0x44);
    let report = compare(&ran, &creation, &returned);
    assert_eq!(report.first_mismatch_offset, Some(start));
}

#[test]
fn code_that_was_not_created_by_the_sources_is_no_match_and_no_panic() {
    for case in cases() {
        let (on_chain, compiled) = (case.on_chain("source"), case.with_digests());
        let compare = |ran: &[u8]| case.compare(&compiled, &on_chain.runtime, ran);
        for len in 0..on_chain.creation.len() {
            let report = compare(&on_chain.creation[..len]);
            let expected = CreationReport {
                first_mismatch_offset: Some(len),
                ..CreationReport::default()
            };
            assert_eq!(report, expected, "{}", case.name());
        }
        let shifted = [&[0x00], &on_chain.creation[..]].concat();
        for ran in [&on_chain.runtime, &shifted, &vec![0xff; 5000]] {
            assert!(!compare(ran).matches);
        }
        // Compiled code without the runtime code, whatever the compiler thinks it is.
        let other = CompiledRuntime {
            runtime: vec![0x5b; 40],
            open_ranges: Vec::new(),
            embedded_digests: Vec::new(),
            ..compiled.clone()
        };
        let report = case.compare(&other, &on_chain.runtime, &[0x5b; 40]);
        assert_eq!(report, CreationReport::default());
    }
}

/// The stand-ins for the compilers print everything, whatever they are asked for.
#[test]
fn the_compilers_are_asked_for_the_creation_code() {
    for case in cases() {
        let submission = case.submission();
        let version = submission.compiler_version.as_str();
        if version == "0.4.8" {
            let options = solc_before_json::options(&submission, Part::Creation).unwrap();
            let expected = "--combined-json bin,srcmap --optimize --optimize-runs 200";
            assert_eq!(options.join(" "), expected);
            continue;
        }
        let (input, expected) = if case.is_vyper() {
            let input = vyper::standard_json(&submission, Part::Creation).unwrap();
            (input, json!({ "src/Vault.vy": ["evm.bytecode.object"] }))
        } else {
            let input = solc::standard_json(&submission, Part::Creation).unwrap();
            let outputs = [
                "metadata",
                "evm.bytecode.object",
                "evm.bytecode.linkReferences",
            ];
            let contract = if version == "0.8.28" { "Vault" } else { "*" };
            (input, json!({ "*": { contract: outputs } }))
        };
        assert_eq!(input["settings"]["outputSelection"], expected, "{version}");
    }
}

#[test]
fn a_digest_is_not_searched_in_code_that_is_longer_than_what_ran() {
    for case in cases().filter(|case| !case.is_vyper()) {
        let compiled = case.compiled(Part::Creation);
        let len = compiled.runtime.len();
        for (creation_len, found) in [(0, 0), (len - 1, 0), (len, 2), (len + 32, 2)] {
            let digests = digests_in_creation_code(&compiled, creation_len);
            assert_eq!(digests.len(), found, "{} {creation_len}", case.name());
        }
    }
}

/// The list at the end of the code of Vyper 0.4.1 and later: digest, size of the runtime code, sizes of
/// the data, size of the immutables, version.
#[test]
fn vypers_digest_is_only_found_in_its_list() {
    let case = cases().last().unwrap();
    let code = case.compiled(Part::Creation).runtime;
    let digest = vyper::integrity_digest(&code).unwrap();
    let source = case.0["source"].as_str().unwrap();
    let of_source = sha256_hex(sha256_hex(source.as_bytes()).as_bytes());
    assert_eq!(hex::encode(&code[digest.clone()]), of_source);
    assert_eq!(code[digest.start - 3..digest.start], [0x85, 0x58, 0x20]);
    for i in (digest.start - 3..digest.start).chain(code.len() - 2..code.len()) {
        let mut code = code.clone();
        code[i] ^= 0x01;
        assert_eq!(vyper::integrity_digest(&code), None, "{i}");
    }
    for code in [
        &[][..],
        &[0x00],
        &[0x00, 0x00],
        &[0x00, 0x02],
        &[0x85, 0x58, 0x20, 0x00, 0x05],
        &[0x85, 0x58, 0x20, 0xff, 0xff],
    ] {
        assert_eq!(vyper::integrity_digest(code), None, "{code:?}");
    }
}

#[cfg(unix)]
mod with_fake_compiler {
    use super::*;
    use crate::verify::{HostFault, keccak256_hex, recompile, verify_recompiled};
    use std::path::Path;

    fn compilers() -> Compilers {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        Compilers {
            solc: Some(fixtures.join("fake-solc.py")),
            vyper: Some(fixtures.join("fake-vyper.py")),
        }
    }

    /// A bundle whose "source" is what the stand-in compiler prints.
    fn printing(case: &Case, output: &str, runtime: &[u8]) -> SubmissionBundle {
        let mut submission = case.submission();
        let source = submission.sources.values_mut().next().unwrap();
        *source = output.to_string();
        submission.codehash = keccak256_hex(runtime);
        submission
    }

    fn verify(case: &Case, output: &str, runtime: &[u8], creation: &[u8]) -> VerificationReport {
        let submission = printing(case, output, runtime);
        verify_submission_with_creation(&submission, runtime, creation, &compilers()).unwrap()
    }

    #[test]
    fn a_submission_is_accepted_if_both_codes_match() {
        for case in cases() {
            let (name, on_chain) = (case.name(), case.on_chain("source"));
            let output = case.0["output"].to_string();
            let ran = with_argument(&on_chain.creation);
            let report = verify(&case, &output, &on_chain.runtime, &ran);
            assert!(report.accepted, "{name}: {}", report.reason);
            // Here the end of Vyper's code does not change with the source, so it confirms nothing.
            let unknown = case.is_vyper().then_some(NotChecked::NamesAndComments);
            let unknown = Vec::from_iter(unknown);
            assert_eq!(report.not_checked, unknown, "{name}");
            assert!(
                report
                    .reason
                    .ends_with("; the constructor matches the creation code")
            );
            let creation = report.creation.unwrap();
            assert!(creation.matches && creation.first_mismatch_offset.is_none());
            assert_eq!(
                creation.constructor_arguments,
                format!("0x{}", "07".repeat(32))
            );

            // A file that the contract does not use has no part in it, and is named.
            let mut submission = printing(&case, &output, &on_chain.runtime);
            let file = submission.sources.keys().next().unwrap().clone();
            let unused = file.replace("Vault", "Vault2");
            submission
                .sources
                .insert(unused.clone(), "# no owner".into());
            if case.0["compiler_version"] != "0.4.8" {
                let runtime = &on_chain.runtime;
                let report =
                    verify_submission_with_creation(&submission, runtime, &ran, &compilers());
                let report = report.unwrap();
                assert!(report.accepted, "{name}: {}", report.reason);
                assert_eq!(
                    (report.unused_files, report.not_checked),
                    (vec![unused], unknown)
                );
            }

            // The same runtime code, or almost, and another owner.
            let other = case.on_chain("other_constructor");
            let report = verify(&case, &output, &on_chain.runtime, &other.creation);
            assert_eq!((report.accepted, report.tier), (false, None), "{name}");
            assert_eq!(report.not_checked, [], "{name}");
            assert_eq!(
                (report.immutable_values.len(), report.source_digests.len()),
                (0, 0)
            );
            let creation = report.creation.unwrap();
            assert!(!creation.matches, "{name}");
            let from = format!("from offset {} on", creation.first_mismatch_offset.unwrap());
            assert!(report.reason.ends_with(&from), "{name}: {}", report.reason);
        }
    }

    /// The digests are those of the stand-in, which hashes its input. So they change with the source.
    #[test]
    fn digests_in_creation_code_are_found_by_compiling_twice() {
        for case in cases() {
            let (name, on_chain) = (case.name(), case.on_chain("source"));
            let mut output = case.0["output"].to_string();
            let compiled = case.with_digests();
            for digest in &compiled.embedded_digests {
                let digits = hex::encode(&compiled.runtime[digest.clone()]);
                output = output.replace(&digits, "<digest>");
            }
            assert_eq!(
                output.contains("<digest>"),
                !compiled.embedded_digests.is_empty()
            );
            // What is on chain has other comments.
            let report = verify(&case, &output, &on_chain.runtime, &on_chain.creation);
            assert!(report.accepted, "{name}: {}", report.reason);
            assert_eq!(report.not_checked, [NotChecked::NamesAndComments], "{name}");
            let creation = report.creation.unwrap();
            let expected = usize::from(case.0["compiler_version"] != "0.3.10");
            assert_eq!(creation.source_digests.len(), expected, "{name}");

            // The same comments: since 0.4.1, the creation code of Vyper confirms them. It does not know
            // the name of the file, which is that of the contract as well. The digest that solc puts
            // there belongs to a contract that the constructor creates, and says nothing about this one.
            if expected == 1 {
                let same = hex::decode(sha256_hex(output.as_bytes())).unwrap();
                let at = *creation.source_digests.keys().next().unwrap();
                let mut ran = on_chain.creation.clone();
                ran[at..at + 32].copy_from_slice(&same);
                let report = verify(&case, &output, &on_chain.runtime, &ran);
                assert!(report.accepted, "{name}: {}", report.reason);
                let for_all = [NotChecked::Constructor, NotChecked::NamesAndComments];
                assert_eq!(report.not_checked_for_codehash(), for_all, "{name}");
                let creation = report.creation.unwrap();
                assert_eq!(creation.source_digests, BTreeMap::new());
                let (confirms, not_checked) = if case.is_vyper() {
                    (&for_all[..], NotChecked::FileNames)
                } else {
                    (&for_all[..1], NotChecked::NamesAndComments)
                };
                assert_eq!(creation.confirms, confirms, "{name}");
                assert_eq!(report.not_checked, [not_checked], "{name}");
            }

            // A constant does not change, so it is not a digest, whatever it looks like.
            let constant = case.0["output"].to_string();
            let mut ran = on_chain.creation.clone();
            let Some(at) = creation.source_digests.keys().next() else {
                continue;
            };
            ran[*at] ^= 0x01;
            assert!(
                verify(&case, &output, &on_chain.runtime, &ran).accepted,
                "{name}"
            );
            assert!(
                !verify(&case, &constant, &on_chain.runtime, &ran).accepted,
                "{name}"
            );
        }
    }

    /// Until Vyper 0.4.3, an interface that only another interface imports is not in the digest, although
    /// nothing compiles without it. What it says can be false, and the digest is still the same.
    #[test]
    fn a_file_that_the_digest_leaves_out_is_not_confirmed() {
        let is_0_4_3 = |case: &Case| case.0["compiler_version"] == "0.4.3";
        let case = cases().find(is_0_4_3).unwrap();
        let (on_chain, compiled) = (case.on_chain("source"), case.with_digests());
        let digest = compiled.embedded_digests[0].clone();
        let digits = hex::encode(&compiled.runtime[digest.clone()]);
        let text = "# Nobody can mint.\n";
        // Before and behind `src/Vault.vy`, in the order in which the files are asked about.
        for (interface, is_covered) in [
            ("src/B.vyi", false),
            ("src/W.vyi", false),
            ("src/B.vyi", true),
        ] {
            let mut output = case.0["output"].clone();
            output["imports"] = json!([interface]);
            output["digest_covers"] = Vec::from_iter(is_covered.then_some(interface)).into();
            let output = output.to_string().replace(&digits, "<digest>");
            let hashed = [&output[..], if is_covered { text } else { "" }].concat();
            let mut ran = on_chain.creation.clone();
            ran[digest.clone()]
                .copy_from_slice(&hex::decode(sha256_hex(hashed.as_bytes())).unwrap());

            let mut submission = printing(&case, &output, &on_chain.runtime);
            submission.sources.insert(interface.into(), text.into());
            let runtime = &on_chain.runtime;
            let report = verify_submission_with_creation(&submission, runtime, &ran, &compilers());
            let report = report.unwrap();
            assert!(report.accepted, "{}", report.reason);
            assert_eq!(report.unused_files, Vec::<String>::new());
            let for_all = [NotChecked::Constructor, NotChecked::NamesAndComments];
            assert_eq!(report.not_checked_for_codehash(), for_all);
            let creation = report.creation.unwrap();
            assert_eq!(creation.source_digests, BTreeMap::new());
            if is_covered {
                assert_eq!(creation.confirms, for_all);
                assert_eq!(report.not_checked, [NotChecked::FileNames]);
            } else {
                assert_eq!(creation.confirms, [NotChecked::Constructor]);
                assert_eq!(report.not_checked, [NotChecked::NamesAndComments]);
            }
        }
    }

    #[test]
    fn the_constructor_is_not_compared_if_the_runtime_code_differs() {
        let case = cases().nth(2).unwrap();
        let (on_chain, output) = (case.on_chain("source"), case.0["output"].to_string());
        // `DUP2` for `DUP1`, the selectors are the same.
        let mut runtime = on_chain.runtime.clone();
        let at = runtime.iter().position(|&byte| byte == 0x80).unwrap() + 20;
        runtime[at] ^= 0x01;
        let submission = printing(&case, &output, &runtime);
        let alone = recompile(&submission, &runtime, &compilers()).unwrap();
        let alone = verify_recompiled(&runtime, &alone);
        let report = verify(&case, &output, &runtime, &on_chain.creation);
        assert!(alone.tier < Some(VerificationTier::BytecodeExecMatch));
        assert_eq!((report.accepted, report.tier), (false, None));
        assert_eq!((report.creation, report.not_checked), (None, vec![]));
        assert!(report.reason.starts_with(&alone.reason));
        assert!(
            report
                .reason
                .ends_with("cannot be compared if the runtime code differs")
        );
    }

    /// Vyper 0.3.7 does not always print the functions in the same order. Both codes have to come from
    /// the run that gives the target.
    #[test]
    fn a_compiler_without_fixed_order_is_run_until_the_constructor_matches() {
        let mut case = cases().nth(4).unwrap();
        case.0["compiler_version"] = json!("0.3.7");
        case.0["output"]["compiler"] = json!("vyper-0.3.7");
        let on_chain = case.on_chain("source");
        let right = case.0["output"].clone();
        let mut wrong = right.clone();
        let evm = &mut wrong["contracts"]["src/Vault.vy"]["Vault"]["evm"];
        let object = evm["bytecode"]["object"].as_str().unwrap();
        evm["bytecode"]["object"] = json!(format!("{}5b", &object[..object.len() - 2]));
        let run = |orders: Vec<&Value>| {
            let output = json!(orders).to_string();
            verify(&case, &output, &on_chain.runtime, &on_chain.creation).accepted
        };
        assert!(run(vec![&right]));
        assert!(run(vec![&wrong, &wrong, &right]));
        assert!(!run(vec![&wrong]));
    }

    #[test]
    fn what_the_caller_forgot_is_not_the_fault_of_the_submission() {
        let case = cases().nth(2).unwrap();
        let on_chain = case.on_chain("source");
        let submission = printing(&case, &case.0["output"].to_string(), &on_chain.runtime);
        let verify = |creation: &[u8], compilers: &Compilers| {
            verify_submission_with_creation(&submission, &on_chain.runtime, creation, compilers)
        };
        let err = verify(&[], &compilers()).unwrap_err();
        assert_eq!(err.to_string(), "the creation code is empty");
        let err = verify(&on_chain.creation, &Compilers::default()).unwrap_err();
        assert!(err.is::<HostFault>(), "{err:#}");
    }
}
