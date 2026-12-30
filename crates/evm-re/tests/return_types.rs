//! Return types read from the code that encodes them.
//!
//! `fixtures/return_types/matrix.txt` holds runtimes compiled from the sources next to it. The expected
//! types come from the ABI that the compiler reported. Types that look the same in the code have one
//! name there: `uint256` for `int256` and `bytes32`, `string` for `bytes`, and a list of members for a
//! struct.

use evm_re::analyze_bytecode;
use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code, return_types};
use std::collections::{BTreeMap, BTreeSet};

const MATRIX: &str = include_str!("fixtures/return_types/matrix.txt");

struct Function {
    selector: String,
    name: String,
    returns: String,
}

struct Row {
    contract: String,
    compiler: String,
    functions: Vec<Function>,
    runtime: Vec<u8>,
}

fn rows() -> Vec<Row> {
    parse(MATRIX)
}

fn parse(matrix: &str) -> Vec<Row> {
    (matrix.lines().filter(|line| !line.starts_with('#')))
        .map(|line| {
            let fields: Vec<&str> = line.split('|').collect();
            let [contract, compiler, functions, runtime] = fields[..] else {
                panic!("malformed row: {line:.80}");
            };
            let functions = functions.split(';').map(|function| {
                let parts: Vec<&str> = function.split(':').collect();
                Function {
                    selector: format!("0x{}", parts[0]),
                    name: parts[1].split('(').next().unwrap().to_string(),
                    returns: parts[2].to_string(),
                }
            });
            Row {
                contract: contract.to_string(),
                compiler: compiler.to_string(),
                functions: functions.collect(),
                runtime: hex::decode(runtime).expect("hex runtime"),
            }
        })
        .collect()
}

/// `None` if nothing is claimed, `?` for each word of unknown type.
fn found(code: &[u8]) -> BTreeMap<String, String> {
    let types = return_types(code, &analyze_bytecode(code).0);
    (types.into_iter())
        .map(|(selector, types)| (selector, types.join(",")))
        .collect()
}

/// Functions of the Solidity contracts whose type the code does not show, sorted.
fn not_shown(row: &Row) -> Vec<&'static str> {
    let compiler = row.compiler.as_str();
    let is_ir = compiler.ends_with("via-ir");
    // The older pipeline, which optimizes one block at a time.
    let is_blockwise = compiler.ends_with("optimized");
    let mut names = Vec::new();
    if row.contract == "Structs" {
        // Elements of several words, dynamic elements, and more than one dynamic part.
        names.extend(["allNames", "allPairs", "allPositions"]);
        if is_ir {
            names.push("first");
        }
    } else if row.contract == "Encodings" {
        // A text of one byte and an array with one element are the same. Enums in an array are checked
        // where they are stored, and by then nothing shows that they were narrow before.
        names.extend(["flagAndLetter", "phases"]);
        if compiler < "solc 0.8" {
            names.extend(["flags", "senders"]); // ABI coder v1.
        }
        if compiler != "solc 0.5.17 plain" {
            names.push("phaseOf"); // Checked, but not cleaned as well.
        }
        if compiler > "solc 0.8.2" && !is_blockwise {
            names.push("twoNumbers"); // The optimizer may have dropped a cleanup.
        }
    } else if row.contract == "Constants" {
        // Without a cleanup, a constant that is a mask itself shows nothing.
        if compiler > "solc 0.8.2" {
            if !is_blockwise {
                names.push("wholeWord");
            }
            if compiler.contains("optimized") {
                names.extend(["highBytes", "lowByte", "ownMask", "several"]);
                if is_ir {
                    names.extend(["largest", "lowBytes"]);
                }
            }
        }
    } else {
        names.push("never"); // It always reverts.
        if compiler < "solc 0.8" {
            // ABI coder v1 copies the elements of an array as they are, so these look like `bool[3]`.
            names.extend(["members", "numbers", "triple"]);
            // A text of one byte and a `bytes1[]` with one element are the same.
            names.push("letter");
        }
        if compiler > "solc 0.8.2" && !is_blockwise {
            // The optimizer may have dropped a cleanup.
            names.extend(["constantWord", "maskedWord", "widened"]);
            if is_ir {
                names.extend(["constantFlag", "decimals"]);
                names.extend(["packed", "small", "tag", "tick", "votes"]);
            } else {
                names.push("widenedOwner");
            }
        }
    }
    names.sort_unstable();
    names
}

#[test]
fn types_are_the_declared_ones_or_not_claimed() {
    let mut differences = Vec::new();
    for row in rows().iter().filter(|row| row.contract != "Words") {
        let label = format!("{} ({})", row.contract, row.compiler);
        let found = found(&row.runtime);
        let mut unknown = Vec::new();
        for function in &row.functions {
            let name = function.name.as_str();
            match found.get(&function.selector) {
                Some(types) if !types.contains('?') => {
                    let same_code = row.compiler.ends_with("via-ir") && name == "widenedOwner";
                    // The conversion to a number leaves no trace: this compiles to what `owner` does.
                    let expected = if same_code {
                        "address"
                    } else {
                        &function.returns
                    };
                    // solc 0.4 cleans a `bytes32` too, which tells it from a number.
                    assert_eq!(
                        types.replace("bytes32", "uint256"),
                        expected,
                        "{label} {name}"
                    );
                }
                _ => unknown.push(name),
            }
        }
        unknown.sort_unstable();
        let expected = not_shown(row);
        if unknown != expected {
            differences.push(format!("{label}: {unknown:?}, expected {expected:?}"));
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// `code` with another value for the version of solc in its metadata, which is a CBOR item.
fn with_version(code: &[u8], version: &[u8]) -> Vec<u8> {
    let key = b"\x64solc";
    let at = code.windows(key.len()).rposition(|window| window == key);
    let at = at.expect("a version") + key.len();
    let len = u16::from_be_bytes([code[code.len() - 2], code[code.len() - 1]]);
    let version_len = code.len() - 2 - at;
    let mut changed = code[..at].to_vec();
    changed.extend(version);
    changed.extend((len + version.len() as u16 - version_len as u16).to_be_bytes());
    changed
}

fn cbor_text(text: &str) -> Vec<u8> {
    let len = text.len() as u8;
    let mut item = if len < 24 {
        vec![0x60 | len]
    } else {
        vec![0x78, len]
    };
    item.extend(text.as_bytes());
    item
}

/// Builds that are no release write their version as text. How it is written changes no type, and a version
/// that cannot be read is not an old one.
#[test]
fn the_version_may_be_a_text() {
    let mut depends_on_version = 0;
    for row in &rows() {
        let release = row.compiler.split(' ').nth(1).unwrap();
        // The rows before 0.5.9 name no version at all.
        let names_release = !release.contains('-') && !release.starts_with("0.4.");
        if row.contract == "Words" || !names_release {
            continue;
        }
        let code = &row.runtime;
        let types = found(code);
        for text in [
            release.to_string(),
            format!("{release}+commit.0123abcd"),
            format!("{release}-nightly.2024.10.8+commit.0123abcd"),
        ] {
            // Builds before 0.8.0 with its number may still use the old coder.
            if release == "0.8.0" && text.contains('-') {
                continue;
            }
            let found = found(&with_version(code, &cbor_text(&text)));
            assert_eq!(found, types, "{} {text}", row.contract);
        }
        let unknown = found(&with_version(code, &cbor_text("")));
        depends_on_version += usize::from(unknown != types);
        // Without metadata, nobody knows that solc built this, so there may be less to say, but nothing else.
        let mut without_metadata = code.clone();
        without_metadata.extend([0, 0]);
        let without = found(&without_metadata);
        assert!(without.keys().eq(unknown.keys()), "{}", row.compiler);
        for (selector, types) in &without {
            let words = |types: &str| types.split(',').map(str::to_string).collect::<Vec<_>>();
            let (types, known) = (words(types), words(&unknown[selector]));
            let is_same = types.len() == known.len()
                && (types.iter().zip(&known)).all(|(a, b)| a == b || a == "?");
            assert!(is_same, "{} {selector} {types:?} {known:?}", row.compiler);
        }
        for version in [
            cbor_text(""),
            cbor_text("0.8"),
            cbor_text("0.8.x"),
            cbor_text("0.99999999999.1"),
            cbor_text("nightly"),
            vec![0x44, 0, 8, 28, 0],
            vec![0x80],
            vec![0xf6],
        ] {
            let found = found(&with_version(code, &version));
            assert_eq!(found, unknown, "{} {version:x?}", row.compiler);
        }
    }
    assert!(depends_on_version >= 5, "{depends_on_version}");
}

/// Whether a build before 0.8.0 cleans the elements of an array depends on its date.
#[test]
fn a_build_before_the_new_coder_proves_no_element_types() {
    let rows = rows();
    let row = (rows.iter())
        .find(|row| row.contract == "Types" && row.compiler == "solc 0.8.1 optimized")
        .unwrap();
    let triple = (row.functions.iter()).find(|function| function.name == "triple");
    let selector = &triple.unwrap().selector;
    for (version, expected) in [
        ("0.8.0", "uint256,uint256,uint256"),
        ("0.8.0+commit.0123abcd", "uint256,uint256,uint256"),
        ("0.8.1-nightly.2021.1.2", "uint256,uint256,uint256"),
        ("0.8.0-nightly.2020.12.1+commit.0123abcd", "?,?,?"),
        ("0.7.6", "?,?,?"),
    ] {
        let found = found(&with_version(&row.runtime, &cbor_text(version)));
        assert_eq!(found[selector], expected, "{version}");
    }
}

/// The sources of the matrix, compiled by Solar. Like old versions of solc it writes no version of solc into
/// the metadata, but its encoder does not clean the words that it gets. Before Shanghai it pushes a zero with
/// `RETURNDATASIZE`, also to read the selector.
#[test]
fn solar_cleans_where_it_loads() {
    let (mut right, mut wrong) = (0, Vec::new());
    for row in parse(include_str!("fixtures/return_types/solar.txt")) {
        let found = found(&row.runtime);
        for function in &row.functions {
            let Some(types) = found.get(&function.selector) else {
                continue;
            };
            let (types, returns) = (types.split(','), function.returns.split(','));
            // The source has an array of structs here, and the code shows only that it is an array.
            if function.name == "allPositions" {
                assert_eq!(types.collect::<Vec<_>>(), ["?[]"]);
                continue;
            }
            assert_eq!(types.clone().count(), returns.clone().count());
            for (found, returned) in types.zip(returns) {
                right += usize::from(found == returned);
                if found != returned && found != "?" {
                    wrong.push(function.name.clone());
                }
            }
        }
    }
    // The code of a narrow value that is converted to `uint256` is the same as without the conversion.
    wrong.sort();
    wrong.dedup();
    assert_eq!(wrong, ["maskedWord", "widened", "widenedOwner"]);
    assert!(right >= 114, "{right}");
}

/// Solar compares a parameter with the largest value of its type and does not clean it, not even for a result. The
/// size of a result is its start and the length of a list times the size of an element, which can be several words.
#[test]
fn solar_returns_what_it_has_checked() {
    let builds = parse(include_str!("fixtures/return_types/checked.txt"));
    assert_eq!(builds.len(), 4);
    for row in builds {
        let types = found(&row.runtime);
        let is_optimized = row.compiler != "solar 0.3.1 unoptimized";
        for function in &row.functions {
            let expected = match function.name.as_str() {
                // Nobody can tell a list of pairs from one of structs with two members.
                "pairs" | "given" | "triples" | "points" => None,
                // The data is copied in one piece.
                "pairsAsGiven" | "pointsAsGiven" | "wordsAsGiven" => None,
                _ if row.compiler.starts_with("solc") => Some(function.returns.as_str()),
                // Each element is checked like a parameter.
                "asGiven" => Some("?[]"),
                // The code is that of `who`.
                "converted" => Some("address"),
                "limited" if is_optimized => Some("address"),
                "limited" => Some("?"),
                // The same code for a number that is converted to a wider type and for one that is not.
                "number" | "widened" if is_optimized => Some("?"),
                "tag" => Some("?"),
                "widened" => Some("uint8"),
                "two" if is_optimized => Some("address,?"),
                "flags" if !is_optimized => Some("?,bool[]"),
                "plain" if is_optimized => None,
                _ => Some(function.returns.as_str()),
            };
            let actual = types.get(&function.selector).map(String::as_str);
            assert_eq!(actual, expected, "{} ({})", function.name, row.compiler);
        }
    }
}

/// The first function returns an address and the second a flag. If the selector is not recognized, the walk
/// goes through both, and nothing is known about either.
#[test]
fn a_path_that_did_not_read_the_selector_proves_nothing() {
    let functions = |start: &str, head: &str| {
        let code = |head: &str| {
            asm(&format!(
                "6080 6040 52 {start} {head} 60e0 1c 80 63aabbccdd 14 @a 57 63aabbccee 14 @b 57 5f5ffd
                 a: {} b: {}",
                encode("33"),
                encode("5f54 15 15"),
            ))
        };
        // The report lists both functions, whether or not the dispatcher is understood.
        let report = analyze_bytecode(&code("5f 35")).0;
        assert_eq!(report.dispatch.functions.len(), 2);
        let types = return_types(&code(head), &report);
        ["0xaabbccdd", "0xaabbccee"]
            .map(|selector| types.get(selector).map(|types| types.join(",")))
    };
    let both = [Some("address".to_string()), Some("bool".to_string())];
    // `RETURNDATASIZE` is zero as long as no other contract was called.
    assert_eq!(functions("", "5f 35"), both);
    assert_eq!(functions("", "3d 35"), both);
    for call in ["f0", "f1", "f2", "f4", "f5", "fa"] {
        let start = format!("5f 5f 5f 5f 5f 33 5a {call} 50");
        assert_eq!(functions(&start, "5f 35"), both, "{call}");
        assert_eq!(functions(&start, "3d 35"), [None, None], "{call}");
    }
}

/// Which function runs depends on a stored word here, so the selector decides nothing.
#[test]
fn a_comparison_with_an_unknown_word_does_not_read_the_selector() {
    let functions = |word: &str| {
        let code = asm(&format!(
            "6080 6040 52 {word} 5f 35 14 @a 57 5f35 60e0 1c 80 63aabbccdd 14 @a 57 63aabbccee 14 @b 57 5f5ffd
             a: {} b: {}",
            encode("33"),
            encode("5f54 15 15"),
        ));
        let found = found(&code);
        ["0xaabbccdd", "0xaabbccee"].map(|selector| found.get(selector).cloned())
    };
    let address = Some("address".to_string());
    let flag = Some("bool".to_string());
    assert_eq!(functions("5f54"), [address.clone(), flag.clone()]);
    let other = format!("7f 11223344 {}", "00".repeat(28));
    assert_eq!(functions(&other), [address, flag]);
}

/// The proxy of Safe answers `masterCopy()` if the first word is the selector and nothing else.
#[test]
fn the_selector_can_be_compared_as_a_whole_word() {
    let word = |selector: &str| format!("7f {selector} {} 5f 35 14", "00".repeat(28));
    let code = asm(&format!(
        "6080 6040 52 {} @a 57 {} @b 57 5f35 60e0 1c 80 63aabbccdd 14 @a 57 63aabbccee 14 @b 57 5f5ffd
         a: {} b: {}",
        word("aabbccdd"),
        word("aabbccee"),
        encode("33"),
        encode("5f54 15 15"),
    ));
    let report = analyze_bytecode(&code).0;
    let types = |code: &[u8]| {
        let types = return_types(code, &report);
        ["0xaabbccdd", "0xaabbccee"]
            .map(|selector| types.get(selector).map(|types| types.join(",")))
    };
    let both = [Some("address".to_string()), Some("bool".to_string())];
    assert_eq!(types(&code), both);
    // Nothing else reads the selector here: all other calls end.
    let only_words = asm(&format!(
        "6080 6040 52 {} @a 57 {} @b 57 5f5ffd a: {} b: {}",
        word("aabbccdd"),
        word("aabbccee"),
        encode("33"),
        encode("5f54 15 15"),
    ));
    assert_eq!(types(&only_words), both);
}

/// `x << n >> n` is a mask, and with an arithmetic shift a sign extension.
#[test]
fn a_word_that_is_shifted_and_shifted_back_is_cleaned() {
    for (shifts, expected) in [
        ("6060 1b 6060 1c", "address"),
        ("60f8 1b 60f8 1c", "uint8"),
        ("60e8 1b 60e8 1d", "int24"),
        // Shifted back by less, or by more.
        ("6060 1b 6058 1c", "?"),
        ("6058 1b 6060 1c", "?"),
        // Not whole bytes, nothing at all, and in the other order.
        ("605f 1b 605f 1c", "?"),
        ("5f 1b 5f 1c", "uint256"),
        ("6060 1c 6060 1b", "?"),
        // Something else happened in between.
        ("6060 1b 5f54 01 6060 1c", "?"),
        ("6060 1b 6001 17 6060 1c", "?"),
        ("6060 1b 19 6060 1c", "?"),
        // Another word was shifted left, and this one was not.
        ("6060 1b 5f54 6060 1c 90 50", "?"),
        ("6060 1b 5f54 6060 1d 90 50", "uint256"),
        ("5f54 6060 1b 90 6060 1c 90 50", "?"),
        ("80 6060 1b 50 6060 1c", "?"),
        // The word that was shifted left, although another one lies on top of it at first.
        ("6060 1b 5f54 90 6060 1c 90 50", "address"),
    ] {
        let found = returned(&encode(&format!("5f54 {shifts}")));
        assert_eq!(found.as_deref(), Some(expected), "{shifts}");
    }
}

/// Vyper returns words as they are, and nothing writes the variables of this contract, so an `address`
/// looks like a number. `vyper_returns.rs` has contracts that show more.
#[test]
fn variables_of_vyper_that_nothing_writes_have_no_known_type() {
    let rows = rows();
    let mut vyper = rows.iter().filter(|row| row.contract == "Words").peekable();
    assert!(vyper.peek().is_some());
    for row in vyper {
        let types = found(&row.runtime);
        for function in &row.functions {
            let expected = match function.name.as_str() {
                "owner" | "active" | "amount" => "?",
                "is_owner" => "bool",
                "title" => "string",
                name => panic!("no expectation for {name}"),
            };
            let actual = types.get(&function.selector).map(String::as_str);
            assert_eq!(actual, Some(expected), "{} {}", row.compiler, function.name);
        }
        assert_eq!(types.len(), row.functions.len());
    }
}

/// Most contracts of Solar on mainnet have no metadata. Its code shows the compiler too.
#[test]
fn solar_is_recognized_without_metadata() {
    let mut functions = 0;
    for row in parse(include_str!("fixtures/return_types/solar.txt")) {
        let (report, ..) = analyze_bytecode(&row.runtime);
        assert_eq!(report.metadata.unwrap().compiler.as_deref(), Some("solar"));
        let types = found(&row.runtime);
        functions += types.len();
        let without = found(&row.runtime[..report.exec_len]);
        assert_eq!(without, types, "{} {}", row.contract, row.compiler);
    }
    assert!(functions >= 100, "{functions}");
}

/// One habit of Solar proves nothing, others have it too: Fe shortens labels, Vyper stores numbers at the
/// address of solc's free memory pointer, and code written by hand reverts from scratch memory.
#[test]
fn it_takes_two_habits_to_recognize_solar() {
    let address = "5f54 6001 60a0 1b 6001 90 03 16";
    // Whether the first jump has a short label, a panic, and a free pointer that is set in the function.
    let program = |start: &str, short: bool, panic: &str, pointer: &str| {
        let label = if short { "%" } else { "@" };
        asm(&format!(
            "{start} 34 {label}bad 57 5f35 60e0 1c 80 63aabbccdd 14 @f 57 5f5ffd \
             bad: {panic} f: {pointer} {address} 5f 52 6020 5f f3"
        ))
    };
    let types = |code: &[u8]| found(code).remove(SELECTOR);
    const PANIC: &str = "634e487b71 5f 52 6011 6020 52 6024 601c fd";
    const POINTER: &str = "6080 6040 52";
    for (short, panic, pointer) in (0..8).map(|n| (n & 1 != 0, n & 2 != 0, n & 4 != 0)) {
        let code = program(
            "",
            short,
            if panic { PANIC } else { "5f5ffd" },
            if pointer { POINTER } else { "" },
        );
        let is_solar = [short, panic, pointer].iter().filter(|&&b| b).count() >= 2;
        let expected = is_solar.then_some("address");
        assert_eq!(
            types(&code).as_deref(),
            expected,
            "{short} {panic} {pointer}"
        );
        // Metadata without the name of a compiler was written by an old solc, or by something else.
        let unnamed = hex::decode("a16c6578706572696d656e74616cf5000f").unwrap();
        assert_eq!(types(&[code, unnamed].concat()), None);
    }
    for (panic, pointer) in [
        // Shifted to the front of the word, as solc does, or another error.
        ("634e487b71 60e0 1b 5f 52 6011 6004 52 6024 5f fd", ""),
        ("6308c379a0 5f 52 6011 6020 52 6024 601c fd", ""),
        ("634e487b71 5f 52 6004 601c fd", ""),
        // Below the memory that Solidity reserves, another address, and a number that was computed.
        ("5f5ffd", "6020 6040 52"),
        ("5f5ffd", "6080 6060 52"),
        ("5f5ffd", "6080 30 6040 52 50"),
        ("5f5ffd", "6080 6040 50 50"),
    ] {
        let code = program("", true, panic, pointer);
        assert_eq!(types(&code), None, "{panic} | {pointer}");
    }
    // Numbers that look like labels, but nothing is there to jump to.
    let code = program("", false, PANIC, "5f 6001 57");
    assert_eq!(types(&code), None);
}

/// solc sets the free memory pointer first, whatever else the code looks like. What Solar does to the
/// elements of an array counts for Solar only.
#[test]
fn code_that_sets_the_free_pointer_first_is_not_of_solar() {
    let body = |start: &str, pointer: &str| {
        asm(&format!(
            "{start} 34 %bad 57 5f35 60e0 1c 80 63aabbccdd 14 @f 57 5f5ffd \
             bad: 634e487b71 5f 52 6011 6020 52 6024 601c fd f: {pointer} {}",
            dynamic("", "", "6005 1b")
        ))
    };
    let types = |code: &[u8]| found(code).remove(SELECTOR);
    let pointer = "6080 6040 52";
    assert_eq!(types(&body("", pointer)).as_deref(), Some("uint256[]"));
    assert_eq!(types(&body(pointer, "")).as_deref(), Some("?[]"));
    assert_eq!(types(&body(pointer, pointer)).as_deref(), Some("?[]"));
}

/// Assemble hex, `@name` (pushes the address of a label), `%name` (with one byte), and `name:` (a
/// `JUMPDEST`).
fn asm(source: &str) -> Vec<u8> {
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut uses = Vec::new();
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, 2, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_prefix('%') {
            uses.push((code.len() + 1, 1, name));
            code.extend([0x60, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len() as u16);
            code.push(0x5b);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, len, name) in uses {
        let address = labels[name].to_be_bytes();
        assert!(address[..2 - len].iter().all(|&b| b == 0), "{name}");
        code[at..at + len].copy_from_slice(&address[2 - len..]);
    }
    code
}

const SELECTOR: &str = "0xaabbccdd";

/// A contract in the manner of solc, without metadata, whose only function runs `body`.
fn contract(body: &str) -> Vec<u8> {
    asm(&format!(
        "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 @f 57 5f5ffd f: {body}"
    ))
}

fn returned(body: &str) -> Option<String> {
    found(&contract(body)).remove(SELECTOR)
}

/// Loads the free memory pointer, stores what `value` computes there, and returns it.
fn encode(value: &str) -> String {
    format!("6040 51 {value} 81 52 6020 90 f3")
}

#[test]
fn the_cleanup_is_the_type() {
    for (value, expected) in [
        ("5f54 15 15", "bool"),
        ("5f54 60ff 16", "uint8"),
        ("5f54 6001 6001 60a0 1b 03 16", "address"),
        ("5f54 6002 0b", "int24"),
        ("5f54 6001 6001 60e0 1b 03 19 16", "bytes4"),
        ("5f54", "uint256"),
        // What the EVM gives as an address: the caller, and a new contract. A balance is none.
        ("33", "address"),
        ("5f 5f 5f f0", "address"),
        ("5f 5f 5f 5f f5", "address"),
        ("33 31", "uint256"),
        // Not masks of a type.
        ("5f54 600f 16", "?"),
        ("5f54 61ff00 16", "?"),
        // Half a word, moved to the low end: narrow, but the reason is not known.
        ("5f54 6080 1c", "?"),
        // A constant whose cleanup may have been folded.
        ("6001", "?"),
    ] {
        assert_eq!(
            returned(&encode(value)).as_deref(),
            Some(expected),
            "{value}"
        );
    }
}

/// A constant can look like a mask too. The mask of the cleanup is the one that was written later, whatever
/// `DUP` and `SWAP` do to the order of the two.
#[test]
fn a_constant_that_looks_like_a_mask_is_not_the_cleanup() {
    let (byte, mask) = ("60ff", "67ffffffffffffffff");
    let all_ones = format!("7f{}", "ff".repeat(32));
    for (value, expected) in [
        // The mask on top, and below a copy of the value.
        (format!("{byte} {mask} 16"), "uint64"),
        (format!("{byte} {mask} 81 16 90 50"), "uint64"),
        (format!("{byte} {mask} 90 16"), "uint64"),
        (format!("{byte} 5f {mask} 90 91 16 90 50"), "uint64"),
        // The mask is computed, or narrower than the value.
        (format!("{byte} 6001 6001 6040 1b 03 81 16 90 50"), "uint64"),
        (format!("{all_ones} {mask} 81 16 90 50"), "uint64"),
        (format!("{mask} {byte} 81 16 90 50"), "uint8"),
        // Other instructions between the literals and the `AND`.
        (format!("{byte} {mask} 5f 54 15 50 90 16"), "uint64"),
        // A copy of the mask is no newer than the mask.
        (format!("{mask} 5f 54 81 16 90 50"), "uint64"),
    ] {
        let found = returned(&encode(&value));
        assert_eq!(found.as_deref(), Some(expected), "{value}");
    }
    // The value comes from another block, and the encoder swaps it to the top.
    let encoder = format!("{byte} @g 56 g: 6040 51 {mask} 90 91 16 81 52 6020 90 f3");
    assert_eq!(returned(&encoder).as_deref(), Some("uint64"));
}

/// What happened before the code that encodes the result may belong to a conversion.
#[test]
fn an_earlier_cleanup_is_not_the_type() {
    let early = "5f54 60ff 16 6040 51 90 81 52 6020 90 f3";
    assert_eq!(returned(early).as_deref(), Some("?"));
}

/// `pipelines.sol` in both pipelines and with different numbers of runs, which decide where the only cleanup is.
#[test]
fn the_pipeline_shows_what_a_missing_cleanup_means() {
    let (mut open, mut other) = (BTreeMap::new(), BTreeMap::new());
    for row in parse(include_str!("fixtures/return_types/pipelines.txt")) {
        let is_ir = row.compiler.ends_with("via-ir");
        let found = found(&row.runtime);
        for function in &row.functions {
            let types = found.get(&function.selector).map_or("?", String::as_str);
            let builds = if types == function.returns {
                continue;
            } else if types.contains('?') {
                &mut open
            } else {
                &mut other
            };
            let key = (is_ir, function.name.clone(), types.to_string());
            *builds.entry(key).or_insert(0) += 1;
        }
    }
    let of = |builds: &BTreeMap<(bool, String, String), i32>, ir: bool| {
        let builds = builds.iter().filter(|((is_ir, ..), _)| *is_ir == ir);
        let lines = builds.map(|((_, name, types), n)| format!("{name} {types} {n}"));
        lines.collect::<Vec<_>>()
    };
    let in_all_four = |names: &[&str]| {
        // Inline assembly does not clean what it returns, which says nothing about the type.
        let by_hand = ["flagByHand", "numberByHand", "ownerByHand", "smallByHand"];
        let names: BTreeSet<&str> = names.iter().copied().chain(by_hand).collect();
        let lines = names.iter().map(|name| format!("{name} ? 4"));
        lines.collect::<Vec<_>>()
    };
    // Without a jump in front of the encoder, the cleanup of a constant is folded.
    assert_eq!(of(&open, false), in_all_four(&["lastPhase", "minusSix"]));
    // The first result is `uint256(small)`, and the second one `small`, which is cleaned only once.
    assert_eq!(of(&other, false), ["mixed uint8,uint8,address 4"]);
    // This pipeline cleans once, whatever the source converts. Only addresses are worth a guess.
    let constants = [
        "decimals",
        "fee",
        "lastPhase",
        "minusFive",
        "minusSix",
        "noRole",
    ];
    let numbers = [
        "halfAsNumber",
        "smallAsNumber",
        "smallOne",
        "tickAsNumber",
        "tickNow",
    ];
    let mut of_open = of(&open, true);
    of_open.retain(|line| !line.starts_with("mixed "));
    assert_eq!(of_open, in_all_four(&[&constants[..], &numbers].concat()));
    assert_eq!(
        of(&other, true),
        [
            "entryAsNumbers address,uint64 4",
            "flagAsNumber uint8 4",
            "longNumber address 4",
            "mixed uint8,uint8,address 3",
            "numberOrFive uint8 4",
            "ownerAsNumber address 4",
        ]
    );
}

/// solc 0.8.28 wrote this into the metadata of `code`.
fn built_by_solc(code: Vec<u8>) -> Vec<u8> {
    [code, hex::decode("a164736f6c634300081c000a").unwrap()].concat()
}

/// Loads the free memory pointer, stores the word on top of the stack there, reads the pointer once more to get the
/// size, and returns: the older pipeline of solc.
const ENCODER: &str = "6040 51 90 81 52 6020 01 6040 51 80 91 03 90 f3";

/// The older pipeline optimizes one block at a time. A word that was made in another block than the encoder would have
/// been cleaned by it if its type were narrower.
#[test]
fn a_word_from_another_block_that_the_encoder_did_not_clean_is_a_whole_one() {
    let of = |body: &str| found(&built_by_solc(contract(body))).remove(SELECTOR);
    let owner = "5f54 6001 6001 60a0 1b 03 16";
    for value in ["6005", "5f", "5f54 60ff 16", owner, "5f54 60f8 1c"] {
        let handed = of(&format!("{value} @g 56 g: {ENCODER}"));
        assert_eq!(handed.as_deref(), Some("uint256"), "{value}");
        // The block behind a condition is another one, too.
        let handed = of(&format!("{value} 5f35 @g 57 {ENCODER} g: 5f5ffd"));
        assert_eq!(handed.as_deref(), Some("uint256"), "{value}");
        // In the same block, the cleanup of the encoder may have been dropped.
        let inlined = of(&format!("{value} {ENCODER}"));
        assert_eq!(inlined.as_deref(), Some("?"), "{value}");
        let copied = of(&format!("{value} @g 56 g: 80 90 50 {ENCODER}"));
        assert_eq!(copied.as_deref(), Some("uint256"), "{value}");
        let changed = of(&format!("{value} @g 56 g: 5f 01 {ENCODER}"));
        assert_eq!(changed.as_deref(), Some("?"), "{value}");
        // Another compiler, or nobody knows which one.
        let unnamed = returned(&format!("{value} @g 56 g: {ENCODER}"));
        assert_eq!(unnamed.as_deref(), Some("?"), "{value}");
    }
    // The encoder cleans it, before or behind a copy.
    for clean in ["60ff 16", "80 60ff 16 90 50"] {
        let encoder = format!("6040 51 90 {clean} 81 52 6020 01 6040 51 80 91 03 90 f3");
        let cleaned = of(&format!("5f54 @g 56 g: {encoder}"));
        assert_eq!(cleaned.as_deref(), Some("uint8"), "{clean}");
    }
    // An enum is not cleaned but checked, which ends the block that read the pointer.
    let checked = "6040 51 90 6004 81 10 @s 57 5f5ffd s: 81 52 6020 01 6040 51 80 91 03 90 f3";
    for (value, expected) in [("6002", "?"), ("5f54 60ff 16", "uint8")] {
        let phase = of(&format!("{value} @g 56 g: {checked}"));
        assert_eq!(phase.as_deref(), Some(expected), "{value}");
    }
    // Inline assembly that returns a word does not clean it, whatever the type is. All of these read the pointer once
    // more, but only the encoder of solc returns from there and measures from there: `return(mload(0x40), 0x20)`,
    // `return(p, sub(end, mload(0x40)))`, `return(mload(0x40), sub(end, p))`, and `return(p, sub(mload(0x40), p))`.
    for by_hand in [
        "6040 51 52 6020 6040 51 f3",
        "6040 51 90 81 52 6040 51 81 6020 01 03 90 f3",
        "6040 51 90 81 52 80 6020 01 03 6040 51 f3",
        "6040 51 90 81 52 80 6020 01 6040 52 80 6040 51 03 90 f3",
    ] {
        for (value, expected) in [("6005", "?"), (owner, "?"), ("5f54 15 15", "bool")] {
            let types = of(&format!("{value} @g 56 g: {by_hand}"));
            assert_eq!(types.as_deref(), Some(expected), "{value} {by_hand}");
        }
    }
    // The word is replaced by one that comes from the code itself.
    let replaced = format!(
        "6005 @g 56 g: 6040 51 90 81 52 6020 6001 @data 01 82 39
         6020 01 6040 51 80 91 03 90 f3 data: {}05",
        "00".repeat(31)
    );
    assert_eq!(of(&replaced).as_deref(), Some("?"));
    // One path hands over a word, and on the other one it was made here.
    let paths = format!("5f35 @h 57 6005 @g 56 h: 5f54 60ff 16 {ENCODER} g: {ENCODER}");
    assert_eq!(of(&paths).as_deref(), Some("?"));
}

/// In the via-IR pipeline nothing is read behind the encoder, and the only cleanup may be in front of it. `owner` and
/// `uint256(uint160(owner))` have the same code there, so this has the name of the more common one.
#[test]
fn an_address_is_one_wherever_via_ir_cleaned_it() {
    for (bits, expected) in [("a0", "address"), ("98", "?"), ("a8", "?"), ("80", "?")] {
        let value = format!("5f54 6001 6001 60{bits} 1b 03 16");
        let via_ir = format!("{value} 6040 51 90 81 52 6020 90 f3");
        assert_eq!(returned(&via_ir).as_deref(), Some(expected), "{bits}");
        // The older pipeline had a chance to drop the other cleanup, or the source has a conversion.
        let older = built_by_solc(contract(&format!("{value} {ENCODER}")));
        assert_eq!(found(&older)[SELECTOR], "?", "{bits}");
    }
}

/// Such as the hash that names a role. Nobody has to guess the type of a value that no narrower one has.
#[test]
fn a_constant_that_fits_no_narrower_type_is_a_whole_word() {
    for (bytes, expected) in [
        (["9f", "2d", "a7", "a6"], "uint256"),
        (["01", "00", "00", "01"], "uint256"),
        // One more than the numbers of `int248`.
        (["ff", "7f", "ff", "ff"], "uint256"),
        // `bytes31`, `uint248`, `int8`, and `int248`.
        (["9f", "2d", "a7", "00"], "?"),
        (["", "2d", "a7", "a6"], "?"),
        (["ff", "ff", "ff", "fb"], "?"),
        (["ff", "80", "00", "01"], "?"),
    ] {
        let [first, second, middle, last] = bytes;
        // Without zeros in front, as solc does it.
        let push = if first.is_empty() { "7e" } else { "7f" };
        let value = format!("{push} {first} {second} {} {last}", middle.repeat(29));
        let found = returned(&encode(&value));
        assert_eq!(found.as_deref(), Some(expected), "{value}");
    }
    // Another path may show that the type is narrower, and then neither is certain.
    let hash = format!("7f{}", "a7".repeat(32));
    let (byte, word) = (encode("5f54 60ff 16"), encode(&hash));
    let found = returned(&format!("5f35 @g 57 {byte} g: {word}"));
    assert_eq!(found.as_deref(), Some("?"));
}

/// Numbers are smaller than addresses, and hashes are larger.
#[test]
fn a_constant_as_long_as_an_address_is_one() {
    for (value, expected) in [
        (format!("73{}", "c0".repeat(20)), "address"),
        (format!("73 0001 {}", "c0".repeat(18)), "address"),
        (format!("73 0000 {}", "c0".repeat(18)), "?"),
        (format!("74 01 {}", "c0".repeat(20)), "?"),
        // `address(0)` on another path is one as well, but a number that is computed is not.
        (format!("5f35 15 73{} 02", "c0".repeat(20)), "uint256"),
    ] {
        let found = returned(&encode(&value));
        assert_eq!(found.as_deref(), Some(expected), "{value}");
    }
    let weth = encode(&format!("73{}", "c0".repeat(20)));
    // A stored word that nobody cleaned shows that the type is a whole one.
    for (other, expected) in [
        ("5f", "address"),
        ("5f54 60ff 16", "?"),
        ("5f54", "uint256"),
    ] {
        let other = encode(other);
        let found = returned(&format!("5f35 @g 57 {weth} g: {other}"));
        assert_eq!(found.as_deref(), Some(expected), "{other}");
    }
}

#[test]
fn paths_must_agree() {
    let paths = |first: &str, second: &str| returned(&format!("5f35 @g 57 {first} g: {second}"));
    let (flag, byte, word) = ("5f54 15 15", "5f54 60ff 16", "5f54");
    // `false` is a bool on one path and cleaned on the other.
    let same = paths(&encode(flag), &encode("5f"));
    assert_eq!(same.as_deref(), Some("bool"));
    for (first, second) in [(flag, byte), (flag, word), (flag, "6002")] {
        let types = paths(&encode(first), &encode(second));
        assert_eq!(types.as_deref(), Some("?"), "{first} / {second}");
    }
    // Results of different lengths come from inline assembly.
    assert_eq!(paths(&encode(flag), "5f 5f f3"), None);
}

/// An immutable that fills its word looks like a literal here, but another deployment has another value
/// and may take the other path.
#[test]
fn a_condition_on_an_immutable_hides_no_path() {
    let (flag, byte) = ("5f54 15 15", "5f54 60ff 16");
    let paths = |condition: &str, first: &str, second: &str| {
        let (first, second) = (encode(first), encode(second));
        returned(&format!("{condition} @g 57 {first} g: {second}"))
    };
    let hash = format!("7f{}", "a7".repeat(32));
    for condition in [
        hash.clone(),
        format!("{hash} 15"),
        format!("{hash} {hash} 14"),
        // What is left of it says no more: the length in a short text of OpenZeppelin, and its first byte.
        format!("60ff {hash} 16 601f 10"),
        format!("{hash} 60f8 1c 60a7 14"),
    ] {
        let different = paths(&condition, flag, byte);
        assert_eq!(different.as_deref(), Some("?"), "{condition}");
        let same = paths(&condition, flag, flag);
        assert_eq!(same.as_deref(), Some("bool"), "{condition}");
    }
    // A literal is the same in every deployment. Those that fill the word and begin with ones are masks and
    // negative numbers.
    let ones = format!("7f{}", "ff".repeat(32));
    for (condition, expected) in [
        ("5f", "bool"),
        ("6001", "uint8"),
        (&format!("{ones} 15"), "bool"),
        (&format!("{ones} {ones} 14"), "uint8"),
        // `1 << 248` begins like an immutable, but the code computes it.
        ("6001 60f8 1b", "uint8"),
        ("6001 60f8 1b 15", "bool"),
        ("6001 6001 60f8 1b 03", "uint8"),
        // Also if it is a constant as well, which solc pushes in full for many runs.
        (
            &format!("7f01{} 50 6001 6001 60f8 1b 03", "00".repeat(31)),
            "uint8",
        ),
    ] {
        let found = paths(condition, flag, byte);
        assert_eq!(found.as_deref(), Some(expected), "{condition}");
    }
}

/// `name()` returns an immutable or, if the name is longer than here, a variable.
#[test]
fn a_text_that_another_deployment_keeps_elsewhere_is_one() {
    let matrix = include_str!("fixtures/wide_immutables/matrix.txt");
    let builds: Vec<_> = (matrix.lines().filter(|row| !row.starts_with('#')))
        .map(|row| row.rsplit_once(' ').expect("compiler and runtime"))
        .collect();
    assert_eq!(builds.len(), 14);
    for (compiler, runtime) in builds {
        let types = found(&hex::decode(runtime).expect("fixture hex"));
        assert_eq!(types["0x06fdde03"], "string", "{compiler}");
        assert_eq!(types["0x2ddbd13a"], "uint256", "{compiler}");
    }
}

/// `words` returned one after the other. Each is the code that computes it.
fn encode_words(words: &[&str]) -> String {
    let stores: String = (words.iter().enumerate())
        .map(|(i, word)| format!("{word} 81 60{:02x} 01 52 ", 32 * i))
        .collect();
    format!("6040 51 {stores} 60{:02x} 90 f3", 32 * words.len())
}

/// The offset of a text of known size is a constant like any other, but what lies there must be a length
/// and that many bytes.
#[test]
fn an_offset_among_the_results_leads_to_a_text() {
    let ten_bytes = format!("7f{}{}", "61".repeat(10), "00".repeat(22));
    let eleven_bytes = format!("7f{}{}", "61".repeat(11), "00".repeat(21));
    let (flag, word) = ("5f54 15 15", "5f54");
    for (words, expected) in [
        (&[flag, "6040", "600a", &ten_bytes][..], Some("bool,string")),
        (&["6040", flag, "600a", &ten_bytes], Some("string,bool")),
        (
            &["6040", "6080", "600a", &ten_bytes, "600a", &ten_bytes],
            Some("string,string"),
        ),
        // `(64, text)` or `(text, 64)`: one of these is the offset, and the other one a value.
        (&["6040", "6040", "600a", &ten_bytes], None),
        (&["6060", flag, "6060", "600a", &ten_bytes], None),
        // The first number leads to the second text, as if there were five results.
        (
            &[
                "60a0", "6060", "60a0", "600a", &ten_bytes, "600a", &ten_bytes,
            ],
            None,
        ),
        // The text is longer than its length says.
        (&[flag, "6040", "600a", &eleven_bytes], None),
        // Two bytes or an array of two words, and one byte or an array of one word.
        (&[flag, "6040", "6002", word, word], None),
        (&[flag, "6040", "6001", word], None),
        // What lies behind the ten bytes is zero in a text. Nobody knows that of a stored word, but a
        // cleanup shows it.
        (&[flag, "6040", "600a", word], None),
        (
            &[flag, "6040", "600a", "5f54 6001 6001 60b0 1b 03 19 16"],
            Some("bool,string"),
        ),
        (
            &[flag, "6040", "600a", "5f54 6001 6001 60a8 1b 03 19 16"],
            None,
        ),
        (&[flag, "6040", "600a", "5f54 60ff 16"], None),
        (&["6040", word, "600a", word], None),
        // The last word of a text that is copied.
        (&[flag, "6040", "600a", "6060 51"], Some("bool,string")),
        // All 32 bytes are used.
        (&[flag, "6040", "6020", word], Some("bool,string")),
        // Nothing at the offset: no length, a length that does not fit, or an offset that is none.
        (&["6040", word], Some("?,uint256")),
        (&[flag, "6040", word, word], Some("bool,?,uint256,uint256")),
        (&[flag, "6040", "6021", word], Some("bool,?,?,uint256")),
        (&[flag, "6020", "600a", word], Some("bool,?,?,uint256")),
        (&[flag, "6041", "600a", word], Some("bool,?,?,uint256")),
    ] {
        let found = returned(&encode_words(words));
        assert_eq!(found.as_deref(), expected, "{words:?}");
    }
}

/// `(true, text)` with ten bytes. Whoever writes them has to leave zeros behind them.
#[test]
fn zeros_behind_a_text_survive_what_is_written_around_them() {
    let eleven_bytes = format!("7f{}{}", "61".repeat(11), "00".repeat(21));
    let cleaned = "5f54 6001 6001 60b0 1b 03 19 16";
    let head = "6040 51 6001 81 52 6040 81 6020 01 52 600a 81 6040 01 52";
    let end = "6080 90 f3";
    let behind = |write: &str| returned(&format!("{head} {write} {end}"));
    let copied = "600a 5f 82 6060 01 37";
    for (write, expected) in [
        // solc copies the bytes and stores a zero behind them. Solar copies them over one.
        (format!("{copied} 5f 81 606a 01 52"), Some("?,string")),
        (format!("5f 81 6060 01 52 {copied}"), Some("?,string")),
        (
            format!("{cleaned} 81 6060 01 52 {copied}"),
            Some("?,string"),
        ),
        // What was there before may be longer, or is not known.
        (format!("{eleven_bytes} 81 6060 01 52 {copied}"), None),
        (format!("5f54 81 6060 01 52 {copied}"), None),
        // Not behind them, no zero, or nothing.
        (format!("{copied} 5f 81 606b 01 52"), None),
        (format!("{copied} 5f54 81 606a 01 52"), None),
        (copied.to_string(), None),
        // One byte of a stored word is replaced, or all of it.
        ("5f54 81 6060 01 52 6001 81 6062 01 53".to_string(), None),
        ("6020 5f 82 6060 01 37".to_string(), None),
    ] {
        assert_eq!(behind(&write).as_deref(), expected, "{write}");
    }
}

/// A number that leads to another word may be the offset of a text from storage, whose length is not known. Then the
/// paths for longer texts return more, so all of them have to be seen.
#[test]
fn a_number_that_leads_to_another_word_is_a_result_if_all_paths_have_the_same_size() {
    let three = encode_words(&["5f54 15 15", "6040", "6001 54"]);
    let four = encode_words(&["5f54 15 15", "6040", "6001 54", "6002 54"]);
    let plain = encode_words(&["5f54 15 15", "6002 54", "6001 54"]);
    let paths = returned_on_two_paths;
    let numbers = Some("bool,?,uint256".to_string());
    assert_eq!(returned(&three), numbers);
    assert_eq!(paths(&three, &three), numbers);
    // A failure returns nothing of this type.
    assert_eq!(paths(&three, "5f 5f fd"), numbers);
    // The same words with one more, as for a text of up to 31 bytes.
    assert_eq!(paths(&three, &four), None);
    // The size depends on a variable, or the path goes on where nobody knows.
    assert_eq!(paths(&three, "5f54 6040 51 f3"), None);
    assert_eq!(paths(&three, "5f54 56"), None);
    // Without such a number, a path that is not understood changes nothing.
    let values = Some("bool,uint256,uint256".to_string());
    assert_eq!(paths(&plain, "5f54 6040 51 f3"), values);
    assert_eq!(paths(&plain, "5f54 56"), values);

    // The number leads to a zero, as for an empty text, or to a length with more than a text behind it. Neither is
    // understood, but both have a known size.
    let empty = encode_words(&["5f54 15 15", "6040", "5f"]);
    let ten = encode_words(&["5f54 15 15", "6040", "600a", "6002 54"]);
    assert_eq!(paths(&three, &empty), numbers);
    let four_numbers = Some("bool,?,uint256,uint256".to_string());
    assert_eq!(paths(&four, &ten), four_numbers);
    // Code that writes a short text and its length at once stores no whole word where the number leads to.
    let store = |word: &str, at: u8| format!("{word} 81 60{at:02x} 01 52");
    let end = |last: &str| {
        format!(
            "6040 51 {} {} {last} 6060 90 f3",
            store("5f54 15 15", 0),
            store("6040", 32)
        )
    };
    assert_eq!(returned(&end(&store("6001 54", 64))), numbers);
    assert_eq!(returned(&end(&store("6001 54", 71))), None);
    // A text from storage has a path for no bytes and one for up to 31.
    assert_eq!(paths(&empty, &four), None);
    assert_eq!(paths(&three, &ten), None);
}

/// What a function returns that ends like `first` or like `second`. Which one comes first in the code does not matter.
fn returned_on_two_paths(first: &str, second: &str) -> Option<String> {
    let one = returned(&format!("6024 35 @g 57 {first} g: {second}"));
    let other = returned(&format!("6024 35 @g 57 {second} g: {first}"));
    assert_eq!(one, other, "{second}");
    one
}

/// A struct that starts with an empty list looks like a text of 64 bytes. With an element, there is one word more than
/// that text needs, and no encoder writes anything behind the last text.
#[test]
fn nothing_lies_behind_the_last_text() {
    let empty = encode_words(&["5f54 15 15", "6040", "6040", "6002 54", "5f"]);
    let one = encode_words(&["5f54 15 15", "6040", "6040", "6002 54", "6001", "6003 54"]);
    let two = encode_words(&[
        "5f54 15 15",
        "6040",
        "6040",
        "6002 54",
        "6002",
        "6003 54",
        "6004 54",
    ]);
    assert_eq!(returned_on_two_paths(&empty, &one), None);
    assert_eq!(returned_on_two_paths(&empty, &two), None);
    // Texts of 64 and of ten bytes, and nothing behind them.
    let long = encode_words(&["5f54 15 15", "6040", "6040", "6002 54", "6003 54"]);
    let ten = format!("69{} 60b0 1b", "61".repeat(10));
    let short = encode_words(&["5f54 15 15", "6040", "600a", &ten]);
    let text = Some("bool,string".to_string());
    assert_eq!(returned_on_two_paths(&long, &short), text);
    assert_eq!(returned_on_two_paths(&long, &long), text);
}

/// `behind.sol`: structs that start with a list, next to a value, and a list between two numbers that look like offsets.
#[test]
fn a_struct_that_starts_with_a_list_is_no_text() {
    let builds = parse(include_str!("fixtures/return_types/behind.txt"));
    assert_eq!(builds.len(), 5);
    for row in builds {
        let types = found(&row.runtime);
        assert_eq!(row.functions.len(), 4, "{}", row.compiler);
        for function in &row.functions {
            let found = types.get(&function.selector).map(String::as_str);
            let label = format!("{} ({})", function.name, row.compiler);
            if function.name == "text" {
                assert_eq!(found, Some(function.returns.as_str()), "{label}");
            } else {
                assert_eq!(found, None, "{label}");
            }
        }
    }
}

/// `inside.sol` in builds of solc 0.4.26 to 0.8.28 and of Solar: structs with a list of structs or another struct in them,
/// and lists and texts that look like such structs.
#[test]
fn a_struct_with_a_list_in_it_is_no_list() {
    let builds = parse(include_str!("fixtures/return_types/inside.txt"));
    assert_eq!(builds.len(), 7);
    let (mut structs, mut without_type) = (0, 0);
    for row in builds {
        let types = found(&row.runtime);
        assert_eq!(row.functions.len(), 13, "{}", row.compiler);
        let is_solar = row.compiler.starts_with("solar");
        for function in &row.functions {
            let label = format!("{} ({})", function.name, row.compiler);
            // Not known yet: Solar stores the second word of a pair where the engine does not look for it.
            if is_solar && matches!(function.name.as_str(), "behind" | "between") {
                continue;
            }
            let is_struct = function.returns.starts_with('(');
            match types.get(&function.selector) {
                Some(types) => {
                    assert_eq!(same_words(types, &function.returns), Ok(()), "{label}");
                    structs += usize::from(is_struct);
                }
                None => {
                    assert!(is_struct || is_solar, "{label} has no type");
                    without_type += usize::from(is_struct);
                }
            }
        }
    }
    assert_eq!((structs, without_type), (6, 27));
}

/// `two_data.sol` in builds of solc 0.4.26 to 0.8.28: two texts or lists in one result. The second one begins where the
/// first one ends, so its offset is a constant if the first one has a constant length.
#[test]
fn a_constant_can_be_the_offset_of_a_second_text_or_list() {
    let builds = parse(include_str!("fixtures/return_types/two_data.txt"));
    assert_eq!(builds.len(), 8);
    let mut with_type = BTreeMap::new();
    for row in builds {
        let types = found(&row.runtime);
        assert_eq!(row.functions.len(), 10, "{}", row.compiler);
        for function in &row.functions {
            let label = format!("{} ({})", function.name, row.compiler);
            if let Some(types) = types.get(&function.selector) {
                // Both are encoded in the same way.
                let declared = function.returns.replace("bytes", "string");
                assert_eq!(same_words(types, &declared), Ok(()), "{label}");
                *with_type.entry(function.name.clone()).or_insert(0) += 1;
            }
        }
    }
    // The numbers are as large as such an offset would be, and nothing is there.
    let expected = [("number", 8), ("numbers", 6), ("without", 6)];
    let expected = expected.map(|(name, count)| (name.to_string(), count));
    assert_eq!(with_type, BTreeMap::from(expected));
}

/// `loaded.sol` in via-IR builds of solc 0.8.13 to 0.8.37. The list that a function loads fills the memory of the walk
/// before the result is encoded.
#[test]
fn a_list_in_memory_leaves_room_for_the_result() {
    let builds = parse(include_str!("fixtures/return_types/loaded.txt"));
    assert_eq!(builds.len(), 3);
    for row in builds {
        let types = found(&row.runtime);
        let type_of = |name: &str| {
            let function = row.functions.iter().find(|f| f.name == name).unwrap();
            types.get(&function.selector).map(String::as_str)
        };
        let label = &row.compiler;
        assert_eq!(type_of("ownerAndFlag"), Some("address,bool"), "{label}");
        assert_eq!(type_of("owners"), Some("address,address"), "{label}");
        assert_eq!(type_of("listAndThree"), None, "{label}");
    }
}

/// The walk knows a few hundred words of memory. A result behind all others keeps its types, and nothing is said about
/// one that was forgotten.
#[test]
fn words_that_were_forgotten_prove_nothing() {
    let others = |count: usize| -> String {
        let store = |i| format!("5f54 61{:04x} 52 ", 0x400 + 32 * i);
        (0..count).map(store).collect()
    };
    let address_and_flag = |at: usize| {
        let (address, flag) = ("5f54 6001 6001 60a0 1b 03 16", "5f54 15 15");
        format!("{address} 61{at:04x} 52 {flag} 61{:04x} 52 ", at + 32)
    };
    let (front, behind) = (0x3c0, 0x400 + 32 * 300);
    for (count, is_known) in [(3, true), (300, false)] {
        let end = |at: usize| format!("6040 61{at:04x} f3");
        let last = others(count) + &address_and_flag(behind) + &end(behind);
        assert_eq!(returned(&last).as_deref(), Some("address,bool"), "{count}");
        let first = address_and_flag(front) + &others(count) + &end(front);
        let expected = is_known.then_some("address,bool");
        assert_eq!(returned(&first).as_deref(), expected, "{count}");
    }
}

/// The word behind the first offset is the length of a list or a text, or the first member of a struct.
#[test]
fn a_length_fits_the_size_on_every_path() {
    let (some, other, third) = ("6001 54", "6002 54", "6003 54");
    let words = |words: &[&str]| encode_words(&[&["6020"], words].concat());
    // A list with two and with three elements, or a struct with a list, whose place the second word tells.
    let two_sizes = |second: &str| {
        let short = words(&[some, second, other]);
        let long = words(&[some, second, other, third]);
        returned_on_two_paths(&short, &long)
    };
    for second in ["6040", "6060"] {
        assert_ne!(two_sizes(second).as_deref(), Some("?[]"), "{second}");
    }
    // Not behind itself, behind the end, no whole word, and not known.
    for second in ["6020", "610100", "6041", some] {
        assert_eq!(two_sizes(second).as_deref(), Some("?[]"), "{second}");
    }
    // A struct with a list and a number looks like a text of 64 bytes while the list is empty.
    let empty = words(&["6040", some, "5f"]);
    let filled = words(&["6040", some, "6001", other]);
    assert_ne!(
        returned_on_two_paths(&empty, &filled).as_deref(),
        Some("string")
    );
    // Two texts, each as long as it says, and one without any data.
    let nothing = words(&["5f"]);
    assert_eq!(
        returned_on_two_paths(&nothing, &empty).as_deref(),
        Some("string")
    );
    let longer = words(&["6060", some, other, third]);
    assert_eq!(
        returned_on_two_paths(&empty, &longer).as_deref(),
        Some("string")
    );
    // 32 and 7 are two numbers if another path returns two of them.
    let numbers = encode_words(&["6020", "6007"]);
    let values = encode_words(&[some, other]);
    assert_eq!(
        returned_on_two_paths(&numbers, &values).as_deref(),
        Some("uint256,uint256")
    );
}

/// One path returns `(true, text)` with ten bytes, the other one looks like it but ends in a stored word. Both have
/// the same type, so it is no text on either.
#[test]
fn a_text_has_to_be_one_on_every_path() {
    let result = |last: &str| {
        let head = "6040 51 6001 81 52 6040 81 6020 01 52 600a 81 6040 01 52";
        format!("{head} {last} 81 6060 01 52 6080 90 f3")
    };
    let paths = |first: &str, second: &str| {
        let (first, second) = (result(first), result(second));
        returned(&format!("6024 35 @g 57 {first} g: {second}"))
    };
    let letters = format!("7f{}{}", "61".repeat(10), "00".repeat(22));
    let cleaned = "5f54 6001 6001 60b0 1b 03 19 16";
    let longer = format!("7f{}{}", "61".repeat(11), "00".repeat(21));
    let text = Some("?,string");
    for (last, expected) in [
        (cleaned, text),
        (&letters, text),
        (&longer, None),
        ("5f54", None),
    ] {
        assert_eq!(paths(&letters, last).as_deref(), expected, "{last}");
        assert_eq!(paths(last, &letters).as_deref(), expected, "{last}");
    }
}

/// `between.sol` in builds of solc 0.4.6 to 0.8.28: a text or a list from storage next to other values, and functions
/// that always return the same number of words, one of them 64 or 128.
#[test]
fn a_text_from_storage_next_to_values_is_no_number() {
    let builds = parse(include_str!("fixtures/return_types/between.txt"));
    assert_eq!(builds.len(), 9);
    for row in builds {
        let types = found(&row.runtime);
        for function in &row.functions {
            let label = format!("{} ({})", function.name, row.compiler);
            let types = types.get(&function.selector);
            match function.name.as_str() {
                // The data of two texts cannot be told apart.
                "twos" => assert_eq!(types, None, "{label}"),
                "five" | "fiveOnTwoPaths" | "three" | "withList" => {
                    let is_list = function.name == "withList";
                    let types = types.map_or("nothing", String::as_str);
                    let is_open = is_list && ["nothing", "uint256,?[]"].contains(&types);
                    let agrees = is_open || same_words(types, &function.returns).is_ok();
                    assert!(agrees, "{label}: {types}");
                }
                _ => assert_eq!(types, Some(&function.returns), "{label}"),
            }
        }
    }
}

/// Whether both lists have the same form, and each type that is known is the declared one.
fn same_words(types: &str, declared: &str) -> Result<(), String> {
    let parts = |types: &str| -> Vec<String> {
        types
            .split_inclusive(['(', ')', ',', '['])
            .map(str::to_string)
            .collect()
    };
    let (found, expected) = (parts(types), parts(declared));
    let agrees = |(found, expected): (&String, &String)| {
        let form = expected.trim_start_matches(char::is_alphanumeric);
        found == expected || found.strip_prefix('?') == Some(form)
    };
    let is_same = found.len() == expected.len() && found.iter().zip(&expected).all(agrees);
    is_same.then_some(()).ok_or_else(|| types.to_string())
}

/// `among.sol` in five builds: one text or list among other results or in a struct, and what could be taken for that:
/// several of them, structs in structs, lists of texts and of structs, numbers that lead to another word, and lists and
/// texts with a constant length.
#[test]
fn only_one_text_or_list_among_the_results_is_declared() {
    let builds = parse(include_str!("fixtures/return_types/among.txt"));
    assert_eq!(builds.len(), 5);
    let several = "twoTexts textAndList listAndText valueTwoTexts valueAndNames valueAndFlats";
    let nested = "deep valueAndStruct valueAndFront valueAndDeep";
    let (mut right, mut open) = (0, 0);
    for row in builds {
        let types = found(&row.runtime);
        for function in &row.functions {
            let label = format!("{} ({})", function.name, row.compiler);
            let name = function.name.as_str();
            let is_one_of = |names: &str| names.split(' ').any(|other| other == name);
            match types.get(&function.selector) {
                None => {
                    let certain = "textOnly one echo echoBytes call";
                    assert!(!is_one_of(certain), "{label} has no types");
                }
                Some(types) => {
                    assert!(
                        !is_one_of(several) && !is_one_of(nested),
                        "{label}: {types}"
                    );
                    assert_eq!(same_words(types, &function.returns), Ok(()), "{label}");
                    if types.contains('?') {
                        open += 1;
                    } else {
                        right += 1;
                    }
                }
            }
        }
    }
    assert_eq!((right, open), (94, 18));
}

/// The encoding of a struct with a text starts with an offset of its own, so a plain `string` would be read wrongly.
#[test]
fn a_struct_with_a_text_is_declared_as_a_struct() {
    let builds = parse(include_str!("fixtures/return_types/among.txt"));
    let row = (builds.iter()).find(|row| row.compiler == "solc 0.8.28 optimized");
    let row = row.expect("a build with 0.8.28");
    let analysis = analyze_bytecode(&row.runtime).0;
    let none = BTreeMap::new();
    let source = emit_solidity_skeleton_with_code(&row.runtime, &analysis, &none, &none);
    for (name, members) in [
        ("one", "string field0;"),
        ("pairStruct", "uint256 field0; string field1;"),
        (
            "frontStruct",
            "string field0; uint256 field1; address field2;",
        ),
        ("listedStruct", "uint256 field0; uint256[] field1;"),
    ] {
        let selector = &(row.functions.iter().find(|f| f.name == name))
            .expect("a function of the fixture")
            .selector;
        let digits = selector.trim_start_matches("0x");
        let declared = (source.lines())
            .find(|line| line.contains("function ") && line.contains(digits))
            .unwrap_or_else(|| panic!("{name} is not declared: {source}"));
        let result = (declared
            .split_once(" returns (")
            .and_then(|(_, rest)| rest.split_once(" memory)")))
        .unwrap_or_else(|| panic!("{name}: {declared}"));
        let declaration = format!("struct {} {{ {members} }}", result.0);
        assert!(
            source.contains(&declaration),
            "{name}: {declaration} {source}"
        );
    }
}

/// An element that the encoder loads from memory may not have been cleaned, and a value that it compares
/// with a small number may be an enum. Before the encoder starts, neither says anything.
#[test]
fn what_the_encoder_does_to_a_value_counts() {
    for (body, expected) in [
        ("5f54 5f 52 6040 51 5f 51 81 52 6020 90 f3", "?"),
        ("5f54 5f 52 6040 51 5f 51 15 15 81 52 6020 90 f3", "bool"),
        ("5f54 5f 52 5f 51 6040 51 90 81 52 6020 90 f3", "uint256"),
        (
            "5f54 6040 51 90 80 6003 11 @g 57 5f5ffd g: 81 52 6020 90 f3",
            "?",
        ),
        (
            "5f54 80 6003 11 @g 57 5f5ffd g: 6040 51 90 81 52 6020 90 f3",
            "uint256",
        ),
    ] {
        assert_eq!(returned(body).as_deref(), Some(expected), "{body}");
    }
}

/// The encoder of old versions of solc cleans each result, so that a result without a mask is a whole word.
/// Those versions wrote no number into the metadata, but Solar or something unknown may be behind it too.
#[test]
fn only_metadata_of_old_solc_shows_that_a_word_is_whole() {
    let types = |keys: &str| {
        let len = keys.len() as u16 / 2;
        let metadata = format!("fe{keys}{len:04x}");
        let code = [
            contract(&encode("6001")),
            hex::decode(metadata).expect("hex"),
        ]
        .concat();
        assert_eq!(
            analyze_bytecode(&code).0.metadata.map(|m| m.tail_len),
            Some(keys.len() / 2 + 2),
            "{keys}"
        );
        found(&code).remove(SELECTOR)
    };
    let digest = "11".repeat(32);
    let bzzr0 = format!("65627a7a72305820{digest}");
    let bzzr1 = format!("65627a7a72315820{digest}");
    let ipfs = format!("646970667358221220{digest}");
    let experimental = "6c6578706572696d656e74616cf5";
    for old in [
        format!("a1{bzzr0}"),
        format!("a2{bzzr0}{experimental}"),
        format!("a2{bzzr1}64736f6c6343000511"),
    ] {
        assert_eq!(types(&old).as_deref(), Some("uint256"), "{old}");
    }
    for other in [
        format!("a2{ipfs}65736f6c617243000301"),
        format!("a2{ipfs}65736f6c617269302e332e302d646576"),
        format!("a2{ipfs}647a6b736343010500"),
        format!("a1{ipfs}"),
        format!("a2{bzzr0}647a6b736301"),
        format!("a2{ipfs}64736f6c634300081c"),
    ] {
        assert_eq!(types(&other).as_deref(), Some("?"), "{other}");
    }
}

/// Returns an array or a text of unknown length from storage. `before` and `after` run ahead of the offset and
/// behind it, and `size` makes the size of the data from the length.
fn dynamic(before: &str, after: &str, size: &str) -> String {
    format!(
        "5f54 {before} 6040 51 6020 81 52 81 6020 82 01 52 {after} \
         6001 54 6040 82 01 83 01 52 81 {size} 6040 01 90 f3"
    )
}

/// The size of a text has its rounded length in it, that of an array has not. Whatever else was rounded, such as an
/// allocation, says nothing. Solar may round a length early, so an array is not certain there.
#[test]
fn a_text_has_its_rounded_length_in_the_size_of_the_result() {
    let round = "601f 01 601f 19 16";
    let unused = format!("80 {round} 50");
    let words = "6005 1b";
    let rounded_words = format!("{round} {words}");
    let hash = "11".repeat(32);
    let solc = format!("fea2646970667358221220{hash}64736f6c634300081c0033");
    let solar = format!("fea2646970667358221220{hash}65736f6c6172430003010034");
    let array = Some("uint256[]");
    let text = Some("string");
    for (before, after, size, for_solc, for_solar) in [
        ("", "", words, array, array),
        ("", "", round, text, text),
        (&unused, "", words, array, None),
        (&unused, "", round, text, text),
        ("", &unused, words, None, None),
        ("", &unused, round, text, text),
        // `new uint256[](n & ~31)`
        ("", "", &rounded_words, None, None),
        (round, "", words, array, None),
        // Solar: the rounded length waits on the stack.
        (round, "", "", text, text),
    ] {
        for (metadata, expected) in [(&solc, for_solc), (&solar, for_solar)] {
            let code = contract(&dynamic(before, after, size));
            let code = [code, hex::decode(metadata).unwrap()].concat();
            let actual = found(&code).remove(SELECTOR);
            assert_eq!(
                actual.as_deref(),
                expected,
                "{metadata} {before}|{after}|{size}"
            );
        }
    }
}

/// `uint48(x)` after `require(x <= type(uint48).max)` changes nothing, so Solar leaves it out. The encoder of
/// solc cleans the value in any case.
#[test]
fn a_value_below_the_limit_of_a_type_may_have_that_type_for_solar() {
    let hash = "11".repeat(32);
    let solc = format!("fea2646970667358221220{hash}64736f6c634300081c0033");
    let solar = format!("fea2646970667358221220{hash}65736f6c6172430003010034");
    for (check, for_solar) in [
        // The limit is less than the value, or the value is greater.
        ("80 65ffffffffffff 10 @bad 57", "?"),
        ("65ffffffffffff 81 11 @bad 57", "?"),
        // Not the largest number of a type, or a value that is known to be another one.
        ("80 6503e8ffffffff 10 @bad 57", "uint256"),
        ("6001 54 60ff 16 65ffffffffffff 10 @bad 57", "uint256"),
        ("", "uint256"),
    ] {
        for (metadata, expected) in [(&solar, for_solar), (&solc, "uint256")] {
            let code = contract(&format!("{} bad: 5f5ffd", encode(&format!("5f54 {check}"))));
            let code = [code, hex::decode(metadata).unwrap()].concat();
            let actual = found(&code).remove(SELECTOR);
            assert_eq!(actual.as_deref(), Some(expected), "{metadata} {check}");
        }
    }
}

/// The result of a forwarded call is not known.
#[test]
fn copied_return_data_has_no_type() {
    let forward = "36 5f 5f 37 5f 5f 36 5f 5f54 5a f4 3d 5f 5f 3e 50 3d 5f f3";
    assert_eq!(returned(forward), None);
}

/// solc cannot return this many values one by one, so the source had a struct.
#[test]
fn wide_results_are_declared_as_a_struct() {
    let declaration = |words: usize, value: &str| {
        let stores: String = (0..words)
            .map(|i| format!("{value} 81 61{:04x} 01 52 ", 32 * i))
            .collect();
        let code = contract(&format!("6040 51 {stores} 61{:04x} 90 f3", 32 * words));
        let analysis = analyze_bytecode(&code).0;
        let none = BTreeMap::new();
        emit_solidity_skeleton_with_code(&code, &analysis, &none, &none)
    };
    let narrow = declaration(12, "5f54 15 15");
    let list = ["bool"; 12].join(",");
    assert!(narrow.contains(&format!("returns ({list}) {{")), "{narrow}");
    let wide = declaration(13, "5f54 15 15");
    assert!(wide.contains("returns (Struct_0 memory) {"), "{wide}");
    assert!(wide.contains("bool field12; }"), "{wide}");
    // Nothing is declared unless every type is known, but the comment has what is.
    let unknown = declaration(2, "6001");
    assert!(!unknown.contains("returns ("), "{unknown}");
    assert!(unknown.contains(" returns=?,? */"), "{unknown}");
}

#[test]
fn a_skeleton_without_code_has_no_return_types() {
    let code = contract(&encode("5f54 15 15"));
    let analysis = analyze_bytecode(&code).0;
    let none = BTreeMap::new();
    let with_code = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    assert!(with_code.contains("returns (bool) {"), "{with_code}");
    let without = emit_solidity_skeleton(&analysis, &none, &none);
    assert!(!without.to_lowercase().contains("return"), "{without}");
}

#[test]
fn truncated_runtimes_never_panic() {
    for row in rows().iter().step_by(3) {
        let whole = analyze_bytecode(&row.runtime).0;
        for len in (0..row.runtime.len()).step_by(293) {
            found(&row.runtime[..len]);
            // The analysis of other code.
            return_types(&row.runtime[..len], &whole);
        }
    }
}

#[test]
fn corrupted_runtimes_never_panic() {
    for row in rows().iter().skip(1).step_by(3) {
        for at in (0..row.runtime.len()).step_by(211) {
            let mut code = row.runtime.clone();
            code[at] ^= 0xff;
            found(&code);
        }
    }
}

/// Hostile addresses and lengths, and loops that never settle.
#[test]
fn extreme_operands_never_panic() {
    let max = format!("7f{}", "ff".repeat(32));
    for body in [
        format!("{max} {max} f3"),
        format!("{max} 5f f3"),
        format!("5f {max} f3"),
        format!("5f54 {max} 52 6020 {max} f3"),
        format!("6040 51 {max} 01 5f54 90 52 6040 51 {max} 01 f3"),
        "637fffffe0 5f f3".to_string(),
        "6020 5f 52 637fffffe0 6020 52 637fffffe0 5f f3".to_string(),
        "6040 51 l: 6020 90 03 80 5f54 90 52 @l 56".to_string(),
        "6040 51 l: 6020 01 80 5f54 90 52 80 6040 52 @l 56".to_string(),
        "l: 80 @l 56".to_string(),
    ] {
        returned(&body);
    }
}

/// A path without a cleanup only confirms the type of the other one if its value cannot have more bits.
#[test]
fn a_narrow_value_of_another_width_has_another_type() {
    let results = |cleanup: &str, other: &str| {
        let code = contract(&format!(
            "6040 51 5f54 42 @other 57 {cleanup} @end 56 other: {other} end: 81 52 6020 90 f3"
        ));
        found(&code).remove(SELECTOR)
    };
    let not_known = Some("?");
    for (cleanup, other, expected) in [
        // The first byte, or a part of the word at either end.
        ("60ff 16", "5f 1a", Some("uint8")),
        ("60ff 16", "60f8 1c", Some("uint8")),
        ("60ff 16", "60f0 1c", not_known),
        ("60ff 16", "6008 1b", not_known),
        ("15 15", "5f 1a", not_known),
        ("61ffff 16", "5f 1a", Some("uint16")),
        // The same before Constantinople: `x / 2**248`, `x / 2**240`, `x * 2**240`.
        ("60ff 16", "6001 60f8 1b 90 04", Some("uint8")),
        ("60ff 16", "6001 60f0 1b 90 04", not_known),
        ("60ff 16", "6001 60f0 1b 02", not_known),
        // `bytes2`
        ("61ffff 60f0 1b 16", "60f0 1b", Some("bytes2")),
        ("61ffff 60f0 1b 16", "60e8 1b", not_known),
        ("61ffff 60f0 1b 16", "6001 60f0 1b 02", Some("bytes2")),
    ] {
        assert_eq!(
            results(cleanup, other).as_deref(),
            expected,
            "{cleanup} | {other}"
        );
    }
}

/// `return (32, x, y)` begins like an array, but an array of unknown length has no fixed size.
#[test]
fn a_first_result_of_32_does_not_make_an_array() {
    let words = "6040 51 6020 81 52 5f54 81 6020 01 52 6001 54 81 6040 01 52 6060 90 f3";
    assert_eq!(found(&contract(words)).remove(SELECTOR), None);
    let array = found(&contract(&dynamic("", "", "6005 1b"))).remove(SELECTOR);
    assert_eq!(array.as_deref(), Some("?[]"));
}

/// A path whose words look like an offset and something that does not fit it returns values like any other path.
#[test]
fn a_result_that_looks_like_an_offset_is_still_a_result() {
    // Two paths that store some of the results, and one end.
    let results = |one: &str, other: &str, end: &str| {
        let code = contract(&format!(
            "6040 51 42 @other 57 {one} @end 56 other: {other} end: {end} 90 f3"
        ));
        found(&code).remove(SELECTOR)
    };
    let flag = "5f54 15 15 81 6020 01 52";
    let zeros = "6001 54 81 52 5f 81 6040 01 52 5f 81 6060 01 52 6080";
    for (second, expected) in [
        // 64 and then 0: the offset and the length of an empty text.
        ("6040", "uint256,?,?,?"),
        ("5f", "uint256,bool,?,?"),
        ("6001", "uint256,bool,?,?"),
        ("6002 54 15", "uint256,bool,?,?"),
    ] {
        let other = format!("{second} 81 6020 01 52");
        let types = results(flag, &other, zeros);
        assert_eq!(types.as_deref(), Some(expected), "{second}");
    }
    let flag = "5f54 15 15 81 52 6001 54 81 6020 01 52";
    let word = "6002 54 81 6040 01 52 6060";
    for (first, expected) in [
        // 32 and then 35: a text of 35 bytes, which needs more space.
        ("6020", "?,uint256,uint256"),
        ("6001", "bool,uint256,uint256"),
    ] {
        let other = format!("{first} 81 52 6023 81 6020 01 52");
        let types = results(flag, &other, word);
        assert_eq!(types.as_deref(), Some(expected), "{first}");
    }
}
