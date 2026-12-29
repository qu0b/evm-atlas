//! Results whose type the code leaves open: what an ERC says about them, and a function that always returns a one.
//!
//! `fixtures/return_types/tokens.txt` holds runtimes compiled from `tokens.sol`, in the format of `matrix.txt` next to
//! it: a token as ERC-20 wants it, and one from before its final text. `strange_tokens.txt` and `computed_tokens.txt`
//! have two contracts with the same functions, which return something else in one of them: constants, or what a mask or
//! a shift leaves of a word.

use evm_re::analyze_bytecode;
use evm_re::emit::{emit_solidity_skeleton_with_code, return_types};
use std::collections::BTreeMap;

struct Token {
    is_old: bool,
    is_strange: bool,
    is_ir: bool,
    /// Selector and signature.
    functions: Vec<(String, String)>,
    runtime: Vec<u8>,
}

fn tokens() -> Vec<Token> {
    parse(include_str!("fixtures/return_types/tokens.txt"))
}

fn parse(matrix: &str) -> Vec<Token> {
    let rows = matrix.lines();
    let rows = rows.filter(|line| !line.starts_with('#')).map(|line| {
        let fields: Vec<&str> = line.split('|').collect();
        let functions = fields[2].split(';').map(|function| {
            let mut parts = function.split(':');
            let selector = format!("0x{}", parts.next().unwrap());
            (selector, parts.next().unwrap().to_string())
        });
        Token {
            is_old: fields[0] == "OldToken",
            is_strange: fields[0] == "StrangeToken",
            is_ir: fields[1].ends_with("via-ir"),
            functions: functions.collect(),
            runtime: hex::decode(fields[3]).expect("hex runtime"),
        }
    });
    rows.collect()
}

/// The skeleton of `code` with the names of `functions`.
fn skeleton(code: &[u8], functions: &[(String, String)]) -> String {
    let names = functions.iter().cloned();
    let names: BTreeMap<_, _> = names.map(|(key, name)| (key, vec![name])).collect();
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new())
}

impl Token {
    /// The line of a function in the skeleton, and whether the code leaves the type of its result open.
    fn line(&self, signature: &str) -> (String, bool) {
        let function = self.functions.iter().find(|(_, name)| name == signature);
        let selector = &function.expect("a function of the token").0;
        let types = return_types(&self.runtime, &analyze_bytecode(&self.runtime).0);
        let source = skeleton(&self.runtime, &self.functions);
        let key = format!("selector={selector} ");
        let line = source.lines().find(|line| line.contains(&key));
        let is_open = types[selector].iter().any(|name| name == "?");
        (line.expect("the function").to_string(), is_open)
    }
}

#[test]
fn a_token_can_be_called_like_one() {
    let mut open = 0;
    for token in tokens().iter().filter(|token| !token.is_old) {
        let (decimals, is_open) = token.line("decimals()");
        assert!(decimals.contains(" returns (uint8) {"), "{decimals}");
        assert_eq!(decimals.contains(" returns=ERC-20 "), is_open, "{decimals}");
        open += usize::from(is_open);
        for (signature, returns) in [
            ("transfer(address,uint256)", " returns (bool) {"),
            ("balanceOf(address)", " returns (uint256) {"),
            ("owner()", " returns (address) {"),
        ] {
            let (line, _) = token.line(signature);
            assert!(line.contains(returns), "{line}");
        }
        // The same constant, but no standard has a function with this name.
        let (precision, is_open) = token.line("precision()");
        assert_eq!(precision.contains(" returns ("), !is_open, "{precision}");
        assert_eq!(precision.contains(" returns=? "), is_open, "{precision}");
    }
    assert_eq!(open, 2, "both builds of via-IR");
}

#[test]
fn what_the_code_shows_wins_over_the_standard() {
    for token in tokens().iter().filter(|token| token.is_old) {
        let (transfer, _) = token.line("transfer(address,uint256)");
        assert!(!transfer.contains("returns"), "{transfer}");
        let (decimals, _) = token.line("decimals()");
        // In via-IR this has the same code as the `uint8` of the other token.
        let expected = if token.is_ir {
            " returns (uint8) {"
        } else {
            " returns (uint256) {"
        };
        assert!(decimals.contains(expected), "{decimals}");
        assert_eq!(decimals.contains("ERC-20"), token.is_ir, "{decimals}");
    }
}

/// `(signature, results in the ERC, results in the other contract)`. Nothing cleans a constant in via-IR, so the types
/// are open there, and in some builds of the older pipeline as well.
#[test]
fn a_standard_is_not_asked_about_values_that_its_type_cannot_hold() {
    let functions = [
        ("decimals()", "uint8", "uint16"),
        ("owner()", "address", "uint256"),
        ("supportsInterface(bytes4)", "bool", "uint256"),
        ("isValidSignature(bytes32,bytes)", "bytes4", "uint256"),
        (
            "royaltyInfo(uint256,uint256)",
            "address,uint256",
            "uint256,uint256",
        ),
        ("transfer(address,uint256)", "bool", "uint256"),
    ];
    let mut tokens = parse(include_str!("fixtures/return_types/strange_tokens.txt"));
    tokens.extend(parse(include_str!(
        "fixtures/return_types/computed_tokens.txt"
    )));
    assert_eq!(tokens.len(), 18);
    let (mut filled_in, mut open) = (0, 0);
    for token in &tokens {
        for (signature, usual, strange) in functions {
            let (line, is_open) = token.line(signature);
            if token.is_strange {
                assert!(!line.contains("ERC-"), "{line}");
                assert_eq!(
                    line.contains(&format!(" returns ({strange}) {{")),
                    !is_open,
                    "{line}"
                );
                open += usize::from(is_open);
            } else {
                assert!(line.contains(&format!(" returns ({usual}) {{")), "{line}");
                assert_eq!(line.contains(" returns=ERC-"), is_open, "{line}");
                filled_in += usize::from(is_open);
            }
        }
    }
    assert!(filled_in >= 10 && open >= 10, "{filled_in}, {open}");
}

/// `approve` always fails here, so nothing shows if it is the one of ERC-20 or that of ERC-721. The `name()` of the
/// strange token returns a list of texts, which has no declaration in the skeleton.
#[test]
fn a_standard_is_not_asked_about_a_function_that_may_be_another_one() {
    let strange = parse(include_str!("fixtures/return_types/strange_tokens.txt"));
    for token in &strange {
        let mut signatures = vec!["approve(address,uint256)"];
        signatures.extend(token.is_strange.then_some("name()"));
        for signature in signatures {
            let selector = &(token.functions.iter())
                .find(|(_, name)| name == signature)
                .expect("a function of the token")
                .0;
            let source = skeleton(&token.runtime, &token.functions);
            let line = source
                .lines()
                .find(|line| line.contains(&format!("selector={selector} ")));
            let line = line.expect("the function");
            assert!(
                !line.contains(" returns (") && !line.contains("ERC-"),
                "{line}"
            );
        }
    }
}

#[test]
fn nobody_asks_a_standard_about_a_function_without_a_name() {
    for token in tokens() {
        let source = skeleton(&token.runtime, &[]);
        assert!(!source.contains("ERC-"), "{source}");
        let other = ("0x313ce567".to_string(), "digits()".to_string());
        let source = skeleton(&token.runtime, &[other]);
        assert!(!source.contains("ERC-"), "{source}");
    }
}

/// `burn` returns `true`, and nothing cleans it in via-IR. `version()` returns a one, too, but does nothing else.
#[test]
fn a_function_that_does_something_and_returns_a_one_says_yes() {
    for token in tokens() {
        let signature = if token.is_old {
            "version()"
        } else {
            "burn(uint256)"
        };
        let (line, is_open) = token.line(signature);
        assert_eq!(is_open, token.is_old && token.is_ir, "{line}");
        if !token.is_old {
            assert!(line.contains(" returns (bool) {"), "{line}");
        }
    }
}

/// Only if every way through the function is known, and if its label shows that it changes something.
#[test]
fn a_one_on_some_paths_is_no_yes() {
    let of = |refuses_value: &str, body: &str| {
        // `sstore(0, caller())`, and then the body with the free memory pointer on the stack.
        let start = "60806040525f3560e01c63aabbccdd146016575f5ffd5b";
        let code = hex::decode(format!("{start}{refuses_value}335f55604051{body}")).expect("hex");
        let types = return_types(&code, &analyze_bytecode(&code).0);
        types.get("0xaabbccdd").map(|types| types.join(","))
    };
    let types = |body: &str| of("3415601f575f5ffd5b", body);
    let one = "60018152602090f3";
    assert_eq!(types(one).as_deref(), Some("bool"));
    // A `payable` function that changes nothing has the same label.
    assert_eq!(of("", one).as_deref(), Some("?"));
    // `if (calldataload(4)) return 0;`, and a two instead of the zero.
    let other = |value: &str| types(&format!("600435603457{one}5b{value}8152602090f3"));
    assert_eq!(other("5f").as_deref(), Some("bool"));
    assert_eq!(other("6002").as_deref(), Some("?"));
    // The other way ends at an address from the calldata.
    let lost = types(&format!("600435603457{one}5b602435565b"));
    assert_eq!(lost.as_deref(), Some("?"));
}

/// `assembly { mstore(0, VALUE) return(0, 32) }` in code of solc 0.4. Its encoder would have cleaned the result, so a word
/// without a mask was a `uint256`, and nobody asked the ERC.
#[test]
fn what_old_inline_assembly_returns_is_open() {
    let metadata = format!("fea165627a7a72305820{}0029", "11".repeat(32));
    let of = |selector: &str, change: &str, value: &str| {
        let start = format!("60806040525f3560e01c63{selector}146016575f5ffd5b3415601f575f5ffd5b");
        hex::decode(format!("{start}{change}{value}5f5260205ff3{metadata}")).expect("hex")
    };
    let types = |code: &[u8]| return_types(code, &analyze_bytecode(code).0);
    let (writes, one, slot) = ("335f55", "6001", "5f54");
    for (change, value, expected) in [
        (writes, one, "bool"),
        ("", one, "?"),
        (writes, slot, "?"),
        ("", slot, "?"),
    ] {
        let found = types(&of("aabbccdd", change, value));
        assert_eq!(found["0xaabbccdd"], [expected], "{change} {value}");
    }
    // `owner()` and `decimals()`.
    for (selector, name, declared) in [
        ("8da5cb5b", "owner()", " returns (address) {"),
        ("313ce567", "decimals()", " returns (uint8) {"),
    ] {
        let names = [(format!("0x{selector}"), name.to_string())];
        let source = skeleton(&of(selector, "", slot), &names);
        assert!(source.contains(declared), "{source}");
    }
}

#[test]
fn damaged_tokens_do_not_panic() {
    let token = &tokens()[7];
    let code = &token.runtime;
    for len in (0..code.len()).step_by(37) {
        skeleton(&code[..len], &token.functions);
        let mut changed = code.clone();
        changed[len] ^= 0x15;
        skeleton(&changed, &token.functions);
    }
}
