//! Results whose type the code leaves open: what an ERC says about them, and a function that always returns a one.
//!
//! `fixtures/return_types/tokens.txt` holds runtimes compiled from `tokens.sol`, in the format of `matrix.txt` next to
//! it: a token as ERC-20 wants it, and one from before its final text.

use evm_re::analyze_bytecode;
use evm_re::emit::{emit_solidity_skeleton_with_code, return_types};
use std::collections::BTreeMap;

struct Token {
    is_old: bool,
    is_ir: bool,
    /// Selector and signature.
    functions: Vec<(String, String)>,
    runtime: Vec<u8>,
}

fn tokens() -> Vec<Token> {
    let rows = include_str!("fixtures/return_types/tokens.txt").lines();
    let rows = rows.filter(|line| !line.starts_with('#')).map(|line| {
        let fields: Vec<&str> = line.split('|').collect();
        let functions = fields[2].split(';').map(|function| {
            let mut parts = function.split(':');
            let selector = format!("0x{}", parts.next().unwrap());
            (selector, parts.next().unwrap().to_string())
        });
        Token {
            is_old: fields[0] == "OldToken",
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
