//! Bodies of functions that split into many ways, one behind the other. Following them must not need a stack that a
//! thread does not have: running out of it ends the whole process.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

/// Half of what a thread has if nobody asks for more.
const STACK: usize = 1 << 20;

/// `name:` is a `JUMPDEST`, `@name` a `PUSH2` of its address, and everything else is hex.
fn assemble(source: &str) -> Vec<u8> {
    let mut labels = BTreeMap::new();
    let mut pc = 0;
    for word in source.split_whitespace() {
        pc += match (word.strip_suffix(':'), word.starts_with('@')) {
            (Some(name), _) => {
                labels.insert(name, pc);
                1
            }
            (None, true) => 3,
            (None, false) => word.len() / 2,
        };
    }
    let words = source.split_whitespace().map(|word| {
        if word.ends_with(':') {
            "5b".to_string()
        } else if let Some(name) = word.strip_prefix('@') {
            format!("61{:04x}", labels[name])
        } else {
            word.to_string()
        }
    });
    hex::decode(words.collect::<String>()).unwrap()
}

/// What the skeleton says about the function with this signature if its code is `source`, on a small stack.
fn function(signature: &'static str, source: &str) -> String {
    let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
    let code = assemble(&format!(
        "5f 35 60e0 1c 63{} 14 @f 57 5f 5f fd f: {source}",
        &selector[2..]
    ));
    let on_a_small_stack = std::thread::Builder::new().stack_size(STACK);
    let skeleton = on_a_small_stack.spawn(move || {
        let names = BTreeMap::from([(selector, vec![signature.to_string()])]);
        let analysis = analyze_bytecode(&code).0;
        emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new())
    });
    let skeleton = skeleton.unwrap().join().unwrap();
    let mut lines = skeleton.lines();
    let line = lines.find(|line| line.contains("function f("));
    line.expect("the function is declared").trim().to_string()
}

fn body(function: &str) -> &str {
    let (_, body) = function.split_once("*/").unwrap();
    body.trim().trim_end_matches('}').trim()
}

/// `count` words with `piece`, in which `#` is the number of the piece.
fn pieces(count: usize, piece: &str) -> String {
    let numbered = (0..count).map(|number| piece.replace('#', &format!("{number:02x}")));
    numbered.collect::<Vec<_>>().join(" ")
}

#[test]
fn conditions_behind_writes_fit_on_a_small_stack() {
    let writes = |count| pieces(count, "33 60# 55");
    // Each condition has two ways that go on and do something else, so there are 65,536 of them.
    let both = pieces(16, "60# 6080 01 54 @on# 57 60# 60# 55 on#:");
    let found = function("f()", &format!("{} {both} 00", writes(16)));
    assert_eq!(body(&found), "", "{found}");
    // With one that fails, the body is as deep as it can be.
    let one = pieces(16, "60# 6080 01 54 @on# 57 5f 5f fd on#:");
    let found = function("f()", &format!("{} {one} 00", writes(32)));
    let body = body(&found);
    assert_eq!(body.matches("require(").count(), 16, "{found}");
    assert_eq!(
        body.matches(" = uint160(msg.sender);").count(),
        32,
        "{found}"
    );
}

/// The ABI wants all bits above a `uint8` to be zero. A call in which they are not goes on here for as long as they
/// say, and each round asks another question whose answer is known for all calls that the ABI wants.
#[test]
fn a_loop_that_only_unused_bits_decide_is_not_followed_to_its_end() {
    let function = function(
        "f(uint8)",
        "5f round: 80 6004 35 6008 1c 11 15 @end 57 6001 01 @round 56 end: 50 00",
    );
    assert_eq!(body(&function), "", "{function}");
}
