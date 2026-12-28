//! Lengths and places of memory that the code chooses. No call can pay for that much, and code is followed with
//! unknown bytes in it, so nothing may be reserved for what the code asks for.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

/// The body of the only function of a contract that runs `code` for it.
fn body(code: &str) -> String {
    let code = format!("5f3560e01c 80 6311111111 14 6012 57 5f5ffd 5b {code}");
    let code = hex::decode(code.replace(' ', "")).unwrap();
    let analysis = analyze_bytecode(&code).0;
    let none = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    let line = (skeleton.lines()).find(|line| line.contains("selector=0x11111111 "));
    let (_, body) = line.unwrap().split_once("*/").unwrap();
    body.trim().trim_end_matches('}').trim().to_string()
}

/// `PUSH32 2**bits - less`
fn push(bits: usize, less: bool) -> String {
    let mut word = [0; 32];
    word[31 - bits / 8] = 1 << (bits % 8);
    if less {
        word[31 - bits / 8] -= 1;
        word[32 - bits / 8..].fill(0xff);
    }
    format!("7f{}", hex::encode(word))
}

#[test]
fn a_length_that_no_call_can_pay_for_reserves_no_memory() {
    let uses = [
        "{len} 5f f3",                   // return(0, len)
        "{len} 5f fd",                   // revert(0, len)
        "{len} 5f 20 5f 55 00",          // sstore(0, keccak256(0, len))
        "{len} 5f a0 00",                // log0(0, len)
        "5f {len} 5f a1 00",             // log1(0, len, 0)
        "{len} 5f 5f 37 00",             // calldatacopy(0, 0, len)
        "{len} 5f 5f 39 00",             // codecopy(0, 0, len)
        "{len} 5f 5f 3e 00",             // returndatacopy(0, 0, len)
        "{len} 5f 5f 5e 00",             // mcopy(0, 0, len)
        "5f 5f {len} 5f 33 5a fa 00",    // staticcall(gas, caller, 0, len, 0, 0)
        "{len} 5f 5f 5f 33 5a fa 00",    // staticcall(gas, caller, 0, 0, 0, len)
        "5f 5f {len} 5f 5f 33 5a f1 00", // call(gas, caller, 0, 0, len, 0, 0)
        "{len} 51 5f 55 00",             // sstore(0, mload(len))
        "6001 {len} 52 00",              // mstore(len, 1)
        "{len} 5f 5f 37 {len} 5f 20 5f 55 00",
    ];
    for bits in [15, 24, 33, 41, 62, 63, 64, 127, 255] {
        for less in [false, true] {
            for code in uses {
                let code = code.replace("{len}", &push(bits, less));
                assert_eq!(body(&code), "", "{bits} {less} {code}");
            }
        }
    }
}

#[test]
fn the_same_code_with_lengths_that_are_used_has_a_body() {
    // A constant shows no type.
    let seven = "assembly { mstore(0, 7) return(0, 32) }";
    assert_eq!(body("6007 5f52 6020 5f f3"), seven);
    assert!(body("33 5f52 6020 5f 20 5f 55 00").contains("keccak256"));
}
