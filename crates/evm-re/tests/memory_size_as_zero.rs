//! `MSIZE` is zero until an instruction uses memory. It costs less than `PUSH1 0`, so code written by hand reads the
//! selector with `MSIZE CALLDATALOAD`. Bots on mainnet do that, and the report had none of their functions.
//!
//! Each claim is compared with a run of the code.

#[allow(dead_code)]
#[path = "common/evm.rs"]
mod evm;

use evm_re::analyze_bytecode;

const SELECTOR: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// `front`, then a function that a call gets to if the word at `offset` starts with [`SELECTOR`]. Returns the code and
/// where the function is.
fn contract(front: &str, offset: &str) -> (Vec<u8>, usize) {
    let mut code = hex::decode(front.replace(' ', "")).expect("hex");
    let function = code.len() + 17;
    code.extend(hex::decode(offset).expect("hex"));
    code.extend([0x35, 0x60, 0xe0, 0x1c, 0x63]);
    code.extend(SELECTOR);
    code.extend([0x14, 0x60, function as u8, 0x57, 0x5f, 0x5f, 0xfd]);
    code.resize(function, 0xfe);
    code.extend([0x5b, 0x5f, 0x54, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    (code, function)
}

/// Whether a call with only the selector gets to the function.
fn runs(code: &[u8], function: usize) -> bool {
    let call = evm::Call {
        code,
        input: &SELECTOR,
        value: evm::Word::default(),
        caller: evm::Word::from_bytes(&[1]),
        pool: &[evm::Word::from_bytes(&[1])],
    };
    evm::run(&call, &mut evm::Rng::new(1), 1_000).contains(&function)
}

fn claims(code: &[u8]) -> bool {
    let functions = analyze_bytecode(code).0.dispatch.functions;
    functions.iter().any(|f| f.selector == "0x11223344")
}

#[test]
fn the_selector_is_read_at_the_size_of_unused_memory() {
    // Nothing in front, and what does not use memory.
    for front in [
        "",
        "34 50",
        "5f 54 50",
        "6001 6002 01 50",
        "36 50",
        "5f 35 50",
        "30 31 50",
    ] {
        for offset in ["59", "5f", "3d"] {
            let (code, function) = contract(front, offset);
            assert!(runs(&code, function), "{front} {offset}");
            assert!(claims(&code), "{front} {offset}");
        }
    }
}

/// Whatever reads or writes memory makes it larger. Then `MSIZE` is the place of an argument.
#[test]
fn used_memory_has_a_size() {
    for (what, front) in [
        ("MLOAD", "5f 51 50"),
        ("MSTORE", "5f 5f 52"),
        ("MSTORE8", "5f 5f 53"),
        ("KECCAK256", "6001 5f 20 50"),
        ("CALLDATACOPY", "6001 5f 5f 37"),
        ("CODECOPY", "6001 5f 5f 39"),
        ("EXTCODECOPY", "6001 5f 5f 30 3c"),
        ("MCOPY", "6001 5f 5f 5e"),
        ("LOG0", "6001 5f a0"),
        ("LOG4", "5f 5f 5f 5f 6001 5f a4"),
        ("CREATE", "6001 5f 5f f0 50"),
        ("CREATE2", "5f 6001 5f 5f f5 50"),
        ("CALL", "5f 5f 6001 5f 5f 30 5a f1 50"),
        ("CALLCODE", "5f 5f 6001 5f 5f 30 5a f2 50"),
        ("DELEGATECALL", "6001 5f 5f 5f 30 5a f4 50"),
        ("STATICCALL", "6001 5f 5f 5f 30 5a fa 50"),
    ] {
        let (code, function) = contract(front, "59");
        assert!(!runs(&code, function), "{what}: the control runs");
        assert!(!claims(&code), "{what}");
        // The same code finds it at zero.
        let (code, _) = contract(front, "5f");
        assert!(claims(&code), "{what}");
    }
}

/// One path uses memory, and the other one does not.
#[test]
fn both_paths_count() {
    // if (callvalue) mload(0);
    let (code, _) = contract("34 15 6008 57 5f 51 50 5b", "59");
    assert!(claims(&code));
    // if (callvalue) mload(0) else mload(0);
    let (code, function) = contract("34 15 600a 57 5f 51 50 600e 56 5b 5f 51 50 5b", "59");
    assert!(!runs(&code, function) && !claims(&code));
}

#[test]
fn damaged_code_does_not_panic() {
    let (code, _) = contract("5f 51 50 59 50", "59");
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
    for (at, byte) in (0..code.len()).flat_map(|at| (0..=255).map(move |byte| (at, byte))) {
        let mut damaged = code.clone();
        damaged[at] = byte;
        analyze_bytecode(&damaged);
    }
}
