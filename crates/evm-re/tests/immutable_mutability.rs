//! Reading a deployment-time immutable needs at least `view`; reading a constant does not.
//!
//! Compiled with the optimizer from these sources (0.6 constructors also need `public`):
//!
//! ```text
//! pragma solidity >=0.6.5;
//! contract C {
//!     uint256 immutable k;
//!     constructor(uint256 x) { k = x; }
//!     function imm() external view returns (uint256) { return k; }
//!     function inc(uint256 x) external pure returns (uint256) { return x + 1; }
//!     function wide(uint256 x) external pure returns (uint256) {
//!         return x ^ 0xf0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f;
//!     }
//! }
//!
//! pragma solidity >=0.8.0;
//! contract G {
//!     function text() external pure returns (string memory) {
//!         return "a string constant that solc keeps behind the code because it is long enough to be copied from there in one go rather than pushed word by word";
//!     }
//!     function wide(uint256 x) external pure returns (uint256) {
//!         return x ^ 0xf0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f;
//!     }
//!     function wide2(uint256 x) external pure returns (uint256) {
//!         return x & 0xf0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f;
//!     }
//! }
//! ```
//!
//! Vyper (`@external` instead of `@deploy` on 0.3):
//!
//! ```text
//! K: immutable(uint256)
//! @deploy
//! def __init__():
//!     K = block.number
//! @external
//! @view
//! def imm() -> uint256:
//!     return K
//! @external
//! @pure
//! def inc(x: uint256) -> uint256:
//!     return x + 1
//! @external
//! @pure
//! def text() -> String[80]:
//!     return "a string constant that vyper stores word by word, not in the data section"
//! ```

use evm_re::decode_hex_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Payable, Pure, View};
use evm_re::{analyze_bytecode, disasm::disassemble};
use std::collections::BTreeMap;

/// `C`, with `k` patched in the way deployment does it.
const SOLC: [(&str, &str); 4] = [
    (
        "solc 0.6.12",
        "6080604052348015600f57600080fd5b5060043610603c5760003560e01c8063424e072c146041578063\
        598b5337146059578063812600df146073575b600080fd5b6047608d565b604080519182525190819003\
        60200190f35b604760048036036020811015606d57600080fd5b503560b1565b60476004803603602081\
        1015608757600080fd5b503560d6565b7f000000000000000000000000c02aaa39b223fe8d0a0e5c4f27\
        ead9083c756cc290565b7ff0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e\
        0f1890565b6001019056fea26469706673582212203592171aaf08581ceeb7e79f5c94d8fc4d576f1ba3\
        39478ba86ffb449cb0ef8864736f6c634300060c0033",
    ),
    (
        "solc 0.8.13 via-ir",
        "608080604052600436101561001357600080fd5b6000803560e01c918263424e072c1461008e57508163\
        598b533714610051575063812600df14610044575b38600080fd5b61004c6100e1565b61003e565b3461\
        008b5760207ff0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f61008236\
        6100ca565b18604051908152f35b80fd5b346100c657816003193601126100c6576020907f0000000000\
        00000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc28152f35b5080fd5b60209060031901\
        126100dc5760043590565b600080fd5b50346100dc576100f0366100ca565b6001198111610107576020\
        90600160405191018152f35b634e487b7160e01b600052601160045260246000fdfea264697066735822\
        1220e7dc8d8e1ee3a1a6f17758aabf9bdeefce78c90418a54b59ebf42c8fdf535c0764736f6c63430008\
        0d0033",
    ),
    (
        "solc 0.8.28",
        "6080604052348015600e575f5ffd5b5060043610603a575f3560e01c8063424e072c14603e578063598b\
        5337146072578063812600df1460a2575b5f5ffd5b7f000000000000000000000000c02aaa39b223fe8d\
        0a0e5c4f27ead9083c756cc25b60405190815260200160405180910390f35b6060607d36600460bd565b\
        7ff0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f1890565b606060ad36\
        600460bd565b5f60b782600160d3565b92915050565b5f6020828403121560cc575f5ffd5b5035919050\
        565b8082018082111560b757634e487b7160e01b5f52601160045260245ffd",
    ),
    (
        "solc 0.8.28 via-ir",
        "60808060405260043610156011575f80fd5b5f3560e01c908163424e072c1460b557508063598b533714\
        60785763812600df146039575f80fd5b3460745760203660031901126074576004356001810180911160\
        6057602090604051908152f35b634e487b7160e01b5f52601160045260245ffd5b5f80fd5b3460745760\
        2036600319011260745760206040517ff0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a596877869\
        5a4b3c2d1e0f600435188152f35b346074575f3660031901126074576020907f00000000000000000000\
        0000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc28152f3",
    ),
];

/// As compiled: deployment appends the value of `K`.
const VYPER: [(&str, &str); 4] = [
    (
        "vyper 0.3.9",
        "6003361161000c5761012d565b5f3560e01c346101315763424e072c81186100335760206101425f395f\
        5160405260206040f35b63812600df811861005f57602436106101315760043560018101818110610131\
        57905060405260206040f35b631f1bd692811861012b5760208060c05260496040527f6120737472696e\
        6720636f6e7374616e7420746861742076797065722073746f6060527f72657320776f72642062792077\
        6f72642c206e6f7420696e20746865206461746080527f612073656374696f6e00000000000000000000\
        0000000000000000000000000060a05260408160c001815160208301602083018281848460045afa5050\
        50808252508051806020830101601f825f03163682375050601f19601f82516020010116905090508101\
        905060c0f35b505b5f5ffd5b5f80fda165767970657283000309000b",
    ),
    (
        "vyper 0.3.10",
        "5f3560e01c60026003821660011b61013b01601e395f51565b63424e072c811861013357346101375760\
        2061014360403960206040f3610133565b63812600df8118610133576024361034176101375760043560\
        01810181811061013757905060405260206040f3610133565b631f1bd692811861013357346101375760\
        208060c05260496040527f6120737472696e6720636f6e7374616e742074686174207679706572207374\
        6f6060527f72657320776f726420627920776f72642c206e6f7420696e20746865206461746080527f61\
        2073656374696f6e000000000000000000000000000000000000000000000060a05260408160c0016020\
        8251018082828560045afa50508051806020830101601f825f03163682375050601f19601f8251602001\
        0116905090508101905060c0f35b5f5ffd5b5f80fd00180133006c003a",
    ),
    (
        "vyper 0.4.3",
        "5f3560e01c60026003821660011b61012901601e395f51565b63424e072c811861012157346101255760\
        2061013160403960206040f35b63812600df811861012157602436103417610125576004356001810181\
        811061012557905060405260206040f35b631f1bd692811861012157346101255760208060c052604960\
        40527f6120737472696e6720636f6e7374616e7420746861742076797065722073746f6060527f726573\
        20776f726420627920776f72642c206e6f7420696e20746865206461746080527f612073656374696f6e\
        000000000000000000000000000000000000000000000060a05260408160c001606982825e8051806020\
        830101601f825f03163682375050601f19601f82516020010116905090508101905060c0f35b5f5ffd5b\
        5f80fd0018012100640036",
    ),
    (
        "vyper 0.4.3 venom",
        "60025f3560e01c908160031660011b61013901601e395f51565b63812600df1861013557366024113417\
        61013557600435806001019081106101355760405260206040f35b631f1bd69218610135573461013557\
        602060c05260496040527f6120737472696e6720636f6e7374616e742074686174207679706572207374\
        6f6060527f72657320776f726420627920776f72642c206e6f7420696e20746865206461746080527f61\
        2073656374696f6e000000000000000000000000000000000000000000000060a0526069604060e05e60\
        e051805f03601f16903690610100013760e051602001601f017fffffffffffffffffffffffffffffffff\
        ffffffffffffffffffffffffffffffe01660200160c0f35b505f5ffd5b63424e072c1861013557346101\
        3557602061014160403960206040f35b5f80fd0118011300440019",
    ),
];

/// `G` with `--optimize-runs 1`, which copies long constants from behind the code.
const SOLC_CONSTANTS: [(&str, &str); 2] = [
    (
        "solc 0.8.28",
        "608060405234801561000f575f5ffd5b506004361061003f575f3560e01c80631f1bd692146100435780\
        63598b5337146100615780639e06d8541461008f575b5f5ffd5b61004b6100af565b6040516100589190\
        6100cf565b60405180910390f35b61008161006f366004610104565b5f5160206101a95f395f51905f52\
        1890565b604051908152602001610058565b61008161009d366004610104565b5f5160206101a95f395f\
        51905f521690565b60606040518060c00160405280608d815260200161011c608d9139905090565b6020\
        81525f82518060208401528060208501604085015e5f604082850101526040601f19601f830116840101\
        91505092915050565b5f60208284031215610114575f5ffd5b503591905056fe6120737472696e672063\
        6f6e7374616e74207468617420736f6c63206b6565707320626568696e642074686520636f6465206265\
        6361757365206974206973206c6f6e6720656e6f75676820746f20626520636f706965642066726f6d20\
        746865726520696e206f6e6520676f20726174686572207468616e2070757368656420776f7264206279\
        20776f7264f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f",
    ),
    (
        "solc 0.8.28 via-ir",
        "6080806040526004361015610012575f80fd5b5f3560e01c9081631f1bd6921461009957508063598b53\
        371461006d57639e06d8541461003d575f80fd5b34610069576020366003190112610069576020604051\
        5f5160206101b75f395f51905f52600435168152f35b5f80fd5b34610069576020366003190112610069\
        5760206040515f5160206101b75f395f51905f52600435188152f35b34610069575f3660031901126100\
        695760c081016001600160401b038111828210176101a257604052608d8152604060208201917f612073\
        7472696e6720636f6e7374616e74207468617420736f6c63206b65657083527f7320626568696e642074\
        686520636f6465206265636175736520697420697320828201527f6c6f6e6720656e6f75676820746f20\
        626520636f706965642066726f6d20746860608201527f65726520696e206f6e6520676f207261746865\
        72207468616e2070757368656460808201526c081ddbdc9908189e481ddbdc99609a1b60a08201528151\
        928391602083525180918160208501528484015e5f828201840152601f01601f19168101030190f35b63\
        4e487b7160e01b5f52604160045260245ffdfef0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a596\
        8778695a4b3c2d1e0f",
    ),
];

const VALUE: &str = "000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";

const IMM: &str = "0x424e072c";
const INC: &str = "0x812600df";
const TEXT: &str = "0x1f1bd692";

fn bytes(hex: &str) -> Vec<u8> {
    decode_hex_bytecode(hex).expect("valid hex")
}

fn mutabilities(code: &[u8]) -> BTreeMap<String, Mutability> {
    analyze_bytecode(code)
        .0
        .dispatch
        .functions
        .into_iter()
        .map(|f| (f.selector, f.mutability))
        .collect()
}

fn deployed_vyper(runtime: &str) -> Vec<u8> {
    [bytes(runtime), bytes(VALUE)].concat()
}

#[test]
fn solidity_immutables_are_view() {
    for (compiler, runtime) in SOLC {
        let found = mutabilities(&bytes(runtime));
        assert_eq!(found.len(), 3, "{compiler}: {found:?}");
        for (selector, mutability) in found {
            let expected = if selector == IMM { View } else { Pure };
            assert_eq!(mutability, expected, "{compiler}: {selector}");
        }
    }
}

/// `name()` returns an immutable that holds a short text here. Another deployment has a longer name, and
/// then the function reads it from storage.
#[test]
fn what_another_deployment_would_read_counts() {
    let matrix = include_str!("fixtures/wide_immutables/matrix.txt");
    let builds: Vec<_> = (matrix.lines().filter(|row| !row.starts_with('#')))
        .map(|row| row.rsplit_once(' ').expect("compiler and runtime"))
        .collect();
    assert_eq!(builds.len(), 14);
    for (compiler, runtime) in builds {
        let found = mutabilities(&bytes(runtime));
        assert_eq!(found.len(), 6, "{compiler}: {found:?}");
        assert_eq!(found["0x06fdde03"], View, "{compiler}");
    }
}

/// `if (token != WETH) require(msg.value == 0)`, where `token` is an immutable: a `payable` function whose copy
/// here may refuse ether. Its label must not depend on what the constructor got.
#[test]
fn a_value_check_that_only_some_deployments_make_leaves_a_function_payable() {
    let matrix = include_str!("fixtures/value_checks_behind_immutables/matrix.txt");
    let builds: Vec<_> = (matrix.lines().filter(|row| !row.starts_with('#')))
        .map(|row| row.rsplit_once(' ').expect("compiler and runtime"))
        .collect();
    assert_eq!(builds.len(), 24);
    let expected = [
        ("0x0aa0afe7", Nonpayable), // never()
        ("0x59748c98", Nonpayable), // plain()
        ("0x5eb101c3", Payable),    // capped()
        ("0x9b3117e6", Payable),    // flagged()
        ("0xb6b55f25", Payable),    // deposit(uint256)
    ];
    let expected = BTreeMap::from(expected.map(|(s, m)| (s.to_string(), m)));
    for (compiler, runtime) in builds {
        assert_eq!(mutabilities(&bytes(runtime)), expected, "{compiler}");
    }
}

#[test]
fn vyper_immutables_are_view() {
    for (compiler, runtime) in VYPER {
        // Vyper 0.3 copies the string by calling the identity precompile, which reads no state.
        let expected = [(IMM, View), (INC, Pure), (TEXT, Pure)];
        let expected = expected.map(|(s, m)| (s.to_string(), m)).into();
        let found = mutabilities(&deployed_vyper(runtime));
        assert_eq!(found, expected, "{compiler}");
    }
}

#[test]
fn solidity_constants_copied_from_code_stay_pure() {
    for (compiler, runtime) in SOLC_CONSTANTS {
        let code = bytes(runtime);
        let copies = disassemble(&code)
            .iter()
            .filter(|i| i.opcode.byte == 0x39)
            .count();
        assert!(copies >= 2, "{compiler}");
        let found = mutabilities(&code);
        assert_eq!(found.len(), 3, "{compiler}: {found:?}");
        assert!(found.values().all(|&m| m == Pure), "{compiler}: {found:?}");
    }
}

/// One nonpayable function whose selector test, `EQ; ISZERO` or `XOR`, falls through to `body`.
fn function(compare: &str, body: &str) -> Vec<u8> {
    let body = bytes(&body.replace(' ', ""));
    let mut code = bytes("5f3560e01c63aabbccdd");
    code.extend(bytes(compare));
    let fail = (code.len() + 3 + 4 + body.len() + 1) as u8;
    code.extend([0x60, fail, 0x57]); // another selector
    code.extend([0x34, 0x60, fail, 0x57]); // call value
    code.extend(body);
    code.push(0x00);
    assert_eq!(code.len(), usize::from(fail));
    code.extend([0x5b, 0x5f, 0x5f, 0xfd]);
    code
}

#[test]
fn only_words_that_deployment_can_fill_are_immutables() {
    const EQ: &str = "1415";
    const XOR: &str = "18";
    let ones = |n: usize| "ff".repeat(n);
    let cases = [
        ("patched word", EQ, format!("7f00{}", ones(31)), View),
        ("zero word", EQ, format!("7f{}", "00".repeat(32)), View),
        ("full-width literal", EQ, format!("7f{}", ones(32)), Pure),
        ("shorter push", EQ, format!("7e00{}", ones(30)), Pure),
        (
            "copy from past the end",
            EQ,
            "6020 610200 5f 39".into(),
            View,
        ),
        ("the same with DUP", EQ, "5f 6020 610200 82 39".into(), View),
        ("copy from the code", EQ, "6020 6005 5f 39".into(), Pure),
        // Solady clears memory with `codecopy(0, codesize(), n)`.
        ("copy from CODESIZE", EQ, "6020 38 5f 39".into(), Pure),
        ("CALLDATACOPY", XOR, "6020 610200 5f 37".into(), Pure),
        (
            "Vyper copy from the code",
            XOR,
            "6020 6005 5f 39".into(),
            View,
        ),
        ("Vyper arithmetic", XOR, "6020 6005 18".into(), Pure),
    ];
    for (name, compare, body, expected) in cases {
        let found = mutabilities(&function(compare, &body));
        let found: Vec<_> = found.into_iter().collect();
        assert_eq!(found, [("0xaabbccdd".to_string(), expected)], "{name}");
    }
}

/// Data behind the code can look like anything, and is not part of the function.
#[test]
fn unreachable_words_are_not_read() {
    let mut code = function("1415", "6001 6002 01");
    code.push(0xfe);
    code.extend(bytes(&format!("7f{VALUE}")));
    code.extend(bytes("60206102005f39"));
    assert!(mutabilities(&code).values().all(|&m| m == Pure));
}

#[test]
fn truncated_and_corrupted_runtimes_never_panic() {
    let vyper = VYPER.map(|(_, runtime)| deployed_vyper(runtime));
    let solc = SOLC.map(|(_, runtime)| bytes(runtime));
    for code in vyper.iter().chain(&solc) {
        for len in 0..code.len() {
            analyze_bytecode(&code[..len]);
        }
        for at in 0..code.len() {
            let mut code = code.clone();
            code[at] ^= 0xff;
            analyze_bytecode(&code);
        }
    }
}
