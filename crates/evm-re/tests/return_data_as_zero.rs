//! `RETURNDATASIZE` is zero until the first call or creation of a frame returns (EIP-211). It costs less
//! gas than `PUSH1 0`, so Solar, a Solidity compiler with a code generator of its own, writes the zeros
//! in front of a call like this for EVM versions before Shanghai. That includes the offset at which the
//! selector is read. Minimal proxies and other code written by hand do the same.
//!
//! The runtimes below are Solar 0.3.1 output for this MIT-licensed source, without metadata:
//!
//! ```text
//! // SPDX-License-Identifier: MIT
//! pragma solidity >=0.8.0 <0.9.0;
//! interface Other { function ping() external returns (uint256); }
//! contract C {
//!     uint256 total;
//!     mapping(address => uint256) paid;
//!     event Added(address indexed by, uint256 amount);
//!     function add(uint256 amount) external { total += amount; emit Added(msg.sender, amount); }
//!     function current() external view returns (uint256) { return total; }
//!     function deposit() external payable { paid[msg.sender] += msg.value; }
//!     function twice(uint256 x) external pure returns (uint256) { return 2 * x; }
//!     function forward(address to) external returns (uint256) { return Other(to).ping(); }
//! }
//! ```

use evm_re::selector::{DispatchAnalysis, Mutability};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;

const PARIS_1: &str = "3d3560e01c80631003e2d2146051578063101e89521460d85780633cf3bbf41460bf5780639fa6a6e31460945780\
    63d0e30db01460a4573d3dfd5b600080fd5b6011602052634e487b713d526024601cfd5b602436103417603a5760\
    04353d54818101908110603f573d553d52337f446e00ad56f9b887844f390c87a128507b991ea0499375f13ecb11\
    5288c2df7d60203da2005b34603a573d545b60005260206000f35b333d52600160205260403d2080543481019081\
    10603f579055005b602436103417603a57600435808060ff1c603f5701609b565b60806040526024361034176004\
    3560a01c17603a57635c36b1863d5260203d6004601c3d82355af115610113573d602011603a57600051609b565b\
    3d6000803e3d6000fd";
const PARIS_200: &str = "3d3560e01c80631003e2d2146051578063101e89521460d85780633cf3bbf41460bc5780639fa6a6e31460945780\
    63d0e30db01460a1573d3dfd5b600080fd5b6011602052634e487b713d526024601cfd5b602436103417603a5760\
    04353d54818101908110603f573d553d52337f446e00ad56f9b887844f390c87a128507b991ea0499375f13ecb11\
    5288c2df7d60203da2005b34603a573d543d5260203df35b333d52600160205260403d208054348101908110603f\
    579055005b602436103417603a57600435808060ff1c603f57013d5260203df35b60806040526024361034176004\
    3560a01c17603a57635c36b1863d5260203d6004601c3d82355af115610118573d602011603a5760005160005260\
    206000f35b3d6000803e3d6000fd";
const PARIS_1000000: &str = "3d3560e01c80633cf3bbf41160445780633cf3bbf41460c75780639fa6a6e314609f578063d0e30db01460ac575b\
    600080fd5b6011602052634e487b713d526024601cfd5b80631003e2d214605c578063101e89521460e357602d56\
    5b602436103417602d576004353d548181019081106032573d553d52337f446e00ad56f9b887844f390c87a12850\
    7b991ea0499375f13ecb115288c2df7d60203da2005b34602d573d543d5260203df35b333d52600160205260403d\
    2080543481019081106032579055005b602436103417602d57600435808060ff1c603257013d5260203df35b6080\
    60405260243610341760043560a01c17602d57635c36b1863d5260203d6004601c3d82355af115610123573d6020\
    11602d5760005160005260206000f35b3d6000803e3d6000fd";
const SHANGHAI_1: &str = "5f3560e01c80631003e2d2146050578063101e89521460d55780633cf3bbf41460bc5780639fa6a6e31460935780\
    63d0e30db01460a1575f5ffd5b5f5ffd5b6011602052634e487b715f526024601cfd5b602436103417603a576004\
    355f54818101908110603e575f555f52337f446e00ad56f9b887844f390c87a128507b991ea0499375f13ecb1152\
    88c2df7d60205fa2005b34603a575f545b5f5260205ff35b335f52600160205260405f208054348101908110603e\
    579055005b602436103417603a57600435808060ff1c603e5701609a565b608060405260243610341760043560a0\
    1c17603a57635c36b1865f5260205f6004601c5f82355af11561010f573d602011603a575f51609a565b3d5f5f3e\
    3d5ffd";
const SHANGHAI_200: &str = "5f3560e01c80631003e2d2146050578063101e89521460d75780633cf3bbf41460bb5780639fa6a6e31460935780\
    63d0e30db01460a0575f5ffd5b5f5ffd5b6011602052634e487b715f526024601cfd5b602436103417603a576004\
    355f54818101908110603e575f555f52337f446e00ad56f9b887844f390c87a128507b991ea0499375f13ecb1152\
    88c2df7d60205fa2005b34603a575f545f5260205ff35b335f52600160205260405f208054348101908110603e57\
    9055005b602436103417603a57600435808060ff1c603e57015f5260205ff35b6080604052602436103417600435\
    60a01c17603a57635c36b1865f5260205f6004601c5f82355af115610114573d602011603a575f515f5260205ff3\
    5b3d5f5f3e3d5ffd";
const SHANGHAI_1000000: &str = "5f3560e01c80633cf3bbf41160435780633cf3bbf41460c65780639fa6a6e314609e578063d0e30db01460ab575b\
    5f5ffd5b6011602052634e487b715f526024601cfd5b80631003e2d214605b578063101e89521460e2575f5ffd5b\
    602436103417602d576004355f548181019081106031575f555f52337f446e00ad56f9b887844f390c87a128507b\
    991ea0499375f13ecb115288c2df7d60205fa2005b34602d575f545f5260205ff35b335f52600160205260405f20\
    80543481019081106031579055005b602436103417602d57600435808060ff1c603157015f5260205ff35b608060\
    405260243610341760043560a01c17602d57635c36b1865f5260205f6004601c5f82355af11561011f573d602011\
    602d575f515f5260205ff35b3d5f5f3e3d5ffd";

/// Named by the EVM version and the optimizer runs.
const SOLAR: [(&str, &str); 6] = [
    ("paris.1", PARIS_1),
    ("paris.200", PARIS_200),
    ("paris.1000000", PARIS_1000000),
    ("shanghai.1", SHANGHAI_1),
    ("shanghai.200", SHANGHAI_200),
    ("shanghai.1000000", SHANGHAI_1000000),
];

/// Reads the selector at offset `RETURNDATASIZE`, and then has one function that stops.
const DISPATCH: &str = "3d3560e01c 63aabbccdd 14 @found 57 5f5ffd found: 00";
/// The same with `PUSH0`.
const DISPATCH_FROM_ZERO: &str = "5f3560e01c 63aabbccdd 14 @found 57 5f5ffd found: 00";

/// Everything that can leave return data, with its result removed.
const CALLS: [(&str, &str); 6] = [
    ("CREATE", "5f5f5f f0 50"),
    ("CREATE2", "5f5f5f5f f5 50"),
    ("CALL", "5f5f5f5f5f335a f1 50"),
    ("CALLCODE", "5f5f5f5f5f335a f2 50"),
    ("DELEGATECALL", "5f5f5f5f335a f4 50"),
    ("STATICCALL", "5f5f5f5f335a fa 50"),
];

/// Bytecode from hex, with `name:` for a `JUMPDEST` and `@name` for a `PUSH2` of its address.
fn assemble(source: &str) -> Vec<u8> {
    let mut labels = BTreeMap::new();
    let mut pc = 0;
    for word in source.split_whitespace() {
        if let Some(name) = word.strip_suffix(':') {
            labels.insert(name, pc);
        }
        pc += match word.as_bytes() {
            [.., b':'] => 1,
            [b'@', ..] => 3,
            hex => hex.len() / 2,
        };
    }
    let words = source.split_whitespace().map(|word| {
        if word.ends_with(':') {
            "5b".to_owned()
        } else if let Some(name) = word.strip_prefix('@') {
            format!("61{:04x}", labels[name])
        } else {
            word.to_owned()
        }
    });
    decode_hex_bytecode(&words.collect::<String>()).unwrap()
}

fn dispatch(code: &[u8]) -> DispatchAnalysis {
    analyze_bytecode(code).0.dispatch
}

fn functions(code: &[u8]) -> BTreeMap<String, Mutability> {
    (dispatch(code).functions.into_iter())
        .map(|f| (f.selector, f.mutability))
        .collect()
}

/// Whether the one function behind `before` is found when the selector is read at `RETURNDATASIZE`.
/// With `PUSH0` it always has to be, or the code would show nothing.
fn finds_function_behind(before: &str) -> bool {
    let control = functions(&assemble(&format!("{before} {DISPATCH_FROM_ZERO}")));
    assert!(control.contains_key("0xaabbccdd"), "control: {before}");
    let found = functions(&assemble(&format!("{before} {DISPATCH}")));
    assert!(found.keys().all(|s| s == "0xaabbccdd"), "{before}");
    !found.is_empty()
}

#[test]
fn solar_contracts_have_the_same_functions_for_every_evm_version() {
    let abi = BTreeMap::from(
        [
            ("0x1003e2d2", Mutability::Nonpayable), // add(uint256)
            ("0x101e8952", Mutability::Nonpayable), // forward(address)
            ("0x3cf3bbf4", Mutability::Pure),       // twice(uint256)
            ("0x9fa6a6e3", Mutability::View),       // current()
            ("0xd0e30db0", Mutability::Payable),    // deposit()
        ]
        .map(|(selector, mutability)| (selector.to_owned(), mutability)),
    );
    for (name, hex) in SOLAR {
        let code = decode_hex_bytecode(hex).unwrap();
        assert_eq!(functions(&code), abi, "{name}");
        let found = dispatch(&code);
        assert!(!found.has_fallback_or_receive, "{name}");
        let topics: Vec<_> = found.events.iter().map(|e| e.topic0.as_str()).collect();
        assert_eq!(
            topics,
            ["0x446e00ad56f9b887844f390c87a128507b991ea0499375f13ecb115288c2df7d"],
            "{name}"
        );
    }
}

#[test]
fn it_is_zero_as_long_as_nothing_was_called() {
    for before in [
        "",
        "60015f55 60015f5d 5f5fa0 60016002 20 50", // SSTORE, TSTORE, LOG0, KECCAK256
        "33 3b 50 5f5f5f33 3c",                    // EXTCODESIZE, EXTCODECOPY
        "33 @skip 57 5f54 50 skip:",               // both sides of a branch
    ] {
        assert!(finds_function_behind(before), "{before}");
    }
}

#[test]
fn it_is_unknown_behind_every_call_and_creation() {
    for (name, call) in CALLS {
        assert!(!finds_function_behind(call), "{name}");
        // What comes after does not make it zero again.
        assert!(
            !finds_function_behind(&format!("{call} 60015f55")),
            "{name}"
        );
    }
}

/// Each path knows for itself what it called, also where it meets another one.
#[test]
fn a_call_counts_on_its_own_path_only() {
    for (name, call) in CALLS {
        // A caller of zero skips the call and reads the selector.
        let joined = format!("33 15 @skip 57 {call} skip:");
        assert!(finds_function_behind(&joined), "{name}");
        // Here the only path without the call reverts.
        let separate = format!("33 15 @other 57 {call} @on 56 other: 5f5ffd on:");
        assert!(!finds_function_behind(&separate), "{name}");
    }
}

/// `i = 0; do { <body> i += 1 } while (i <= 999)`: more rounds than are followed exactly, so the state is
/// forgotten on the way. Whether something was called is not.
#[test]
fn a_long_loop_does_not_forget_whether_something_was_called() {
    let around = |body: &str| format!("5f loop: {body} 6001 01 80 6103e7 10 15 @loop 57 50");
    assert!(finds_function_behind(&around("")));
    assert!(finds_function_behind(&around("60015f55")));
    for (name, call) in CALLS {
        assert!(!finds_function_behind(&around(call)), "{name}");
        let before = format!("{call} {}", around(""));
        assert!(!finds_function_behind(&before), "{name} before the loop");
    }
}

/// `returndatacopy(0, 0, returndatasize())` writes nothing before a call, and anything behind one.
#[test]
fn copying_no_return_data_leaves_memory_alone() {
    let read_back = |before: &str, copy: &str| {
        functions(&assemble(&format!(
            "{before} 5f355f52 {copy} 5f5160e01c 63aabbccdd 14 @found 57 5f5ffd found: 00"
        )))
    };
    assert_eq!(read_back("", "3d5f5f3e").len(), 1);
    for (name, call) in CALLS {
        assert_eq!(read_back(call, "").len(), 1, "{name}");
        assert_eq!(read_back(call, "3d5f5f3e").len(), 0, "{name}");
    }
}

/// A function is judged from its entry on, where a call may be behind it. `msg.value == returndatasize()`
/// then says nothing about whether it takes value.
#[test]
fn a_function_does_not_assume_that_nothing_was_called() {
    for (name, call) in CALLS {
        let code = assemble(&format!(
            "{call} 5f3560e01c 63aabbccdd 14 @found 57 5f5ffd
             found: 34 3d 14 @paid 57 5f5ffd paid: 00"
        ));
        let found = dispatch(&code).functions;
        assert_eq!(found.len(), 1, "{name}");
        assert!(!found[0].has_nonpayable_guard, "{name}");
        assert_eq!(found[0].mutability, Mutability::Payable, "{name}");
    }
}

#[test]
fn damaged_solar_contracts_never_panic() {
    let code = decode_hex_bytecode(PARIS_200).unwrap();
    for at in 0..code.len() {
        dispatch(&code[..at]);
        let mut damaged = code.clone();
        damaged[at] ^= 0x3d;
        dispatch(&damaged);
    }
}
