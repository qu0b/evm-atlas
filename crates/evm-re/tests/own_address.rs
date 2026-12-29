//! A library of solc begins with a comparison of its own address and the one it was deployed at, and none of its functions
//! is `payable`. A contract can compare its address with a constant as well, and take ether all the same.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Payable};

/// ```text
/// contract C {
///     uint256 total;
///     address constant SELF = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
///     fallback() external payable {
///         require(address(this) != SELF);
///         if (msg.sig == 0xd0e30db0) { total += msg.value; return; }
///         revert();
///     }
/// }
/// ```
const CONTRACTS: [(&str, &str); 2] = [
    (
        "0.6.12",
        "608060405230735fbdb2315678afecb367f032d93f642f64180aa31415602457600080fd5b630d0e30db60e41b6001600160e01b0319600035161415604a576000805434019055604f565b600080fd5b00",
    ),
    (
        "0.8.10",
        "608060405230735fbdb2315678afecb367f032d93f642f64180aa31415602457600080fd5b630d0e30db60e41b6001600160e01b031960003516141560545734600080828254604d91906059565b9091555050005b600080fd5b60008219821115607957634e487b7160e01b600052601160045260246000fd5b50019056",
    ),
];

/// The label of `deposit()`, the only function.
fn label(code: &str) -> Mutability {
    let code = hex::decode(code.replace(' ', "")).expect("hex");
    let functions = analyze_bytecode(&code).0.dispatch.functions;
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0].selector, "0xd0e30db0");
    assert!(!functions[0].has_nonpayable_guard);
    functions[0].mutability
}

#[test]
fn a_contract_that_acts_on_its_own_address_is_no_library() {
    for (release, code) in CONTRACTS {
        assert_eq!(label(code), Payable, "{release}");
    }
}

/// The same function behind the same comparison. All of them take ether, but in a library only the language rules it out.
#[test]
fn only_a_library_keeps_the_result_for_later() {
    let address = "5fbdb2315678afecb367f032d93f642f64180aa3";
    for compare in [format!("73{address} 30 14"), format!("30 73{address} 14")] {
        for (then, expected) in [
            ("", Nonpayable),
            ("15", Nonpayable),
            ("15 15", Nonpayable),
            ("6080 6040 52", Nonpayable),
            // It fails, goes on in the next block, or does nothing with it.
            ("6029 57", Payable),
            ("15 601b 57 5b", Payable),
            ("50", Payable),
        ] {
            let front = format!("{compare} {then}").replace(' ', "");
            let entry = front.len() / 2 + 19;
            let code = format!(
                "{front} 6000 35 60e0 1c 63d0e30db0 14 60{entry:02x} 57 6000 80 fd 5b 6000 54 34 01 6000 55 00"
            );
            assert_eq!(label(&code), expected, "{compare} {then}");
        }
    }
}
