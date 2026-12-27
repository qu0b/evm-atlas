//! A jump to an address that no literal shows can land at any `JUMPDEST`, so the function may write.
//!
//! Compilers write each address that a jump leads to as a literal. Code that wants to look harmless does not
//! have to: `JUMP(codesize - k)` reaches the block that stores the caller, and nothing else mentions it.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Pure, View};
use std::collections::BTreeMap;

/// The label of `f(uint256)`, which rejects value and runs what `jump` returns for the address of a block and the
/// size of the code. That block stores the caller, or returns a variable if `reads`.
fn label(reads: bool, jump: impl Fn(u16, u16) -> Vec<u8>) -> Mutability {
    let mut code = hex::decode("5f3560e01c6311223344146011575f5ffd5b3415601a575f5ffd5b").unwrap();
    let to = u16::try_from(code.len() + jump(0, 0).len()).unwrap();
    let block: &[u8] = if reads {
        &[0x5b, 0x60, 0x05, 0x54, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]
    } else {
        &[0x5b, 0x33, 0x5f, 0x55, 0x00]
    };
    let size = to + u16::try_from(block.len()).unwrap();
    code.extend(jump(to, size));
    code.extend(block);
    let functions = analyze_bytecode(&code).0.dispatch.functions;
    assert_eq!(functions.len(), 1, "{}", hex::encode(&code));
    functions[0].mutability
}

fn push(n: u16) -> [u8; 3] {
    let [high, low] = n.to_be_bytes();
    [0x61, high, low]
}

type Jump = fn(u16, u16) -> Vec<u8>;

const COMPUTED: [(&str, Jump); 14] = [
    ("an argument", |_, _| vec![0x60, 0x04, 0x35, 0x56]),
    ("an argument ^ k", |_, _| {
        vec![0x60, 0x04, 0x35, 0x61, 0x13, 0x57, 0x18, 0x56]
    }),
    ("CODESIZE - k", |to, size| {
        [&push(size - to)[..], &[0x38, 0x03, 0x56]].concat()
    }),
    ("CHAINID + k", |to, _| {
        [&[0x46][..], &push(to.saturating_sub(1)), &[0x01, 0x56]].concat()
    }),
    ("CALLDATASIZE + k", |to, _| {
        [&[0x36][..], &push(to.saturating_sub(36)), &[0x01, 0x56]].concat()
    }),
    ("CALLDATASIZE + k below other values", |to, _| {
        let below = [0x01, 0x42, 0x5f, 0x60, 0x07, 0x50, 0x50, 0x50, 0x56];
        [&[0x36][..], &push(to.saturating_sub(36)), &below].concat()
    }),
    ("CALLDATASIZE + k behind a branch", |to, _| {
        // Both ways of `JUMPI(TIMESTAMP)` get to the same jump.
        let there = push(to.saturating_sub(2));
        let branch = [&[0x42][..], &there, &[0x57, 0x5b, 0x56]].concat();
        [&[0x36][..], &push(to.saturating_sub(36)), &[0x01], &branch].concat()
    }),
    ("(argument * CALLVALUE + a) ^ b, masked", |to, _| {
        let masked = [0x18, 0x61, 0xff, 0xff, 0x16, 0x56];
        [
            &[0x60, 0x04, 0x35, 0x34, 0x02][..],
            &push(to ^ 0x1357),
            &[0x01],
            &push(0x1357),
            &masked,
        ]
        .concat()
    }),
    ("CALLDATASIZE + BYTE(0, TIMESTAMP) + k", |to, _| {
        let k = push(to.saturating_sub(36));
        [&[0x36, 0x42, 0x5f, 0x1a, 0x01][..], &k, &[0x01, 0x56]].concat()
    }),
    // jump(calldataload(36) ? calldataload(4) : literal), where the literal leads to a `STOP`.
    ("an argument on one way", |to, _| {
        let argument = [0x60, 0x04, 0x35, 0x60, 0x24, 0x35];
        let (join, stop) = (push(to.saturating_sub(4)), push(to.saturating_sub(2)));
        [
            &argument[..],
            &join,
            &[0x57, 0x50],
            &stop,
            &[0x5b, 0x56, 0x5b, 0x00],
        ]
        .concat()
    }),
    ("an argument, stored in memory", |_, _| {
        vec![0x60, 0x04, 0x35, 0x60, 0x40, 0x52, 0x60, 0x40, 0x51, 0x56]
    }),
    ("an argument, copied to memory", |_, _| {
        vec![
            0x60, 0x20, 0x60, 0x04, 0x60, 0x40, 0x37, 0x60, 0x40, 0x51, 0x56,
        ]
    }),
    // mstore(0x40, 7); mstore(calldataload(4), calldataload(36)); jump(mload(0x40))
    ("memory at a place that an argument chooses", |_, _| {
        vec![
            0x60, 0x07, 0x60, 0x40, 0x52, 0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x52, 0x60, 0x40,
            0x51, 0x56,
        ]
    }),
    // The builtin that copies its input puts the argument at 0x40.
    ("returned data", |_, _| {
        vec![
            0x60, 0x04, 0x35, 0x5f, 0x52, 0x60, 0x20, 0x60, 0x40, 0x60, 0x20, 0x5f, 0x60, 0x04,
            0x5a, 0xfa, 0x50, 0x60, 0x40, 0x51, 0x56,
        ]
    }),
];

#[test]
fn a_function_that_jumps_to_a_computed_address_may_write() {
    for (what, jump) in COMPUTED {
        assert_eq!(label(false, jump), Nonpayable, "{what}");
    }
}

/// Wherever such a jump lands, this code writes nothing.
#[test]
fn a_computed_jump_in_code_that_only_reads_is_harmless() {
    for (what, jump) in COMPUTED {
        assert_eq!(label(true, jump), View, "{what}");
    }
}

/// The code in front of the dispatcher loads the argument, and the function finds it on the stack.
#[test]
fn a_function_that_jumps_to_what_the_dispatcher_left_may_write() {
    let before = "6004355f3560e01c806311223344146015575f5ffd5b3415601e575f5ffd5b5056";
    for (block, expected) in [("5b335f5500", Nonpayable), ("5b60055450", View)] {
        let code = hex::decode(format!("{before}{block}")).unwrap();
        let functions = analyze_bytecode(&code).0.dispatch.functions;
        let labels: Vec<_> = functions.iter().map(|f| f.mutability).collect();
        assert_eq!(labels, [expected], "{block}");
    }
}

/// The address is a literal here, and only what is there counts.
#[test]
fn a_function_that_jumps_to_a_literal_is_what_runs() {
    let literal: [(&str, Jump); 5] = [
        ("a literal", |to, _| [&push(to)[..], &[0x56]].concat()),
        ("a masked literal", |to, _| {
            [&push(to)[..], &[0x61, 0xff, 0xff, 0x16, 0x56]].concat()
        }),
        ("behind other values", |to, _| {
            [&push(to)[..], &[0x36, 0x42, 0x01, 0x50, 0x56]].concat()
        }),
        ("the sum of two literals", |to, _| {
            [&push(to.saturating_sub(7))[..], &[0x60, 0x07, 0x01, 0x56]].concat()
        }),
        ("through memory", |to, _| {
            [&push(to)[..], &[0x60, 0x40, 0x52, 0x60, 0x40, 0x51, 0x56]].concat()
        }),
    ];
    for (what, jump) in literal {
        assert_eq!(label(true, jump), View, "{what}");
        assert_eq!(label(false, jump), Nonpayable, "{what}");
    }
}

/// `probe.sol`: assembly puts an argument in a function pointer, and solc lets the function be `view`.
fn builds() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let matrix = include_str!("fixtures/computed_jumps/matrix.txt").lines();
    matrix.filter(|row| !row.starts_with('#')).map(|row| {
        let (compiler, runtime) = row.rsplit_once(' ').expect("compiler and runtime");
        (compiler, hex::decode(runtime).expect("hex"))
    })
}

#[test]
fn a_function_pointer_from_an_argument_can_run_anything() {
    assert_eq!(builds().count(), 13);
    for (compiler, runtime) in builds() {
        // With viaIR a pointer is a number that a switch looks up. No function has this one, so all calls revert.
        let from_argument = if compiler.ends_with("via-ir") {
            Pure
        } else {
            Nonpayable
        };
        let expected = [
            ("0x59748c98", View),          // plain()
            ("0x8b571816", View),          // either(bool)
            ("0xb192380c", from_argument), // hidden(uint256)
            ("0xb8e010de", Nonpayable),    // set()
            ("0xed1bd76c", from_argument), // quote(uint256)
        ];
        let functions = analyze_bytecode(&runtime).0.dispatch.functions;
        let labels: BTreeMap<_, _> = (functions.iter())
            .map(|f| (f.selector.as_str(), f.mutability))
            .collect();
        assert_eq!(labels, BTreeMap::from(expected), "{compiler}");
    }
}

#[test]
fn truncated_code_with_computed_jumps_does_not_panic() {
    let (_, runtime) = builds().last().expect("a build");
    for (_, code) in builds().take(2).chain([("", runtime)]) {
        for len in (0..code.len()).step_by(3) {
            analyze_bytecode(&code[..len]);
        }
    }
}
