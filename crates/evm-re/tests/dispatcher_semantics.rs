//! Selector recovery by evaluating the dispatcher: compiled positives, look-alike negatives,
//! and malformed input.
//!
//! Fixtures are compiled from the MIT-licensed sources below, without metadata where possible.
//!
//! Vyper (`gas` is the sparse table, `codesize` the dense one, `VENOM_*` adds
//! `--experimental-codegen`). `zero_83()` has a selector ending in `00`, which makes the compiler
//! add a calldata-size check to the comparison.
//!
//! ```text
//! owner: public(address)
//! total: uint256
//! @external
//! def set_owner(o: address):
//!     self.owner = o
//! @external
//! @payable
//! def deposit(x: uint256 = 7):
//!     self.total = x
//! @external
//! @view
//! def peek() -> uint256:
//!     return self.total
//! @external
//! @pure
//! def inc(a: uint256) -> uint256:
//!     return a + 1
//! @external
//! def zero_83():
//!     self.total = 0
//! ```
//!
//! Solidity (`constant` instead of `view` on 0.4):
//!
//! ```text
//! contract C {
//!     uint256 t;
//!     function set(uint256 x) external { t = x; }
//!     function pay() external payable {}
//!     function get() external view returns (uint256) { return t; }
//! }
//! ```

mod timing;

use evm_re::selector::{DispatchAnalysis, Mutability};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;
use std::time::Duration;
use timing::timed;

const VYPER_0_3_10_SPARSE: &str = "5f3560e01c60026007821660011b61010f01601e395f51565b638da5cb5b8118610033573461010b575f5460\
    405260206040f35b637cb97b2b81186101075760243610341761010b576004358060a01c61010b5760405260\
    40515f5500610107565b63d0e30db081186100765760076040526100b1565b6311f8f7008114600336111615\
    610107573461010b575f60015500610107565b63b6b55f25811861010757602336111561010b576004356040\
    525b60405160015500610107565b6359e02dd781186100d9573461010b5760015460405260206040f35b6381\
    2600df81186101075760243610341761010b576004356001810181811061010b57905060405260206040f35b\
    5f5ffd5b5f80fd006101070107001801070096010700bd";
const VYPER_0_3_10_DENSE: &str = "5f3560e01c60056100cb601b395f51600760078260ff16848460181c0260181c06028260081c61ffff160160\
    1939505f51818160181c146003361116610044576100c3565b8060fe163610348260011602176100c7578060\
    081c61ffff16565b5f5460405260206040f35b6004358060a01c6100c7576040526040515f55005b60076040\
    52610090565b6004356040525b604051600155005b60015460405260206040f35b6004356001810181811061\
    00c757905060405260206040f35b5f600155005b5f5ffd5b5f80fd004e00d007812600df00a42511f8f70000\
    bd058da5cb5b005f0559e02dd7009805d0e30db0007f047cb97b2b006a25b6b55f25008924";
const VYPER_0_4_3_SPARSE: &str = "5f3560e01c60026007821660011b61010301601e395f51565b637cb97b2b8118610042576024361034176100\
    ff576004358060a01c6100ff576040526040515f55005b638da5cb5b81186100fb57346100ff575f54604052\
    60206040f35b63d0e30db081186100725760076040526100a9565b6311f8f70081146003361116156100fb57\
    346100ff575f600155005b63b6b55f2581186100fb5760233611156100ff576004356040525b604051600155\
    005b6359e02dd781186100cd57346100ff5760015460405260206040f35b63812600df81186100fb57602436\
    1034176100ff57600435600181018181106100ff57905060405260206040f35b5f5ffd5b5f80fd005d00fb00\
    fb001800fb008e00fb00b1";
const VYPER_0_4_3_DENSE: &str = "5f3560e01c60056100c7601b395f51600760078260ff16848460181c0260181c06028260081c61ffff160160\
    1939505f51818160181c146003361116156100bf578060fe163610348260011602176100c3578060081c61ff\
    ff16565b6004358060a01c6100c3576040526040515f55005b6007604052610081565b6004356040525b6040\
    51600155005b60015460405260206040f35b600435600181018181106100c357905060405260206040f35b5f\
    600155005b5f5460405260206040f35b5f5ffd5b5f80fd004e00cc07812600df00952511f8f70000ae058da5\
    cb5b00b40559e02dd7008905d0e30db00070047cb97b2b005b25b6b55f25007a24";
const VENOM_0_4_3_SPARSE: &str = "60025f3560e01c908160071660011b6100f201601e395f51565b806359e02dd7186100365750346100ee5760\
    015460405260206040f35b63812600df186100ee573660241134176100ee57600435806001019081106100ee\
    5760405260206040f35b505f5ffd5b63b6b55f25186100ee57366024116100ee576004355b600155005b8063\
    7cb97b2b186100a657503660241134176100ee576004358060a01c6100ee575f55005b638da5cb5b186100ee\
    57346100ee575f5460405260206040f35b8063d0e30db0186100d35750600761007c565b6311f8f700143660\
    031016156100ee57346100ee575f600155005b5f80fd00c00061006100810061006600610019";
const VENOM_0_4_3_DENSE: &str = "5f3560e01c8060056100b8601b395f51916007908360ff16908460181c0260181c066007029260081c61ffff\
    169092016019929192395f51908160181c143660031016156100b4578060fe163610816001163402176100b4\
    5760081c61ffff16565b5f5460405260206040f35b5f600155005b600435806001019081106100b457604052\
    60206040f35b60015460405260206040f35b6004355b600155005b6007610099565b6004358060a01c6100b4\
    575f55005b5f80fd004e00bd07812600df00722511f8f700006c058da5cb5b00610559e02dd7008905d0e30d\
    b0009e047cb97b2b00a525b6b55f25009524";
const SOLC_0_8_28_IR_UNOPTIMIZED: &str = "60806040526004361015610013575b610163565b61001d5f3561004c565b80631b9265b81461004757806360\
    fe47b11461004257636d4ce63c0361000e5761012e565b6100d9565b610070565b60e01c90565b6040519056\
    5b5f80fd5b5f91031261006657565b610058565b5f0190565b61007b36600461005c565b610083610052565b\
    8061008d8161006b565b0390f35b5f80fd5b90565b6100a181610095565b036100a857565b5f80fd5b905035\
    906100b982610098565b565b906020828203126100d4576100d1915f016100ac565b90565b610058565b3461\
    0107576100f16100ec3660046100bb565b6101c4565b6100f9610052565b806101038161006b565b0390f35b\
    610091565b61011590610095565b9052565b919061012c905f6020850194019061010c565b565b3461015e57\
    61013e36600461005c565b61015a6101496101fd565b610151610052565b91829182610119565b0390f35b61\
    0091565b5f80fd5b5f1b90565b906101785f1991610167565b9181191691161790565b90565b610199610194\
    61019e92610095565b610182565b610095565b90565b90565b906101b96101b46101c092610185565b6101a1\
    565b825461016c565b9055565b6101ce905f6101a4565b565b5f90565b5f1c90565b90565b6101e86101ed91\
    6101d4565b6101d9565b90565b6101fa90546101dc565b90565b6102056101d0565b5061020f5f6101f0565b\
    9056";
const SOLC_0_4_8: &str = "606060405263ffffffff60e060020a6000350416631b9265b88114603657806360fe47b114603e5780636d4c\
    e63c14604d575b6000565b603c6069565b005b34600057603c600435606c565b005b3460005760576075565b\
    60408051918252519081900360200190f35b5b565b60008190555b50565b6000545b905600a165627a7a7230\
    58204658a7fea2901862635690e5b092d61be0207240bc7a8b154f23a79dd18f21ed0029";
const SOLC_0_4_26: &str = "60806040526004361060525763ffffffff7c0100000000000000000000000000000000000000000000000000\
    0000006000350416631b9265b88114605757806360fe47b114605f5780636d4ce63c146074575b600080fd5b\
    605d6098565b005b348015606a57600080fd5b50605d600435609a565b348015607f57600080fd5b50608660\
    9f565b60408051918252519081900360200190f35b565b600055565b600054905600a165627a7a723058201a\
    0c4670b8414b42b0c0a5ed94d4fef289209aca78b526f81ca42d38f90c62fb0029";

const TABLES: [(&str, &str); 6] = [
    ("0.3.10 sparse", VYPER_0_3_10_SPARSE),
    ("0.3.10 dense", VYPER_0_3_10_DENSE),
    ("0.4.3 sparse", VYPER_0_4_3_SPARSE),
    ("0.4.3 dense", VYPER_0_4_3_DENSE),
    ("0.4.3 venom sparse", VENOM_0_4_3_SPARSE),
    ("0.4.3 venom dense", VENOM_0_4_3_DENSE),
];

fn bytes(hex: &str) -> Vec<u8> {
    decode_hex_bytecode(hex).expect("valid hex")
}

fn dispatch(code: &[u8]) -> DispatchAnalysis {
    analyze_bytecode(code).0.dispatch
}

fn recovered(code: &[u8]) -> BTreeMap<String, Mutability> {
    dispatch(code)
        .functions
        .into_iter()
        .map(|f| (f.selector, f.mutability))
        .collect()
}

fn expected(functions: &[(&str, Mutability)]) -> BTreeMap<String, Mutability> {
    functions
        .iter()
        .map(|&(selector, mutability)| (selector.to_string(), mutability))
        .collect()
}

fn vyper_abi() -> BTreeMap<String, Mutability> {
    expected(&[
        ("0x7cb97b2b", Mutability::Nonpayable), // set_owner(address)
        ("0xd0e30db0", Mutability::Payable),    // deposit()
        ("0xb6b55f25", Mutability::Payable),    // deposit(uint256)
        ("0x59e02dd7", Mutability::View),       // peek()
        ("0x812600df", Mutability::Pure),       // inc(uint256)
        ("0x11f8f700", Mutability::Nonpayable), // zero_83()
        ("0x8da5cb5b", Mutability::View),       // owner()
    ])
}

#[test]
fn vyper_jump_tables_recover_the_exact_abi() {
    for (name, hex) in TABLES {
        let found = dispatch(&bytes(hex));
        assert!(!found.has_fallback_or_receive, "{name}");
        assert_eq!(recovered(&bytes(hex)), vyper_abi(), "{name}");
        let mut entries: Vec<usize> = found.functions.iter().map(|f| f.entry_pc).collect();
        entries.sort_unstable();
        entries.dedup();
        assert_eq!(entries.len(), 7, "{name}: every function has its own entry");
    }
}

#[test]
fn solidity_selector_extraction_variants_recover_the_exact_abi() {
    // Unoptimized via-IR shifts inside a helper function; 0.4.8 divides by `EXP(2, 0xe0)`;
    // 0.4.26 divides by a literal.
    for (name, hex) in [
        ("0.8.28 via-ir", SOLC_0_8_28_IR_UNOPTIMIZED),
        ("0.4.8", SOLC_0_4_8),
        ("0.4.26", SOLC_0_4_26),
    ] {
        let abi = expected(&[
            ("0x60fe47b1", Mutability::Nonpayable), // set(uint256)
            ("0x1b9265b8", Mutability::Payable),    // pay()
            ("0x6d4ce63c", Mutability::View),       // get()
        ]);
        assert_eq!(recovered(&bytes(hex)), abi, "{name}");
        assert!(!dispatch(&bytes(hex)).has_fallback_or_receive, "{name}");
    }
}

/// `selector % 2` picks the bucket, so swapping the two targets makes functions unreachable.
#[test]
fn table_entries_the_selector_cannot_reach_are_rejected() {
    // Two buckets: selector `..02` in bucket 0, `..03` in bucket 1.
    let build = |table: [u8; 4]| {
        let mut code = vec![
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // calldataload(0) >> 224
            0x60, 0x02, 0x81, 0x06, 0x60, 0x01, 0x1b, // (selector % 2) << 1
            0x60, 0x32, 0x01, 0x60, 0x02, 0x90, 0x60, 0x1e,
            0x39, // codecopy(30, table + ., 2)
            0x5f, 0x51, 0x56, // jump(mload(0))
        ];
        for last in [0x02, 0x03] {
            code.extend([0x5b, 0x63, 0xaa, 0xbb, 0xcc, last, 0x81, 0x18, 0x15]);
            code.extend([0x60, 0x30, 0x57]);
        }
        code.extend([0x5b, 0x00]); // 0x30: shared body, then the table
        code.extend(table);
        code
    };
    let sound = build([0x00, 0x18, 0x00, 0x24]);
    let found: Vec<_> = recovered(&sound).into_keys().collect();
    assert_eq!(found, ["0xaabbcc02", "0xaabbcc03"]);

    let swapped = build([0x00, 0x24, 0x00, 0x18]);
    let found: Vec<_> = recovered(&swapped).into_keys().collect();
    // Bucket 1 starts at 0x18 and falls through to 0x24, so `..03` stays reachable.
    assert_eq!(found, ["0xaabbcc03"]);
}

/// Runs `prefix`, then `compare`, then jumps to a body on nonzero.
fn guarded_body(prefix: &[u8], compare: &[u8]) -> Vec<u8> {
    let mut code = [prefix, compare].concat();
    let body = code.len() + 6;
    code.extend([0x60, body as u8, 0x57, 0x5f, 0x5f, 0xfd]);
    code.extend([0x5b, 0x00]);
    code
}

#[test]
fn comparisons_with_anything_but_the_selector_are_not_functions() {
    let selector: &[u8] = &[0x5f, 0x35, 0x60, 0xe0, 0x1c];
    let push_eq: &[u8] = &[0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14];

    // The same comparison is a function when, and only when, the selector is on the stack.
    let positive = recovered(&guarded_body(selector, push_eq));
    assert_eq!(positive.into_keys().collect::<Vec<_>>(), ["0xaabbccdd"]);

    let negatives: [(&str, Vec<u8>); 8] = [
        (
            "calldata argument",
            guarded_body(&[0x60, 0x04, 0x35, 0x60, 0xe0, 0x1c], push_eq),
        ),
        (
            "storage word",
            guarded_body(&[selector, &[0x5f, 0x54]].concat(), push_eq),
        ),
        (
            "caller",
            guarded_body(&[selector, &[0x33]].concat(), push_eq),
        ),
        (
            "first byte",
            guarded_body(&[0x5f, 0x35, 0x60, 0xf8, 0x1c], push_eq),
        ),
        (
            "hash of the selector",
            guarded_body(&[selector, &[0x60, 0x07, 0x02]].concat(), push_eq),
        ),
        (
            "wider than a selector",
            guarded_body(selector, &[0x64, 1, 2, 3, 4, 5, 0x14]),
        ),
        // The nonpayable check and the no-code check, both `DUP1; ISZERO` after extraction.
        (
            "call value",
            guarded_body(&[selector, &[0x34]].concat(), &[0x80, 0x15]),
        ),
        (
            "code size",
            guarded_body(&[selector, &[0x30, 0x3b]].concat(), &[0x80, 0x15]),
        ),
    ];
    for (name, code) in negatives {
        assert!(recovered(&code).is_empty(), "{name}");
    }

    // Yet a zero test of the selector itself is a function.
    let zero = recovered(&guarded_body(selector, &[0x80, 0x15]));
    assert_eq!(zero.into_keys().collect::<Vec<_>>(), ["0x00000000"]);
}

/// `x - 0` is `x`, but `0 - x` is not.
#[test]
fn only_a_zero_that_is_subtracted_leaves_the_selector() {
    let selector: &[u8] = &[0x5f, 0x35, 0x60, 0xe0, 0x1c];
    let push_eq: &[u8] = &[0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14];
    // Stack before `SUB`, from the top: selector, 0.
    let unchanged = guarded_body(&[&[0x5f], selector, &[0x03]].concat(), push_eq);
    let found: Vec<_> = recovered(&unchanged).into_keys().collect();
    assert_eq!(found, ["0xaabbccdd"]);
    // From the top: 0, selector.
    let negated = guarded_body(&[selector, &[0x5f, 0x03]].concat(), push_eq);
    assert!(recovered(&negated).is_empty());
    // `0 - x` is zero for the same selector as `x`.
    let zero = guarded_body(&[selector, &[0x5f, 0x03]].concat(), &[0x15]);
    let found: Vec<_> = recovered(&zero).into_keys().collect();
    assert_eq!(found, ["0x00000000"]);
}

/// `PUSH4 sel; calldataload(0) >> 224; EQ`: the shift amount sits between the selector and `EQ`.
#[test]
fn the_shift_amount_is_not_the_selector() {
    let code = guarded_body(
        &[0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x5f, 0x35, 0x60, 0xe0, 0x1c],
        &[0x14],
    );
    let found: Vec<_> = recovered(&code).into_keys().collect();
    assert_eq!(found, ["0xaabbccdd"]);
}

/// Vyper 0.2 checks the call value once, between comparisons, if all later functions reject it.
#[test]
fn dispatch_continues_past_a_call_value_check() {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend([0x80, 0x63, 0xaa, 0xaa, 0xaa, 0xaa, 0x14, 0x60, 0x26, 0x57]);
    code.extend([0x34, 0x15, 0x60, 0x17, 0x57, 0x5f, 0x5f, 0xfd]); // 0x0f..0x17
    code.extend([
        0x5b, 0x80, 0x63, 0xbb, 0xbb, 0xbb, 0xbb, 0x14, 0x60, 0x28, 0x57,
    ]); // 0x17..0x22
    code.extend([0x5f, 0x5f, 0xfd, 0xfe]); // 0x22..0x26
    code.extend([0x5b, 0x00, 0x5b, 0x00]);
    let found = dispatch(&code);
    assert_eq!(
        recovered(&code),
        expected(&[
            ("0xaaaaaaaa", Mutability::Payable),
            ("0xbbbbbbbb", Mutability::Pure),
        ])
    );
    assert!(!found.has_fallback_or_receive);
}

#[test]
fn fallback_means_an_unmatched_call_can_succeed() {
    // solc 0.8.28 --optimize output for a contract with only the named member.
    for (name, hex, accepts) in [
        ("fallback, via-ir", "00", true),
        ("fallback, legacy", "608060405200", true),
        ("receive, legacy", "608060405236600a57005b5f5ffd", true),
        ("receive, via-ir", "36156008575f80fd5b00", true),
        ("neither, legacy", "60806040525f5ffd", false),
        ("neither, via-ir", "5f80fd", false),
        ("no code", "", false),
    ] {
        assert_eq!(
            dispatch(&bytes(hex)).has_fallback_or_receive,
            accepts,
            "{name}"
        );
    }
}

/// A fallback may want calls that are too short for a selector.
#[test]
fn a_fallback_for_a_few_bytes_is_one() {
    // `aabbccdd` stops. All other calls get to `test`, and succeed if it leaves a one.
    let accepts = |test: &str| {
        let code = [
            // 00: if there are four bytes, compare the selector.
            "6004361060175760003560e01c63aabbccdd1461002057",
            // 17: JUMPDEST; test; PUSH2 20; JUMPI; revert
            "5b",
            test,
            "61002057600080fd",
        ]
        .concat();
        let end = code.len() / 2;
        // The jumps to 20 lead behind the code of the test.
        let code = code.replace("61002057", &format!("61{end:04x}57")) + "5b00";
        let found = dispatch(&bytes(&code));
        assert_eq!(found.functions.len(), 1, "{test}");
        assert_eq!(found.functions[0].selector, "0xaabbccdd", "{test}");
        found.has_fallback_or_receive
    };
    for (test, taken) in [
        // `CALLDATASIZE == n`
        ("36600014", true),
        ("36600114", true),
        ("36600214", true),
        ("36600314", true),
        // `CALLDATASIZE > 1`, and less than 4
        ("6001361160043610 16", true),
        // `CALLDATASIZE > 3`, and less than 4
        ("6003361160043610 16", false),
        ("6000", false),
    ] {
        assert_eq!(accepts(&test.replace(' ', "")), taken, "{test}");
        // Behind any number of PUSH0 and POP. Two of these calls take more than half of a budget.
        let late = "5f50".repeat(7_000) + &test.replace(' ', "");
        assert_eq!(accepts(&late), taken, "late: {test}");
    }
}

#[test]
fn truncated_and_corrupted_tables_never_panic() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for (_, hex) in TABLES {
        let code = bytes(hex);
        for len in 0..code.len() {
            dispatch(&code[..len]);
        }
        for _ in 0..200 {
            let mut mutated = code.clone();
            for _ in 0..3 {
                let at = next() % mutated.len();
                mutated[at] = next() as u8;
            }
            dispatch(&mutated);
        }
    }
}

#[test]
fn evaluation_is_bounded_on_hostile_dispatchers() {
    let selector = [0x5f, 0x35, 0x60, 0xe0, 0x1c];
    // Nested 1024-way forks: `selector % 1024` over and over.
    let mut forks = selector.to_vec();
    for _ in 0..4_000 {
        forks.extend([0x61, 0x04, 0x00, 0x81, 0x06, 0x50]);
    }
    // One loop that enumerates a table index on every iteration.
    let mut looping = vec![0x5b];
    looping.extend(selector);
    looping.extend([0x61, 0x04, 0x00, 0x90, 0x06, 0x5f, 0x56]);
    // A comparison chain filling the code-size limit: every path fact is kept alive to the end.
    let mut chain = selector.to_vec();
    for i in 0..2_200u32 {
        chain.extend([0x80, 0x63]);
        chain.extend((0x0100_0000 + i).to_be_bytes());
        chain.extend([0x14, 0x61, 0x5e, 0x90, 0x57]);
    }
    chain.resize(0x5e90, 0xfe);
    chain.extend([0x5b, 0x00]);

    let (entries, spent) = timed(|| {
        dispatch(&forks);
        dispatch(&looping);
        dispatch(&chain).functions.len()
    });
    assert_eq!(entries, 2_200);
    assert!(spent < Duration::from_secs(5), "{spent:?}");
}

/// Entry of a single function whose body is `prologue`, then stop; `0x00` is not a `JUMPDEST`.
fn rejects_value(prologue: &[u8]) -> bool {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend([0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14, 0x60, 0x13, 0x57]);
    code.extend([0x5b, 0x5f, 0x5f, 0xfd, 0xfe]); // 0x0e: revert block
    code.push(0x5b); // 0x13: entry
    code.extend(prologue);
    code.push(0x00);
    let found = dispatch(&code).functions;
    assert_eq!(found.len(), 1);
    found[0].has_nonpayable_guard
}

#[test]
fn only_a_branch_on_the_call_value_itself_is_a_nonpayable_guard() {
    // `if (msg.value) throw`: revert block, then the invalid destination of solc < 0.4.10.
    for guard in [
        [0x34, 0x60, 0x0e, 0x57].as_slice(),
        &[0x34, 0x60, 0x00, 0x57],
        &[0x34, 0x80, 0x15, 0x15, 0x60, 0x00, 0x57],
        // `@nonreentrant`: sstore(0, 1) comes first.
        &[0x60, 0x01, 0x5f, 0x55, 0x34, 0x60, 0x0e, 0x57],
        // Vyper folds the calldata-size check in: `or(callvalue, lt(calldatasize, 36))`.
        &[0x60, 0x24, 0x36, 0x10, 0x34, 0x17, 0x60, 0x0e, 0x57],
    ] {
        assert!(rejects_value(guard), "{guard:02x?}");
    }
    for payable in [
        // assert(5 + msg.value >= 5)
        [0x60, 0x05, 0x34, 0x81, 0x01, 0x10, 0x60, 0x0e, 0x57].as_slice(),
        // if (msg.value < 100) throw
        &[0x60, 0x64, 0x34, 0x10, 0x60, 0x00, 0x57],
        // if (msg.sender == msg.value) throw, and an unrelated check after reading msg.value
        &[0x33, 0x34, 0x14, 0x60, 0x0e, 0x57],
        &[0x34, 0x33, 0x60, 0x0e, 0x57],
        // if (msg.value != 0 && caller) throw: passing it does not mean that there is no value
        &[0x34, 0x33, 0x16, 0x60, 0x0e, 0x57],
        // require(msg.value == 0 || caller): neither does this
        &[0x34, 0x15, 0x33, 0x17, 0x15, 0x60, 0x0e, 0x57],
    ] {
        assert!(!rejects_value(payable), "{payable:02x?}");
    }
}

/// `i = 0; do { i += 1 } while (<stop>)`, where `test` leaves the stop condition above `i`.
fn counting_loop(at: u8, test: &[u8]) -> Vec<u8> {
    let done = at + 8 + test.len() as u8 + 3;
    let mut code = vec![0x5f, 0x5b, 0x60, 0x01, 0x01];
    code.extend_from_slice(test);
    // PUSH1 done, JUMPI, PUSH1 loop, JUMP, done: JUMPDEST, POP
    code.extend([0x60, done, 0x57, 0x60, at + 1, 0x56, 0x5b, 0x50]);
    code
}

/// The number of rounds is concrete but unknown to the engine, or simply large. Neither may use up
/// what is needed to evaluate the comparison behind the loop.
#[test]
fn a_long_loop_does_not_hide_the_functions_behind_it() {
    // selector == 0x11223344 ? JUMPDEST, STOP : REVERT
    let dispatch_from = |at: u8| {
        let mut code = vec![
            0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x11, 0x22, 0x33, 0x44, 0x14,
        ];
        code.extend([0x60, at + 17, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
        code
    };
    // DUP1, PUSH2 9999, LT: stop when 9999 < i
    let counted = [0x80, 0x61, 0x27, 0x0f, 0x10];
    // DUP1, SLOAD: stop when a storage slot says so
    let unknown = [0x80, 0x54];
    for (name, test) in [("counted", &counted[..]), ("unknown", &unknown[..])] {
        let mut code = counting_loop(0, test);
        code.extend(dispatch_from(code.len() as u8));
        assert_eq!(
            recovered(&code).into_keys().collect::<Vec<_>>(),
            ["0x11223344"],
            "{name}"
        );
        assert!(!dispatch(&code).has_fallback_or_receive, "{name}");
    }
}

/// What a loop computed is not the selector, however long it ran and whatever it is compared with.
#[test]
fn a_comparison_with_a_loop_counter_is_not_a_function() {
    for test in [&[0x80, 0x61, 0x27, 0x0f, 0x10][..], &[0x80, 0x54][..]] {
        let mut code = counting_loop(0, test);
        // Replace the final POP: PUSH4 0x11223344, EQ, PUSH1 to, JUMPI, REVERT, JUMPDEST, STOP
        code.pop();
        let at = code.len() as u8;
        code.extend([0x63, 0x11, 0x22, 0x33, 0x44, 0x14, 0x60, at + 12, 0x57]);
        code.extend([0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
        assert_eq!(recovered(&code), BTreeMap::new());
    }
}

/// Yul measures a short string by reading bytes until one is zero. That loop is over before its state
/// is forgotten, so the return address below it survives and leads to the `REVERT`.
#[test]
fn measuring_a_revert_string_is_not_a_fallback() {
    let code = |end: [u8; 3]| {
        // 00: PUSH1 end, PUSH32 "02", PUSH0
        let mut code = vec![0x60, 0x37, 0x7f, 0x30, 0x32];
        code.extend([0; 30]);
        code.push(0x5f);
        // 24: JUMPDEST, DUP2, DUP2, BYTE, ISZERO, PUSH1 done, JUMPI
        code.extend([0x5b, 0x81, 0x81, 0x1a, 0x15, 0x60, 0x32, 0x57]);
        // 2c: PUSH1 1, ADD, PUSH1 24, JUMP
        code.extend([0x60, 0x01, 0x01, 0x60, 0x24, 0x56]);
        // 32: JUMPDEST, SWAP2, SWAP1, POP, JUMP
        code.extend([0x5b, 0x91, 0x90, 0x50, 0x56]);
        // 37: JUMPDEST
        code.push(0x5b);
        code.extend(end);
        code
    };
    assert!(!dispatch(&code([0x5f, 0x5f, 0xfd])).has_fallback_or_receive);
    assert!(dispatch(&code([0x5f, 0x5f, 0xf3])).has_fallback_or_receive);
}

/// solc's via-IR pipeline moves variables to memory, so a dispatcher can carry a lot of it. That
/// must not cost functions, whether or not each block writes.
#[test]
fn a_dispatcher_with_much_memory_keeps_its_functions() {
    const FUNCTIONS: u32 = 800;
    for writes in [false, true] {
        let mut code = Vec::new();
        for word in 0..32u16 {
            // PUSH0, NOT, PUSH2 32 * word, MSTORE
            code.extend([0x5f, 0x19, 0x61]);
            code.extend((32 * word).to_be_bytes());
            code.push(0x52);
        }
        code.extend([0x5f, 0x35, 0x60, 0xe0, 0x1c]);
        let test_len = if writes { 16 } else { 11 };
        let body = code.len() + FUNCTIONS as usize * test_len + 3;
        for i in 0..FUNCTIONS {
            if writes {
                // PUSH2 i, PUSH0, MSTORE
                code.push(0x61);
                code.extend((i as u16).to_be_bytes());
                code.extend([0x5f, 0x52]);
            }
            // DUP1, PUSH4 selector, EQ, PUSH2 body, JUMPI
            code.extend([0x80, 0x63]);
            code.extend((0x1000_0000 + i).to_be_bytes());
            code.extend([0x14, 0x61]);
            code.extend((body as u16).to_be_bytes());
            code.push(0x57);
        }
        // PUSH0, PUSH0, REVERT, JUMPDEST, STOP
        code.extend([0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
        assert_eq!(recovered(&code).len(), FUNCTIONS as usize, "{writes}");
    }
}

/// Paths that meet in the same state are followed once, however many states came before. If they
/// were not, the twelve branches here would use up the walk before it gets to the last function.
#[test]
fn paths_that_meet_are_followed_once_after_any_number_of_states() {
    let mut code = Vec::new();
    for word in 0..32u16 {
        // PUSH0, NOT, PUSH2 32 * word, MSTORE
        code.extend([0x5f, 0x19, 0x61]);
        code.extend((32 * word).to_be_bytes());
        code.push(0x52);
    }
    let skip_if = |code: &mut Vec<u8>, condition: &[u8]| {
        // condition, PUSH2 end, JUMPI, end: JUMPDEST
        code.extend(condition);
        let end = code.len() as u16 + 4;
        code.push(0x61);
        code.extend(end.to_be_bytes());
        code.extend([0x57, 0x5b]);
    };
    for i in 0..600u16 {
        // PUSH2 i, PUSH0, MSTORE; then PUSH0, which never jumps
        code.push(0x61);
        code.extend(i.to_be_bytes());
        code.extend([0x5f, 0x52]);
        skip_if(&mut code, &[0x5f]);
    }
    for _ in 0..12 {
        skip_if(&mut code, &[0x33]);
    }
    // PUSH0, CALLDATALOAD, PUSH1 0xe0, SHR, PUSH4 selector, EQ, PUSH2 body, JUMPI
    code.extend([0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x63]);
    code.extend(0x1234_5678u32.to_be_bytes());
    code.extend([0x14, 0x61]);
    let body = code.len() as u16 + 2 + 1 + 3;
    code.extend(body.to_be_bytes());
    // PUSH0, PUSH0, REVERT, JUMPDEST, STOP
    code.extend([0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
    assert_eq!(recovered(&code).len(), 1);
}

/// A dispatcher that proves 2,048 selectors, one on each path: `selector % 1024` and
/// `selector / 1024 % 2` are enumerated like the indices of tables, and the selector is then compared
/// with the only one that has both. `before` runs once and `on_each_path` behind the second index.
fn a_path_per_selector(before: &[u8], on_each_path: &[u8]) -> Vec<u8> {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend(before);
    // PUSH2 1024, DUP2, MOD, PUSH4 0x11000000, ADD
    code.extend([0x61, 0x04, 0x00, 0x81, 0x06, 0x63, 0x11, 0, 0, 0, 0x01]);
    // PUSH2 1024, DUP3, DIV, PUSH1 2, SWAP1, MOD
    code.extend([0x61, 0x04, 0x00, 0x82, 0x04, 0x60, 2, 0x90, 0x06]);
    code.extend(on_each_path);
    // PUSH2 1024, MUL, ADD, DUP2, EQ, PUSH2 body, JUMPI, STOP, JUMPDEST, STOP
    code.extend([0x61, 0x04, 0x00, 0x02, 0x01, 0x81, 0x14, 0x61]);
    let body = code.len() as u16 + 2 + 2;
    code.extend(body.to_be_bytes());
    code.extend([0x57, 0x00, 0x5b, 0x00]);
    code
}

/// Paths share the memory until one of them writes to it. The copy that is made then is paid for:
/// 1 KB of memory for each of 12,000 paths took more than a gigabyte.
#[test]
fn a_path_pays_for_its_copy_of_the_memory() {
    // PUSH0, NOT, PUSH2 32 * word, MSTORE
    let fill = |word: u16| [&[0x5f, 0x19, 0x61], &(32 * word).to_be_bytes()[..], &[0x52]].concat();
    let memory: Vec<u8> = (0..32).flat_map(fill).collect();
    // PUSH0, PUSH0, MSTORE8
    let write = [0x5f, 0x5f, 0x53];
    let found = |before: &[u8], write: &[u8]| recovered(&a_path_per_selector(before, write)).len();
    assert_eq!(found(&[], &[]), 2_048);
    assert_eq!(found(&memory, &[]), 2_048, "shared");
    assert_eq!(found(&[], &write), 2_048, "little to copy");
    let paid = found(&memory, &write);
    assert!((1..512).contains(&paid), "{paid}");
}

/// Each proven selector is checked against everything that its path assumes about hashes of it.
#[test]
fn checking_a_long_path_is_paid_for() {
    // DUP1, and four times: PUSH12 2**95 - 1, SWAP1, PUSH4 0xfffffff1, MUL, MOD
    let mut hash = vec![0x80];
    for _ in 0..4 {
        hash.extend([0x6b, 0x7f]);
        hash.extend([0xff; 11]);
        hash.extend([0x90, 0x63, 0xff, 0xff, 0xff, 0xf1, 0x02, 0x06]);
    }
    let found = |tests: usize| {
        // DUP1, ISZERO, PUSH0, JUMPI: only the way on, where the hash is not zero, is valid.
        let tests = [0x80, 0x15, 0x5f, 0x57].repeat(tests);
        recovered(&a_path_per_selector(
            &[&hash[..], &tests, &[0x50]].concat(),
            &[],
        ))
        .len()
    };
    assert_eq!(found(40), 2_048);
    let paid = found(3_000);
    assert!((1..512).contains(&paid), "{paid}");
}
