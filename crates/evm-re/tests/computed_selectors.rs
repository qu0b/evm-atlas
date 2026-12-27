//! Functions whose selector is computed before it is compared. Whoever hides a function writes this, for example
//! `uint32(msg.sig) ^ KEY == X` in a fallback that reverts otherwise. A report without such a function would say
//! that the contract has none.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;

/// Runs `test`, which leaves a number on the stack, and stores the caller if it is not zero. Reverts otherwise.
/// Without `JUMPDEST`s in `test`, the target is at a fixed distance.
fn guarded(test: &str) -> Vec<u8> {
    let mut code = hex::decode(test.replace(' ', "")).expect("hex");
    let hit = u8::try_from(code.len() + 6).expect("short code");
    code.extend([0x60, hit, 0x57, 0x5f, 0x5f, 0xfd]);
    code.extend([0x5b, 0x33, 0x5f, 0x55, 0x00]);
    code
}

/// The functions, and whether other calls are accepted.
fn report(test: &str) -> (Vec<String>, bool) {
    let dispatch = analyze_bytecode(&guarded(test)).0.dispatch;
    let functions = dispatch.functions.iter();
    assert!(
        functions
            .clone()
            .all(|f| f.mutability != Mutability::View && f.mutability != Mutability::Pure),
        "{test}"
    );
    let selectors = functions.map(|f| f.selector.clone()).collect();
    (selectors, dispatch.has_fallback_or_receive)
}

const X: u32 = 0xaabb_ccdd;
const KEY: u32 = 0x5a5a_5a5a;
/// `msg.sig` as a number.
const SIG: &str = "5f3560e01c";

#[test]
fn a_function_is_found_whatever_is_computed_from_the_selector_first() {
    let (xor, sum) = (X ^ KEY, X.wrapping_add(KEY));
    let product = u64::from(X) * 3;
    let (below, above) = (X - 1, X + 1);
    for (name, test) in [
        ("xor", format!("63{KEY:08x} {SIG} 18 63{xor:08x} 14")),
        // What solc 0.8.28 makes of it, with `SUB` for the comparison.
        (
            "xor and a mask",
            format!("63{KEY:08x} {SIG} 18 63ffffffff 16 63{xor:08x} 03 15"),
        ),
        (
            "sum in 32 bits",
            format!("63{KEY:08x} {SIG} 01 63ffffffff 16 63{sum:08x} 14"),
        ),
        (
            "difference in 32 bits",
            format!(
                "63{KEY:08x} {SIG} 03 63ffffffff 16 63{:08x} 14",
                X.wrapping_sub(KEY)
            ),
        ),
        ("product", format!("6003 {SIG} 02 64{product:010x} 14")),
        (
            "product in 32 bits",
            format!(
                "62010001 63{KEY:08x} {SIG} 18 02 63ffffffff 16 63{:08x} 14",
                xor.wrapping_mul(0x1_0001)
            ),
        ),
        (
            "even product, shifted",
            format!("6006 {SIG} 02 6008 1b 65{:012x} 14", (product * 2) << 8),
        ),
        (
            "product and a sum",
            format!("6003 {SIG} 02 6007 01 64{:010x} 14", product + 7),
        ),
        (
            "two bounds",
            format!("63{below:08x} {SIG} 11 63{above:08x} {SIG} 10 16"),
        ),
    ] {
        assert_eq!(report(&test), (vec!["0xaabbccdd".into()], false), "{name}");
    }
}

#[test]
fn a_test_that_no_selector_passes_is_no_function() {
    let product = u64::from(X) * 3 + 1;
    for (name, test) in [
        (
            "no multiple of 3",
            format!("6003 {SIG} 02 64{product:010x} 14"),
        ),
        (
            "too large for 32 bits",
            format!("63{KEY:08x} {SIG} 18 640100000000 14"),
        ),
        (
            "bounds with nothing between them",
            format!("63{X:08x} {SIG} 11 63{X:08x} {SIG} 10 16"),
        ),
        (
            "an even number is no odd one",
            format!("60fe {SIG} 02 64{product:010x} 14"),
        ),
    ] {
        assert_eq!(report(&test), (Vec::new(), false), "{name}");
    }
}

/// `((selector ^ KEY) - 0x1234) * 0x9e3779b1` has more than 128 bits if the difference is negative, as it is for `KEY`.
#[test]
fn a_constant_on_the_way_to_the_test_is_no_function() {
    let factor = 0x9e37_79b1u128;
    let result = u128::from((X ^ KEY) - 0x1234) * factor;
    let test = format!("63{factor:08x} 611234 63{KEY:08x} {SIG} 18 03 02 67{result:016x} 14");
    assert_eq!(report(&test), (vec!["0xaabbccdd".into()], false));
}

/// Many selectors pass, so none of them is the function's.
#[test]
fn a_test_that_many_selectors_pass_counts_as_other_calls() {
    for (name, test) in [
        ("the upper half", format!("{SIG} 6010 1c 61aabb 14")),
        ("the lower half", format!("{SIG} 61ffff 16 61ccdd 14")),
        ("a remainder", format!("6103e8 {SIG} 06 6005 14")),
        ("a quotient", format!("6103e8 {SIG} 04 6005 14")),
        (
            "bits that are set anyway",
            format!("60ff {SIG} 17 63aabbccff 14"),
        ),
        ("low ones", format!("610100 {SIG} 10")),
        ("high ones", format!("63f0000000 {SIG} 11")),
        (
            "between two bounds",
            format!("63{X:08x} {SIG} 11 63{:08x} {SIG} 10 16", X + 1000),
        ),
        // The mask keeps the highest bit, but not the seven below it.
        (
            "a mask with a hole",
            format!(
                "6480ffffffff {SIG} 6008 1b 16 64{:010x} 14",
                0x0080_bbcc_dd00_u64
            ),
        ),
        // Only `X` passes both halves of these, but neither of them can be solved alone.
        (
            "two halves",
            format!("{SIG} 6010 1c 61aabb 14 {SIG} 61ffff 16 61ccdd 14 16"),
        ),
        (
            "a hash",
            format!("{SIG} 5f 52 6020 5f 20 7f{} 14", "a7".repeat(32)),
        ),
        (
            "ten steps",
            format!("{SIG} {} 63aabbccdd 14", "6001 17 6001 1c ".repeat(5)),
        ),
    ] {
        assert_eq!(report(&test), (Vec::new(), true), "{name}");
    }
}

/// Work that no function needs, in front of the test: memory to remember, and blocks to enter with it. A function
/// that is not found then is among the other calls that may be accepted.
#[test]
fn a_function_behind_more_than_can_be_followed_is_not_denied() {
    let memory = |i: u32| format!("7f{}61{:04x}52", "5a".repeat(32), 32 * i);
    let memory: String = (0..32).map(memory).collect();
    let mut hidden = 0;
    for blocks in [0, 10, 100, 500, 1_500, 3_500, 20_000] {
        let start = format!("{memory}{}", "5b".repeat(blocks));
        let mut code = hex::decode(&start).expect("hex");
        code.extend(hex::decode(format!("{SIG}63{X:08x}14")).expect("hex"));
        let hit = u16::try_from(code.len() + 7)
            .expect("short code")
            .to_be_bytes();
        code.extend([0x61, hit[0], hit[1], 0x57, 0x5f, 0x5f, 0xfd]);
        code.extend([0x5b, 0x33, 0x5f, 0x55, 0x00]);
        // The same behind `msg.sig`, which is no compiler's dispatcher.
        let aligned = format!("5f357f{:0<64}167f{X:08x}{:056}14", "f".repeat(8), 0);
        let mut in_source = hex::decode(&start).expect("hex");
        in_source.extend(hex::decode(aligned).expect("hex"));
        let hit = u16::try_from(in_source.len() + 7)
            .expect("short code")
            .to_be_bytes();
        in_source.extend([0x61, hit[0], hit[1], 0x57, 0x5f, 0x5f, 0xfd]);
        in_source.extend([0x5b, 0x33, 0x5f, 0x55, 0x00]);
        for code in [code, in_source] {
            let dispatch = analyze_bytecode(&code).0.dispatch;
            let is_named = dispatch
                .functions
                .iter()
                .any(|f| f.selector == "0xaabbccdd");
            assert!(is_named || dispatch.has_fallback_or_receive, "{blocks}");
            hidden += u32::from(!is_named);
        }
    }
    assert!(hidden >= 3, "{hidden}: the work is no longer too much");
}

/// The same work in front of a test of how large the selector is. The walk ends before it gets there, so it does not
/// know that a call with a small selector does not stand for one with a large selector.
#[test]
fn a_range_of_selectors_behind_more_than_can_be_followed_is_not_denied() {
    // Only the lowest and the highest selectors pass, or those in the middle.
    let ranges = [
        ("low", format!("6310000000 {SIG} 10")),
        ("high", format!("63f0000000 {SIG} 11")),
        (
            "one",
            format!("63{:08x} {SIG} 11 63{:08x} {SIG} 10 16", X - 1, X + 1),
        ),
        ("none", format!("63{X:08x} {SIG} 11 63{X:08x} {SIG} 10 16")),
    ];
    for blocks in [0, 100, 4_000, 5_000, 20_000] {
        for (name, test) in &ranges {
            let mut code = vec![0x5b; blocks];
            code.extend(hex::decode(test.replace(' ', "")).expect("hex"));
            let hit = u16::try_from(code.len() + 7).expect("short code");
            let [high, low] = hit.to_be_bytes();
            code.extend([0x61, high, low, 0x57, 0x5f, 0x5f, 0xfd]);
            code.extend([0x5b, 0x33, 0x5f, 0x55, 0x00]);
            let dispatch = analyze_bytecode(&code).0.dispatch;
            let is_reported = !dispatch.functions.is_empty() || dispatch.has_fallback_or_receive;
            // Two bounds that no selector passes: a contract that accepts nothing, if all of it was followed.
            assert!(is_reported || *name == "none", "{name}, {blocks}");
            assert!(
                !is_reported || *name != "none" || blocks > 4_000,
                "{name}, {blocks}"
            );
        }
    }
}
