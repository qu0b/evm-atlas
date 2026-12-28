//! Forwarding proxies versus code that merely looks like one, compiled by real compilers.
//!
//! `fixtures/proxy_forwarding/matrix.txt` holds the deployed runtimes. Each row's expectation was
//! checked by executing the runtime with an unused selector: a proxy row delegated the unchanged
//! calldata to the address stored at (or embedded as) the expected target, the others did not.

use evm_re::analyze_bytecode;
use evm_re::disasm::disassemble;
use evm_re::proxy::{ProxyInfo, ProxyKind, detect_proxy};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/proxy_forwarding/matrix.txt");

struct Row {
    label: String,
    kind: String,
    static_target: Option<String>,
    first_slot: Option<String>,
    runtime: Vec<u8>,
}

fn rows() -> Vec<Row> {
    let optional = |field: &str| (field != "-").then(|| field.to_string());
    MATRIX
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('|').collect();
            let [name, compiler, kind, static_target, slot, runtime] = fields[..] else {
                panic!("malformed row: {line:.80}");
            };
            Row {
                label: format!("{name} ({compiler})"),
                kind: kind.to_string(),
                static_target: optional(static_target),
                first_slot: optional(slot),
                runtime: hex::decode(runtime).expect("hex runtime"),
            }
        })
        .collect()
}

fn detect(code: &[u8]) -> ProxyInfo {
    detect_proxy(code, &disassemble(code))
}

fn ops(hex: &str) -> Vec<u8> {
    hex::decode(hex.replace(' ', "")).expect("hex")
}

fn kind_name(kind: &ProxyKind) -> String {
    let json = serde_json::to_value(kind).expect("serializable kind");
    json.as_str().expect("string kind").to_string()
}

#[test]
fn compiled_matrix_matches_execution() {
    let mut per_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for row in rows() {
        let info = analyze_bytecode(&row.runtime).0.proxy;
        let actual = (
            kind_name(&info.kind),
            info.static_target,
            info.slots_to_probe.first().cloned(),
        );
        *per_kind.entry(row.kind.clone()).or_default() += 1;
        let expected = (row.kind, row.static_target, row.first_slot);
        if actual != expected {
            failures.push(format!("{}: {actual:?}, expected {expected:?}", row.label));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(per_kind["none"] >= 30, "{per_kind:?}");
    assert!(per_kind.len() >= 5, "{per_kind:?}");
}

#[test]
fn truncated_and_corrupted_runtimes_never_panic() {
    for row in rows().iter().step_by(5) {
        for len in (0..row.runtime.len()).step_by(29) {
            detect(&row.runtime[..len]);
        }
        for at in (0..row.runtime.len()).step_by(41) {
            let mut code = row.runtime.clone();
            code[at] ^= 0xff;
            detect(&code);
        }
    }
}

/// `target` leaves an address on the stack; the caller's calldata is then forwarded to it.
fn forwarder(target: &str) -> Vec<u8> {
    ops(&format!("{target} 365f5f37 5f5f365f 84 5a f4 00"))
}

#[test]
fn address_must_be_the_low_160_bits_of_the_slot() {
    let slot = format!("0x{:064x}", 7);
    let mask = "73ffffffffffffffffffffffffffffffffffffffff16";
    // Plain, masked, and shifted up and back down by 96 bits.
    for target in [
        "600754".to_string(),
        format!("600754{mask}"),
        "600754 60601b 60601c".to_string(),
    ] {
        let info = detect(&forwarder(&target));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy, "{target}");
        assert_eq!(info.slots_to_probe, [slot.as_str()], "{target}");
    }
    // Probing the slot would return a wrong address for a packed or truncated one.
    for target in [
        format!("600754 60081c {mask}"),
        "600754 60601c".to_string(),
        "600754 61ffff16".to_string(),
        "600754 6001 01".to_string(),
        // Shifts that cancel out but push address bits off the end, or have them masked away.
        "600754 60c81b 60c81c".to_string(),
        "600754 60601c 60601b".to_string(),
        format!("600754 60601b {mask} 60601c"),
    ] {
        let info = detect(&forwarder(&target));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy, "{target}");
        assert!(info.slots_to_probe.is_empty(), "{target}");
        assert!(info.static_target.is_none(), "{target}");
    }
}

#[test]
fn delegatecall_without_the_callers_calldata_is_not_forwarding() {
    let target = "73 1111111111111111111111111111111111111111";
    let cases = [
        ("memory was never filled", "5f5f365f 84 5a f4 00"),
        ("empty input", "365f5f37 5f5f5f5f 84 5a f4 00"),
        ("fixed input size", "365f5f37 5f5f60245f 84 5a f4 00"),
        ("selector stripped", "6004360360045f37 5f5f365f 84 5a f4 00"),
        (
            "selector overwritten",
            "365f5f37 63aabbccdd5f52 5f5f365f 84 5a f4 00",
        ),
        (
            "last byte of the first word overwritten",
            "365f5f37 5f601f53 5f5f365f 84 5a f4 00",
        ),
        ("other region", "365f5f37 5f5f366080 84 5a f4 00"),
        ("CALL", "365f5f37 5f5f365f 5f 85 5a f1 00"),
        ("STATICCALL", "365f5f37 5f5f365f 84 5a fa 00"),
        ("unreachable", "00 5b 365f5f37 5f5f365f 84 5a f4 00"),
        (
            "invalid opcode on the way",
            "0c 365f5f37 5f5f365f 84 5a f4 00",
        ),
        ("stack underflow", "365f5f37 50 365f 84 5a f4 00"),
    ];
    for (why, rest) in cases {
        let info = detect(&ops(&format!("{target} {rest}")));
        assert_eq!(info.kind, ProxyKind::None, "{why}");
        assert!(info.static_target.is_none(), "{why}");
        assert_eq!(info.has_delegatecall, rest.contains("f4"), "{why}");
    }
    // The same bytes with a complete, reachable forward are a proxy.
    assert_eq!(
        detect(&forwarder(target)).static_target.as_deref(),
        Some("0x1111111111111111111111111111111111111111")
    );
}

/// `calldatasize() - sload(1)` bytes can be fewer than the caller sent, and `calldatasize() + sload(1)` cannot.
#[test]
fn an_input_that_can_be_shorter_than_the_calldata_is_not_forwarding() {
    let kind = |operator: &str| {
        // calldatacopy(0, 0, calldatasize()); delegatecall(gas(), sload(7), 0, size, 0, 0)
        let size = format!("6001 54 36 {operator}");
        let info = detect(&ops(&format!("365f5f37 5f5f {size} 5f 6007 54 5a f4 00")));
        assert_eq!(info.targets, [format!("slot 0x{:0>64}", "7")]);
        info.kind
    };
    assert_eq!(kind("01"), ProxyKind::CustomDelegatecallProxy);
    assert_eq!(kind("03"), ProxyKind::None);
}

#[test]
fn one_of_several_targets_is_not_reported_as_the_target() {
    let mut code = ops(concat!(
        "36 601c 57",                                          // if calldatasize goto 0x1c
        "73 2222222222222222222222222222222222222222 6032 56", // goto 0x32
        "5b 73 1111111111111111111111111111111111111111",      // 0x1c
        "5b",                                                  // 0x32
    ));
    assert_eq!((code[0x1c], code[0x32], code.len()), (0x5b, 0x5b, 0x33));
    code.extend(forwarder(""));
    let info = detect(&code);
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert!(info.static_target.is_none());
    assert_eq!(
        info.targets,
        ["11", "22"].map(|byte| format!("0x{}", byte.repeat(20)))
    );
}

const SECOND_WAYS: &str = include_str!("fixtures/proxy_forwarding/second_ways.txt");

/// A proxy like any other, except that some calls run the code of another contract on its storage: those of one
/// caller, of a range of selectors, or with a flag in storage.
#[test]
fn a_second_way_to_another_contract_is_reported() {
    let slot = |hex: &str| format!("slot 0x{hex:0>64}");
    let hidden = format!("0x{}", "deadbeef".repeat(5));
    let standard = slot("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");
    let unknown = "unknown".to_owned();
    let mut runtimes = 0;
    for line in SECOND_WAYS.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split('|');
        let (name, _body) = (fields.next().unwrap(), fields.next().unwrap());
        let is_endless = name == "behind a long loop";
        let expected = match name {
            "behind a long loop" => vec![standard.clone()],
            "by arithmetic" => vec![unknown.clone()],
            "from the call" => vec![standard.clone(), unknown.clone()],
            "other slot" => vec![slot("2"), standard.clone()],
            "default instead of an answer" | "default instead of a copied answer" => {
                vec![hidden.clone(), format!("answer of {standard}")]
            }
            _ => vec![hidden.clone(), standard.clone()],
        };
        for runtime in fields {
            let info = detect(&hex::decode(runtime).expect("hex runtime"));
            if !name.starts_with("default") {
                assert_eq!(info.kind, ProxyKind::Eip1967TransparentOrUups, "{name}");
            }
            assert_eq!(info.targets, expected, "{name}");
            assert_eq!(info.targets_incomplete, is_endless, "{name}");
            runtimes += 1;
        }
    }
    assert_eq!(runtimes, 58);
}

/// `impl = sload(7); if (!skip) impl = 0x2222..;`, then a forward to `impl`.
fn targets_unless(skip: &str) -> Vec<String> {
    let skip = ops(skip);
    let end = u8::try_from(3 + skip.len() + 3 + 1 + 21).expect("short test");
    let mut code = ops("6007 54");
    code.extend(skip);
    code.extend([0x60, end, 0x57, 0x50, 0x73]);
    code.extend([0x22; 20]);
    assert_eq!(code.len(), usize::from(end));
    code.push(0x5b);
    code.extend(forwarder(""));
    let info = detect(&code);
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert!(!info.targets_incomplete);
    info.targets
}

/// A test that names one selector leads to a function, which the report lists on its own. Every other test of the
/// selector divides the calls that no function takes.
#[test]
fn only_tests_that_name_a_selector_decide_where_unmatched_calls_go() {
    let (one, other) = (
        format!("slot 0x{:064x}", 7),
        format!("0x{}", "22".repeat(20)),
    );
    let selector = "5f3560e01c";
    let old = format!("7c01{} 5f35 04 63ffffffff 16", "00".repeat(28));
    let zeros = "00".repeat(28);
    for skip in [
        format!("{selector} 63aabbccdd 14 15"),
        format!("{selector} 63aabbccdd 18"),
        format!("{selector} 63aabbccdd 03"),
        format!("63aabbccdd {selector} 03"),
        // DIV instead of SHR, and a mask, as in solc 0.4.
        format!("{old} 63aabbccdd 14 15"),
        // The first word with everything but the selector masked away.
        format!("5f35 7fffffffff{zeros} 16 7faabbccdd{zeros} 18"),
        format!("63ffffffff {selector} 16 63aabbccdd 18"),
        // Two functions with one target.
        format!("{selector} 80 63aabbccdd 14 90 6311223344 14 17 15"),
        // The selector 0, and results that are turned into a flag first.
        selector.to_owned(),
        format!("{selector} 15 15"),
        format!("{selector} 63aabbccdd 18 15 15"),
        format!("{selector} 63aabbccdd 03 15 15"),
        format!("{selector} 63aabbccdd 14 6001 01 6002 18"),
        // Vyper's jump tables: codecopy(0, 0 + (selector & 0), 32) at an offset that depends on the selector.
        format!("6020 {selector} 5f 16 5f 01 5f 39 5f51 {selector} 18"),
        format!("6020 {selector} 5f 16 5f 01 5f 39 5f51 {selector} 14 15"),
    ] {
        assert_eq!(targets_unless(&skip), [one.as_str()], "{skip}");
    }
    for skip in [
        // Larger, smaller, and signed.
        format!("{selector} 63f0000000 11"),
        format!("{selector} 6310000000 10"),
        "5f35 5f 12".to_owned(),
        // One byte, one bit, a remainder, and a range by subtraction.
        format!("{selector} 60ff 16 6012 18"),
        "5f35 5f 1a 6012 18".to_owned(),
        format!("{selector} 6004 16"),
        format!("6007 {selector} 06"),
        format!("610100 6312340000 {selector} 03 10 15"),
        // Twice the first word is zero for the selectors 0 and 0x80000000.
        "5f35 80 01".to_owned(),
        // The table entry itself differs between the parts of a table.
        format!("6020 {selector} 5f 16 5f 01 5f 39 5f51"),
        format!("6020 {selector} 5f 16 60ff 01 5f 39 5f51 60ff 14 15"),
        // A mask that lacks one bit of the selector, and a shift that loses one.
        format!("{selector} 63fffffffe 16 63aabbccdc 18"),
        "5f35 60e11c 6355555555 18".to_owned(),
        // Named, but only for one half of the selectors.
        format!("{selector} 80 63aabbccdd 14 90 6380000000 10 17"),
        // Computed first. That names one selector too, but nobody lists it as a function.
        format!("{selector} 635a5a5a5a 18 63aabbccdd 18"),
        // Not a test of the selector at all.
        "610bad 33 18".to_owned(),
    ] {
        assert_eq!(targets_unless(&skip), [other.as_str(), &one], "{skip}");
    }
}

/// Whoever runs code with `DELEGATECALL` or `CALLCODE` can change everything in the contract, whatever it is sent.
#[test]
fn code_that_runs_with_other_calldata_is_a_target_but_no_proxy() {
    let target = format!("0x{}", "11".repeat(20));
    let push = format!("73{}", "11".repeat(20));
    for (name, rest) in [
        ("no input", "5f5f5f5f 84 5a f4 00"),
        ("fixed input", "365f5f37 5f5f60245f 84 5a f4 00"),
        ("CALLCODE", "365f5f37 5f5f365f 5f 85 5a f2 00"),
    ] {
        let info = detect(&ops(&format!("{push} {rest}")));
        assert_eq!(info.kind, ProxyKind::None, "{name}");
        assert_eq!(info.targets, [target.as_str()], "{name}");
        assert_eq!(info.has_delegatecall, name != "CALLCODE");
    }
    for (name, code) in [
        ("CALL", format!("{push} 365f5f37 5f5f365f 5f 85 5a f1 00")),
        (
            "STATICCALL",
            format!("{push} 365f5f37 5f5f365f 84 5a fa 00"),
        ),
        ("itself", "30 5f5f5f5f 84 5a f4 00".to_owned()),
        ("unreachable", format!("00 5b {push} 5f5f5f5f 84 5a f4 00")),
    ] {
        assert!(detect(&ops(&code)).targets.is_empty(), "{name}");
    }
}

/// `targets_incomplete` says that the list may lack a target.
#[test]
fn ways_that_cannot_be_followed_are_admitted() {
    // jump(5 * (caller == 0xbad) + 0x20): nothing is known about what is there.
    let computed = "33 610bad 14 6005 02 6020 01 56";
    let info = detect(&ops(&format!("{computed} f4")));
    assert_eq!(
        (info.kind, info.targets_incomplete),
        (ProxyKind::None, true)
    );
    // jump(good + (last byte of the selector == 0x12) * (bad - good)): it is known where the walked selector leads, not
    // where all others do.
    let by_selector = "5f35 60e0 1c 60ff 16 6012 14 6007 02 6012 01 56";
    let ways = "5b 6001 601f 56 00 5b 6002 601f 56 5b";
    let info = detect(&ops(&format!("{by_selector} {ways} f4")));
    assert!(info.targets_incomplete);
    // A jump to a number that is no `JUMPDEST` always fails, as `throw` does in old Solidity code.
    let info = detect(&ops("6020 56 f4"));
    assert!(!info.targets_incomplete);
    // There is nothing to miss without an instruction that runs foreign code.
    let info = detect(&ops(computed));
    assert!(!info.targets_incomplete);
}

/// The target lies in memory at 0x40 while something else is written to a place that is not known.
#[test]
fn a_write_to_an_unknown_place_can_replace_the_target() {
    let slot_7 = format!("slot 0x{:0>64}", "7");
    let report = |code: &str| {
        let mut code = ops(code);
        code.extend(forwarder("6040 51"));
        detect(&code)
    };
    let target = "6007 54 6040 52";
    let plain = report(target);
    let targets = |code: &str| {
        let info = report(code);
        // What may be there instead is one more target, and nothing else in the report depends on it.
        assert_eq!(info.kind, plain.kind);
        assert_eq!(info.static_target, plain.static_target);
        assert_eq!(info.slots_to_probe, plain.slots_to_probe);
        info.targets
    };
    let both = vec![slot_7.clone(), "unknown".to_owned()];
    assert_eq!(targets(&format!("{target} 33 600435 52")), both);
    assert_eq!(targets(&format!("{target} 6020 6024 600435 37")), both);
    // Behind the end of memory is nothing yet, and there Vyper copies the calldata to.
    assert_eq!(targets(&format!("{target} 33 59 52")), [slot_7.as_str()]);
    // But the end can have moved since `MSIZE` was read: mstore(0x20, 1), msize(), the target, a write to the old end.
    assert_eq!(targets(&format!("6001 6020 52 59 {target} 33 90 52")), both);

    // An address that is one of two would not be the target any more.
    let address = "11".repeat(20);
    let constant = format!("73{address} 6040 52");
    let info = report(&format!("{constant} 33 600435 52"));
    let expected = format!("0x{address}");
    assert_eq!(info.targets, [expected.as_str(), "unknown"]);
    assert_eq!(info.static_target.as_deref(), Some(expected.as_str()));
    assert_eq!(info.kind, report(&constant).kind);
}

/// solc writes to memory first, so there is always a way on which a copy was empty, and it leads past the forward as well.
/// This code writes nothing, and only the way behind the forward leads to the second call.
#[test]
fn a_second_call_is_reported_if_only_the_forward_leads_to_it() {
    let (first, hidden) = ("6007 54", "deadbeef".repeat(5));
    let forward = "365f5f37 5f5f365f 84 5a f4";
    let info = detect(&ops(&format!(
        "{first} {forward} 5f5f365f 73{hidden} 5a f4 00"
    )));
    let slot_7 = format!("slot 0x{:0>64}", "7");
    assert_eq!(info.targets, [format!("0x{hidden}"), slot_7]);
    assert!(!info.targets_incomplete);
    let plain = detect(&ops(&format!("{first} {forward} 00")));
    assert_eq!(info.kind, plain.kind);
    assert_eq!(info.static_target, plain.static_target);
    assert_eq!(info.slots_to_probe, plain.slots_to_probe);
}

/// If nobody can tell where the target comes from, a standard slot that is read on the way names the proxy. One that is
/// read behind the forward does not.
#[test]
fn a_slot_that_is_read_behind_the_forward_does_not_name_the_proxy() {
    // sload(slot - 1 + 1), so the slot itself is nowhere in the code
    let read = "7f 360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbb 6001 01 54 50";
    let report = |before: &str, behind: &str| {
        // delegatecall(gas(), caller(), 0, calldatasize(), 0, 0)
        detect(&ops(&format!(
            "{before} 33 365f5f37 5f5f365f 84 5a f4 {behind} 00"
        )))
    };
    assert_eq!(report(read, "").kind, ProxyKind::Eip1967TransparentOrUups);
    let (plain, behind) = (report("", ""), report("", read));
    assert_eq!(plain.kind, ProxyKind::CustomDelegatecallProxy);
    assert_eq!(behind.kind, plain.kind);
    assert_eq!(behind.slots_to_probe, plain.slots_to_probe);
}

/// The calldata is passed on once, and each further call counts as another way.
#[test]
fn a_list_of_targets_is_complete_up_to_a_limit_and_says_so_behind_it() {
    let calls = |count: usize| {
        // delegatecall(gas(), 0x100000 + i, 0, calldatasize(), 0, 0)
        let one = |i: usize| format!("5f5f365f 62{:06x} 5af450", 0x10_0000 + i);
        let all: String = (0..count).map(one).collect();
        detect(&ops(&format!("365f5f37 {all} 00")))
    };
    for (count, listed, incomplete) in [(64, 64, false), (65, 65, false), (66, 65, true)] {
        let found = calls(count);
        assert_eq!(found.targets.len(), listed, "{count}");
        assert_eq!(found.targets_incomplete, incomplete, "{count}");
    }
}

/// 23 bytes are enough to ask another contract on every turn.
#[test]
fn a_loop_over_targets_does_not_fill_the_report() {
    // for (x = 0;; x++) delegatecall(gas(), sload(x), 0, calldatasize(), 0, 0)
    let code = ops("365f5f37 5f 5b600101 805f5f365f85545af45050 600556");
    let found = detect(&code);
    assert!(found.targets_incomplete);
    let size = serde_json::to_string(&found).unwrap().len();
    assert!(size < 10_000, "{size} bytes for {} of code", code.len());
}

/// Most proxies have one target, which is the slot or address that the report names anyway.
#[test]
fn ordinary_proxies_have_one_known_target() {
    let (mut proxies, mut others) = (0, 0);
    for row in rows() {
        let info = detect(&row.runtime);
        if row.kind == "none" {
            // Only this one runs foreign code in its fallback, with a call of its own making.
            assert_eq!(
                !info.targets.is_empty(),
                row.label.starts_with("ReencodingFallback")
            );
            others += 1;
            continue;
        }
        proxies += 1;
        let slot = |hex: &str| format!("slot 0x{hex:0>64}");
        let expected = match row.label.split(' ').next().expect("a contract") {
            "BeaconProxy" => {
                let beacon = "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
                format!("answer of {}", slot(beacon))
            }
            "ImmutableBeaconProxy" => {
                format!(
                    "answer of 0x{}",
                    ["55", "66", "77", "88"].map(|b| b.repeat(5)).concat()
                )
            }
            "RegistryProxy" => format!("answer of {}", slot("0")),
            "SelectorTableProxy" => "chosen by the selector".to_owned(),
            "PackedProxy" => "unknown".to_owned(),
            _ => (row.static_target)
                .or_else(|| row.first_slot.map(|slot| format!("slot {slot}")))
                .expect("the address or slot that the row names"),
        };
        assert_eq!(info.targets, [expected], "{}", row.label);
        // Only these two builds copy the calldata in a loop, which has no end for the walk.
        let copies = row.label.starts_with("AppendingProxy") && !row.label.contains("0.8.28");
        assert!(!info.targets_incomplete || copies, "{}", row.label);
    }
    assert!(proxies > 90 && others > 50, "{proxies} {others}");
}

#[test]
fn unbounded_loops_and_forks_stay_within_budget() {
    // Each fork doubles the paths, and every path grows its stack and memory.
    let fork = "5b 5a5a52 5a 5a 5f 57";
    let mut code = ops(&fork.repeat(2_500));
    code.push(0xf4);
    assert_eq!(detect(&code).kind, ProxyKind::None);
    let code = ops("5b 5a 5a5a52 5a 5f 57 f4");
    assert_eq!(detect(&code).kind, ProxyKind::None);
}

/// The target of code that is a proxy by its bytes alone, and a proxy whose address is zero on one way.
#[test]
fn a_static_target_is_the_only_target() {
    let implementation = "11".repeat(20);
    let expected = Some(format!("0x{implementation}"));
    let unset = format!("73{implementation} 36 601c 57 50 5f 5b");
    assert_eq!(ops(&unset)[0x1c - 2..], [0x5f, 0x5b]);
    let unset = unset.replace("601c", "601b");
    for code in [
        format!("ef0100{implementation}"),
        format!("363d3d373d3d3d363d73{implementation}5af43d82803e903d91602b57fd5bf3"),
        format!("{unset} 365f5f37 5f5f365f 84 5a f4 00"),
    ] {
        let info = detect(&ops(&code));
        assert_eq!(info.static_target, expected, "{code}");
        assert_eq!(info.targets, Vec::from_iter(expected.clone()), "{code}");
    }
}

/// Every value here depends on all before it, so a walk back through the operands would never end or overflow the
/// native stack.
#[test]
fn long_chains_of_values_are_cheap() {
    // mstore(0, call(mload(0))): each contract is named by the one before.
    let answers = "6020 5f 5f 5f 5f 5f51 5a f1 50".repeat(2_200);
    // The selector is ANDed and compared with itself again and again, and then decides a branch.
    let tests = format!("5f35 {} 5f 57", "80 16 80 14".repeat(5_000));
    // An address behind 8,000 masks, passed to one `DELEGATECALL` after another.
    let mask = format!("73{}", "ff".repeat(20));
    let masked = format!("5f54 {mask} {}", "90 81 16".repeat(100));
    let looped = format!(
        "{masked} 5b {} 5f5f5f5f 85 5a f4 50 6101{:02x} 56",
        "90 81 16".repeat(20),
        0x42
    );
    for code in [&answers, &tests, &masked, &looped] {
        let mut code = ops(code);
        code.extend(forwarder("5f51"));
        detect(&code);
    }
}

/// `PC` at address 0 is a one-byte zero in some hand-written clones. Elsewhere it is not zero.
#[test]
fn pc_is_a_known_constant() {
    let implementation = "11".repeat(20);
    // calldatacopy(pc, pc, calldatasize); delegatecall(gas, impl, pc, calldatasize, pc, pc)
    let clone = format!("58 36 81 80 37 80 80 36 82 73{implementation} 5a f4 00");
    let info = detect(&ops(&clone));
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert_eq!(info.static_target, Some(format!("0x{implementation}")));

    // One byte further, the copy skips the first calldata byte, so the callee sees another call.
    let shifted = detect(&ops(&format!("5b {clone}")));
    assert_eq!(shifted.kind, ProxyKind::None);
}

/// A target that cannot be traced is named after the standard slot that was read on the way to it,
/// not after one that the code only mentions.
#[test]
fn untraced_target_is_named_after_the_slot_that_was_read() {
    let slot = "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
    let read = detect(&forwarder(&format!("{slot} 54 6008 1c")));
    assert_eq!(read.kind, ProxyKind::Eip1967TransparentOrUups);
    let mentioned = detect(&forwarder(&format!("{slot} 50 6007 54 6008 1c")));
    assert_eq!(mentioned.kind, ProxyKind::CustomDelegatecallProxy);
}

#[test]
fn zero_and_precompiles_are_not_targets() {
    // PUSH0, the identity precompile, and P256VERIFY.
    for target in ["5f", "6004", "610100"] {
        let info = detect(&forwarder(target));
        assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy, "{target}");
        assert!(info.static_target.is_none(), "{target}");
        assert!(info.targets.is_empty(), "{target}");
    }
}
