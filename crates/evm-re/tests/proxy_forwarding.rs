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
fn zero_is_not_a_target() {
    let info = detect(&forwarder("5f"));
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert!(info.static_target.is_none());
}
