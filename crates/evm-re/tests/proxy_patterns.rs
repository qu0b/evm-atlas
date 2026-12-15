//! Integration tests for proxy / clone / delegation pattern classification.

use evm_re::disasm::disassemble;
use evm_re::proxy::{ProxyInfo, ProxyKind, detect_proxy};

const EIP1967_IMPL_SLOT: &str = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
const ZEPPELINOS_IMPL_SLOT: &str =
    "7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZEPPELINOS_ADMIN_SLOT: &str =
    "10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

const MASK160: [u8; 20] = [0xff; 20];

fn analyze(raw: &[u8]) -> ProxyInfo {
    detect_proxy(raw, &disassemble(raw))
}

fn slot_word(slot_hex: &str) -> [u8; 32] {
    let bytes = hex::decode(slot_hex).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn push1(v: u8) -> Vec<u8> {
    vec![0x60, v]
}

fn push20(addr: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(21);
    out.push(0x73);
    out.extend_from_slice(addr);
    out
}

fn push32(word: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(0x7f);
    out.extend_from_slice(word);
    out
}

/// Append `PUSH1 0; POP` filler until `raw.len() >= min_len`.
fn pad_past(raw: &mut Vec<u8>, min_len: usize) {
    while raw.len() < min_len {
        raw.extend_from_slice(&[0x60, 0x00, 0x50]);
    }
}

/// DELEGATECALL target sequence: `Mask160(SLOAD(slot))` used as the implementation.
fn storage_backed_delegatecall(slot_hex: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend(push1(0x00)); // retSize
    raw.extend(push1(0x00)); // retOffset
    raw.push(0x36); // CALLDATASIZE -> argsSize
    raw.extend(push1(0x00)); // argsOffset
    raw.extend(push32(&slot_word(slot_hex)));
    raw.push(0x54); // SLOAD
    raw.extend(push20(&MASK160));
    raw.push(0x16); // AND
    raw.push(0x5a); // GAS
    raw.push(0xf4); // DELEGATECALL
    raw.push(0x00); // STOP
    raw
}

#[test]
fn eip1167_standard_minimal_proxy() {
    let raw = hex::decode(
        "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
    )
    .unwrap();
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(
        info.static_target.as_deref(),
        Some("0xbebebebebebebebebebebebebebebebebebebebe")
    );
    assert!(info.has_delegatecall);
    assert!(info.slots_to_probe.is_empty());
}

#[test]
fn eip1167_relaxed_leading_zero_minimal_proxy() {
    let raw = hex::decode(
        "363d3d373d3d3d363d6f11223344556677889900aabbccddeeff5af43d82803e903d91602b57fd5bf3",
    )
    .unwrap();
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(
        info.static_target.as_deref(),
        Some("0x0000000011223344556677889900aabbccddeeff")
    );
    assert!(info.has_delegatecall);
}

#[test]
fn eip7702_delegation_designator() {
    let target = [0x11u8; 20];
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&target);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip7702Delegation);
    assert_eq!(
        info.static_target.as_deref(),
        Some("0x1111111111111111111111111111111111111111")
    );
    assert!(!info.has_delegatecall);
    assert!(info.slots_to_probe.is_empty());
}

#[test]
fn eip7702_target_bytes_containing_delegatecall_byte_do_not_flip_flag() {
    let mut raw = vec![0xef, 0x01, 0x00];
    raw.extend_from_slice(&[0xf4; 20]);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip7702Delegation);
    assert!(!info.has_delegatecall);
}

#[test]
fn eip1967_implementation_and_admin_slots() {
    let mut raw = Vec::new();
    raw.extend(push32(&slot_word(EIP1967_ADMIN_SLOT)));
    raw.push(0x50);
    raw.extend(push32(&slot_word(EIP1967_IMPL_SLOT)));
    raw.push(0x50);
    raw.push(0xf4);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip1967TransparentOrUups);
    assert!(info.has_delegatecall);
    assert_eq!(
        info.slots_to_probe,
        vec![
            format!("0x{EIP1967_IMPL_SLOT}"),
            format!("0x{EIP1967_ADMIN_SLOT}"),
        ]
    );

    let impl_only = analyze(&storage_backed_delegatecall(EIP1967_IMPL_SLOT));
    assert_eq!(impl_only.kind, ProxyKind::Eip1967TransparentOrUups);
    assert_eq!(
        impl_only.slots_to_probe,
        vec![format!("0x{EIP1967_IMPL_SLOT}")]
    );
}

#[test]
fn eip1967_beacon_proxy() {
    let info = analyze(&storage_backed_delegatecall(EIP1967_BEACON_SLOT));
    assert_eq!(info.kind, ProxyKind::Eip1967BeaconProxy);
    assert!(info.has_delegatecall);
    assert_eq!(
        info.slots_to_probe,
        vec![format!("0x{EIP1967_BEACON_SLOT}")]
    );
}

#[test]
fn eip1822_uups_proxy() {
    let info = analyze(&storage_backed_delegatecall(EIP1822_PROXIABLE_SLOT));
    assert_eq!(info.kind, ProxyKind::Eip1822Uups);
    assert!(info.has_delegatecall);
    assert_eq!(
        info.slots_to_probe,
        vec![format!("0x{EIP1822_PROXIABLE_SLOT}")]
    );
}

#[test]
fn large_zeppelin_os_legacy_proxy_over_2048_bytes() {
    let mut raw = Vec::new();
    pad_past(&mut raw, 2049);
    raw.extend(storage_backed_delegatecall(ZEPPELINOS_IMPL_SLOT));
    assert!(raw.len() > 2048);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::ZeppelinOsLegacyProxy);
    assert!(info.has_delegatecall);
    assert_eq!(
        info.slots_to_probe,
        vec![format!("0x{ZEPPELINOS_IMPL_SLOT}")]
    );
}

#[test]
fn large_zeppelin_os_admin_slot_is_probed() {
    let mut raw = Vec::new();
    raw.extend(push32(&slot_word(ZEPPELINOS_ADMIN_SLOT)));
    raw.push(0x50);
    raw.extend(storage_backed_delegatecall(ZEPPELINOS_IMPL_SLOT));
    pad_past(&mut raw, 4096);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::ZeppelinOsLegacyProxy);
    assert_eq!(
        info.slots_to_probe,
        vec![
            format!("0x{ZEPPELINOS_IMPL_SLOT}"),
            format!("0x{ZEPPELINOS_ADMIN_SLOT}"),
        ]
    );
}

#[test]
fn large_custom_storage_backed_proxy_detected_symbolically() {
    let custom_slot = "42".repeat(32);
    let mut raw = Vec::new();
    pad_past(&mut raw, 3000);
    raw.extend(storage_backed_delegatecall(&custom_slot));
    assert!(raw.len() > 2048);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert!(info.has_delegatecall);
    assert!(info.slots_to_probe.is_empty());
}

#[test]
fn diamond_proxy_with_loupe_selector() {
    let mut raw = Vec::new();
    pad_past(&mut raw, 2100);
    raw.extend([0x63, 0x7a, 0x0e, 0xd6, 0x27]); // PUSH4 facets()
    raw.push(0x50);
    raw.extend(storage_backed_delegatecall(&"99".repeat(32)));
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    assert!(info.has_delegatecall);
    assert!(info.slots_to_probe.is_empty());
}

#[test]
fn diamond_proxy_with_selector_table_lookup_over_2048_bytes() {
    let mut raw = Vec::new();
    pad_past(&mut raw, 2049);
    raw.extend(push1(0x00)); // retSize
    raw.extend(push1(0x00)); // retOffset
    raw.push(0x36); // argsSize
    raw.extend(push1(0x00)); // argsOffset
    raw.extend(push1(0x00));
    raw.push(0x35); // CALLDATALOAD(0)
    raw.extend(push1(0xe0));
    raw.push(0x1c); // SHR -> selector
    raw.extend(push32(&[0x11; 32]));
    raw.push(0x18); // XOR with base -> selector-dependent slot
    raw.push(0x54); // SLOAD
    raw.extend(push20(&MASK160));
    raw.push(0x16); // AND
    raw.push(0x5a); // GAS
    raw.push(0xf4); // DELEGATECALL
    raw.push(0x00);
    let info = analyze(&raw);
    assert!(raw.len() > 2048);
    assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    assert!(info.has_delegatecall);
}

#[test]
fn diamond_proxy_with_solidity_mapping_selector_table() {
    // selector = CALLDATALOAD(0) >> 224; MSTORE(0, selector); MSTORE(0x20, base);
    // SLOAD(keccak256(0, 0x40)) & Mask160 -> DELEGATECALL.
    let mut raw = Vec::new();
    pad_past(&mut raw, 2049);
    raw.extend(push1(0x00)); // retSize
    raw.extend(push1(0x00)); // retOffset
    raw.push(0x36); // argsSize
    raw.extend(push1(0x00)); // argsOffset
    raw.extend(push1(0x00));
    raw.push(0x35); // CALLDATALOAD(0)
    raw.extend(push1(0xe0));
    raw.push(0x1c); // SHR -> selector
    raw.extend(push1(0x00));
    raw.push(0x52); // MSTORE(0, selector)
    raw.extend(push32(&[0x55; 32]));
    raw.extend(push1(0x20));
    raw.push(0x52); // MSTORE(0x20, mapping base)
    raw.extend(push1(0x40));
    raw.extend(push1(0x00));
    raw.push(0x20); // KECCAK256(0, 0x40)
    raw.push(0x54); // SLOAD
    raw.extend(push20(&MASK160));
    raw.push(0x16); // AND
    raw.push(0x5a); // GAS
    raw.push(0xf4); // DELEGATECALL
    raw.push(0x00);
    let info = analyze(&raw);
    assert!(raw.len() > 2048);
    assert_eq!(info.kind, ProxyKind::Eip2535Diamond);
    assert!(info.has_delegatecall);
}

#[test]
fn generic_delegatecall_forwarder_using_copy_window() {
    let mut raw = Vec::new();
    raw.push(0x36); // CALLDATASIZE
    raw.extend(push1(0x00));
    raw.extend(push1(0x00));
    raw.push(0x37); // CALLDATACOPY
    raw.extend(push1(0x00)); // retSize
    raw.extend(push1(0x00)); // retOffset
    raw.push(0x36); // argsSize
    raw.extend(push1(0x00)); // argsOffset
    raw.extend(push20(&[0x22; 20]));
    raw.push(0x5a); // GAS
    raw.push(0xf4); // DELEGATECALL
    raw.push(0x3d); // RETURNDATASIZE
    raw.extend(push1(0x00));
    raw.extend(push1(0x00));
    raw.push(0x3e); // RETURNDATACOPY
    raw.push(0x00);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
    assert!(info.has_delegatecall);
    assert!(info.static_target.is_none());
}

#[test]
fn large_forwarder_detected_without_length_heuristic() {
    let mut raw = Vec::new();
    pad_past(&mut raw, 2500);
    raw.push(0x36);
    raw.extend(push1(0x00));
    raw.extend(push1(0x00));
    raw.push(0x37); // CALLDATACOPY
    raw.extend(push20(&[0x33; 20]));
    raw.push(0x5a);
    raw.push(0xf4); // DELEGATECALL
    raw.push(0x3d);
    raw.extend(push1(0x00));
    raw.extend(push1(0x00));
    raw.push(0x3e); // RETURNDATACOPY
    raw.push(0x00);
    let info = analyze(&raw);
    assert!(raw.len() > 2048);
    assert_eq!(info.kind, ProxyKind::CustomDelegatecallProxy);
}

#[test]
fn all_known_slots_probed_in_canonical_order() {
    let mut raw = Vec::new();
    for slot in [
        ZEPPELINOS_ADMIN_SLOT,
        EIP1822_PROXIABLE_SLOT,
        EIP1967_BEACON_SLOT,
        ZEPPELINOS_IMPL_SLOT,
        EIP1967_ADMIN_SLOT,
        EIP1967_IMPL_SLOT,
    ] {
        raw.extend(push32(&slot_word(slot)));
        raw.push(0x50);
    }
    raw.push(0xf4);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::Eip1967TransparentOrUups);
    assert_eq!(
        info.slots_to_probe,
        vec![
            format!("0x{EIP1967_IMPL_SLOT}"),
            format!("0x{EIP1967_BEACON_SLOT}"),
            format!("0x{EIP1967_ADMIN_SLOT}"),
            format!("0x{EIP1822_PROXIABLE_SLOT}"),
            format!("0x{ZEPPELINOS_IMPL_SLOT}"),
            format!("0x{ZEPPELINOS_ADMIN_SLOT}"),
        ]
    );
}

#[test]
fn regular_contracts_have_no_false_positives() {
    // ERC-20-like body: selector extraction, storage reads/writes, external CALL, RETURN.
    let raw = hex::decode(concat!(
        "60003560e01c50",
        "60005450",
        "6000600055",
        "6020600060006000600060006000f150",
        "60206000f3"
    ))
    .unwrap();
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::None);
    assert!(!info.has_delegatecall);
    assert!(info.slots_to_probe.is_empty());
    assert!(info.static_target.is_none());

    // A known slot constant without DELEGATECALL is not a proxy.
    let mut constant_only = push32(&slot_word(EIP1967_IMPL_SLOT));
    constant_only.extend(push32(&slot_word(EIP1967_BEACON_SLOT)));
    constant_only.push(0x00);
    let info = analyze(&constant_only);
    assert_eq!(info.kind, ProxyKind::None);
    assert!(!info.has_delegatecall);
    assert_eq!(
        info.slots_to_probe,
        vec![
            format!("0x{EIP1967_IMPL_SLOT}"),
            format!("0x{EIP1967_BEACON_SLOT}"),
        ]
    );
}

#[test]
fn large_contract_with_plain_delegatecall_is_not_a_proxy() {
    let mut raw = Vec::new();
    pad_past(&mut raw, 3000);
    raw.extend(push20(&[0x44; 20]));
    raw.push(0x5a);
    raw.push(0xf4);
    raw.push(0x00);
    let info = analyze(&raw);
    assert_eq!(info.kind, ProxyKind::None);
    assert!(info.has_delegatecall);
}

#[test]
fn malformed_and_empty_bytecodes_never_panic() {
    assert_eq!(analyze(&[]).kind, ProxyKind::None);

    let cases: Vec<Vec<u8>> = vec![
        vec![0x60],
        vec![0x7f],
        vec![0x7f, 0x36, 0x08, 0x94],
        vec![0x63, 0x7a],
        vec![0xef, 0x01, 0x00],
        vec![0xef, 0x01, 0x00, 0x11],
        vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73],
        vec![0xf4],
        vec![0xff; 128],
        (0..256).map(|b| b as u8).collect(),
    ];
    for raw in cases {
        let _ = analyze(&raw);
    }
    for byte in 0u8..=255 {
        let _ = analyze(&[byte]);
    }
}

#[test]
fn proxy_kind_serde_names_are_backward_compatible() {
    for full in [
        ProxyKind::None,
        ProxyKind::Eip1167MinimalProxy,
        ProxyKind::Eip7702Delegation,
        ProxyKind::Eip1967TransparentOrUups,
        ProxyKind::Eip1967BeaconProxy,
        ProxyKind::Eip1822Uups,
        ProxyKind::ZeppelinOsLegacyProxy,
        ProxyKind::Eip2535Diamond,
        ProxyKind::CustomDelegatecallProxy,
    ] {
        let json = serde_json::to_string(&full).unwrap();
        let back: ProxyKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, full);
    }
    let kinds: Vec<String> = [
        ProxyKind::Eip1167MinimalProxy,
        ProxyKind::Eip7702Delegation,
        ProxyKind::Eip1967TransparentOrUups,
        ProxyKind::Eip1967BeaconProxy,
        ProxyKind::Eip1822Uups,
        ProxyKind::ZeppelinOsLegacyProxy,
        ProxyKind::Eip2535Diamond,
        ProxyKind::CustomDelegatecallProxy,
    ]
    .iter()
    .map(|k| serde_json::to_string(k).unwrap())
    .collect();
    assert_eq!(
        kinds,
        vec![
            "\"eip1167_minimal_proxy\"",
            "\"eip7702_delegation\"",
            "\"eip1967_transparent_or_uups\"",
            "\"eip1967_beacon_proxy\"",
            "\"eip1822_uups\"",
            "\"zeppelin_os_legacy_proxy\"",
            "\"eip2535_diamond\"",
            "\"custom_delegatecall_proxy\"",
        ]
    );
}
