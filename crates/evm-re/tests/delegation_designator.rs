//! EIP-7702 delegation designators: `0xef0100 || address` is never executed, so the address must not
//! show up in the report as instructions, state changes, or compiler metadata.

use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode, split_executable};

const PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// Twelve bytes that parse as a complete solc 0.8.30 metadata tail.
const SOLC_TAIL: [u8; 12] = [
    0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1e, 0x00, 0x0a,
];

fn designator(address: [u8; 20]) -> Vec<u8> {
    [&PREFIX[..], &address].concat()
}

/// The report as JSON, without the fields that name the delegate.
fn report_without_delegate(code: &[u8]) -> serde_json::Value {
    let mut json = serde_json::to_value(analyze_bytecode(code).0).unwrap();
    json["codehash"].take();
    let delegate = json["proxy"]["static_target"].take();
    // A list of everything that can run on this account's storage, if the engine makes one.
    let targets = json["proxy"]["targets"].take();
    assert!(
        targets.is_null() || targets == serde_json::json!([delegate]),
        "{targets}"
    );
    json
}

fn assert_delegates(analysis: &ContractAnalysis, address: [u8; 20]) {
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip7702Delegation);
    assert_eq!(
        analysis.proxy.static_target,
        Some(format!("0x{}", hex::encode(address)))
    );
}

/// Every opcode, in an address of its own and behind a `JUMPDEST` that would make it look live.
#[test]
fn no_report_field_depends_on_the_opcodes_in_the_address() {
    let expected = report_without_delegate(&designator([0; 20]));
    for byte in 0..=u8::MAX {
        let mut behind_jumpdest = [byte; 20];
        behind_jumpdest[0] = 0x5b;
        for address in [[byte; 20], behind_jumpdest] {
            let code = designator(address);
            assert_delegates(&analyze_bytecode(&code).0, address);
            assert_eq!(report_without_delegate(&code), expected, "{address:02x?}");
        }
    }
}

#[test]
fn a_designator_has_no_code() {
    let (analysis, insns, cfg) = analyze_bytecode(&designator([0xff; 20]));
    assert_eq!((analysis.raw_len, analysis.exec_len), (23, 0));
    assert!(insns.is_empty());
    assert!(cfg.blocks.is_empty());
    assert_eq!(analysis.symbolic.selfdestruct_count, 0);
}

/// Anyone can delegate to any 20 bytes, so an address can be chosen to look like metadata.
#[test]
fn an_address_is_not_compiler_metadata() {
    let mut address = [0x11; 20];
    address[8..].copy_from_slice(&SOLC_TAIL);
    let analysis = analyze_bytecode(&designator(address)).0;
    assert_delegates(&analysis, address);
    assert!(analysis.metadata.is_none());

    // The same tail behind real code is metadata.
    let contract = [&[0x5f, 0x5f, 0xfd][..], &SOLC_TAIL].concat();
    let analysis = analyze_bytecode(&contract).0;
    assert_eq!(analysis.exec_len, 3);
    let version = analysis.metadata.unwrap().compiler_version;
    assert_eq!(version.as_deref(), Some("0.8.30"));
}

/// Only the exact form is a designator. Everything close to it is still decoded as code.
#[test]
fn near_misses_are_decoded_as_code() {
    let good = designator([0xff; 20]);
    let mut cases = vec![good[..22].to_vec(), [&good[..], &[0xff]].concat()];
    for (index, value) in [(0, 0xee), (0, 0x60), (1, 0x00), (1, 0x02), (2, 0x01)] {
        let mut code = good.clone();
        code[index] = value;
        cases.push(code);
    }
    for code in cases {
        let (analysis, insns, _) = analyze_bytecode(&code);
        assert_ne!(analysis.proxy.kind, ProxyKind::Eip7702Delegation);
        assert_eq!(analysis.exec_len, code.len());
        assert!(!insns.is_empty());
    }
}

#[test]
fn every_truncation_is_total() {
    let code = designator([0x7f; 20]);
    for len in 0..=code.len() {
        let (exec, metadata) = split_executable(&code[..len]);
        assert_eq!(exec.len(), if len == code.len() { 0 } else { len });
        assert!(metadata.is_none());
        analyze_bytecode(&code[..len]);
    }
}
