//! Contracts that store data: execution starts at PC 0, so if the first instruction halts, nothing
//! behind it can run. No finding in the report may come from those bytes.

use evm_re::disasm::disassemble;
use evm_re::opcode::OPCODE_TABLE;
use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode};

const HALTING: [u8; 5] = [0x00, 0xf3, 0xfd, 0xfe, 0xff];

/// The metadata tail of a contract compiled by solc 0.8.30.
const SOLC_TAIL: [u8; 12] = [
    0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1e, 0x00, 0x0a,
];

/// Runtime code that has something for every part of the report: a dispatcher with one function, a
/// storage write, an event, a delegatecall to the EIP-1967 implementation, a creation, a
/// selfdestruct, and a computed jump.
fn busy_contract() -> Vec<u8> {
    let hex = concat!(
        "5f3560e01c63a9059cbb14601157", // dispatcher
        "5f5ffd",                       // revert
        "5b600435600155",               // sstore(1, arg)
        "7fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", // topic0
        "5f5fa1",                       // log1
        "5f5f5f5f",                     // delegatecall
        "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc54", // to the slot
        "5af450",
        "5f5f5ff050",   // create
        "602435565b",   // jump(calldataload(36))
        "5f5f5f5ffa50", // unbalanced on purpose: still decodes as a call
        "33ff",         // selfdestruct(caller)
    );
    hex::decode(hex).unwrap()
}

/// The number of findings in a report. A fallback is not counted: a leading `STOP` accepts every call.
fn findings(analysis: &ContractAnalysis) -> usize {
    let symbolic = &analysis.symbolic;
    analysis.dispatch.functions.len()
        + analysis.dispatch.events.len()
        + symbolic.storage_slots.len()
        + symbolic.calldata_offsets.len()
        + symbolic.revert_selectors.len()
        + symbolic.external_call_count
        + symbolic.create_count
        + symbolic.selfdestruct_count
        + usize::from(analysis.proxy.has_delegatecall)
        + usize::from(analysis.proxy.kind != ProxyKind::None)
}

/// The report as JSON, without the fields that describe the bytes themselves.
fn findings_json(code: &[u8]) -> serde_json::Value {
    let json = serde_json::to_value(analyze_bytecode(code).0).unwrap();
    serde_json::json!([json["proxy"], json["dispatch"], json["symbolic"]])
}

/// `00 || data`, as written by SSTORE2, and `fe 71 00 || initcode`, an ERC-5202 blueprint.
#[test]
fn stored_code_has_no_findings() {
    let stored = busy_contract();
    assert!(findings(&analyze_bytecode(&stored).0) >= 9);
    for prefix in [&[0x00][..], &[0xfe, 0x71, 0x00]] {
        let analysis = analyze_bytecode(&[prefix, &stored].concat()).0;
        assert_eq!(findings(&analysis), 0, "{analysis:?}");
    }
}

/// The listing is a linear sweep, so that `disasm` can show what a contract stores.
#[test]
fn stored_code_is_still_listed() {
    let code = [&[0x00][..], &busy_contract()].concat();
    let (analysis, insns, cfg) = analyze_bytecode(&code);
    assert_eq!(insns, disassemble(&code));
    assert_eq!(analysis.exec_len, code.len());
    assert_eq!(analysis.instruction_count, insns.len());
    assert_eq!(analysis.block_count, cfg.blocks.len());
    assert!(cfg.blocks.len() > 1);
}

#[test]
fn no_finding_depends_on_the_data() {
    for halt in HALTING {
        let expected = findings_json(&[halt]);
        for byte in 0..=u8::MAX {
            for tail in [vec![byte; 40], [vec![0x5b], vec![byte; 40]].concat()] {
                let code = [vec![halt], tail].concat();
                assert_eq!(findings_json(&code), expected, "{code:02x?}");
            }
        }
    }
}

/// Every opcode in front of a selfdestruct. An undefined opcode halts as well, but a later fork may
/// give it a meaning, so the code behind it stays in the report.
#[test]
fn only_a_halting_opcode_hides_the_code_behind_it() {
    for op in &OPCODE_TABLE {
        let operand = vec![0x00; op.immediate_len as usize];
        let code = [&[op.byte][..], &operand, &[0x5b, 0x33, 0xff]].concat();
        let expected = match op.byte {
            0xff => 1, // the first instruction itself
            0x56 => 0, // JUMP without a target on the stack
            byte if HALTING.contains(&byte) => 0,
            _ => 1,
        };
        let count = analyze_bytecode(&code).0.symbolic.selfdestruct_count;
        assert_eq!(count, expected, "{} 0x{:02x}", op.name, op.byte);
    }
}

/// Code behind a later halting instruction can be the target of a jump.
#[test]
fn code_behind_a_jump_is_kept() {
    for code in ["600456005b33ff", "34600557005b33ff", "5f3556005b33ff"] {
        let analysis = analyze_bytecode(&hex::decode(code).unwrap()).0;
        assert_eq!(analysis.symbolic.selfdestruct_count, 1, "{code}");
    }
}

/// A blueprint stores the metadata of the contract that it is a blueprint for.
#[test]
fn stored_metadata_is_still_parsed() {
    let code = [&[0xfe, 0x71, 0x00][..], &busy_contract(), &SOLC_TAIL].concat();
    let metadata = analyze_bytecode(&code).0.metadata.unwrap();
    assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.30"));
}

#[test]
fn every_truncation_is_total() {
    for prefix in [&[0x00][..], &[0xfe, 0x71, 0x00]] {
        let code = [prefix, &busy_contract()].concat();
        for len in 0..=code.len() {
            assert_eq!(findings(&analyze_bytecode(&code[..len]).0), 0);
        }
    }
}
