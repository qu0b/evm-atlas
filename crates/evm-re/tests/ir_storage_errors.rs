//! Offline integration coverage for `evm_re::ir` storage/error recovery.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{
    StorageAccessKind, StorageSlotSummary, SymExpr, SymbolicSummary, analyze_symbolic,
};

fn analyze(code: &[u8]) -> SymbolicSummary {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_symbolic(&insns, &cfg)
}

fn slot<'a>(summary: &'a SymbolicSummary, slot: &str) -> Option<&'a StorageSlotSummary> {
    summary.storage_slots.iter().find(|s| s.slot == slot)
}

fn push4(code: &mut Vec<u8>, selector: [u8; 4]) {
    code.push(0x63);
    code.extend(selector);
}

fn push32(code: &mut Vec<u8>, word: [u8; 32]) {
    code.push(0x7f);
    code.extend(word);
}

fn right_padded_selector(selector: [u8; 4]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&selector);
    word
}

#[test]
fn legacy_symbolic_summary_json_remains_compatible() {
    let legacy = r#"{
        "storage_slots":[{"slot":"0x1","is_mapping":false,"access":"read"}],
        "calldata_offsets":[4],
        "external_call_count":1,
        "staticcall_count":2,
        "delegatecall_count":3,
        "create_count":4,
        "selfdestruct_count":5
    }"#;
    let summary: SymbolicSummary = serde_json::from_str(legacy).expect("legacy JSON must parse");
    assert_eq!(summary.storage_slots.len(), 1);
    assert_eq!(summary.calldata_offsets, vec![4]);
    assert_eq!(summary.external_call_count, 1);
    assert_eq!(summary.staticcall_count, 2);
    assert_eq!(summary.delegatecall_count, 3);
    assert_eq!(summary.create_count, 4);
    assert_eq!(summary.selfdestruct_count, 5);
    assert!(summary.revert_selectors.is_empty());
    assert!(summary.erc7201_slots.is_empty());

    let serialized = serde_json::to_string(&summary).expect("serialize summary");
    assert!(!serialized.contains("revert_selectors"));
    assert!(!serialized.contains("erc7201_slots"));

    let mut populated = summary;
    populated.revert_selectors = vec!["0x08c379a0".to_string()];
    populated.erc7201_slots = vec!["0xdeadbeef".to_string()];
    let roundtrip: SymbolicSummary =
        serde_json::from_str(&serde_json::to_string(&populated).expect("serialize populated"))
            .expect("roundtrip");
    assert_eq!(roundtrip, populated);
}

#[test]
fn public_ir_exports_and_expr_formatting_are_preserved() {
    let expr = SymExpr::MappingSlot {
        base_slot: 0x2,
        key: Box::new(SymExpr::Caller),
    };
    assert_eq!(expr.format_short(), "mapping[slot=0x2][msg.sender]");
    assert_eq!(SymExpr::ConstU64(0x10).as_u64(), Some(0x10));
    assert_eq!(SymExpr::Const("0x1234".into()).format_short(), "0x1234");
    assert_eq!(
        SymExpr::Unknown("stop".into()).format_short(),
        "stop".to_string()
    );
}

#[test]
fn recovers_solidity_flat_slots_and_access_kinds() {
    let mut code = Vec::new();
    // PUSH1 0x01; SLOAD; POP
    code.extend([0x60, 0x01, 0x54, 0x50]);
    // PUSH1 0x2a (value); PUSH1 0x02 (slot); SSTORE
    code.extend([0x60, 0x2a, 0x60, 0x02, 0x55]);
    // slot 0x03 read ...
    code.extend([0x60, 0x03, 0x54, 0x50]);
    // ... and write -> ReadWrite
    code.extend([0x60, 0x00, 0x60, 0x03, 0x55]);
    code.push(0x00);

    let sym = analyze(&code);
    let s1 = slot(&sym, "0x1").expect("slot 0x1");
    assert!(!s1.is_mapping);
    assert_eq!(s1.access, StorageAccessKind::Read);
    let s2 = slot(&sym, "0x2").expect("slot 0x2");
    assert!(!s2.is_mapping);
    assert_eq!(s2.access, StorageAccessKind::Write);
    let s3 = slot(&sym, "0x3").expect("slot 0x3");
    assert!(!s3.is_mapping);
    assert_eq!(s3.access, StorageAccessKind::ReadWrite);
    assert!(sym.erc7201_slots.is_empty());
    assert!(sym.revert_selectors.is_empty());
}

#[test]
fn recovers_solidity_mapping_layouts_and_struct_offsets() {
    let mut code = Vec::new();
    // mstore(0x00, caller); mstore(0x20, 0x05); keccak256(0x00, 0x40) + 1; SLOAD
    code.extend([0x33, 0x5f, 0x52]); // mstore(0, caller)
    code.extend([0x60, 0x05, 0x60, 0x20, 0x52]); // mstore(0x20, 5)
    code.extend([0x60, 0x40, 0x5f, 0x20]); // keccak256(0x00, 0x40)
    code.extend([0x60, 0x01, 0x01, 0x54, 0x50]); // + 1, SLOAD, POP

    // Scratch offsets 0x80 / 0xa0: key at 0x80, base 0x07 at 0xa0.
    code.extend([0x33, 0x60, 0x80, 0x52]);
    code.extend([0x60, 0x07, 0x60, 0xa0, 0x52]);
    code.extend([0x60, 0x40, 0x60, 0x80, 0x20]); // keccak256(0x80, 0x40)
    code.extend([0x54, 0x50]); // SLOAD, POP
    code.push(0x00);

    let sym = analyze(&code);
    let base5 = slot(&sym, "0x5").expect("mapping base 5");
    assert!(base5.is_mapping);
    assert_eq!(base5.access, StorageAccessKind::Read);
    let base7 = slot(&sym, "0x7").expect("mapping base 7");
    assert!(base7.is_mapping);
    assert_eq!(base7.access, StorageAccessKind::Read);
    assert!(sym.erc7201_slots.is_empty());
}

#[test]
fn recovers_vyper_mapping_slot_then_key_layout() {
    let mut code = Vec::new();
    // Vyper: mstore(0x00, base=2); mstore(0x20, caller); keccak256(0x00, 0x40); SLOAD
    code.extend([0x60, 0x02, 0x5f, 0x52]);
    code.extend([0x33, 0x60, 0x20, 0x52]);
    code.extend([0x60, 0x40, 0x5f, 0x20, 0x54, 0x50]);
    code.push(0x00);

    let sym = analyze(&code);
    let base2 = slot(&sym, "0x2").expect("vyper mapping base 2");
    assert!(base2.is_mapping);
    assert_eq!(base2.access, StorageAccessKind::Read);
    assert_eq!(sym.storage_slots.len(), 1);

    // Scratch offsets 0x80 / 0xa0, plus mapping write through SSTORE.
    let mut scratch = Vec::new();
    scratch.extend([0x60, 0x09, 0x60, 0x80, 0x52]); // mstore(0x80, base=9)
    scratch.extend([0x60, 0x04, 0x35, 0x60, 0xa0, 0x52]); // mstore(0xa0, calldata[4])
    scratch.extend([0x60, 0x40, 0x60, 0x80, 0x20]); // keccak256(0x80, 0x40)
    scratch.extend([0x60, 0x01, 0x90, 0x55, 0x00]); // value=1, SWAP1, SSTORE, STOP

    let sym = analyze(&scratch);
    let base9 = slot(&sym, "0x9").expect("vyper scratch mapping base 9");
    assert!(base9.is_mapping);
    assert_eq!(base9.access, StorageAccessKind::Write);
}

#[test]
fn recovers_erc7201_namespaced_storage_bases() {
    let mut base = [0u8; 32];
    for (i, b) in base.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    base[31] = 0x00;
    let base_hex = format!("0x{}", hex::encode(base));

    let mut code = Vec::new();
    // Direct read: PUSH32 base; SLOAD; POP
    push32(&mut code, base);
    code.extend([0x54, 0x50]);
    // Base + field offset read: PUSH32 base; PUSH1 0x04; ADD; SLOAD; POP
    push32(&mut code, base);
    code.extend([0x60, 0x04, 0x01, 0x54, 0x50]);
    // Base + field offset write: value=1; PUSH32 base; PUSH1 0x02; ADD; SSTORE
    code.extend([0x60, 0x01]);
    push32(&mut code, base);
    code.extend([0x60, 0x02, 0x01, 0x55]);
    // Nested ADD chain: PUSH32 base; PUSH1 0x20; ADD; PUSH1 0x40; ADD; SLOAD; POP
    push32(&mut code, base);
    code.extend([0x60, 0x20, 0x01, 0x60, 0x40, 0x01, 0x54, 0x50]);
    // A normal small slot must not be classified as a namespace.
    code.extend([0x60, 0x01, 0x54, 0x50, 0x00]);

    let sym = analyze(&code);
    assert_eq!(sym.erc7201_slots, vec![base_hex.clone()]);
    let namespaced = slot(&sym, &base_hex).expect("namespaced storage base recorded");
    assert!(!namespaced.is_mapping);
    assert_eq!(namespaced.access, StorageAccessKind::ReadWrite);
}

#[test]
fn extracts_error_string_and_panic_selectors_from_legacy_shl_reverts() {
    let mut code = Vec::new();
    // Error(string): PUSH4 0x08c379a0; PUSH1 0xe0; SHL; PUSH0; MSTORE; PUSH1 4; PUSH0; REVERT
    push4(&mut code, [0x08, 0xc3, 0x79, 0xa0]);
    code.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);
    code.push(0x00);
    // Panic(uint256) in a fresh block.
    code.push(0x5b);
    push4(&mut code, [0x4e, 0x48, 0x7b, 0x71]);
    code.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xfd]);

    let sym = analyze(&code);
    assert_eq!(sym.revert_selectors, vec!["0x08c379a0", "0x4e487b71"]);
}

#[test]
fn extracts_custom_error_selectors_legacy_shl_and_via_ir_push32() {
    let mut code = Vec::new();
    // Legacy SHL custom error at scratch offset 0x80.
    push4(&mut code, [0x12, 0x34, 0x56, 0x78]);
    code.extend([
        0x60, 0xe0, 0x1b, 0x60, 0x80, 0x52, 0x60, 0x04, 0x60, 0x80, 0xfd,
    ]);
    code.push(0x00);
    // Via-ir right-padded PUSH32 custom error stored at 0x00.
    code.push(0x5b);
    push32(&mut code, right_padded_selector([0xde, 0xad, 0xbe, 0xef]));
    code.extend([0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);

    let sym = analyze(&code);
    assert_eq!(sym.revert_selectors, vec!["0x12345678", "0xdeadbeef"]);
}

#[test]
fn extracts_known_error_selectors_from_via_ir_right_padded_push32() {
    let mut code = Vec::new();
    push32(&mut code, right_padded_selector([0x08, 0xc3, 0x79, 0xa0]));
    code.extend([0x5f, 0x52, 0x60, 0x24, 0x5f, 0xfd]);
    code.push(0x00);
    code.push(0x5b);
    push32(&mut code, right_padded_selector([0x4e, 0x48, 0x7b, 0x71]));
    code.extend([0x5f, 0x52, 0x60, 0x24, 0x5f, 0xfd]);

    let sym = analyze(&code);
    assert_eq!(sym.revert_selectors, vec!["0x08c379a0", "0x4e487b71"]);
}

#[test]
fn preserves_zero_leading_custom_error_selector() {
    let mut code = Vec::new();
    // PUSH3 0x123456 == 0x00123456 selector.
    code.extend([0x62, 0x12, 0x34, 0x56]);
    code.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);
    let sym = analyze(&code);
    assert_eq!(sym.revert_selectors, vec!["0x00123456"]);
}

#[test]
fn deduplicates_revert_selectors_across_blocks() {
    let mut code = Vec::new();
    for _ in 0..2 {
        push4(&mut code, [0xaa, 0xbb, 0xcc, 0xdd]);
        code.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);
        code.push(0x00);
        code.push(0x5b);
    }
    let sym = analyze(&code);
    assert_eq!(sym.revert_selectors, vec!["0xaabbccdd"]);
}

#[test]
fn does_not_extract_selectors_not_feeding_nonempty_revert() {
    // Materialized selector followed by an empty revert.
    let mut empty_revert = Vec::new();
    push4(&mut empty_revert, [0x11, 0x22, 0x33, 0x44]);
    empty_revert.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52]);
    empty_revert.extend([0x5f, 0x5f, 0xfd]); // revert(0, 0)
    assert!(analyze(&empty_revert).revert_selectors.is_empty());

    // Revert data too short for a 4-byte selector.
    let mut short_revert = Vec::new();
    push4(&mut short_revert, [0x11, 0x22, 0x33, 0x44]);
    short_revert.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52]);
    short_revert.extend([0x60, 0x03, 0x5f, 0xfd]); // revert(0, 3)
    assert!(analyze(&short_revert).revert_selectors.is_empty());

    // Stored word never read by REVERT.
    let mut no_revert = Vec::new();
    push4(&mut no_revert, [0x11, 0x22, 0x33, 0x44]);
    no_revert.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x00]);
    assert!(analyze(&no_revert).revert_selectors.is_empty());

    // Right-padded form is required for PUSH32 selectors (non-zero payload bytes fail).
    let mut not_selector_word = [0u8; 32];
    not_selector_word[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    not_selector_word[4] = 0x01;
    let mut bad_word = Vec::new();
    push32(&mut bad_word, not_selector_word);
    bad_word.extend([0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);
    assert!(analyze(&bad_word).revert_selectors.is_empty());
}

#[test]
fn truncated_and_malformed_bytecode_never_panics() {
    // Full program exercising PUSH32, mapping hashing, storage, SHL and REVERT.
    let mut full = Vec::new();
    full.extend([0x33, 0x5f, 0x52, 0x60, 0x03, 0x60, 0x20, 0x52]);
    full.extend([0x60, 0x40, 0x5f, 0x20, 0x54, 0x50]);
    push4(&mut full, [0x08, 0xc3, 0x79, 0xa0]);
    full.extend([0x60, 0xe0, 0x1b, 0x5f, 0x52, 0x60, 0x04, 0x5f, 0xfd]);

    for len in 0..=full.len() {
        let _ = analyze_bytecode(&full[..len]);
    }

    // Every single byte (valid opcodes, invalid opcodes, and truncated PUSH immediates).
    for byte in 0u8..=255 {
        let code = [byte];
        let (analysis, insns, cfg) = analyze_bytecode(&code);
        let sym = analyze_symbolic(&insns, &cfg);
        assert_eq!(analysis.symbolic, sym);
    }

    // Bare stack-consuming opcodes with an empty stack and truncated immediates.
    let malformed_cases: &[&[u8]] = &[
        &[],
        &[0xfd],             // REVERT
        &[0x20],             // KECCAK256
        &[0x52],             // MSTORE
        &[0x54],             // SLOAD
        &[0x55],             // SSTORE
        &[0x1b],             // SHL
        &[0x01],             // ADD
        &[0x51],             // MLOAD
        &[0x5d],             // TSTORE
        &[0x60],             // PUSH1 missing immediate
        &[0x63, 0x08, 0xc3], // truncated PUSH4
        &[0x7f, 0xde, 0xad], // truncated PUSH32
        &[0xff; 64],         // repeated invalid/selfdestruct bytes
    ];
    for code in malformed_cases {
        let mut sym = None;
        for len in 0..=code.len() {
            let (analysis, insns, cfg) = analyze_bytecode(&code[..len]);
            let direct = analyze_symbolic(&insns, &cfg);
            assert_eq!(analysis.symbolic, direct);
            sym = Some(direct);
        }
        assert!(sym.is_some());
    }

    // Deterministic pseudo-random garbage bytes.
    let garbage: Vec<u8> = (0..512).map(|i| (i * 37 + 11) as u8).collect();
    let _ = analyze_bytecode(&garbage);
}
