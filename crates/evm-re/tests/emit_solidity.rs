use evm_re::ContractAnalysis;
use evm_re::emit::emit_solidity_skeleton;
use evm_re::ir::{StorageAccessKind, StorageSlotSummary, SymbolicSummary};
use evm_re::metadata::ContractMetadata;
use evm_re::proxy::{ProxyInfo, ProxyKind};
use evm_re::selector::{DispatchAnalysis, EventTopic, FunctionEntry, Mutability};
use std::collections::BTreeMap;

fn empty_maps() -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    (BTreeMap::new(), BTreeMap::new())
}

fn base_analysis() -> ContractAnalysis {
    ContractAnalysis {
        codehash: "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        raw_len: 10,
        exec_len: 8,
        instruction_count: 4,
        block_count: 2,
        valid_jumpdest_count: 1,
        dynamic_jump_block_count: 0,
        metadata: None,
        proxy: ProxyInfo {
            kind: ProxyKind::None,
            static_target: None,
            slots_to_probe: Vec::new(),
            has_delegatecall: false,
        },
        dispatch: DispatchAnalysis {
            functions: Vec::new(),
            events: Vec::new(),
            has_fallback_or_receive: false,
            dispatcher_blocks: Vec::new(),
            resolved_dynamic_jump_blocks: 0,
            cfa_states_explored: 0,
        },
        symbolic: SymbolicSummary {
            storage_slots: Vec::new(),
            calldata_offsets: Vec::new(),
            external_call_count: 0,
            staticcall_count: 0,
            delegatecall_count: 0,
            create_count: 0,
            selfdestruct_count: 0,
        },
    }
}

fn func(selector: &str, mutability: Mutability, entry_pc: usize) -> FunctionEntry {
    FunctionEntry {
        selector: selector.to_string(),
        entry_pc,
        mutability,
        has_nonpayable_guard: !matches!(mutability, Mutability::Payable),
        reachable_blocks: 3,
        has_dynamic_jumps: false,
    }
}

fn event(topic0: &str, log_arity: u8, pc: usize) -> EventTopic {
    EventTopic {
        topic0: topic0.to_string(),
        log_arity,
        pc,
    }
}

fn slot(slot: &str, is_mapping: bool, access: StorageAccessKind) -> StorageSlotSummary {
    StorageSlotSummary {
        slot: slot.to_string(),
        is_mapping,
        access,
    }
}

#[test]
fn empty_and_minimal_bytecode_emit_without_panicking() {
    let (fn_names, ev_names) = empty_maps();
    for bytes in [Vec::new(), vec![0x00], vec![0x60, 0x00, 0x60, 0x00, 0xfd]] {
        let (analysis, _, _) = evm_re::analyze_bytecode(&bytes);
        let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        assert!(out.starts_with("// SPDX-License-Identifier: UNLICENSED\n"));
        assert!(out.contains("pragma solidity ^0.8.0;\n"));
        assert!(out.contains("contract Contract_"));
        assert!(out.contains("/// @dev Codehash: "));
        assert!(out.ends_with("}\n"));
        assert!(!out.contains("// --- Recovered Storage Slots ---"));
        assert!(!out.contains("// --- Recovered Events ---"));
        assert!(!out.contains("// --- Recovered External Functions ---"));
        assert!(!out.contains("fallback() external payable"));
    }
}

#[test]
fn malformed_hash_and_selector_fragments_do_not_panic() {
    let mut analysis = base_analysis();
    analysis.codehash = "0x".to_string();
    analysis
        .dispatch
        .functions
        .push(func("0x", Mutability::Nonpayable, 0));
    analysis.dispatch.events.push(event("0x", 1, 0));

    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("contract Contract_unknown {"));
    assert!(out.contains("function unresolved_unknown() external {"));
    assert!(out.contains("// event UnknownEvent_unknown (LOG1, topic0=0x)"));
}

#[test]
fn output_is_deterministic_and_sorted_regardless_of_input_order() {
    let mut analysis = base_analysis();
    analysis.dispatch.functions = vec![
        func("0xbbbbbbbb", Mutability::View, 20),
        func("0xaaaaaaaa", Mutability::Pure, 10),
        func("0xcccccccc", Mutability::Nonpayable, 30),
    ];
    analysis.dispatch.events = vec![
        event(
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            3,
            20,
        ),
        event(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            3,
            10,
        ),
        event(
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            2,
            30,
        ),
    ];
    analysis.symbolic.storage_slots = vec![
        slot("0x10", false, StorageAccessKind::Read),
        slot("0x2", true, StorageAccessKind::ReadWrite),
        slot("0x2", false, StorageAccessKind::Write),
        slot("0x1", false, StorageAccessKind::Write),
    ];

    let mut fn_names = BTreeMap::new();
    fn_names.insert(
        "0xaaaaaaaa".to_string(),
        vec!["zeta()".to_string(), "zeta(uint256)".to_string()],
    );
    fn_names.insert("0xbbbbbbbb".to_string(), vec!["alpha()".to_string()]);
    let mut ev_names = BTreeMap::new();
    ev_names.insert(
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        vec!["Transfer(address,address,uint256)".to_string()],
    );
    ev_names.insert(
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        vec!["Approval(address,address,uint256)".to_string()],
    );

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert_eq!(out, emit_solidity_skeleton(&analysis, &fn_names, &ev_names));

    let mut reversed = analysis.clone();
    reversed.dispatch.functions.reverse();
    reversed.dispatch.events.reverse();
    reversed.symbolic.storage_slots.reverse();
    assert_eq!(out, emit_solidity_skeleton(&reversed, &fn_names, &ev_names));

    // Storage sorted numerically by slot, then flat before mapping on the same slot.
    let p_flat_1 = out.find("uint256 internal slot_1;").unwrap();
    let p_flat_2 = out.find("uint256 internal slot_2;").unwrap();
    let p_map_2 = out
        .find("mapping(uint256 => uint256) internal mapping_slot_2;")
        .unwrap();
    let p_flat_10 = out.find("uint256 internal slot_10;").unwrap();
    assert!(p_flat_1 < p_flat_2 && p_flat_2 < p_map_2 && p_map_2 < p_flat_10);

    // Events sorted by resolved name, unresolved fallback by topic0.
    let p_unknown_event = out.find("// event UnknownEvent_01234567").unwrap();
    let p_approval = out
        .find("event Approval(address,address,uint256);")
        .unwrap();
    let p_transfer = out
        .find("event Transfer(address,address,uint256);")
        .unwrap();
    assert!(p_unknown_event < p_approval && p_approval < p_transfer);

    // Functions sorted by resolved name, unresolved fallback by selector.
    let p_unresolved = out.find("function unresolved_cccccccc()").unwrap();
    let p_alpha = out.find("function alpha()").unwrap();
    let p_zeta = out.find("function zeta()").unwrap();
    assert!(p_unresolved < p_alpha && p_alpha < p_zeta);
}

#[test]
fn header_includes_metadata_and_proxy_classification() {
    let mut analysis = base_analysis();
    analysis.raw_len = 123;
    analysis.exec_len = 100;
    analysis.instruction_count = 45;
    analysis.block_count = 7;
    analysis.metadata = Some(ContractMetadata {
        offset: 100,
        tail_len: 23,
        compiler: Some("solc".to_string()),
        compiler_version: Some("0.8.26".to_string()),
        ipfs_hex: Some("ipfshash".to_string()),
        swarm_hex: Some("swarmhash".to_string()),
        experimental: false,
        keys: vec!["ipfs".to_string(), "solc".to_string()],
    });
    analysis.proxy = ProxyInfo {
        kind: ProxyKind::Eip1967TransparentOrUups,
        static_target: None,
        slots_to_probe: vec!["0xdeadbeef".to_string(), "0xcafebabe".to_string()],
        has_delegatecall: true,
    };

    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("/// @dev Codehash: 0x0123456789abcdef"));
    assert!(out.contains(
        "/// @dev Runtime size: 123 bytes (100 executable, 45 instructions, 7 basic blocks)"
    ));
    assert!(
        out.contains(
            "/// @dev Metadata: compiler=solc version=0.8.26 ipfs=ipfshash swarm=swarmhash"
        )
    );
    assert!(out.contains(
        "/// @dev Proxy: kind=eip1967_transparent_or_uups static_target=none delegatecall=true"
    ));
    assert!(out.contains("/// @dev Probe slots: 0xdeadbeef, 0xcafebabe"));
}

#[test]
fn eip1167_and_eip7702_proxy_headers_include_static_targets() {
    let (fn_names, ev_names) = empty_maps();

    let clone = evm_re::decode_hex_bytecode(
        "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
    )
    .unwrap();
    let (clone_analysis, _, _) = evm_re::analyze_bytecode(&clone);
    let clone_out = emit_solidity_skeleton(&clone_analysis, &fn_names, &ev_names);
    assert!(clone_out.contains(
        "/// @dev Proxy: kind=eip1167_minimal_proxy static_target=0xbebebebebebebebebebebebebebebebebebebebe delegatecall=true"
    ));

    let delegation =
        evm_re::decode_hex_bytecode("ef01001122334455667788990011223344556677889900").unwrap();
    let (delegation_analysis, _, _) = evm_re::analyze_bytecode(&delegation);
    let delegation_out = emit_solidity_skeleton(&delegation_analysis, &fn_names, &ev_names);
    assert!(delegation_out.contains(
        "/// @dev Proxy: kind=eip7702_delegation static_target=0x1122334455667788990011223344556677889900 delegatecall=false"
    ));
}

#[test]
fn storage_renders_flat_slots_mappings_and_access_annotations() {
    let mut analysis = base_analysis();
    analysis.symbolic.storage_slots = vec![
        slot("0x3", true, StorageAccessKind::Read),
        slot("0x1", false, StorageAccessKind::Read),
        slot("0x2", true, StorageAccessKind::ReadWrite),
        slot("0x4", false, StorageAccessKind::Write),
    ];

    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("uint256 internal slot_1; // slot=0x1 access=read"));
    assert!(out.contains("uint256 internal slot_4; // slot=0x4 access=write"));
    assert!(out.contains(
        "mapping(uint256 => uint256) internal mapping_slot_2; // slot=0x2 access=read+write"
    ));
    assert!(
        out.contains(
            "mapping(uint256 => uint256) internal mapping_slot_3; // slot=0x3 access=read"
        )
    );
    assert!(!out.contains("bytes32 internal"));
    assert!(!out.contains("read/write"));
}

#[test]
fn events_render_resolved_and_unresolved_declarations() {
    let mut analysis = base_analysis();
    let resolved_topic = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let unresolved_topic = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    analysis.dispatch.events = vec![event(resolved_topic, 3, 7), event(unresolved_topic, 2, 9)];

    let mut fn_names = BTreeMap::new();
    fn_names.insert("0xaaaaaaaa".to_string(), vec!["unused()".to_string()]);
    let mut ev_names = BTreeMap::new();
    ev_names.insert(
        resolved_topic.to_string(),
        vec!["Transfer(address,address,uint256)".to_string()],
    );

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains(&format!(
        "event Transfer(address,address,uint256); // topic0={resolved_topic} log_arity=3"
    )));
    assert!(out.contains(&format!(
        "// event UnknownEvent_01234567 (LOG2, topic0={unresolved_topic})"
    )));
}

#[test]
fn functions_render_resolved_unresolved_and_exact_mutability() {
    let mut analysis = base_analysis();
    analysis.dispatch.functions = vec![
        func("0xaaaaaaaa", Mutability::Pure, 0x10),
        func("0xbbbbbbbb", Mutability::View, 0x20),
        func("0xcccccccc", Mutability::Payable, 0x30),
        func("0xdddddddd", Mutability::Nonpayable, 0x40),
        func("0x12345678", Mutability::View, 0x50),
    ];

    let mut fn_names = BTreeMap::new();
    fn_names.insert("0xaaaaaaaa".to_string(), vec!["totalSupply()".to_string()]);
    fn_names.insert(
        "0xbbbbbbbb".to_string(),
        vec!["balanceOf(address)".to_string()],
    );
    fn_names.insert("0xcccccccc".to_string(), vec!["deposit()".to_string()]);
    fn_names.insert(
        "0xdddddddd".to_string(),
        vec![
            "transfer(address,uint256)".to_string(),
            "transferFrom(address,address,uint256)".to_string(),
        ],
    );
    let ev_names = BTreeMap::new();

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(
        out.contains(
            "function totalSupply() external pure { /* selector=0xaaaaaaaa mutability=pure"
        )
    );
    assert!(out.contains(
        "function balanceOf(address) external view { /* selector=0xbbbbbbbb mutability=view"
    ));
    assert!(out.contains(
        "function deposit() external payable { /* selector=0xcccccccc mutability=payable"
    ));
    let nonpayable_line = out
        .lines()
        .find(|line| line.contains("function transfer(address,uint256)"))
        .expect("resolved nonpayable function line");
    assert!(nonpayable_line.contains("external {"));
    assert!(nonpayable_line.contains("selector=0xdddddddd mutability=nonpayable"));
    assert!(nonpayable_line.contains("alts: transferFrom(address,address,uint256)"));
    assert!(out.contains(
        "function unresolved_12345678() external view { /* selector=0x12345678 mutability=view"
    ));
}

#[test]
fn fallback_is_emitted_only_when_detected() {
    let mut analysis = base_analysis();
    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(!out.contains("fallback() external payable"));

    analysis.dispatch.has_fallback_or_receive = true;
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("fallback() external payable { /* detected */ }"));
}
