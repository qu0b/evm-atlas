use evm_re::ContractAnalysis;
use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code};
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
            targets: Vec::new(),
            targets_incomplete: false,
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
            unresolved_storage_writes: 0,
            calldata_offsets: Vec::new(),
            external_call_count: 0,
            staticcall_count: 0,
            delegatecall_count: 0,
            unlisted_logs: 0,
            create_count: 0,
            callcode_count: 0,
            selfdestruct_count: 0,
            revert_selectors: Vec::new(),
            erc7201_slots: Vec::new(),
        },
        // The version and the engine stamp.
        ..evm_re::analyze_bytecode(&[]).0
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
        // `solc --via-ir` compiles `contract F { fallback() external payable {} }` to `00`.
        assert_eq!(out.contains("fallback() external payable"), bytes == [0x00]);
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
        .find("// mapping_slot_2: same slot as the variable above (slot=0x2 access=read+write)")
        .unwrap();
    let p_flat_10 = out.find("uint256 internal slot_10;").unwrap();
    assert!(p_flat_1 < p_flat_2 && p_flat_2 < p_map_2 && p_map_2 < p_flat_10);

    // Events sorted by resolved name, unresolved fallback by topic0.
    let p_unknown_event = out.find("// event UnknownEvent_01234567").unwrap();
    let p_approval = out
        .find("event Approval(address indexed,address indexed,uint256);")
        .unwrap();
    let p_transfer = out
        .find("event Transfer(address indexed,address indexed,uint256);")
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
        targets: Vec::new(),
        targets_incomplete: false,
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

/// Nothing below shows a store or a log that the analysis could not follow, so the skeleton has to say that there is one.
#[test]
fn stores_and_logs_that_are_not_known_are_admitted() {
    let (fn_names, ev_names) = empty_maps();
    let emit = |writes, logs, slots: &[StorageSlotSummary]| {
        let mut analysis = base_analysis();
        analysis.symbolic.unresolved_storage_writes = writes;
        analysis.symbolic.unlisted_logs = logs;
        analysis.symbolic.storage_slots = slots.to_vec();
        emit_solidity_skeleton(&analysis, &fn_names, &ev_names)
    };
    let store = "// Stores to a slot that is not known, such as one that the caller chooses: 2.";
    let log = "it is not known: 3.";
    let owner = [slot("0x0", false, StorageAccessKind::Read)];
    for slots in [&owner[..], &[]] {
        for (writes, logs) in [(0, 0), (2, 0), (0, 3), (2, 3)] {
            let out = emit(writes, logs, slots);
            assert_eq!(out.contains(store), writes > 0, "{out}");
            assert_eq!(out.contains(log), logs > 0, "{out}");
        }
        assert_eq!(
            emit(0, 0, slots).contains("Storage Slots"),
            !slots.is_empty()
        );
    }

    // `settle(at, word)` stores to `at`, and `note(kind)` logs `kind`: SSTORE and LOG1 of what the caller sends.
    let code =
        |body: &str| hex::decode(format!("5f3560e01c63aabbccdd1460105700fe5b{body}00")).unwrap();
    for (body, writes, logs) in [
        ("602435600435 55", 1, 0),
        ("600435 5f5f a1", 0, 1),
        ("600435 5f 55", 0, 0),
    ] {
        let code = code(&body.replace(' ', ""));
        let analysis = evm_re::analyze_bytecode(&code).0;
        let found = (
            analysis.symbolic.unresolved_storage_writes,
            analysis.symbolic.unlisted_logs,
        );
        assert_eq!(found, (writes, logs), "{body}");
        let out = emit_solidity_skeleton_with_code(&code, &analysis, &fn_names, &ev_names);
        assert_eq!(
            out.contains("that is not known, such as"),
            writes > 0,
            "{out}"
        );
        assert_eq!(out.contains("or it is not known: 1."), logs > 0, "{out}");
    }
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
        "event Transfer(address indexed,address indexed,uint256); // topic0={resolved_topic} log_arity=3"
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

/// The header has a line about the targets if it names one that no other line does.
#[test]
fn header_names_every_target_of_a_proxy() {
    let slot = format!("0x{:064x}", 7);
    let address = format!("0x{}", "11".repeat(20));
    let header = |targets: &[String], is_static: bool, incomplete: bool| {
        let mut analysis = base_analysis();
        analysis.proxy = ProxyInfo {
            kind: ProxyKind::CustomDelegatecallProxy,
            static_target: is_static.then(|| address.clone()),
            slots_to_probe: vec![slot.clone()],
            has_delegatecall: true,
            targets: targets.to_vec(),
            targets_incomplete: incomplete,
        };
        let (fn_names, ev_names) = empty_maps();
        let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
        let lines = out.lines().filter(|line| line.contains("nmatched calls"));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let in_slot = format!("slot {slot}");
    let answer = format!("answer of {address}");
    assert!(header(&[], false, false).is_empty());
    assert!(header(std::slice::from_ref(&in_slot), false, false).is_empty());
    assert!(header(std::slice::from_ref(&address), true, false).is_empty());
    assert_eq!(
        header(std::slice::from_ref(&answer), false, false),
        [format!(
            "/// @dev Unmatched calls run the code of: {answer}"
        )]
    );
    assert_eq!(
        header(&[address.clone(), in_slot.clone()], false, false),
        [format!(
            "/// @dev CAUTION: unmatched calls can run the code of 2 places: {address}, {in_slot}"
        )]
    );
    assert_eq!(
        header(&[in_slot], false, true),
        [
            "/// @dev CAUTION: unmatched calls may run the code of other contracts on ways that could not be followed"
        ]
    );
}

#[test]
fn header_natspec_attaches_to_contract_after_pragma() {
    let mut analysis = base_analysis();
    analysis.proxy = ProxyInfo {
        kind: ProxyKind::Eip1967TransparentOrUups,
        static_target: None,
        slots_to_probe: vec!["0xdeadbeef".to_string()],
        has_delegatecall: true,
        targets: Vec::new(),
        targets_incomplete: false,
    };
    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);

    assert!(out.starts_with("// SPDX-License-Identifier: UNLICENSED\n"));
    let pragma_pos = out.find("pragma solidity ^0.8.0;").unwrap();
    let title_pos = out.find("/// @title Contract_").unwrap();
    let contract_pos = out.find("contract Contract_").unwrap();
    assert!(pragma_pos < title_pos && title_pos < contract_pos);
    assert!(!out[..pragma_pos].contains("/// @"));
    let natspec = &out[title_pos..contract_pos];
    assert!(natspec.lines().all(|line| line.starts_with("///")));
    assert!(out[contract_pos..].starts_with("contract Contract_01234567 {"));
}

#[test]
fn vyper_metadata_header_is_rendered() {
    let mut analysis = base_analysis();
    analysis.metadata = Some(ContractMetadata {
        offset: 10,
        tail_len: 8,
        compiler: Some("vyper".to_string()),
        compiler_version: Some("0.3.10".to_string()),
        ipfs_hex: None,
        swarm_hex: None,
        experimental: false,
        keys: vec!["vyper".to_string()],
    });
    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("/// @dev Metadata: compiler=vyper version=0.3.10 ipfs=none swarm=none"));
}

#[test]
fn malicious_signatures_are_rejected_or_normalized_never_injected() {
    let mut analysis = base_analysis();
    analysis.dispatch.functions = vec![
        func("0xaaaaaaaa", Mutability::View, 0x10),
        func("0xbbbbbbbb", Mutability::Nonpayable, 0x20),
        func("0xcccccccc", Mutability::Pure, 0x30),
    ];
    let topic_a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let topic_b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let topic_c = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    analysis.dispatch.events = vec![
        event(topic_a, 2, 1),
        event(topic_b, 1, 2),
        event(topic_c, 3, 3),
    ];

    let mut fn_names = BTreeMap::new();
    fn_names.insert(
        "0xaaaaaaaa".to_string(),
        vec![
            "evil()\n    function injected() external {}\n//".to_string(),
            "good(string,uint256[])".to_string(),
            "pwn(uint256)/* */".to_string(),
            "alsoGood(address)".to_string(),
        ],
    );
    fn_names.insert(
        "0xbbbbbbbb".to_string(),
        vec![
            "bad() } contract Evil { uint x; //".to_string(),
            "bad( uint256".to_string(),
        ],
    );
    fn_names.insert(
        "0xcccccccc".to_string(),
        vec!["close()*/; function hacked() external {}".to_string()],
    );

    let mut ev_names = BTreeMap::new();
    ev_names.insert(
        topic_a.to_string(),
        vec![
            "EvilEvent(string)\n}\ncontract Evil {".to_string(),
            "Transfer(address,address,uint256)".to_string(),
        ],
    );
    ev_names.insert(
        topic_b.to_string(),
        vec!["HackEvent()*/; function hacked() external {}".to_string()],
    );
    ev_names.insert(
        topic_c.to_string(),
        vec!["event SafeEvent(bytes,(address,uint256)[])".to_string()],
    );

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);

    assert!(out.contains("function good(string calldata,uint256[] calldata) external view {"));
    assert!(out.contains("alts: alsoGood(address)"));
    assert!(out.contains("function unresolved_bbbbbbbb() external {"));
    assert!(out.contains("function unresolved_cccccccc() external pure {"));
    assert!(out.contains(
        "event Transfer(address indexed,address,uint256); // topic0=0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa log_arity=2"
    ));
    assert!(out.contains(
        "event SafeEvent(bytes indexed,Struct_0[] indexed); // topic0=0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc log_arity=3"
    ));
    assert!(out.contains("// event UnknownEvent_bbbbbbbb (LOG1,"));

    for forbidden in [
        "injected",
        "pwn",
        "hacked",
        "EvilEvent",
        "Evil {",
        "HackEvent",
    ] {
        assert!(
            !out.contains(forbidden),
            "unexpected injected text: {forbidden}"
        );
    }
    assert_eq!(out.matches("\ncontract ").count(), 1);
    assert_eq!(
        out.lines()
            .filter(|line| line.trim_start().starts_with("function "))
            .count(),
        3
    );
    assert_eq!(out.matches("/*").count(), out.matches("*/").count());
}

#[test]
fn untrusted_metadata_and_storage_strings_cannot_escape_comments() {
    let mut analysis = base_analysis();
    analysis.codehash = "0x1234abcd\ncontract EvilToken {".to_string();
    analysis.metadata = Some(ContractMetadata {
        offset: 1,
        tail_len: 2,
        compiler: Some("solc\ncontract EvilMeta {".to_string()),
        compiler_version: Some("0.8.26*/".to_string()),
        ipfs_hex: Some("abc\r\n// evil".to_string()),
        swarm_hex: Some("x*/y".to_string()),
        experimental: false,
        keys: vec!["solc".to_string()],
    });
    analysis.proxy = ProxyInfo {
        kind: ProxyKind::CustomDelegatecallProxy,
        static_target: Some("0xabc\n    function injected() external {}".to_string()),
        slots_to_probe: vec!["0x1\n// injected".to_string()],
        has_delegatecall: true,
        targets: vec!["0x2\n    function injected() external {}".to_string()],
        targets_incomplete: false,
    };
    analysis.symbolic.storage_slots = vec![slot(
        "0x1\n    function injected() external {}",
        false,
        StorageAccessKind::Read,
    )];
    analysis.dispatch.events = vec![event(
        "0xdeadbeef\n    function injected() external {}",
        1,
        0,
    )];
    analysis
        .dispatch
        .functions
        .push(func("0x1234\n5678", Mutability::View, 0));

    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);

    assert!(out.contains("contract Contract_1234abcd {"));
    assert_eq!(out.matches("\ncontract ").count(), 1);
    assert!(!out.contains("\n    function injected"));
    assert!(!out.contains("\n// injected"));
    assert!(out.contains("/// @dev Metadata: compiler=solc contract EvilMeta {"));
    assert!(out.contains("/// @dev Proxy: kind=custom_delegatecall_proxy"));
    assert!(out.contains("function unresolved_1234_5678() external view {"));
}

#[test]
fn signatures_normalize_data_locations_tuple_types_and_whitespace() {
    let mut analysis = base_analysis();
    analysis.dispatch.functions = vec![
        func("0x11111111", Mutability::View, 0x10),
        func("0x22222222", Mutability::Nonpayable, 0x20),
    ];
    let topic_refs = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let topic_deposit = "0x2222222222222222222222222222222222222222222222222222222222222222";
    analysis.dispatch.events = vec![event(topic_refs, 3, 1), event(topic_deposit, 2, 2)];

    let mut fn_names = BTreeMap::new();
    fn_names.insert(
        "0x11111111".to_string(),
        vec!["withRefs(string memory s, bytes calldata b, uint256[] storage a, (address,uint256)[] calldata t, tuple(address,bytes) pair, bytes32 h, address payable who)".to_string()],
    );
    fn_names.insert(
        "0x22222222".to_string(),
        vec!["function transferFrom(address from, uint256 amount)".to_string()],
    );
    let mut ev_names = BTreeMap::new();
    ev_names.insert(
        topic_refs.to_string(),
        vec![
            "event TransferWithRefs(address,string,bytes,(address,uint256)[],uint256[2])"
                .to_string(),
        ],
    );
    ev_names.insert(
        topic_deposit.to_string(),
        vec!["Deposit(string indexed s, uint256[] memory a)".to_string()],
    );

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);

    assert!(out.contains(
        "function withRefs(string calldata,bytes calldata,uint256[] calldata,Struct_0[] calldata,Struct_1 calldata,bytes32,address) external view {"
    ));
    assert!(out.contains("function transferFrom(address,uint256) external {"));
    assert!(out.contains(
        "event TransferWithRefs(address indexed,string indexed,bytes,Struct_0[],uint256[2]);"
    ));
    // Solidity has no inline tuple types; tuples are declared as structs with the same encoding.
    assert!(out.contains("struct Struct_0 { address field0; uint256 field1; }"));
    assert!(out.contains("struct Struct_1 { address field0; bytes field1; }"));
    assert!(out.contains("event Deposit(string indexed,uint256[]);"));
    assert!(!out.contains("memory"));
    assert!(!out.contains("storage"));
}

#[test]
fn duplicate_identifiers_and_overloads_are_disambiguated() {
    let mut analysis = base_analysis();
    analysis.symbolic.storage_slots = vec![
        slot("0xAB", false, StorageAccessKind::Read),
        slot("0xab", false, StorageAccessKind::Read),
        slot("0x2", true, StorageAccessKind::Read),
        slot("0x2", true, StorageAccessKind::Write),
    ];
    analysis.dispatch.functions = vec![
        func("0xaaaaaaaa", Mutability::View, 0x10),
        func("0xbbbbbbbb", Mutability::View, 0x20),
        func("0xcccccccc", Mutability::Nonpayable, 0x30),
        func("0xdddddddd", Mutability::Nonpayable, 0x40),
        func("0x12345678", Mutability::Pure, 0x50),
        func("0x12345678", Mutability::Pure, 0x60),
    ];
    let topic_dup_1 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let topic_dup_2 = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    analysis.dispatch.events = vec![
        event(topic_dup_1, 1, 1),
        event(topic_dup_1, 1, 2),
        event(topic_dup_2, 1, 3),
    ];

    let mut fn_names = BTreeMap::new();
    fn_names.insert("0xaaaaaaaa".to_string(), vec!["foo()".to_string()]);
    fn_names.insert("0xbbbbbbbb".to_string(), vec!["foo()".to_string()]);
    fn_names.insert(
        "0xcccccccc".to_string(),
        vec!["overloaded(uint256)".to_string()],
    );
    fn_names.insert(
        "0xdddddddd".to_string(),
        vec!["overloaded(address)".to_string()],
    );
    let mut ev_names = BTreeMap::new();
    ev_names.insert(topic_dup_1.to_string(), vec!["Dup(uint256)".to_string()]);
    ev_names.insert(topic_dup_2.to_string(), vec!["Dup(uint256)".to_string()]);

    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);

    assert!(out.contains("uint256 internal slot_ab; // slot=0xAB access=read"));
    assert!(out.contains("// slot_ab: same slot as the variable above (slot=0xab access=read)"));
    assert!(
        out.contains(
            "mapping(uint256 => uint256) internal mapping_slot_2; // slot=0x2 access=read"
        )
    );
    assert!(
        out.contains("// mapping_slot_2: same slot as the variable above (slot=0x2 access=write)")
    );

    assert_eq!(out.matches("function foo() external view {").count(), 1);
    assert!(out.contains("function unresolved_bbbbbbbb() external view {"));
    assert!(out.contains("function overloaded(uint256) external {"));
    assert!(out.contains("function overloaded(address) external {"));
    assert_eq!(
        out.matches("function unresolved_12345678() external pure {")
            .count(),
        1
    );
    assert!(
        out.contains("function unresolved_12345678_2() external pure {"),
        "duplicate unresolved selectors must get unique identifiers"
    );
    assert_eq!(out.matches("event Dup(uint256);").count(), 1);

    let mut reversed = analysis.clone();
    reversed.symbolic.storage_slots.reverse();
    reversed.dispatch.functions.reverse();
    reversed.dispatch.events.reverse();
    assert_eq!(out, emit_solidity_skeleton(&reversed, &fn_names, &ev_names));
}

#[test]
fn edge_cases_zero_selector_and_log0_to_log4_events() {
    let mut analysis = base_analysis();
    analysis
        .dispatch
        .functions
        .push(func("0x00000000", Mutability::View, 0));
    let topic_alpha = "0x0000000000000000000000000000000000000000000000000000000000000001";
    let topic_beta = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    analysis.dispatch.events.push(event(topic_alpha, 0, 0));
    analysis.dispatch.events.push(event(topic_beta, 4, 1));
    let (fn_names, ev_names) = empty_maps();
    let out = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    assert!(out.contains("function unresolved_00000000() external view {"));
    assert!(out.contains(&format!(
        "// event UnknownEvent_00000000 (LOG0, topic0={topic_alpha})"
    )));
    assert!(out.contains(&format!(
        "// event UnknownEvent_bbbbbbbb (LOG4, topic0={topic_beta})"
    )));
}
