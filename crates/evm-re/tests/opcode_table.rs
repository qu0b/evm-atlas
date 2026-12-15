use evm_re::opcode::{EvmFork, OPCODE_TABLE, OpcodeInfo, decode_opcode, opcode_by_name};

#[test]
fn exhaustive_256_byte_table() {
    for b in 0u8..=255 {
        let info = decode_opcode(b);
        assert_eq!(info.byte, b, "decode_opcode byte mismatch for 0x{b:02x}");
        assert_eq!(
            OPCODE_TABLE[b as usize], info,
            "table entry mismatch for 0x{b:02x}"
        );

        if info.is_unknown() {
            assert_eq!(info.name, "UNKNOWN");
            assert_eq!(info.introduced_in(), None);
            assert_eq!(opcode_by_name(info.name), None);
            assert_eq!(info.immediate_len, 0);
        } else {
            assert_eq!(
                opcode_by_name(info.name),
                Some(info),
                "round-trip failed for {}",
                info.name
            );
            let lower = info.name.to_ascii_lowercase();
            assert_eq!(
                opcode_by_name(&lower),
                Some(info),
                "lowercase round-trip failed for {lower}"
            );
            assert!(
                info.introduced_in().is_some(),
                "missing fork classification for {}",
                info.name
            );
        }

        if !info.is_push() {
            assert_eq!(info.immediate_len, 0);
        }
        assert_eq!(info.stack_delta(), info.outputs as i8 - info.inputs as i8);
    }
}

#[test]
fn mnemonic_aliases_and_unknowns() {
    let keccak = decode_opcode(0x20);
    assert_eq!(keccak.name, "KECCAK256");
    assert_eq!(opcode_by_name("SHA3"), Some(keccak));
    assert_eq!(opcode_by_name("sha3"), Some(keccak));
    assert_eq!(opcode_by_name("KECCAK"), Some(keccak));
    assert_eq!(opcode_by_name("keccak"), Some(keccak));
    assert_eq!(opcode_by_name("KECCAK256"), Some(keccak));

    let prevrandao = decode_opcode(0x44);
    assert_eq!(prevrandao.name, "PREVRANDAO");
    assert_eq!(opcode_by_name("DIFFICULTY"), Some(prevrandao));
    assert_eq!(opcode_by_name("difficulty"), Some(prevrandao));

    let selfdestruct = decode_opcode(0xff);
    assert_eq!(selfdestruct.name, "SELFDESTRUCT");
    assert_eq!(opcode_by_name("SUICIDE"), Some(selfdestruct));
    assert_eq!(opcode_by_name("suicide"), Some(selfdestruct));

    assert_eq!(opcode_by_name("push1"), Some(decode_opcode(0x60)));
    assert_eq!(opcode_by_name("Push32"), Some(decode_opcode(0x7f)));

    assert_eq!(opcode_by_name(""), None);
    assert_eq!(opcode_by_name("UNKNOWN"), None);
    assert_eq!(opcode_by_name("NOT_AN_OPCODE"), None);
}

#[test]
fn push_family_table_and_helpers() {
    let push0 = decode_opcode(0x5f);
    assert_eq!(push0.name, "PUSH0");
    assert_eq!(push0.immediate_len, 0);
    assert_eq!(push0.inputs, 0);
    assert_eq!(push0.outputs, 1);
    assert_eq!(push0.stack_delta(), 1);
    assert_eq!(push0.push_len(), Some(0));
    assert!(push0.is_push());
    assert_eq!(push0.dup_depth(), None);
    assert_eq!(push0.swap_depth(), None);
    assert_eq!(push0.log_topics(), None);
    assert_eq!(opcode_by_name("PUSH0"), Some(push0));

    for n in 1..=32u8 {
        let info = decode_opcode(0x5f + n);
        let expected = format!("PUSH{n}");
        assert_eq!(info.name, expected);
        assert_eq!(info.immediate_len, n);
        assert_eq!(info.inputs, 0);
        assert_eq!(info.outputs, 1);
        assert_eq!(info.stack_delta(), 1);
        assert_eq!(info.push_len(), Some(n));
        assert!(info.is_push());
        assert_eq!(opcode_by_name(&expected), Some(info));
        assert_eq!(opcode_by_name(&expected.to_ascii_lowercase()), Some(info));
    }
}

#[test]
fn dup_family_table_and_helpers() {
    for n in 1..=16u8 {
        let info = decode_opcode(0x7f + n);
        assert_eq!(info.name, format!("DUP{n}"));
        assert_eq!(info.immediate_len, 0);
        assert_eq!(info.inputs, n);
        assert_eq!(info.outputs, n + 1);
        assert_eq!(info.stack_delta(), 1);
        assert_eq!(info.dup_depth(), Some(n));
        assert!(info.is_dup());
        assert_eq!(info.push_len(), None);
        assert_eq!(info.swap_depth(), None);
        assert_eq!(info.log_topics(), None);
    }
}

#[test]
fn swap_family_table_and_helpers() {
    for n in 1..=16u8 {
        let info = decode_opcode(0x8f + n);
        assert_eq!(info.name, format!("SWAP{n}"));
        assert_eq!(info.immediate_len, 0);
        assert_eq!(info.inputs, n + 1);
        assert_eq!(info.outputs, n + 1);
        assert_eq!(info.stack_delta(), 0);
        assert_eq!(info.swap_depth(), Some(n));
        assert!(info.is_swap());
        assert_eq!(info.push_len(), None);
        assert_eq!(info.dup_depth(), None);
        assert_eq!(info.log_topics(), None);
    }
}

#[test]
fn log_family_table_and_helpers() {
    for n in 0..=4u8 {
        let info = decode_opcode(0xa0 + n);
        assert_eq!(info.name, format!("LOG{n}"));
        assert_eq!(info.immediate_len, 0);
        assert_eq!(info.inputs, n + 2);
        assert_eq!(info.outputs, 0);
        assert_eq!(info.stack_delta(), -(n as i8 + 2));
        assert_eq!(info.log_topics(), Some(n));
        assert!(info.is_log());
        assert!(info.is_state_modifying);
        assert_eq!(info.push_len(), None);
        assert_eq!(info.dup_depth(), None);
        assert_eq!(info.swap_depth(), None);
    }
}

#[test]
fn cancun_shanghai_and_osaka_classification() {
    for (byte, name) in [
        (0x5c, "TLOAD"),
        (0x5d, "TSTORE"),
        (0x5e, "MCOPY"),
        (0x49, "BLOBHASH"),
        (0x4a, "BLOBBASEFEE"),
    ] {
        let info = decode_opcode(byte);
        assert_eq!(info.name, name);
        assert_eq!(info.introduced_in(), Some(EvmFork::Cancun), "{name}");
    }

    let tload = decode_opcode(0x5c);
    assert!(tload.is_transient_storage());
    assert!(!tload.is_storage_access());
    assert_eq!(tload.inputs, 1);
    assert_eq!(tload.outputs, 1);
    assert_eq!(tload.stack_delta(), 0);
    assert!(tload.is_state_reading);

    let tstore = decode_opcode(0x5d);
    assert!(tstore.is_transient_storage());
    assert!(!tstore.is_storage_access());
    assert_eq!(tstore.inputs, 2);
    assert_eq!(tstore.outputs, 0);
    assert_eq!(tstore.stack_delta(), -2);
    assert!(tstore.is_state_modifying);

    let mcopy = decode_opcode(0x5e);
    assert!(!mcopy.is_transient_storage());
    assert_eq!(mcopy.inputs, 3);
    assert_eq!(mcopy.outputs, 0);
    assert_eq!(mcopy.stack_delta(), -3);
    assert_eq!(mcopy.immediate_len, 0);

    let blobhash = decode_opcode(0x49);
    assert_eq!(blobhash.inputs, 1);
    assert_eq!(blobhash.outputs, 1);
    assert_eq!(blobhash.stack_delta(), 0);
    assert!(blobhash.is_state_reading);

    let blobbasefee = decode_opcode(0x4a);
    assert_eq!(blobbasefee.inputs, 0);
    assert_eq!(blobbasefee.outputs, 1);
    assert_eq!(blobbasefee.stack_delta(), 1);
    assert!(blobbasefee.is_state_reading);

    let push0 = decode_opcode(0x5f);
    assert_eq!(push0.name, "PUSH0");
    assert_eq!(push0.introduced_in(), Some(EvmFork::Shanghai));
    assert_eq!(push0.immediate_len, 0);
    assert_eq!(push0.outputs, 1);
    assert_eq!(push0.stack_delta(), 1);
    assert_eq!(push0.push_len(), Some(0));
    assert!(push0.is_push());

    let clz = decode_opcode(0x1e);
    assert_eq!(clz.name, "CLZ");
    assert_eq!(clz.introduced_in(), Some(EvmFork::Osaka));
    assert_eq!(clz.immediate_len, 0);
    assert_eq!(clz.inputs, 1);
    assert_eq!(clz.outputs, 1);
    assert_eq!(clz.stack_delta(), 0);
    assert_eq!(clz.push_len(), None);
    assert!(!clz.is_halting());
}

#[test]
fn semantic_helper_classification() {
    for b in 0u8..=255 {
        let info = decode_opcode(b);
        assert_eq!(
            info.is_halting(),
            matches!(b, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff)
        );
        assert_eq!(info.is_jump(), matches!(b, 0x56 | 0x57));
        assert_eq!(info.is_call(), matches!(b, 0xf1 | 0xf2 | 0xf4 | 0xfa));
        assert_eq!(info.is_create(), matches!(b, 0xf0 | 0xf5));
        assert_eq!(info.is_storage_access(), matches!(b, 0x54 | 0x55));
        assert_eq!(info.is_transient_storage(), matches!(b, 0x5c | 0x5d));
    }

    let jump = decode_opcode(0x56);
    assert!(jump.is_jump());
    assert!(jump.is_terminator);
    assert!(!jump.is_halting());

    let sload = decode_opcode(0x54);
    assert!(sload.is_storage_access());
    assert!(!sload.is_transient_storage());
    assert!(sload.is_state_reading);

    let sstore = decode_opcode(0x55);
    assert!(sstore.is_storage_access());
    assert!(sstore.is_state_modifying);
}

#[test]
fn opcode_info_json_keys_unchanged() {
    let mut expected_keys = [
        "byte",
        "name",
        "immediate_len",
        "inputs",
        "outputs",
        "is_terminator",
        "is_state_modifying",
        "is_state_reading",
    ];
    expected_keys.sort_unstable();

    for b in 0u8..=255 {
        let info: OpcodeInfo = decode_opcode(b);
        let value = serde_json::to_value(info).expect("OpcodeInfo must serialize");
        let obj = value
            .as_object()
            .expect("OpcodeInfo serializes to an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, expected_keys.to_vec());

        assert_eq!(obj["byte"], serde_json::json!(info.byte));
        assert_eq!(obj["name"], serde_json::json!(info.name));
        assert_eq!(obj["immediate_len"], serde_json::json!(info.immediate_len));
        assert_eq!(obj["inputs"], serde_json::json!(info.inputs));
        assert_eq!(obj["outputs"], serde_json::json!(info.outputs));
        assert_eq!(obj["is_terminator"], serde_json::json!(info.is_terminator));
        assert_eq!(
            obj["is_state_modifying"],
            serde_json::json!(info.is_state_modifying)
        );
        assert_eq!(
            obj["is_state_reading"],
            serde_json::json!(info.is_state_reading)
        );
    }
}
