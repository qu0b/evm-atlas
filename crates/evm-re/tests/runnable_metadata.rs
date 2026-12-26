//! Bytes that look like compiler metadata are code if a call can run them. Otherwise a contract could
//! hide code from the report: the digest in the metadata can be any 32 bytes.

use evm_re::{ContractAnalysis, analyze_bytecode, split_executable};

/// What the case is about, and the code, given its own length.
type Case = (&'static str, fn(u8) -> Vec<u8>);

/// `SSTORE(0, 1)` and `SELFDESTRUCT(CALLER)` behind `JUMPDEST`s, 32 bytes.
fn hidden_code() -> Vec<u8> {
    let mut code = vec![0x5b; 25];
    code.extend([0x60, 0x01, 0x60, 0x00, 0x55, 0x33, 0xff]);
    code
}

/// The exact form that solc 0.8.20 writes, around any digest. The digest starts at byte 10.
fn solc_tail(digest: &[u8]) -> Vec<u8> {
    assert_eq!(digest.len(), 32);
    let tail = [
        b"\xa2\x64ipfs\x58\x22\x12\x20",
        digest,
        b"\x64solc\x43\x00\x08\x14",
    ]
    .concat();
    with_length(tail)
}

/// A tail that also runs from its first byte on: `LOG2`, `PUSH2`, `KECCAK256`, then `payload`.
fn tail_that_runs_on(payload: &[u8], key: &str) -> Vec<u8> {
    assert_eq!(payload.len(), 32);
    let key = [&[0x60 + key.len() as u8], key.as_bytes()].concat();
    with_length([b"\xa2\x61x\x58\x20", payload, &key, b"\x43\x00\x08\x14"].concat())
}

fn with_length(mut cbor: Vec<u8>) -> Vec<u8> {
    let length = u16::try_from(cbor.len()).unwrap();
    cbor.extend(length.to_be_bytes());
    cbor
}

fn assert_is_code(code: &[u8], what: &str) {
    let (analysis, insns, _) = analyze_bytecode(code);
    assert_eq!(analysis.exec_len, code.len(), "{what}");
    assert!(analysis.metadata.is_none(), "{what}");
    assert_eq!(analysis.symbolic.selfdestruct_count, 1, "{what}");
    assert!(insns.iter().any(|insn| insn.opcode.byte == 0x55), "{what}");
}

fn assert_is_metadata(code: &[u8], tail: &[u8], what: &str) -> ContractAnalysis {
    let analysis = analyze_bytecode(code).0;
    assert_eq!(analysis.exec_len, code.len() - tail.len(), "{what}");
    assert_eq!(analysis.symbolic.selfdestruct_count, 0, "{what}");
    let version = (analysis.metadata.as_ref()).and_then(|m| m.compiler_version.as_deref());
    assert_eq!(version, Some("0.8.20"), "{what}");
    analysis
}

#[test]
fn metadata_that_a_jump_leads_to_is_code() {
    let tail = solc_tail(&hidden_code());
    // `len` is the length of the code, so the first `JUMPDEST` in the digest is at `len + 10`.
    let cases: [Case; 4] = [
        ("jump", |len| vec![0x60, len + 10, 0x56]),
        ("conditional jump", |len| {
            vec![0x34, 0x60, len + 10, 0x57, 0x00]
        }),
        ("return address of an internal call", |len| {
            vec![0x60, len + 10, 0x60, 0x06, 0x56, 0xfe, 0x5b, 0x56]
        }),
        ("target from one of two constants", |len| {
            // PUSH len + 11, PUSH 10, JUMPI over the POP; the jump takes what is on top.
            vec![
                0x60,
                len + 11,
                0x34,
                0x60,
                0x08,
                0x57,
                0x60,
                0x08,
                0x5b,
                0x56,
            ]
        }),
    ];
    for (what, code) in cases {
        let len = code(0).len() as u8;
        assert_is_code(&[code(len), tail.clone()].concat(), what);
    }
}

#[test]
fn metadata_that_the_code_runs_into_is_code() {
    // No `JUMPDEST` in the tail, so nothing but running on leads there.
    let payload: Vec<u8> = (hidden_code().iter())
        .map(|&byte| if byte == 0x5b { 0x5f } else { byte })
        .collect();
    let tail = tail_that_runs_on(&payload, "solc");
    for (what, code) in [
        ("four items for the LOG2", &[0x5f, 0x5f, 0x5f, 0x5f][..]),
        ("operand that ends in the tail", &[0x6f]),
        ("branch not taken", &[0x34, 0x60, 0x00, 0x57]),
        ("opcode that a later fork may define", &[0x0c]),
        ("nothing in front", &[]),
    ] {
        assert_is_code(&[code, &tail].concat(), what);
    }
}

/// If the code does not say where a jump goes, it may go into the metadata. The caller, the constructor, or
/// a calculation can choose the first `JUMPDEST` there.
#[test]
fn metadata_that_a_jump_may_lead_to_is_code() {
    let tail = solc_tail(&hidden_code());
    let cases: [Case; 9] = [
        ("CALLDATALOAD", |_| vec![0x5f, 0x35, 0x56]),
        ("masked", |_| vec![0x5f, 0x35, 0x61, 0xff, 0xff, 0x16, 0x56]),
        ("from the block before", |_| vec![0x5f, 0x35, 0x5b, 0x56]),
        ("CALLVALUE", |_| vec![0x34, 0x56]),
        ("SLOAD", |_| vec![0x5f, 0x54, 0x56]),
        ("MSTORE; MLOAD", |len| {
            vec![0x60, len + 10, 0x5f, 0x52, 0x5f, 0x51, 0x56]
        }),
        ("a sum", |len| vec![0x60, len + 9, 0x60, 0x01, 0x01, 0x56]),
        ("a sum over two blocks", |len| {
            vec![0x60, len + 9, 0x5b, 0x60, 0x01, 0x01, 0x56]
        }),
        ("a sum, stored with `MSTORE`", |len| {
            vec![
                0x60,
                len + 9,
                0x60,
                0x01,
                0x01,
                0x5f,
                0x52,
                0x5f,
                0x51,
                0x56,
            ]
        }),
    ];
    for (what, code) in cases {
        let len = code(0).len() as u8;
        assert_is_code(&[code(len), tail.clone()].concat(), what);
    }
}

/// Vyper writes the values of immutables behind the metadata, and they can be anything too.
#[test]
fn values_behind_vyper_metadata_that_run_are_code() {
    let tail = [
        with_length(b"\xa1\x65vyper\x83\x00\x04\x00".to_vec()),
        hidden_code(),
    ]
    .concat();
    let jump = |target: u8| [&[0x60, target, 0x56][..], &tail].concat();
    let first = (3 + tail.len() - hidden_code().len()) as u8;
    assert_is_code(&jump(first), "jump to the values");

    let halts = [&[0x5f, 0x5f, 0xfd][..], &tail].concat();
    let (exec, metadata) = split_executable(&halts);
    assert_eq!(exec.len(), 3);
    assert_eq!(metadata.unwrap().compiler.as_deref(), Some("vyper"));
}

/// A digest often holds the byte of a `JUMPDEST`. That alone does not make it code. `PUSH0; JUMPDEST; JUMP` is
/// a computed jump that always goes to 0, where it fails.
#[test]
fn metadata_that_nothing_leads_to_stays_metadata() {
    let tail = solc_tail(&hidden_code());
    let cases: [Case; 12] = [
        ("no jump", |_| vec![0x5f, 0x5f, 0xfd]),
        ("target from the block before", |_| vec![0x5f, 0x5b, 0x56]),
        // PUSH1 back; PUSH1 f; JUMP; f: JUMPDEST; JUMP; back: JUMPDEST; STOP
        ("return address", |_| {
            vec![0x60, 0x07, 0x60, 0x05, 0x56, 0x5b, 0x56, 0x5b, 0x00]
        }),
        ("address that is dropped before a computed jump", |len| {
            vec![0x60, len + 10, 0x5b, 0x50, 0x5f, 0x5b, 0x56]
        }),
        ("address in code that never runs", |len| {
            vec![0x5f, 0x5f, 0xfd, 0x60, len + 10, 0x56]
        }),
        ("address behind a halt at PC 0", |len| {
            vec![0x00, 0x60, len + 10, 0x56]
        }),
        ("address of the metadata", |len| {
            vec![0x60, len, 0x5f, 0x5b, 0x56]
        }),
        ("address of an operand byte", |len| {
            // The `0x01` that the code in the digest stores.
            vec![0x60, len + 36, 0x5f, 0x5b, 0x56]
        }),
        ("number in code with static jumps only", |len| {
            vec![0x60, len + 10, 0x60, 0x05, 0x56, 0x5b, 0x00]
        }),
        ("address in memory, before a computed jump", |len| {
            vec![0x60, len + 10, 0x5f, 0x52, 0x5f, 0x5b, 0x56]
        }),
        ("address of data that a `CODECOPY` loads", |_| {
            // solc puts long constants behind the code. This one starts with the byte of a `JUMPDEST`
            // and is followed by the metadata, so as code it would run into it.
            vec![
                0x60, 0x02, 0x60, 0x09, 0x5f, 0x39, 0x5f, 0x5b, 0x56, 0x5b, 0x5f,
            ]
        }),
        ("code that never runs would run on", |_| {
            vec![0x5f, 0x5f, 0xfd, 0x5b, 0x5f]
        }),
    ];
    for (what, code) in cases {
        let len = code(0).len() as u8;
        assert_is_metadata(&[code(len), tail.clone()].concat(), &tail, what);
    }
}

/// Whether the tail is code depends on how it is reached, never on the bytes in it.
#[test]
fn any_digest_and_any_truncation() {
    for byte in 0..=u8::MAX {
        let digest = [byte; 32];
        let tail = solc_tail(&digest);
        let code = [&[0x5f, 0x5f, 0xfd][..], &tail].concat();
        assert_eq!(split_executable(&code).0.len(), 3, "{byte:02x}");

        // Only a `JUMPDEST` can be jumped to.
        let code = [&[0x60, 13, 0x56][..], &tail].concat();
        let expected = if byte == 0x5b { code.len() } else { 3 };
        assert_eq!(split_executable(&code).0.len(), expected, "{byte:02x}");

        let code = [&[0x5f][..], &tail_that_runs_on(&digest, "solc")].concat();
        for len in 0..=code.len() {
            let (exec, _) = split_executable(&code[..len]);
            assert_eq!(exec.len(), len, "{byte:02x}");
            analyze_bytecode(&code[..len]);
        }
    }
}
