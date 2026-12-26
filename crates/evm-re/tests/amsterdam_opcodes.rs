//! SLOTNUM (EIP-7843) and DUPN, SWAPN, EXCHANGE (EIP-8024), whose length and depth depend on their operand.

mod timing;

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble, format_listing};
use evm_re::opcode::{EvmFork, OpcodeInfo, decode_first, decode_opcode};
use std::time::Duration;
use timing::timed;

fn listing(code: &str) -> Vec<String> {
    let insns = disassemble(&hex::decode(code).unwrap());
    let lines = insns.iter().map(ToString::to_string);
    lines
        .map(|line| line.split_once(": ").unwrap().1.to_owned())
        .collect()
}

/// The section "Assembly/Disassembly" of EIP-8024.
#[test]
fn the_vectors_of_the_eip_disassemble_as_stated() {
    for (code, expected) in [
        ("e680", &["DUPN 17"][..]),
        ("e7db", &["SWAPN 108"]),
        ("e6805b", &["DUPN 17", "JUMPDEST"]),
        ("e75b", &["INVALID_SWAPN", "JUMPDEST"]),
        ("e6605b", &["INVALID_DUPN", "PUSH1 0x5b"]),
        ("e7610000", &["INVALID_SWAPN", "PUSH2 0x0000"]),
        ("e65f", &["INVALID_DUPN", "PUSH0"]),
        ("e89d", &["EXCHANGE 2 3"]),
        ("e82f", &["EXCHANGE 1 19"]),
        ("e850", &["EXCHANGE 14 16"]),
        ("e851", &["EXCHANGE 14 15"]),
        ("e852", &["INVALID_EXCHANGE", "MSTORE"]),
        // Behind the end of the code is a zero.
        ("e6", &["DUPN 145"]),
        ("e7", &["SWAPN 145"]),
        ("e8", &["EXCHANGE 9 16"]),
    ] {
        assert_eq!(listing(code), expected, "{code}");
    }
}

fn first(byte: u8, operand: u8) -> (OpcodeInfo, Instruction) {
    let code = [byte, operand];
    let insn = disassemble(&code).swap_remove(0);
    let info = decode_first(&code).unwrap();
    assert_eq!(insn.opcode, info);
    (info, insn)
}

/// Compares with the functions that EIP-8024 gives to compilers, which go the other way.
#[test]
fn each_depth_has_the_operand_that_compilers_write() {
    for depth in 17..=235u16 {
        let operand = ((depth + 111) % 256) as u8;
        let (info, insn) = first(0xe6, operand);
        assert_eq!(info.dup_depth().map(u16::from), Some(depth));
        assert_eq!(u16::from(info.inputs), depth);
        assert_eq!(info.stack_delta(), 1, "{depth}");
        assert!(info.is_dup() && !info.is_swap() && insn.swapped_depths().is_none());

        let (info, insn) = first(0xe7, operand);
        assert_eq!(info.swap_depth().map(u16::from), Some(depth));
        assert_eq!(u16::from(info.inputs), depth + 1);
        assert_eq!(info.stack_delta(), 0);
        assert!(info.is_swap() && !info.is_dup());
        assert_eq!(insn.swapped_depths(), Some((0, depth.into())));
    }
    let mut pairs = 0;
    for n in 1..=14usize {
        for m in n + 1..=30 - n {
            let (q, r) = if m <= 16 {
                (n - 1, m - 1)
            } else {
                (29 - m, n - 1)
            };
            let (info, insn) = first(0xe8, (16 * q + r) as u8 ^ 143);
            assert_eq!(insn.swapped_depths(), Some((n, m)));
            assert_eq!(usize::from(info.inputs), m + 1);
            assert_eq!(info.stack_delta(), 0);
            assert!(!info.is_swap() && !info.is_dup());
            pairs += 1;
        }
    }
    assert_eq!(pairs, 210);
}

/// "No new `JUMPDEST`s must be created in a given bytecode by the introduction of an instruction and none may be
/// removed": jumps can land where they could before the fork, whatever stands in front.
#[test]
fn operands_never_hide_or_create_a_jumpdest() {
    fn before_the_fork(code: &[u8]) -> Vec<usize> {
        let (mut found, mut pc) = (Vec::new(), 0);
        while let Some(&byte) = code.get(pc) {
            found.extend((byte == 0x5b).then_some(pc));
            pc += decode_opcode(byte)
                .push_len()
                .map_or(1, |len| 1 + usize::from(len));
        }
        found
    }
    let mut allowed = [0; 3];
    for byte in 0xe6..=0xe8 {
        for operand in 0..=255 {
            for before in [&[][..], &[0x60], &[0xe6], &[0xe8, 0x80]] {
                for after in [[0x5b, 0x5b, 0x5b], [0x60, 0x5b, 0x5b], [0xe7, 0x5b, 0x5b]] {
                    let code = [before, &[byte, operand], &after].concat();
                    let insns = disassemble(&code);
                    let cfg = ControlFlowGraph::build(&insns);
                    let found: Vec<_> = cfg.valid_jumpdests.iter().copied().collect();
                    assert_eq!(found, before_the_fork(&code), "{}", hex::encode(&code));
                    let len: usize = insns.iter().map(Instruction::byte_len).sum();
                    assert!(len >= code.len());
                }
            }
            let (info, insn) = first(byte, operand);
            assert_eq!(info.introduced_in(), Some(EvmFork::Amsterdam));
            assert!(!info.is_unknown());
            assert_eq!(info.is_terminator, info.has_invalid_operand());
            assert_eq!(info.is_halting(), info.has_invalid_operand());
            assert_eq!(info.immediate_len == 1, !info.has_invalid_operand());
            if info.has_invalid_operand() {
                assert_eq!((info.inputs, info.outputs), (0, 0));
                assert!(!info.is_dup() && !info.is_swap() && insn.swapped_depths().is_none());
            }
            allowed[usize::from(byte - 0xe6)] += usize::from(info.immediate_len);
        }
    }
    assert_eq!(allowed, [219, 219, 210]);
}

/// Everything that looks for constants in the code asks these.
#[test]
fn an_operand_is_not_a_pushed_constant() {
    for byte in 0xe6..=0xe8 {
        for operand in 0..=255 {
            let (_, insn) = first(byte, operand);
            assert_eq!(insn.imm_as_u64(), None);
            assert_eq!(insn.imm_as_selector4(), None);
            assert_eq!(insn.imm_as_word32(), None);
        }
    }
    // `DUPN 17` in front of a `JUMP` is no static jump to 0x80, and `EXCHANGE 1 4` is none to 0x8c.
    for op in ["e680", "e88c"] {
        let code = format!("{op}56{}5b00", "00".repeat(0x8b));
        let mut code = hex::decode(code).unwrap();
        code[0x80] = 0x5b;
        code[0x8c] = 0x5b;
        let cfg = ControlFlowGraph::build(&disassemble(&code));
        assert!(cfg.blocks[&0].edges.is_empty(), "{op}");
        assert!(cfg.blocks[&0].has_dynamic_jump, "{op}");
    }
}

/// solc 0.8.37 and later compile `block.slotnum` to SLOTNUM. See `fixtures/amsterdam/slot.sol`.
#[test]
fn code_behind_slotnum_is_analyzed() {
    let rows = include_str!("fixtures/amsterdam/slot.txt");
    let mut builds = 0;
    for row in rows.lines().filter(|line| !line.starts_with('#')) {
        let (name, code) = row.rsplit_once(' ').unwrap();
        let code = hex::decode(code).unwrap();
        let (report, insns, cfg) = analyze_bytecode(&code);
        let count = |byte| insns.iter().filter(|i| i.opcode.byte == byte).count();
        assert_eq!(count(0x4b), 3, "{name}");
        for block in cfg.blocks.values() {
            let last = &insns[block.insn_end - 1];
            assert_ne!(last.opcode.name, "SLOTNUM", "{name}");
        }
        // Both are behind SLOTNUM: the slot that `mark` writes, and the event of `log`.
        let slots = report.symbolic.storage_slots;
        let last = slots.iter().find(|slot| slot.slot == "0x0").unwrap();
        let last = serde_json::to_value(last).unwrap();
        assert!(
            last["access"].as_str().unwrap().contains("write"),
            "{name}: {last}"
        );
        let seen = evm_re::keccak256_hex(b"Seen(uint256)");
        let events = report.dispatch.events;
        assert!(events.iter().any(|e| e.topic0 == seen), "{name}");
        builds += 1;
    }
    assert_eq!(builds, 12);
}

/// The opcodes that are still undefined, and an operand that is not allowed, stay what they were.
#[test]
fn neighbours_stay_undefined() {
    for byte in [0x4c, 0x4f, 0xe5, 0xe9, 0xae] {
        assert!(decode_opcode(byte).is_unknown());
        assert_eq!(decode_first(&[byte, 0x80]), Some(decode_opcode(byte)));
    }
    assert_eq!(decode_first(&[]), None);
    // `e75b` fails, so nothing runs into the `JUMPDEST` and the `SELFDESTRUCT` behind it.
    let report = analyze_bytecode(&hex::decode("5f80e75b33ff").unwrap()).0;
    assert_eq!(report.symbolic.selfdestruct_count, 0);
    // A jump gets there. "`600456e65b` executes successfully", says the EIP.
    let report = analyze_bytecode(&hex::decode("600456e65b33ff").unwrap()).0;
    assert_eq!(report.symbolic.selfdestruct_count, 1);
    // `SWAPN` with an operand runs on.
    let report = analyze_bytecode(&hex::decode("5f80e78033ff").unwrap()).0;
    assert_eq!(report.symbolic.selfdestruct_count, 1);
    assert!(!format_listing(&disassemble(&[0xe7, 0x5b])).contains("UNKNOWN"));
}

/// `e75b` hides no `JUMPDEST`, so a jump there runs on into what looks like metadata, and that is code.
#[test]
fn metadata_behind_an_operand_that_is_not_allowed_can_run() {
    let metadata = format!(
        "a264697066735822{}64736f6c63430008270033",
        "1220".to_owned() + &"ff".repeat(32)
    );
    for (code, runs) in [
        // PUSH1 4; JUMP; INVALID_SWAPN; JUMPDEST
        ("600456e75b", true),
        // PUSH1 5; JUMP; SWAPN 17; JUMPDEST; STOP
        ("600556e7805b00", false),
        // PUSH1 4; JUMP; INVALID_SWAPN; JUMPDEST; STOP
        ("600456e75b00", false),
    ] {
        let bytecode = hex::decode(format!("{code}{metadata}")).unwrap();
        let report = analyze_bytecode(&bytecode).0;
        assert_eq!(report.metadata.is_none(), runs, "{code}");
        let end = if runs { bytecode.len() } else { code.len() / 2 };
        assert_eq!(report.exec_len, end, "{code}");
    }
}

/// One of these takes and leaves up to 236 values. 24 KiB of nothing else must not cost
/// more than that factor.
#[test]
fn deep_instructions_everywhere_stay_cheap() {
    for op in [[0xe6, 0x5a], [0xe7, 0x5a], [0xe8, 0x80]] {
        // 250 values, then a loop.
        let mut code = [&[0x5f; 250][..], &[0x5b], &op.repeat(12_000)].concat();
        code.extend([0x60, 250, 0x56]);
        let (report, spent) = timed(|| analyze_bytecode(&code).0);
        assert_eq!(report.instruction_count, 250 + 1 + 12_000 + 2);
        assert!(spent < Duration::from_secs(20), "{op:02x?}: {spent:?}");
    }
}
