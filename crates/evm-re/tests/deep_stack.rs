//! What a check proves holds for the value that was checked, wherever DUPN, SWAPN, and EXCHANGE put it.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as usize % n
    }
}

/// Moves values with one random instruction, in `code` and in `stack`, whose last value is the top.
fn shuffle(rng: &mut Rng, code: &mut Vec<u8>, stack: &mut Vec<usize>, deep: bool) {
    let top = stack.len() - 1;
    match rng.below(if deep { 5 } else { 2 }) {
        0 => {
            let n = 1 + rng.below(16);
            code.push(0x7f + n as u8);
            stack.push(stack[top + 1 - n]);
        }
        1 => {
            let n = 1 + rng.below(16);
            code.push(0x8f + n as u8);
            stack.swap(top, top - n);
        }
        2 => {
            let n = 17 + rng.below(4);
            code.extend([0xe6, (n + 111) as u8]);
            stack.push(stack[top + 1 - n]);
        }
        3 => {
            let n = 17 + rng.below(4);
            code.extend([0xe7, (n + 111) as u8]);
            stack.swap(top, top - n);
        }
        _ => {
            let n = 1 + rng.below(8);
            let m = n + 1 + rng.below(8);
            code.extend([0xe8, (16 * (n - 1) + m - 1) as u8 ^ 143]);
            stack.swap(top - n, top - m);
        }
    }
}

/// Loads 24 words of call data, checks that one is below 5, and reads slot `0x40 + word` for one. Returns the code, and
/// whether the word that was checked is the one that is used.
fn program(rng: &mut Rng, deep: bool) -> (Vec<u8>, bool) {
    let mut code = Vec::new();
    for word in 0..24 {
        code.extend([
            0x61,
            ((word * 32 + 4) >> 8) as u8,
            (word * 32 + 4) as u8,
            0x35,
        ]);
    }
    let mut stack: Vec<usize> = (0..24).collect();
    let moves = |rng: &mut Rng, code: &mut Vec<u8>, stack: &mut Vec<usize>| {
        for _ in 0..rng.below(10) {
            shuffle(rng, code, stack, deep);
        }
    };
    moves(rng, &mut code, &mut stack);
    // PUSH1 5; DUPn; LT
    let n = 1 + rng.below(6);
    let checked = stack[stack.len() - n];
    code.extend([0x60, 5, 0x80 + n as u8, 0x10]);
    // The flag is a value like any other: move it around and back.
    if deep && rng.below(2) == 0 {
        code.extend([0xe7, 0x80, 0xe7, 0x80]);
    }
    let ok = code.len() + 9;
    code.extend([
        0x61,
        (ok >> 8) as u8,
        ok as u8,
        0x57,
        0x60,
        0,
        0x60,
        0,
        0xfd,
        0x5b,
    ]);
    moves(rng, &mut code, &mut stack);
    // Mostly the checked word, if it can be reached.
    let near = (1..=16).find(|n| stack[stack.len() - n] == checked);
    let n = near
        .filter(|_| rng.below(3) > 0)
        .unwrap_or(1 + rng.below(16));
    let used = stack[stack.len() - n];
    code.extend([0x7f + n as u8, 0x60, 0x40, 0x01, 0x54, 0x00]);
    (code, used == checked)
}

/// How many programs use another word without and with a slot in the report, and the checked word likewise.
fn count(deep: bool) -> [usize; 4] {
    let mut rng = Rng(9);
    let mut seen = [0; 4];
    for _ in 0..3_000 {
        let (code, same) = program(&mut rng, deep);
        let report = analyze_bytecode(&code).0;
        let claimed = !report.symbolic.storage_slots.is_empty();
        seen[2 * usize::from(same) + usize::from(claimed)] += 1;
        assert!(
            same || !claimed,
            "{} {:?}",
            hex::encode(&code),
            report.symbolic.storage_slots
        );
    }
    seen
}

#[test]
fn bounds_follow_the_value_that_was_checked() {
    for deep in [false, true] {
        let [other, claimed, missed, found] = count(deep);
        assert_eq!((claimed, missed), (0, 0), "{deep}");
        assert!(other > 500 && found > 1_000, "{deep}: {other} {found}");
    }
}

/// `EXCHANGE` says nothing about the type of what it moves, and nothing about the values between.
#[test]
fn a_value_that_was_exchanged_keeps_its_type() {
    let declared = |moves: &str| {
        // A function in the manner of solc: sload(0) & (2^160 - 1), then `moves`, then the value is used.
        let address = format!("5f54 73{} 16", "ff".repeat(20));
        let code = format!(
            "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 610017 57 5f5ffd 5b {address} {moves} 33 14 5f 52 00"
        );
        let code = hex::decode(code.replace(' ', "")).unwrap();
        let (names, report) = (BTreeMap::new(), analyze_bytecode(&code).0);
        let skeleton = emit_solidity_skeleton_with_code(&code, &report, &names, &names);
        let slot = skeleton.lines().find(|line| line.contains(" slot_0;"));
        slot.expect("a variable at slot 0").trim().to_owned()
    };
    let plain = declared("");
    assert!(plain.starts_with("address internal"), "{plain}");
    for moves in [
        // PUSH1 7; PUSH1 8; EXCHANGE 1 2 puts the value above the 7; POP; SWAP1; POP
        "6007 6008 e88e 50 90 50",
        // PUSH1 7; PUSH1 8; PUSH1 9; EXCHANGE 1 2 swaps the 7 and the 8 above the value; three POPs
        "6007 6008 6009 e88e 50 50 50",
        // PUSH1 7; EXCHANGE 1 2 swaps the value with what is below, and back
        "6007 e88e e88e 50",
    ] {
        assert_eq!(declared(moves), plain, "{moves}");
    }
}

/// The key of a mapping has the type of the value that is hashed, also if `EXCHANGE` has moved it.
#[test]
fn a_key_that_was_exchanged_keeps_its_type() {
    let declared = |moves: &str| {
        // A function in the manner of solc: caller(), then `moves`, then sload(keccak256(caller . 3)) is used.
        let code = format!(
            "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 610017 57 5f5ffd 5b 33 {moves} 5f52 6003 6020 52
             6040 5f 20 54 6001 01 5f 52 6020 5f f3"
        );
        let code: String = code.split_whitespace().collect();
        let code = hex::decode(code).unwrap();
        let (names, report) = (BTreeMap::new(), analyze_bytecode(&code).0);
        let skeleton = emit_solidity_skeleton_with_code(&code, &report, &names, &names);
        let mapping = skeleton
            .lines()
            .find(|line| line.contains("mapping_slot_3;"));
        mapping.expect("a mapping at slot 3").trim().to_owned()
    };
    let plain = declared("");
    assert!(plain.starts_with("mapping(address =>"), "{plain}");
    // PUSH1 7; PUSH1 8; EXCHANGE 1 2 puts the value above the 7; POP; SWAP1; POP
    assert_eq!(declared("6007 6008 e88e 50 90 50"), plain);
}

/// `DUPN`, `SWAPN`, and `EXCHANGE` fail with an operand that would hide a `JUMPDEST`, so nothing runs behind them.
#[test]
fn code_behind_an_invalid_operand_shows_no_types() {
    let declared = |between: &str| {
        // A function in the manner of solc that returns sload(0) if there is call data. If there is none, `between`
        // decides whether it returns caller() and compares sload(0) with it as an address.
        let address = format!("5f54 73{} 16", "ff".repeat(20));
        let code = format!(
            "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 610017 57 5f5ffd
             5b 6004 35 610025 57 {between} 5b 61002e 56 5b 5f54 5f52 6020 5f f3
             5b {address} 33 14 50 33 5f52 6020 5f f3"
        );
        let code: String = code.split_whitespace().collect();
        let code = hex::decode(code).unwrap();
        let (names, report) = (BTreeMap::new(), analyze_bytecode(&code).0);
        let skeleton = emit_solidity_skeleton_with_code(&code, &report, &names, &names);
        let line = |what: &str| {
            let mut lines = skeleton.lines().map(str::trim);
            let line = lines.find(|line| line.contains(what));
            line.unwrap_or_else(|| panic!("no {what} in {skeleton}"))
                .to_owned()
        };
        (line("aabbccdd("), line(" slot_0;"))
    };
    // INVALID fails, too, and a second JUMPDEST does not.
    let (fails, goes_on) = (declared("fe"), declared("5b"));
    assert_ne!(fails.0, goes_on.0, "the result has to show");
    assert_ne!(fails.1, goes_on.1, "the variable has to show");
    for (name, byte) in [("DUPN", "e6"), ("SWAPN", "e7"), ("EXCHANGE", "e8")] {
        assert_eq!(declared(byte), fails, "{name}");
    }
}
