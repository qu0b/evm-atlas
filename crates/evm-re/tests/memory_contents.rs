//! What lifted functions read from memory. `execution_oracle` compares it with what is there in a run.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{
    Exit, Function, LiftError, Piece, Program, Value, ValueId, lift, lift_with_calls,
};

const ADD: u8 = 0x01;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const CALLDATACOPY: u8 = 0x37;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
const MCOPY: u8 = 0x5e;
const REVERT: u8 = 0xfd;

/// Numbers are shown as they are, and arguments as `a0`, `a1`, and so on.
fn show(function: &Function, id: ValueId) -> String {
    match function.value(id) {
        Value::Const(word) => {
            let digits = hex::encode(word);
            format!("0x{}", digits.trim_start_matches('0'))
        }
        Value::Op {
            op: CALLDATALOAD,
            args,
        } => match function.value(args[0]) {
            Value::Const(at) if at[..31] == [0; 31] && at[31] >= 4 => {
                format!("a{}", (at[31] - 4) / 32)
            }
            _ => "calldata".into(),
        },
        Value::Hash(data) => format!("keccak({})", bytes(function, data)),
        _ => "?".into(),
    }
}

/// Constant bytes in a row are shown as one string, unless they are a whole word.
fn bytes(function: &Function, data: &[Piece]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut is_part = false;
    for piece in data {
        let (first, end) = (piece.skip.into(), usize::from(piece.skip + piece.len));
        match function.value(piece.value) {
            Value::Const(word) if piece.len < 32 => {
                let digits = hex::encode(&word[first..end]);
                match out.last_mut().filter(|_| is_part) {
                    Some(last) => last.push_str(&digits),
                    None => out.push(digits),
                }
                is_part = true;
                continue;
            }
            _ if piece.len < 32 => {
                let value = show(function, piece.value);
                out.push(format!("{value}[{first}..{end}]"));
            }
            _ => out.push(show(function, piece.value)),
        }
        is_part = false;
    }
    out.join(",")
}

/// Storage writes, logs, and what is returned or reverted with, if that is anything, in the order of the blocks.
fn facts(function: &Function) -> Vec<String> {
    let mut out = Vec::new();
    let data = |data: &Option<Vec<Piece>>| match data {
        Some(data) => bytes(function, data),
        None => "unknown".into(),
    };
    for block in &function.blocks {
        for effect in &block.effects {
            match effect.op {
                SSTORE => {
                    let [slot, value] = [0, 1].map(|n| show(function, effect.args[n]));
                    out.push(format!("{slot} = {value}"));
                }
                0xa0..=0xa4 => out.push(format!("log {}", data(&effect.data))),
                _ => {}
            }
        }
        match &block.exit {
            Exit::Halt {
                op: 0xf3, data: d, ..
            } => out.push(format!("return {}", data(d))),
            Exit::Halt {
                op: REVERT,
                data: d,
                ..
            } if *d != Some(Vec::new()) => out.push(format!("revert {}", data(d))),
            _ => {}
        }
    }
    out
}

fn lifted(code: &[u8], selector: [u8; 4]) -> Function {
    let insns = disassemble(code);
    lift(code, &insns, &ControlFlowGraph::build(&insns), selector).expect("lifts")
}

/// The program that `parts` make up, and its facts.
fn told(parts: &[&[u8]]) -> Vec<String> {
    facts(&lifted(&parts.concat(), [0; 4]))
}

fn argument(n: u8) -> [u8; 3] {
    [0x60, 4 + 32 * n, CALLDATALOAD]
}

/// `MSTORE(at, argument n)`
fn put(at: u8, n: u8) -> Vec<u8> {
    [&argument(n)[..], &[0x60, at, MSTORE]].concat()
}

/// `SSTORE(0, KECCAK256(at, len))`
fn hash(at: u8, len: u8) -> [u8; 7] {
    [0x60, len, 0x60, at, KECCAK256, PUSH0, SSTORE]
}

#[test]
fn compiled_functions_read_what_their_source_says() {
    let error = format!(
        "08c379a0,0x20,0xa,0x{}{}",
        hex::encode("seven only"),
        "0".repeat(44)
    );
    let expected: [(&str, [u8; 4], String); 6] = [
        ("one", [0x32, 0x0f, 0xdc, 0x75], "keccak(a0,0x) = a1".into()),
        (
            "two",
            [0xd0, 0xb9, 0x2d, 0xff],
            "keccak(a1,keccak(a0,0x1)) = a2".into(),
        ),
        ("pair", [0x92, 0x80, 0xbd, 0xdf], "return a1,a0".into()),
        ("moved", [0x67, 0x28, 0x96, 0x77], "log a2,a1".into()),
        (
            "refused",
            [0x66, 0x58, 0xfb, 0xc2],
            format!("revert {error}"),
        ),
        (
            "hashed",
            [0x2b, 0xd3, 0xd5, 0x78],
            "0x2 = keccak(a1,a0)".into(),
        ),
    ];
    let rows = include_str!("fixtures/memory_contents/matrix.txt").lines();
    let mut missing = Vec::new();
    let mut count = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once(' ').expect("label and code");
        let code = hex::decode(code).expect("hex");
        // Legacy code does not check the size of the copy that comes before the event, so the event could be
        // written anywhere. Code from Yul does.
        let copied = facts(&lifted(&code, [0x54, 0xd6, 0x0b, 0x58]));
        let log = if label.contains("via-ir") {
            "log a0,a1"
        } else {
            "log unknown"
        };
        assert!(copied.contains(&log.into()), "{label}: {copied:?}");
        for (name, selector, fact) in &expected {
            let found = facts(&lifted(&code, *selector));
            count += 1;
            // solc 0.4 copies what it hashes in a loop.
            let is_copied = *name == "hashed" && label.contains(" 0.4.");
            let fact = if is_copied { "0x2 = ?" } else { fact };
            if !found.iter().any(|found| found == fact) {
                missing.push(format!("{label} {name}: {found:?}"));
            }
        }
    }
    assert_eq!(count, 16 * 6);
    assert_eq!(missing, [""; 0]);
}

#[test]
fn writes_that_overlap_leave_the_bytes_around_them() {
    // An error with a selector and one argument.
    let error = [&put(0, 0)[..], &put(4, 1), &[0x60, 0x24, PUSH0, REVERT]].concat();
    assert_eq!(told(&[&error]), ["revert a0[0..4],a1"]);
    // One byte in the middle of a word, and the bytes on both sides.
    let byte = [&argument(1)[..], &[0x60, 5, MSTORE8]].concat();
    let whole = told(&[&put(0, 0), &byte, &hash(0, 32)]);
    assert_eq!(whole, ["0x = keccak(a0[0..5],a1[31..32],a0[6..32])"]);
    // Only a part of what is there is read, from two words.
    let part = told(&[&put(0, 0), &put(32, 1), &hash(16, 32)]);
    assert_eq!(part, ["0x = keccak(a0[16..32],a1[0..16])"]);
}

#[test]
fn memory_that_was_never_written_is_zero_and_the_rest_unknown() {
    assert_eq!(told(&[&put(0, 0), &hash(0, 64)]), ["0x = keccak(a0,0x)"]);
    // Nothing but the length is known about a copy.
    let copy = |at, len| [0x60, len, PUSH0, 0x60, at, CALLDATACOPY];
    let copied = told(&[&put(0, 0), &copy(32, 32), &hash(0, 32), &hash(0, 64)]);
    assert_eq!(copied, ["0x = keccak(a0)", "0x = ?"]);
    // It can go anywhere, or be of any length.
    let anywhere = [&argument(1)[..], &argument(2), &[MSTORE]].concat();
    assert_eq!(told(&[&put(0, 0), &anywhere, &hash(0, 32)]), ["0x = ?"]);
    let long = [&argument(1)[..], &[PUSH0, PUSH0, CALLDATACOPY]].concat();
    assert_eq!(told(&[&long, &hash(0, 32)]), ["0x = ?"]);
    // Code can be copied from a place or with a length that is not known, too.
    let code_from = [&[0x60, 32][..], &argument(1), &[PUSH0, 0x39]].concat();
    assert_eq!(told(&[&code_from, &hash(0, 32)]), ["0x = ?"]);
    let unknown_length = [&argument(1)[..], &[PUSH0, KECCAK256, PUSH0, SSTORE]].concat();
    assert_eq!(told(&[&unknown_length]), ["0x = ?"]);
    assert_eq!(told(&[&hash(7, 0)]), ["0x = keccak()"]);
}

#[test]
fn copies_within_memory_keep_what_they_copy() {
    let copy = |to, from, len| [0x60, len, 0x60, from, 0x60, to, MCOPY];
    let words = [put(0, 0), put(32, 1)].concat();
    let moved = told(&[&words, &copy(64, 0, 64), &hash(64, 64)]);
    assert_eq!(moved, ["0x = keccak(a0,a1)"]);
    // Source and target overlap.
    let shifted = told(&[&words, &copy(16, 0, 64), &hash(0, 80)]);
    assert_eq!(shifted, ["0x = keccak(a0[0..16],a0,a1)"]);
}

/// The bytes of the code are known, and those behind it are zero.
#[test]
fn copied_code_is_constant() {
    let copy = |to, from, len| [0x60, len, 0x60, from, 0x60, to, 0x39];
    // The first 5 bytes of the code are the start of this copy, the other 27 stay zero.
    let code = [&copy(0, 0, 5)[..], &[PUSH0, MLOAD, PUSH0, SSTORE]].concat();
    let start = format!("0x = 0x{}{}", hex::encode(&code[..5]), "0".repeat(54));
    assert_eq!(told(&[&code]), [start]);
    let behind = [&copy(0, 200, 32)[..], &[PUSH0, MLOAD, PUSH0, SSTORE]].concat();
    assert_eq!(told(&[&behind]), ["0x = 0x"]);
    // Together with a word that is not constant, it is no constant.
    let mixed = [
        &put(0, 0)[..],
        &copy(0, 0, 5),
        &[PUSH0, MLOAD, PUSH0, SSTORE],
    ]
    .concat();
    assert_eq!(told(&[&mixed]), ["0x = ?"]);
}

/// Vyper finds the function in a table behind the code since 0.3.10, at a place that the selector gives.
#[test]
fn a_jump_table_in_the_code_leads_to_the_function() {
    // CODECOPY(30, 33 + 2 * (selector & 1), 2); JUMP(MLOAD(0))
    let mut code = vec![
        PUSH0,
        CALLDATALOAD,
        0x60,
        0xe0,
        0x1c,
        0x60,
        2,
        0x81,
        0x60,
        1,
        0x16,
    ];
    code.extend([
        0x60, 1, 0x1b, 0x60, 33, ADD, 0x60, 30, 0x39, PUSH0, MLOAD, 0x56,
    ]);
    for value in [7, 8] {
        code.extend([0x5b, 0x60, value, PUSH0, SSTORE]);
    }
    assert_eq!(code.len(), 33);
    code.extend([0, 23, 0, 28]);
    assert_eq!(
        facts(&lifted(&code, [0, 0, 0, 2])),
        ["0x = 0x7", "0x = 0x8"]
    );
    assert_eq!(facts(&lifted(&code, [0, 0, 0, 3])), ["0x = 0x8"]);
    // An entry that is no `JUMPDEST` fails, and one that the input selects is unknown.
    code[34] = 24;
    assert_eq!(facts(&lifted(&code, [0, 0, 0, 2])), [""; 0]);
    let (insns, selector) = (disassemble(&code), [0, 0, 0, 2]);
    code[1] = 0x36;
    let changed = disassemble(&code);
    assert!(lift(&code, &insns, &ControlFlowGraph::build(&insns), selector).is_ok());
    let unknown = lift(
        &code,
        &changed,
        &ControlFlowGraph::build(&changed),
        selector,
    );
    assert!(
        matches!(unknown, Err(LiftError::UnknownJump(_))),
        "{unknown:?}"
    );
}

/// The function `grant(address)` in every compiled Vyper probe, whatever its dispatcher looks like.
#[test]
fn compiled_vyper_functions_are_found_by_their_selector() {
    let rows = include_str!("fixtures/storage/matrix.txt").lines();
    let mut versions = Vec::new();
    for row in rows.filter(|row| row.starts_with("VyperRoleProbe ")) {
        let (label, code) = row.rsplit_once(' ').expect("label and code");
        let code = hex::decode(code).expect("hex");
        if !code
            .windows(4)
            .any(|bytes| bytes == [0x70, 0x28, 0x4d, 0x19])
        {
            continue;
        }
        let function = lifted(&code, [0x70, 0x28, 0x4d, 0x19]);
        let effects = function.blocks.iter().flat_map(|block| &block.effects);
        let slots: Vec<String> = effects
            .filter(|effect| matches!(effect.op, 0x54 | SSTORE))
            .map(|effect| show(&function, effect.args[0]))
            .collect();
        assert!(
            slots.iter().any(|slot| slot.contains("keccak(")),
            "{label}: {slots:?}"
        );
        versions.push(label);
    }
    assert!(
        versions.iter().any(|label| label.contains(" 0.3.10 ")),
        "{versions:?}"
    );
}

#[test]
fn both_arms_of_a_branch_have_to_agree() {
    // The second word is written again if argument 2 is zero.
    let code = |n| {
        let words = [put(0, 0), put(32, 1), argument(2).to_vec()].concat();
        let skip = words.len() as u8 + 3 + 6;
        [
            &words[..],
            &[0x60, skip, JUMPI],
            &put(32, n),
            &[0x5b],
            &hash(0, 64),
        ]
        .concat()
    };
    assert_eq!(told(&[&code(1)]), ["0x = keccak(a0,a1)"]);
    assert_eq!(told(&[&code(3)]), ["0x = ?"]);
}

/// `code`, unless argument 3 is not zero. The target is relative, so this can stand anywhere.
fn skip_if_argument_3(code: &[u8]) -> Vec<u8> {
    // From `PC` to the `JUMPDEST` behind `code`.
    let distance = code.len() as u8 + 3;
    let branch = [0x60, distance, 0x58, ADD, JUMPI];
    [&argument(3)[..], &branch, code, &[0x5b]].concat()
}

/// What is known about a word behind the free pointer, after the pointer was moved and the scratch space was
/// used. `before` runs first, and may set the pointer.
fn behind_pointer(before: &[&[u8]], new_pointer: &[u8]) -> String {
    let load = [0x60, 0x40, MLOAD];
    let code = [
        &before.concat()[..],
        &load,
        &argument(0),
        &[0x81, MSTORE],
        new_pointer,
        &[0x60, 0x40, MSTORE],
        &put(0, 1),
        // KECCAK256(pointer that was used, 32)
        &[0x60, 32, 0x90, KECCAK256, PUSH0, SSTORE],
    ];
    told(&[&code.concat()]).pop().expect("a store")
}

/// solc sets the pointer to a constant, and moves it by the size of each object.
#[test]
fn what_lies_behind_the_free_pointer_is_known_as_long_as_that_is_certain() {
    let load = [0x60, 0x40, MLOAD];
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [&load[..], &[0x60, 64, ADD]].concat();
    // Loops and branches make the pointer unknown, so take one that depends on a branch.
    let grow = |amount: &[u8]| {
        let grown = [amount, &load, &[ADD, 0x60, 0x40, MSTORE]].concat();
        skip_if_argument_3(&grown)
    };
    let small = [&argument(2)[..], &[0x60, 0xff, 0x16]].concat();
    let known = "0x = keccak(a0)";
    let unknown = "0x = ?";
    assert_eq!(behind_pointer(&[&set], &next), known, "it is 0x80");
    assert_eq!(behind_pointer(&[&set, &grow(&small)], &next), known);
    // What is stored after the last load is of no interest.
    assert_eq!(behind_pointer(&[&set, &grow(&small)], &argument(2)), known);

    // The sum can exceed 256 bits and lead anywhere.
    assert_eq!(behind_pointer(&[&set, &grow(&argument(2))], &next), unknown);
    // It was never set, or only on one path.
    let copy = [0x60, 0x80, PUSH0, PUSH0, CALLDATACOPY];
    assert_eq!(behind_pointer(&[&copy], &next), unknown);
    assert_eq!(
        behind_pointer(&[&copy, &skip_if_argument_3(&set)], &next),
        unknown
    );
    // Something else was stored, all of it or in part, or through an address that can be 0x40.
    let store_at = |at: &[u8]| [&argument(2)[..], at, &[MSTORE]].concat();
    for at in [&[0x60, 0x40][..], &[0x60, 0x3f], &argument(1)] {
        assert_eq!(behind_pointer(&[&set, &store_at(at)], &next), unknown);
        assert_eq!(behind_pointer(&[&set, &store_at(at), &set], &next), known);
    }
    // Too low, so the scratch space can overwrite what lies there.
    let low = [0x60, 0x10, 0x60, 0x40, MSTORE];
    assert_ne!(behind_pointer(&[&low, &grow(&small)], &next), known);
}

/// One write to an unknown address does not take away what was certain before it.
#[test]
fn only_loads_behind_an_unknown_write_are_doubted() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let small = [&argument(2)[..], &[0x60, 0xff, 0x16]].concat();
    let grow = [&small[..], &[0x60, 0x40, MLOAD, ADD, 0x60, 0x40, MSTORE]].concat();
    let start = [&set[..], &skip_if_argument_3(&grow)].concat();
    // p = pointer; MSTORE(p, argument 0); MSTORE(0, argument 1); SSTORE(0, KECCAK256(p, 32))
    let hash_behind = [
        &[0x60, 0x40, MLOAD][..],
        &argument(0),
        &[0x81, MSTORE],
        &put(0, 1),
        &[0x60, 32, 0x90, KECCAK256, PUSH0, SSTORE],
    ]
    .concat();
    let anywhere = [&argument(2)[..], &argument(1), &[MSTORE]].concat();
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let found = |parts: &[&[u8]]| told(&[&[&start[..]], parts].concat());
    assert_eq!(found(&[&hash_behind, &hash_behind]), [known, known]);
    let one = found(&[&hash_behind, &anywhere, &hash_behind]);
    assert_eq!(one, [known, unknown]);
    // Until the pointer is set again.
    let again = found(&[&anywhere, &hash_behind, &set, &grow, &hash_behind]);
    assert_eq!(again, [unknown, known]);
}

/// Rounding down is fine as long as 0x80 stays what it is.
#[test]
fn a_pointer_that_is_rounded_down_can_reach_the_scratch_space() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    // pointer = (pointer + small) & ~n
    let round = |n: u8| {
        let small = [&argument(2)[..], &[0x60, 0xff, 0x16]].concat();
        let sum = [&small[..], &[0x60, 0x40, MLOAD, ADD]].concat();
        let mask = [0x60, n, NOT, 0x16, 0x60, 0x40, MSTORE];
        skip_if_argument_3(&[&sum[..], &mask].concat())
    };
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let found = |n| behind_pointer(&[&set, &round(n)], &next);
    for n in [0x1f, 0x3f, 0x7f] {
        assert_eq!(found(n), "0x = keccak(a0)", "{n:#x}");
    }
    // 0x80 becomes 0. The last one is no rounding at all.
    for n in [0xff, 0x80] {
        assert_eq!(found(n), "0x = ?", "{n:#x}");
    }
}

/// A load that reads the pointer on one path and something else on another one gives no pointer.
#[test]
fn what_was_loaded_from_another_address_is_no_pointer() {
    let code = |other: u8| {
        // The address of the load is 0x40, or `other` if argument 3 is zero.
        let address = [
            &[0x60, 0x40][..],
            &skip_if_argument_3(&[0x50, 0x60, other]),
            &[MLOAD],
        ]
        .concat();
        let copy = [0x60, 0x20, PUSH0, 0x60, 0x60, CALLDATACOPY];
        [
            &[0x60, 0x80, 0x60, 0x40, MSTORE][..],
            &copy,
            &address,
            // MSTORE(loaded, argument 0), and then the scratch space.
            &argument(0),
            &[0x81, MSTORE],
            &put(0, 1),
            &[0x60, 32, 0x90, KECCAK256, PUSH0, SSTORE],
        ]
        .concat()
    };
    assert_eq!(told(&[&code(0x40)]), ["0x = keccak(a0)"]);
    assert_eq!(told(&[&code(0x60)]), ["0x = ?"]);
}

/// No access can succeed far behind the pointer, but the pointer itself can be any large number.
#[test]
fn a_pointer_has_no_largest_value() {
    // The pointer grows by less than 2^128, and is never used for an access.
    let large = [&argument(2)[..], &[0x60, 0x80, 0x1c]].concat();
    let grow = [&large[..], &[0x60, 0x40, MLOAD, ADD, 0x60, 0x40, MSTORE]].concat();
    for op in [0x16, 0x06] {
        // The word at 2^40 + 2^20 can be the target of `MSTORE(argument 1 op pointer, argument 0)`.
        let far = [0x65, 1, 0, 0, 0x10, 0, 0];
        let code = [
            &[0x60, 0x80, 0x60, 0x40, MSTORE][..],
            &skip_if_argument_3(&grow),
            &argument(2),
            &far,
            &[MSTORE],
            &argument(0),
            &[0x60, 0x40, MLOAD],
            &argument(1),
            &[op, MSTORE],
            &[&far[..], &[MLOAD, PUSH0, SSTORE]].concat(),
        ];
        assert_ne!(told(&code), ["0x = a2"], "{op:#x}");
    }
}

#[test]
fn code_that_was_cut_off_or_is_huge_is_no_problem() {
    let rows = include_str!("fixtures/memory_contents/matrix.txt").lines();
    let row = rows.last().and_then(|row| row.rsplit_once(' '));
    let code = hex::decode(row.expect("a row").1).expect("hex");
    for len in (0..code.len()).step_by(3) {
        let insns = disassemble(&code[..len]);
        let cfg = ControlFlowGraph::build(&insns);
        let _ = lift(&code[..len], &insns, &cfg, [0xd0, 0xb9, 0x2d, 0xff]);
        let _ = lift_with_calls(&code[..len], &insns, &cfg, [0x2b, 0xd3, 0xd5, 0x78]);
    }
    // Offsets and lengths next to every limit, for all that reads or writes memory.
    let huge: [&[u8]; 7] = [
        &[PUSH0],
        &[0x60, 0xff],
        &[0x65, 1, 0, 0, 0, 0, 0],
        &[0x67, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[PUSH0, 0x19],
        &[0x60, 0x40, MLOAD, 0x60, 1, 0x90, 0x03],
    ];
    for op in [
        0x20, 0x37, 0x51, 0x52, 0x53, 0x5e, 0xa0, 0xf0, 0xf1, 0xf4, 0xf3, 0xfd,
    ] {
        for a in huge {
            for b in huge {
                let code = [
                    &[b, a].concat().repeat(4)[..],
                    &[op],
                    &[a, b].concat(),
                    &[MSTORE, op],
                ];
                let code = code.concat();
                let insns = disassemble(&code);
                let cfg = ControlFlowGraph::build(&insns);
                let program: Program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
                assert_eq!(program.functions.len(), 1);
            }
        }
    }
}
