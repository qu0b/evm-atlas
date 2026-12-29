//! What lifted functions read from memory. `execution_oracle` compares it with what is there in a run.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{
    Copied, Data, Exit, Function, LiftError, Piece, Program, Rest, Value, ValueId, lift,
    lift_with_calls,
};

const ADD: u8 = 0x01;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const RETURNDATACOPY: u8 = 0x3e;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
const GAS: u8 = 0x5a;
const MCOPY: u8 = 0x5e;
const RETURN: u8 = 0xf3;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

fn constant(function: &Function, id: ValueId) -> Option<&[u8; 32]> {
    match function.value(id) {
        Value::Const(word) => Some(word),
        _ => None,
    }
}

/// Numbers are shown as they are, and arguments as `a0`, `a1`, and so on.
fn show(function: &Function, id: ValueId) -> String {
    if let Some(word) = constant(function, id) {
        return format!("0x{}", hex::encode(word).trim_start_matches('0'));
    }
    match function.value(id) {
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
        Value::Op {
            op: CALLDATASIZE, ..
        } => "size".into(),
        Value::Result { block, pc } => {
            let mut effects = function.blocks[*block].effects.iter();
            match effects.find(|effect| effect.pc == *pc).map(|e| e.op) {
                Some(RETURNDATASIZE) => "returned".into(),
                _ => "?".into(),
            }
        }
        _ => "?".into(),
    }
}

/// Constant bytes in a row are shown as one string, unless they are a whole word.
fn bytes(function: &Function, data: &[Piece]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut is_part = false;
    for piece in data {
        let (first, end) = (piece.skip.into(), usize::from(piece.skip + piece.len));
        match constant(function, piece.value) {
            Some(word) if piece.len < 32 => {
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

/// The same with `copy(operands)` for the bytes of a copy, `padding` for what fills its last word, and `unknown`
/// for the rest.
fn all_bytes(function: &Function, data: &Data) -> String {
    let mut out = bytes(function, &data.pieces);
    let mut copy = |by: Copied| {
        let mut effects = function.blocks[by.block].effects.iter();
        let copy = effects.find(|effect| effect.pc == by.pc).expect("a copy");
        let args: Vec<String> = copy.args.iter().map(|&id| show(function, id)).collect();
        let name = match copy.op {
            CALLDATACOPY => "calldata",
            0x39 => "code",
            0x3c => "extcode",
            RETURNDATACOPY => "returndata",
            MCOPY => "memory",
            op => panic!("{op:#x} is no copy"),
        };
        // Where it goes to is of no interest.
        let from = &args[if copy.op == 0x3c { 2 } else { 1 }..];
        out += if out.is_empty() { "" } else { "," };
        out += &format!("{name}({})", from.join(","));
    };
    match data.rest {
        Rest::Nothing => {}
        Rest::Copied(by) => copy(by),
        Rest::Padded(by) => {
            copy(by);
            out += ",padding";
        }
        Rest::Unknown if out.is_empty() => out += "unknown",
        Rest::Unknown => out += ",unknown",
    }
    out
}

/// Storage writes, logs, and what is returned or reverted with, if that is anything, in the order of the blocks.
fn facts(function: &Function) -> Vec<String> {
    let mut out = Vec::new();
    let data = |data: &Option<Data>| all_bytes(function, data.as_ref().expect("reads memory"));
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
            } if *d != Some(Data::default()) => out.push(format!("revert {}", data(d))),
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

/// `mstore(at, value)`
fn put_byte(at: u8, value: u8) -> [u8; 5] {
    [0x60, value, 0x60, at, MSTORE]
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
        // A text of unknown length is copied to memory first, and then the event is written behind it.
        let copied = facts(&lifted(&code, [0x54, 0xd6, 0x0b, 0x58]));
        let is_right = |fact: &String| ["log a0,a1", "log unknown"].contains(&fact.as_str());
        let mut logs = copied.iter().filter(|fact| fact.starts_with("log"));
        assert!(logs.next().is_some_and(is_right), "{label}: {copied:?}");
        for (name, selector, fact) in &expected {
            let found = facts(&lifted(&code, *selector));
            count += 1;
            // solc 0.4 copies what it encoded once more, in a loop, and hashes the copy.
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
    // Nothing but the length is known about what another contract returned.
    let copy = |at, len| [0x60, len, PUSH0, 0x60, at, RETURNDATACOPY];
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

/// Behind the calldata there are zeros for a copy as for `CALLDATALOAD`.
#[test]
fn copied_calldata_is_what_a_load_would_give() {
    let found = |from: &[u8], len: u8| {
        let copy = [&[0x60, len], from, &[PUSH0, CALLDATACOPY]].concat();
        told(&[&copy, &hash(0, len)]).remove(0)
    };
    assert_eq!(found(&[0x60, 4], 64), "0x = keccak(a0,a1)");
    assert_eq!(found(&[0x60, 36], 40), "0x = keccak(a1,a2[0..8])");
    // The first four bytes are the selector. Only they are the same in every call.
    assert_eq!(found(&[PUSH0], 3), "0x = keccak(000000)");
    assert_eq!(found(&[PUSH0], 4), "0x = keccak(00000000)");
    assert_eq!(found(&[PUSH0], 32), "0x = keccak(00000000,calldata[4..32])");
    assert_eq!(found(&[0x60, 1], 3), "0x = keccak(calldata[0..3])");
    // solc and Vyper clear memory like this.
    assert_eq!(found(&[CALLDATASIZE], 64), "0x = keccak(0x,0x)");
    // One word can come from any place. For a second one, the sum could start at 0 again, but no copy does.
    let place = argument(1);
    assert_eq!(found(&place, 32), "0x = keccak(calldata)");
    assert_eq!(found(&place, 20), "0x = keccak(calldata[0..20])");
    assert_eq!(found(&place, 33), "0x = ?");
    let last = [PUSH0, 0x19];
    assert_eq!(found(&last, 33), "0x = ?");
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

/// A word of which only a part is known has another value for whoever loads it, and the part stays what it is.
#[test]
fn a_load_does_not_hide_what_is_known_about_a_part() {
    // staticcall(gas(), 1, 0, 0, 0, 32); mstore8(0, a0); mload(0)
    let returned = [
        0x60, 32, PUSH0, PUSH0, PUSH0, 0x60, 1, 0x5a, STATICCALL, 0x50,
    ];
    let part = [&argument(0)[..], &[PUSH0, MSTORE8]].concat();
    let load = [PUSH0, MLOAD, 0x50];
    let known = told(&[&returned, &part, &load, &hash(0, 1)]);
    assert_eq!(known, ["0x = keccak(a0[31..32])"]);
}

/// All bytes of a copy have an address, so the second word is not at the start of memory, wherever the first one is.
#[test]
fn a_copy_to_an_unknown_place_does_not_go_around() {
    // calldatacopy(a3, 4, 64); write; sstore(0, keccak(a3 + from, 32))
    let copy = [&[0x60, 64, 0x60, 4][..], &argument(3), &[CALLDATACOPY]].concat();
    let hashed = |write: &[u8], from: u8| {
        let at = [&argument(3)[..], &[0x60, from, ADD]].concat();
        let hash = [&[0x60, 32][..], &at, &[KECCAK256, PUSH0, SSTORE]].concat();
        told(&[&copy, write, &hash]).remove(0)
    };
    let first_word = put(0, 2);
    assert_eq!(hashed(&first_word, 32), "0x = keccak(a1)");
    // The first one can be there, and the second one begins at 32 then.
    let second_word = [&argument(2)[..], &[0x60, 32, MSTORE8]].concat();
    for (write, from, word) in [(&first_word, 0, "a0"), (&second_word, 32, "a1")] {
        let found = hashed(write, from);
        assert!(!found.contains(word), "{found}");
    }
}

/// What is left of a word begins right behind the bytes that were written over.
#[test]
fn the_rest_of_a_word_has_an_address_of_its_own() {
    // mstore(a3, a0); mstore8(a3, a1); mstore8(at, a2); sstore(0, keccak(a3 + 1, 31))
    let byte = |n: u8, at: &[u8]| [&argument(n)[..], at, &[MSTORE8]].concat();
    let word = [&argument(0)[..], &argument(3), &[MSTORE]].concat();
    let start = [word, byte(1, &argument(3))].concat();
    let rest = [&argument(3)[..], &[0x60, 1, ADD]].concat();
    let hash = [&[0x60, 31][..], &rest, &[KECCAK256, PUSH0, SSTORE]].concat();
    let left = |at: u8| told(&[&start, &byte(2, &[0x60, at]), &hash]).remove(0);
    assert_eq!(left(0), "0x = keccak(a0[1..32])");
    // This is its first byte if a3 is 0.
    assert!(!left(1).contains("a0"), "{}", left(1));
}

/// `STATICCALL(gas, address(1), at, len, 0, 0)` without its result.
fn call(at: &[u8], len: &[u8]) -> Vec<u8> {
    let target = [0x60, 1, 0x5a, STATICCALL, 0x50];
    [&[PUSH0, PUSH0], len, at, &target].concat()
}

/// All that was returned, copied behind `at`.
fn copy_returned(at: &[u8]) -> Vec<u8> {
    [&[RETURNDATASIZE, PUSH0], at, &[RETURNDATACOPY]].concat()
}

#[test]
fn a_proxy_passes_on_calldata_and_what_it_got_back() {
    // calldatacopy(0, 0, calldatasize()); delegatecall(gas(), 1, 0, calldatasize(), 0, 0)
    let code = [
        &[CALLDATASIZE, PUSH0, PUSH0, CALLDATACOPY][..],
        &[PUSH0, PUSH0, CALLDATASIZE, PUSH0, 0x60, 1, 0x5a],
        &[DELEGATECALL],
        &copy_returned(&[PUSH0]),
        // if (failed) revert(0, returndatasize()); return(0, returndatasize())
        &[0x60, 6, 0x58, ADD, JUMPI, RETURNDATASIZE, PUSH0, REVERT],
        &[0x5b, RETURNDATASIZE, PUSH0, RETURN],
    ]
    .concat();
    let function = lifted(&code, [0; 4]);
    let mut found = facts(&function);
    found.sort();
    let all = "returndata(0x,returned)";
    assert_eq!(found, [format!("return {all}"), format!("revert {all}")]);
    let effects = function.blocks.iter().flat_map(|block| &block.effects);
    let mut calls = effects.filter(|effect| effect.op == DELEGATECALL);
    let passed = calls.next().and_then(|call| call.data.as_ref());
    let passed = all_bytes(&function, passed.expect("known data"));
    assert_eq!(passed, "calldata(0x,size)");
}

#[test]
fn a_copy_of_unknown_length_is_only_known_as_a_whole() {
    let revert = |at: u8, len: &[u8]| [len, &[0x60, at, REVERT]].concat();
    let copy = |at: u8, len: &[u8]| [len, &[PUSH0, 0x60, at, CALLDATACOPY]].concat();
    let length = argument(0);
    let longer = |by: u8| [&length[..], &[0x60, by, ADD]].concat();
    let copied = copy(4, &length);
    let known = "revert calldata(0x,a0)";
    assert_eq!(told(&[&copied, &revert(4, &length)]), [known]);
    // With what stands before it, whether that is a number, or zero because nothing was written.
    let whole = told(&[&put(0, 1), &copied, &revert(0, &longer(4))]);
    assert_eq!(whole, ["revert a1[0..4],calldata(0x,a0)"]);
    let zeros = told(&[&copied, &revert(0, &longer(4))]);
    assert_eq!(zeros, ["revert 00000000,calldata(0x,a0)"]);
    // Another length, another start, or a part of it.
    for (at, len) in [
        (4, longer(1)),
        (4, argument(1).to_vec()),
        (4, vec![0x60, 1]),
        (3, length.to_vec()),
        (5, length.to_vec()),
        (0, longer(3)),
    ] {
        let found = told(&[&copied, &revert(at, &len)]);
        assert_eq!(found, ["revert unknown"], "{at} {len:?}");
    }
    // What comes later can write over it, or stay in front of it.
    let anywhere = [&argument(1)[..], &argument(2), &[MSTORE]].concat();
    let one = [&argument(1)[..], &[0x60, 4, MSTORE8]].concat();
    let second = copy(2, &argument(1));
    for (change, start) in [
        (&anywhere, ""),
        (&one, "a1[31..32],"),
        (&second, ""),
        (&put(100, 1), ""),
    ] {
        let found = told(&[&copied, change, &revert(4, &length)]);
        assert_eq!(found, [format!("revert {start}unknown")], "{change:?}");
    }
    let before = [&argument(1)[..], &[0x60, 3, MSTORE8]].concat();
    assert_eq!(told(&[&copied, &before, &revert(4, &length)]), [known]);
    // On one path only, or by another copy on the other one.
    let maybe = skip_if_argument_3(&copied);
    let again = skip_if_argument_3(&copied);
    for paths in [[&maybe[..], &[]], [&copied, &again]] {
        let found = told(&[paths[0], paths[1], &revert(4, &length)]);
        assert_eq!(found, ["revert unknown"]);
    }
    // An event is only there once.
    let log = [&length[..], &[0x60, 4, 0xa0, 0]].concat();
    for paths in [[&maybe[..], &[]], [&copied, &again]] {
        assert_eq!(told(&[paths[0], paths[1], &log])[0], "log unknown");
    }
}

/// Each call has other return data, but what was copied stays.
#[test]
fn the_size_of_the_return_data_lasts_until_the_next_call() {
    let revert = [RETURNDATASIZE, 0x60, 0x80, REVERT];
    let copied = copy_returned(&[0x60, 0x80]);
    let call = call(&[PUSH0], &[PUSH0]);
    let known = "revert returndata(0x,returned)";
    assert_eq!(told(&[&call, &copied, &revert]), [known]);
    let twice = told(&[&call, &copied, &call, &revert]);
    assert_eq!(twice, ["revert unknown"]);
    let one_path = told(&[&call, &copied, &skip_if_argument_3(&call), &revert]);
    assert_eq!(one_path, ["revert unknown"]);
    // The old size is still on the stack.
    let kept = [
        &call[..],
        &[RETURNDATASIZE],
        &copied,
        &call,
        &[0x60, 0x80, REVERT],
    ];
    assert_eq!(told(&kept), [known]);
    // There is none before the first call, so optimized code uses it as zero.
    let zero = told(&[&put(0, 0), &[0x60, 32, RETURNDATASIZE, REVERT]]);
    assert_eq!(zero, ["revert a0"]);
}

/// What a function that is called writes counts, and so do its own calls.
#[test]
fn a_function_between_a_copy_and_its_use_can_change_it() {
    // Copies calldata of this length to 0x80, calls a function with this body, and reverts with the copy.
    let around = |length: &[u8], body: &[u8]| {
        let copy = [length, &[PUSH0, 0x60, 0x80, CALLDATACOPY]].concat();
        let start = [&call(&[PUSH0], &[PUSH0])[..], &copy].concat();
        let end = [length, &[0x60, 0x80, REVERT]].concat();
        let back = start.len() as u8 + 5;
        let function = back + 1 + end.len() as u8;
        let jump = [0x60, back, 0x60, function, 0x56, 0x5b];
        let code = [&start[..], &jump, &end, &[0x5b], body, &[0x56]].concat();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
        assert_eq!(program.functions.len(), 2);
        facts(&program.functions[0])
    };
    let told_with_argument = |body: &[u8]| around(&argument(0), body);
    let known = "revert calldata(0x,a0)";
    assert_eq!(told_with_argument(&put(0x60, 0)), [known]);
    // The caller knows what the function wrote there.
    assert_eq!(
        told_with_argument(&put(0x61, 0)),
        ["revert a0[31..32],unknown"]
    );
    let anywhere = [&argument(0)[..], &argument(1), &[MSTORE]].concat();
    assert_eq!(told_with_argument(&anywhere), ["revert unknown"]);
    // The function may have called something, so the size of the return data can be another one.
    let returned = around(&[RETURNDATASIZE], &call(&[PUSH0], &[PUSH0]));
    assert_eq!(returned, ["revert unknown"]);
}

/// `end = f(argument 1, argument 0); between; log0(argument 1, end - argument 1)`, where `body` finds the return
/// address, `argument 1`, and `argument 0` on the stack and has to leave the first one and the result.
fn encoded(body: &[u8], between: &[u8]) -> String {
    let log = [&argument(1)[..], &[0x90, 0x03], &argument(1), &[0xa0, 0]].concat();
    let back = 5 + argument(0).len() + argument(1).len();
    let function = back + 1 + between.len() + log.len();
    let code = [
        &[0x61, 0, back as u8 + 2][..],
        &argument(1),
        &argument(0),
        &[0x61, 0, function as u8 + 2, 0x56, 0x5b],
        between,
        &log,
        &[0x5b],
        body,
        &[0x56],
    ]
    .concat();
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
    assert_eq!(program.functions.len(), 2);
    facts(&program.functions[0]).remove(0)
}

#[test]
fn a_caller_knows_what_an_encoding_function_wrote() {
    // mstore(p, x); mstore(p + 32, 5); return p + 64
    let encode = [
        0x81, MSTORE, 0x60, 5, 0x81, 0x60, 32, ADD, MSTORE, 0x60, 64, ADD, 0x90,
    ];
    assert_eq!(encoded(&encode, &[]), "log a0,0x5");
    // The end is not what it seems, or only sometimes.
    let mut longer = encode;
    longer[10] = 65;
    assert_eq!(encoded(&longer, &[]), "log a0,0x5,unknown");
    let maybe = [
        &encode[..12],
        &skip_if_argument_3(&[0x60, 32, 0x90, 0x03]),
        &encode[12..],
    ]
    .concat();
    assert_eq!(encoded(&maybe, &[]), "log a0,0x5,unknown");
    // One of the words is only written sometimes.
    let write = [0x60, 5, 0x81, 0x60, 32, ADD, MSTORE];
    let partly = [&encode[..2], &skip_if_argument_3(&write), &encode[9..]].concat();
    assert_eq!(encoded(&partly, &[]), "log a0,unknown");
    // Something else is written over it, by the caller or by the function itself.
    let anywhere = [&argument(2)[..], &argument(3), &[MSTORE]].concat();
    assert_eq!(encoded(&encode, &anywhere), "log unknown");
    let itself = [&encode[..9], &anywhere, &encode[9..]].concat();
    assert_eq!(encoded(&itself, &[]), "log unknown");
}

/// Long expressions and many writes in a function are dropped.
#[test]
fn what_is_known_about_a_function_has_a_limit() {
    // Drop the address, and add to the value again and again.
    let deep = [
        &[0x90, 0x50][..],
        &[CALLDATASIZE, ADD].repeat(9_000),
        &[0x90],
    ]
    .concat();
    assert_eq!(encoded(&deep, &[]), "log unknown");
    let write = |n: u8| [0x80, 0x82, 0x60, n, ADD, MSTORE];
    let many = |count: u8| {
        let writes: Vec<u8> = (1..=count).rev().flat_map(write).collect();
        // mstore(p, x); return p + 32
        let end = [0x81, MSTORE, 0x60, 32, ADD, 0x90];
        encoded(&[&writes[..], &end].concat(), &[])
    };
    assert_eq!(many(40), "log a0");
    // Whatever is behind any argument may have changed then, but what it holds in the end is still known.
    assert_eq!(many(200), "log a0");
}

/// A function that writes to more places than its caller keeps apart may have written anywhere.
#[test]
fn a_caller_forgets_what_one_of_many_writes_may_have_hit() {
    // [return address, p]: mstore(p + 32 * n, gas()) for the numbers from 1 on
    let found = |count: u16, at: u16| {
        let write = |n: u16| {
            let [high, low] = (32 * n).to_be_bytes();
            [GAS, 0x81, 0x61, high, low, ADD, MSTORE]
        };
        let body = [(1..=count).flat_map(write).collect(), vec![0x50]].concat();
        told_with(&[&body], |function| {
            let [high, low] = at.to_be_bytes();
            let set = [&argument(0)[..], &[0x61, high, low, MSTORE]].concat();
            let call = called(function[0], &[0x61, 0x10, 0]);
            [&set[..], &call, &[0x61, high, low], &LOG_WORD].concat()
        })
    };
    for count in [1, 64, 65, 200] {
        // The first and the last one that it writes.
        for n in [1, count] {
            let at = 0x1000 + 32 * n;
            assert_eq!(found(count, at), ["log unknown"], "{n} of {count}");
        }
        // Next to them, which only a caller that knows all places can tell.
        let is_listed = count <= 64;
        let expected = if is_listed { "log a0" } else { "log unknown" };
        for at in [0x1000, 0x1000 + 32 * (count + 1)] {
            assert_eq!(found(count, at), [expected], "{at:#x} with {count}");
        }
    }
}

/// A write to an address that a function returned leaves what is certainly somewhere else.
#[test]
fn an_address_that_was_returned_is_as_good_as_any_other() {
    // 0x200 + (argument 1 & 0xff)
    let other = [&argument(1)[..], &[0x60, 0xff, 0x16, 0x61, 2, 0, ADD]].concat();
    // mstore(other, argument 0); mstore(f(), argument 2); log0(other, 32)
    let found = |returned: &[u8]| {
        let body = [returned, &[0x90]].concat();
        told_with(&[&body], |function| {
            let set = [&argument(0)[..], &other, &[MSTORE]].concat();
            let write = [&argument(2)[..], &[0x90, MSTORE]].concat();
            let call = called(function[0], &[]);
            [&set[..], &call, &write, &other, &LOG_WORD].concat()
        })
    };
    assert_eq!(found(&[0x60, 0x80]), ["log a0"]);
    // This word would end behind the first byte that the other one can have.
    assert_eq!(found(&[0x61, 1, 0xe1]), ["log unknown"]);
    assert_eq!(found(&argument(3)), ["log unknown"]);
}

/// Calls the function at `at`. `args` pushes what it is called with, the first one last.
fn called(at: usize, args: &[u8]) -> Vec<u8> {
    // From `PC` to the last byte.
    let back = args.len() as u8 + 6;
    let jump = [0x61, (at >> 8) as u8, at as u8, 0x56, 0x5b];
    [&[0x60, back, 0x58, ADD][..], args, &jump].concat()
}

/// What the code does that `main` makes of the addresses of these functions.
fn told_with(functions: &[&[u8]], main: impl Fn(&[usize]) -> Vec<u8>) -> Vec<String> {
    let mut code = vec![0x61, 0, 0, 0x56];
    let mut at = Vec::new();
    for body in functions {
        at.push(code.len());
        code.extend([&[0x5b][..], body, &[0x56]].concat());
    }
    let start = code.len() as u16;
    code[1..3].copy_from_slice(&start.to_be_bytes());
    code.extend([&[0x5b][..], &main(&at), &[0x00]].concat());
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
    assert_eq!(program.functions.len(), functions.len() + 1);
    facts(&program.functions[0])
}

/// `log0(at, 32)` for the address on the stack.
const LOG_WORD: [u8; 4] = [0x60, 32, 0x90, 0xa0];

/// A function that loads a word tells its caller where that was, but not if it may have been written over before. In the
/// second turn of a loop it is what the first one wrote, and nothing else about the function looks different then.
#[test]
fn a_function_returns_what_was_in_memory_only_if_it_loads_first() {
    // mstore(0x80, argument 0); mstore(0, 0x80); log0(f(), 32)
    let found = |body: &[u8]| {
        let start = [&argument(0)[..], &[0x60, 0x80, MSTORE], &put_byte(0, 0x80)].concat();
        let mut told = told_with(&[body], |at| {
            [&start[..], &called(at[0], &[]), &LOG_WORD].concat()
        });
        told.remove(0)
    };
    let (load, write, swap) = ([PUSH0, MLOAD], put_byte(0, 0x60), [0x90]);
    assert_eq!(found(&[&load[..], &swap].concat()), "log a0");
    // What it writes later does not matter, and what it wrote before does.
    let later = [&load[..], &write, &swap].concat();
    assert_eq!(found(&later), "log a0");
    let before = [&write[..], &load, &swap].concat();
    assert_eq!(found(&before), "log unknown");
    let maybe = [&skip_if_argument_3(&write)[..], &load, &swap].concat();
    assert_eq!(found(&maybe), "log unknown");
    // [return address] do { x = mload(0); mstore(0, 0x60) } while (..argument 3..); return x
    let turn = [&[0x5b][..], &load, &write, &argument(3)].concat();
    let (leave, drop) = ([0x90, 0x56], [0x50]);
    // The branch leads to the next turn and goes on with `return x`, or the other way around. Which one is looked at first
    // must not matter. Relative jumps: `PC` is the third byte of each.
    for jumps_to_return in [false, true] {
        let back = |at: usize| vec![0x60, at as u8 + 2, 0x58, 0x03, 0x56];
        let next = |at: usize| [&drop[..], &back(at + 1)].concat();
        let skip = |len: usize| [0x60, len as u8 + 3, 0x58, ADD, JUMPI];
        let start = turn.len() + 5;
        let looped = if jumps_to_return {
            let next = next(start);
            [&turn[..], &skip(next.len()), &next, &[0x5b], &leave].concat()
        } else {
            let next = next(start + leave.len() + 1);
            [&turn[..], &skip(leave.len()), &leave, &[0x5b], &next].concat()
        };
        assert_eq!(found(&looped), "log unknown", "{jumps_to_return}");
        // The same code with one turn only.
        let end = [PUSH0, PUSH0, REVERT];
        let once = if jumps_to_return {
            [&turn[..], &skip(end.len()), &end, &[0x5b], &leave].concat()
        } else {
            [&turn[..], &skip(leave.len()), &leave, &[0x5b], &end].concat()
        };
        assert_eq!(found(&once), "log a0", "{jumps_to_return}");
    }
}

/// Which argument was written behind, and which result is the end of it, matters.
#[test]
fn arguments_and_results_of_a_function_are_told_apart() {
    // [return address, p, q]: mstore(q, 5)
    let write = [0x60, 5, 0x90, MSTORE, 0x50];
    let found = |args: [u8; 2], at: u8| {
        told_with(&[&write], |function| {
            let set = [&argument(0)[..], &[0x60, 0x80, MSTORE]].concat();
            let set = [&set[..], &argument(1), &[0x60, 0xa0, MSTORE]].concat();
            let args = [0x60, args[0], 0x60, args[1]];
            [
                &set[..],
                &called(function[0], &args),
                &[0x60, at],
                &LOG_WORD,
            ]
            .concat()
        })
    };
    assert_eq!(found([0x80, 0xa0], 0x80), ["log a0"]);
    assert_eq!(found([0x80, 0xa0], 0xa0), ["log 0x5"]);
    assert_eq!(found([0xa0, 0x80], 0x80), ["log 0x5"]);
    assert_eq!(found([0xa0, 0x80], 0xa0), ["log a1"]);
    // Both are the same place.
    assert_eq!(found([0x80, 0x80], 0x80), ["log 0x5"]);
    // [return address, p]: return (p + 32, p)
    let both = [0x80, 0x60, 32, ADD, 0x91];
    let found = |kept: &[u8]| {
        told_with(&[&both], |function| {
            let set = [&argument(0)[..], &[0x60, 0x80, MSTORE]].concat();
            let set = [&set[..], &argument(1), &[0x60, 0xa0, MSTORE]].concat();
            let call = called(function[0], &[0x60, 0x80]);
            [&set[..], &call, kept, &LOG_WORD].concat()
        })
    };
    let (first, second) = (found(&[0x50]), found(&[0x90, 0x50]));
    assert_eq!([first, second], [["log a1"], ["log a0"]]);
}

/// A function that calls another one tells its caller what both did. A write can also lie in front of an argument.
#[test]
fn what_a_function_calls_belongs_to_it() {
    // [return address, p]: mstore(p + offset, 5); return p + 32
    let inner = |offset: &[u8]| {
        let at = [&[0x80][..], offset, &[ADD]].concat();
        [
            &[0x60, 5][..],
            &[0x81],
            &at[1..],
            &[MSTORE, 0x60, 32, ADD, 0x90],
        ]
        .concat()
    };
    // [return address, p]: return inner(p + 32)
    let outer = |inner: usize| {
        let call = called(inner, &[0x81, 0x60, 32, ADD]);
        [&call[..], &[0x90, 0x50, 0x90]].concat()
    };
    let found = |offset: &[u8]| {
        let inner = inner(offset);
        told_with(&[&inner, &outer(4)], |function| {
            assert_eq!(function[0], 4);
            let set = |n: u8, at: u8| [&argument(n)[..], &[0x60, at, MSTORE]].concat();
            let call = called(function[1], &[0x60, 0x80]);
            // log0(0x80, outer(0x80) - 0x80)
            let log = [0x60, 0x80, 0x90, 0x03, 0x60, 0x80, 0xa0];
            [&set(0, 0x80)[..], &set(1, 0xa0), &call, &log].concat()
        })
    };
    assert_eq!(found(&[PUSH0]), ["log a0,0x5"]);
    assert_eq!(found(&[0x60, 32]), ["log a0,a1"]);
    // -32, which is the first word.
    assert_eq!(found(&[0x60, 31, NOT]), ["log 0x5,a1"]);
    let zeros = "00".repeat(31);
    assert_eq!(found(&[0x60, 1]), [format!("log a0,a1[0..1],{zeros}")]);
    // Anywhere.
    assert_eq!(found(&argument(2)), ["log unknown"]);
}

/// `end - start` is what was written between them.
#[test]
fn a_length_that_is_a_difference_is_the_sum_of_the_parts() {
    let load = [0x60, 0x40, MLOAD];
    // mstore(p, 2); calldatacopy(p + 32, 0, argument 0); end = (p + 32) + argument 0
    let code = |end: &[u8]| {
        [
            &[0x60, 0x80, 0x60, 0x40, MSTORE][..],
            &skip_if_argument_3(&[0x60, 0xa0, 0x60, 0x40, MSTORE]),
            &[&load[..], &[0x60, 2, 0x81, MSTORE]].concat(),
            &argument(0),
            &[PUSH0, 0x82, 0x60, 32, ADD, CALLDATACOPY],
            &[0x80, 0x60, 32, ADD],
            end,
            // revert(p, end - p)
            &[0x81, 0x90, 0x03, 0x90, REVERT],
        ]
        .concat()
    };
    let sum = [&argument(0)[..], &[ADD]].concat();
    assert_eq!(told(&[&code(&sum)]), ["revert 0x2,calldata(0x,a0)"]);
    let less = [&argument(0)[..], &[0x90, 0x03]].concat();
    assert_eq!(told(&[&code(&less)]), ["revert 0x2,unknown"]);
}

/// solc clears the word behind a string that it copied, and encodes whole words.
#[test]
fn a_write_behind_a_copy_leaves_it_as_it_is() {
    let round = |n: u8| [0x60, n, ADD, 0x60, 31, NOT, 0x16];
    let clear = |len: &[u8], at: &[u8]| [&[PUSH0][..], len, at, &[ADD, MSTORE]].concat();
    // mstore(p, a1); calldatacopy(p + 32, 0, a0); middle; revert(p, size)
    let load = [0x60, 0x40, MLOAD];
    let known_pointer = vec![0x60, 0x80, 0x60, 0x40, MSTORE];
    for pointer in [known_pointer] {
        let code = |middle: &[u8], size: &[u8]| {
            let start = [&pointer[..], &argument(1), &load, &[MSTORE]].concat();
            let copy = [
                &argument(0)[..],
                &[PUSH0],
                &load,
                &[0x60, 32, ADD, CALLDATACOPY],
            ];
            told(&[&start, &copy.concat(), middle, size, &load, &[REVERT]]).remove(0)
        };
        let behind = |n: u8| [&load[..], &[0x60, n, ADD]].concat();
        let (exact, padded) = ([0x60, 32, ADD], round(63));
        let all = "revert a1,calldata(0x,a0)";
        let size = |more: &[u8]| [&argument(0)[..], more].concat();
        assert_eq!(code(&[], &size(&exact)), all);
        // At the end of the copy, or further on.
        for n in [32, 33, 64] {
            let middle = clear(&argument(0), &behind(n));
            assert_eq!(code(&middle, &size(&exact)), all, "{n}");
            assert_eq!(
                code(&middle, &size(&padded)),
                format!("{all},padding"),
                "{n}"
            );
        }
        // The last byte of the copy, or behind a copy of another length, which can be anywhere.
        for middle in [
            clear(&argument(0), &behind(31)),
            clear(&argument(2), &behind(32)),
        ] {
            assert_eq!(code(&middle, &size(&exact)), "revert unknown", "{middle:?}");
        }
        // A place that is rounded up is behind the copy only if 31 is added first.
        let rounded = |n: u8| [&argument(0)[..], &round(n)].concat();
        for (n, is_behind) in [(30, false), (31, true), (63, true)] {
            let middle = clear(&rounded(n), &behind(32));
            let expected = if is_behind { all } else { "revert unknown" };
            assert_eq!(code(&middle, &size(&exact)), expected, "{n}");
        }
        // The constant can stand on both sides, but it has to be the right one.
        let outside = [&round(31)[..], &[0x60, 32, ADD]].concat();
        assert_eq!(code(&[], &size(&outside)), format!("{all},padding"));
        for n in [31, 62, 64, 95] {
            assert_eq!(code(&[], &size(&round(n))), "revert a1,unknown", "{n}");
        }
        let other_mask = [0x60, 63, ADD, 0x60, 15, NOT, 0x16];
        assert_eq!(code(&[], &size(&other_mask)), "revert a1,unknown");
    }
}

/// solc writes the text of an error, but not what fills its last word.
#[test]
fn what_comes_before_unknown_bytes_is_known() {
    let load = [0x60, 0x40, MLOAD];
    let text =
        |at: u8, len: u8| [&[0x60, len, 0x60, 0][..], &load, &[0x60, at, ADD, 0x39]].concat();
    let start = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let revert = |len: u8| [&[0x60, len][..], &load, &[REVERT]].concat();
    let word = [&argument(0)[..], &load, &[MSTORE]].concat();
    // An external function knows that nobody wrote there before, unless it may have done so itself.
    let calls = call(&[PUSH0], &[PUSH0]);
    let anywhere = [&argument(1)[..], &argument(2), &[MSTORE]].concat();
    let code = |before: &[u8]| {
        let found = told(&[&start, before, &word, &text(32, 3), &revert(64)]);
        found.last().expect("the end").clone()
    };
    let zeros = "0".repeat(58);
    assert_eq!(code(&calls), format!("revert a0,608060{zeros}"));
    let used = [&argument(1)[..], &[PUSH0], &load, &[CALLDATACOPY]].concat();
    assert_eq!(code(&used), "revert a0,608060,unknown");
    // This can change the pointer as well.
    assert_eq!(code(&anywhere), "revert unknown");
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
