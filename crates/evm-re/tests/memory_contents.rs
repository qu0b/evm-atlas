//! What lifted functions read from memory. `execution_oracle` compares it with what is there in a run.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{
    Copied, Data, Exit, Function, LiftError, Piece, Program, Rest, Value, ValueId, lift,
    lift_with_calls,
};
use evm_re::keccak256_hex;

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
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const PUSH0: u8 = 0x5f;
const MCOPY: u8 = 0x5e;
const RETURN: u8 = 0xf3;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

/// Numbers are shown as they are, and arguments as `a0`, `a1`, and so on.
fn show(function: &Function, id: ValueId) -> String {
    if let Some(word) = function.word(id) {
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
        match function.word(piece.value) {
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
        // Legacy code does not check the size of the copy that comes before the event. If it is too large, the call
        // ends there, so the event is where it should be. Since 0.8, a function that is called twice returns the
        // length, and it is not known that both are the same.
        let copied = facts(&lifted(&code, [0x54, 0xd6, 0x0b, 0x58]));
        let log = if label.contains(" 0.8.") && label.contains("legacy") {
            "log unknown"
        } else {
            "log a0,a1"
        };
        assert!(copied.contains(&log.into()), "{label}: {copied:?}");
        for (name, selector, fact) in &expected {
            let found = facts(&lifted(&code, *selector));
            count += 1;
            if !found.iter().any(|found| found == fact) {
                missing.push(format!("{label} {name}: {found:?}"));
            }
        }
    }
    assert_eq!(count, 16 * 6);
    assert_eq!(missing, [""; 0]);
}

/// The first bytes that are read, up to the first one that is not constant.
fn constant_start(function: &Function, data: &Data) -> Vec<u8> {
    let bytes = data.pieces.iter().map_while(|piece| {
        let word = function.word(piece.value)?;
        let first = usize::from(piece.skip);
        Some(word[first..first + usize::from(piece.len)].to_vec())
    });
    bytes.flatten().collect()
}

/// The start of `Error(text)`, without the bytes that fill the last word.
fn encoded_error(text: &str) -> Vec<u8> {
    let word = |n: usize| [0; 24].into_iter().chain((n as u64).to_be_bytes());
    let mut out = vec![0x08, 0xc3, 0x79, 0xa0];
    out.extend(word(32).chain(word(text.len())));
    out.extend(text.as_bytes());
    out
}

#[test]
fn compiled_texts_are_known_whether_or_not_they_fill_their_last_word() {
    let errors = [
        (
            0x9db4_bcd6u32,
            &["only seven is allowed as the first number here"][..],
        ),
        (
            0x2ba7_cad5,
            &[
                "first must not be one",
                "both are the same number",
                "second must not be two",
            ],
        ),
    ];
    let rows = include_str!("fixtures/memory_contents/text_matrix.txt").lines();
    let mut count = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once(' ').expect("label and code");
        let code = hex::decode(code).expect("hex");
        for (selector, texts) in &errors {
            let function = lifted(&code, selector.to_be_bytes());
            let ends = function
                .blocks
                .iter()
                .filter_map(|block| match &block.exit {
                    Exit::Halt {
                        op: REVERT,
                        data: Some(data),
                        ..
                    } => Some(data),
                    _ => None,
                });
            let ends: Vec<_> = ends.collect();
            for text in *texts {
                let error = encoded_error(text);
                let mut starts = ends.iter().map(|data| constant_start(&function, data));
                let is_found = starts.any(|start| start.starts_with(&error));
                assert!(is_found, "{label}: {text}");
                count += 1;
            }
        }
        let function = lifted(&code, 0xeb68_1140u32.to_be_bytes());
        let mut effects = function.blocks.iter().flat_map(|block| &block.effects);
        let log = effects.find(|effect| effect.op == 0xa2).expect("an event");
        let data = all_bytes(&function, log.data.as_ref().expect("reads memory"));
        let text = "0x5,0x40,calldata,calldata(?,calldata),padding";
        assert_eq!(data, text, "{label}");
    }
    assert_eq!(count, 14 * 4);
}

/// solc 0.8 encodes a string in functions that get its length as an argument, and never checks that one.
#[test]
fn what_stands_in_front_of_a_compiled_string_is_known() {
    let word = |n: u8| [&[0; 31][..], &[n]].concat();
    let expected = [
        ("name()", 0xf3, vec![word(0x20)]),
        ("said(string)", 0xa1, vec![word(5), word(0x40)]),
        ("saidName()", 0xa1, vec![word(8), word(0x40)]),
        (
            "refused(string)",
            REVERT,
            vec![id("Refused(uint256,string)"), word(6), word(0x40)],
        ),
        (
            "ask(address,string)",
            0xf1,
            vec![id("tell(uint256,string)"), word(7), word(0x40)],
        ),
    ];
    let rows = include_str!("fixtures/memory_contents/string_matrix.txt");
    // The selector comes from a function here, `shift_left_224(..)`, so it is no constant.
    let is_open = |label: &str, op| op == 0xf1 && label.ends_with("via-ir unoptimized");
    assert_eq!(starts_in(rows, &expected, is_open), 12 * 5 - 2);
}

/// A function, an instruction, and the words that its data begins with, behind a selector or not.
type Start = (&'static str, u8, Vec<Vec<u8>>);

/// Checks that these are known in each build unless they are open. Returns how many were checked.
fn starts_in(rows: &str, expected: &[Start], is_open: impl Fn(&str, u8) -> bool) -> usize {
    let mut missed = Vec::new();
    let mut count = 0;
    for row in rows.lines().filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once(' ').expect("label and code");
        let code = hex::decode(code).expect("hex");
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        for (name, op, start) in expected {
            if is_open(label, *op) {
                continue;
            }
            let selector = id(name).try_into().expect("4 bytes");
            let program = lift_with_calls(&code, &insns, &cfg, selector).expect("lifts");
            let is_found = program.functions.iter().any(|function| {
                let blocks = function.blocks.iter();
                let mut data = blocks.flat_map(|block| {
                    let end = match &block.exit {
                        Exit::Halt { op, data, .. } => Some((*op, data)),
                        _ => None,
                    };
                    let effects = block.effects.iter();
                    effects.map(|effect| (effect.op, &effect.data)).chain(end)
                });
                data.any(|(found, data)| {
                    let start = start.concat();
                    let data = data.as_ref().filter(|_| found == *op);
                    data.is_some_and(|data| constant_start(function, data).starts_with(&start))
                })
            });
            if !is_found {
                missed.push(format!("{label}: {name}"));
            }
            count += 1;
        }
    }
    assert_eq!(missed, [""; 0]);
    count
}

/// Legacy solc before 0.8 encodes strings in place, and writes to the word in which they end.
#[test]
fn what_stands_in_front_of_a_string_is_known_behind_the_write_to_its_end() {
    let word = |n: u8| [&[0; 31][..], &[n]].concat();
    let expected = [
        ("name()", 0xf3, vec![word(0x20)]),
        ("said(string)", 0xa1, vec![word(5), word(0x40)]),
        (
            "refused(bool,string)",
            REVERT,
            vec![id("Error(string)"), word(0x20)],
        ),
        (
            "ask(address,string)",
            0xf1,
            vec![id("tell(uint256,string)"), word(7), word(0x40)],
        ),
        ("echo(string)", 0xf3, vec![word(0x20)]),
    ];
    let rows = include_str!("fixtures/memory_contents/end_matrix.txt");
    assert_eq!(starts_in(rows, &expected, |_, _| false), 12 * 5);
}

/// What the instructions with this number read, in a program.
fn read_by(program: &Program, op: u8) -> Vec<(&Function, &Data)> {
    let functions = program.functions.iter();
    let effects = functions.flat_map(|function| {
        let effects = function.blocks.iter().flat_map(|block| &block.effects);
        effects.map(move |effect| (function, effect))
    });
    let effects = effects.filter(|(_, effect)| effect.op == op);
    effects
        .filter_map(|(function, effect)| Some((function, effect.data.as_ref()?)))
        .collect()
}

/// Before `MCOPY`, solc passes on what is in memory with a loop that copies it. These are all compiled without it.
#[test]
fn a_compiled_loop_passes_on_what_it_copies() {
    let expected: [(&str, u8, &[u8], usize); 4] = [
        ("shortCall(address)", 0xf1, &[0xd0, 0xe3, 0x0d, 0xb0], 4),
        (
            "fixedCall(address,address,uint256)",
            0xf1,
            &[0xa9, 0x05, 0x9c, 0xbb],
            68,
        ),
        (
            "longCall(address,uint256,uint256)",
            DELEGATECALL,
            &[0x12, 0x34, 0x56, 0x78],
            164,
        ),
        (
            "textCall(address,string)",
            0xf1,
            &[0x4e, 0xd3, 0x88, 0x5e],
            0,
        ),
    ];
    let rows = include_str!("fixtures/memory_contents/copy_matrix.txt").lines();
    let mut missed = Vec::new();
    let mut count = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once(' ').expect("label and code");
        let code = hex::decode(code).expect("hex");
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        for (name, op, start, len) in &expected {
            let selector = id(name).try_into().expect("4 bytes");
            let program = lift_with_calls(&code, &insns, &cfg, selector).expect("lifts");
            let copies = lift(&code, &insns, &cfg, selector).expect("lifts");
            let copies = Program {
                functions: vec![copies],
            };
            for (mode, program) in [("calls", program), ("copies", copies)] {
                let calls = read_by(&program, *op);
                let is_known = calls.iter().any(|(function, data)| {
                    let bytes: usize = data.pieces.iter().map(|piece| usize::from(piece.len)).sum();
                    let is_whole = data.whole().is_some() && bytes == *len;
                    constant_start(function, data).starts_with(start) && (is_whole || *len == 0)
                });
                // Not known yet: since 0.8, a function of its own copies in legacy code. It cannot tell its caller that
                // it passes on what the caller got from calldata, and four bytes copied in place are lost.
                let is_legacy = label.contains(" 0.8.") && label.contains("legacy");
                let is_open = [
                    ("shortCall(address)", "copies"),
                    ("textCall(address,string)", "calls"),
                ];
                if is_known == (is_legacy && is_open.contains(&(*name, mode))) {
                    let found = calls
                        .iter()
                        .map(|(function, data)| all_bytes(function, data));
                    let found: Vec<String> = found.collect();
                    missed.push(format!("{label}: {name}, {mode}: {found:?}"));
                }
                count += 1;
            }
        }
    }
    assert_eq!(missed, [""; 0]);
    assert_eq!(count, 16 * 8);
}

/// A function that copies 64 bytes from 0xa0 to 0x200 with a loop, where each turn also calls `body`, as its caller
/// sees it. The words at 0xa0 are the first two arguments.
fn copied_with_calls(is_before: bool, body: &[u8]) -> String {
    let mut code = [
        &put(0xa0, 0)[..],
        &put(0xc0, 1),
        &[0x61, 0, 0, 0x61, 0, 0, 0x56, 0x5b],
        &[0x60, 64, 0x61, 2, 0, 0xa0, 0],
    ]
    .concat();
    let back = code.len() - 8;
    let write = |code: &mut Vec<u8>, at: usize, to: usize| {
        code[at..at + 2].copy_from_slice(&(to as u16).to_be_bytes());
    };
    write(&mut code, back - 6, back);
    let copy = code.len();
    write(&mut code, back - 3, copy);
    // for (i = 0; i < 64; i += 32) mstore(0x200 + i, mload(0xa0 + i))
    let word = [0x80, 0x60, 0xa0, ADD, MLOAD, 0x81, 0x61, 2, 0, ADD, MSTORE];
    code.extend([
        0x5b, PUSH0, 0x5b, 0x60, 64, 0x81, 0x10, 0x15, 0x61, 0, 0, JUMPI,
    ]);
    let end = code.len() - 3;
    if !is_before {
        code.extend(word);
    }
    code.extend([0x61, 0, 0, 0x61, 0, 0, 0x56, 0x5b]);
    let called = code.len() - 1;
    write(&mut code, called - 6, called);
    if is_before {
        code.extend(word);
    }
    code.extend([0x60, 32, ADD, 0x61, 0, copy as u8 + 2, 0x56]);
    let to = code.len();
    write(&mut code, end, to);
    code.extend([0x5b, 0x50, 0x56]);
    let to = code.len();
    write(&mut code, called - 3, to);
    code.extend([&[0x5b][..], body, &[0x56]].concat());
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
    assert_eq!(program.functions.len(), 3);
    facts(&program.functions[0]).remove(0)
}

#[test]
fn what_is_called_in_a_loop_can_write_over_the_copy() {
    let over = [0x60, 7, 0x61, 2, 0, MSTORE];
    for is_before in [false, true] {
        assert_eq!(copied_with_calls(is_before, &over), "log unknown");
    }
}

/// The first bytes of the hash of a signature.
fn id(signature: &str) -> Vec<u8> {
    hex::decode(&keccak256_hex(signature.as_bytes())[2..10]).expect("hex")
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

/// `mstore(0, first | (argument 1 & mask))`, as solc puts a selector in front of a word.
#[test]
fn a_word_of_two_values_has_two_whole_parts() {
    let word = |bytes: &dyn Fn(usize) -> u8| -> Vec<u8> {
        std::iter::once(0x7f).chain((0..32).map(bytes)).collect()
    };
    let selector = word(&|i| if i < 4 { 0x12 } else { 0 });
    let front = |mask: &[u8]| [&argument(0)[..], mask, &[AND]].concat();
    let [first, wide] =
        [true, false].map(|is_first| word(&move |i| if (i < 4) == is_first { 0xff } else { 0 }));
    // Compilers push no zeros in front.
    let last = [&[0x7b][..], &[0xff; 28]].concat();
    let joined = |first: &[u8], last: &[u8]| {
        let store = [first, &argument(1), last, &[AND, OR, PUSH0, MSTORE]].concat();
        told(&[&store, &hash(0, 32)]).remove(0)
    };
    let known = "a1[4..32])";
    assert_eq!(joined(&selector, &last), "0x = keccak(12121212,a1[4..32])");
    assert_eq!(
        joined(&front(&first), &last),
        "0x = keccak(a0[0..4],a1[4..32])"
    );
    // The last byte of the selector and one of the argument are in the same place.
    let three = [&[0x7c][..], &[0xff; 29]].concat();
    assert_eq!(joined(&selector, &three), "0x = keccak(?)");
    // Five bytes need not be a selector, so another deployment may have more of them there.
    let five = [&[0x7a][..], &[0xff; 27]].concat();
    let wide_word = word(&|i| if i < 5 { 0x12 } else { 0 });
    assert_eq!(joined(&wide_word, &five), "0x = keccak(?)");
    // A byte of the other part is there as well, or one is missing.
    let long = word(&|i| if i < 4 || i == 20 { 0x12 } else { 0 });
    let longer = word(&|i| if i < 4 || i == 20 { 0xff } else { 0 });
    let shorter = word(&|i| if i < 3 { 0xff } else { 0 });
    let hole = [&[0x7b][..], &[0xff; 16], &[0], &[0xff; 11]].concat();
    for (first, last) in [
        (&long, &last),
        (&front(&longer), &last),
        (&front(&shorter), &last),
        (&selector, &hole),
        (&front(&first), &hole),
        // Another deployment may have another mask there, or more than nothing in front.
        (&selector, &wide),
        (&word(&|_| 0), &last),
    ] {
        let found = joined(first, last);
        assert!(!found.contains(known), "{found}");
    }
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
    // On one path only, or with the operands of another copy on the other one.
    let maybe = skip_if_argument_3(&copied);
    let mut found = told(&[&maybe, &revert(4, &length)]);
    found.sort();
    assert_eq!(found, [known, "revert unknown"]);
    let again = skip_if_argument_3(&copied);
    let either = told(&[&copied, &again, &revert(4, &length)]);
    // Each way to the end has its own.
    assert_eq!(either, [known, known]);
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
    let two = [
        &known_pointer[..],
        &skip_if_argument_3(&[0x60, 0xa0, 0x60, 0x40, MSTORE]),
    ];
    for pointer in [known_pointer.clone(), two.concat()] {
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
        // The last byte of the copy, which leaves what is in front of it, or behind a copy of another length, which
        // can be anywhere.
        for (middle, left) in [
            (clear(&argument(0), &behind(31)), "revert a1[0..31],unknown"),
            (clear(&argument(2), &behind(32)), "revert unknown"),
        ] {
            assert_eq!(code(&middle, &size(&exact)), left, "{middle:?}");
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

/// `for (i = start; i < argument 0; i = step(i)) mstore(p + 32 + i * factor, argument 2)`, where `p` is the free
/// pointer.
fn copy_loop(start: &[u8], factor: &[u8], step: &[u8]) -> Vec<u8> {
    let body = [
        &argument(2)[..],
        &[0x81],
        factor,
        &[0x02, 0x60, 0x40, MLOAD, ADD, 0x60, 32, ADD, MSTORE],
        step,
    ]
    .concat();
    let len = body.len() as u8;
    [
        start,
        &[0x5b, 0x60, 4, CALLDATALOAD, 0x81, 0x10, 0x15],
        &[0x60, len + 8, 0x58, ADD, JUMPI],
        &body,
        &[0x60, len + 14, 0x58, 0x03, 0x56, 0x5b, 0x50],
    ]
    .concat()
}

/// A loop writes further and further behind the pointer, which changes neither the pointer nor what comes first.
#[test]
fn a_loop_that_copies_keeps_what_is_in_front_of_it() {
    let load = [0x60, 0x40, MLOAD];
    let one = vec![0x60, 0x80, 0x60, 0x40, MSTORE];
    let two = [
        &one[..],
        &skip_if_argument_3(&[0x60, 0xa0, 0x60, 0x40, MSTORE]),
    ]
    .concat();
    // The loop writes over the second word.
    let first = [&argument(1)[..], &load, &[MSTORE]].concat();
    let second = [&argument(3)[..], &load, &[0x60, 32, ADD, MSTORE]].concat();
    let end = [&[0x60, 64][..], &load, &[REVERT]].concat();
    for pointer in [&one, &two] {
        let scaled = |start: &[u8], factor: &[u8], step: &[u8]| {
            let words = [&first[..], &second].concat();
            let found = told(&[pointer, &words, &copy_loop(start, factor, step), &end]);
            found.last().expect("the end").clone()
        };
        let code = |start: &[u8], step: &[u8]| scaled(start, &[0x60, 1], step);
        let next = [0x60, 32, ADD];
        assert_eq!(code(&[PUSH0], &next), "revert a1,unknown");
        assert_eq!(code(&[0x60, 5], &[0x60, 1, ADD]), "revert a1,unknown");
        // The counter of an array, and the same with elements of any size.
        assert_eq!(
            scaled(&[PUSH0], &[0x60, 32], &[0x60, 1, ADD]),
            "revert a1,unknown"
        );
        let shifted = |shift: &[u8]| {
            let factor = [shift, &[0x1b, 0x60, 1]].concat();
            scaled(&[PUSH0], &factor, &[0x60, 1, ADD])
        };
        assert_eq!(shifted(&[0x60, 5]), "revert a1,unknown");
        // By more than any counter can be, by any number, or the constant by the counter.
        for shift in [&[0x60, 200][..], &argument(3), &[0x60, 1, 0x90]] {
            assert_eq!(shifted(shift), "revert unknown", "{shift:?}");
        }
        assert_eq!(scaled(&[PUSH0], &argument(3), &next), "revert unknown");
        let one_or_any = skip_if_argument_3(&[&[0x50][..], &argument(3)].concat());
        let factor = [&[0x60, 1][..], &one_or_any].concat();
        for swapped in [&[][..], &[0x90]] {
            let factor = [&factor, swapped].concat();
            assert_eq!(scaled(&[PUSH0], &factor, &next), "revert unknown");
        }
        // Halving comes closer to the pointer than the first turn, but not below it.
        assert_eq!(code(&[0x60, 64], &[0x60, 1, 0x1c]), "revert a1,unknown");
        // It starts anywhere, grows by any number, by itself, or shrinks.
        let any = [&argument(3)[..], &[ADD]].concat();
        for (start, step) in [
            (&argument(3)[..], &next[..]),
            (&[PUSH0], &any),
            (&[0x60, 1], &[0x80, ADD]),
            (&[0x60, 1], &[0x60, 3, 0x02]),
            (&[PUSH0], &[0x60, 32, 0x90, 0x03]),
        ] {
            assert_eq!(code(start, step), "revert unknown", "{start:?} {step:?}");
        }
    }
}

/// What is added to the pointer can come from another function.
#[test]
fn a_number_that_was_returned_is_as_small_as_the_function_says() {
    let load = [0x60, 0x40, MLOAD];
    let start = [
        &[0x60, 0x80, 0x60, 0x40, MSTORE][..],
        &skip_if_argument_3(&[0x60, 0xa0, 0x60, 0x40, MSTORE]),
        &argument(1),
        &load,
        &[MSTORE],
    ]
    .concat();
    // mstore(p + 32 + f(), argument 2); revert(p, 32)
    let end = [
        &load[..],
        &[ADD, 0x60, 32, ADD],
        &argument(2),
        &[0x90, MSTORE, 0x60, 32],
        &load,
        &[REVERT],
    ]
    .concat();
    let code = |body: &[u8]| {
        let back = start.len() as u8 + 5;
        let function = back + 1 + end.len() as u8;
        let jump = [0x60, back, 0x60, function, 0x56, 0x5b];
        let code = [&start[..], &jump, &end, &[0x5b], body, &[0x90, 0x56]].concat();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
        assert_eq!(program.functions.len(), 2);
        facts(&program.functions[0])
    };
    let any = [PUSH0, 0x54];
    assert_eq!(code(&any), ["revert unknown"]);
    assert_eq!(
        code(&[&any[..], &[0x60, 0xff, 0x16]].concat()),
        ["revert a1"]
    );
}

/// The optimizer keeps one copy of `revert(p, end - p)` for all errors.
#[test]
fn errors_with_a_common_ending_are_told_apart() {
    let load = [0x60, 0x40, MLOAD];
    // The end is on the stack.
    let error = |n: u8, len: u8| {
        let write = [&argument(n)[..], &load, &[MSTORE]].concat();
        [&write[..], &load, &[0x60, len, ADD]].concat()
    };
    let start = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let (first, second) = (error(0, 32), error(1, 4));
    // if (argument 3) { first } else { second }; revert(p, end - p)
    let code = |between: &[u8]| {
        let other = second.len() as u8;
        let choice = [&argument(3)[..], &[0x60, other + 8, 0x58, ADD, JUMPI]].concat();
        let over = [0x60, first.len() as u8 + 4, 0x58, ADD, 0x56, 0x5b];
        let ending = [
            &[0x5b][..],
            between,
            &load,
            &[0x80, 0x91, 0x03, 0x90, REVERT],
        ]
        .concat();
        let mut found = told(&[&start, &choice, &second, &over, &first, &ending]);
        found.sort();
        found
    };
    assert_eq!(code(&[]), ["revert a0", "revert a1[0..4]"]);
    // It stays one block if it does more than that.
    let effect = [PUSH0, PUSH0, SSTORE];
    assert_eq!(code(&effect), ["0x = 0x", "revert unknown"]);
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

/// `p + length - (length & 31)` is behind `p`, whatever the mask is, because that is `p` and a part of the length.
#[test]
fn the_word_in_which_a_text_ends_is_behind_its_start() {
    const SUB: u8 = 0x03;
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let small = |n: u8| [&argument(n)[..], &[0x60, 0xff, 0x16]].concat();
    // The pointer depends on a branch.
    let grow = [&small(3)[..], &[0x60, 0x40, MLOAD, ADD, 0x60, 0x40, MSTORE]].concat();
    let start = [&set[..], &skip_if_argument_3(&grow)].concat();
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    // MSTORE(pointer + plus - minus, argument 1)
    let found = |plus: &[u8], minus: &[u8]| {
        let sum = [plus, &[0x60, 0x40, MLOAD, ADD, SUB, MSTORE]].concat();
        let store = [&argument(1)[..], minus, &sum].concat();
        behind_pointer(&[&start, &store], &next)
    };
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let part = |of: &[u8], mask: u8| [of, &[0x60, mask, 0x16]].concat();
    for length in [small(2), copied_length()] {
        for mask in [31, 1, 0xf0, 0xff] {
            assert_eq!(found(&length, &part(&length, mask)), known, "{mask:#x}");
        }
        // A part of another number can be more than all of this one.
        assert_eq!(found(&length, &part(&argument(1), 31)), unknown);
        assert_eq!(found(&length, &small(1)), unknown);
        assert_eq!(found(&[0x60, 1], &part(&length, 31)), unknown);
        // The number itself, and twice as much.
        assert_eq!(found(&length, &length), known);
        let twice = [&length[..], &[0x80, ADD]].concat();
        assert_eq!(found(&length, &twice), unknown);
    }
    // Nothing shows that it is small.
    assert_eq!(found(&argument(2), &part(&argument(2), 31)), unknown);
    // Some way in front of the pointer, and further than the heap is from the start of memory.
    for minus in [32, 96, 200] {
        assert_eq!(found(&small(2), &[0x60, minus]), unknown, "{minus}");
    }
    // Constants.
    for (plus, minus, expected) in [(64, 32, known), (32, 32, known), (32, 64, unknown)] {
        assert_eq!(found(&[0x60, plus], &[0x60, minus]), expected, "{plus}");
    }
}

/// The pointer can be known: `0x80 + round(length)`. What is written behind it is no less behind it then.
#[test]
fn a_pointer_that_is_known_as_a_sum_is_one_as_well() {
    // The heap starts at `first`, and `length` bytes are allocated.
    let found = |first: u8, length: &[u8], more: &[u8]| {
        let round = [0x60, 0x1f, ADD, 0x60, 0x1f, NOT, 0x16];
        let allocate = [length, &round, &[0x60, first, ADD, 0x60, 0x40, MSTORE]].concat();
        // MSTORE(pointer + 96 + more, argument 1)
        let store = [
            &argument(1)[..],
            more,
            &[0x60, 0x40, MLOAD, ADD, 0x60, 96, ADD, MSTORE],
        ]
        .concat();
        let load = [0x60, 0x40, MLOAD];
        let code = [
            &allocate[..],
            &argument(0),
            &load,
            &[MSTORE],
            &store,
            &[0x60, 32],
            &load,
            &[KECCAK256, PUSH0, SSTORE],
        ];
        told(&[&code.concat()]).pop().expect("a store")
    };
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let small = |n: u8| [&argument(n)[..], &[0x60, 0xff, 0x16]].concat();
    for (length, same) in [
        (small(2), small(2)),
        (copied_length(), argument(2).to_vec()),
    ] {
        assert_eq!(found(0x80, &length, &small(1)), known);
        assert_eq!(found(0x80, &length, &same), known);
        // It can lead anywhere.
        assert_eq!(found(0x80, &length, &argument(1)), unknown);
        let negative = [&small(1)[..], &[PUSH0, 0x03]].concat();
        assert_eq!(found(0x80, &length, &negative), unknown);
    }
    // Nothing shows that the pointer is where it seems to be.
    assert_eq!(found(0x80, &argument(2), &small(1)), unknown);
}

/// `length`, after as many bytes were copied to the end of memory.
fn copied_length() -> Vec<u8> {
    let copy = [&argument(2)[..], &[PUSH0, 0x61, 0x10, 0x00, CALLDATACOPY]].concat();
    [&copy[..], &argument(2)].concat()
}

/// `old = pointer; pointer = old + round(length); between; shows; pop(old)`, on one of two ways.
fn allocated(length: &[u8], between: &[u8], shows: &[u8]) -> Vec<u8> {
    let round = [0x60, 0x1f, ADD, 0x60, 0x1f, NOT, 0x16];
    let set = [0x81, ADD, 0x60, 0x40, MSTORE];
    let parts = [
        &[0x60, 0x40, MLOAD][..],
        length,
        &round,
        &set,
        between,
        shows,
    ];
    skip_if_argument_3(&[&parts.concat()[..], &[0x50]].concat())
}

/// `CALLDATACOPY(old, 0, length)`, with `old` on top of the stack.
fn copied_behind(length: &[u8]) -> Vec<u8> {
    [length, &[PUSH0, 0x82, CALLDATACOPY]].concat()
}

/// solc before 0.8 never checks a length, but copies as many bytes. If it is large, the call ends there.
#[test]
fn a_length_is_small_if_as_many_bytes_were_copied() {
    const POP: u8 = 0x50;
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let found = |parts: &[&[u8]]| {
        let parts = parts.concat();
        behind_pointer(&[&set, &parts], &next)
    };
    let (length, copy) = (argument(2), copied_behind(&argument(2)));
    assert_eq!(found(&[&allocated(&length, &[], &copy)]), known);
    // It may also have come before.
    let first = skip_if_argument_3(&[&[0x60, 0x80][..], &copy, &[POP]].concat());
    let early = [
        &[0x60, 0x80][..],
        &copy,
        &[POP],
        &allocated(&length, &[], &[]),
    ]
    .concat();
    assert_eq!(found(&[&early]), known);
    assert_eq!(found(&[&first, &allocated(&length, &[], &[])]), unknown);
    // Nothing was copied, another number of bytes, or only sometimes.
    let half = [&length[..], &[0x60, 1, 0x1c]].concat();
    let sometimes = skip_if_argument_3(&copy);
    for shows in [
        &[][..],
        &copied_behind(&argument(1)),
        &copied_behind(&half),
        // 32 bytes from there.
        &[&[0x60, 32][..], &length, &[0x82, CALLDATACOPY]].concat(),
        &[
            &argument(1)[..],
            &[0x60, copy.len() as u8 + 3, 0x58, ADD, JUMPI],
            &copy,
            &[0x5b],
        ]
        .concat(),
    ] {
        assert_eq!(
            found(&[&allocated(&length, &[], shows)]),
            unknown,
            "{shows:x?}"
        );
    }
    assert_eq!(found(&[&allocated(&length, &[], &sometimes)]), unknown);
    // The pointer is used before the copy.
    let used = [
        &argument(0)[..],
        &[0x60, 0x40, MLOAD, MSTORE],
        &put(0, 1),
        &[0x60, 32, 0x60, 0x40, MLOAD, KECCAK256, PUSH0, SSTORE],
    ]
    .concat();
    let code = |between: &[u8], shows: &[u8]| {
        let code = [&set[..], &allocated(&length, between, shows)].concat();
        told(&[&code]).swap_remove(0)
    };
    assert_eq!(code(&[], &[&copy[..], &used].concat()), known);
    assert_eq!(code(&used, &copy), unknown);
}

/// `if (length > n) stop` and the like.
#[test]
fn a_length_is_small_if_a_branch_shows_it() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let length = argument(2);
    let limit = [0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let huge = [PUSH0, NOT];
    // Goes on if `length op limit` is zero, or if it is not.
    let test = |op: u8, limit: &[u8], is_zero: bool| {
        let not: &[u8] = if is_zero { &[0x15] } else { &[] };
        let branch = [0x60, 4, 0x58, ADD, JUMPI, 0x00, 0x5b];
        [limit, &length, &[op], not, &branch].concat()
    };
    let (lt, gt, eq) = (0x10, 0x11, 0x14);
    for (op, limit, is_zero, is_known) in [
        (gt, &limit[..], true, true),
        (gt, &limit[..], false, false),
        (gt, &huge[..], true, false),
        (lt, &limit[..], false, true),
        (lt, &limit[..], true, false),
        (eq, &limit[..], false, true),
        (eq, &limit[..], true, false),
        // As signed numbers, large ones are less than zero.
        (0x12, &limit[..], false, false),
        (0x13, &limit[..], true, false),
    ] {
        let code = [test(op, limit, is_zero), allocated(&length, &[], &[])].concat();
        let expected = if is_known {
            "0x = keccak(a0)"
        } else {
            "0x = ?"
        };
        let found = behind_pointer(&[&set, &code], &next);
        assert_eq!(found, expected, "{op:#x} {limit:x?} {is_zero}");
    }
}

/// Of two conditions, both hold behind `a && b`, and none behind `!(a || b)`.
#[test]
fn only_what_a_joined_condition_says_about_a_length_counts() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let is_large = [&[0x60, 0xff][..], &argument(2), &[0x11]].concat();
    let is_small = [&is_large[..], &[0x15]].concat();
    let (and, or) = (0x16, 0x17);
    for (test, op, goes_on_if, is_known) in [
        (&is_small, and, true, true),
        (&is_small, or, true, false),
        (&is_large, or, false, true),
        (&is_large, and, false, false),
    ] {
        let not: &[u8] = if goes_on_if { &[] } else { &[0x15] };
        let branch = [0x60, 4, 0x58, ADD, JUMPI, 0x00, 0x5b];
        let test = [test, &argument(1)[..], &[op], not, &branch].concat();
        let code = [test, allocated(&argument(2), &[], &[])].concat();
        let expected = if is_known {
            "0x = keccak(a0)"
        } else {
            "0x = ?"
        };
        let found = behind_pointer(&[&set, &code], &next);
        assert_eq!(found, expected, "{op:#x} {goes_on_if}");
    }
}

/// `new = old + round(length); if (new > 2^64 - 1 || new < old) panic()`, which solc checks since 0.6.
#[test]
fn a_new_pointer_is_compared_with_the_old_one() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let limit = [0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let is_large = [&limit[..], &[0x81, 0x11]].concat();
    let is_less = [0x81, 0x81, 0x10];
    let grow = [
        &argument(2)[..],
        &[0x60, 0xff, 0x16, 0x60, 0x40, MLOAD, ADD, 0x60, 0x40, MSTORE],
    ];
    let found = |tests: &[&[u8]]| {
        let sum = [&[0x60, 0x40, MLOAD][..], &argument(2), &[0x81, ADD]].concat();
        let stop_if = [0x15, 0x60, 4, 0x58, ADD, JUMPI, 0x00, 0x5b];
        let tests = tests.iter().flat_map(|test| [*test, &stop_if]);
        let tests: Vec<u8> = tests.flatten().copied().collect();
        let code = [&sum[..], &tests, &[0x60, 0x40, MSTORE, 0x50]].concat();
        // The old pointer is no constant.
        let grow = skip_if_argument_3(&grow.concat());
        behind_pointer(&[&set, &grow, &skip_if_argument_3(&code)], &next)
    };
    assert_eq!(found(&[&is_large, &is_less]), "0x = keccak(a0)");
    assert_eq!(found(&[&is_large]), "0x = ?");
    assert_eq!(found(&[&is_less]), "0x = ?");
}

/// A pointer is only used when it is loaded again, but a write hits its target at once.
#[test]
fn a_copy_says_nothing_about_a_write_before_it() {
    // MSTORE(0x80, argument 0); SSTORE(0, KECCAK256(0x80, 32))
    let first = [&argument(0)[..], &[0x60, 0x80, MSTORE]].concat();
    let hash = [0x60, 32, 0x60, 0x80, KECCAK256, PUSH0, SSTORE];
    // The length is a variable: argument 2, or argument 1 on one of two ways.
    let other = [&[0x50][..], &argument(1)].concat();
    let length = [&argument(2)[..], &skip_if_argument_3(&other)].concat();
    // MSTORE(0xa0 + length, argument 1)
    let write = [&argument(1)[..], &[0x81, 0x60, 0xa0, ADD, MSTORE]].concat();
    let copy = [0x80, PUSH0, 0x61, 1, 0, CALLDATACOPY];
    let found = |parts: [&[u8]; 3]| told(&[&length, &first, &parts.concat()]);
    assert_eq!(found([&copy, &write, &hash]), ["0x = keccak(a0)"]);
    assert_eq!(found([&write, &hash, &copy]), ["0x = ?"]);
}

/// The length that is copied in the next turn of a loop is another one.
#[test]
fn a_length_that_was_replaced_is_another_length() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    // `before; loop { each; if (!argument 1) break; pointer = 0x80 + round(top); after }; copy(0x80, 0, top)`
    let found = |before: &[u8], each: &[u8], after: &[u8]| {
        let store = [
            &[0x80, 0x60, 0x1f, ADD, 0x60, 0x1f, NOT, 0x16][..],
            &[0x60, 0x80, ADD, 0x60, 0x40, MSTORE],
            after,
        ]
        .concat();
        let test = [
            &argument(1)[..],
            &[0x15, 0x60, store.len() as u8 + 8, 0x58, ADD, JUMPI],
        ];
        let start = [&[0x5b][..], each, &test.concat(), &store].concat();
        let back = [0x60, start.len() as u8 + 2, 0x58, 0x03, 0x56, 0x5b];
        let copy = [0x80, PUSH0, 0x60, 0x80, CALLDATACOPY, 0x50];
        let code = [before, &start, &back, &copy].concat();
        behind_pointer(&[&set, &code], &next)
    };
    let length = argument(2);
    assert_eq!(found(&length, &[], &[]), "0x = keccak(a0)");
    // Replaced on the way back, and loaded again.
    let other = [&[0x50][..], &argument(0)].concat();
    assert_eq!(found(&length, &[], &other), "0x = ?");
    assert_eq!(found(&[], &[0x60, 7, 0x54], &[0x50]), "0x = ?");
}

/// solc loads the length of a string from storage twice: to allocate memory, and to copy it.
#[test]
fn a_slot_has_the_same_length_until_something_can_change_it() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let load = |slot: u8| [0x60, slot, 0x54];
    let found = |between: &[u8], slot: u8| {
        let code = allocated(&load(7), between, &copied_behind(&load(slot)));
        behind_pointer(&[&set, &code], &next)
    };
    assert_eq!(found(&[], 7), "0x = keccak(a0)");
    assert_eq!(found(&[], 8), "0x = ?");
    let store = [&argument(1)[..], &argument(0), &[SSTORE]].concat();
    assert_eq!(found(&store, 7), "0x = ?");
    let call = |op: u8| [&[PUSH0; 6][..], &[op, 0x50]].concat();
    assert_eq!(found(&call(DELEGATECALL), 7), "0x = ?");
}

/// Calls the function at `at`. `args` pushes what it is called with, the first one last.
fn called(at: usize, args: &[u8]) -> Vec<u8> {
    // From `PC` to the last byte.
    let back = args.len() as u8 + 6;
    let jump = [0x61, (at >> 8) as u8, at as u8, 0x56, 0x5b];
    [&[0x60, back, 0x58, ADD][..], args, &jump].concat()
}

/// Like `behind_pointer`, with functions that stay apart. `before` gets their addresses.
fn behind_pointer_with(functions: &[&[u8]], before: impl Fn(&[usize]) -> Vec<u8>) -> String {
    let mut code = vec![0x61, 0, 0, 0x56];
    let mut at = Vec::new();
    for body in functions {
        at.push(code.len());
        code.extend([&[0x5b][..], body, &[0x56]].concat());
    }
    let start = code.len();
    code[1..3].copy_from_slice(&(start as u16).to_be_bytes());
    let load = [0x60, 0x40, MLOAD];
    let parts = [
        &[0x5b, 0x60, 0x80, 0x60, 0x40, MSTORE][..],
        &before(&at),
        &load,
        &argument(0),
        &[0x81, MSTORE],
        &load,
        &[0x60, 64, ADD, 0x60, 0x40, MSTORE],
        &put(0, 1),
        &[0x60, 32, 0x90, KECCAK256, PUSH0, SSTORE],
    ];
    code.extend(parts.concat());
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
    assert_eq!(program.functions.len(), functions.len() + 1);
    facts(&program.functions[0]).pop().expect("a store")
}

/// Finds `[return address, length, to]` on the stack: `CALLDATACOPY(to, 0, length)`.
const COPY: [u8; 3] = [PUSH0, 0x90, CALLDATACOPY];

/// `copy(length, to)` only returns if the length was small, and so does what calls it.
#[test]
fn a_length_is_small_if_a_function_returned_that_copied_as_many_bytes() {
    let length = argument(2);
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let found_with = |to: &[u8], body: &[u8], passed: &[u8]| {
        behind_pointer_with(&[body], |at| {
            allocated(&length, &[], &called(at[0], &[passed, to].concat()))
        })
    };
    let found = |body: &[u8], passed: &[u8]| found_with(&[0x60, 0x80], body, passed);
    assert_eq!(found(&COPY, &length), known);
    // The pointer is loaded again for the call, before anything was copied.
    let load = [0x60, 0x40, MLOAD];
    assert_eq!(found_with(&load, &COPY, &length), unknown);
    let hash = [0x60, 32, 0x60, 0x40, MLOAD, KECCAK256, PUSH0, SSTORE];
    assert_eq!(found(&[&hash[..], &COPY].concat(), &length), unknown);
    // A copy of another number of bytes, or no copy on one of two ways.
    assert_eq!(found(&COPY, &argument(1)), unknown);
    let half = [&[0x90, 0x60, 1, 0x1c, 0x90][..], &COPY].concat();
    assert_eq!(found(&half, &length), unknown);
    let sometimes = skip_if_argument_3(&[&[0x81, 0x81][..], &COPY].concat());
    let sometimes = [&sometimes[..], &[0x50, 0x50]].concat();
    assert_eq!(found(&sometimes, &length), unknown);
    let leave = skip_if_argument_3(&[0x50, 0x50, 0x56]);
    assert_eq!(found(&[&leave[..], &COPY].concat(), &length), unknown);
    // The number is replaced before the copy, which says nothing about the one that was passed.
    let replace = [&[0x90, 0x50][..], &argument(1), &[0x90]].concat();
    assert_eq!(found(&[&replace[..], &COPY].concat(), &length), unknown);
    let sometimes = skip_if_argument_3(&replace);
    assert_eq!(found(&[&sometimes[..], &COPY].concat(), &length), unknown);
    // Only one of two ways leads to the call.
    let sometimes = behind_pointer_with(&[&COPY], |at| {
        let call = called(at[0], &[&length[..], &[0x60, 0x80]].concat());
        allocated(&length, &[], &skip_if_argument_3(&call))
    });
    assert_eq!(sometimes, unknown);
}

/// A function that only calls itself with the same length has not shown anything about it.
#[test]
fn a_function_that_calls_itself_has_to_copy_at_the_end() {
    let length = argument(2);
    let found = |end: &[u8]| {
        // if (!argument 3) self(length, to); end
        let call = called(4, &[0x82, 0x82]);
        let body = [&skip_if_argument_3(&call)[..], end].concat();
        behind_pointer_with(&[&body], |at| {
            assert_eq!(at, [4]);
            let call = called(at[0], &[&length[..], &[0x60, 0x80]].concat());
            allocated(&length, &[], &call)
        })
    };
    assert_eq!(found(&COPY), "0x = keccak(a0)");
    assert_eq!(found(&[0x50, 0x50]), "0x = ?");
}

/// In `f(a, b)`, only the callers know which one is the pointer. solc clears the word behind a copy like that.
#[test]
fn either_argument_of_a_function_can_be_the_pointer() {
    let small = [&argument(2)[..], &[0x60, 0xff, 0x16]].concat();
    // The pointer is no constant.
    let grow = [&small[..], &[0x60, 0x40, MLOAD, ADD, 0x60, 0x40, MSTORE]].concat();
    let grow = skip_if_argument_3(&grow);
    // MSTORE(a + b, 1)
    let clear = [ADD, 0x60, 1, 0x90, MSTORE];
    let load = [0x60, 0x40, MLOAD];
    let found = |args: &[&[u8]]| {
        behind_pointer_with(&[&clear], |at| {
            // `argument 0` stays at the pointer only if the function writes behind it.
            let calls = args.iter().map(|args| called(at[0], args));
            let hash = [&[0x60, 32][..], &load, &[KECCAK256, PUSH0, SSTORE]].concat();
            let write = [&argument(0)[..], &load, &[MSTORE]].concat();
            let calls: Vec<u8> = calls.flatten().collect();
            [&grow[..], &calls, &write, &put(0, 1), &hash, &[0x00]].concat()
        })
    };
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let small = [&small[..], &[0x60, 32, ADD]].concat();
    let first = [&small[..], &load].concat();
    let last = [&load[..], &small].concat();
    assert_eq!(found(&[&first]), known);
    assert_eq!(found(&[&last]), known);
    // One time it is this one, and one time the other one, or none is.
    assert_eq!(found(&[&first, &last]), unknown);
    let none = [&argument(1)[..], &argument(2)].concat();
    assert_eq!(found(&[&none]), unknown);
    let large = [&argument(1)[..], &load].concat();
    assert_eq!(found(&[&large]), unknown);
}

/// solc 0.8 decodes the length of a string in storage in a function, and calls that twice.
#[test]
fn a_function_returns_the_same_for_the_same_as_long_as_it_depends_on_nothing_else() {
    // [return address, word]: return word >> 1, or (word >> 1) & 0x7f if the lowest bit is not set
    let half = [0x80, 0x60, 1, 0x1c];
    let is_long = [0x81, 0x60, 1, 0x16, 0x60, 6, 0x58, ADD, JUMPI];
    let decode = [
        &half[..],
        &is_long,
        &[0x60, 0x7f, 0x16, 0x5b, 0x90, 0x50, 0x90],
    ]
    .concat();
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let load = |slot: u8| [0x60, slot, 0x54];
    let found = |body: &[u8], between: &[u8], slot: u8| {
        behind_pointer_with(&[body], |at| {
            let copy = copied_behind(&called(at[0], &load(slot)));
            allocated(&called(at[0], &load(7)), between, &copy)
        })
    };
    assert_eq!(found(&decode, &[], 7), known);
    assert_eq!(found(&decode, &[], 8), unknown);
    let store = |slot: u8| [&argument(1)[..], &[0x60, slot, SSTORE]].concat();
    assert_eq!(found(&decode, &store(7), 7), unknown);
    assert_eq!(found(&decode, &skip_if_argument_3(&store(7)), 7), unknown);
    // It adds something that can be another number the next time.
    for more in [
        &[RETURNDATASIZE][..],
        &[0x5a],
        &load(9),
        &[0x60, 0x20, MLOAD],
    ] {
        let body = [&decode[..decode.len() - 1], more, &[ADD, 0x90]].concat();
        let between = put(0x20, 1);
        assert_eq!(found(&body, &between, 7), unknown, "{more:x?}");
    }
    // It writes to storage itself, so the word that is loaded next can be another one.
    let writes = [&store(7)[..], &decode].concat();
    assert_eq!(found(&writes, &[], 7), unknown);
}

/// `f(p, n)` returns `mload(p) + n`. A caller knows that much about the result, but only `f` has loaded the word, so
/// the difference to something else must not claim that the caller computes it from a load of its own.
#[test]
fn a_word_that_another_function_loaded_is_no_part_of_a_difference() {
    // Of these arguments of the caller [return address, p, n].
    let number = [0x81];
    let part = |mask: u8| vec![0x81, 0x60, mask, 0x16];
    for minus in [number.to_vec(), part(31), part(0xf0), vec![0x60, 31]] {
        let mut code = vec![0x61, 0, 0, 0x56];
        let function = code.len();
        code.extend([0x5b, 0x90, MLOAD, ADD, 0x90, 0x56]);
        // `g(p, n)` stores `f(p, n) - minus`. Memory is still as it was when `g` was called, so what it holds has
        // a name there.
        let caller = code.len();
        let store = [0x90, 0x03, PUSH0, SSTORE, 0x50, 0x50, 0x56];
        code.extend(
            [
                &[0x5b][..],
                &called(function, &[0x82, 0x82]),
                &minus,
                &store,
            ]
            .concat(),
        );
        code[2] = code.len() as u8;
        let args = [&argument(1)[..], &argument(2)].concat();
        code.extend([&[0x5b][..], &put(0, 3), &called(caller, &args), &[0x00]].concat());
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = lift_with_calls(&code, &insns, &cfg, [0; 4]).expect("lifts");
        assert_eq!(program.functions.len(), 3);
        let store = program.functions.iter().find_map(|function| {
            let mut effects = function.blocks.iter().flat_map(|block| &block.effects);
            Some((function, effects.find(|effect| effect.op == SSTORE)?))
        });
        let (caller, store) = store.expect("a store");
        // Everything that the stored value is computed from.
        let mut waiting = vec![store.args[1]];
        let mut results = 0;
        while let Some(id) = waiting.pop() {
            match caller.value(id) {
                Value::Op { op, args } => {
                    assert_ne!(*op, MLOAD, "{minus:x?}");
                    waiting.extend(args);
                }
                Value::Returned { .. } => results += 1,
                _ => {}
            }
        }
        assert_eq!(results, 1, "{minus:x?}");
    }
}

/// A function that hashes leaves what it wrote behind its argument, unless a caller passes an address in the
/// scratch space.
#[test]
fn an_argument_is_only_a_pointer_if_all_callers_pass_one() {
    // [return address, to]: MSTORE(to, argument 0); MSTORE(0, argument 1)
    let body = [&argument(0)[..], &[0x81, MSTORE], &put(0, 1), &[0x50]].concat();
    let found = |addresses: &[&[u8]]| {
        behind_pointer_with(&[&body], |at| {
            // SSTORE(0, KECCAK256(to, 32)), for the last one.
            let hash = [0x60, 32, 0x90, KECCAK256, PUSH0, SSTORE, 0x00];
            let calls = addresses
                .iter()
                .map(|to| [to, &called(at[0], &[0x81])[..]].concat());
            [&calls.collect::<Vec<_>>().concat()[..], &hash].concat()
        })
    };
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let load = [0x60, 0x40, MLOAD];
    assert_eq!(found(&[&load]), known);
    assert_eq!(found(&[&[0x60, 0xa0], &load]), known);
    assert_eq!(found(&[&argument(2)]), unknown);
    assert_eq!(found(&[&argument(2), &load]), unknown);
    assert_eq!(found(&[&[0x60, 0x10], &load]), unknown);
}

/// What a function does counts as well if it leaves that to another one.
#[test]
fn what_a_function_calls_belongs_to_it() {
    let length = argument(2);
    let load = |slot: u8| [0x60, slot, 0x54];
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    // The first function has `body`, and the second one does `first`, calls it, and does `last`.
    let found = |body: &[u8], last: &[u8], before: &dyn Fn(usize) -> Vec<u8>| {
        let outer = [&called(4, &[])[..], last].concat();
        behind_pointer_with(&[body, &outer], |at| {
            assert_eq!(at[0], 4);
            before(at[1])
        })
    };
    // Loads the pointer before anything was copied.
    let copy = |at: usize| {
        let call = called(at, &[&length[..], &[0x60, 0x80]].concat());
        allocated(&length, &[], &call)
    };
    let write = |to: &[u8]| [&[0x60, 32][..], to, &[KECCAK256, PUSH0, SSTORE]].concat();
    assert_eq!(found(&write(&[0x60, 0xa0]), &COPY, &copy), known);
    assert_eq!(found(&write(&[0x60, 0x40, MLOAD]), &COPY, &copy), unknown);
    // Changes the slot between two loads.
    let slot = |at: usize| allocated(&load(7), &called(at, &[]), &copied_behind(&load(7)));
    assert_eq!(found(&put(0x20, 1), &[], &slot), known);
    let store = [&argument(1)[..], &[0x60, 7, SSTORE]].concat();
    assert_eq!(found(&store, &[], &slot), unknown);
    // Returns another number each time. The outer function gets a word, and has two numbers at the end.
    let half = |at: usize| {
        let call = called(at, &load(7));
        allocated(&call, &put(0x20, 1), &copied_behind(&call))
    };
    let sum = [ADD, 0x60, 1, 0x1c, 0x90];
    assert_eq!(found(&[0x60, 5, 0x90], &sum, &half), known);
    assert_eq!(found(&[0x60, 0x20, MLOAD, 0x90], &sum, &half), unknown);
}

/// On one of two ways, storage changed and was loaded again. Which load gave the same number is not known then.
#[test]
fn a_slot_that_was_loaded_on_two_ways_needs_the_same_number_on_both() {
    let load = [0x60, 7, 0x54];
    let found = |change: &[u8]| {
        let copy = [&[0x60, 0x80][..], &copied_behind(&load), &[0x50]].concat();
        let again = skip_if_argument_3(&[change, &load, &[0x50]].concat());
        behind_pointer_with(&[], |_| {
            [&copy[..], &again, &allocated(&load, &[], &[])].concat()
        })
    };
    assert_eq!(found(&[]), "0x = keccak(a0)");
    let store = [&argument(1)[..], &[0x60, 7, SSTORE]].concat();
    assert_eq!(found(&store), "0x = ?");
}

/// Which argument was copied and which result was returned matters.
#[test]
fn arguments_and_results_of_a_function_are_told_apart() {
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    let length = argument(2);
    // [return address, to, length]: CALLDATACOPY(to, 0, length)
    let copy = [0x90, PUSH0, 0x90, CALLDATACOPY];
    let found = |args: [&[u8]; 2]| {
        let call = |at: usize| called(at, &args.concat());
        behind_pointer_with(&[&copy], |at| allocated(&length, &[], &call(at[0])))
    };
    assert_eq!(found([&[0x60, 0x80], &length]), known);
    assert_eq!(found([&length, &[0x60, 32]]), unknown);
    // [return address, word]: return (word >> 1, word >> 2)
    let halves = [0x80, 0x60, 2, 0x1c, 0x90, 0x60, 1, 0x1c, 0x91];
    let (first, second) = ([0x50], [0x90, 0x50]);
    let found = |one: &[u8], other: &[u8]| {
        behind_pointer_with(&[&halves], |at| {
            let call = called(at[0], &[0x60, 7, 0x54]);
            let [one, other] = [one, other].map(|kept| [&call[..], kept].concat());
            allocated(&one, &[], &copied_behind(&other))
        })
    };
    assert_eq!(found(&first, &first), known);
    assert_eq!(found(&second, &second), known);
    assert_eq!(found(&first, &second), unknown);
    assert_eq!(found(&second, &first), unknown);
}

/// `MSTORE(old, 1); end = old + length; to = old; do { MSTORE(to, 1); to += 32 } while (end > to)`
#[test]
fn a_length_is_small_behind_a_loop_that_writes_as_far() {
    let set = [0x60, 0x80, 0x60, 0x40, MSTORE];
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let found = |length: &[u8], more: &[u8]| {
        let end = [length, &[0x81, ADD], more].concat();
        let start = [&[0x60, 1, 0x81, MSTORE][..], &end, &[0x81]].concat();
        let body = [0x5b, 0x60, 1, 0x81, MSTORE, 0x60, 32, ADD];
        // 13 bytes back from `PC` to the `JUMPDEST`.
        let test = [0x81, 0x81, 0x10, 0x60, 13, 0x58, 0x03, JUMPI, 0x50, 0x50];
        let copy = [&start[..], &body, &test].concat();
        behind_pointer(&[&set, &allocated(length, &[], &copy)], &next)
    };
    let half = [&argument(2)[..], &[0x60, 1, 0x1c]].concat();
    assert_eq!(found(&half, &[]), "0x = keccak(a0)");
    // The end can lie before the start here, because the sum exceeds 256 bits.
    assert_eq!(found(&argument(2), &[]), "0x = ?");
    let more = [&argument(1)[..], &[ADD]].concat();
    assert_eq!(found(&half, &more), "0x = ?");
}

/// Before 0.4.22, solc had no word of zeros behind the pointer, and the heap started at 0x60.
#[test]
fn the_heap_of_old_compilers_starts_right_behind_the_pointer() {
    let set = |to: u8| [0x60, to, 0x60, 0x40, MSTORE];
    let small = [&argument(2)[..], &[0x60, 0xff, 0x16]].concat();
    let sum = [&small[..], &[0x60, 0x40, MLOAD, ADD]].concat();
    let grow = skip_if_argument_3(&[&sum[..], &[0x60, 0x40, MSTORE]].concat());
    let next = [0x60, 0x40, MLOAD, 0x60, 64, ADD];
    let (known, unknown) = ("0x = keccak(a0)", "0x = ?");
    assert_eq!(behind_pointer(&[&set(0x60), &grow], &next), known);
    // The pointer itself lies there.
    assert_eq!(behind_pointer(&[&set(0x5f), &grow], &next), unknown);
    // The contract starts with another value, so this is no start of the heap.
    let later = [&set(0x80)[..], &set(0x60), &grow].concat();
    assert_eq!(behind_pointer(&[&later], &next), unknown);
    // 0x60 is a multiple of 0x20, but becomes 0x40 or 0 with the others.
    for (n, expected) in [(0x1f, known), (0x3f, unknown), (0x7f, unknown)] {
        let mask = [0x60, n, NOT, 0x16, 0x60, 0x40, MSTORE];
        let round = skip_if_argument_3(&[&sum[..], &mask].concat());
        let found = behind_pointer(&[&set(0x60), &round], &next);
        assert_eq!(found, expected, "{n:#x}");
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
