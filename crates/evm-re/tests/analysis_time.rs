//! One analysis, and the skeleton made from it, may only take a bounded amount of time, whatever the code contains.
//!
//! A limit on abstract states or instructions bounds the time only if each of them costs about the same.
//! Every program here makes one step expensive, or repeats work that a limit does not count, and fills
//! a contract of maximum size with it. A random search does not find such programs, because nothing gets
//! slower until most of the pieces are in place. They were found by reading loops inside loops.

mod hostile;

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::opcode::{OpcodeInfo, decode_opcode};
use hostile::{
    MAX_CODE_LEN, one_type_behind_many_slots, push2, shifting_stacks, tables_behind_a_table,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const STOP: u8 = 0x00;
const DIV: u8 = 0x04;
const EXP: u8 = 0x0a;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const NOT: u8 = 0x19;
const SHL: u8 = 0x1b;
const KECCAK256: u8 = 0x20;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const REVERT: u8 = 0xfd;

/// CPU time of this thread, which other processes do not change. Elsewhere than on Linux, wall time.
fn cpu_time(start: Instant) -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let nanos = stat.split(' ').next().and_then(|n| n.parse().ok());
    nanos.map_or_else(|| start.elapsed(), Duration::from_nanos)
}

/// CPU time for the report on `code` and for its skeleton.
fn time_of(code: &[u8]) -> Duration {
    assert!(code.len() <= MAX_CODE_LEN, "{} bytes of code", code.len());
    let start = Instant::now();
    let before = cpu_time(start);
    let names = BTreeMap::new();
    let analysis = analyze_bytecode(code).0;
    drop(emit_solidity_skeleton_with_code(
        code, &analysis, &names, &names,
    ));
    cpu_time(start).saturating_sub(before)
}

/// `limit` is in seconds, for a build without optimizations. Those take about ten times as long as
/// release builds.
///
/// The limits were set for 24,576 bytes, each below the time that some fault took. With [`MAX_CODE_LEN`], a limit is higher
/// by at most as much as the time of its program, and never by more than the size (2.67 times). So none has more room
/// than before. Where a runner of GitHub came close, the limit is higher, and the test says how long its fault took.
fn assert_fast(name: &str, code: &[u8], limit: u64) {
    let taken = time_of(code);
    println!("{name}, {} bytes: {taken:?}", code.len());
    assert!(
        taken <= Duration::from_secs(limit),
        "{name} took {taken:?}, the limit is {limit} s"
    );
}

/// `piece`, as often as it fits into `len` bytes.
fn repeat_to(len: usize, piece: &[u8]) -> Vec<u8> {
    piece.repeat(len / piece.len())
}

/// The dispatcher of a contract with `functions` functions that all start right behind it. It begins as
/// solc begins, with the free memory pointer, because some passes only look at such contracts.
fn dispatcher(functions: u32) -> Vec<u8> {
    const COMPARISON_LEN: usize = 11;
    let mut code = vec![PUSH1, 0x80, PUSH1, 0x40, MSTORE];
    code.extend([PUSH0, CALLDATALOAD, PUSH1, 0xe0, 0x1c]); // SHR
    let body = code.len() + functions as usize * COMPARISON_LEN + 1;
    for i in 0..functions {
        let [a, b, c, d] = (0x1020_3040 + i * 0x0101).to_be_bytes();
        code.extend([DUP1, PUSH4, a, b, c, d, EQ]);
        code.extend(push2(body));
        code.push(JUMPI);
    }
    code.push(STOP);
    assert_eq!(code.len(), body);
    code
}

/// A long block that every function runs. It leaves thousands of copies of a value on the stack, and
/// negates it thousands of times before it branches on it. What a branch says about each of those
/// values must not take a search through all of the stack, once per function.
#[test]
fn functions_that_branch_on_a_value_negated_many_times() {
    let mut code = dispatcher(300);
    let body = code.len();
    let third = (MAX_CODE_LEN - body - 10) / 3;
    code.extend([JUMPDEST, CALLDATALOAD]);
    code.extend(vec![DUP1; third]);
    code.extend(vec![ISZERO; 2 * third]);
    code.extend(push2(body));
    code.extend([JUMPI, STOP]);
    assert_fast("negations", &code, 20);
}

/// `piece` behind `code`, as often as it fits into `len` bytes, in a loop that enters its blocks with one more return
/// address on the stack on every turn.
fn deepening_loop(mut code: Vec<u8>, piece: &[u8], len: usize) -> Vec<u8> {
    let body = code.len();
    code.push(JUMPDEST);
    code.extend(repeat_to(len - body - 10, piece));
    code.extend(push2(body));
    code.extend([DUP1, JUMP]);
    code
}

/// 2^256 - 3, raised to its own power again and again. An exponent has up to 256 bits, so one instruction can take hundreds of
/// multiplications. The base is odd and not 2^256 - 1, because there are short cuts for the others.
fn powers() -> Vec<u8> {
    let base = [PUSH1, 2, NOT];
    [&base[..], &[DUP1, EXP].repeat(28), &[POP]].concat()
}

#[test]
fn powers_with_large_exponents() {
    let piece = [&[JUMPDEST][..], &powers()].concat();
    // A budget ends the work here, and more code takes about as long.
    const LEN: usize = 24_576;
    // On its own, and as the body of many functions. These took 2.7 and 3.2 s, and more than 25 s each without the guard
    // in `cfa/word.rs`. A slow runner of GitHub takes up to twice as long.
    for (prefix, limit) in [(Vec::new(), 10), (dispatcher(50), 25)] {
        let code = deepening_loop(prefix, &piece, LEN);
        assert_fast("powers", &code, limit);
    }
}

/// The same behind the selector of an error, where a pass may look for the `REVERT` that returns it.
#[test]
fn powers_on_the_way_to_a_revert() {
    // JUMPDEST; mstore(0, 0x12345678 << 224)
    let stores_error = [
        &[JUMPDEST, PUSH4, 0x12, 0x34, 0x56, 0x78][..],
        &[PUSH1, 0xe0, SHL, PUSH0, MSTORE],
    ];
    // The jump may land on each of them.
    let mut code = vec![PUSH1, 0x80, PUSH1, 0x40, MSTORE, PUSH0, CALLDATALOAD, JUMP];
    let piece = [&stores_error.concat()[..], &powers()].concat();
    code.extend(repeat_to(MAX_CODE_LEN - code.len() - 4, &piece));
    code.extend([PUSH1, 4, PUSH0, REVERT]);
    assert_fast("powers before a revert", &code, 3);
}

/// The largest word, divided by 1 again and again. The quotient has 256 bits, so one instruction takes
/// hundreds of rounds if it is divided bit by bit.
#[test]
fn quotients_of_large_words() {
    let ones = [&[JUMPDEST, PUSH1, 1][..], &[DUP1; 27]].concat();
    let piece = [&ones[..], &[PUSH0, NOT], &[DIV; 28], &[POP]].concat();
    let code = deepening_loop(Vec::new(), &piece, MAX_CODE_LEN);
    assert_fast("quotients", &code, 10);
}

/// The same word, hashed again and again by every function. A hash takes as long as dozens of instructions.
#[test]
fn hashes_of_the_same_word() {
    let stores_one = [JUMPDEST, PUSH1, 1, PUSH0, MSTORE];
    let hashes = [PUSH1, 0x20, PUSH0, KECCAK256, POP].repeat(24);
    let piece = [&stores_one[..], &hashes].concat();
    let code = deepening_loop(dispatcher(20), &piece, MAX_CODE_LEN);
    assert_fast("hashes", &code, 24);
}

/// A loop of blocks that are full of `op`, each time with the same operands: a copy of the last of the 17 `words`, and
/// on top of it copies of the one below.
fn loop_with(op: OpcodeInfo, words: &[u8]) -> Vec<u8> {
    let copies = (0..op.inputs).map(|taken| if taken == 0 { DUP1 } else { DUP1 + taken + 1 });
    let once = copies.chain([op.byte, POP]).collect::<Vec<_>>();
    let piece = [&[JUMPDEST][..], words, &repeat_to(110, &once), &[POP; 17]].concat();
    deepening_loop(vec![PUSH1, 0x80, PUSH1, 0x40, MSTORE], &piece, 6_000)
}

/// Limits count instructions, so none may hide a long computation. `EXP` did, and once it was left out, `DIV` was
/// added next to it and did the same. This tries all that compute one word from others.
#[test]
fn no_arithmetic_on_constants_takes_much_longer_than_the_rest() {
    let words = |below: &[u8], top: &[u8]| [below, &[DUP1; 15], top].concat();
    let operands = [
        words(&[PUSH0, NOT], &[PUSH1, 1]), // the largest word and 1, for long quotients
        words(&[PUSH0, NOT], &[DUP1]),     // only the largest word, for long powers
        words(&[PUSH1, 0x40], &[DUP1]),
    ];
    let ops = (0x01..0x20)
        .map(decode_opcode)
        .filter(|op| !op.is_unknown());
    let programs = ops.flat_map(|op| {
        operands
            .each_ref()
            .map(|words| (op.name, loop_with(op, words)))
    });
    let timed: Vec<_> = programs
        .map(|(name, code)| (time_of(&code), name, code))
        .collect();
    let mut times: Vec<_> = timed.iter().map(|(time, name, _)| (*time, name)).collect();
    times.sort_unstable();
    // The clock may tick only every 4 ms.
    let limit = (times[times.len() / 2].0 * 4).max(Duration::from_millis(50));
    println!(
        "{} programs, limit {limit:?}, slowest {:?}",
        times.len(),
        &times[times.len() - 4..]
    );
    // Again, because a busy machine makes a program look slow now and then.
    let is_slow = |code: &[u8]| (0..3).all(|_| time_of(code) > limit);
    let slow = timed
        .iter()
        .filter(|(time, _, code)| *time > limit && is_slow(code));
    let slow: Vec<_> = slow.map(|(time, name, _)| (name, time)).collect();
    assert!(slow.is_empty(), "limit {limit:?}, but {slow:?}");
}

/// Behind a jump to an unknown target, every block may be entered on its own. What the whole contract
/// has in common, such as its `JUMPDEST`s, must not be collected again for each.
#[test]
fn many_blocks_behind_an_unknown_jump() {
    let unknown_jump = [PUSH0, CALLDATALOAD, JUMP];
    let halting = repeat_to(MAX_CODE_LEN - 3, &[JUMPDEST, STOP]);
    assert_fast("halting blocks", &[&unknown_jump[..], &halting].concat(), 4);

    // The first blocks are a loop with a new context on every turn.
    let mut code = unknown_jump.to_vec();
    code.extend([JUMPDEST; 60]);
    code.extend(push2(3));
    code.extend([DUP1, JUMP]);
    code.resize(MAX_CODE_LEN, JUMPDEST);
    assert_fast("blocks behind a loop", &code, 8);
}

/// Several ways into one long run of blocks, each with its own `value` in 110 stack items and `words`
/// words of memory. Every block has to look at all of them.
fn diverging_states(
    ways: usize,
    words: usize,
    value: impl Fn(u8) -> Vec<u8>,
    data: &[u8],
) -> Vec<u8> {
    let mut code = Vec::new();
    for way in 0..ways {
        code.extend(value(way as u8));
        code.extend([DUP1; 110]);
        for word in 0..words {
            code.push(DUP1);
            code.extend(push2(0x200 + 32 * word));
            code.push(MSTORE);
        }
        // if calldata[way]: go on to the run, else: the next way
        code.extend([PUSH1, way as u8, CALLDATALOAD]);
        code.extend(push2(MAX_CODE_LEN / 2));
        code.push(JUMPI);
    }
    assert!(code.len() <= MAX_CODE_LEN / 2, "{} bytes", code.len());
    code.resize(MAX_CODE_LEN - data.len() - 1, JUMPDEST);
    code.push(STOP);
    code.extend(data);
    code
}

/// Different numbers in every word, so the states that meet in a block agree on nothing.
#[test]
fn states_with_many_different_values() {
    for ways in [4, 12] {
        let code = diverging_states(ways, 120, |way| vec![PUSH1, way + 1], &[]);
        assert_fast("different values", &code, 13);
    }
}

/// Every stack item could be one of the event topics in the code, and is none.
#[test]
fn stacks_of_long_words_next_to_many_topics() {
    let topics = (0..250u16).flat_map(|i| {
        let [high, low] = i.to_be_bytes();
        let word = [0x80, high, low, 0x37].repeat(8);
        [vec![PUSH32], word].concat()
    });
    let topics: Vec<u8> = topics.collect();
    // A return address in memory keeps the ways apart, as in Vyper.
    let prologue = |way| {
        let address = push2(MAX_CODE_LEN / 2 + usize::from(way));
        [&address[..], &[PUSH0, MSTORE, PUSH0, NOT]].concat()
    };
    let code = diverging_states(12, 0, prologue, &topics);
    assert_fast("long words", &code, 15);
}

/// Functions that hash two literals of which one could be the place of a struct (ERC-7201). Whether it is one
/// shows in the code, so a pass may look through all of it, but not once per function.
///
/// The bytes behind them look like the end of such a place at every second offset. The target of the last
/// jump is unknown, so no pass can rule out that they run.
#[test]
fn many_functions_that_hash_a_word_that_may_be_in_the_code() {
    let mut code = dispatcher(1_000);
    code.extend([JUMPDEST, PUSH1, 5, PUSH0, MSTORE, PUSH32]);
    // Different bytes, as in a hash: a pass can tell at once that a repeated byte is no such place.
    code.extend((0xa1..=0xc0).chain([PUSH1, 0x20, MSTORE]));
    code.extend([PUSH1, 0x40, PUSH0, 0x20, CALLDATALOAD, JUMP]); // KECCAK256
    code.extend((code.len()..MAX_CODE_LEN).map(|at| match at % 2 {
        0 => 0,
        _ => 0x81 + (at / 2 * 37 % 119) as u8,
    }));
    assert_fast("hashes of literals", &code, 50);
}

/// Cheap instructions, each of which a pass may answer with a walk through the whole stack: other copies
/// of a value that is compared or cleaned change with it, and so do addresses once memory is allocated.
///
/// Execution halts with more than 1024 words on the stack, so a deeper one shows whether a pass knows that.
#[test]
fn instructions_that_look_at_a_deep_stack() {
    let looks: [&[u8]; 3] = [
        &[PUSH1, 1, DUP1 + 1, LT, POP],
        &[PUSH1, 0x40, MLOAD, POP],
        &[PUSH0, CALLDATALOAD, DUP1, PUSH1, 0xff, AND, EQ, POP],
    ];
    for look in looks {
        for depth in [1_000, 8_000] {
            let mut code = dispatcher(60);
            code.extend([JUMPDEST, CALLVALUE]);
            code.extend(vec![DUP1; depth]);
            let start = push2(code.len());
            code.push(JUMPDEST);
            code.extend(repeat_to(MAX_CODE_LEN - code.len() - 4, look));
            code.extend(start);
            code.push(JUMP);
            // These took at most 4.4 s. A walk that went on where the stack overflows took 31 s, with 24,576 bytes.
            assert_fast("deep stack", &code, 20);
        }
    }
}

/// Every turn of a loop makes new sets of addresses, one per word of a deep stack.
#[test]
fn stacks_that_shift_by_one_address_per_turn() {
    assert_fast("shifting stacks", &shifting_stacks(), 10);
}

/// 20 functions, each of which stores the same 2,000 variables into a slot of its own, dispatched as
/// Vyper does it. The type of each such slot depends on all variables.
#[test]
fn many_variables_that_are_stored_in_many_slots() {
    const FUNCTIONS: usize = 20;
    const VARIABLES: usize = 2_000;
    const SSTORE: u8 = 0x55;
    const CALLER: u8 = 0x33;
    // if calldatasize < 4: fall back; mstore(28, calldataload(0)); mload(0)
    let mut code = vec![PUSH1, 0x04, 0x36, LT, ISZERO];
    code.extend([&push2(13)[..], &[JUMPI], &push2(0), &[JUMP, JUMPDEST]].concat());
    code.extend([PUSH1, 0, CALLDATALOAD, PUSH1, 28, MSTORE, PUSH1, 0, MLOAD]);
    let entries = code.len() + FUNCTIONS * 11 + 1;
    let body = entries + FUNCTIONS * 8;
    for i in 0..FUNCTIONS {
        let selector = (0x1111_1111 + i as u32 * 0x0101_0101).to_be_bytes();
        code.extend([&[DUP1, PUSH4][..], &selector, &[EQ]].concat());
        code.extend([&push2(entries + i * 8)[..], &[JUMPI]].concat());
    }
    code.push(STOP);
    for i in 0..FUNCTIONS {
        let slot = push2(0x7000 + i);
        code.extend([&[JUMPDEST][..], &slot, &push2(body), &[JUMP]].concat());
    }
    assert_eq!(code.len(), body);
    code.push(JUMPDEST);
    for i in 1..=VARIABLES {
        // SLOAD; DUP2; SSTORE
        code.extend([&push2(i)[..], &[0x54, 0x81, SSTORE]].concat());
    }
    for i in 1..=VARIABLES {
        code.extend([&[CALLER][..], &push2(i), &[SSTORE]].concat());
    }
    // return sload(1)
    code.extend(
        [
            &push2(1)[..],
            &[0x54, PUSH0, MSTORE, PUSH1, 0x20, PUSH0, 0xf3],
        ]
        .concat(),
    );
    assert_fast("many variables in many slots", &code, 10);
}

/// Each entry of a jump table is entered with a stack of its own, and once more for each function.
#[test]
fn jump_tables_that_lead_to_jump_tables() {
    for goes_back in [false, true] {
        let code = tables_behind_a_table(&dispatcher(20), goes_back);
        assert_fast("jump tables", &code, 12);
    }
}

/// The type of each slot is built, and its structs are named, once more for each of them.
#[test]
fn one_type_that_many_slots_have() {
    assert_fast("types", &one_type_behind_many_slots(), 10);
}
