//! Jump targets that are computed from the largest numbers: sums, products, and shifts that do not fit into the type that
//! the engine keeps them in, and divisions by zero.
//!
//! Compilers write none of them, so changed programs hardly ever have one in the place where it matters. Each program here
//! is written for a place in `lib.rs` where a plain operator would panic in a build of the tests.

#[path = "common/evm.rs"]
#[allow(dead_code)]
mod evm;

use evm::{Call, Rng, Word, run};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, runnable_cfg};
use std::collections::{BTreeMap, BTreeSet};

/// From here on there are 8 times `JUMPDEST; STOP`, and then, at 0x50, the only entry of a table, which is 0x42.
const BLOCKS: usize = 0x40;

/// What a program computes, its code up to the jump, and where the jump lands. It fails for all other inputs. `X` is a word
/// that the caller chooses, `I` is `X % 5`, `M` pushes 2^64 - 1, the largest `usize`, and `W` the largest word.
const PROGRAMS: [(&str, &str, &[usize]); 47] = [
    // From constants.
    ("2^64 - 1 + 0x43", "M 6043 01", &[]),
    ("2^256 - 1 + 0x43", "W 6043 01", &[0x42]),
    ("(2^63 + 0x21) * 2", "678000000000000021 6002 02", &[]),
    ("(2^64 - 1) * (2^64 - 1)", "M M 02", &[]),
    ("1 - 0x43", "6043 6001 03", &[]),
    ("0x42 / 0 + 0x42", "5f 6042 04 6042 01", &[0x42]),
    ("0x42 % 0 + 0x42", "5f 6042 06 6042 01", &[0x42]),
    ("2 ** 64 + 0x42", "6040 6002 0a 6042 01", &[]),
    ("3 ** (2^64 - 1)", "M 6003 0a", &[]),
    ("0 ** 0 + 0x41", "5f 5f 0a 6041 01", &[0x42]),
    ("(1 << 64) + 0x42", "6001 6040 1b 6042 01", &[]),
    ("(1 << (2^64 - 1)) + 0x42", "6001 M 1b 6042 01", &[0x42]),
    ("(1 >> 64) + 0x42", "6001 6040 1c 6042 01", &[0x42]),
    ("(1 >> (2^64 - 1)) + 0x42", "6001 M 1c 6042 01", &[0x42]),
    ("~(2^64 - 0x43)", "67ffffffffffffffbd 19", &[]),
    // From an index, whose bound is a mask or a divisor.
    (
        "I * 2 + 0x42",
        "I 6002 02 6042 01",
        &[0x42, 0x44, 0x46, 0x48, 0x4a],
    ),
    ("(X & (2^64 - 1)) + 5", "X M 16 6005 01", &[]),
    ("((2^64 - 1) & X) + 5", "M X 16 6005 01", &[]),
    ("(X & (2^256 - 1)) + 5", "X W 16 6005 01", &[]),
    ("X % (2^64 - 1) + 5", "M X 06 6005 01", &[]),
    ("X % 0 + 0x42", "5f X 06 6042 01", &[0x42]),
    ("I * (2^64 - 1) + 0x42", "I M 02 6042 01", &[0x42]),
    (
        "I * (2^64 - 1) * 3 + 0x42",
        "I M 02 6003 02 6042 01",
        &[0x42],
    ),
    ("I + (2^64 - 1)", "I M 01", &[]),
    ("(I + (2^64 - 1)) * 3", "I M 01 6003 02", &[]),
    ("I + (2^64 - 1) + 0x43", "I M 01 6043 01", &[]),
    ("(I << 63) + 0x42", "I 603f 1b 6042 01", &[0x42]),
    ("(I << 64) + 0x42", "I 6040 1b 6042 01", &[0x42]),
    ("byte 2^64 - 1 of M, + 0x42", "M M 1a 6042 01", &[0x42]),
    (
        "((X & 1) << (2^64 - 1)) + 0x42",
        "6001 X 16 M 1b 6042 01",
        &[0x42],
    ),
    (
        "((X & 1) >> (2^64 - 1)) + 0x42",
        "6001 X 16 M 1c 6042 01",
        &[0x42],
    ),
    // From what is taken for an entry of a table: `(entry >> n) & mask`.
    ("((X & M) >> 200) & 0xffff", "X M 16 60c8 1c 61ffff 16", &[]),
    ("((X & M) >> M) & 0xffff", "X M 16 M 1c 61ffff 16", &[]),
    ("(X >> M) >> 1", "X M 1c 6001 1c", &[]),
    // From a table with one entry, by `CODECOPY(30, from, 2); JUMP(MLOAD(0))`. Behind the end of the code there are zeros.
    (
        "entry X % 1",
        "6002 6001 X 06 6001 1b 6050 01 601e 39 5f 51",
        &[0x42],
    ),
    (
        "entry X % 0",
        "6002 5f X 06 6001 1b 6050 01 601e 39 5f 51",
        &[0x42],
    ),
    (
        "entry I * (2^64 - 1)",
        "6002 I M 02 6050 01 601e 39 5f 51",
        &[0x42],
    ),
    (
        "entry I << 63",
        "6002 I 603f 1b 6050 01 601e 39 5f 51",
        &[0x42],
    ),
    (
        "entry I << 64",
        "6002 I 6040 1b 6050 01 601e 39 5f 51",
        &[0x42],
    ),
    ("a table at 2^64 - 1", "6002 I M 01 601e 39 5f 51", &[]),
    (
        "a table that ends at 2^64",
        "6002 I 67fffffffffffffffb 01 601e 39 5f 51",
        &[],
    ),
    // From memory, behind another `CODECOPY(to, from, len)`.
    ("a copy of 2^64 - 1 bytes", "M 6001 5f 39 5f 51", &[]),
    (
        "a copy from 2^64 - 1",
        "6002 M 601e 39 5f 51 6042 01",
        &[0x42],
    ),
    ("a copy to 2^64 - 1", "6002 6050 M 39 5f 51", &[]),
    (
        "a copy of nothing to 2^64 - 1",
        "5f 6050 M 39 5f 51 6042 01",
        &[0x42],
    ),
    ("a load from 2^64 - 1", "6002 6050 601e 39 M 51", &[]),
    (
        "a load from 2^64 - 32",
        "6002 6050 601e 39 67ffffffffffffffe0 51",
        &[],
    ),
];

fn program(code: &str) -> Vec<u8> {
    let code = code.replace('I', "6005 X 06").replace('X', "5f35");
    let code = code.replace(' ', "");
    let code = code.replace('M', "67ffffffffffffffff");
    let code = code.replace('W', &format!("7f{}", "ff".repeat(32)));
    let mut code = hex::decode(code + "56").unwrap();
    assert!(code.len() <= BLOCKS, "{}", code.len());
    code.resize(BLOCKS, 0xfe);
    code.extend([0x5b, 0x00].repeat(8));
    code.extend([0x00, 0x42]);
    code
}

/// The blocks from [`BLOCKS`] on that a call gets to, for inputs of zeros, of ones, and of random bytes.
fn entered(code: &[u8]) -> BTreeSet<usize> {
    let mut rng = Rng::new(1);
    let mut entered = BTreeSet::new();
    for round in 0..40 {
        let input: Vec<u8> = match round {
            0 => vec![0; 36],
            1 => vec![0xff; 36],
            _ => (0..36).map(|_| rng.next() as u8).collect(),
        };
        let call = Call {
            code,
            input: &input,
            value: Word::default(),
            caller: Word::MAX,
            pool: &[Word::MAX],
        };
        let ran = run(&call, &mut rng, 1_000);
        entered.extend(ran.into_iter().find(|&pc| pc >= BLOCKS));
    }
    entered
}

#[test]
fn a_target_computed_from_the_largest_numbers_is_right_or_unknown() {
    for (name, code, lands) in PROGRAMS {
        let code = program(code);
        let ran = entered(&code);
        assert!(ran.iter().eq(lands), "{name}: the test is wrong, {ran:x?}");

        let insns = disassemble(&code);
        let runnable = runnable_cfg(&insns, &ControlFlowGraph::build(&insns)).blocks;
        for at in lands {
            assert!(runnable.contains_key(at), "{name}: {at:#x} counts as data");
        }
        // The rest of the engine computes with the same numbers.
        let analysis = analyze_bytecode(&code).0;
        let none = BTreeMap::new();
        emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    }
}
