//! Findings leave out code that cannot run. Whatever does run must therefore be in the blocks that they
//! come from. Here contracts are run, instead of asking the engine what they do.

#[path = "common/evm.rs"]
mod evm;

use evm::{Call, Rng, Word, compute, run};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::opcode::decode_opcode;
use evm_re::{analyze_bytecode, keccak256_hex, runnable_cfg};
use std::collections::BTreeSet;

const MATRIX: &str = include_str!("fixtures/appended_data/matrix.txt");
/// Also those of `Maker`.
const FACTORY: [&str; 3] = ["ask()", "make()", "text()"];
const TABLES: [&str; 6] = [
    "a(uint256)",
    "b()",
    "c()",
    "d(address)",
    "e(address)",
    "f()",
];
const MAX_STEPS: usize = 5_000;

struct Build {
    name: String,
    selectors: Vec<Vec<u8>>,
    code: Vec<u8>,
}

/// Compiled contracts with creation code, strings, and jump tables behind their code.
fn builds() -> Vec<Build> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.map(|line| {
        let (name, code) = line.rsplit_once(' ').unwrap();
        let signatures: &[&str] = if name.starts_with("Tables") {
            &TABLES
        } else {
            &FACTORY
        };
        let selector = |signature: &&str| keccak256_hex(signature.as_bytes())[2..10].to_owned();
        let selectors = signatures.iter().map(selector);
        Build {
            name: name.to_owned(),
            selectors: selectors.map(|hex| hex::decode(hex).unwrap()).collect(),
            code: hex::decode(code).unwrap(),
        }
    })
    .collect()
}

/// The addresses of all instructions that `runs` calls of `code` get to. Most of them call a function of
/// `build`. Arguments and storage are often constants of the code, so comparisons with them hold too.
///
/// They can also be any address that a jump can go to, more often one of `pointers`. The engine must not rely
/// on what a compiler would store.
fn execute(
    build: &Build,
    code: &[u8],
    pointers: &[usize],
    runs: usize,
    rng: &mut Rng,
) -> BTreeSet<usize> {
    let insns = disassemble(code);
    let caller = Word::from_bytes(&[0xca; 20]);
    let targets: Vec<Word> = (insns.iter())
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| Word::from(insn.pc as u64))
        .collect();
    let mut common = [0, 0, 1, 1, 2, 32, 64, 1 << 40].map(Word::from).to_vec();
    common.extend([caller, caller, Word::MAX]);
    let constants: Vec<Word> = (insns.iter())
        .filter(|insn| insn.opcode.is_push())
        .map(|insn| Word::from_bytes(&insn.immediate))
        .collect();
    common.extend(pointers.iter().map(|&pc| Word::from(pc as u64)));

    let mut ran = BTreeSet::new();
    for _ in 0..runs {
        let mut pool = common.clone();
        if !constants.is_empty() {
            pool.extend((0..4).map(|_| constants[rng.below(constants.len())]));
        }
        if !targets.is_empty() {
            pool.extend((0..2).map(|_| rng.pick(&targets)));
        }
        let mut input = match rng.below(4) {
            0 => (0..rng.below(8)).map(|_| rng.next() as u8).collect(),
            _ => build.selectors[rng.below(build.selectors.len())].clone(),
        };
        for _ in 0..rng.below(8) {
            input.extend(rng.pick(&pool).bytes());
        }
        let call = Call {
            code,
            input: &input,
            value: rng.pick(&[0, 0, 0, 5]).into(),
            caller,
            pool: &pool,
        };
        ran.extend(run(&call, rng, MAX_STEPS));
    }
    ran
}

/// Runs `code` and checks that findings may come from all instructions that ran, which it returns. Also
/// returns whether the engine leaves out any `JUMPDEST`, where a jump could land.
fn run_and_check(
    build: &Build,
    code: &[u8],
    pointers: &[usize],
    runs: usize,
    rng: &mut Rng,
) -> (BTreeSet<usize>, bool) {
    let (_, insns, cfg) = analyze_bytecode(code);
    let runnable = runnable_cfg(&insns, &cfg);
    let mut ran = execute(build, code, pointers, runs, rng);
    // Metadata is no part of the CFG, unless code can run into it. Behind the code is a `STOP`.
    ran.retain(|pc| *pc < code.len());
    for &pc in &ran {
        let is_kept = runnable.block_containing_pc(pc).is_some();
        assert!(
            is_kept,
            "{}: {pc} runs in {}",
            build.name,
            hex::encode(code)
        );
    }
    let hides = runnable.valid_jumpdests.len() < cfg.valid_jumpdests.len();
    (ran, hides)
}

/// Expected values are from Python integers.
#[test]
fn the_interpreter_computes_like_the_evm() {
    let word = |hex: &str| Word::from_bytes(&hex::decode(format!("{hex:0>64}")).unwrap());
    for (opcode, a, b, expected) in [
        (
            0x01,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffa",
        ),
        (
            0x02,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "5e99062df3a7217237578c56f1c455d015a6dd2f29701f87da8e3f6b28fde20e",
        ),
        (
            0x03,
            "3116243bfd1d338d0038ec42650644",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "6a46d6165657f021584a40aa14a9e5bdecdb2bab0aa81e8f548e85a0579c647",
        ),
        (
            0x04,
            "453ea1da78633074b7970386fee29476",
            "18cb4a0d7d6225675",
            "2caf424b6851277c",
        ),
        (
            0x06,
            "453ea1da78633074b7970386fee29476",
            "18cb4a0d7d6225675",
            "abfb0718280fe0ca",
        ),
        (
            0x04,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "100000000000000000000000000000000000000000000000000000000",
            "f95b929e",
        ),
        (
            0x06,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "100000000000000000000000000000000000000000000000000000000",
            "9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
        ),
        (
            0x04,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "4",
        ),
        (
            0x06,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "91c59eb4109025647da11795139790db5411a7548389be444ec6c9bbc2e6d65",
        ),
        (
            0x04,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "8000000000000000000000000000000000000000000000000000000000000005",
            "1",
        ),
        (
            0x06,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "8000000000000000000000000000000000000000000000000000000000000005",
            "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa",
        ),
        (
            0x04,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "3",
            "5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            0x06,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "3",
            "0",
        ),
        (
            0x04,
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x06,
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
        ),
        (0x04, "453ea1da78633074b7970386fee29476", "0", "0"),
        (0x06, "453ea1da78633074b7970386fee29476", "0", "0"),
        (
            0x0b,
            "1",
            "18000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8000",
        ),
        (0x0b, "2", "7fffff", "7fffff"),
        (
            0x0b,
            "1f",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
        ),
        (
            0x0b,
            "0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
        ),
        (
            0x10,
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "1",
        ),
        (
            0x11,
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x12,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "1",
        ),
        (
            0x13,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "0",
        ),
        (
            0x12,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "1",
        ),
        (
            0x13,
            "1",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb",
            "1",
        ),
        (
            0x14,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "1",
        ),
        (
            0x16,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "380b820c920000a9e8285295021460240100022900421b4894b21090202b34a4",
        ),
        (
            0x17,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "fd5fdebedefedffdeafb5bff5ffffba5bb6bf37d9bd6ffdb97b7f8ffbcef3fff",
        ),
        (
            0x18,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "c5545cb24cfedf5402d3096a5deb9b81ba6bf1549b94e4930305e86f9cc40b5b",
        ),
        (
            0x19,
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
            "6a46d6165657f021584a40aa14a9e5bde9c9c9674ad64b56848af6dc314c002",
        ),
        (
            0x1a,
            "0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f9",
        ),
        (
            0x1a,
            "1f",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fd",
        ),
        (
            0x1a,
            "20",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x1b,
            "0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
        ),
        (
            0x1c,
            "0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
        ),
        (
            0x1d,
            "0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
        ),
        (
            0x1b,
            "1",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f2b7253d353501fbd4f6b7eabd6ac34842c6c6d316a536952f6ea12479d67ffa",
        ),
        (
            0x1c,
            "1",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "7cadc94f4d4d407ef53dadfaaf5ab0d210b1b1b4c5a94da54bdba8491e759ffe",
        ),
        (
            0x1d,
            "1",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fcadc94f4d4d407ef53dadfaaf5ab0d210b1b1b4c5a94da54bdba8491e759ffe",
        ),
        (
            0x1b,
            "40",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "ea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd0000000000000000",
        ),
        (
            0x1c,
            "40",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a",
        ),
        (
            0x1d,
            "40",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fffffffffffffffff95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a",
        ),
        (
            0x1b,
            "43",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "53dadfaaf5ab0d210b1b1b4c5a94da54bdba8491e759ffe80000000000000000",
        ),
        (
            0x1c,
            "43",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "1f2b7253d353501fbd4f6b7eabd6ac34842c6c6d316a5369",
        ),
        (
            0x1d,
            "43",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "ffffffffffffffffff2b7253d353501fbd4f6b7eabd6ac34842c6c6d316a5369",
        ),
        (
            0x1b,
            "e0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "3ceb3ffd00000000000000000000000000000000000000000000000000000000",
        ),
        (
            0x1c,
            "e0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "f95b929e",
        ),
        (
            0x1d,
            "e0",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffff95b929e",
        ),
        (
            0x1b,
            "ff",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            0x1c,
            "ff",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "1",
        ),
        (
            0x1d,
            "ff",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            0x1b,
            "100",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x1c,
            "100",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x1d,
            "100",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            0x1d,
            "4d",
            "3c0fce2cd6645fa9e8a8529f035efa259b08923d10c67fd994b2b8fda02f34a6",
            "1e07e7166b322fd4f454294f81af7d12cd84491e88633",
        ),
        (
            0x1c,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "0",
        ),
        (
            0x1d,
            "100000000000000000000000000000000000000000000000000",
            "f95b929e9a9a80fdea7b5bf55eb561a4216363698b529b4a97b750923ceb3ffd",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
    ] {
        let result = compute(opcode, &[word(a), word(b)]);
        assert_eq!(result, Some(word(expected)), "{opcode:#x} {a} {b}");
    }
}

#[test]
fn compiled_code_that_runs_is_not_hidden() {
    let mut rng = Rng::new(1);
    for build in builds() {
        // The constructor of `Factory` stores where the function with the only STATICCALL starts. This is
        // one of the last places before the call that a jump can go to.
        let insns = disassemble(&build.code);
        let call = insns.iter().position(|insn| insn.opcode.byte == 0xfa);
        let before = insns[..call.unwrap_or(0)].iter().rev();
        let places = before.filter(|insn| insn.opcode.byte == 0x5b);
        let pointers: Vec<_> = places.map(|insn| insn.pc).take(3).collect();

        let (ran, _) = run_and_check(&build, &build.code, &pointers, 1_500, &mut rng);
        // CREATE and that function, or the functions that a jump table leads to.
        let expected: &[u8] = match call {
            Some(_) => &[0xf0, 0xfa],
            None => &[0xf0, 0xf1, 0xf4, 0xff],
        };
        for opcode in expected {
            let did_run = ran.iter().any(|&pc| build.code[pc] == *opcode);
            assert!(did_run, "{}: {opcode:#x} did not run", build.name);
        }
    }
}

/// `code` with a few random changes to where it goes: a comparison becomes another one, or a jump leads
/// to another one of `targets`. All blocks stay where they are.
fn redirect(code: &[u8], targets: &[usize], rng: &mut Rng) -> Vec<u8> {
    let mut code = code.to_vec();
    let insns = disassemble(&code);
    let is_jump = |insn: &Instruction| matches!(insn.opcode.byte, 0x56 | 0x57);
    let jumps: Vec<usize> = (insns.windows(2))
        .filter(|pair| pair[0].opcode.byte == 0x61 && is_jump(&pair[1]))
        .map(|pair| pair[0].pc)
        .collect();
    // LT, GT, SLT, SGT, EQ
    let comparisons: Vec<usize> = (insns.iter())
        .filter(|insn| (0x10..=0x14).contains(&insn.opcode.byte))
        .map(|insn| insn.pc)
        .collect();
    for _ in 0..=rng.below(6) {
        if rng.below(2) == 0 {
            code[rng.pick(&comparisons)] = 0x10 + rng.below(5) as u8;
        } else {
            let at = rng.pick(&jumps) + 1;
            let target = rng.pick(targets) as u16;
            code[at..at + 2].copy_from_slice(&target.to_be_bytes());
        }
    }
    code
}

/// Half of the jumps lead to code that runs, and half of them anywhere, also into the data.
#[test]
fn redirected_code_that_runs_is_not_hidden() {
    let mut rng = Rng::new(2);
    let mut left_out = 0;
    for build in builds() {
        let (ran, _) = run_and_check(&build, &build.code, &[], 200, &mut rng);
        let jumpdests = |pcs: &mut dyn Iterator<Item = usize>| -> Vec<usize> {
            pcs.filter(|&pc| build.code[pc] == 0x5b).collect()
        };
        let running = jumpdests(&mut ran.into_iter());
        let all = jumpdests(&mut disassemble(&build.code).iter().map(|insn| insn.pc));
        for round in 0..60 {
            let targets = if round % 2 == 0 { &running } else { &all };
            let code = redirect(&build.code, targets, &mut rng);
            left_out += usize::from(run_and_check(&build, &code, &[], 20, &mut rng).1);
        }
    }
    // Otherwise there is nothing to hide.
    assert!(left_out > 200, "{left_out}");
}

/// Changed bytes move blocks and turn data into code, which no compiler does.
#[test]
fn changed_code_that_runs_is_not_hidden() {
    let mut rng = Rng::new(3);
    let mut left_out = 0;
    for build in builds() {
        for _ in 0..60 {
            let mut code = build.code.clone();
            for _ in 0..=rng.below(6) {
                let at = rng.below(code.len());
                code[at] = match rng.below(4) {
                    0 => 0x5b,
                    1 => rng.pick(&build.code),
                    _ => rng.next() as u8,
                };
            }
            left_out += usize::from(run_and_check(&build, &code, &[], 20, &mut rng).1);
        }
    }
    assert!(left_out > 200, "{left_out}");
}

/// The entries of a table, from the address of a `JUMPDEST; STOP` and that of a `JUMPDEST; CALLER;
/// SELFDESTRUCT`.
type Table = fn(u16, u16) -> [u16; 4];

/// A program that jumps through a table, as Vyper does: `before`, then `CODECOPY(at, table + index, 2)`,
/// `between`, and `JUMP(load)`. It also copies its last five bytes, `PUSH1 0; JUMPDEST; CALLER;
/// SELFDESTRUCT`, so these are data unless a jump lands there. An `INVALID` in front of them ends the table.
///
/// Returns whether a call selfdestructs, and whether the report says so.
fn table_jump(parts: [&str; 5], table: Table) -> (bool, bool) {
    let [before, index, at, between, load] = parts;
    let build = |ok: u16| {
        let (entries, tail) = (ok + 2, ok + 11);
        let copy = format!("6002{index}61{entries:04x}0160{at}39");
        let head = format!("600561{tail:04x}604039{before}{copy}{between}{load}565b00");
        let entries = table(ok, tail + 2).map(|entry| format!("{entry:04x}"));
        hex::decode(format!("{head}{}fe60005b33ff", entries.concat())).unwrap()
    };
    let ok = build(0).len() - 16;
    let code = build(ok as u16);
    let to = code.len() - 3;

    // The arguments and what other contracts return.
    let words = (0..8).chain([to as u64]).map(Word::from);
    let pool = [Word::from(to as u64)];
    let selfdestructs = words.into_iter().any(|word| {
        let call = Call {
            code: &code,
            input: &word.bytes(),
            value: Word::default(),
            caller: Word::MAX,
            pool: &pool,
        };
        (0..8).any(|seed| run(&call, &mut Rng::new(seed), 1_000).contains(&(to + 2)))
    });
    let (report, insns, cfg) = analyze_bytecode(&code);
    let is_reported = report.symbolic.selfdestruct_count == 1;
    // This has only the instructions, and has to read the same table from them.
    let kept = runnable_cfg(&insns, &cfg);
    assert_eq!(kept.block_containing_pc(to).is_some(), is_reported);
    (selfdestructs, is_reported)
}

/// The table says where the jump lands only if the jump goes to an entry of it, and to no other word.
#[test]
fn a_jump_through_a_table_is_reported_as_it_runs() {
    // Two times the argument modulo 2, modulo 3, and with only its last two bits.
    let [two, three, bits] = ["60025f350660011b", "60035f350660011b", "5f3560031660011b"];
    let load = "5f51"; // MLOAD(0)
    let ok: Table = |ok, _| [ok; 4];
    let last: Table = |ok, to| [ok, ok, ok, to];
    // So many instructions that no address behind them fits in a byte.
    let long = "5f50".repeat(128);
    for (name, parts, table) in [
        ("as in Vyper", ["", two, "1e", "", load], ok),
        ("masked", ["", two, "1e", "", "5f5161ffff16"], ok),
        (
            "the last entry is unused",
            ["", three, "1e", "", load],
            last,
        ),
        // MSTORE8(31, argument), which the entry overwrites
        ("before", ["5f35601f53", two, "1e", "", load], ok),
        ("longer code", ["", two, "1e", &long, load], ok),
        // MLOAD(0), then MSTORE(0, argument)
        ("after", ["", two, "1e", "", "5f515f355f52"], ok),
    ] {
        assert_eq!(table_jump(parts, table), (false, false), "{name}");
    }

    let argument = "5f35608052"; // MSTORE(128, argument)
    for (name, parts, table) in [
        ("the last entry", ["", bits, "1e", "", load], last),
        ("longer code", ["", bits, "1e", &long, load], last),
        // CODECOPY(128, 1 + (argument & 1), 2)
        (
            "another table before",
            ["600260015f3516600101608039", bits, "1e", "", load],
            last,
        ),
        ("no bound", ["", "5f3560011b", "1e", "", load], last),
        // The index is not multiplied, so an entry can begin in the middle of another one.
        (
            "across two entries",
            ["", "60025f3506", "1e", "", load],
            |_, to| [to >> 8, to << 8, 0, 0],
        ),
        // JUMP(MLOAD(0) & 0xff)
        ("a mask", ["", two, "1e", "", "5f5160ff16"], |_, to| {
            [0x1200 | to; 4]
        }),
        // The entry ends one byte before the word, and the argument is that byte.
        (
            "another word",
            ["5f35601f53", two, "1d", "", load],
            |_, _| [0; 4],
        ),
        // What writes to memory after the entry: MSTORE(0, argument), MSTORE8(31, argument), ...
        ("MSTORE", ["", two, "1e", "5f355f52", load], ok),
        ("MSTORE8", ["", two, "1e", "5f35601f53", load], ok),
        ("CALLDATACOPY", ["", two, "1e", "60205f5f37", load], ok),
        ("MCOPY", [argument, two, "1e", "602060805f5e", load], ok),
        ("EXTCODECOPY", ["", two, "1e", "60205f5f5f3c", load], ok),
        (
            "RETURNDATACOPY",
            ["5f5f5f5f5f5ffa50", two, "1e", "60205f5f3e", load],
            ok,
        ),
        // Calls that return 32 bytes to 0.
        ("CALL", ["", two, "1e", "60205f5f5f5f5f5ff150", load], ok),
        (
            "CALLCODE",
            ["", two, "1e", "60205f5f5f5f5f5ff250", load],
            ok,
        ),
        (
            "DELEGATECALL",
            ["", two, "1e", "60205f5f5f5f5ff450", load],
            ok,
        ),
        (
            "STATICCALL",
            ["", two, "1e", "60205f5f5f5f5ffa50", load],
            ok,
        ),
        // MSTORE8(31, argument) in a block of its own, if the call has no value
        (
            "a branch",
            ["", two, "1e", "3458600a01575f35601f535b", load],
            ok,
        ),
    ] {
        assert_eq!(table_jump(parts, table), (true, true), "{name}");
    }
}

/// One byte is not enough to say where a jump lands in longer code: the byte before it counts, too.
#[test]
fn a_table_of_bytes_does_not_hold_addresses_of_two() {
    // MSTORE(0, CALLDATALOAD(0)); CODECOPY(31, table + CALLDATALOAD(0) % 2, 1); JUMP(MLOAD(0)); JUMPDEST; STOP
    let program = |long: usize| {
        let to = 38 + 3 + long + 2;
        let mut code = hex::decode(format!(
            "600561{:04x}6040395f355f52600160025f350661{:04x}01601f395f51565b00fe{}",
            to - 2,
            32,
            format!("{:02x}", to & 0xff).repeat(8),
        ))
        .unwrap();
        code.resize(to - 2, 0x00);
        code.extend([0x60, 0x00, 0x5b, 0x33, 0xff]);
        (code, to)
    };
    for long in [0, 300] {
        let (code, to) = program(long);
        let word = Word::from((to & 0xff00) as u64);
        let call = Call {
            code: &code,
            input: &word.bytes(),
            value: Word::default(),
            caller: Word::MAX,
            pool: &[word],
        };
        let ran = run(&call, &mut Rng::new(1), 200);
        assert!(ran.contains(&(to + 2)), "{long}: {ran:?}");
        let found = analyze_bytecode(&code).0.symbolic;
        assert_eq!(found.selfdestruct_count, 1, "{long}");
    }
}

/// Random blocks that move addresses, arguments, and flags over the stack, call each other, and jump to
/// what they find there. The last ones are behind a `STOP`, and a `CODECOPY` states them as data.
///
/// `deep` ones start with more values than `SWAP16` reaches, and use DUPN, SWAPN, and EXCHANGE as well.
fn stack_program(rng: &mut Rng, deep: bool) -> (Vec<u8>, usize) {
    const BLOCKS: usize = 9;
    let copied = BLOCKS - 1 - rng.below(3);
    // `Err` is the address of a block.
    let mut blocks: Vec<Vec<Result<u8, usize>>> = Vec::new();
    for at in 0..BLOCKS {
        let mut block = vec![Ok(0x5b)];
        for _ in 0..1 + rng.below(7) {
            let depth = rng.below(3) as u8;
            match rng.below(if deep { 18 } else { 12 }) {
                0..=2 => block.push(Err(rng.below(BLOCKS))),
                3 => block.push(Ok(0x34)),               // CALLVALUE
                4 => block.extend([Ok(0x5f), Ok(0x35)]), // the argument
                5 | 6 => block.push(Ok(0x80 + depth)),
                7 | 8 => block.push(Ok(0x90 + depth)),
                9 => block.push(Ok(0x50)),
                10 => block.push(Ok(0x15)),
                // Operands of 17 to 19.
                12 | 13 => block.extend([Ok(0xe6), Ok(0x80 + depth)]),
                14 | 15 => block.extend([Ok(0xe7), Ok(0x80 + depth)]),
                // Now and then an operand that is not allowed.
                16 | 17 => {
                    block.extend([Ok(0xe8), Ok(rng.next() as u8 | 0x80 >> (rng.below(9) / 8))])
                }
                _ => block.push(Ok(0x5f)),
            }
        }
        // Only computed jumps lead to the copied blocks.
        match rng.below(8) {
            0..=2 => block.push(Ok(0x56)),
            3 => block.push(Ok(0x57)),
            4 | 5 if at < copied => block.extend([Err(rng.below(copied)), Ok(0x57)]),
            6 if at < copied => block.extend([Err(rng.below(copied)), Ok(0x56)]),
            _ => {}
        }
        if at + 1 == copied {
            block.push(Ok(0x00));
        }
        blocks.push(block);
    }
    let size = |block: &[Result<u8, usize>]| {
        let sizes = block.iter().map(|part| if part.is_ok() { 1 } else { 3 });
        sizes.sum::<usize>()
    };
    let below: Vec<_> = (0..if deep { 32 } else { 0 })
        .map(|_| match rng.below(3) {
            0 => Ok(0x5f),
            _ => Err(rng.below(BLOCKS)),
        })
        .collect();
    // PUSH1 length; PUSH2 start; PUSH0; CODECOPY
    let mut starts = vec![7 + size(&below)];
    for block in &blocks {
        starts.push(starts.last().unwrap() + size(block));
    }
    let start = starts[copied];
    let mut code = vec![0x60, (starts[BLOCKS] - start) as u8, 0x61];
    code.extend([(start >> 8) as u8, start as u8, 0x5f, 0x39]);
    for part in below.into_iter().chain(blocks.concat()) {
        match part {
            Ok(byte) => code.push(byte),
            Err(block) => code.extend([0x61, (starts[block] >> 8) as u8, starts[block] as u8]),
        }
    }
    (code, start)
}

#[test]
fn copied_code_that_random_jumps_get_to_is_kept() {
    let (runs, left_out) = run_stack_programs(false);
    // Both happen often enough for this to mean something.
    assert!(runs > 200 && left_out > 2_000, "{runs} {left_out}");
}

#[test]
fn copied_code_that_jumps_get_to_from_deep_in_the_stack_is_kept() {
    let (runs, left_out) = run_stack_programs(true);
    assert!(runs > 200 && left_out > 1_000, "{runs} {left_out}");
}

/// In how many programs copied code runs, and in how many the engine leaves it out.
fn run_stack_programs(deep: bool) -> (usize, usize) {
    let mut rng = Rng::new(30);
    let (mut runs, mut left_out) = (0, 0);
    for _ in 0..5_000 {
        let (code, start) = stack_program(&mut rng, deep);
        let insns = disassemble(&code);
        let kept = runnable_cfg(&insns, &ControlFlowGraph::build(&insns));
        let jumpdests = insns.iter().filter(|insn| insn.opcode.byte == 0x5b);
        let words = jumpdests.map(|insn| insn.pc as u64).chain([0, 1]);
        let mut ran = BTreeSet::new();
        for word in words {
            for value in [0, 1] {
                let call = Call {
                    code: &code,
                    input: &Word::from(word).bytes(),
                    value: Word::from(value),
                    caller: Word::MAX,
                    pool: &[],
                };
                ran.extend(run(&call, &mut Rng::new(0), 200));
            }
        }
        for &pc in &ran {
            assert!(
                pc >= code.len() || kept.block_containing_pc(pc).is_some(),
                "{pc} runs in {}",
                hex::encode(&code)
            );
        }
        runs += usize::from(ran.iter().any(|&pc| pc >= start && pc < code.len()));
        left_out += usize::from(kept.block_containing_pc(start).is_none());
    }
    (runs, left_out)
}

/// `2 ** bits + more`, modulo 2^256.
fn near_power(bits: usize, more: Word) -> Word {
    let mut bytes = [0; 32];
    bytes[31 - bits / 8] = 1 << (bits % 8);
    compute(0x01, &[Word::from_bytes(&bytes), more]).unwrap()
}

fn push32(code: &mut Vec<u8>, value: Word) {
    code.push(0x7f);
    code.extend(value.bytes());
}

/// PUSH1 5; PUSH2 tail; PUSH0; CODECOPY
const COPY_TAIL: [u8; 7] = [0x60, 5, 0x61, 0, 0, 0x5f, 0x39];

/// Checks a program that starts with [`COPY_TAIL`] and leaves `value` on the stack. It gets an `ADD` of what
/// is missing to the address of its last `JUMPDEST; CALLER; SELFDESTRUCT`, and a `JUMP`, in a block of its
/// own if `splits`. The copy states these last bytes as data, but the jump lands there.
///
/// Returns whether the engine knows the address: then the report leaves the code out if the jump goes one byte
/// further, where no `JUMPDEST` is.
fn is_kept_and_known(mut code: Vec<u8>, value: Word, argument: Word, splits: bool) -> bool {
    let to = code.len() + 33 + 1 + usize::from(splits) + 1 + 2;
    let add = code.len() + 33;
    push32(
        &mut code,
        compute(0x03, &[Word::from(to as u64), value]).unwrap(),
    );
    code.push(0x01);
    code.extend(splits.then_some(0x5b));
    // Nothing names the last JUMPDEST, so the jumps are always followed.
    code.extend([0x56, 0x60, 0x00, 0x5b, 0x33, 0xff, 0x5b]);
    [code[3], code[4]] = u16::try_from(to - 2).unwrap().to_be_bytes();

    let call = Call {
        code: &code,
        input: &argument.bytes(),
        value: Word::default(),
        caller: Word::MAX,
        pool: &[],
    };
    let ran = run(&call, &mut Rng::new(0), 200);
    assert_eq!(ran.last(), Some(&(to + 2)), "{}", hex::encode(&code));
    let is_kept = |code: &[u8]| analyze_bytecode(code).0.symbolic.selfdestruct_count == 1;
    assert!(is_kept(&code), "{to} runs in {}", hex::encode(&code));
    code[add - 1] ^= 1;
    !is_kept(&code)
}

/// What the engine computes from constants has to be what the EVM computes, or it has to say that it does not
/// know. A wrong address of a jump hides the code that really runs.
#[test]
fn copied_code_at_a_computed_address_is_kept() {
    let mut rng = Rng::new(33);
    let near = [Word::default(), 1.into(), 2.into(), Word::MAX];
    let (mut programs, mut known) = (0, 0);
    'programs: while programs < 3_000 {
        let argument = Word::from(rng.pick(&[0, 1, 7, 1 << 40]));
        let mut code = COPY_TAIL.to_vec();
        let mut stack: Vec<Word> = Vec::new();
        let mut steps = 1 + rng.below(4);
        while steps > 0 || stack.len() > 1 {
            if rng.below(6) == 0 {
                code.push(0x5b); // The rest is in another block.
            }
            if stack.len() < 2 || steps > 0 && rng.below(3) == 0 {
                steps = steps.saturating_sub(1);
                match rng.below(12) {
                    0 => {
                        stack.push(Word::from(code.len() as u64));
                        code.push(0x58); // PC
                    }
                    1 => {
                        stack.push(argument);
                        code.extend([0x5f, 0x35]);
                    }
                    _ => {
                        // Around the sizes at which a number of the engine or of the EVM ends.
                        let bits = rng.pick(&[8, 31, 32, 63, 64, 65, 128, 192, 255]);
                        let value = match rng.below(4) {
                            0 => Word::from(rng.below(300) as u64),
                            1 => rng.pick(&near),
                            _ => near_power(bits, rng.pick(&near)),
                        };
                        stack.push(value);
                        push32(&mut code, value);
                    }
                }
                continue;
            }
            let opcode = match rng.below(8) {
                0 => rng.pick(&[0x15, 0x19]),
                1 => rng.pick(&[0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x1a, 0x1d]),
                _ => rng.pick(&ARITHMETIC),
            };
            let inputs = usize::from(decode_opcode(opcode).inputs);
            let mut operands = stack.split_off(stack.len() - inputs);
            operands.reverse();
            // The interpreter does not divide large numbers.
            let Some(result) = compute(opcode, &operands) else {
                continue 'programs;
            };
            stack.push(result);
            code.push(opcode);
        }
        programs += 1;
        known += usize::from(is_kept_and_known(
            code,
            stack[0],
            argument,
            rng.below(4) == 0,
        ));
    }
    assert!(known > 1_000, "{known}");
}

/// ADD, MUL, SUB, DIV, MOD, EXP, AND, OR, XOR, SHL, SHR
const ARITHMETIC: [u8; 11] = [
    0x01, 0x02, 0x03, 0x04, 0x06, 0x0a, 0x16, 0x17, 0x18, 0x1b, 0x1c,
];

/// The engine keeps 64 bits of a constant. Here the result of each operation is an operand of another one for
/// which the other bits count, too.
#[test]
fn large_constants_are_not_taken_for_small_ones() {
    let one = Word::from(1);
    let small = [0, 1, 3, 64].map(Word::from);
    let large = [
        near_power(32, one),
        near_power(63, one),
        near_power(64, Word::MAX),
        near_power(64, Word::default()),
        near_power(64, one),
        Word::MAX,
    ];
    let numbers = [&small[..], &large].concat();
    // The operation, its other operand, and whether that is the first one.
    let uses = [
        None,                     // x
        Some((0x1c, 1, true)),    // x >> 1
        Some((0x1c, 64, true)),   // x >> 64
        Some((0x04, 3, false)),   // x / 3
        Some((0x06, 251, false)), // x % 251
        Some((0x1b, 1, false)),   // 1 << x
        Some((0x1c, 5, false)),   // 5 >> x
        Some((0x0a, 3, true)),    // 3 ** x
    ];
    let (mut programs, mut known, mut small) = (0, 0, 0);
    for opcode in ARITHMETIC.into_iter().chain([0x19]) {
        for (a, b) in (numbers.iter()).flat_map(|&a| numbers.iter().map(move |&b| (a, b))) {
            let operands = &[a, b][..usize::from(decode_opcode(opcode).inputs)];
            let result = compute(opcode, operands);
            for then in uses {
                let mut code = COPY_TAIL.to_vec();
                for &operand in operands.iter().rev() {
                    push32(&mut code, operand);
                }
                code.push(opcode);
                let mut value = result;
                if let Some((opcode, other, is_first)) = then {
                    let other = Word::from(other);
                    push32(&mut code, other);
                    code.extend((!is_first).then_some(0x90)); // SWAP1
                    code.push(opcode);
                    value = value.and_then(|x| {
                        compute(opcode, &if is_first { [other, x] } else { [x, other] })
                    });
                }
                if let Some(value) = value {
                    programs += 1;
                    let is_known = is_kept_and_known(code, value, one, false);
                    known += usize::from(is_known);
                    // If every number fits in 64 bits and nothing is lost on the way, there is no reason not to
                    // know the result.
                    let zero = Word::default();
                    let fits = |x: Word| x < near_power(64, zero);
                    let known_operands = match opcode {
                        0x16 => fits(a) || fits(b),
                        // The engine computes no powers with larger exponents. A power of 64 can overflow to 0.
                        0x0a => {
                            fits(a)
                                && b < near_power(32, zero)
                                && (a == zero || result != Some(zero))
                        }
                        0x1b => a < Word::from(64) && fits(b),
                        _ => fits(a) && fits(b),
                    };
                    if known_operands && fits(result.unwrap()) && fits(value) {
                        small += 1;
                        assert!(is_known, "{opcode:#x} {a:?} {b:?} {then:?}");
                    }
                }
            }
        }
    }
    assert!(programs > 6_000 && known > 3_000, "{programs} {known}");
    assert!(small > 500, "{small}");
}
