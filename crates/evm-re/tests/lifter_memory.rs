//! Lifting one function may only take a bounded amount of memory and time, whatever the code contains.

mod peak;
mod timing;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{LiftError, lift, lift_with_calls};

const SELECTOR: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
/// Largest code of a deployed contract (EIP-170).
const MAX_CODE_LEN: usize = 24_576;

/// `lift` and `lift_with_calls`, each with the number of effects that it gives.
fn lift_bounded(code: &[u8], name: &str) -> [Result<usize, LiftError>; 2] {
    assert!(code.len() <= MAX_CODE_LEN, "{name}");
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let copies = || lift(code, &insns, &cfg, SELECTOR).map(|function| vec![function]);
    let calls = || lift_with_calls(code, &insns, &cfg, SELECTOR).map(|program| program.functions);
    let runs: [&dyn Fn() -> _; 2] = [&copies, &calls];
    runs.map(|run| {
        let ((functions, mib), took) = timing::timed(|| peak::peak_mib(run));
        assert!(mib < 192, "{name} held {mib} MiB");
        assert!(took.as_secs() < 5, "{name} took {took:?}");
        let blocks = functions.iter().flatten().flat_map(|f| &f.blocks);
        let effects = blocks.map(|block| block.effects.len()).sum();
        functions.map(|_| effects)
    })
}

/// JUMPDEST, `words` times CALLVALUE, SLOAD if there are any, so that no two copies compute the same, `piece` as often as there is room, and a jump back to the start.
fn loop_that_leaves(words: usize, piece: &[u8]) -> Vec<u8> {
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x5b];
    code.extend(vec![0x34; words]);
    code.extend((words > 0).then_some(0x54));
    let room = MAX_CODE_LEN - code.len() - 3;
    code.extend(piece.repeat(room / piece.len()));
    code.extend([0x60, 5, 0x56]);
    code
}

/// There is a copy of the loop for each height of the stack. So a few KB of code become millions of effects or values,
/// before anything that is counted per step runs out.
#[test]
fn a_loop_with_a_long_body_that_leaves_words_on_the_stack() {
    let programs: [(&str, &[u8], usize); 5] = [
        ("SLOAD", &[0x54], 7),
        ("CALLDATALOAD", &[0x35], 7),
        ("MLOAD", &[0x51], 7),
        ("SSTORE", &[0x34, 0x34, 0x55], 7),
        ("MLOAD in blocks of its own", &[0x80, 0x51, 0x5b, 0x01], 1),
    ];
    for (name, piece, words) in programs {
        let results = lift_bounded(&loop_that_leaves(words, piece), name);
        assert_eq!(results, [Err(LiftError::TooLarge); 2], "{name}");
    }
}

/// Internal functions are lifted one by one and all of them are kept. Each of these makes about half of what is allowed.
#[test]
fn many_functions_that_each_make_much() {
    const FUNCTIONS: usize = 16;
    const CALL: usize = 16;
    let first = 5 + FUNCTIONS * CALL + 1;
    let len = (MAX_CODE_LEN - first) / FUNCTIONS;
    let push2 = |n: usize| {
        let [high, low] = u16::try_from(n).expect("fits PUSH2").to_be_bytes();
        [0x61, high, low]
    };
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    for i in 0..FUNCTIONS {
        // if (calldataload(i)) function(); JUMPDEST
        let (behind, function) = (push2(code.len() + CALL - 1), push2(first + i * len));
        code.extend([0x60, i as u8, 0x35, 0x15]);
        code.extend([&behind[..], &[0x57], &behind, &function, &[0x56, 0x5b]].concat());
    }
    code.push(0x00);
    assert_eq!(code.len(), first);
    for i in 0..FUNCTIONS {
        // A loop that leaves 20 words.
        let start = code.len();
        code.push(0x5b);
        code.extend([0x34; 20]);
        code.resize(first + (i + 1) * len - 4, 0x54);
        code.extend([&push2(start)[..], &[0x56]].concat());
    }
    let results = lift_bounded(&code, "functions");
    assert_eq!(results, [Err(LiftError::TooLarge); 2]);
}

/// The limit is for copies. What is in the code once is lifted, even if it is all that a contract has room for.
#[test]
fn long_code_that_runs_once() {
    let mut code = vec![0x34];
    code.extend([0x54].repeat(MAX_CODE_LEN - 1));
    let effects = Ok(MAX_CODE_LEN - 1);
    assert_eq!(lift_bounded(&code, "once"), [effects, effects]);
    // The same as a loop that leaves the stack as it was.
    let code = loop_that_leaves(0, &[0x34, 0x54, 0x50]);
    // And the MSTORE in front of it.
    let effects = Ok(1 + code.iter().filter(|&&op| op == 0x54).count());
    assert_eq!(lift_bounded(&code, "loop"), [effects, effects]);
    // Every short copy of a loop that leaves a word is there, until the stack is full.
    let code = [0x5b, 0x34, 0x54, 0x5f, 0x56];
    let [copies, calls] = lift_bounded(&code, "short loop");
    assert_eq!(copies, calls);
    assert!(copies.is_ok_and(|effects| effects > 1_000), "{copies:?}");
}
