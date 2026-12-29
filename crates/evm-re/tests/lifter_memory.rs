//! Lifting a function, or all functions of a contract, may only take a bounded amount of memory and time, whatever the
//! code contains.

mod peak;
mod timing;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{Contract, LiftError, lift, lift_with_calls};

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
        // Without a limit on what is made, the memory is what fails. This took 4 s on a busy machine, and CI has slower ones.
        assert!(took.as_secs() < 10, "{name} took {took:?}");
        let blocks = functions.iter().flatten().flat_map(|f| &f.blocks);
        let effects = blocks.map(|block| block.effects.len()).sum();
        functions.map(|_| effects)
    })
}

fn push2(n: usize) -> [u8; 3] {
    let [high, low] = u16::try_from(n).expect("fits PUSH2").to_be_bytes();
    [0x61, high, low]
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

/// `start`, and then a loop that leaves CALLVALUE below the top of the stack, with `piece` as often as there is room.
fn repeated_behind(start: Vec<u8>, piece: &[u8]) -> Vec<u8> {
    let back = [&push2(start.len())[..], &[0x56]].concat();
    let mut code = [&start[..], &[0x5b, 0x34, 0x90]].concat();
    let room = MAX_CODE_LEN - code.len() - back.len();
    code.extend(piece.repeat(room / piece.len()));
    code.extend(back);
    code
}

/// One instruction and one edge can look at much, too, and the number of steps says nothing about that.
#[test]
fn single_steps_that_look_at_much() {
    // x = calldataload(0), and for each n: if (x >= n) stop(). Then y = 256 * x, as eight sums, and y is written to
    // itself. How large this address can be depends on 255 sums, and on all that is known about x.
    let mut limits = vec![0x5f, 0x35];
    for n in 0..600 {
        let behind = push2(limits.len() + 10);
        limits.extend(
            [
                &push2(5_000 + n)[..],
                &[0x81, 0x10],
                &behind,
                &[0x57, 0x00, 0x5b],
            ]
            .concat(),
        );
    }
    limits.push(0x80);
    limits.extend([0x80, 0x01].repeat(8));
    // iszero(iszero(.. calldataload(0))), a thousand times on the stack, if (..) stop(), and blocks that change nothing.
    let mut flags = [&[0x5f, 0x35][..], &[0x15; 20_000], &[0x80; 1_000]].concat();
    let behind = push2(flags.len() + 6);
    flags.extend([&[0x80][..], &behind, &[0x57, 0x00]].concat());
    flags.resize(MAX_CODE_LEN, 0x5b);
    // As many words in memory as are kept track of, and one of them is written again and again.
    let mut words = vec![0x34];
    for n in 0..300 {
        words.extend([&[0x34][..], &push2(32 * n), &[0x52]].concat());
    }
    // MAX / 1, the slowest result that is computed, 28 times.
    let ones = [&[0x60, 1][..], &[0x80; 27]].concat();
    let quotients = [&ones[..], &[0x5f, 0x19], &[0x04; 28], &[0x50]].concat();
    let programs = [
        (
            "limits of a sum",
            repeated_behind(limits, &[0x80, 0x80, 0x52]),
        ),
        ("a flag of a flag", flags),
        (
            "words in memory",
            repeated_behind(words, &[0x34, 0x5f, 0x52]),
        ),
        ("quotients", repeated_behind(vec![0x34], &quotients)),
    ];
    for (name, code) in programs {
        assert_eq!(
            lift_bounded(&code, name),
            [Err(LiftError::TooLarge); 2],
            "{name}"
        );
    }
}

fn selector(function: usize) -> [u8; 4] {
    (0x1234_5678 + function as u32).to_be_bytes()
}

/// A dispatcher for `functions` selectors, and the code of each. `body` gets a number and where it starts.
fn contract(functions: usize, bodies: usize, body: impl Fn(usize, usize) -> Vec<u8>) -> Vec<u8> {
    const TEST: usize = 11;
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x5f, 0x35, 0x60, 0xe0, 0x1c];
    let first = code.len() + functions * TEST + 1;
    let mut behind = Vec::new();
    let mut starts = Vec::new();
    for i in 0..bodies {
        starts.push(first + behind.len());
        behind.push(0x5b);
        behind.extend(body(i, first + behind.len()));
    }
    for i in 0..functions {
        // if (selector == ..) goto body;
        code.extend([&[0x80, 0x63][..], &selector(i), &[0x14]].concat());
        code.extend([&push2(starts[i % bodies])[..], &[0x57]].concat());
    }
    code.push(0x00);
    assert_eq!(code.len(), first);
    code.extend(behind);
    assert!(code.len() <= MAX_CODE_LEN);
    code
}

/// Two blocks that are entered with `items` pointers on the stack, and `edges` jumps from each one to the other.
fn blocks_with_many_edges(items: usize, edges: usize, start: usize) -> Vec<u8> {
    // mload(0x40) + n
    let pointers = |first: usize| {
        let pointer = |n: usize| [&[0x60, 0x40, 0x51][..], &push2(n), &[0x01]].concat();
        (first..first + items)
            .flat_map(pointer)
            .collect::<Vec<u8>>()
    };
    // if (calldataload(n)) goto to;  No `n` is an address in the code, or it would count as one to return to.
    let jumps = |to: usize| {
        let jump =
            move |n: usize| [&push2(MAX_CODE_LEN + n)[..], &[0x35], &push2(to), &[0x57]].concat();
        (0..edges).flat_map(jump).collect::<Vec<u8>>()
    };
    let way = items * 7;
    let other_way = start + 8 + way + 4;
    let one = other_way + 1 + way + 4;
    let other = one + 1 + edges * 8 + 1;
    let mut code = [&[0x5f, 0x35, 0x5b, 0x5b][..], &push2(other_way), &[0x57]].concat();
    code.extend([&pointers(1)[..], &push2(one), &[0x56]].concat());
    code.extend([&[0x5b][..], &pointers(2), &push2(other), &[0x56]].concat());
    code.extend([&[0x5b][..], &jumps(other), &[0x00]].concat());
    // And writes behind each of them.
    let writes = [0x60, 0x01, 0x90, 0x52].repeat(items);
    code.extend([&[0x5b][..], &jumps(one), &writes, &[0x00]].concat());
    code
}

type Results = Vec<Result<usize, LiftError>>;

/// The number of blocks of all functions, lifted one after the other, with copies and with calls. All of them are kept.
fn lift_all(code: &[u8], functions: usize, seconds: u64, name: &str) -> [Results; 2] {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    [false, true].map(|with_calls| {
        let run = || {
            let mut contract = Contract::new(code, &insns, &cfg);
            let lifted = (0..functions).map(|i| match with_calls {
                true => contract.lift_with_calls(selector(i)).map(|p| p.functions),
                false => contract.lift(selector(i)).map(|function| vec![function]),
            });
            lifted.collect::<Vec<_>>()
        };
        let ((lifted, mib), took) = timing::timed(|| peak::peak_mib(run));
        assert!(mib < 400, "{name} held {mib} MiB");
        assert!(took.as_secs() < seconds, "{name} took {took:?}");
        let blocks = |functions: Vec<_>| functions.iter().map(blocks).sum();
        lifted.into_iter().map(|f| f.map(blocks)).collect()
    })
}

fn blocks(function: &evm_re::ir::ssa::Function) -> usize {
    function.blocks.len()
}

/// Each function has its own limits. If that were all, a contract could multiply what one function costs by the
/// number of its selectors, which can be more than 2,000.
fn fails_as_a_whole(code: &[u8], functions: usize, name: &str) {
    for results in lift_all(code, functions, 15, name) {
        assert_eq!(results[0], Err(LiftError::TooLarge), "{name}");
        let is_left = |r: &&Result<_, _>| **r != Err(LiftError::ContractTooLarge);
        let lifted = results.iter().take_while(is_left).count();
        assert!((3..functions).contains(&lifted), "{name}: {lifted}");
        let mut rest = results[lifted..].iter();
        assert!(rest.all(|r| !is_left(&r)), "{name}");
    }
    // On its own, the last one has all that a function may cost.
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let last = lift(code, &insns, &cfg, selector(functions - 1));
    assert_eq!(last, Err(LiftError::TooLarge), "{name}");
}

#[test]
fn a_contract_whose_functions_make_many_effects() {
    // A loop that leaves 7 words, see above.
    let body = |_, start| {
        let load = [
            &[0x5b][..],
            &[0x34; 7],
            &[0x54; 8_000],
            &push2(start),
            &[0x56],
        ];
        load.concat()
    };
    fails_as_a_whole(&contract(20, 1, body), 20, "effects");
}

#[test]
fn a_contract_whose_functions_take_much_work() {
    let body = |_, start| blocks_with_many_edges(100, 500, start);
    fails_as_a_whole(&contract(40, 1, body), 40, "work");
}

/// The limit also ends contracts none of whose functions is too large.
#[test]
fn a_contract_whose_functions_are_only_too_large_together() {
    let code = contract(100, 1, |_, _| {
        [&[0x34][..], &[0x54; 20_000], &[0x00]].concat()
    });
    for results in lift_all(&code, 100, 15, "together") {
        let lifted = results.iter().take_while(|r| r.is_ok()).count();
        assert!((30..100).contains(&lifted), "{lifted}");
        let mut rest = results[lifted..].iter();
        assert!(rest.all(|r| *r == Err(LiftError::ContractTooLarge)));
    }
}

/// What an instruction reads from memory is listed for each one, so five bytes of code can stand for 256 words. None of
/// these functions is too large, and all that are lifted are kept.
#[test]
fn a_contract_whose_functions_read_much() {
    // 256 words, and log0(0, 8192)
    let word = |n: usize| [&[0x34][..], &push2(32 * n), &[0x52]].concat();
    let words: Vec<u8> = (0..256).flat_map(word).collect();
    let log = [&push2(8_192)[..], &[0x5f, 0xa0]].concat();
    let body = [words, log.repeat(1_500), vec![0x00]].concat();
    let code = contract(100, 1, |_, _| body.clone());
    for results in lift_all(&code, 100, 15, "read") {
        let lifted = results.iter().take_while(|r| r.is_ok()).count();
        assert!((3..100).contains(&lifted), "{lifted}");
        let mut rest = results[lifted..].iter();
        assert!(rest.all(|r| *r == Err(LiftError::ContractTooLarge)));
    }
}

/// What contracts really have does not come near the limit, and no function changes what another one becomes.
#[test]
fn a_contract_with_many_ordinary_functions() {
    const FUNCTIONS: usize = 250;
    // sstore(n, calldataload(4)), an allocation, and a write behind it.
    let body = |n: usize, _| {
        let store = [&[0x60, 0x04, 0x35][..], &push2(n), &[0x55]].concat();
        let allocate = [0x60, 0x40, 0x51, 0x80, 0x60, 0x20, 0x01, 0x60, 0x40, 0x52];
        [&store[..], &allocate, &[0x34, 0x90, 0x52, 0x00]].concat()
    };
    let code = contract(FUNCTIONS, FUNCTIONS, body);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let mut contract = Contract::new(&code, &insns, &cfg);
    for i in 0..FUNCTIONS {
        let (copies, calls) = (
            contract.lift(selector(i)),
            contract.lift_with_calls(selector(i)),
        );
        assert!(copies.is_ok() && calls.is_ok(), "{i}");
        // Each of them stores to its own slot.
        if i % 50 == 0 {
            assert_eq!(copies, lift(&code, &insns, &cfg, selector(i)), "{i}");
            let own = lift_with_calls(&code, &insns, &cfg, selector(i));
            assert_eq!(calls, own, "{i}");
            assert_ne!(copies, contract.lift(selector(i + 1)), "{i}");
        }
    }
}
