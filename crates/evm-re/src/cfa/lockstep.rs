//! Every instruction is executed on a concrete machine and on the abstract state side by side, and
//! each value the abstract state claims to know must be the concrete one.

use super::bounds::{MAX_STORED_BOUND, StoredBounds, assume};
use super::domain::{AbsState, AbsVal, HashOrder, Place};
use super::step::{Exit, Program, step_insn};
use super::values::{Values, return_pcs};
use crate::disasm::disassemble;
use crate::selector::analyze_dispatch_and_events;
use oracle::generate::{Rng, interesting_words, program};
use oracle::{Input, Machine, U256};
use std::collections::BTreeSet;

// The integration test uses the rest of it.
#[allow(dead_code)]
#[path = "../../tests/oracle/mod.rs"]
mod oracle;

/// Generated programs often loop forever, so more programs are worth more than longer runs.
const MAX_STEPS: usize = 300;

/// The first claim about a value that is wrong for the current concrete state. `stored` is what the claims assume.
fn contradiction(
    program: &Program<'_>,
    state: &AbsState,
    values: &Values,
    (machine, stored): (&Machine, StoredBounds),
    input: &Input,
) -> Option<String> {
    let number = |v: u128| U256::from_be(&v.to_be_bytes());
    let holds = |claim: &AbsVal, actual: U256| match claim {
        AbsVal::CallValue => actual.is_zero() == input.value.is_zero(),
        AbsVal::CallValueIsZero => actual.is_zero() != input.value.is_zero(),
        AbsVal::Range(_) => claim.range().is_none_or(|(low, high)| {
            // The end of a wider range may be assumed, also after a division.
            let is_assumed = stored != StoredBounds::Unknown && high >= MAX_STORED_BOUND >> 32;
            is_assumed || (number(low)..=number(high)).contains(&actual)
        }),
        AbsVal::Elements(_) => claim.slots_in_place().is_none_or(|slots| {
            let ends = [slots.first, slots.last].map(|word| U256::from_be(&word));
            stored != StoredBounds::Unknown || (ends[0]..=ends[1]).contains(&actual)
        }),
        AbsVal::TableEntry(entry) => {
            let mut numbers = program.numbers(*entry);
            numbers.any(|n| number(n as u128) == actual)
        }
        known => known.as_word32().is_none_or(|w| w == actual.to_be()),
    };
    if state.nothing_written && machine.memory.iter().any(|&byte| byte != 0) {
        return Some("something was written to memory".to_string());
    }
    for (depth, &claim) in state.stack.iter().rev().enumerate() {
        let claim = values.get(claim);
        // The abstract stack never holds more items than the real one.
        let actual = machine.peek(depth);
        if !actual.is_some_and(|actual| holds(&claim, actual)) {
            return Some(format!("stack item {depth} is {actual:?}, not {claim:?}"));
        }
    }
    for (offset, claim) in state.const_mem.iter() {
        let claim = values.get(claim);
        let byte = |i: usize| machine.memory.get(usize::from(offset) + i).copied();
        let word: [u8; 32] = std::array::from_fn(|i| byte(i).unwrap_or(0));
        if !holds(&claim, U256::from_be(&word)) {
            return Some(format!("memory at {offset:#x} is {word:x?}, not {claim:?}"));
        }
    }
    let mut left = state.bytes_left(values).into_iter();
    let wrong = left.find(|&(at, byte)| machine.memory.get(at).copied().unwrap_or(0) != byte);
    wrong.map(|(at, byte)| {
        format!("byte {at:#x} of memory is not {byte:#x}, which was left of a word")
    })
}

/// Whether the two words that the state compares between two blocks are in that order.
fn is_in_order(state: &AbsState, machine: &Machine) -> bool {
    state.below.is_none_or(|below| {
        let number = match below.number {
            Place::Stack(depth) => machine.peek(depth),
            Place::Memory(offset) => {
                let byte = |i: usize| machine.memory.get(usize::from(offset) + i).copied();
                let word: [u8; 32] = std::array::from_fn(|i| byte(i).unwrap_or(0));
                Some(U256::from_be(&word))
            }
        };
        let end = machine.peek(below.end);
        number.zip(end).is_some_and(|(number, end)| number < end)
    })
}

/// Runs `code` with at most `limit` different values and returns how many claims were checked.
fn run(code: &[u8], input: &Input, rng: &mut Rng, limit: usize) -> usize {
    run_and_compare(code, input, rng, limit).0
}

/// [`run`], and how often two words were compared between two blocks.
fn run_and_compare(code: &[u8], input: &Input, rng: &mut Rng, limit: usize) -> (usize, usize) {
    let insns = disassemble(code);
    let jumpdests: BTreeSet<usize> = insns
        .iter()
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| insn.pc)
        .collect();
    let program = Program::new(&insns, HashOrder::default());
    let mut values = Values::with_limit(return_pcs(&jumpdests), BTreeSet::new(), limit);
    let mut machine = Machine::new(code, input);
    let mut state = AbsState::at_start();
    let (mut claims, mut comparisons) = (0, 0);
    // First instruction of the current block, whether a jump ended it, and what the block compared.
    let mut block_start = 0;
    let mut has_jumped = false;
    let mut exit = Exit::default();
    // States seen at jump destinations. Joining with any of them must keep every claim true.
    let mut earlier: Vec<AbsState> = Vec::new();
    for _ in 0..MAX_STEPS {
        let Ok(at) = insns.binary_search_by_key(&machine.pc, |insn| insn.pc) else {
            break;
        };
        let insn = &insns[at];
        let after_jump = at.checked_sub(1).map(|i| insns[i].opcode.byte);
        if insn.opcode.byte == 0x5b || after_jump == Some(0x57) {
            if !has_jumped {
                program.leave((block_start, at), &mut state, &mut exit);
            }
            assert!(is_in_order(&state, &machine), "{}", hex::encode(code));
            comparisons += usize::from(state.below.is_some());
            block_start = at;
            has_jumped = false;
            exit = Exit::default();
        }
        if insn.opcode.byte == 0x5b {
            match rng.below(8) {
                // Functions are also analyzed on their own, where nothing is known about the caller.
                0 => state = AbsState::new(),
                1 | 2 if !earlier.is_empty() => {
                    let earlier = &earlier[rng.below(earlier.len())];
                    state.join_from(earlier, rng.below(2) == 0, &mut values);
                }
                _ => earlier.push(state.clone()),
            }
        }
        step_insn(&mut state, insn, &program, &mut values, &mut exit, None);
        if matches!(insn.opcode.byte, 0x56 | 0x57) {
            program.leave((block_start, at + 1), &mut state, &mut exit);
            has_jumped = true;
        }
        if insn.opcode.byte == 0x57
            && let Some(condition) = machine.peek(1)
        {
            let test = program.block_test(block_start, at + 1);
            let taken = !condition.is_zero();
            let can_be = assume(
                &mut state,
                &test,
                (&exit, StoredBounds::Assumed),
                taken,
                || true,
                &mut values,
            );
            assert!(can_be, "{:#x} goes on\n{}", insn.pc, hex::encode(code));
        }
        if machine.step().is_some() {
            break;
        }
        let run = (&machine, StoredBounds::Assumed);
        if let Some(wrong) = contradiction(&program, &state, &values, run, input) {
            let (name, pc) = (insn.opcode.name, insn.pc);
            panic!("{name} at {pc:#x}: {wrong}\n{}", hex::encode(code));
        }
        claims += state.stack.iter().filter(|v| !v.is_unknown()).count();
        claims += state.const_mem.iter().count();
    }
    (claims, comparisons)
}

/// A loop that goes on until its variable is equal to its end, in most programs as Vyper writes it. In the others, that
/// says less: nobody checks the end, the variable starts behind it or steps over it, or the end moves.
fn counting_loop(rng: &mut Rng) -> Vec<u8> {
    let (push1, dup1, dup2) = (0x60, 0x80, 0x81);
    let word = |rng: &mut Rng, at: u8, mask: u8| match rng.below(4) {
        0 => vec![push1, rng.below(5) as u8],
        1 => vec![push1, at, 0x35],
        _ => vec![push1, at, 0x35, push1, mask, 0x16],
    };
    let mut exits = Vec::new();
    let mut code = word(rng, 0x04, 7);
    if rng.below(4) > 0 {
        // GT(end, limit) leaves.
        code.extend([push1, rng.below(7) as u8, dup2, 0x11, push1, 0, 0x57]);
        exits.push(code.len() - 2);
    }
    if rng.below(4) > 0 {
        code.extend([dup1, 0x15, push1, 0, 0x57]);
        exits.push(code.len() - 2);
    }
    let start = match rng.below(4) {
        0 => word(rng, 0x24, 3),
        _ => vec![push1, rng.pick(&[0, 0, 0, 1, 2])],
    };
    let step = rng.pick(&[1, 1, 1, 1, 1, 2]);
    let is_in_memory = rng.below(3) == 0;
    code.extend(start);
    if is_in_memory {
        code.extend([push1, 0x80, 0x52, push1, 0x80, 0x90]);
    }
    let head = code.len() as u8;
    code.push(0x5b);
    if is_in_memory {
        // The address and the end are on the stack.
        code.extend([dup2, 0x51, push1, step, 0x01, dup1, 0x83, 0x52]);
        code.extend([dup2, 0x14, 0x15, push1, head, 0x57]);
    } else {
        for _ in 0..rng.below(3) {
            match rng.below(8) {
                // The end moves.
                0 => code.extend([0x90, push1, rng.below(3) as u8, 0x01, 0x90]),
                1 => code.extend([0x90, push1, 1, 0x1c, 0x90]),
                // Both change places and back.
                2 => code.extend([0x90, 0x90]),
                // Another block.
                3 => code.push(0x5b),
                4 => code.extend([dup1, push1, 9, 0x01, 0x50]),
                5 => code.extend([dup2, dup2, 0x01, 0x90, 0x50]),
                6 => code.extend([dup1, 0x90, 0x50]),
                _ => code.extend([dup2, 0x91, 0x50]),
            }
        }
        code.extend([push1, step, 0x01]);
        let compare: [&[u8]; 3] = [&[0x18], &[0x03], &[0x14, 0x15]];
        code.extend([[dup2, dup2], [dup1, 0x82]][rng.below(2)]);
        code.extend(compare[rng.below(3)]);
        code.extend([push1, head, 0x57]);
    }
    let end = code.len() as u8;
    exits.into_iter().for_each(|at| code[at] = end);
    code.extend([0x5b, 0x00]);
    code
}

#[test]
fn a_loop_only_stays_below_its_end_if_it_does_on_every_turn() {
    let pool = interesting_words();
    let (mut claims, mut comparisons) = (0, 0);
    for seed in 0..30_000 {
        let mut rng = Rng(seed);
        let code = counting_loop(&mut rng);
        let mut input = Input::random(&mut rng, &[], &pool);
        // Small numbers of the caller, so that loops come to an end.
        for at in [4, 0x24] {
            if rng.below(4) > 0 && input.calldata.len() >= at + 32 {
                input.calldata[at..at + 32].fill(0);
                input.calldata[at + 31] = rng.below(9) as u8;
            }
        }
        let (checked, compared) = run_and_compare(&code, &input, &mut rng, usize::MAX);
        claims += checked;
        comparisons += compared;
    }
    let seen = [claims, comparisons];
    assert!(claims > 1_000_000 && comparisons > 4_000, "{seen:?}");
}

#[test]
fn abstract_values_match_the_execution_of_generated_programs() {
    let pool = interesting_words();
    let mut claims = 0;
    for seed in 0..12_000 {
        let mut rng = Rng(seed);
        let code = program(&mut rng);
        let input = Input::random(&mut rng, &[], &pool);
        claims += run(&code, &input, &mut rng, usize::MAX);
    }
    assert!(claims > 400_000, "only {claims} values compared");
}

#[test]
fn abstract_values_match_the_execution_of_compiled_contracts() {
    let probes = include_str!("../../tests/fixtures/const_prop/matrix.txt");
    let tokens = include_str!("../../tests/fixtures/tables_of_jumps/matrix.txt");
    let pool = interesting_words();
    let rows = probes.lines().chain(tokens.lines());
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, runtime) = row.rsplit_once(' ').expect("matrix row");
        let code = hex::decode(runtime).expect("runtime hex");
        let insns = disassemble(&code);
        let dispatch =
            analyze_dispatch_and_events(&insns, &crate::cfg::ControlFlowGraph::build(&insns));
        let selector = |hex: &str| hex::decode(&hex[2..]).ok()?.try_into().ok();
        let functions = dispatch.functions.iter();
        let selectors: Vec<[u8; 4]> = functions.filter_map(|f| selector(&f.selector)).collect();
        let mut rng = Rng(1);
        let claims: usize = (0..60)
            .map(|_| {
                let input = Input::random(&mut rng, &selectors, &pool);
                run(&code, &input, &mut rng, usize::MAX)
            })
            .sum();
        assert!(claims > 500, "{label}: only {claims} values compared");
    }
}

/// A full table must only lose claims, never make a wrong one.
#[test]
fn a_limit_on_values_keeps_every_claim_true() {
    let pool = interesting_words();
    let mut claims = [0; 2];
    for seed in 0..4_000 {
        let code = program(&mut Rng(seed));
        for (limit, claims) in [6, usize::MAX].into_iter().zip(&mut claims) {
            let mut rng = Rng(seed);
            let input = Input::random(&mut rng, &[], &pool);
            *claims += run(&code, &input, &mut rng, limit);
        }
    }
    assert!(claims[0] > 50_000, "only {claims:?} values compared");
    assert!(
        claims[0] < claims[1],
        "the limit was not reached: {claims:?}"
    );
}

/// A loop without an end that computes new values for a few words on the stack from the old ones, and its address. The
/// words start as small numbers, slots behind a hash, and words from the call data.
fn endless_loop(rng: &mut Rng) -> (Vec<u8>, usize) {
    const VARIABLES: u8 = 4;
    let (add, mul, div, and, shl, shr) = (0x01, 0x02, 0x04, 0x16, 0x1b, 0x1c);
    let mut code = Vec::new();
    for _ in 0..VARIABLES {
        match rng.below(8) {
            0 => code.extend([0x60, 4 + 0x20 * rng.below(2) as u8, 0x35]),
            1..=3 => {
                code.push(0x7f);
                code.extend([0x77; 31]);
                code.push(rng.below(9) as u8);
            }
            _ => code.extend([0x60, rng.pick(&[0, 1, 2, 0x20, 0xff])]),
        }
    }
    let head = code.len();
    code.push(0x5b);
    for _ in 0..1 + rng.below(4) {
        let changed = rng.below(VARIABLES.into()) as u8;
        code.push(0x80 + changed);
        for _ in 0..1 + rng.below(2) {
            // Another one, a small number, a large one, or a word from the call data.
            match rng.below(12) {
                0 => code.push(0x81 + rng.below(VARIABLES.into()) as u8),
                1 => code.extend([0x64, 1, 0, 0, 0, rng.pick(&[0, 1])]),
                2 => code.extend([0x60, 0x24, 0x35]),
                3 => code.extend([0x60, 0x24, 0x35, 0x60, 0xff, and]),
                _ => code.extend([0x60, rng.pick(&[0, 1, 1, 1, 2, 3, 0x20])]),
            }
            let other = rng.pick(&[mul, div, and, shl, shr, 0x03, 0x17, 0x19]);
            match rng.below(5) {
                0 if other == 0x19 => code.extend([other, add]),
                0 => code.push(other),
                _ => code.push(add),
            }
        }
        // The new value takes the place of the old one.
        code.extend([0x90 + changed, 0x50]);
    }
    code.extend([0x60, head as u8, 0x56]);
    (code, head)
}

/// At the start of a loop, the states of all turns are joined until one covers the others. Every limit that is left then
/// has to hold on every later turn. A number that doubles needs a hundred turns to pass the limit of those that count.
#[test]
fn limits_that_are_left_in_a_loop_hold_on_every_turn() {
    const TURNS: usize = 420;
    let pool = interesting_words();
    let (mut kept, mut lost, mut arrays) = (0, 0, 0);
    for seed in 0..1_500 {
        let mut rng = Rng(seed);
        let (code, head) = endless_loop(&mut rng);
        let input = Input::random(&mut rng, &[], &pool);
        let insns = disassemble(&code);
        let program = Program::new(&insns, HashOrder::default());
        let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
        let mut machine = Machine::new(&code, &input);
        let mut state = AbsState::at_start();
        let mut joined: Option<AbsState> = None;
        let (mut turns, mut last_change) = (0, 0);
        while turns < TURNS {
            let at = insns.partition_point(|insn| insn.pc < machine.pc);
            if insns[at].pc == head {
                turns += 1;
                let joined = joined.get_or_insert_with(|| state.clone());
                if joined.join_from(&state, true, &mut values) {
                    last_change = turns;
                }
                state = joined.clone();
            }
            step_insn(
                &mut state,
                &insns[at],
                &program,
                &mut values,
                &mut Exit::default(),
                None,
            );
            assert_eq!(machine.step(), None);
            let run = (&machine, StoredBounds::Unknown);
            if let Some(wrong) = contradiction(&program, &state, &values, run, &input) {
                panic!("seed {seed}, turn {turns}: {wrong}\n{}", hex::encode(&code));
            }
        }
        // The lowest number of `x := x / 2` changes with every turn until it is 0, and a step as often.
        assert!(
            last_change < 300,
            "seed {seed}: still changes on turn {last_change}"
        );
        let left = joined.expect("one turn").stack;
        for value in left.iter().map(|&v| values.get(v)) {
            match value {
                AbsVal::Range(_) => kept += 1,
                AbsVal::Elements(_) if !value.may_be_any_slot() => arrays += 1,
                _ if value.as_word32().is_none() => lost += 1,
                _ => {}
            }
        }
    }
    let seen = [kept, lost, arrays];
    assert!(seen.iter().all(|&n| n > 300), "{seen:?}");
}
