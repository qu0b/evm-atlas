//! Every instruction is executed on a concrete machine and on the abstract state side by side, and
//! each value the abstract state claims to know must be the concrete one.

use super::bounds::{MAX_STORED_BOUND, assume};
use super::domain::{AbsState, AbsVal, HashOrder};
use super::step::{Exit, Program, step_insn};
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

/// The first claim about a value that is wrong for the current concrete state.
fn contradiction(state: &AbsState, machine: &Machine, input: &Input) -> Option<String> {
    let number = |v: u128| U256::from_be(&v.to_be_bytes());
    let holds = |claim: &AbsVal, actual: U256| match claim {
        AbsVal::CallValue => actual.is_zero() == input.value.is_zero(),
        AbsVal::CallValueIsZero => actual.is_zero() != input.value.is_zero(),
        AbsVal::Range(_) => claim.range().is_none_or(|(low, high)| {
            // The end of a wider range may be assumed, also after a division.
            high >= MAX_STORED_BOUND >> 32 || (number(low)..=number(high)).contains(&actual)
        }),
        known => known.as_word32().is_none_or(|w| w == actual.to_be()),
    };
    for (depth, claim) in state.stack.iter().rev().enumerate() {
        // The abstract stack never holds more items than the real one.
        let actual = machine.peek(depth);
        if !actual.is_some_and(|actual| holds(claim, actual)) {
            return Some(format!("stack item {depth} is {actual:?}, not {claim:?}"));
        }
    }
    for (offset, claim) in state.const_mem.iter() {
        let byte = |i: usize| machine.memory.get(offset as usize + i).copied();
        let word: [u8; 32] = std::array::from_fn(|i| byte(i).unwrap_or(0));
        if !holds(&claim, U256::from_be(&word)) {
            return Some(format!("memory at {offset:#x} is {word:x?}, not {claim:?}"));
        }
    }
    None
}

/// Runs `code` and returns how many claims were checked.
fn run(code: &[u8], input: &Input, rng: &mut Rng) -> usize {
    let insns = disassemble(code);
    let jumpdests: BTreeSet<usize> = insns
        .iter()
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| insn.pc)
        .collect();
    let program = Program::new(&insns, &jumpdests, HashOrder::default());
    let mut machine = Machine::new(code, input);
    let mut state = AbsState::new();
    let mut claims = 0;
    // First instruction of the current block, and what the block compared.
    let mut block_start = 0;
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
            block_start = at;
            exit = Exit::default();
        }
        if insn.opcode.byte == 0x5b {
            match rng.below(8) {
                // Functions are also analyzed on their own, where nothing is known about the caller.
                0 => state = AbsState::new(),
                1 | 2 if !earlier.is_empty() => {
                    let earlier = &earlier[rng.below(earlier.len())];
                    state.join_from(earlier, rng.below(2) == 0);
                }
                _ => earlier.push(state.clone()),
            }
        }
        step_insn(&mut state, insn, &program, &mut exit, None);
        if insn.opcode.byte == 0x57
            && let Some(condition) = machine.peek(1)
        {
            let block = &insns[block_start..=at];
            assume(
                &mut state,
                block,
                exit.compared.as_ref(),
                !condition.is_zero(),
            );
        }
        if machine.step().is_some() {
            break;
        }
        if let Some(wrong) = contradiction(&state, &machine, input) {
            let (name, pc) = (insn.opcode.name, insn.pc);
            panic!("{name} at {pc:#x}: {wrong}\n{}", hex::encode(code));
        }
        claims += state.stack.iter().filter(|v| !v.is_unknown()).count();
        claims += state.const_mem.iter().count();
    }
    claims
}

#[test]
fn abstract_values_match_the_execution_of_generated_programs() {
    let pool = interesting_words();
    let mut claims = 0;
    for seed in 0..12_000 {
        let mut rng = Rng(seed);
        let code = program(&mut rng);
        let input = Input::random(&mut rng, &[], &pool);
        claims += run(&code, &input, &mut rng);
    }
    assert!(claims > 400_000, "only {claims} values compared");
}

#[test]
fn abstract_values_match_the_execution_of_compiled_contracts() {
    let matrix = include_str!("../../tests/fixtures/const_prop/matrix.txt");
    let pool = interesting_words();
    for row in matrix.lines().filter(|row| !row.starts_with('#')) {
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
                run(&code, &input, &mut rng)
            })
            .sum();
        assert!(claims > 500, "{label}: only {claims} values compared");
    }
}
