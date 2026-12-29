//! What RC-CFA spends its budget on: more states for facts, more visits for unresolved jumps, and an end
//! to code whose states are expensive.

use evm_re::analyze_bytecode;
use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use std::collections::BTreeMap;

mod timing;

const ADD: u8 = 0x01;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const TIMESTAMP: u8 = 0x42;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const DUP3: u8 = 0x82;
const SWAP1: u8 = 0x90;
const LOG1: u8 = 0xa1;
const STOP: u8 = 0x00;
const REVERT: u8 = 0xfd;

/// Bytecode with jump targets by name.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    uses: Vec<(usize, String)>,
}

impl Code {
    fn ops(&mut self, ops: &[u8]) -> &mut Self {
        self.bytes.extend(ops);
        self
    }

    fn push(&mut self, value: u8) -> &mut Self {
        self.ops(&[0x60, value])
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.uses.push((self.bytes.len() + 1, name.to_string()));
        self.ops(&[0x61, 0, 0])
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let known = self.labels.insert(name.to_string(), self.bytes.len());
        assert!(known.is_none(), "test bug: {name} is defined twice");
        self.ops(&[JUMPDEST])
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in &self.uses {
            let pc = u16::try_from(self.labels[name]).expect("fits PUSH2");
            self.bytes[*at..at + 2].copy_from_slice(&pc.to_be_bytes());
        }
        assert!(self.bytes.len() <= 24_576);
        self.bytes
    }
}

fn whole_contract(code: &[u8]) -> CfaResult {
    let insns = disassemble(code);
    run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[])
}

/// Whether a jump of the function at PC 0 stays unresolved within `max_states`.
fn is_unresolved(code: &[u8], max_states: usize) -> bool {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, max_states).1
}

fn value_slots(code: &[u8]) -> Vec<String> {
    let slots = analyze_bytecode(code).0.symbolic.storage_slots;
    slots.into_iter().map(|s| s.slot).collect()
}

/// A function that runs `body` and then may call itself from many places, so that it has more contexts
/// than any budget allows.
fn recursion_behind(body: &[u8]) -> Vec<u8> {
    let mut code = Code::default();
    code.push_label("end").push_label("f").ops(&[JUMP]);
    code.label("f").ops(body);
    for site in 0..12 {
        let (back, skip) = (format!("back{site}"), format!("skip{site}"));
        code.ops(&[TIMESTAMP]).push_label(&skip).ops(&[JUMPI]);
        code.push_label(&back).push_label("f").ops(&[JUMP]);
        code.label(&back).label(&skip);
    }
    code.ops(&[JUMP]).label("end").ops(&[STOP]);
    code.finish()
}

#[test]
fn long_blocks_use_up_the_budget_sooner() {
    let short = whole_contract(&recursion_behind(&[TIMESTAMP, POP]));
    assert!(short.hit_state_cap);
    assert_eq!(short.states_explored, 24_000);

    let pairs = 11_000;
    let body = [&[TIMESTAMP][..], &[DUP1, ADD].repeat(pairs), &[POP]].concat();
    let long = whole_contract(&recursion_behind(&body));
    assert!(long.hit_state_cap);
    // Every fourth state at most is one of the long block, and it takes 22,000 instructions.
    assert!(long.states_explored > 70, "{}", long.states_explored);
    assert!(long.states_explored < 2_400, "{}", long.states_explored);
}

/// A jump table with 256 entries that all lead back to it, each with its own address on the stack.
fn table_that_leads_to_itself() -> Vec<u8> {
    let mut code = Code::default();
    code.label("start").ops(&[TIMESTAMP]).push(0xff).ops(&[AND]);
    code.push(3).ops(&[SHL]).push_label("entry0");
    code.ops(&[ADD, JUMP]);
    for i in 0..256 {
        let entry = format!("entry{i}");
        // Eight bytes.
        code.label(&entry).push_label(&entry);
        code.push_label("start").ops(&[JUMP]);
    }
    code.finish()
}

#[test]
fn every_state_behind_a_table_uses_up_the_budget() {
    let cfa = whole_contract(&table_that_leads_to_itself());
    assert!(cfa.hit_state_cap);
    // All 256 entries were followed. The states that were made must not outnumber the budget by much, and
    // most of them never get their turn.
    assert!(cfa.states_explored > 256, "{}", cfa.states_explored);
    assert!(cfa.states_explored < 1_000, "{}", cfa.states_explored);
}

#[test]
fn one_long_block_is_no_reason_to_stop() {
    let mut code = Code::default();
    code.ops(&[TIMESTAMP]).ops(&[DUP1, ADD].repeat(11_000));
    code.push_label("log").ops(&[JUMP]);
    code.label("log").ops(&[0x7f]).ops(&[0x77; 32]);
    code.push(0).push(0).ops(&[LOG1, STOP]);
    let cfa = whole_contract(&code.finish());
    assert!(!cfa.hit_state_cap);
    assert_eq!(cfa.resolved_log_topics.len(), 1);
}

/// `levels` three-way branches. Each arm pushes its own address, so contexts multiply.
fn branches(code: &mut Code, levels: usize) {
    for level in 0..levels {
        let next = format!("join{level}");
        let arms = ["a", "b", "c"].map(|arm| format!("{arm}{level}"));
        for arm in &arms[..2] {
            code.ops(&[TIMESTAMP]).push_label(arm).ops(&[JUMPI]);
        }
        code.push_label(&arms[2]).ops(&[JUMP]);
        for arm in &arms {
            code.label(arm).push_label(arm);
            code.push_label(&next).ops(&[JUMP]);
        }
        code.label(&next);
    }
}

/// A slot below everything that the branches push, which is only read behind all of them.
fn slot_behind_branches(levels: usize) -> Vec<u8> {
    let mut code = Code::default();
    code.push(0x2a);
    branches(&mut code, levels);
    code.ops(&vec![POP; levels]).ops(&[SLOAD, POP, STOP]);
    code.finish()
}

#[test]
fn facts_are_found_behind_more_states_than_the_dispatcher_run_has() {
    let code = slot_behind_branches(12);
    let cfa = whole_contract(&code);
    assert!(cfa.hit_state_cap, "{} states", cfa.states_explored);
    assert_eq!(value_slots(&code), ["0x2a"]);
}

#[test]
fn facts_have_a_budget_too() {
    // The code behind the branches is still read, but on its own, where the slot is unknown.
    assert_eq!(value_slots(&slot_behind_branches(15)), [""; 0]);
}

/// Pushes the selector and jumps to `f0`, `f1` and so on, one for each function.
fn dispatcher(functions: usize) -> Code {
    let mut code = Code::default();
    code.push(0).ops(&[CALLDATALOAD]).push(0xe0).ops(&[SHR]);
    for i in 0..functions {
        let selector = 0x1000_0000 + u32::try_from(i).expect("few functions");
        code.ops(&[DUP1, 0x63]).ops(&selector.to_be_bytes());
        code.ops(&[EQ]).push_label(&format!("f{i}")).ops(&[JUMPI]);
    }
    code.ops(&[STOP]);
    code
}

/// Six functions that write to slots of their own and emit events of their own, both in code they share. The
/// first one reads its slot and its topic from the call data if they are not `known`. One more function has
/// `levels` branches.
fn joined_functions(known: bool, levels: usize) -> Vec<u8> {
    let mut code = dispatcher(7);
    for i in 0..6_u8 {
        code.label(&format!("f{i}"));
        // Computed, because the literals of topics tell states apart.
        code.ops(&[0x7f]).ops(&[0x5a; 32]).push(i).ops(&[ADD]);
        code.ops(&[TIMESTAMP]);
        match i {
            0 if !known => code
                .ops(&[POP, POP])
                .push(4)
                .ops(&[CALLDATALOAD, DUP1, DUP1]),
            _ => code.push(0x20 + i),
        };
        code.push_label("write").ops(&[JUMP]);
    }
    code.label("write").ops(&[SSTORE]);
    code.push(0).push(0).ops(&[LOG1, STOP]);
    code.label("f6");
    branches(&mut code, levels);
    code.ops(&[STOP]);
    code.finish()
}

#[test]
fn what_was_found_before_the_functions_are_joined_is_kept() {
    let found = |known, levels| {
        let report = analyze_bytecode(&joined_functions(known, levels)).0;
        let slots = report.symbolic.storage_slots.into_iter();
        let events = report.dispatch.events.into_iter();
        let mut last_bytes: Vec<_> = events.map(|e| e.topic0[64..].to_string()).collect();
        last_bytes.sort();
        (slots.map(|s| s.slot).collect::<Vec<_>>(), last_bytes)
    };
    let slots = ["0x20", "0x21", "0x22", "0x23", "0x24", "0x25"];
    let events = ["5a", "5b", "5c", "5d", "5e", "5f"];
    // With few branches the functions are told apart until the end.
    for levels in [1, 12] {
        let all = (
            slots.map(String::from).to_vec(),
            events.map(String::from).to_vec(),
        );
        assert_eq!(found(true, levels), all, "{levels}");
        let others = (all.0[1..].to_vec(), all.1[1..].to_vec());
        assert_eq!(found(false, levels), others, "{levels}");
    }
}

/// Behind the limit for functions of their own, only new contexts are shared. A write that was reached before keeps the slot of
/// each function, and does not become one to a slot that nobody knows. With 8 levels there are 26,000 states, with 9 there
/// are 79,000, and the limit is in between. An exploration that is cut off, as with 10, has to admit such a write.
#[test]
fn functions_that_were_told_apart_stay_apart() {
    let unknown_writes = |known, levels| {
        let report = analyze_bytecode(&joined_functions(known, levels)).0;
        report.symbolic.unresolved_storage_writes
    };
    assert_eq!(unknown_writes(true, 10), 1);
    for levels in [1, 8, 9] {
        assert_eq!(unknown_writes(true, levels), 0, "{levels}");
        // Counterexample: one of the functions takes its slot from the call data.
        assert_eq!(unknown_writes(false, levels), 1, "{levels}");
    }
}

/// 200 functions that apply `op` to two words in memory, the second of which is no slot that a compiler
/// numbers, in front of code whose every other word could be a hash.
fn functions_with(op: u8) -> Vec<u8> {
    let mut code = dispatcher(200);
    for i in 0..200 {
        code.label(&format!("f{i}")).push(1).push(0).ops(&[MSTORE]);
        code.ops(&[0x7f]).ops(&[0x8f; 32]).push(0x20).ops(&[MSTORE]);
        code.push(0x40).push(0).ops(&[op, SLOAD, STOP]);
    }
    let mut code = code.finish();
    while code.len() < 24_576 {
        code.extend([0x60 + (code.len() / 2 % 16) as u8, 0]);
    }
    code
}

#[test]
fn the_code_is_not_searched_once_per_function() {
    let [hashes, adds] = [KECCAK256, ADD].map(|op| {
        let code = functions_with(op);
        let (report, time) = timing::timed(|| analyze_bytecode(&code).0);
        assert_eq!(report.dispatch.functions.len(), 200);
        time
    });
    // One search takes about three times as long as everything else here, and 200 of them 180 times.
    assert!(hashes < 20 * adds, "{hashes:?} and {adds:?}");
}

/// Stores a text of `len` bytes in slot 0x2a, behind branches that take more states than the dispatcher run
/// has, but not more than facts have. Only a text of more than 31 bytes goes to code of its own, as solc
/// does it, which writes to slot 0x2b here.
///
/// The length is a constant, or an unknown word if there is none.
fn text_behind_branches(len: Option<u8>) -> Vec<u8> {
    let mut code = Code::default();
    branches(&mut code, 8);
    match len {
        Some(len) => code.push(len),
        None => code.ops(&[TIMESTAMP]),
    };
    code.ops(&[DUP1]).push(31).ops(&[LT]);
    code.push_label("long").ops(&[JUMPI]);
    code.push(0x2a).ops(&[SSTORE, STOP]);
    code.label("long").push(0x2b).ops(&[SSTORE, STOP]);
    code.finish()
}

#[test]
fn code_that_cannot_run_is_left_out_once_all_paths_are_known() {
    assert!(whole_contract(&text_behind_branches(None)).hit_state_cap);
    let written = |len| value_slots(&text_behind_branches(len));
    assert_eq!(written(Some(31)), ["0x2a"]);
    // Counterexamples: the same code can run if the text is longer, or may be.
    assert_eq!(written(Some(32)), ["0x2b"]);
    assert_eq!(written(None), ["0x2a", "0x2b"]);
}

/// Keeps its return address in memory, stores `turns` unknown words behind it, and returns. Their distance grows by one
/// word on every turn, or it doubles.
fn return_behind_loop(turns: u8, doubles: bool) -> Vec<u8> {
    let mut code = Code::default();
    code.push_label("back").push(0x20).ops(&[MSTORE]);
    code.push(1).push(0);
    code.label("loop").ops(&[CALLER, DUP3]).push(5).ops(&[SHL]);
    code.push(0x80).ops(&[ADD, MSTORE]);
    // The distance is below the number of turns.
    code.ops(&[SWAP1]).push(1);
    code.ops(&[if doubles { SHL } else { ADD }, SWAP1]);
    code.push(1).ops(&[ADD]);
    code.ops(&[DUP1]).push(turns).ops(&[EQ, ISZERO]);
    code.push_label("loop").ops(&[JUMPI, POP, POP]);
    code.push(0x20).ops(&[MLOAD, JUMP]);
    code.label("back").ops(&[STOP]);
    code.finish()
}

#[test]
fn an_unresolved_jump_gets_more_visits() {
    for turns in 1..=6 {
        let code = return_behind_loop(turns, true);
        assert!(!is_unresolved(&code, 2_048), "{turns}");
    }
}

/// Every turn stores behind the one before it, however many there are, and the return address lies in front of all.
#[test]
fn a_loop_that_counts_does_not_need_more_visits() {
    for turns in [1, 6, 40, 200] {
        let code = return_behind_loop(turns, false);
        assert!(!is_unresolved(&code, 2_048), "{turns}");
    }
}

#[test]
fn more_visits_do_not_help_against_long_loops_or_without_budget() {
    // Any word may be overwritten once the distance is unknown, so the jump must stay unresolved.
    for turns in [40, 200] {
        let code = return_behind_loop(turns, true);
        assert!(is_unresolved(&code, 2_048), "{turns}");
    }
    // The first exploration leaves too little of this for one with more visits, and one that was cut off proves nothing
    // about the jumps it did not reach.
    assert!(is_unresolved(&return_behind_loop(6, true), 12));
}

/// A walk that was cut off has not seen every address that a computed jump gets.
#[test]
fn jumps_are_only_known_if_the_walk_was_not_cut_off() {
    // `leaf` returns to `on`, then some states, then `leaf` returns to `end`.
    let program = |calls: bool| {
        let mut code = Code::default();
        if calls {
            code.push_label("on").push_label("leaf").ops(&[JUMP]);
        }
        code.label("on");
        branches(&mut code, 3);
        if calls {
            code.push_label("end").push_label("leaf").ops(&[JUMP]);
            code.label("leaf").ops(&[JUMP]);
        }
        code.label("end").ops(&[STOP]);
        code.finish()
    };
    let (with_calls, without) = (program(true), program(false));
    assert!(!is_unresolved(&with_calls, 2_048));
    // Every address in the code is a literal, so what is left can only lead to one of them.
    assert!(!is_unresolved(&without, 2_048));
    for max_states in 2..12 {
        assert!(is_unresolved(&with_calls, max_states), "{max_states}");
        assert!(!is_unresolved(&without, max_states), "{max_states}");
    }
}

#[test]
fn elements_of_an_array_are_not_variables() {
    // A loop over slots 0x10 to 0x14, in code that only an unknown jump leads to.
    let mut code = Code::default();
    code.ops(&[CALLER, JUMP]);
    code.label("sum").push(0x10);
    code.label("loop")
        .ops(&[DUP1, SLOAD, POP])
        .push(1)
        .ops(&[ADD]);
    code.ops(&[DUP1]).push(0x15).ops(&[EQ, ISZERO]);
    code.push_label("loop").ops(&[JUMPI, STOP]);
    let slots = value_slots(&code.finish());
    assert!(slots.contains(&"0x10".to_string()), "{slots:?}");
    assert!(!slots.contains(&"0x13".to_string()), "{slots:?}");
    assert!(!slots.contains(&"0x14".to_string()), "{slots:?}");
}

#[test]
fn truncated_programs_never_panic() {
    // The recursion uses up its budget at most lengths, so only some are tried.
    let programs = [
        (recursion_behind(&[TIMESTAMP, POP]), 23),
        (slot_behind_branches(2), 1),
        (return_behind_loop(6, false), 1),
        (return_behind_loop(6, true), 1),
    ];
    for (code, step) in programs {
        for len in (0..code.len()).step_by(step) {
            analyze_bytecode(&code[..len]);
        }
    }
}

/// `f` can be entered by anybody who sends no ether, and with any value through `other_way`.
fn guard_that_one_path_avoids(other_way: impl FnOnce(&mut Code)) -> (Vec<u8>, usize) {
    let mut code = Code::default();
    code.ops(&[TIMESTAMP]).push_label("other").ops(&[JUMPI]);
    code.ops(&[CALLVALUE, ISZERO]).push_label("f").ops(&[JUMPI]);
    code.push(0).push(0).ops(&[REVERT]);
    code.label("other");
    other_way(&mut code);
    code.label("f").ops(&[STOP]);
    let f = code.labels["f"];
    (code.finish(), f)
}

/// More states than any budget allows, and at the same time a long way, on which `before` runs first and
/// `after` last.
fn long_way(code: &mut Code, before: impl FnOnce(&mut Code), after: impl FnOnce(&mut Code)) {
    code.ops(&[TIMESTAMP]).push_label("long").ops(&[JUMPI]);
    code.push_label("end").push_label("g").ops(&[JUMP]);
    code.label("g");
    for site in 0..12 {
        let (back, skip) = (format!("back{site}"), format!("skip{site}"));
        code.ops(&[TIMESTAMP]).push_label(&skip).ops(&[JUMPI]);
        code.push_label(&back).push_label("g").ops(&[JUMP]);
        code.label(&back).label(&skip);
    }
    code.ops(&[JUMP]).label("end").ops(&[STOP]);
    code.label("long");
    before(code);
    code.ops(&[JUMPDEST; 2_000]);
    after(code);
}

#[test]
fn a_guard_is_only_claimed_if_no_waiting_path_avoids_it() {
    let is_guarded = |other_way: &dyn Fn(&mut Code), is_long: bool| {
        let (code, f) = guard_that_one_path_avoids(other_way);
        let cfa = whole_contract(&code);
        assert_eq!(cfa.hit_state_cap, is_long);
        cfa.callvalue_guarded_blocks.contains(&f)
    };
    let to_f = |code: &mut Code| {
        code.push_label("f").ops(&[JUMP]);
    };
    let stop = |code: &mut Code| {
        code.ops(&[STOP]);
    };
    assert!(!is_guarded(&to_f, false));
    assert!(is_guarded(&stop, false));

    // Now the budget does not suffice for the way to `f`, which may be written where it ends.
    assert!(!is_guarded(&|code| long_way(code, |_| {}, to_f), true));
    // Or where it starts, and then only the state that waits knows it.
    let on_stack = |code: &mut Code| {
        let push = |code: &mut Code| {
            code.push_label("f");
        };
        long_way(code, push, |code| {
            code.ops(&[JUMP]);
        });
    };
    assert!(!is_guarded(&on_stack, true));
    let in_memory = |code: &mut Code| {
        let store = |code: &mut Code| {
            code.push_label("f").push(0).ops(&[MSTORE]);
        };
        long_way(code, store, |code| {
            code.push(0).ops(&[MLOAD, JUMP]);
        });
    };
    assert!(!is_guarded(&in_memory, true));
    // A long way that leads elsewhere, or that no ether can take, changes nothing.
    assert!(is_guarded(&|code| long_way(code, |_| {}, stop), true));
    let guarded = |code: &mut Code| {
        code.ops(&[CALLVALUE]).push_label("end").ops(&[JUMPI]);
        long_way(code, |_| {}, to_f);
    };
    assert!(is_guarded(&guarded, true));
}

#[test]
fn a_conditional_jump_to_nowhere_known_is_unresolved_if_it_may_be_taken() {
    let unresolved = |code: &str| is_unresolved(&hex::decode(code).unwrap(), 100);
    // if (<condition>) goto calldataload(0)
    assert!(unresolved("60015f355700"));
    assert!(unresolved("425f355700"));
    assert!(!unresolved("60005f355700"));
    // if (<condition>) goto 6
    assert!(!unresolved("6001600657005b00"));
    assert!(!unresolved("42600557005b00"));
}

/// The blocks that are listed when the budget ends in the first long one.
fn blocks_at_the_end(code: &[u8], max_states: usize) -> Vec<usize> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let (blocks, _) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, max_states);
    blocks.into_iter().collect()
}

#[test]
fn a_return_address_is_as_wide_as_the_code_is_long() {
    const PUSH0_POP: [u8; 2] = [0x5f, POP];
    // Up to 256 bytes, one is enough: `f(); stop`.
    let mut code = PUSH0_POP.repeat(96);
    code.extend([0x60, 199, 0x60, 197, JUMP, JUMPDEST, JUMP, JUMPDEST, STOP]);
    assert_eq!(blocks_at_the_end(&code, 3), [0, 197, 199]);

    // In longer code it takes two, and one byte is a number, also if it looks like the address of dead code.
    let mut code = Code::default();
    code.push_label("main")
        .ops(&[JUMP])
        .label("dead")
        .ops(&[STOP]);
    code.label("main").push(4).ops(&[POP]);
    code.ops(&PUSH0_POP.repeat(160));
    code.push_label("end").push_label("f").ops(&[JUMP]);
    code.label("f").ops(&[JUMP]).label("end").ops(&[STOP]);
    let at = ["dead", "main", "f", "end"].map(|name| code.labels[name]);
    assert_eq!(at[0], 4);
    assert_eq!(
        blocks_at_the_end(&code.finish(), 5),
        [0, at[1], at[2], at[3]]
    );
}

#[test]
fn blocks_that_no_address_leads_to_are_listed_behind_waiting_ones() {
    let mut code = Code::default();
    code.ops(&[0x5f, POP].repeat(160))
        .push_label("f")
        .ops(&[JUMP]);
    code.label("f")
        .ops(&[TIMESTAMP])
        .push_label("end")
        .ops(&[JUMPI]);
    let behind = code.bytes.len();
    code.ops(&[CALLER, POP, STOP]).label("end").ops(&[STOP]);
    let (f, end) = (code.labels["f"], code.labels["end"]);
    let code = code.finish();
    assert_eq!(blocks_at_the_end(&code, 5), [0, f, behind, end]);
    // Never more than the budget allows.
    assert_eq!(blocks_at_the_end(&code, 2).len(), 2);
}
