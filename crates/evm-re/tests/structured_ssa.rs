//! `lift` and `structure` on small programs. `execution_oracle` compares lifted contracts with their
//! bytecode by running both.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{Exit, Function, LiftError, Value, ValueId, lift};
use evm_re::ir::structure::{Statement, StructureError, structure};

const SELECTOR: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

const ADD: u8 = 0x01;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const SHR: u8 = 0x1c;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const STOP: u8 = 0x00;
const INVALID: u8 = 0xfe;

/// Part of a program.
enum Part {
    Op(u8),
    /// `PUSH1`
    Number(u8),
    /// `PUSH2` with the address of a label.
    To(&'static str),
    /// `JUMPDEST` with a name.
    At(&'static str),
}
use Part::{At, Number, Op, To};

fn assemble(parts: &[Part]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut uses = Vec::new();
    let mut labels = Vec::new();
    for part in parts {
        match part {
            Op(op) => code.push(*op),
            Number(n) => code.extend([0x60, *n]),
            To(label) => {
                uses.push((code.len() + 1, *label));
                code.extend([0x61, 0, 0]);
            }
            At(label) => {
                labels.push((*label, code.len()));
                code.push(JUMPDEST);
            }
        }
    }
    for (at, name) in uses {
        let (_, target) = labels.iter().find(|(label, _)| *label == name).expect(name);
        code[at..at + 2].copy_from_slice(&(*target as u16).to_be_bytes());
    }
    // Addresses take two bytes only in code of more than 255.
    code.resize(code.len().max(300), STOP);
    code
}

fn lifted(parts: &[Part]) -> Result<Function, LiftError> {
    let insns = disassemble(&assemble(parts));
    lift(&insns, &ControlFlowGraph::build(&insns), SELECTOR)
}

fn number(function: &Function, id: ValueId) -> Option<u8> {
    match function.value(id) {
        Value::Const(word) if word[..31] == [0; 31] => Some(word[31]),
        _ => None,
    }
}

/// What the function writes to storage, in the order of its blocks: slot and value, if they are constants.
fn stores(function: &Function) -> Vec<(Option<u8>, Option<u8>)> {
    let effects = function.blocks.iter().flat_map(|b| &b.effects);
    let stores = effects.filter(|effect| effect.op == SSTORE);
    let stores = stores.map(|e| (number(function, e.args[0]), number(function, e.args[1])));
    stores.collect()
}

/// Statements as text: `r3` runs block 3, `=` assigns, `{..}` is a loop, and `[..]` a labeled statement.
fn outline(statements: &[Statement]) -> String {
    let text = statements.iter().map(|statement| match statement {
        Statement::Run(block) => format!("r{block}"),
        Statement::Assign(pairs) => "=".repeat(pairs.len()),
        Statement::If {
            then, otherwise, ..
        } => format!("if({}|{})", outline(then), outline(otherwise)),
        Statement::Loop { block, body } => format!("{block}{{{}}}", outline(body)),
        Statement::Continue(block) => format!("continue{block}"),
        Statement::Labeled { next, body } => format!("{next}[{}]", outline(body)),
        Statement::Leave(next) => format!("leave{next}"),
    });
    text.collect::<Vec<_>>().join(" ")
}

fn outlined(parts: &[Part]) -> String {
    outline(&structure(&lifted(parts).expect("lifts")).expect("has a structure"))
}

/// `SSTORE(slot, value)`
fn store(slot: u8, value: u8) -> [Part; 3] {
    [Number(value), Number(slot), Op(SSTORE)]
}

/// Jump to `label` if the argument at `offset` is not zero.
fn branch(offset: u8, label: &'static str) -> [Part; 4] {
    [Number(offset), Op(CALLDATALOAD), To(label), Op(JUMPI)]
}

fn program<const N: usize>(parts: [Vec<Part>; N]) -> Vec<Part> {
    parts.into_iter().flatten().collect()
}

#[test]
fn both_arms_of_a_branch_go_on_with_the_same_code() {
    let code = program([
        branch(4, "yes").into(),
        store(1, 1).into(),
        vec![To("end"), Op(JUMP), At("yes")],
        store(2, 2).into(),
        vec![At("end")],
        store(3, 3).into(),
    ]);
    // No label is left: the code behind the branch follows the statement.
    let text = outlined(&code);
    assert!(text.starts_with("r0 if(r"), "{text}");
    assert!(!text.contains("leave") && !text.contains('['), "{text}");
    assert_eq!(
        stores(&lifted(&code).unwrap()).len(),
        3,
        "nothing is copied"
    );
}

#[test]
fn values_that_differ_between_the_arms_become_a_parameter() {
    let code = |first, second| {
        program([
            branch(4, "yes").into(),
            vec![Number(first), To("end"), Op(JUMP)],
            vec![At("yes"), Number(second)],
            vec![At("end"), Number(0), Op(SSTORE)],
        ])
    };
    let function = lifted(&code(7, 8)).unwrap();
    let edges = function.blocks.iter().flat_map(|b| b.exit.edges());
    let assigned: Vec<_> = edges.flat_map(|edge| &edge.assign).collect();
    let numbers: Vec<_> = assigned.iter().map(|a| number(&function, a.1)).collect();
    assert!(numbers == [Some(7), Some(8)] || numbers == [Some(8), Some(7)]);
    assert_eq!(assigned[0].0, assigned[1].0);
    assert_eq!(stores(&function), [(Some(0), None)]);
    // The same value on both sides is no parameter, and neither is one that nothing uses.
    let function = lifted(&code(7, 7)).unwrap();
    assert_eq!(stores(&function), [(Some(0), Some(7))]);
    let unused = program([
        branch(4, "yes").into(),
        vec![Number(7), To("end"), Op(JUMP)],
        vec![At("yes"), Number(8)],
        vec![At("end"), Op(POP)],
    ]);
    for function in [function, lifted(&unused).unwrap()] {
        let mut edges = function.blocks.iter().flat_map(|b| b.exit.edges());
        assert!(edges.all(|edge| edge.assign.is_empty()));
    }
}

/// `for (i = 0; i < calldataload(4); i++) body`
fn counting_loop(body: Vec<Part>) -> Vec<Part> {
    program([
        vec![Number(0), At("head"), Number(4), Op(CALLDATALOAD)],
        // i, limit
        vec![Op(0x81), Op(LT), Op(ISZERO), To("end"), Op(JUMPI)],
        body,
        vec![Number(1), Op(ADD), To("head"), Op(JUMP)],
        vec![At("end"), Op(POP)],
        store(9, 9).into(),
    ])
}

#[test]
fn code_behind_a_loop_is_not_in_it() {
    let text = outlined(&counting_loop(store(1, 1).into()));
    let (inside, behind) = text.rsplit_once('}').expect("a loop");
    assert!(inside.contains("1{r1 if("), "{text}");
    // The counter is set before the loop and in each turn.
    assert_eq!(text.matches('=').count(), 2, "{text}");
    assert!(
        !text.contains("continue"),
        "the end of the body is one: {text}"
    );
    assert!(behind.contains('r'), "{text}");
}

#[test]
fn a_loop_can_be_left_and_continued_from_inside() {
    let body = program([
        branch(36, "end").into(),
        vec![Number(1), Op(ADD)],
        branch(68, "head").into(),
        store(1, 1).into(),
    ]);
    let text = outlined(&counting_loop(body));
    assert!(text.contains("continue1") || text.contains("if("), "{text}");
    assert_eq!(text.matches('{').count(), 1, "{text}");
    let function = lifted(&counting_loop(program([branch(36, "end").into()]))).unwrap();
    assert_eq!(
        stores(&function),
        [(Some(9), Some(9))],
        "the end is not copied"
    );
}

#[test]
fn a_loop_with_two_entries_has_no_structure() {
    let code = program([
        branch(4, "second").into(),
        vec![At("first")],
        store(1, 1).into(),
        vec![At("second")],
        store(2, 2).into(),
        branch(36, "first").into(),
    ]);
    let function = lifted(&code).unwrap();
    let error = structure(&function).unwrap_err();
    assert!(
        matches!(error, StructureError::SeveralEntries(_)),
        "{error}"
    );
}

#[test]
fn only_the_code_for_the_selector_is_left() {
    let dispatch = |load: Vec<Part>, compare: [u8; 5]| {
        let mut parts = load;
        parts.push(Op(compare[0]));
        parts.extend(compare[1..].iter().map(|&byte| Op(byte)));
        parts.extend([Op(EQ), To("function"), Op(JUMPI)]);
        parts.extend(store(1, 1));
        parts.extend([Op(STOP), At("function")]);
        parts.extend(store(2, 2));
        stores(&lifted(&parts).unwrap()).len()
    };
    let push = |s: [u8; 4]| [0x63, s[0], s[1], s[2], s[3]];
    let first_word = || vec![Number(0), Op(CALLDATALOAD), Number(224), Op(SHR)];
    assert_eq!(dispatch(first_word(), push(SELECTOR)), 1);
    assert_eq!(dispatch(first_word(), push([1, 2, 3, 4])), 1);
    // Vyper before 0.3 reads it back from memory.
    let memory = |at| {
        let store = [Number(0), Op(CALLDATALOAD), Number(at), Op(MSTORE)];
        let mut parts = Vec::from(store);
        parts.extend([Number(0), Op(MLOAD)]);
        parts
    };
    assert_eq!(dispatch(memory(28), push(SELECTOR)), 1);
    // Other words, other shifts, and memory that was written before tell nothing.
    let second_word = vec![Number(4), Op(CALLDATALOAD), Number(224), Op(SHR)];
    assert_eq!(dispatch(second_word, push(SELECTOR)), 2);
    let shifted = vec![Number(0), Op(CALLDATALOAD), Number(216), Op(SHR)];
    assert_eq!(dispatch(shifted, push(SELECTOR)), 2);
    assert_eq!(dispatch(memory(27), push(SELECTOR)), 2);
    let mut used = vec![Number(1), Number(0), Op(MSTORE)];
    used.extend(memory(28));
    assert_eq!(dispatch(used, push(SELECTOR)), 2);
}

#[test]
fn calldata_has_the_four_bytes_of_the_selector_and_maybe_more() {
    let compared = |size| {
        let parts = program([
            vec![
                Number(size),
                Op(CALLDATASIZE),
                Op(LT),
                To("short"),
                Op(JUMPI),
            ],
            store(1, 1).into(),
            vec![Op(STOP), At("short")],
            store(2, 2).into(),
        ]);
        stores(&lifted(&parts).unwrap())
    };
    assert_eq!(compared(4), [(Some(1), Some(1))]);
    assert_eq!(compared(5).len(), 2);
}

/// Calls `double` from two places. It returns to an address on the stack.
fn two_calls() -> Vec<Part> {
    program([
        vec![
            To("one"),
            Number(4),
            Op(CALLDATALOAD),
            To("double"),
            Op(JUMP),
        ],
        vec![At("one"), Number(1), Op(SSTORE)],
        vec![
            To("two"),
            Number(36),
            Op(CALLDATALOAD),
            To("double"),
            Op(JUMP),
        ],
        vec![At("two"), Number(2), Op(SSTORE), Op(STOP)],
        // address, x
        vec![At("double"), Op(0x80), Op(ADD), Op(0x90), Op(JUMP)],
    ])
}

#[test]
fn internal_functions_are_copied_to_their_calls() {
    let function = lifted(&two_calls()).unwrap();
    assert_eq!(stores(&function), [(Some(1), None), (Some(2), None)]);
    let no_branch = |b: &evm_re::ir::ssa::Block| !matches!(b.exit, Exit::Branch { .. });
    assert!(function.blocks.iter().all(no_branch));
    let mut edges = function.blocks.iter().flat_map(|b| b.exit.edges());
    assert!(
        edges.all(|edge| edge.assign.is_empty()),
        "each copy has its own values"
    );
}

#[test]
fn a_recursive_function_is_not_copied_forever() {
    let code = program([
        vec![To("out"), To("again"), Op(JUMP), At("again")],
        branch(4, "deeper").into(),
        vec![Op(JUMP)],
        vec![At("deeper"), To("back"), To("again"), Op(JUMP)],
        vec![At("back"), Op(JUMP), At("out")],
    ]);
    assert!(matches!(lifted(&code), Err(LiftError::Recursion(_))));
}

#[test]
fn return_addresses_in_memory_last_until_something_may_overwrite_them() {
    let call = |between: Vec<Part>| {
        lifted(&program([
            vec![To("back"), Number(0x40), Op(MSTORE)],
            between,
            vec![Number(0x40), Op(MLOAD), Op(JUMP), At("back")],
            store(1, 1).into(),
        ]))
    };
    let store_at = |at: Vec<Part>| {
        let mut parts = vec![Number(7)];
        parts.extend(at);
        parts.push(Op(MSTORE));
        parts
    };
    let element = |count| {
        // 0x60 + 32 * (calldataload(4) % count)
        let index = [Number(count), Number(4), Op(CALLDATALOAD), Op(0x06)];
        let mut at = Vec::from(index);
        at.extend([Number(32), Op(0x02), Number(0x60), Op(ADD)]);
        at
    };
    assert!(call(Vec::new()).is_ok());
    for at in [0x20, 0x60] {
        assert!(
            call(store_at(vec![Number(at)])).is_ok(),
            "{at:#x} is next to it"
        );
    }
    assert!(
        call(store_at(element(3))).is_ok(),
        "all elements lie behind it"
    );
    let unknown = Err(LiftError::UnknownJump(0));
    for at in [0x21, 0x5f] {
        assert_eq!(
            call(store_at(vec![Number(at)])),
            unknown,
            "{at:#x} overlaps"
        );
    }
    // Then it is a jump to 7, which fails.
    let replaced = call(store_at(vec![Number(0x40)])).unwrap();
    assert_eq!(stores(&replaced), []);
    assert_eq!(call(store_at(vec![Number(4), Op(CALLDATALOAD)])), unknown);
    // Without a remainder the sum can exceed 2^256 and lead anywhere.
    let mut unbounded = vec![Number(4), Op(CALLDATALOAD), Number(32), Op(0x02)];
    unbounded.extend([Number(0x60), Op(ADD)]);
    assert_eq!(call(store_at(unbounded)), unknown);
}

#[test]
fn a_value_that_was_tested_is_not_tested_again() {
    // Legacy solc tests the result of a `try` twice, with other stack heights in between.
    let code = |second: u8| {
        program([
            vec![Number(0), Op(SLOAD), Op(0x80), To("yes"), Op(JUMPI)],
            // A second item would be missing here if the next test could disagree.
            vec![To("join"), Op(JUMP)],
            vec![At("yes"), Number(5), Op(0x90), At("join"), Op(ISZERO)],
            vec![Number(second), Op(ADD), To("no"), Op(JUMPI)],
            vec![Number(1), Op(SSTORE), Op(STOP), At("no")],
            store(2, 2).into(),
        ])
    };
    let known = lifted(&program([
        vec![Number(0), Op(SLOAD), Op(0x80), To("yes"), Op(JUMPI)],
        vec![To("join"), Op(JUMP)],
        vec![At("yes"), Number(5), Op(0x90), At("join"), Op(ISZERO)],
        vec![To("no"), Op(JUMPI)],
        vec![Number(1), Op(SSTORE), Op(STOP), At("no")],
        store(2, 2).into(),
    ]))
    .unwrap();
    let fails = |f: &Function| {
        let mut blocks = f.blocks.iter();
        blocks.any(|b| matches!(b.exit, Exit::Halt { op: INVALID, .. }))
    };
    assert!(!fails(&known));
    // A test of something else can go either way.
    assert!(fails(&lifted(&code(1)).unwrap()));
}

#[test]
fn whatever_fails_ends_with_invalid() {
    let ends = |parts: &[Part]| {
        let function = lifted(parts).unwrap();
        let last = function.blocks.last().unwrap().exit.clone();
        matches!(last, Exit::Halt { op: INVALID, .. })
    };
    assert!(ends(&[Op(POP)]));
    assert!(ends(&[Op(INVALID)]));
    assert!(ends(&[Op(0x0c)]));
    assert!(ends(&[Number(1), Op(0x90)]));
    // Not a `JUMPDEST`, even if its address is known.
    assert!(ends(&[Number(1), Op(JUMP)]));
    let overflow: Vec<Part> = (0..1025).map(|_| Number(0)).collect();
    assert!(ends(&overflow));
    assert!(!ends(&overflow[1..]));
    // The rest of an instruction that is cut off counts as zero, and what follows the code as `STOP`.
    for code in [&[][..], &[0x60], &[0x61, 1], &[JUMPDEST]] {
        let insns = disassemble(code);
        let function = lift(&insns, &ControlFlowGraph::build(&insns), SELECTOR).unwrap();
        assert!(matches!(
            function.blocks[0].exit,
            Exit::Goto(_) | Exit::Halt { op: STOP, .. }
        ));
        assert!(structure(&function).is_ok());
    }
}

#[test]
fn long_and_nested_code_neither_overflows_nor_takes_long() {
    let start = std::time::Instant::now();
    // Thousands of blocks in a row, thousands of ways out, and loops in loops.
    let row: Vec<Part> = (0..4_000).map(|_| Op(JUMPDEST)).collect();
    assert!(structure(&lifted(&row).unwrap()).is_ok());
    let mut exits: Vec<Part> = (0..2_000).flat_map(|n| branch(n as u8, "end")).collect();
    exits.push(At("end"));
    assert!(structure(&lifted(&exits).unwrap()).is_ok());
    let mut code: Vec<u8> = vec![JUMPDEST; 2_000];
    for n in (0..2_000u16).rev() {
        let [high, low] = n.to_be_bytes();
        code.extend([0x60, 4, CALLDATALOAD, 0x61, high, low, JUMPI]);
    }
    let insns = disassemble(&code);
    let function = lift(&insns, &ControlFlowGraph::build(&insns), SELECTOR).unwrap();
    assert_eq!(structure(&function), Err(StructureError::TooDeep));
    // Pushing in a loop until the stack is full.
    let grows = [At("more"), Number(1), To("more"), Op(JUMP)];
    assert!(lifted(&grows).is_ok());
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn a_jump_back_to_the_start_does_not_hide_how_the_call_starts() {
    let function = lifted(&program([
        vec![At("start"), Number(0x40), Op(MLOAD), Number(1), Op(SSTORE)],
        vec![Number(7), Number(0x40), Op(MSTORE)],
        branch(4, "start").into(),
    ]))
    .unwrap();
    assert_eq!(stores(&function), [(Some(1), None)], "0 at first, then 7");
}
