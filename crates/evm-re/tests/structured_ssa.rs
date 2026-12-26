//! `lift` and `structure` on small programs. `execution_oracle` compares lifted contracts with their
//! bytecode by running both.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{Exit, Function, LiftError, Program, Value, ValueId, lift, lift_with_calls};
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
#[derive(Clone)]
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

fn with_calls(parts: &[Part]) -> Program {
    let insns = disassemble(&assemble(parts));
    let cfg = ControlFlowGraph::build(&insns);
    lift_with_calls(&insns, &cfg, SELECTOR).expect("lifts")
}

/// Arguments and results of each internal function.
fn signatures(program: &Program) -> Vec<(usize, Option<usize>)> {
    let functions = program.functions.iter().skip(1);
    functions.map(|f| (f.arguments, f.results)).collect()
}

/// The numbers that a function calls others with, if they are constants.
fn calls(function: &Function) -> Vec<Vec<Option<u8>>> {
    let calls = function.blocks.iter().filter_map(|b| match &b.exit {
        Exit::Call { args, .. } => Some(args.iter().map(|&id| number(function, id)).collect()),
        _ => None,
    });
    calls.collect()
}

/// Calls `label` with these arguments and goes on behind it.
fn call(label: &'static str, back: &'static str, args: &[u8]) -> Vec<Part> {
    let mut parts = vec![To(back)];
    parts.extend(args.iter().map(|&arg| Number(arg)));
    parts.extend([To(label), Op(JUMP), At(back)]);
    parts
}

const SWAP1: u8 = 0x90;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SUB: u8 = 0x03;

/// `function(a, b) returns (a - b)`, with `b` on top.
fn subtract() -> Vec<Part> {
    vec![At("subtract"), Op(SWAP1), Op(SUB), Op(SWAP1), Op(JUMP)]
}

#[test]
fn internal_functions_are_kept_apart_with_arguments_and_results() {
    let program = with_calls(&program([
        call("subtract", "first", &[9, 4]),
        vec![Number(1), Op(SSTORE)],
        call("subtract", "second", &[7, 2]),
        vec![Number(2), Op(SSTORE), Op(STOP)],
        subtract(),
    ]));
    assert_eq!(signatures(&program), [(2, Some(1))]);
    let [outer, inner] = &program.functions[..] else {
        panic!("{program:?}");
    };
    let numbers = |list: &[u8]| list.iter().map(|&n| Some(n)).collect::<Vec<_>>();
    assert_eq!(calls(outer), [numbers(&[9, 4]), numbers(&[7, 2])]);
    let effects: Vec<_> = outer.blocks.iter().flat_map(|b| &b.effects).collect();
    for (block, store) in [(0, effects[0]), (1, effects[1])] {
        let returned = Value::Returned { block, index: 0 };
        assert_eq!(outer.value(store.args[1]), &returned);
    }
    let Exit::Return(results) = &inner.blocks[0].exit else {
        panic!("{inner:?}");
    };
    let Value::Op { op: SUB, args } = inner.value(results[0]) else {
        panic!("{inner:?}");
    };
    let args: Vec<_> = args.iter().map(|&id| inner.value(id)).collect();
    assert_eq!(args, [&Value::Argument(0), &Value::Argument(1)]);
}

#[test]
fn a_recursive_function_calls_itself() {
    // f(n): if (n != 0) f(n - 1);
    let program = with_calls(&program([
        vec![To("out"), Number(4), Op(CALLDATALOAD), To("f"), Op(JUMP)],
        vec![At("out")],
        store(1, 1).into(),
        vec![Op(STOP), At("f"), Op(DUP1), To("more"), Op(JUMPI)],
        vec![Op(POP), Op(JUMP), At("more")],
        vec![
            To("back"),
            Number(1),
            Op(DUP1 + 2),
            Op(SUB),
            To("f"),
            Op(JUMP),
        ],
        vec![At("back"), Op(POP), Op(JUMP)],
    ]));
    assert_eq!(signatures(&program), [(1, Some(0))]);
    let is_recursive = |b: &evm_re::ir::ssa::Block| {
        matches!(
            b.exit,
            Exit::Call {
                function: 1,
                next: Some(_),
                ..
            }
        )
    };
    assert!(program.functions[1].blocks.iter().any(is_recursive));
}

#[test]
fn a_function_that_starts_with_a_loop_gets_its_arguments() {
    // f(n): do { n = n - 1 } while (n != 0);
    let program = with_calls(&program([
        vec![To("out"), Number(4), Op(CALLDATALOAD), To("f"), Op(JUMP)],
        vec![At("out"), Op(STOP), At("f"), Number(1), Op(SWAP1), Op(SUB)],
        vec![Op(DUP1), To("f"), Op(JUMPI), Op(POP), Op(JUMP)],
    ]));
    let function = &program.functions[1];
    let Exit::Goto(edge) = &function.blocks[0].exit else {
        panic!("{function:?}");
    };
    let [(param, argument)] = edge.assign[..] else {
        panic!("{edge:?}");
    };
    assert!(matches!(
        function.value(param),
        Value::Param { block: 1, .. }
    ));
    assert_eq!(function.value(argument), &Value::Argument(0));
}

/// What looks like a call but is not one is copied, with all it does.
#[test]
fn code_that_depends_on_its_caller_is_no_function() {
    let copied = |body: Vec<Part>| {
        let code = program([
            vec![Number(5)],
            call("f", "back", &[]),
            store(1, 1).into(),
            vec![Op(STOP), At("f")],
            body,
        ]);
        let program = with_calls(&code);
        assert_eq!(program.functions.len(), 1, "{program:?}");
        assert_eq!(program.functions[0], lifted(&code).expect("lifts"));
    };
    // Takes the 5 from below the return address.
    copied(vec![Op(SWAP1), Number(2), Op(SSTORE), Op(JUMP)]);
    // Stores the return address, or computes with it.
    copied(vec![Op(DUP1), Number(2), Op(SSTORE), Op(JUMP)]);
    copied(vec![
        Op(DUP1),
        Number(1),
        Op(ADD),
        Number(2),
        Op(SSTORE),
        Op(JUMP),
    ]);
    // Returns one item or none.
    copied(program([
        branch(4, "one").into(),
        vec![Op(JUMP), At("one"), Number(1), Op(SWAP1), Op(JUMP)],
    ]));
}

#[test]
fn a_call_that_returns_to_an_invalid_target_fails() {
    // The code behind the jump does not start with a JUMPDEST.
    let code = program([
        vec![Number(6), To("f"), Op(JUMP)],
        store(1, 1).into(),
        vec![Op(STOP), At("f"), Op(JUMP)],
    ]);
    assert_eq!(assemble(&code)[5], JUMP);
    let program = with_calls(&code);
    let blocks = || program.functions.iter().flat_map(|f| &f.blocks);
    let fails = |exit: &Exit| matches!(exit, Exit::Halt { op: INVALID, .. });
    assert!(blocks().any(|b| fails(&b.exit)), "{program:?}");
    assert!(blocks().all(|b| b.effects.is_empty()), "{program:?}");
}

#[test]
fn a_getter_can_leave_its_return_address_on_the_stack() {
    let program = with_calls(&program([
        call("getter", "back", &[]),
        vec![
            Number(1),
            Op(SSTORE),
            To("end"),
            Op(SWAP1),
            Op(POP),
            Op(JUMP),
            At("end"),
            Op(STOP),
        ],
        vec![At("getter"), Number(0), Op(SLOAD), Op(DUP2), Op(JUMP)],
    ]));
    assert_eq!(signatures(&program), [(0, Some(1))]);
    let blocks = &program.functions[0].blocks;
    assert!(matches!(
        &blocks.last().unwrap().exit,
        Exit::Halt { op: STOP, .. }
    ));
}

/// The address that the getter leaves behind is still there when the code goes on somewhere else.
#[test]
fn an_address_that_was_returned_to_is_not_returned_to_again() {
    let shared = [
        vec![To("shared"), Op(JUMP), Op(STOP)],
        vec![At("shared"), Number(1), Op(SSTORE), Op(STOP)],
    ];
    let getter = vec![Number(0), Op(SLOAD), Op(DUP2), Op(JUMP)];
    let [go_on, end] = shared;
    // Called, and written in place, where the code goes on right behind the jump.
    let called = [
        call("getter", "back", &[]),
        go_on.clone(),
        end.clone(),
        vec![At("getter")],
        getter.clone(),
    ];
    let in_place = [vec![To("back")], getter, vec![At("back")], go_on, end];
    assert_eq!(signatures(&with_calls(&program(called))), [(0, Some(1))]);
    assert_eq!(signatures(&with_calls(&program(in_place))), []);
}

/// A pointer to an internal function is a variable, which is still on the stack when it is called.
#[test]
fn a_function_can_be_called_through_a_variable() {
    const DUP4: u8 = 0x83;
    let args = [To("subtract"), To("back"), Number(9), Number(4)];
    let end = [Number(1), Op(SSTORE), Op(POP), Op(STOP)];
    // It returns right behind the jump, or somewhere else.
    for between in [vec![], vec![Op(STOP)]] {
        let program = with_calls(&program([
            args.to_vec(),
            vec![Op(DUP4), Op(JUMP)],
            between,
            vec![At("back")],
            end.to_vec(),
            subtract(),
        ]));
        assert_eq!(signatures(&program), [(2, Some(1))]);
    }
}

/// `f(a ? b : c)`: the arms meet with the return address on the stack, but that is no call.
#[test]
fn a_choice_between_arguments_is_no_function() {
    let program = with_calls(&program([
        vec![To("back"), Number(3)],
        branch(4, "other").into(),
        vec![Number(1), To("meet"), Op(JUMP), At("other"), Number(2)],
        vec![
            At("meet"),
            To("subtract"),
            Op(JUMP),
            At("back"),
            Op(POP),
            Op(STOP),
        ],
        subtract(),
    ]));
    assert_eq!(signatures(&program), [(2, Some(1))]);
}

/// solc merges equal code behind calls, which then return to neither of the places right behind them.
#[test]
fn a_call_can_return_to_shared_code() {
    let program = with_calls(&program([
        branch(4, "other").into(),
        vec![To("shared"), Number(9), Number(4), To("subtract"), Op(JUMP)],
        vec![
            At("other"),
            To("shared"),
            Number(7),
            Number(2),
            To("subtract"),
            Op(JUMP),
        ],
        subtract(),
        vec![At("shared"), Number(1), Op(SSTORE), Op(STOP)],
    ]));
    assert_eq!(signatures(&program), [(2, Some(1))]);
    assert_eq!(calls(&program.functions[0]).len(), 2);
    assert_eq!(stores(&program.functions[0]).len(), 1);
}

/// Memory keeps what is known about it across a call only if the function leaves it alone.
#[test]
fn functions_that_write_memory_change_what_is_known() {
    let stored = |writes_to: Option<u8>| {
        let write = writes_to.map(|at| vec![Number(8), Number(at), Op(MSTORE)]);
        let program = with_calls(&program([
            vec![Number(7), Number(0x40), Op(MSTORE)],
            call("outer", "back", &[]),
            vec![Number(0x40), Op(MLOAD), Number(1), Op(SSTORE), Op(STOP)],
            // The write is one call further down.
            vec![At("outer")],
            call("inner", "between", &[]),
            vec![Op(JUMP), At("inner")],
            write.unwrap_or_default(),
            vec![Op(JUMP)],
        ]));
        assert_eq!(signatures(&program), [(0, Some(0)); 2]);
        stores(&program.functions[0])[0].1
    };
    assert_eq!(stored(None), Some(7));
    assert_eq!(stored(Some(0x60)), Some(7));
    assert_eq!(stored(Some(0x21)), None);
    assert_eq!(stored(Some(0x40)), None);
    assert_eq!(
        stored(Some(0)),
        None,
        "nothing in front of a write is lost, but all behind it"
    );
}

#[test]
fn code_behind_a_call_that_never_returns_is_not_there() {
    let code = program([
        branch(4, "fine").into(),
        call("fail", "back", &[1]),
        store(1, 1).into(),
        vec![Op(STOP), At("fine")],
        store(2, 2).into(),
        vec![Op(STOP), At("fail"), Number(0), Op(MSTORE)],
        vec![Number(32), Number(0), Op(0xfd)],
    ]);
    let program = with_calls(&code);
    assert_eq!(signatures(&program), [(1, None)]);
    assert_eq!(stores(&program.functions[0]), [(Some(2), Some(2))]);
    let body = structure(&program.functions[0]).expect("has a structure");
    assert!(!outline(&body).contains("leave"), "{body:?}");
}

/// Programs that make many functions, or many attempts at one, out of little code.
#[test]
fn hostile_calls_do_not_take_long() {
    // Each address on the stack could be the one to return to, and the target takes more than any call has.
    let count: u16 = 1_000;
    let target = 3 * count + 4;
    let mut attempts = Vec::new();
    for n in 1..=count {
        attempts.push(0x61);
        attempts.extend((target + 1_010 + n).to_be_bytes());
    }
    attempts.push(0x61);
    attempts.extend(target.to_be_bytes());
    attempts.extend([JUMP, JUMPDEST]);
    attempts.extend([POP; 1_010]);
    attempts.extend([JUMPDEST; 1_001]);
    // Functions that call each other in a circle, so that each one's results depend on all others.
    const NAMES: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];
    const BACKS: [&str; 8] = ["a1", "b1", "c1", "d1", "e1", "f1", "g1", "h1"];
    const STAYS: [&str; 8] = ["a2", "b2", "c2", "d2", "e2", "f2", "g2", "h2"];
    let mut circle: Vec<Part> = vec![To("end"), To("a"), Op(JUMP), At("end"), Op(STOP)];
    for n in 0..8 {
        circle.push(At(NAMES[n]));
        circle.extend([Number(1), Number(0xf0 - 16 * n as u8), Op(MSTORE)]);
        circle.extend(branch(4, STAYS[n]));
        circle.extend([To(BACKS[n]), To(NAMES[(n + 1) % 8]), Op(JUMP), At(BACKS[n])]);
        circle.extend([At(STAYS[n]), Op(JUMP)]);
    }
    for (code, functions) in [(attempts, 1), (assemble(&circle), 9)] {
        let start = std::time::Instant::now();
        let insns = disassemble(&code);
        let program = lift_with_calls(&insns, &ControlFlowGraph::build(&insns), SELECTOR);
        let took = start.elapsed();
        assert_eq!(program.expect("lifts").functions.len(), functions);
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }
}
