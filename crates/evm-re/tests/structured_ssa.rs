//! `lift` and `structure` on small programs. `execution_oracle` compares lifted contracts with their
//! bytecode by running both.

mod timing;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{Exit, Function, LiftError, Program, Value, ValueId, lift, lift_with_calls};
use evm_re::ir::structure::{Condition, Statement, StructureError, structure};
use std::collections::{BTreeMap, BTreeSet};

const SELECTOR: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

const ADD: u8 = 0x01;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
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
const REVERT: u8 = 0xfd;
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
    /// `PUSH32`
    Wide([u8; 32]),
    /// `PUSH32` with the address of a label.
    Pointer(&'static str),
}
use Part::{At, Number, Op, Pointer, To, Wide};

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
            Wide(word) => {
                code.push(0x7f);
                code.extend(word);
            }
            Pointer(label) => {
                code.push(0x7f);
                code.extend([0; 32]);
                uses.push((code.len() - 2, *label));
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
    let code = assemble(parts);
    let insns = disassemble(&code);
    lift(&code, &insns, &ControlFlowGraph::build(&insns), SELECTOR)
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
        Statement::Break(block) => format!("break{block}"),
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

/// What the constructor writes for this number.
fn immutable(number: u8) -> Part {
    let mut word = [0; 32];
    word[31] = number;
    Wide(word)
}

/// `if (condition) { stores 2 } else { stores 1 }`, and behind it a third store.
fn either(condition: Vec<Part>) -> Vec<Part> {
    program([
        condition,
        vec![To("yes"), Op(JUMPI)],
        store(1, 1).into(),
        vec![To("end"), Op(JUMP), At("yes")],
        store(2, 2).into(),
        vec![At("end")],
        store(3, 3).into(),
    ])
}

#[test]
fn an_immutable_decides_no_branch() {
    let stored = |condition: Vec<Part>| {
        let slots = stores(&lifted(&either(condition)).unwrap());
        let mut slots: Vec<_> = slots.iter().filter_map(|store| store.0).collect();
        slots.sort();
        slots
    };
    for word in [0, 1, 7] {
        assert_eq!(stored(vec![immutable(word)]), [1, 2, 3], "{word}");
        // solc masks what is shorter than a word, and a zero address is a condition like any other.
        let masked = vec![immutable(word), Number(0xff), Op(AND), Op(ISZERO)];
        assert_eq!(stored(masked), [1, 2, 3], "{word}");
        let compared = vec![immutable(word), Number(7), Op(EQ)];
        assert_eq!(stored(compared), [1, 2, 3], "{word}");
        // A literal is the same in every deployment.
        let side = if word == 0 { 1 } else { 2 };
        assert_eq!(stored(vec![Number(word)]), [side, 3], "{word}");
    }
    // A short text fills the first bytes and looks like a hash.
    let mut text = [0; 32];
    text[..5].copy_from_slice(b"Atlas");
    text[31] = 10;
    let is_short = vec![Number(0x1f), Wide(text), Number(0xff), Op(AND), Op(GT)];
    assert_eq!(stored(is_short), [1, 2, 3]);
    // -1 and masks are literals. No deployment multiplies them with anything but zero to get zero.
    assert_eq!(stored(vec![Wide([0xff; 32])]), [2, 3]);
    assert_eq!(stored(vec![immutable(1), Number(0), Op(AND)]), [1, 3]);
}

#[test]
fn immutables_that_are_equal_here_are_different_variables() {
    // `if (a) { if (b) .. else .. }`, and the same with `a == b`.
    let nested = |outer: Vec<Part>, inner: Vec<Part>| {
        let code = [outer, vec![Op(ISZERO), To("out"), Op(JUMPI)], inner];
        let code = program([program(code), either(Vec::new()), vec![At("out")]]);
        stores(&lifted(&code).unwrap()).len()
    };
    assert_eq!(nested(vec![immutable(1)], vec![immutable(1)]), 3);
    let equal = |other: Part| stores(&lifted(&either(vec![immutable(1), other, Op(EQ)])).unwrap());
    assert_eq!(equal(immutable(1)).len(), 3);
    // One that was read once is the same wherever it is used.
    assert_eq!(nested(vec![immutable(1), Op(DUP1)], Vec::new()), 2);
    assert_eq!(equal(Op(DUP1)).len(), 2);

    // `calldataload(4) ? a : b`
    let choice = program([
        branch(4, "yes").into(),
        vec![immutable(5), To("end"), Op(JUMP), At("yes"), immutable(5)],
        vec![At("end"), Number(0), Op(SSTORE)],
    ]);
    let function = lifted(&choice).unwrap();
    let edges = function.blocks.iter().flat_map(|b| b.exit.edges());
    let new: Vec<_> = edges.flat_map(|e| &e.assign).map(|a| a.1).collect();
    assert_eq!(new.len(), 2);
    assert_ne!(new[0], new[1]);
    for id in new {
        assert_eq!(function.word(id).map(|word| word[31]), Some(5));
    }
}

/// An `immutable` can be a pointer to an internal function, which may be shifted and masked.
#[test]
fn a_jump_to_an_immutable_leads_where_it_does_in_this_deployment() {
    let jumps: [Vec<Part>; 3] = [
        vec![Pointer("function"), Op(JUMP)],
        vec![Pointer("function"), Number(0), Op(SHR), Op(JUMP)],
        vec![Wide([0xff; 32]), Pointer("function"), Op(AND), Op(JUMP)],
    ];
    for (at, jump) in jumps.into_iter().enumerate() {
        let code = program([jump, vec![At("other")], store(1, 1).into()]);
        let code = program([code, vec![Op(STOP), At("function")], store(2, 2).into()]);
        let function = lifted(&code).unwrap();
        assert_eq!(stores(&function), [(Some(2), Some(2))], "{at}");
    }
    // `(calldataload(4) ? f : g)()`
    let choice = program([
        branch(4, "yes").into(),
        vec![Pointer("g"), To("go"), Op(JUMP), At("yes"), Pointer("f")],
        vec![At("go"), Op(JUMP), At("f")],
        store(1, 1).into(),
        vec![Op(STOP), At("g")],
        store(2, 2).into(),
    ]);
    let mut slots = stores(&lifted(&choice).unwrap());
    slots.sort();
    assert_eq!(slots, [(Some(1), Some(1)), (Some(2), Some(2))]);
    // What depends on the call is no such target.
    let unknown = vec![
        Number(4),
        Op(CALLDATALOAD),
        Pointer("at"),
        Op(ADD),
        Op(JUMP),
    ];
    let code = program([unknown, vec![At("at"), Op(STOP)]]);
    assert_eq!(lifted(&code), Err(LiftError::UnknownJump(0)));
}

/// The words of the code that `functions` use, by their place.
fn deployed(functions: &[Function]) -> BTreeMap<usize, [u8; 32]> {
    let mut found = BTreeMap::new();
    for function in functions {
        let mut left = Vec::new();
        for block in &function.blocks {
            left.extend(block.effects.iter().flat_map(|effect| &effect.args));
            left.extend(block.exit.edges().flat_map(|e| &e.assign).map(|(_, id)| id));
            match &block.exit {
                Exit::Halt { args, .. } | Exit::Call { args, .. } | Exit::Return(args) => {
                    left.extend(args);
                }
                Exit::Branch { condition, .. } => left.push(condition),
                Exit::Goto(_) => {}
            }
        }
        while let Some(id) = left.pop() {
            match function.value(*id) {
                Value::Deployed { at, word } => {
                    found.insert(*at, *word);
                }
                Value::Op { args, .. } => left.extend(args),
                Value::Hash(pieces) => left.extend(pieces.iter().map(|piece| &piece.value)),
                _ => {}
            }
        }
    }
    found
}

fn immutable_branches(compiler: &str) -> Vec<(&'static str, Vec<u8>)> {
    let rows = include_str!("fixtures/immutable_branches/matrix.txt").lines();
    let rows = rows.filter(|row| row.starts_with(compiler));
    let row = |row: &'static str| {
        let (label, code) = row.rsplit_once(' ').expect("<label> <hex>");
        (label, hex::decode(code).expect("hex"))
    };
    rows.map(row).collect()
}

#[test]
fn compiled_branches_on_immutables_have_both_sides() {
    let selectors: [(&str, [u8; 4]); 6] = [
        ("trade", [0xdf, 0x1d, 0xd8, 0x26]),
        ("fee", [0xf3, 0x4e, 0x6f, 0xaa]),
        ("repeat", [0xaa, 0x85, 0x9f, 0xdf]),
        ("split", [0xdb, 0xce, 0xb0, 0x05]),
        ("collect", [0xe5, 0x22, 0x53, 0x81]),
        ("never", [0xab, 0x05, 0x11, 0x39]),
    ];
    // `Bought`, `Sold`, and `Closed`. The optimizer can keep one `LOG1` for all of them.
    let events: [&[u8]; 3] = [
        &[0x4e, 0x08, 0xba, 0x89],
        &[0x92, 0xf6, 0x4c, 0xa6],
        &[0x6c, 0xc0, 0x9e, 0x7b],
    ];
    let rows = immutable_branches("solc");
    assert_eq!(rows.len(), 16);
    for (label, code) in rows {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        for (name, selector) in selectors {
            let copies = lift(&code, &insns, &cfg, selector).expect("lifts");
            let calls = lift_with_calls(&code, &insns, &cfg, selector).expect("lifts");
            for (functions, is_copied) in [(vec![copies], true), (calls.functions, false)] {
                // Code from Yul without the optimizer has internal functions for everything.
                let is_helped = !is_copied && label.ends_with("via-ir-unoptimized");
                let blocks = || {
                    functions
                        .iter()
                        .flat_map(|f| f.blocks.iter().map(move |b| (f, b)))
                };
                let effects = |op: u8| {
                    let effects = blocks().flat_map(|(f, b)| b.effects.iter().map(move |e| (f, e)));
                    effects.filter(move |(_, effect)| effect.op == op)
                };
                let words = deployed(&functions);
                let topics = words.values().filter(|word| events.contains(&&word[..4]));
                let topics: BTreeSet<_> = topics.collect();
                let panics = blocks().filter(|(f, block)| match &block.exit {
                    Exit::Halt {
                        op: REVERT,
                        data: Some(data),
                        ..
                    } => {
                        let first = data.pieces.first().and_then(|piece| f.word(piece.value));
                        first.is_some_and(|word| word[..4] == [0x4e, 0x48, 0x7b, 0x71])
                    }
                    _ => false,
                });
                let bodies = functions.iter().map(|f| outline(&structure(f).unwrap()));
                let loops: usize = bodies.map(|body| body.matches('{').count()).sum();
                let fees = words.values();
                let fees = fees.filter(|word| word[..31] == [0; 31] && word[31] == 5);
                let found = [
                    topics.len(),
                    effects(SSTORE).count(),
                    loops,
                    usize::from(panics.count() > 0),
                    fees.count(),
                ];
                // Events, writes, loops, whether it can panic, and fees.
                let expected = match name {
                    "trade" => [3, 0, 0, 0, 0],
                    "fee" => [0, 0, 0, 0, 2],
                    "repeat" => [0, 1, 1, 0, 0],
                    "split" => [0, 0, 0, 1, 0],
                    // One function writes all numbers, and others clean them before they are compared.
                    "collect" if is_helped => [0, 1, 0, 0, 0],
                    "never" if is_helped => [1, 1, 0, 0, 0],
                    "collect" => [0, 2, 0, 0, 0],
                    _ => [0, 1, 0, 0, 0],
                };
                assert_eq!(found, expected, "{label} {name}");
            }
        }
    }
}

/// Vyper keeps its immutables behind the code. They are the last four words of these contracts.
#[test]
fn branches_on_words_behind_the_code_have_both_sides() {
    let rows = immutable_branches("vyper");
    assert_eq!(rows.len(), 12);
    for (label, code) in rows {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        // Their slots and the words that are used, counted from the last one.
        let functions: [([u8; 4], &[u8], &[usize]); 3] = [
            ([0xdf, 0x1d, 0xd8, 0x26], &[0, 1, 2], &[4, 3]), // trade
            ([0x6e, 0x8e, 0xb2, 0x22], &[], &[2]),           // rest
            ([0xeb, 0x79, 0xac, 0x71], &[0, 1], &[1]),       // limited
        ];
        for (selector, slots, words) in functions {
            let copies = lift(&code, &insns, &cfg, selector).expect("lifts");
            let calls = lift_with_calls(&code, &insns, &cfg, selector).expect("lifts");
            for functions in [vec![copies], calls.functions] {
                let mut stored: Vec<_> = functions.iter().flat_map(stores).collect();
                stored.sort();
                let stored: Vec<_> = stored.iter().filter_map(|store| store.0).collect();
                assert_eq!(stored, slots, "{label} {selector:x?}");
                let used: Vec<usize> = deployed(&functions).into_keys().collect();
                let expected = words.iter().map(|word| code.len() - 32 * word);
                assert_eq!(used, expected.collect::<Vec<_>>(), "{label} {selector:x?}");
            }
        }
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
        let input = vec![Number(4), Op(CALLDATALOAD), Number(at), Op(MSTORE)];
        assert_eq!(call(input), unknown, "{at:#x} overlaps");
    }
    // Then it is a jump to 7 or, with only some of the bytes, to another place without a `JUMPDEST`. It fails.
    for at in [0x21, 0x40, 0x5f] {
        let replaced = call(store_at(vec![Number(at)])).unwrap();
        assert_eq!(stores(&replaced), [], "{at:#x}");
    }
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
        let function = lift(code, &insns, &ControlFlowGraph::build(&insns), SELECTOR).unwrap();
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
    let function = lift(&code, &insns, &ControlFlowGraph::build(&insns), SELECTOR).unwrap();
    assert_eq!(structure(&function), Err(StructureError::TooDeep));
    // Pushing in a loop until the stack is full.
    let grows = [At("more"), Number(1), To("more"), Op(JUMP)];
    assert!(lifted(&grows).is_ok());
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn a_loop_at_the_start_is_not_a_condition_of_itself() {
    // The only edge to the first block is its own.
    let code = program([
        vec![At("start"), Number(0), Op(SLOAD), To("start"), Op(JUMPI)],
        store(1, 1).into(),
    ]);
    let text = outlined(&code);
    assert!(
        text.contains("0{r0 if(") && text.contains("break0"),
        "{text}"
    );
}

#[test]
fn many_conditions_neither_overflow_nor_take_long() {
    let start = std::time::Instant::now();
    // `a && b && ..`, evaluated from the left and from the right, and in turn with `||`.
    let names: Vec<&'static str> = (0..900).map(|n| &*format!("end{n}").leak()).collect();
    let word = |n: usize| {
        let [high, low] = (4 + n as u16).to_be_bytes();
        vec![Op(0x61), Op(high), Op(low), Op(CALLDATALOAD)]
    };
    let row = |count: usize, is_and: fn(usize) -> bool| {
        let ends = names.iter().enumerate().take(count);
        ends.fold(word(0), |left, (n, end)| {
            short_circuit(is_and(n), left, end, word(n + 1))
        })
    };
    let nested = |count: usize| {
        let ends = names.iter().enumerate().take(count);
        ends.fold(word(900), |right, (n, end)| {
            short_circuit(true, word(n), end, right)
        })
    };
    let count = |condition| {
        let function = lifted(&if_store(condition)).unwrap();
        structure(&function).map(|statements| conditions(&function, &statements).len())
    };
    // One condition has at most 32 levels, and the next ones are statements in each other.
    assert_eq!(count(row(65, |_| true)), Ok(2));
    // Following the first ones through all tests would take too long, so some stay as they are.
    assert!(count(row(900, |_| true)).is_ok_and(|count| count > 28));
    assert_eq!(count(nested(65)), Ok(2));
    let _ = count(nested(900));
    assert_eq!(count(row(30, |n| n % 2 == 0)), Ok(1));
    // In turn with `||`, all of them lead to different places, and that gets too deep.
    assert_eq!(
        count(row(900, |n| n % 2 == 0)),
        Err(StructureError::TooDeep)
    );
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
    let code = assemble(parts);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    lift_with_calls(&code, &insns, &cfg, SELECTOR).expect("lifts")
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
    let stored = |writes_to: &[u8]| {
        let writes = writes_to.iter();
        let writes = writes.flat_map(|&at| [Number(8), Number(at), Op(MSTORE)]);
        let program = with_calls(&program([
            vec![Number(7), Number(0x40), Op(MSTORE)],
            call("outer", "back", &[]),
            vec![Number(0x40), Op(MLOAD), Number(1), Op(SSTORE), Op(STOP)],
            // The write is one call further down.
            vec![At("outer")],
            call("inner", "between", &[]),
            vec![Op(JUMP), At("inner")],
            writes.collect(),
            vec![Op(JUMP)],
        ]));
        assert_eq!(signatures(&program), [(0, Some(0)); 2]);
        stores(&program.functions[0])[0].1
    };
    assert_eq!(stored(&[]), Some(7));
    assert_eq!(stored(&[0x60]), Some(7));
    assert_eq!(stored(&[0x21]), None);
    // It certainly writes this.
    assert_eq!(stored(&[0x40]), Some(8));
    assert_eq!(stored(&[0]), Some(7));
    // Only the first and the last byte that was written are known to the caller.
    assert_eq!(stored(&[0, 0x60]), None);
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

/// The time limits in these tests mean something only if work counts, and waiting for a processor does not.
#[test]
fn work_takes_time_and_waiting_does_not() {
    let (sum, worked) = timing::timed(|| (0..30_000_000u64).fold(1, |a, n| (a ^ n).rotate_left(7)));
    assert!(
        sum != 0 && worked > std::time::Duration::from_millis(1),
        "{worked:?}"
    );
    let wait = std::time::Duration::from_millis(200);
    let ((), waited) = timing::timed(|| std::thread::sleep(wait));
    let is_counted = std::path::Path::new("/proc/thread-self/schedstat").exists();
    assert!(!is_counted || waited < wait / 4, "{waited:?}");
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
        let (program, took) = timing::timed(|| {
            let insns = disassemble(&code);
            lift_with_calls(&code, &insns, &ControlFlowGraph::build(&insns), SELECTOR)
        });
        assert_eq!(program.expect("lifts").functions.len(), functions);
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }
}

/// `&&` and `||` as text. Arguments are named by their offset, everything else is `?`.
fn text(function: &Function, condition: &Condition) -> String {
    let name = |id: &ValueId| match function.value(*id) {
        Value::Op {
            op: CALLDATALOAD,
            args,
        } => number(function, args[0]).map_or("?".into(), |n| n.to_string()),
        _ => "?".to_string(),
    };
    let (pair, operator) = match condition {
        Condition::IsNotZero(id) => return name(id),
        Condition::IsZero(id) => return format!("!{}", name(id)),
        Condition::All(pair) => (pair, "&&"),
        Condition::Any(pair) => (pair, "||"),
    };
    let (left, right) = (text(function, &pair.left), text(function, &pair.right));
    format!("({left} {operator} {right})")
}

/// Every condition in the order of the statements.
fn conditions(function: &Function, statements: &[Statement]) -> Vec<String> {
    let of = |statement: &Statement| match statement {
        Statement::If {
            condition,
            then,
            otherwise,
        } => {
            let mut all = vec![text(function, condition)];
            all.extend(conditions(function, then));
            all.extend(conditions(function, otherwise));
            all
        }
        Statement::Loop { body, .. } | Statement::Labeled { body, .. } => {
            conditions(function, body)
        }
        _ => Vec::new(),
    };
    statements.iter().flat_map(of).collect()
}

fn conditions_of(parts: &[Part]) -> Vec<String> {
    let function = lifted(parts).expect("lifts");
    conditions(&function, &structure(&function).expect("has a structure"))
}

fn argument(offset: u8) -> [Part; 2] {
    [Number(offset), Op(CALLDATALOAD)]
}

/// `left && right` as solc evaluates it: `left` stays on the stack where `right` is not needed. `||` without
/// the `ISZERO`.
fn short_circuit(is_and: bool, left: Vec<Part>, end: &'static str, right: Vec<Part>) -> Vec<Part> {
    let test = if is_and {
        vec![Op(0x80), Op(ISZERO)]
    } else {
        vec![Op(0x80)]
    };
    program([
        left,
        test,
        vec![To(end), Op(JUMPI), Op(POP)],
        right,
        vec![At(end)],
    ])
}

/// `if (condition) slot_1 = 1; slot_2 = 2;`
fn if_store(condition: Vec<Part>) -> Vec<Part> {
    program([
        condition,
        vec![Op(ISZERO), To("skip"), Op(JUMPI)],
        store(1, 1).into(),
        vec![At("skip")],
        store(2, 2).into(),
    ])
}

#[test]
fn conditions_are_the_ones_of_the_source() {
    let a = || argument(4).into();
    let b = || argument(36).into();
    let c = || argument(68).into();
    let and = |left, end, right| short_circuit(true, left, end, right);
    let or = |left, end, right| short_circuit(false, left, end, right);
    let cases: [(Vec<Part>, &str); 6] = [
        (and(a(), "x", b()), "(4 && 36)"),
        (or(a(), "x", b()), "(4 || 36)"),
        // The same as `(a && b) && c`.
        (and(and(a(), "x", b()), "y", c()), "(4 && (36 && 68))"),
        (or(and(a(), "x", b()), "y", c()), "((4 && 36) || 68)"),
        (and(a(), "x", or(b(), "y", c())), "(4 && (36 || 68))"),
        (or(a(), "x", and(b(), "y", c())), "(4 || (36 && 68))"),
    ];
    for (condition, expected) in cases {
        let code = if_store(condition);
        assert_eq!(conditions_of(&code), [expected]);
        let text = outlined(&code);
        assert!(
            !text.contains('[') && !text.contains('='),
            "{expected}: {text}"
        );
    }
}

#[test]
fn a_block_that_does_more_than_find_something_out_is_no_part_of_a_condition() {
    let between = |parts: Vec<Part>| {
        conditions_of(&program([
            argument(4).into(),
            vec![Op(ISZERO), To("skip"), Op(JUMPI)],
            parts,
            argument(36).into(),
            vec![Op(ISZERO), To("skip"), Op(JUMPI)],
            store(1, 1).into(),
            vec![At("skip")],
            store(2, 2).into(),
        ]))
    };
    let write = |slot: u8| vec![Number(7), Number(slot), Op(MSTORE)];
    let hash = || vec![Number(32), Number(0), Op(0x20), Op(SLOAD), Op(POP)];
    let joined = ["(4 && 36)"];
    let apart = ["4", "36"];
    assert_eq!(between(Vec::new()), joined);
    assert_eq!(between(vec![Number(3), Op(SLOAD), Op(POP)]), joined);
    assert_eq!(between(program([write(0), hash()])), joined);
    assert_eq!(between(store(3, 3).into()), apart);
    assert_eq!(between(write(0)), apart, "nothing hashes it");
    assert_eq!(
        between(program([hash(), write(0)])),
        apart,
        "after the hash"
    );
}

#[test]
fn branches_that_differ_in_what_they_set_are_not_joined() {
    let code = |second| {
        program([
            vec![Number(7)],
            branch(4, "out").into(),
            vec![Op(POP), Number(second)],
            branch(36, "out").into(),
            store(1, 1).into(),
            vec![Op(STOP), At("out"), Number(0), Op(SSTORE)],
        ])
    };
    assert_eq!(conditions_of(&code(7)), ["(4 || 36)"]);
    assert_eq!(conditions_of(&code(8)).len(), 2);
}

#[test]
fn a_tested_value_that_is_used_later_is_still_set() {
    // `f = a && b; if (f) slot_1 = 1; slot_0 = f;`
    let code = program([
        short_circuit(true, argument(4).into(), "x", argument(36).into()),
        vec![Op(0x80), Op(ISZERO), To("skip"), Op(JUMPI)],
        store(1, 1).into(),
        vec![At("skip"), Number(0), Op(SSTORE)],
    ]);
    let function = lifted(&code).unwrap();
    assert_eq!(stores(&function), [(Some(1), Some(1)), (Some(0), None)]);
    let edges = function.blocks.iter().flat_map(|b| b.exit.edges());
    let set: Vec<_> = edges.flat_map(|edge| &edge.assign).collect();
    let numbers: Vec<_> = set.iter().map(|(_, new)| number(&function, *new)).collect();
    // It is 0 where one of them is, and the second argument, which can be any number, where both are not.
    assert_eq!(numbers.iter().filter(|n| **n == Some(0)).count(), 2);
    assert_eq!(numbers.iter().filter(|n| n.is_none()).count(), 1);
}

#[test]
fn the_start_of_a_loop_stays_its_only_entry() {
    // `f = 1; while (f) f = calldataload(4);`: the first test is known, but going past it would be a second entry.
    let code = program([
        vec![
            Number(1),
            At("head"),
            Op(0x80),
            Op(ISZERO),
            To("end"),
            Op(JUMPI),
        ],
        vec![Op(POP)],
        argument(4).into(),
        vec![To("head"), Op(JUMP), At("end")],
        store(1, 1).into(),
    ]);
    let text = outlined(&code);
    assert_eq!(text.matches('{').count(), 1, "{text}");
}

#[test]
fn loops_are_left_without_labels() {
    let text = outlined(&counting_loop(branch(36, "end").into()));
    assert!(text.contains("break1") && !text.contains('['), "{text}");
    // From the inner loop, only the way out of both needs more than the end of its own loop.
    let inner = program([
        vec![At("inner")],
        branch(36, "next").into(),
        branch(68, "end").into(),
        store(1, 1).into(),
        vec![To("inner"), Op(JUMP), At("next")],
    ]);
    let text = outlined(&counting_loop(inner));
    assert_eq!(text.matches('{').count(), 2, "{text}");
    assert!(text.contains("break1") && text.contains("break2"), "{text}");
    assert!(!text.contains('['), "{text}");
}

#[test]
fn compiled_conditions_are_the_ones_of_the_source() {
    fn operators(condition: &Condition) -> usize {
        match condition {
            Condition::IsNotZero(_) | Condition::IsZero(_) => 0,
            Condition::All(pair) | Condition::Any(pair) => {
                1 + operators(&pair.left) + operators(&pair.right)
            }
        }
    }
    fn count(statements: &[Statement]) -> usize {
        let counts = statements.iter().map(|statement| match statement {
            Statement::If {
                condition,
                then,
                otherwise,
            } => operators(condition) + count(then) + count(otherwise),
            Statement::Loop { body, .. } | Statement::Labeled { body, .. } => count(body),
            _ => 0,
        });
        counts.sum()
    }
    // Name, selector, and `&&` and `||` in the source.
    let functions: [(&str, [u8; 4], usize); 10] = [
        ("both", [0x56, 0xd0, 0xb4, 0x9d], 1),
        ("either", [0xd6, 0xca, 0xca, 0xdd], 1),
        ("chain", [0x09, 0x78, 0x39, 0x68], 2),
        ("mixed", [0x7f, 0x81, 0x33, 0xec], 2),
        ("nested", [0xfa, 0x83, 0xd2, 0x20], 2),
        ("stored", [0x8c, 0x39, 0x62, 0x22], 1),
        ("mapped", [0x61, 0xda, 0x84, 0xa0], 1),
        ("required", [0x6d, 0x7f, 0xcb, 0xf6], 1),
        // One `if` in the other, with a statement between them.
        ("apart", [0x6f, 0xf0, 0x3a, 0x13], 0),
        // The way out of the loop by its condition and the one by `break` are the same.
        ("loops", [0x3c, 0x26, 0xd4, 0xdc], 3),
    ];
    let rows = include_str!("fixtures/conditions/matrix.txt").lines();
    let mut exact = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once(' ').expect("<label> <hex>");
        let code = hex::decode(code).expect("hex");
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        for (name, selector, expected) in functions {
            let program = lift_with_calls(&code, &insns, &cfg, selector).expect("lifts");
            let bodies = program.functions.iter().map(|f| structure(f).unwrap());
            let bodies: Vec<_> = bodies.collect();
            let found: usize = bodies.iter().map(|body| count(body)).sum();
            for function in &program.functions {
                let is_selector = |id: &ValueId| {
                    let mut others = functions.iter().map(|(_, selector, _)| selector);
                    function.word(*id).is_some_and(|word| {
                        word[..28] == [0; 28] && others.any(|other| word[28..] == *other)
                    })
                };
                let compares = function.blocks.iter().any(|block| match block.exit {
                    Exit::Branch { condition, .. } => match function.value(condition) {
                        Value::Op { args, .. } => args.iter().any(is_selector),
                        _ => false,
                    },
                    _ => false,
                });
                assert!(!compares, "{label} {name}: part of the dispatcher is left");
            }
            // Every value goes through an internal function there, also between two tests.
            if label.ends_with(" via-ir") {
                continue;
            }
            let labels = bodies.iter().filter(|body| outline(body).contains('['));
            assert_eq!(labels.count(), 0, "{label} {name}");
            // The optimizer copies code that several branches lead to, which then share nothing. In via-IR it
            // adds the check for calldata that is too short to the one for ether.
            let is_exact = found == expected;
            let may_differ = label.contains("optimized") && name != "apart";
            assert!(is_exact || may_differ, "{label} {name}: {found}");
            exact += usize::from(is_exact);
        }
    }
    assert!(exact >= 60, "{exact} of 80");
}

/// How much CPU time it takes to lift this, and how often it writes to memory.
fn time_to_lift(code: &[u8]) -> (std::time::Duration, usize) {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let (function, took) = timing::timed(|| lift(code, &insns, &cfg, SELECTOR).expect("lifts"));
    let effects = function.blocks.iter().flat_map(|block| &block.effects);
    (took, effects.filter(|effect| effect.op == MSTORE).count())
}

/// Where a write to memory goes is looked up in what the branches before it found out about the address.
/// The address here is a sum of 256 terms, and hundreds of branches say something about other values.
#[test]
fn hostile_addresses_do_not_take_long() {
    let mut code = Vec::new();
    for n in 0..600u16 {
        let [high, low] = n.to_be_bytes();
        code.extend([0x61, high, low, CALLDATALOAD, 0x80, 0x5f, JUMPI]);
    }
    code.push(CALLDATASIZE);
    code.extend([0x80, ADD].repeat(8));
    code.extend([0x80, 0x80, MSTORE].repeat(2_000));
    let (took, writes) = time_to_lift(&code);
    assert_eq!(writes, 2_000);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// Hundreds of branches compare one length with other numbers, and then the free memory pointer moves by that length
/// again and again. Each of these stores asks what is known about the length there.
#[test]
fn hostile_lengths_do_not_take_long() {
    let mut code = vec![0x60, 0x80, 0x60, 0x40, MSTORE];
    for n in 0..600u16 {
        let [high, low] = n.to_be_bytes();
        // if (calldataload(n) > calldataload(4)) fail
        code.extend([0x60, 4, CALLDATALOAD, 0x61, high, low, CALLDATALOAD]);
        code.extend([0x11, 0x5f, JUMPI]);
    }
    for n in 0..400u16 {
        let [high, low] = n.to_be_bytes();
        // if (!calldataload(n)) pointer += calldataload(4)
        let grow = [
            0x60,
            4,
            CALLDATALOAD,
            0x60,
            0x40,
            0x51,
            ADD,
            0x60,
            0x40,
            MSTORE,
        ];
        let distance = grow.len() as u8 + 3;
        code.extend([
            0x61,
            high,
            low,
            CALLDATALOAD,
            0x60,
            distance,
            0x58,
            ADD,
            JUMPI,
        ]);
        code.extend(grow);
        code.push(0x5b);
    }
    let (took, writes) = time_to_lift(&code);
    assert_eq!(writes, 401);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// Every write is compared with all pieces of memory that are known, here as many as are tracked.
#[test]
fn memory_in_many_pieces_does_not_take_long() {
    let mut code = Vec::new();
    for n in 0..300u16 {
        let [high, low] = (32 * n).to_be_bytes();
        code.extend([0x5f, CALLDATALOAD, 0x61, high, low, MSTORE]);
    }
    code.extend([0x5f, CALLDATALOAD, 0x60, 0x20, MSTORE].repeat(4_000));
    let (took, writes) = time_to_lift(&code);
    assert_eq!(writes, 4_300);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// Each load of the free memory pointer is only as good as the one before it, and nothing sets the first one.
#[test]
fn a_long_chain_of_pointers_does_not_take_long() {
    let mut code = vec![0x5f, CALLDATALOAD, 0x60, 0x20, CALLDATALOAD, MSTORE];
    // MSTORE(0x40, MLOAD(0x40) + (CALLDATASIZE & 0xff)), and a write behind the pointer
    let next = [
        CALLDATASIZE,
        0x60,
        0xff,
        0x16,
        0x60,
        0x40,
        0x51,
        ADD,
        0x80,
        0x60,
        0x40,
        MSTORE,
        0x5f,
        0x90,
        MSTORE,
    ];
    code.extend(next.repeat(1_500));
    let (took, writes) = time_to_lift(&code);
    assert_eq!(writes, 3_001);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    // The same with a pointer that was set, so that all of them are shown.
    let set = [
        &[0x60, 0x80, 0x60, 0x40, MSTORE][..],
        &skipped(&next),
        &next.repeat(1_500),
    ]
    .concat();
    let (took, _) = time_to_lift(&set);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// `code`, unless argument 2 is not zero. The target is relative, so this can stand anywhere.
fn skipped(code: &[u8]) -> Vec<u8> {
    let distance = code.len() as u8 + 3;
    let branch = [0x60, 0x44, CALLDATALOAD, 0x60, distance, 0x58, ADD, JUMPI];
    [&branch[..], code, &[JUMPDEST]].concat()
}

/// Two blocks lead to each other on many ways and pass on 150 numbers each time, and each number is
/// added to the free memory pointer in the end. Showing that one of them is small asks for all that it is set to.
#[test]
fn hostile_loops_do_not_take_long() {
    const ITEMS: usize = 150;
    const WAYS: u16 = 70;
    let mut code = vec![Number(0x80), Number(0x40), Op(MSTORE)];
    code.extend([Number(0), Op(CALLDATALOAD)]);
    code.extend([To("other"), Op(JUMPI)]);
    code.extend((0..ITEMS).map(|n| Number(n as u8)));
    code.extend([To("first"), Op(JUMP), At("other")]);
    code.extend((0..ITEMS).map(|n| Number(n as u8 + 32)));
    code.extend([To("second"), Op(JUMP)]);
    for (start, next) in [("first", "second"), ("second", "first")] {
        code.push(At(start));
        for n in 0..WAYS {
            code.extend([Number(n as u8), Op(CALLDATALOAD), To(next), Op(JUMPI)]);
        }
        if start == "first" {
            code.push(Op(STOP));
        }
    }
    for _ in 0..ITEMS {
        // MSTORE(pointer + number, 1)
        code.extend([
            Number(1),
            Op(0x90),
            Number(0x40),
            Op(0x51),
            Op(ADD),
            Op(MSTORE),
        ]);
    }
    code.push(Op(STOP));
    let (took, writes) = time_to_lift(&assemble(&code));
    assert_eq!(writes, ITEMS + 1);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}
