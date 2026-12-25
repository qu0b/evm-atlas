//! Runs lifted functions and compares them with the bytecode they come from: the same effects with the same
//! operands in the same order, and the same end. Memory, storage, and return data are then equal, too.

use crate::oracle::generate::{Rng, interesting_words, program};
use crate::oracle::{Halt, Input, Machine, U256};
use crate::{CONTRACT_STEPS, Claims, GENERATED_STEPS, compiled, in_parallel, parse};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{Exit, Function, LiftError, Value, ValueId, lift};
use evm_re::ir::structure::{Statement, StructureError, structure};
use evm_re::opcode::decode_opcode;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

type Trace = Vec<(u8, Vec<U256>)>;

/// Instructions that `Function` keeps as effects or ends with.
fn is_effect(op: u8) -> bool {
    matches!(op, 0x00 | 0x20 | 0x31 | 0x37 | 0x39 | 0x3b..=0x3f | 0x47 | 0x51..=0x55 | 0x59 | 0x5a | 0x5c..=0x5e | 0xa0..=0xff)
}

fn run_bytecode(code: &[u8], input: &Input, max_steps: usize) -> (Trace, Halt) {
    let mut machine = Machine::new(code, input);
    let mut trace = Trace::new();
    for _ in 0..max_steps {
        let op = machine.opcode();
        let info = decode_opcode(op);
        let args = (0..info.inputs.into()).map_while(|n| machine.peek(n));
        let args: Vec<U256> = args.collect();
        // What fails for lack of operands has no effect.
        if is_effect(op)
            && !info.is_unknown()
            && op != 0xfe
            && args.len() == usize::from(info.inputs)
        {
            trace.push((op, args));
        }
        if let Some(halt) = machine.step() {
            return (trace, halt);
        }
    }
    (trace, Halt::StepLimit)
}

/// Where control goes after a statement.
enum Flow {
    Next,
    Leave(usize),
    Continue(usize),
}

struct Runner<'a> {
    function: &'a Function,
    machine: Machine<'a>,
    /// Parameters and results of effects.
    variables: HashMap<ValueId, U256>,
    /// What follows from them. Emptied whenever one changes.
    computed: HashMap<ValueId, U256>,
    trace: Trace,
    /// What a function must not do whatever the bytecode does.
    defect: Option<String>,
    /// Statements left.
    steps: usize,
}

impl Runner<'_> {
    fn value(&mut self, id: ValueId) -> U256 {
        match self.function.value(id) {
            Value::Const(word) => U256::from_be(word),
            Value::Op { op, args } => {
                if let Some(&known) = self.computed.get(&id) {
                    return known;
                }
                let args: Vec<U256> = args.iter().map(|&arg| self.value(arg)).collect();
                let result = self.machine.apply(*op, &args);
                let result = result.ok().flatten().expect("pure operations succeed");
                self.computed.insert(id, result);
                result
            }
            value => self.variables.get(&id).copied().unwrap_or_else(|| {
                self.defect = Some(format!("{value:?} is read before it is set"));
                U256::ZERO
            }),
        }
    }

    fn set(&mut self, id: ValueId, value: U256) {
        self.variables.insert(id, value);
        self.computed.clear();
    }

    fn effect(&mut self, op: u8, args: &[ValueId]) -> Result<Option<U256>, Halt> {
        let args: Vec<U256> = args.iter().map(|&arg| self.value(arg)).collect();
        if op == 0xfe {
            return Err(Halt::Exception);
        }
        let result = self.machine.apply(op, &args);
        self.trace.push((op, args));
        result
    }

    fn block(&mut self, block: usize) -> Result<(), Halt> {
        let block = &self.function.blocks[block];
        for effect in &block.effects {
            let result = self.effect(effect.op, &effect.args)?;
            if let Some(id) = effect.result {
                self.set(id, result.expect("the operation has a result"));
            }
        }
        match &block.exit {
            Exit::Halt { op, args } => self.effect(*op, args).map(|_| ()),
            _ => Ok(()),
        }
    }

    fn statements(&mut self, statements: &[Statement]) -> Result<Flow, Halt> {
        for statement in statements {
            self.steps = self.steps.checked_sub(1).ok_or(Halt::StepLimit)?;
            let flow = match statement {
                Statement::Run(block) => {
                    self.block(*block)?;
                    Flow::Next
                }
                Statement::Assign(pairs) => {
                    let new: Vec<U256> = pairs.iter().map(|&(_, id)| self.value(id)).collect();
                    for (&(param, _), new) in pairs.iter().zip(new) {
                        self.set(param, new);
                    }
                    Flow::Next
                }
                Statement::If {
                    condition,
                    then,
                    otherwise,
                } => {
                    let taken = !self.value(*condition).is_zero();
                    self.statements(if taken { then } else { otherwise })?
                }
                Statement::Loop { block, body } => loop {
                    self.steps = self.steps.checked_sub(1).ok_or(Halt::StepLimit)?;
                    match self.statements(body)? {
                        Flow::Next => {}
                        Flow::Continue(to) if to == *block => {}
                        flow => break flow,
                    }
                },
                Statement::Labeled { next, body } => match self.statements(body)? {
                    Flow::Leave(to) if to == *next => Flow::Next,
                    flow => flow,
                },
                Statement::Continue(block) => Flow::Continue(*block),
                Statement::Leave(next) => Flow::Leave(*next),
            };
            if !matches!(flow, Flow::Next) {
                return Ok(flow);
            }
        }
        Ok(Flow::Next)
    }
}

fn run_lifted(
    code: &[u8],
    input: &Input,
    function: &Function,
    body: &[Statement],
    steps: usize,
) -> Result<(Trace, Halt), String> {
    let mut runner = Runner {
        function,
        machine: Machine::new(code, input),
        variables: HashMap::new(),
        computed: HashMap::new(),
        trace: Trace::new(),
        defect: None,
        steps,
    };
    let end = runner.statements(body);
    match (runner.defect, end) {
        (Some(defect), _) => Err(defect),
        (None, Err(halt)) => Ok((runner.trace, halt)),
        (None, Ok(_)) => Err("the function ends without a halt".into()),
    }
}

/// The number of effects on this input, or the first difference.
fn difference(
    code: &[u8],
    input: &Input,
    function: &Function,
    body: &[Statement],
    max_steps: usize,
) -> Result<usize, String> {
    let (expected, end) = run_bytecode(code, input, max_steps);
    let (mut found, mut found_end) = run_lifted(code, input, function, body, 4 * max_steps)?;
    // Steps are counted differently, so if one of them was cut off, only what both did can be compared.
    let is_cut_off = end == Halt::StepLimit || found_end == Halt::StepLimit;
    let common = found.len().min(expected.len());
    if is_cut_off && found[..common] == expected[..common] {
        return Ok(common);
    }
    if is_cut_off {
        found.truncate(common);
        found_end = Halt::StepLimit;
    }
    if found == expected && found_end == end {
        return Ok(expected.len());
    }
    let at = expected.iter().zip(&found).position(|(a, b)| a != b);
    let at = at.unwrap_or(common);
    let show = |trace: &Trace, end: &Halt| format!("{:x?} {end:?}", trace.get(at));
    let (expected, found) = (show(&expected, &end), show(&found, &found_end));
    Err(format!("effect {at}: {expected} became {found}"))
}

/// `LIFT_SCALE=100` runs a hundred times as many cases.
fn scaled(count: u64) -> u64 {
    let scale = std::env::var("LIFT_SCALE").map_or(1, |n| n.parse().expect("a number"));
    count * scale
}

#[derive(Default, Debug)]
struct Tally {
    functions: usize,
    unknown_jumps: usize,
    recursive: usize,
    too_large: usize,
    several_entries: usize,
    too_deep: usize,
    runs: usize,
    effects: usize,
    labels: usize,
    loops: usize,
    /// Branches with two arms.
    alternatives: usize,
    blocks: usize,
    params: usize,
    /// Functions that were not lifted, and why.
    failures: Vec<String>,
    differences: Vec<String>,
    /// The longest time that one function took, and all of them.
    slowest: Duration,
    time: Duration,
}

impl Tally {
    fn add(&mut self, other: Self) {
        self.functions += other.functions;
        self.unknown_jumps += other.unknown_jumps;
        self.recursive += other.recursive;
        self.too_large += other.too_large;
        self.several_entries += other.several_entries;
        self.too_deep += other.too_deep;
        self.runs += other.runs;
        self.effects += other.effects;
        self.labels += other.labels;
        self.loops += other.loops;
        self.alternatives += other.alternatives;
        self.blocks += other.blocks;
        self.params += other.params;
        self.failures.extend(other.failures);
        self.differences.extend(other.differences);
        self.slowest = self.slowest.max(other.slowest);
        self.time += other.time;
    }

    fn sum(tallies: impl IntoIterator<Item = Self>) -> Self {
        let mut total = Self::default();
        tallies.into_iter().for_each(|tally| total.add(tally));
        total
    }

    /// Run both on `input`.
    fn compare(
        &mut self,
        code: &[u8],
        input: &Input,
        function: &Function,
        body: &[Statement],
        max_steps: usize,
    ) {
        self.runs += 1;
        match difference(code, input, function, body, max_steps) {
            Ok(effects) => self.effects += effects,
            Err(found) => {
                let selector = hex::encode(&input.calldata[..4]);
                self.differences.push(format!("{selector}: {found}"));
            }
        }
    }

    fn count(&mut self, statements: &[Statement]) {
        for statement in statements {
            match statement {
                Statement::Labeled { body, .. } => {
                    self.labels += 1;
                    self.count(body);
                }
                Statement::Loop { body, .. } => {
                    self.loops += 1;
                    self.count(body);
                }
                Statement::If {
                    then, otherwise, ..
                } => {
                    self.alternatives += usize::from(!then.is_empty() && !otherwise.is_empty());
                    self.count(then);
                    self.count(otherwise);
                }
                _ => {}
            }
        }
    }

    fn lift(&mut self, code: &[u8], selector: [u8; 4]) -> Option<(Function, Vec<Statement>)> {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        self.functions += 1;
        let name = hex::encode(selector);
        let mut fail = |reason: String| self.failures.push(format!("{name}: {reason}"));
        let start = Instant::now();
        let lifted = lift(&insns, &cfg, selector);
        let lifted = lifted.inspect_err(|reason| fail(reason.to_string()));
        let function = match lifted {
            Ok(function) => function,
            Err(LiftError::UnknownJump(_)) => {
                self.unknown_jumps += 1;
                return None;
            }
            Err(LiftError::Recursion(_)) => {
                self.recursive += 1;
                return None;
            }
            Err(LiftError::TooLarge) => {
                self.too_large += 1;
                return None;
            }
        };
        self.blocks += function.blocks.len();
        let edges = function.blocks.iter().flat_map(|b| b.exit.edges());
        let params: BTreeMap<_, _> = edges.flat_map(|e| e.assign.iter().copied()).collect();
        self.params += params.len();
        let body = structure(&function);
        self.slowest = start.elapsed();
        self.time += self.slowest;
        if let Err(reason) = &body {
            self.failures.push(format!("{name}: {reason}"));
        }
        match body {
            Ok(body) => {
                self.count(&body);
                Some((function, body))
            }
            Err(StructureError::SeveralEntries(_)) => {
                self.several_entries += 1;
                None
            }
            Err(StructureError::TooDeep) => {
                self.too_deep += 1;
                None
            }
        }
    }
}

/// Every function that the dispatcher analysis finds, each on `runs` inputs.
fn check(code: &[u8], runs: usize) -> Tally {
    let claims = Claims::new(code);
    let pool = &claims.pool();
    let selectors = claims.functions.iter().filter_map(|(function, ..)| {
        let mut out = [0; 4];
        hex::decode_to_slice(function.selector.strip_prefix("0x")?, &mut out).ok()?;
        Some(out)
    });
    let mut tally = Tally::default();
    let mut rng = Rng(code.len() as u64);
    for selector in selectors {
        let Some((function, body)) = tally.lift(code, selector) else {
            continue;
        };
        for n in 0..runs {
            let mut input = Input::random(&mut rng, &[selector], pool);
            for _ in 0..n % 3 {
                input.mutate(&mut rng);
            }
            tally.compare(code, &input, &function, &body, CONTRACT_STEPS);
        }
    }
    tally
}

#[test]
fn lifted_functions_do_what_the_bytecode_does() {
    let contracts = compiled();
    let results = in_parallel(&contracts, |(label, code)| (label, check(code, 12)));
    for (label, tally) in &results {
        assert_eq!(tally.failures, [""; 0], "{label}");
        assert_eq!(tally.differences, [""; 0], "{label}");
    }
    let total = Tally::sum(results.into_iter().map(|(_, tally)| tally));
    assert!(total.functions > 800 && total.effects > 80_000, "{total:?}");
    assert!(total.loops > 300 && total.alternatives > 300, "{total:?}");
}

/// Programs with random jumps, whose first block can be a loop.
#[test]
fn lifted_programs_do_what_the_bytecode_does() {
    let pool = interesting_words();
    let seeds: Vec<u64> = (0..scaled(1_500)).collect();
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = program(&mut rng);
        let mut tally = Tally::default();
        if let Some((function, body)) = tally.lift(&code, [0; 4]) {
            for _ in 0..8 {
                let input = Input::random(&mut rng, &[], &pool);
                tally.compare(&code, &input, &function, &body, GENERATED_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    assert!(total.runs > 8_000 && total.effects > 5_000, "{total:?}");
}

/// Compiled contracts with a few bytes changed: loops with several entries, stacks that do not fit, and jumps
/// into other functions, but close enough to real code to run.
#[test]
fn lifted_mutants_do_what_the_bytecode_does() {
    let contracts = compiled();
    let seeds: Vec<u64> = (0..scaled(1_200)).collect();
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let mut code = contracts[rng.below(contracts.len())].1.clone();
        let insns = disassemble(&code);
        let literals = insns.iter().filter_map(|insn| insn.imm_as_selector4());
        let selectors: Vec<[u8; 4]> = literals.filter(|s| s[0] != 0).collect();
        for _ in 0..1 + rng.below(6) {
            let at = rng.below(code.len());
            code[at] = match rng.below(3) {
                0 => rng.next() as u8,
                1 => code[rng.below(code.len())],
                _ => rng.pick(&[
                    0x56, 0x57, 0x5b, 0x50, 0x80, 0x81, 0x90, 0x91, 0x15, 0x52, 0x51,
                ]),
            };
        }
        let mut tally = Tally::default();
        let selector = if selectors.is_empty() {
            [0; 4]
        } else {
            rng.pick(&selectors)
        };
        if let Some((function, body)) = tally.lift(&code, selector) {
            for _ in 0..20 {
                let input = Input::random(&mut rng, &[selector], &interesting_words());
                tally.compare(&code, &input, &function, &body, CONTRACT_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    assert!(total.runs > 15_000 && total.effects > 80_000, "{total:?}");
}

/// Each way to damage a lifted function has to be noticed, or the tests above would show nothing.
#[test]
fn wrong_functions_are_noticed() {
    let mut noticed: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (_, code) in compiled().iter().step_by(7) {
        let claims = Claims::new(code);
        for (entry, ..) in &claims.functions {
            let mut selector = [0; 4];
            let digits = entry.selector.trim_start_matches("0x");
            hex::decode_to_slice(digits, &mut selector).expect("selector");
            let Some((function, body)) = Tally::default().lift(code, selector) else {
                continue;
            };
            let mut rng = Rng(7);
            let pool = claims.pool();
            let inputs = (0..60).map(|_| Input::random(&mut rng, &[selector], &pool));
            let inputs: Vec<Input> = inputs.collect();
            for (kind, function, body) in damaged(&function, &body) {
                let differs = |input| difference(code, input, &function, &body, 5_000).is_err();
                let count = noticed.entry(kind).or_default();
                count.0 += usize::from(inputs.iter().any(differs));
                count.1 += 1;
            }
        }
    }
    println!("{noticed:?}");
    assert_eq!(noticed.len(), 5);
    for (kind, (noticed, all)) in noticed {
        // It takes an input that reaches the damage, and for loops one with a second turn.
        assert!(noticed * 3 > all, "{kind}: {noticed} of {all}");
    }
}

/// `function` with one thing changed, for every kind of change that applies to it.
fn damaged(
    function: &Function,
    body: &[Statement],
) -> Vec<(&'static str, Function, Vec<Statement>)> {
    let mut out = Vec::new();
    let mut change = |kind, edit: &dyn Fn(&mut Function, &mut Vec<Statement>) -> bool| {
        let (mut function, mut body) = (function.clone(), body.to_vec());
        if edit(&mut function, &mut body) {
            out.push((kind, function, body));
        }
    };
    change("missing effect", &|function, _| {
        let mut blocks = function.blocks.iter_mut();
        let block = blocks.find(|b| b.effects.iter().any(|e| e.result.is_none()));
        block.is_some_and(|block| {
            let at = block.effects.iter().position(|e| e.result.is_none());
            block.effects.remove(at.expect("an effect without result"));
            true
        })
    });
    change("swapped operands", &|function, _| {
        let effects = function.blocks.iter_mut().flat_map(|b| &mut b.effects);
        let mut effects = effects.filter(|e| e.args.len() == 2 && e.args[0] != e.args[1]);
        effects.next().is_some_and(|effect| {
            effect.args.swap(0, 1);
            true
        })
    });
    change("swapped arms", &|_, body| {
        first(body, &mut |statement| match statement {
            Statement::If {
                then, otherwise, ..
            } => {
                std::mem::swap(then, otherwise);
                true
            }
            _ => false,
        })
    });
    change("missing assignment", &|_, body| {
        first(body, &mut |statement| match statement {
            Statement::Assign(pairs) => {
                pairs.clear();
                true
            }
            _ => false,
        })
    });
    change("loop that ends", &|_, body| {
        first(body, &mut |statement| match statement {
            Statement::Loop { block, body } => {
                let next = *block;
                body.push(Statement::Leave(next));
                let body = vec![std::mem::replace(statement, Statement::Continue(0))];
                *statement = Statement::Labeled { next, body };
                true
            }
            _ => false,
        })
    });
    out
}

/// Apply `edit` to the first statement that it accepts.
fn first(statements: &mut [Statement], edit: &mut dyn FnMut(&mut Statement) -> bool) -> bool {
    statements.iter_mut().any(|statement| {
        edit(statement)
            || match statement {
                Statement::If {
                    then, otherwise, ..
                } => first(then, edit) || first(otherwise, edit),
                Statement::Loop { body, .. } | Statement::Labeled { body, .. } => first(body, edit),
                _ => false,
            }
    })
}

#[test]
#[ignore = "needs ORACLE_CORPUS"]
fn lifted_corpus() {
    let path = std::env::var("ORACLE_CORPUS").expect("ORACLE_CORPUS");
    let text = std::fs::read_to_string(path).expect("corpus file");
    let totals_only = std::env::var_os("ORACLE_TOTALS_ONLY").is_some();
    let contracts = parse(text.lines());
    let results = in_parallel(&contracts, |(label, code)| (label, check(code, 10)));
    let mut total = Tally::default();
    for (label, tally) in results {
        if !totals_only {
            println!("{label}: {tally:?}");
        }
        total.add(tally);
    }
    let differences = std::mem::take(&mut total.differences).len();
    total.failures.clear();
    println!(
        "{} contracts, {differences} functions differ, {total:?}",
        contracts.len()
    );
}
