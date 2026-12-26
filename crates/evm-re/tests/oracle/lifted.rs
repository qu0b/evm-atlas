//! Runs lifted functions and compares them with the bytecode they come from: the same effects with the same
//! operands in the same order, and the same end. Memory, storage, and return data are then equal, too.

use crate::oracle::generate::{Rng, interesting_words, program};
use crate::oracle::{Halt, Input, Machine, U256, keccak};
use crate::{CONTRACT_STEPS, Claims, GENERATED_STEPS, compiled, in_parallel, parse};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::ssa::{
    Contract, Data, Exit, Function, LiftError, Piece, Program, Rest, Value, ValueId, lift,
    lift_with_calls,
};
use evm_re::ir::structure::{Condition, Statement, StructureError, structure};
use evm_re::opcode::decode_opcode;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type Trace = Vec<(u8, Vec<U256>)>;

/// Instructions that `Function` keeps as effects or ends with.
fn is_effect(op: u8) -> bool {
    matches!(op, 0x00 | 0x20 | 0x31 | 0x37 | 0x39 | 0x3b..=0x3f | 0x47 | 0x51..=0x55 | 0x59 | 0x5a | 0x5c..=0x5e | 0xa0..=0xff)
}

/// Also tells whether it failed because the stack was full.
fn run_bytecode(code: &[u8], input: &Input, max_steps: usize) -> (Trace, Halt, bool) {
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
        let is_full = info.outputs > info.inputs && machine.peek(1_023).is_some();
        if let Some(halt) = machine.step() {
            let is_full = is_full && halt == Halt::Exception;
            return (trace, halt, is_full);
        }
    }
    (trace, Halt::StepLimit, false)
}

/// Functions with their statements. The first one is the external function.
#[derive(Clone)]
struct Lifted {
    functions: Vec<(Function, Vec<Statement>)>,
}

/// Calls that wait for each other. Each takes some of the stack that this test runs on.
const MAX_CALLS: usize = 200;

/// Where control goes after a statement.
enum Flow {
    Next,
    Return(Vec<U256>),
    Leave(usize),
    Continue(usize),
    Break(usize),
}

/// One activation of a function.
struct Frame<'a> {
    function: &'a Function,
    arguments: Vec<U256>,
    /// What the call at the end of a block returned.
    returned: HashMap<usize, Vec<U256>>,
    /// Parameters and results of effects.
    variables: HashMap<ValueId, U256>,
    /// What each copy wrote to memory, by its block and program counter.
    copied: HashMap<(usize, usize), Vec<u8>>,
    /// What follows from them. Emptied whenever one changes.
    computed: HashMap<ValueId, U256>,
}

/// Which operands say where in memory an instruction reads, and how much. `MLOAD` is left out.
fn read_range(op: u8) -> Option<(usize, usize)> {
    match op {
        0x20 | 0xa0..=0xa4 | 0xf3 | 0xfd => Some((0, 1)),
        0x5e | 0xf0 | 0xf5 => Some((1, 2)),
        0xf1 | 0xf2 => Some((3, 4)),
        0xf4 | 0xfa => Some((2, 3)),
        _ => None,
    }
}

struct Runner<'a> {
    lifted: &'a Lifted,
    frame: Frame<'a>,
    calls: usize,
    machine: Machine<'a>,
    trace: Trace,
    /// What a function must not do whatever the bytecode does.
    defect: Option<String>,
    /// Statements left.
    steps: usize,
}

impl<'a> Frame<'a> {
    fn new(function: &'a Function, arguments: Vec<U256>) -> Self {
        Self {
            function,
            arguments,
            returned: HashMap::new(),
            variables: HashMap::new(),
            copied: HashMap::new(),
            computed: HashMap::new(),
        }
    }

    /// What was assigned to a value that is not computed.
    fn variable(&self, id: ValueId) -> Option<U256> {
        match self.function.value(id) {
            Value::Argument(n) => self.arguments.get(*n).copied(),
            Value::Returned { block, index } => self.returned.get(block)?.get(*index).copied(),
            _ => self.variables.get(&id).copied(),
        }
    }
}

impl Runner<'_> {
    fn value(&mut self, id: ValueId) -> U256 {
        let function = self.frame.function;
        match function.value(id) {
            Value::Const(word) => U256::from_be(word),
            // What this deployment has there, which need not be the one that was lifted.
            Value::Deployed { at, .. } => self.machine.code_word(*at),
            Value::Op { op, args } => {
                if let Some(&known) = self.frame.computed.get(&id) {
                    return known;
                }
                let args: Vec<U256> = args.iter().map(|&arg| self.value(arg)).collect();
                let result = self.machine.apply(*op, &args);
                let result = result.ok().flatten().expect("pure operations succeed");
                self.frame.computed.insert(id, result);
                result
            }
            Value::Hash(data) => {
                if let Some(&known) = self.frame.computed.get(&id) {
                    return known;
                }
                let result = keccak(&self.bytes(data));
                self.frame.computed.insert(id, result);
                result
            }
            value => self.frame.variable(id).unwrap_or_else(|| {
                self.defect = Some(format!("{value:?} is read before it is set"));
                U256::ZERO
            }),
        }
    }

    fn bytes(&mut self, data: &[Piece]) -> Vec<u8> {
        let pieces = data.iter().map(|piece| {
            let first = usize::from(piece.skip);
            self.value(piece.value).to_be()[first..first + usize::from(piece.len)].to_vec()
        });
        pieces.collect::<Vec<_>>().concat()
    }

    /// What is said to be read has to be what is in memory.
    fn compare_data(&mut self, op: u8, args: &[ValueId], data: &Option<Data>) {
        let Some((at, len)) = read_range(op) else {
            if data.is_some() {
                self.defect = Some(format!("{op:#x} reads no memory"));
            }
            return;
        };
        let Some(data) = data else {
            self.defect = Some(format!("{op:#x} reads memory"));
            return;
        };
        let is_constant = matches!(self.frame.function.value(args[len]), Value::Const(_));
        let (at, len) = (
            self.value(args[at]).as_usize(),
            self.value(args[len]).as_usize(),
        );
        let mut expected = self.bytes(&data.pieces);
        if let Rest::Copied(by) | Rest::Padded(by) = data.rest {
            match self.frame.copied.get(&(by.block, by.pc)) {
                Some(bytes) => expected.extend(bytes),
                None => self.defect = Some(format!("{by:?} did not run before {op:#x}")),
            }
        }
        let is_right_size = match data.rest {
            Rest::Nothing | Rest::Copied(_) => len == Some(expected.len()),
            Rest::Padded(by) => {
                let copied = &self.frame.copied[&(by.block, by.pc)];
                let padding = copied.len().next_multiple_of(32) - copied.len();
                len == Some(expected.len() + padding)
            }
            // Nobody should have to ask whether something is missing.
            Rest::Unknown if is_constant => len.is_none_or(|len| len > expected.len()),
            Rest::Unknown => {
                expected.truncate(len.unwrap_or(usize::MAX));
                true
            }
        };
        let mut memory = at.unwrap_or(usize::MAX)..;
        let found = memory.by_ref().take(expected.len());
        let found = found.map(|at| self.machine.memory.get(at).copied().unwrap_or(0));
        // What starts beyond all memory fails, whatever it reads.
        let fails = at.is_none_or(|at| at > 1 << 20);
        let is_equal = found.eq(expected.iter().copied());
        if !is_right_size || !(is_equal || fails) {
            self.defect = Some(format!("{op:#x} does not read {data:?}"));
        }
    }

    fn set(&mut self, id: ValueId, value: U256) {
        self.frame.variables.insert(id, value);
        self.frame.computed.clear();
    }

    /// Run another function with its own values.
    fn call(&mut self, block: usize, callee: usize, args: &[ValueId]) -> Result<(), Halt> {
        if self.calls == MAX_CALLS {
            return Err(Halt::StepLimit);
        }
        let args: Vec<U256> = args.iter().map(|&arg| self.value(arg)).collect();
        let (function, body) = &self.lifted.functions[callee];
        if args.len() != function.arguments {
            self.defect = Some(format!("{} arguments", args.len()));
        }
        let caller = std::mem::replace(&mut self.frame, Frame::new(function, args));
        self.calls += 1;
        let flow = self.statements(body)?;
        self.calls -= 1;
        self.frame = caller;
        match flow {
            Flow::Return(items) if Some(items.len()) == function.results => {
                self.frame.returned.insert(block, items);
                self.frame.computed.clear();
            }
            _ => self.defect = Some(format!("function {callee} does not return its results")),
        }
        Ok(())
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

    /// Keep what a copy wrote.
    fn record(&mut self, block: usize, pc: usize, op: u8, args: &[ValueId]) {
        let (to, len) = match op {
            0x37 | 0x39 | 0x3e | 0x5e => (args[0], args[2]),
            0x3c => (args[1], args[3]),
            _ => return,
        };
        let [to, len] = [to, len].map(|id| self.value(id).as_usize());
        let len = len.expect("the copy did not fail");
        let written = to.filter(|_| len > 0).map_or(&[][..], |to| {
            let memory = &self.machine.memory;
            &memory[to..to + len]
        });
        let written = written.to_vec();
        self.frame.copied.insert((block, pc), written);
    }

    fn block(&mut self, number: usize) -> Result<Flow, Halt> {
        let function = self.frame.function;
        let block = &function.blocks[number];
        for effect in &block.effects {
            self.compare_data(effect.op, &effect.args, &effect.data);
            let result = self.effect(effect.op, &effect.args)?;
            if let Some(id) = effect.result {
                self.set(id, result.expect("the operation has a result"));
            }
            self.record(number, effect.pc, effect.op, &effect.args);
        }
        match &block.exit {
            Exit::Halt { op, args, data } => {
                self.compare_data(*op, args, data);
                self.effect(*op, args)?;
            }
            Exit::Call {
                function,
                args,
                next,
            } => {
                self.call(number, *function, args)?;
                if next.is_none() {
                    self.defect = Some(format!("function {function} returns"));
                }
            }
            Exit::Return(items) => {
                let items = items.iter().map(|&item| self.value(item));
                return Ok(Flow::Return(items.collect()));
            }
            Exit::Goto(_) | Exit::Branch { .. } => {}
        }
        Ok(Flow::Next)
    }

    fn holds(&mut self, condition: &Condition) -> Result<bool, Halt> {
        Ok(match condition {
            Condition::IsNotZero(id) => !self.value(*id).is_zero(),
            Condition::IsZero(id) => self.value(*id).is_zero(),
            Condition::All(pair) | Condition::Any(pair) => {
                let left = self.holds(&pair.left)?;
                if left != matches!(condition, Condition::All(_)) {
                    return Ok(left);
                }
                self.block(pair.block)?;
                self.holds(&pair.right)?
            }
        })
    }

    fn statements(&mut self, statements: &[Statement]) -> Result<Flow, Halt> {
        for statement in statements {
            self.steps = self.steps.checked_sub(1).ok_or(Halt::StepLimit)?;
            let flow = match statement {
                Statement::Run(block) => self.block(*block)?,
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
                    let taken = self.holds(condition)?;
                    self.statements(if taken { then } else { otherwise })?
                }
                Statement::Loop { block, body } => loop {
                    self.steps = self.steps.checked_sub(1).ok_or(Halt::StepLimit)?;
                    match self.statements(body)? {
                        Flow::Next => {}
                        Flow::Continue(to) if to == *block => {}
                        Flow::Break(from) if from == *block => break Flow::Next,
                        flow => break flow,
                    }
                },
                Statement::Labeled { next, body } => match self.statements(body)? {
                    Flow::Leave(to) if to == *next => Flow::Next,
                    flow => flow,
                },
                Statement::Continue(block) => Flow::Continue(*block),
                Statement::Break(block) => Flow::Break(*block),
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
    lifted: &Lifted,
    steps: usize,
) -> Result<(Trace, Halt), String> {
    let (function, body) = &lifted.functions[0];
    let mut runner = Runner {
        lifted,
        frame: Frame::new(function, Vec::new()),
        calls: 0,
        machine: Machine::new(code, input),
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
    lifted: &Lifted,
    max_steps: usize,
) -> Result<usize, String> {
    let (expected, mut end, is_full) = run_bytecode(code, input, max_steps);
    // Only copies know how many items all callers have on the stack.
    if is_full && lifted.functions.len() > 1 {
        end = Halt::StepLimit;
    }
    let (mut found, mut found_end) = run_lifted(code, input, lifted, 4 * max_steps)?;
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
    /// Conditions with `&&` or `||`.
    joined: usize,
    /// Internal functions, counted for each external one that calls them.
    helpers: usize,
    calls: usize,
    blocks: usize,
    params: usize,
    /// Effects and ends that read from memory by opcode, those that say what, and those that only say how it
    /// starts, with 4 bytes or more.
    reads: BTreeMap<u8, (usize, usize, usize)>,
    /// How many of those that are known end with a copy.
    copied: usize,
    /// The same with what fills the last word.
    padded: usize,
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
        self.joined += other.joined;
        self.helpers += other.helpers;
        self.calls += other.calls;
        self.blocks += other.blocks;
        self.params += other.params;
        self.copied += other.copied;
        self.padded += other.padded;
        for (op, new) in other.reads {
            self.count_reads(op, new);
        }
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
    fn compare(&mut self, code: &[u8], input: &Input, lifted: &Lifted, max_steps: usize) {
        self.runs += 1;
        match difference(code, input, lifted, max_steps) {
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
                    condition,
                    then,
                    otherwise,
                } => {
                    let is_joined = matches!(condition, Condition::All(_) | Condition::Any(_));
                    self.joined += usize::from(is_joined);
                    self.alternatives += usize::from(!then.is_empty() && !otherwise.is_empty());
                    self.count(then);
                    self.count(otherwise);
                }
                _ => {}
            }
        }
    }

    fn lift(&mut self, code: &[u8], selector: [u8; 4], mode: Mode) -> Option<Lifted> {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        self.functions += 1;
        let name = hex::encode(selector);
        let start = Instant::now();
        let program = match mode {
            Mode::Copies => lift(code, &insns, &cfg, selector).map(|function| Program {
                functions: vec![function],
            }),
            Mode::Calls => lift_with_calls(code, &insns, &cfg, selector),
        };
        let bodies = program.map(|program| {
            let functions = program.functions.into_iter();
            let functions = functions.map(|function| {
                let body = structure(&function)?;
                Ok((function, body))
            });
            functions.collect::<Result<Vec<_>, StructureError>>()
        });
        self.slowest = self.slowest.max(start.elapsed());
        self.time += start.elapsed();
        let (count, reason) = match bodies {
            Ok(Ok(functions)) => {
                self.helpers += functions.len() - 1;
                for (function, body) in &functions {
                    self.count_function(function);
                    self.count(body);
                }
                return Some(Lifted { functions });
            }
            Ok(Err(reason)) => {
                let count = match reason {
                    StructureError::SeveralEntries(_) => &mut self.several_entries,
                    StructureError::TooDeep => &mut self.too_deep,
                };
                (count, reason.to_string())
            }
            Err(reason) => {
                let count = match reason {
                    LiftError::UnknownJump(_) => &mut self.unknown_jumps,
                    LiftError::Recursion(_) => &mut self.recursive,
                    LiftError::TooLarge | LiftError::ContractTooLarge => &mut self.too_large,
                    LiftError::NoFunction(_) => panic!("{name}: {reason}"),
                };
                (count, reason.to_string())
            }
        };
        *count += 1;
        self.failures.push(format!("{name}: {reason}"));
        None
    }

    fn count_reads(&mut self, op: u8, (all, known, starts): (usize, usize, usize)) {
        let count = self.reads.entry(op).or_default();
        count.0 += all;
        count.1 += known;
        count.2 += starts;
    }

    fn count_function(&mut self, function: &Function) {
        for block in &function.blocks {
            let effects = block.effects.iter().map(|e| (e.op, &e.data));
            let end = match &block.exit {
                Exit::Halt { op, data, .. } => Some((*op, data)),
                _ => None,
            };
            for (op, data) in effects
                .chain(end)
                .filter(|(op, _)| read_range(*op).is_some())
            {
                let Some(Data { pieces, rest }) = data else {
                    panic!("{op:#x} reads memory");
                };
                let is_known = *rest != Rest::Unknown;
                let len: usize = pieces.iter().map(|piece| usize::from(piece.len)).sum();
                let starts = usize::from(!is_known && len >= 4);
                self.count_reads(op, (1, usize::from(is_known), starts));
                self.copied += usize::from(matches!(rest, Rest::Copied(_)));
                self.padded += usize::from(matches!(rest, Rest::Padded(_)));
            }
        }
        self.blocks += function.blocks.len();
        let edges = function.blocks.iter().flat_map(|b| b.exit.edges());
        let params: BTreeMap<_, _> = edges.flat_map(|e| e.assign.iter().copied()).collect();
        self.params += params.len();
        let calls = function.blocks.iter();
        let calls = calls.filter(|b| matches!(b.exit, Exit::Call { .. }));
        self.calls += calls.count();
    }
}

/// What becomes of internal functions.
#[derive(Debug, Clone, Copy)]
enum Mode {
    Copies,
    Calls,
}

const MODES: [Mode; 2] = [Mode::Copies, Mode::Calls];

/// Every function that the dispatcher analysis finds. If it finds none, all literals of four bytes that
/// are compared with `EQ`, for unoptimized code from Yul. `LIFT_FOUND_ONLY=1` leaves those out.
fn selectors(code: &[u8], claims: &Claims) -> Vec<[u8; 4]> {
    let selectors = claims.functions.iter().filter_map(|(function, ..)| {
        let mut out = [0; 4];
        hex::decode_to_slice(function.selector.strip_prefix("0x")?, &mut out).ok()?;
        Some(out)
    });
    let selectors: Vec<_> = selectors.collect();
    if !selectors.is_empty() || std::env::var_os("LIFT_FOUND_ONLY").is_some() {
        return selectors;
    }
    let insns = disassemble(code);
    let compared = insns
        .windows(3)
        .filter(|w| w[1..].iter().any(|insn| insn.opcode.byte == 0x14));
    let literals = compared.filter_map(|w| w[0].imm_as_selector4());
    let literals: BTreeSet<[u8; 4]> = literals.collect();
    literals.into_iter().collect()
}

/// Each of them on `runs` inputs.
fn check(code: &[u8], runs: usize, mode: Mode) -> Tally {
    let claims = Claims::new(code);
    let pool = &claims.pool();
    let mut tally = Tally::default();
    let mut rng = Rng(code.len() as u64);
    for selector in selectors(code, &claims) {
        let Some(lifted) = tally.lift(code, selector, mode) else {
            continue;
        };
        for n in 0..runs {
            let mut input = Input::random(&mut rng, &[selector], pool);
            for _ in 0..n % 3 {
                input.mutate(&mut rng);
            }
            tally.compare(code, &input, &lifted, CONTRACT_STEPS);
        }
    }
    tally
}

#[test]
fn lifted_functions_do_what_the_bytecode_does() {
    let contracts = compiled();
    let total = MODES.map(|mode| {
        let results = in_parallel(&contracts, |(label, code)| (label, check(code, 12, mode)));
        for (label, tally) in &results {
            // Copies of a function that calls itself would not end.
            let is_expected = matches!(mode, Mode::Copies) && label.starts_with("CallsProbe");
            let mut failures = tally.failures.iter();
            let is_expected = |f: &&String| is_expected && f.contains("recursive call");
            assert_eq!(failures.find(|f| !is_expected(f)), None, "{mode:?} {label}");
            assert_eq!(tally.differences, [""; 0], "{mode:?} {label}");
        }
        let total = Tally::sum(results.into_iter().map(|(_, tally)| tally));
        assert!(total.functions > 800 && total.effects > 80_000, "{total:?}");
        assert!(total.loops > 300 && total.alternatives > 300, "{total:?}");
        total
    });
    let [copies, calls] = total;
    assert!(copies.recursive > 20 && calls.recursive == 0, "{copies:?}");
    assert!(calls.helpers > 4_000, "{calls:?}");
}

/// A function with the code of others in it still does the right thing, so running it shows nothing. But the selector
/// tells where the dispatcher goes, so only what the function itself reaches may be there.
#[test]
fn lifted_functions_contain_no_others() {
    let mut contracts = compiled();
    let rows = include_str!("../fixtures/immutable_branches/matrix.txt").lines();
    contracts.extend(parse(rows.filter(|row| !row.starts_with('#'))));
    let counts = in_parallel(&contracts, |(label, code)| {
        let claims = Claims::new(code);
        let mut contract = Contract::new(code, &claims.insns, &claims.cfg);
        let entries = claims
            .functions
            .iter()
            .map(|(function, ..)| function.entry_pc);
        let entries: BTreeSet<usize> = entries.collect();
        for (function, (own, _), _) in &claims.functions {
            let mut selector = [0; 4];
            hex::decode_to_slice(&function.selector[2..], &mut selector).expect("a selector");
            let program = contract.lift_with_calls(selector);
            let program = program.unwrap_or_else(|e| panic!("{label} {}: {e}", function.selector));
            let blocks = program.functions.iter().flat_map(|f| &f.blocks);
            let mut others = blocks.filter(|b| entries.contains(&b.pc) && !own.contains(&b.pc));
            let other = others.next().map(|block| block.pc);
            assert_eq!(other, None, "{label} {}", function.selector);
        }
        claims.functions.len()
    });
    assert!(counts.iter().sum::<usize>() > 900, "{counts:?}");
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
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..8 {
                let input = Input::random(&mut rng, &[], &pool);
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    assert!(total.runs > 8_000 && total.effects > 5_000, "{total:?}");
}

/// Code that uses the word at 0x40 as solc does, or almost: it can be missing on one path, overwritten in
/// part, replaced with an argument, restored, moved by an amount that overflows, rounded down too far, loaded
/// from an address that depends on a branch, or written through itself. All of it can run twice.
fn pointer_program(rng: &mut Rng) -> Vec<u8> {
    const LOAD: [u8; 3] = [0x60, 0x40, 0x51];
    const SET: [u8; 3] = [0x60, 0x40, 0x52];
    let argument = |rng: &mut Rng| vec![0x60, 4 + 32 * rng.below(3) as u8, 0x35];
    let mut code = Vec::new();
    if rng.below(8) > 0 {
        code.extend([
            0x60,
            rng.pick(&[0x80, 0x80, 0x80, 0xa0, 0x60]),
            0x60,
            0x40,
            0x52,
        ]);
    }
    // How often the rest runs, and one pointer. Both stay on the stack.
    code.extend([0x60, 1 + rng.below(2) as u8]);
    code.extend(LOAD);
    let start = code.len();
    code.push(0x5b);
    for _ in 0..4 + rng.below(12) {
        let part: Vec<u8> = match rng.below(20) {
            // Write behind the pointer that is on the stack, or behind the current one.
            0 | 1 => [
                argument(rng),
                vec![0x81, 0x60, 32 * rng.below(3) as u8, 0x01, 0x52],
            ]
            .concat(),
            2 => [argument(rng), LOAD.to_vec(), vec![0x52]].concat(),
            // Move it by a constant, by up to 255 bytes, or by any amount.
            3 | 4 => [&LOAD[..], &[0x60, 0x40, 0x01], &SET].concat(),
            5 => [
                argument(rng),
                vec![0x60, 0xff, 0x16],
                LOAD.to_vec(),
                vec![0x01],
                SET.to_vec(),
            ]
            .concat(),
            6 => [argument(rng), LOAD.to_vec(), vec![0x01], SET.to_vec()].concat(),
            // Overwrite it, in part or all of it, maybe only for a while.
            7 => match rng.below(6) {
                0 => [argument(rng), SET.to_vec()].concat(),
                1 => [argument(rng), vec![0x60, 0x24, 0x52]].concat(),
                2 => vec![0x60, 0x40, 0x5f, 0x60, 0x20, 0x37],
                _ => [LOAD.to_vec(), argument(rng), SET.to_vec(), SET.to_vec()].concat(),
            },
            // Go on with the current pointer.
            8 => [&[0x50][..], &LOAD].concat(),
            // Hash two words behind the pointer, maybe after something else was written.
            9 | 12..=15 => {
                let first = [argument(rng), vec![0x81, 0x52]].concat();
                let second = [argument(rng), vec![0x81, 0x60, 0x20, 0x01, 0x52]].concat();
                let between = match rng.below(5) {
                    0 => [argument(rng), vec![0x5f, 0x52]].concat(),
                    1 => [&[0x80, 0x60, 0x40, 0x01][..], &SET].concat(),
                    2 => [argument(rng), LOAD.to_vec(), vec![0x52]].concat(),
                    _ => Vec::new(),
                };
                let hash = vec![0x60, 0x40, 0x81, 0x20, 0x5f, 0x55];
                [first, second, between, hash].concat()
            }
            10 => [
                argument(rng),
                vec![0x5f, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x5f, 0x55],
            ]
            .concat(),
            11 => vec![0x60, 0x40, 0x81, 0xa0],
            // Round it down, by too much with 0xff.
            16 => {
                let mask = rng.pick(&[0x1f, 0x7f, 0xff]);
                [&LOAD[..], &[0x60, mask, 0x19, 0x16], &SET].concat()
            }
            // pointer = pointer + n - (n & mask), or without a part of another number, or of a constant.
            17 | 18 => {
                let n = [argument(rng), vec![0x60, 0xff, 0x16]].concat();
                let part = match rng.below(6) {
                    0 => argument(rng),
                    1 => vec![0x60, 0x20],
                    _ => n.clone(),
                };
                let mask = rng.pick(&[0x1f, 0x1f, 0x1f, 0xe0, 0xff]);
                [
                    &part[..],
                    &[0x60, mask, 0x16],
                    &n,
                    &LOAD,
                    &[0x01, 0x03],
                    &SET,
                ]
                .concat()
            }
            // Go on with a word from 0x40 or, if an argument is zero, from another place.
            19.. => {
                let other = rng.pick(&[0x00, 0x60, 0x80]);
                let branch = [argument(rng), vec![0x60, 6, 0x58, 0x01, 0x57]].concat();
                [
                    &[0x50, 0x60, 0x40][..],
                    &branch,
                    &[0x50, 0x60, other, 0x5b, 0x51],
                ]
                .concat()
            }
        };
        if rng.below(3) == 0 {
            // Only if an argument is not zero.
            code.extend(argument(rng));
            let end = code.len() + 5 + part.len();
            code.extend([0x15, 0x61, (end >> 8) as u8, end as u8, 0x57]);
            code.extend(part);
            code.push(0x5b);
        } else {
            code.extend(part);
        }
    }
    // while (--count)
    code.extend([0x90, 0x60, 0x01, 0x90, 0x03, 0x90, 0x81, 0x61]);
    code.extend([(start >> 8) as u8, start as u8, 0x57]);
    code.extend(LOAD);
    code.extend([
        0x90, 0x03, 0x60, 0x40, 0x81, 0x20, 0x5f, 0x55, 0x60, 0x60, LOAD[0], LOAD[1], LOAD[2], 0xfd,
    ]);
    code
}

/// What is said about memory has to hold whatever the code does to the pointer.
#[test]
fn free_pointers_are_only_trusted_as_far_as_the_code_allows() {
    let seeds: Vec<u64> = (0..scaled(3_000)).collect();
    let mut pool = interesting_words();
    pool.extend((1..6u64).map(|n| U256::from(32 * n)));
    // Enough to move a pointer from behind the scratch space into it.
    pool.extend((1..12u64).map(|n| U256::ZERO.sub(U256::from(32 * n))));
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = pointer_program(&mut rng);
        let mut tally = Tally::default();
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..16 {
                let mut input = Input::random(&mut rng, &[[0; 4]], &pool);
                input.calldata.resize(100, 0);
                for at in [4, 36, 68] {
                    input.calldata[at..at + 32].copy_from_slice(&rng.pick(&pool).to_be());
                }
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    let (all, known, _) = total.reads[&0x20];
    assert!(total.runs > 90_000 && known * 3 > all, "{total:?}");
}

/// Code that allocates memory as solc does before 0.8, or almost: the length is never checked, and a copy of as many
/// bytes, a loop, or a branch may show that it is small. That can come before or after the pointer is stored, on one
/// path only, for another length, or after the pointer was used again. All of it can run twice.
///
/// Some lengths come from a function, as in 0.8, and some copies are made by one. Both may do something else, too.
fn length_program(rng: &mut Rng) -> Vec<u8> {
    const LOAD: [u8; 3] = [0x60, 0x40, 0x51];
    const SET: [u8; 3] = [0x60, 0x40, 0x52];
    let argument = |rng: &mut Rng| vec![0x60, 4 + 32 * rng.below(3) as u8, 0x35];
    // A target after `len` more bytes and the `JUMPI`.
    let skip = |len: usize| vec![0x60, len as u8 + 3, 0x58, 0x01, 0x57];
    let only_if = |condition: &[u8], part: &[u8]| {
        [condition, &[0x15], &skip(part.len()), part, &[0x5b]].concat()
    };
    let call = |function: u8, args: &[u8]| {
        // From `PC` to the last byte.
        let start = [0x60, args.len() as u8 + 5, 0x58, 0x01];
        [&start[..], args, &[0x60, function, 0x56, 0x5b]].concat()
    };
    let mut code = vec![0x60, 0, 0x56];
    let slot = rng.below(2) as u8;
    // [return address, word]: what it returns is at most half of the word, or almost.
    let decode = code.len() as u8;
    code.extend([0x5b, 0x80, 0x60, 0x01, 0x1c]);
    code.extend(match rng.below(18) {
        // It is all of the word if that is odd.
        0 => only_if(&[0x81, 0x60, 0x01, 0x16], &[0x50, 0x80]),
        // It depends on storage, or changes it.
        1 => vec![0x60, slot, 0x54, 0x01],
        2 => vec![0x60, 0x01, 0x54, 0x60, slot, 0x55],
        3 => vec![0x60, 0x20, 0x51, 0x01],
        4..=6 => only_if(&[0x81, 0x60, 0x01, 0x16, 0x15], &[0x60, 0x7f, 0x16]),
        _ => Vec::new(),
    });
    code.extend([0x90, 0x50, 0x90, 0x56]);
    // [return address, length, to]
    let copy = code.len() as u8;
    code.push(0x5b);
    code.extend(match rng.below(18) {
        // It leaves early, copies half of it, or something else.
        0 => only_if(&[0x81, 0x60, 0x02, 0x16], &[0x50, 0x50, 0x56]),
        1 => vec![0x90, 0x60, 0x01, 0x1c, 0x90],
        2 => only_if(&argument(rng), &[0x90, 0x50, 0x60, 0x01, 0x90]),
        // It calls itself with another address, and may copy nothing after that.
        3 => {
            let mut more = call(copy, &[0x82, 0x82, 0x60, 0x20, 0x01]);
            if rng.below(2) == 0 {
                more.extend([0x50, 0x50, 0x56]);
            }
            only_if(&[0x80, 0x60, 0x20, 0x16, 0x15], &more)
        }
        _ => Vec::new(),
    });
    code.extend([0x5f, 0x90, 0x37, 0x56]);
    code[1] = code.len() as u8;
    code.extend([0x5b, 0x60, 0x80, 0x60, 0x40, 0x52]);
    // How often the rest runs, and one pointer. Both stay on the stack.
    code.extend([0x60, 1 + rng.below(2) as u8]);
    code.extend(LOAD);
    let start = code.len();
    code.push(0x5b);
    let mut lengths = [argument(rng), argument(rng), vec![0x60, slot, 0x54]];
    // Half of a word cannot make a sum exceed 256 bits.
    for length in &mut lengths {
        if rng.below(2) == 0 {
            length.extend([0x60, 0x01, 0x1c]);
        }
        if rng.below(3) == 0 {
            *length = call(decode, length);
        }
    }
    for _ in 0..1 + rng.below(3) {
        let own = rng.pick(&[0, 0, 1, 2, 2]);
        let length = &lengths[own];
        let other = if rng.below(12) == 0 {
            lengths[rng.below(3)].clone()
        } else {
            length.clone()
        };
        let hash = [
            [argument(rng), LOAD.to_vec(), vec![0x52]].concat(),
            [argument(rng), vec![0x5f, 0x52]].concat(),
            [&[0x60, 0x20][..], &LOAD, &[0x20, 0x5f, 0x55]].concat(),
        ]
        .concat();
        // The new pointer is `old + 32 + round(length)`, or not rounded.
        let round: &[u8] = &[0x60, 0x1f, 0x01, 0x60, 0x1f, 0x19, 0x16];
        let round = if rng.below(3) > 0 { round } else { &[] };
        let allocate = [&length[..], round, &[0x81, 0x01, 0x60, 0x20, 0x01], &SET].concat();
        // solc stores the length right after that.
        let store = [&length[..], &[0x81, 0x52]].concat();
        // What can show that it is small. The old pointer is on top of the stack.
        let copy = if rng.below(2) == 0 {
            [&other[..], &[0x5f, 0x82, 0x60, 0x20, 0x01, 0x37]].concat()
        } else {
            // Behind the old pointer, or a constant. The return address and the length lie on top of it.
            let to = rng.pick(&[&[0x82, 0x60, 0x20, 0x01][..], &[0x60, 0x80]]);
            call(copy, &[&other[..], to].concat())
        };
        let shows = match rng.below(16) {
            0..=5 => copy,
            // end = p + 32 + length; to = p + 32; do { mstore(to, 1); to += 32 } while (end > to)
            6..=10 => {
                let first = [
                    &other[..],
                    &[0x81, 0x60, 0x20, 0x01, 0x01, 0x81, 0x60, 0x20, 0x01],
                ];
                let body = [0x5b, 0x60, 0x01, 0x81, 0x52, 0x60, 0x20, 0x01];
                // 13 bytes back from `PC` to the `JUMPDEST`.
                let test = [0x81, 0x81, 0x10, 0x60, 0x0d, 0x58, 0x03, 0x57, 0x50, 0x50];
                let all = [&first.concat()[..], &body, &test].concat();
                // solc does not enter the loop for an empty string.
                if rng.below(2) == 0 {
                    only_if(&other, &all)
                } else {
                    all
                }
            }
            // Leave the function, or only this part, if it is large.
            11 | 12 => {
                let limit = rng.pick(&[
                    &[0x60, 0xff][..],
                    &[0x5f, 0x19],
                    &[0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                ]);
                let test = [limit, &other, &[rng.pick(&[0x10, 0x11, 0x11, 0x11])]].concat();
                [&test[..], &[0x15], &skip(1), &[0x00, 0x5b]].concat()
            }
            // Is it at least as large as before? `if (new < old || new > limit) stop`
            13 | 14 => {
                let sum = |depth: u8| {
                    let old = 0x80 + depth;
                    [&other[..], round, &[old, 0x01, 0x60, 0x20, 0x01]].concat()
                };
                let is_less = [&[0x80][..], &sum(2), &[0x10]].concat();
                let limit = [0x65, 1, 0, 0, 0, 0, 0];
                let is_more = [&limit[..], &sum(3), &[0x11, 0x17]].concat();
                [is_less, is_more, vec![0x15], skip(1), vec![0x00, 0x5b]].concat()
            }
            _ => Vec::new(),
        };
        let shows = match rng.below(12) {
            0 => only_if(&argument(rng), &shows),
            _ => shows,
        };
        // Storage may change before the length is read again.
        let between = match rng.below(24) {
            0 => hash.clone(),
            1 => [argument(rng), vec![0x60, slot, 0x55]].concat(),
            2 => [argument(rng), vec![0x5f, 0x52]].concat(),
            _ => Vec::new(),
        };
        // The word in which the text ends: `mstore(old + 32 + length - (length & 31), x)`, or almost.
        let end = if rng.below(5) == 0 {
            let odd = rng.below(20);
            let mask = if odd == 1 { 0xe0 } else { 0x1f };
            // A part of another number, more than a part, or less than nothing.
            let part: &[u8] = &match odd {
                0 => argument(rng),
                2 => vec![0x80, 0x80, 0x01],
                3 => vec![0x80, 0x60, 0x60, 0x01],
                _ => vec![0x80],
            };
            [
                &argument(rng)[..],
                length,
                part,
                &[0x60, mask, 0x16, 0x90],
                &[0x83, 0x01, 0x60, 0x20, 0x01, 0x03, 0x52],
            ]
            .concat()
        } else {
            Vec::new()
        };
        let parts = match rng.below(4) {
            0 => [store, shows, end, between, allocate].concat(),
            1 if rng.below(3) == 0 => [allocate, end, store, between, shows].concat(),
            _ => [allocate, store, between, shows, end].concat(),
        };
        let part = [&[0x50][..], &LOAD, &parts, &hash].concat();
        if rng.below(3) == 0 && part.len() < 200 {
            code.extend(only_if(&argument(rng), &part));
        } else {
            code.extend(part);
        }
    }
    // while (--count)
    code.extend([0x90, 0x60, 0x01, 0x90, 0x03, 0x90, 0x81, 0x61]);
    code.extend([(start >> 8) as u8, start as u8, 0x57, 0x00]);
    code
}

/// Lengths that are never checked are only small behind what shows it.
#[test]
fn lengths_are_only_small_where_the_code_shows_it() {
    let seeds: Vec<u64> = (0..scaled(3_000)).collect();
    let small = [0u64, 0, 1, 5, 31, 32, 33, 64, 100];
    let mut pool: Vec<U256> = small.map(U256::from).to_vec();
    // Enough to move a pointer from behind the scratch space into it, also if only half of it is used.
    let back = |n: u64| U256::ZERO.sub(U256::from(32 * n));
    pool.extend((3..9u64).map(back));
    pool.extend([U256::from(1).shl(255), U256::from(1).shl(128)]);
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = length_program(&mut rng);
        let mut tally = Tally::default();
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..16 {
                let mut input = Input::random(&mut rng, &[[0; 4]], &pool);
                input.calldata.resize(100, 0);
                for at in [4, 36, 68] {
                    input.calldata[at..at + 32].copy_from_slice(&rng.pick(&pool).to_be());
                }
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    let (all, known, _) = total.reads[&0x20];
    assert!(total.calls > 5_000, "{total:?}");
    assert!(total.runs > 90_000 && known * 4 > all, "{total:?}");
}

/// Code that copies calldata, return data, code, and memory with lengths that depend on the input, writes and
/// calls in between, and reads it again: all of it, too much, or too little. All of it can run twice.
fn copy_program(rng: &mut Rng) -> Vec<u8> {
    // `calldataload(4 + 32 * n) & mask`
    let small = |rng: &mut Rng, mask: u8| {
        let at = 4 + 32 * rng.below(3) as u8;
        vec![0x60, at, 0x35, 0x60, mask, 0x16]
    };
    let pointer = vec![0x60, 0x40, 0x51];
    let address = |rng: &mut Rng| match rng.below(8) {
        0 => vec![0x5f],
        1 => vec![0x60, 4],
        2 => vec![0x3d],
        3 => small(rng, 0xe0),
        4 | 5 => pointer.clone(),
        _ => [&pointer[..], &[0x60, 0x20, 0x01]].concat(),
    };
    // The same few lengths again and again, so that many reads fit a copy.
    let argument = small(rng, 0x3f);
    let length = |rng: &mut Rng| match rng.below(8) {
        0 | 1 => vec![0x3d],
        2 => vec![0x36],
        3 => vec![0x60, rng.pick(&[0x24, 0x24, 0x44, 0x20, 4])],
        4 => small(rng, 0x3f),
        _ => argument.clone(),
    };
    // Where calldata is copied from. Behind the last address, `ADD` starts at 0 again.
    let place = |rng: &mut Rng| match rng.below(8) {
        0 => vec![0x60, rng.pick(&[0, 4, 0x24])],
        1 => vec![0x36],
        2 => [small(rng, 0x3f), vec![0x19]].concat(),
        3 => vec![0x60, rng.pick(&[0, 3, 0x1f]), 0x19],
        _ => small(rng, 0x3f),
    };
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52];
    // How often the rest runs, and the size of the return data at the end of each turn. Both stay on the stack.
    code.extend([0x60, 1 + rng.below(2) as u8, 0x3d]);
    let start = code.len();
    code.push(0x5b);
    let (mut last_at, mut last_length) = (vec![0x5f], vec![0x5f]);
    for _ in 0..5 + rng.below(12) {
        let part: Vec<u8> = match rng.below(14) {
            0..=3 => {
                (last_at, last_length) = (address(rng), length(rng));
                let (from, copy) = match rng.below(6) {
                    // Return data can only be copied as far as it goes.
                    _ if last_length == [0x3d] => (vec![0x5f], 0x3e),
                    0 => (small(rng, 0x3f), 0x39),
                    1 => (address(rng), 0x5e),
                    _ => (place(rng), 0x37),
                };
                [&last_length[..], &from, &last_at, &[copy]].concat()
            }
            // Read the last copy, maybe with what stands before it.
            4..=8 => {
                // Only the pointer is behind something for certain.
                let before = match last_at[..] {
                    [0x60, 4] => rng.pick(&[0, 0, 1, 4]),
                    [0x60, 0x40, ..] => rng.pick(&[0, 0, 0, 4, 0x20, 0x21]),
                    _ => 0,
                };
                let more = match rng.below(6) {
                    0 => 1,
                    _ => before,
                };
                // Whole words, with the constant on either side of the mask, or not quite.
                let round = |n: u8| vec![0x60, n, 0x01, 0x60, 0x1f, 0x19, 0x16];
                let rounded = match rng.below(6) {
                    0 => [round(31), vec![0x60, more, 0x01]].concat(),
                    1 => round(31u8.wrapping_add(more)),
                    2 => round(rng.pick(&[30, 32, 63])),
                    _ => vec![0x60, more, 0x01],
                };
                let len = [&last_length[..], &rounded].concat();
                // `(at - before + len) - (at - before)` is what solc computes.
                let from = [&[0x60, before][..], &last_at, &[0x03]].concat();
                let len = match rng.below(2) {
                    0 => len,
                    _ => [&from[..], &len, &from, &[0x01, 0x03]].concat(),
                };
                [&len[..], &from, &[rng.pick(&[0xa0, 0xa0, 0x20])]].concat()
            }
            9 => [address(rng), address(rng), vec![0x52]].concat(),
            10 => {
                let end = [&[0x5a][..], &[rng.pick(&[0xf4, 0xfa]), 0x50]].concat();
                let written = [vec![0x60, 0x20 * rng.below(2) as u8], address(rng)].concat();
                [written, length(rng), address(rng), vec![0x60, 1], end].concat()
            }
            // Write behind the last copy, or into it: `mstore(at + len + n, x)`.
            11 | 12 => {
                let n = rng.pick(&[0, 0, 0, 1, 32, 0xff]);
                let end = match n {
                    0 => vec![],
                    0xff => vec![0x60, 1, 0x90, 0x03],
                    _ => vec![0x60, n, 0x01],
                };
                let value: &[u8] = rng.pick(&[&[0x5f][..], &[0x60, 4, 0x35]]);
                [value, &last_length, &last_at, &[0x01], &end, &[0x52]].concat()
            }
            // Move the pointer behind the copy, or use the size that an earlier turn left.
            _ => match rng.below(3) {
                0 => vec![0x80, 0x5f, 0xa0],
                _ => [&argument[..], &pointer, &[0x01, 0x60, 0x40, 0x52]].concat(),
            },
        };
        // `KECCAK256` leaves its result, and `PC` makes the target relative.
        let is_hash = part.last() == Some(&0x20);
        let part = [&part[..], if is_hash { &[0x5f, 0x55] } else { &[] }].concat();
        if rng.below(4) == 0 && part.len() < 200 {
            code.extend(small(rng, 1));
            code.extend([0x60, part.len() as u8 + 3, 0x58, 0x01, 0x57]);
            code.extend(part);
            code.push(0x5b);
        } else {
            code.extend(part);
        }
    }
    // The size of the return data replaces the old one; while (--count)
    code.extend([0x50, 0x3d, 0x90, 0x60, 0x01, 0x90, 0x03, 0x90, 0x81, 0x61]);
    code.extend([(start >> 8) as u8, start as u8, 0x57]);
    code.extend([&last_length[..], &last_at, &[0xfd]].concat());
    code
}

#[test]
fn copies_are_only_known_while_nothing_changes_them() {
    let seeds: Vec<u64> = (0..scaled(750)).collect();
    // The machine takes the size of return data from these as well, as words modulo 5.
    let pool = [0, 0, 1, 2, 3, 4, 7, 0x20, 0x21, 0x3f, 0x60].map(|n: u64| U256::from(n));
    let returned = AtomicUsize::new(0);
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = copy_program(&mut rng);
        let mut tally = Tally::default();
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..16 {
                let mut input = Input::random(&mut rng, &[[0; 4]], &pool);
                input.calldata.resize(100, 0);
                for at in [4, 36, 68] {
                    input.calldata[at..at + 32].copy_from_slice(&rng.pick(&pool).to_be());
                }
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
                let (trace, ..) = run_bytecode(&code, &input, GENERATED_STEPS);
                let mut copies = trace.iter().filter(|(op, _)| *op == 0x3e);
                let is_returned = copies.any(|(_, args)| !args[2].is_zero());
                returned.fetch_add(usize::from(is_returned), Ordering::Relaxed);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    // Without return data, a size that is out of date would not be noticed.
    let returned = returned.into_inner();
    assert!(returned > 3_000, "{returned}");
    assert!(
        total.runs > 18_000 && total.copied > 600 && total.padded > 200,
        "{total:?}"
    );
}

/// Code with labels, each of which is one of the functions or a place to return to.
#[derive(Default)]
struct Assembler {
    code: Vec<u8>,
    labels: Vec<usize>,
    uses: Vec<(usize, usize)>,
}

impl Assembler {
    fn label(&mut self) -> usize {
        self.labels.push(0);
        self.labels.len() - 1
    }

    fn push(&mut self, label: usize) {
        self.uses.push((self.code.len() + 1, label));
        self.code.extend([0x61, 0, 0]);
    }

    fn place(&mut self, label: usize) {
        self.labels[label] = self.code.len();
        self.code.push(0x5b);
    }

    /// Calls `function` with what `args` pushes, and leaves its result.
    fn call(&mut self, function: usize, args: &[&[u8]]) {
        let back = self.label();
        self.push(back);
        self.code.extend(args.concat());
        self.push(function);
        self.code.push(0x56);
        self.place(back);
    }

    /// Runs what `part` adds only if the item that `condition` pushes is not zero.
    fn only_if(&mut self, condition: &[u8], part: impl FnOnce(&mut Self)) {
        let end = self.label();
        self.code.extend([condition, &[0x15]].concat());
        self.push(end);
        self.code.push(0x57);
        part(self);
        self.place(end);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, label) in self.uses {
            let target = self.labels[label] as u16;
            self.code[at..at + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }
}

/// Functions that take an address and a value, write behind the address, to the value, or somewhere else, call
/// each other, and return where they stopped. The caller reads what lies between.
fn encoder_program(rng: &mut Rng) -> Vec<u8> {
    // [return address, address, value, result]: drop the two in the middle, and go back.
    const LEAVE: [u8; 5] = [0x92, 0x91, 0x50, 0x50, 0x56];
    let mut asm = Assembler::default();
    let functions: Vec<usize> = (0..3).map(|_| asm.label()).collect();
    let (scratch, words) = ([0, 0x20, 0x40, 0x60], [0, 0, 0x20, 0x40, 1]);
    asm.code.extend([0x60, 0x80, 0x60, 0x40, 0x52]);
    // How often this runs.
    asm.code.extend([0x60, 1 + rng.below(2) as u8]);
    let start = asm.label();
    asm.place(start);
    for _ in 0..2 + rng.below(4) {
        let argument = [0x60, 4 + 32 * rng.below(3) as u8, 0x35];
        let address = match rng.below(6) {
            0 => vec![0x60, 0xa0],
            1 => [&argument[..], &[0x60, 0xe0, 0x16]].concat(),
            _ => vec![0x60, 0x40, 0x51],
        };
        // Something that the function may write over.
        asm.code.extend([&argument[..], &address, &[0x52]].concat());
        let value = match rng.below(3) {
            0 => vec![0x60, rng.pick(&[0x80, 0xa0, 7])],
            _ => vec![0x60, 4 + 32 * rng.below(3) as u8, 0x35],
        };
        // The address stays below the result: `end - address` bytes from `address` on.
        let below = asm.label();
        asm.code.extend(&address);
        asm.push(below);
        asm.code.extend([0x81, 0x60, rng.pick(&words), 0x01]);
        asm.code.extend(value);
        asm.push(rng.pick(&functions));
        asm.code.push(0x56);
        asm.place(below);
        if rng.below(3) == 0 {
            asm.code.extend([&argument[..], &[0x5f, 0x52]].concat());
        }
        match rng.below(4) {
            // The next object starts behind this one.
            0 => asm.code.extend([0x80, 0x60, 0x40, 0x52]),
            1 => asm.code.extend([0x60, 0x20, 0x01]),
            _ => {}
        }
        // [address, end]: log0(address, end - address)
        asm.code.extend([0x81, 0x90, 0x03, 0x90, 0xa0]);
    }
    // while (--count)
    asm.code.extend([0x60, 0x01, 0x90, 0x03, 0x80]);
    asm.push(start);
    asm.code.extend([0x57, 0x60, 0x40, 0x5f, 0xfd]);
    for (n, &function) in functions.iter().enumerate() {
        // [return address, address, value]
        asm.place(function);
        for _ in 0..1 + rng.below(4) {
            let offset = rng.pick(&words);
            let kind = rng.below(9);
            let to = rng.pick(&scratch);
            let part = |asm: &mut Assembler| match kind {
                0..=2 => asm.code.extend([0x80, 0x82, 0x60, offset, 0x01, 0x52]),
                3 => asm.code.extend([0x81, 0x81, 0x60, 0xe0, 0x16, 0x52]),
                4 => asm.code.extend([0x80, 0x60, to, 0x52]),
                5 => asm.code.extend([0x80, 0x82, 0x60, offset, 0x01, 0x53]),
                // calldatacopy(address + offset, 0, value & 0x3f)
                6 => {
                    let copy = [0x80, 0x60, 0x3f, 0x16, 0x5f, 0x83, 0x60, offset, 0x01, 0x37];
                    asm.code.extend(copy);
                }
                _ if n == 0 => {}
                _ => {
                    // Below the arguments of the call is the address to return to.
                    let args = [&[0x82, 0x60, offset, 0x01][..], &[0x82]];
                    asm.call(functions[n - 1], &args);
                    // Write the result, or drop it.
                    let end = [&[0x82, 0x52][..], &[0x50]][usize::from(kind == 8)];
                    asm.code.extend(end);
                }
            };
            // Another way out, whose result can become known later than the one at the end.
            let early = rng.pick(&[0x20, 0x40]);
            match rng.below(6) {
                0 => asm.only_if(&[0x80, 0x60, 1, 0x16], part),
                1 => asm.only_if(&[0x80, 0x60, 1, 0x16], |asm| {
                    part(asm);
                    asm.code.extend([0x81, 0x60, early, 0x01]);
                    asm.code.extend(LEAVE);
                }),
                _ => part(&mut asm),
            }
        }
        // It returns the address and a constant, or once in a while something else.
        let by = rng.pick(&[0x20, 0x20, 0x40, 0x41]);
        asm.code.extend([0x81, 0x60, by, 0x01]);
        match rng.below(8) {
            0 => asm.only_if(&[0x81, 0x60, 1, 0x16], |asm| {
                asm.code.extend([0x60, 0x20, 0x01]);
            }),
            1 => asm.code.extend([0x81, 0x60, 0x3f, 0x16, 0x01]),
            _ => {}
        }
        asm.code.extend(LEAVE);
    }
    asm.finish()
}

#[test]
fn what_a_function_did_is_known_to_its_caller() {
    let seeds: Vec<u64> = (0..scaled(600)).collect();
    let pool = [0, 1, 2, 7, 0x20, 0x21, 0x40, 0x7f, 0x80, 0xa0, 0xc0].map(|n: u64| U256::from(n));
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = encoder_program(&mut rng);
        let mut tally = Tally::default();
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..16 {
                let mut input = Input::random(&mut rng, &[[0; 4]], &pool);
                input.calldata.resize(100, 0);
                for at in [4, 36, 68] {
                    input.calldata[at..at + 32].copy_from_slice(&rng.pick(&pool).to_be());
                }
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
            }
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    let (all, known, _) = total.reads[&0xa0];
    assert!(total.runs > 18_000 && total.calls > 2_000, "{total:?}");
    assert!(known > 300, "{known} of {all}");
}

/// How a loop differs from the ones that solc writes. None of them copies all that it seems to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Odd {
    /// Another number is added in each turn.
    Step,
    /// It ends at another number of bytes, or starts to count at one.
    Limit,
    /// It copies from a little further on.
    Offset,
    /// One more write in each turn.
    Write,
    /// A function that it calls in each turn writes something.
    Call,
    /// Each word is also written to the next place, where the next turn writes.
    Twice,
    /// The function writes something before the loop, perhaps over what it copies.
    WriteBefore,
    /// The function that calls it does.
    WriteInCaller,
    /// One turn writes nothing.
    Skip,
    /// One turn is the last one, whatever is left.
    Leave,
    /// Some calls return before anything is copied.
    Return,
    /// One turn adds another number.
    OtherStep,
    /// One turn copies something else.
    OtherSource,
    /// Only one byte of each word is written.
    Byte,
    /// Each turn looks up where to copy from.
    Source,
    /// Each turn looks up where to write.
    Target,
    /// The last word has another mask.
    Mask,
    /// The last word is completed with bytes from elsewhere, is another one, or is written elsewhere.
    Last,
}

const ODDS: [Odd; 18] = [
    Odd::Step,
    Odd::Limit,
    Odd::Offset,
    Odd::Write,
    Odd::Call,
    Odd::Twice,
    Odd::WriteBefore,
    Odd::WriteInCaller,
    Odd::Skip,
    Odd::Leave,
    Odd::Return,
    Odd::OtherStep,
    Odd::OtherSource,
    Odd::Byte,
    Odd::Source,
    Odd::Target,
    Odd::Mask,
    Odd::Last,
];

/// Loops that copy memory in the two ways of solc, in functions of their own, and one more that copies an object with
/// its length in front. Two of three have something `Odd`. What was copied is read from its start or from further on.
/// If `is_plain`, all have, but source and target do not overlap, and most of what is read is what was copied.
fn copy_loop_program(rng: &mut Rng, is_plain: bool) -> Vec<u8> {
    let mut asm = Assembler::default();
    let [copy, encode, poke] = [asm.label(), asm.label(), asm.label()];
    let is_counted = rng.below(2) == 0;
    let odds = ODDS.into_iter().filter(|odd| match odd {
        Odd::Twice | Odd::Byte | Odd::Source | Odd::Target => is_counted,
        Odd::Mask | Odd::Last => !is_counted,
        _ => true,
    });
    let odds: Vec<Odd> = odds.collect();
    let odd = (is_plain || rng.below(3) > 0).then(|| rng.pick(&odds));
    let unless = |rng: &mut Rng, is: Odd, usual: u8, others: &[u8]| {
        if odd == Some(is) {
            rng.pick(others)
        } else {
            usual
        }
    };
    let rarely = |rng: &mut Rng, n: usize, usual: u8, others: &[u8]| match rng.below(n) {
        0 => rng.pick(others),
        _ => usual,
    };
    let argument = |rng: &mut Rng| vec![0x60, 4 + 32 * rng.below(3) as u8, 0x35];
    // A pointer, and an object at 0x80.
    asm.code.extend([0x61, 0x02, 0x00, 0x60, 0x40, 0x52]);
    if is_plain {
        // What is not copied is not zero.
        for at in [0, 0x20, 0x40, 0x60] {
            asm.code
                .extend([&[0x7f; 33][..], &[0x61, 0x02, at, 0x52]].concat());
        }
    }
    asm.code.extend([0x60, 1 + rng.below(2) as u8]);
    let start = asm.label();
    asm.place(start);
    for at in [0x80, 0xa0, 0xc0, 0xe0] {
        let word = match rng.below(4) {
            _ if at == 0x80 => vec![0x60, rng.pick(&[0, 4, 0x20, 0x24, 0x40, 0x44, 0x60])],
            0 => vec![0x7f; 33],
            _ => argument(rng),
        };
        asm.code.extend([&word[..], &[0x60, at, 0x52]].concat());
    }
    for _ in 0..1 + rng.below(3) {
        let to = match rng.below(if is_plain { 1 } else { 6 }) {
            _ if is_plain => vec![0x60, 0x40, 0x51],
            0 => vec![0x60, rng.pick(&[0x20, 0x60, 0xa0, 0xa4, 0xc0])],
            1 => vec![0x61, 0x01, rng.pick(&[0, 4, 0x20])],
            _ => vec![0x60, 0x40, 0x51],
        };
        let size = match rng.below(4) {
            0 => [&argument(rng)[..], &[0x60, 0x7f, 0x16]].concat(),
            1 => vec![0x60, 0x80, 0x51],
            _ if is_plain => vec![0x60, rng.pick(&[0x20, 0x24, 0x40, 0x44])],
            _ => vec![0x60, rng.pick(&[0, 4, 0x20, 0x24, 0x40, 0x44, 0x60])],
        };
        let from = match rng.below(4) {
            0 if !is_plain => vec![0x60, rng.pick(&[0x80, 0x84, 0xa4, 0xc0])],
            _ => vec![0x60, 0xa0],
        };
        // What is read is where the copy starts, and how long it is.
        let read = if rng.below(2) == 0 {
            asm.call(encode, &[&[0x60, 0x80], &to]);
            // [end]: the size is `end - to`.
            [&to[..], &[0x90, 0x03]].concat()
        } else {
            let args: [&[u8]; 3] = if is_counted {
                [&from, &to, &size]
            } else {
                [&size, &from, &to]
            };
            asm.call(copy, &args);
            size
        };
        let more = if is_plain {
            0
        } else {
            rarely(rng, 3, 0, &[1, 0x1c, 0x20])
        };
        let is_later = matches!(odd, Some(Odd::Limit | Odd::Offset | Odd::Twice | Odd::Last));
        let skipped = if is_plain {
            // Where a wrong guess would show.
            if is_later { rng.pick(&[0, 0x20]) } else { 0 }
        } else {
            rarely(rng, 4, 0, &[4, 0x20, 0x24])
        };
        let op: &[u8] = if rng.below(2) == 0 {
            &[0x20, 0x50]
        } else {
            &[0xa0]
        };
        asm.code.extend(
            [
                &read[..],
                &[0x60, more, 0x01],
                &to,
                &[0x60, skipped, 0x01],
                op,
            ]
            .concat(),
        );
        if rng.below(4) == 0 {
            asm.code
                .extend([&argument(rng)[..], &[0x60, rng.pick(&[0xa0, 0xc0]), 0x52]].concat());
        }
    }
    asm.code.extend([0x60, 0x01, 0x90, 0x03, 0x80]);
    asm.push(start);
    asm.code.extend([0x57, 0x60, 0x40, 0x5f, 0xfd]);

    // [back, object, to] -> [end]
    asm.place(encode);
    let write = [
        &argument(rng)[..],
        &[0x60, rng.pick(&[0xa0, 0xc0, 0xe0]), 0x52],
    ]
    .concat();
    if odd == Some(Odd::WriteInCaller) {
        asm.code.extend(&write);
    }
    if is_counted {
        // Each argument is pushed on top of the others and of the address to return to.
        asm.call(copy, &[&[0x82, 0x60, 0x20, 0x01], &[0x83], &[0x85, 0x51]]);
    } else {
        asm.call(copy, &[&[0x83, 0x51], &[0x84, 0x60, 0x20, 0x01], &[0x84]]);
    }
    // to + mload(object), before or after the copy may differ if they overlap.
    asm.code.extend([0x90, 0x51, 0x01, 0x90, 0x56]);

    asm.place(copy);
    match odd {
        Some(Odd::WriteBefore) => asm.code.extend(&write),
        Some(Odd::Return) => {
            let is_early = argument(rng);
            asm.only_if(&is_early, |asm| {
                asm.code.extend([0x50, 0x50, 0x50, 0x56]);
            });
        }
        _ => {}
    }
    let step = unless(rng, Odd::Step, 0x20, &[0x40, 0x1f, 0x21]);
    let offset = unless(rng, Odd::Offset, 0, &[1, 0x20]);
    let other = match odd {
        // Also single bytes, and copies of nothing.
        Some(Odd::Write) => match rng.below(6) {
            0 => vec![0x60, 7, 0x60, rng.pick(&[0xa0, 0xc4]), 0x53],
            1 => vec![0x60, rng.pick(&[0, 0x20]), 0x5f, 0x60, 0xc0, 0x37],
            // To where it copies to.
            2 => vec![0x60, 7, 0x61, 0x02, rng.pick(&[0, 4, 0x20]), 0x53],
            3 => vec![0x60, 0x20, 0x5f, 0x61, 0x02, rng.pick(&[0, 4, 0x20]), 0x37],
            4 => vec![0x60, 7, 0x61, 0x02, rng.pick(&[0, 4, 0x20]), 0x52],
            _ => write.clone(),
        },
        // Reading is not odd.
        _ if rng.below(8) == 0 => vec![0x60, rng.pick(&[0xa0, 0xc0]), 0x51, 0x50],
        _ => Vec::new(),
    };
    let is_before = rng.below(2) == 0;
    // An address that is another one in each turn, on top of `i`.
    let looked_up = |base: u8| {
        [
            0x80, 0x60, 4, 0x01, 0x35, 0x60, 0x60, 0x16, 0x60, base, 0x01,
        ]
    };
    let [turn, end] = [asm.label(), asm.label()];
    // What tells the turns apart, on top of the stack in front of each turn.
    let is_chosen: Vec<u8> = match (rng.below(3), is_counted) {
        (0, _) => argument(rng),
        // i == 0x20, i == 0
        (1, true) => vec![0x80, 0x60, 0x20, 0x14],
        (_, true) => vec![0x80, 0x15],
        // size < 0x40, size > 0x40
        (1, false) => vec![0x60, 0x40, 0x83, 0x10],
        (_, false) => vec![0x60, 0x40, 0x83, 0x11],
    };
    // Copies one word.
    let word = |offset: u8| -> Vec<u8> {
        if !is_counted {
            return vec![0x81, 0x60, offset, 0x01, 0x51, 0x81, 0x52];
        }
        let from = match odd {
            Some(Odd::Source) => [&looked_up(0xa0)[..], &[0x81, 0x01]].concat(),
            _ => vec![0x80, 0x84, 0x01],
        };
        let to = match odd {
            // Below `i` is the word.
            Some(Odd::Target) => [
                &[0x81][..],
                &looked_up(0x80),
                &[0x01, 0x61, 0x01, 0x80, 0x01],
            ]
            .concat(),
            _ => vec![0x81, 0x84, 0x01],
        };
        let store = if odd == Some(Odd::Byte) { 0x53 } else { 0x52 };
        [&from[..], &[0x60, offset, 0x01, 0x51], &to, &[store]].concat()
    };
    // Goes to the next turn.
    let next = |asm: &mut Assembler, step: u8| {
        if is_counted {
            asm.code.extend([0x60, step, 0x01]);
        } else {
            asm.code
                .extend([0x60, 0x20, 0x01, 0x90, 0x60, step, 0x01, 0x90]);
            asm.code.extend([0x91, 0x60, 0x20, 0x90, 0x03, 0x91]);
        }
        asm.push(turn);
        asm.code.push(0x56);
    };
    if is_counted {
        // [back, from, to, size, i]
        asm.code
            .extend([0x60, unless(rng, Odd::Limit, 0, &[0x20, 1])]);
        asm.place(turn);
        asm.code.extend([0x81, 0x81, 0x10, 0x15]);
    } else {
        // [back, size, from, to]
        asm.place(turn);
        if rng.below(3) == 0 {
            // iszero(gt(size, 31))
            let limit = unless(rng, Odd::Limit, 0x1f, &[0x1e, 0x20, 0x40]);
            asm.code.extend([0x60, limit, 0x83, 0x11, 0x15]);
        } else {
            let limit = unless(rng, Odd::Limit, 0x20, &[0x1f, 0x21, 0x40]);
            asm.code.extend([0x60, limit, 0x83, 0x10]);
        }
    }
    asm.push(end);
    asm.code.push(0x57);
    let more = |asm: &mut Assembler| {
        match odd {
            Some(Odd::Call) => asm.call(poke, &[]),
            // mstore(to + i + 32, mload(from + i))
            Some(Odd::Twice) => {
                asm.code.extend([0x80, 0x84, 0x01, 0x51]);
                asm.code.extend([0x81, 0x84, 0x01, 0x60, 0x20, 0x01, 0x52]);
            }
            _ => asm.code.extend(&other),
        }
    };
    if is_before {
        more(&mut asm);
    }
    match odd {
        Some(Odd::Skip) if is_before => {
            asm.only_if(&is_chosen, |asm| next(asm, step));
            asm.code.extend(word(offset));
        }
        Some(Odd::Skip) => {
            let is_other = [&is_chosen[..], &[0x15]].concat();
            asm.only_if(&is_other, |asm| asm.code.extend(word(offset)));
        }
        Some(Odd::OtherSource) => {
            asm.only_if(&is_chosen, |asm| {
                asm.code.extend(word(0x20));
                next(asm, step);
            });
            asm.code.extend(word(offset));
        }
        _ => asm.code.extend(word(offset)),
    }
    if !is_before {
        more(&mut asm);
    }
    match odd {
        Some(Odd::Leave) => {
            asm.code.extend(&is_chosen);
            asm.push(end);
            asm.code.push(0x57);
        }
        Some(Odd::OtherStep) => asm.only_if(&is_chosen, |asm| next(asm, 0x40)),
        _ => {}
    }
    next(&mut asm, step);
    asm.place(end);
    if is_counted {
        if odd == Some(Odd::Target) {
            // [.., size, i]: log0(<where the last turn would write>, size)
            asm.code
                .extend([&[0x81, 0x81][..], &looked_up(0x80), &[0x90, 0x50]].concat());
            asm.code.extend([0x61, 0x01, 0x80, 0x01, 0xa0]);
        }
        asm.code.push(0x50);
        if rng.below(2) == 0 {
            asm.code.extend([0x5f, 0x81, 0x83, 0x01, 0x52]);
        }
    } else {
        // mask = <base> ** (<all> - size) - <one>
        let mask = [
            [1, 0, 0x20],
            [1, 2, 0x20],
            [2, 1, 0x20],
            [1, 1, 0x1f],
            [1, 1, 0x21],
        ];
        // The mask for the old word is a byte longer.
        let is_longer = odd == Some(Odd::Mask) && rng.below(3) == 0;
        let [base, one, all] = if odd == Some(Odd::Mask) && !is_longer {
            rng.pick(&mask)
        } else {
            [1, 1, 0x20]
        };
        let elsewhere = [[0x20, 0, 0], [0, 0x20, 0], [0, 0, 0x20], [0x20, 0, 0x20]];
        let [old, new, to] = if odd == Some(Odd::Last) {
            rng.pick(&elsewhere)
        } else {
            [0; 3]
        };
        asm.code.extend([
            0x60, one, 0x83, 0x60, all, 0x03, 0x61, base, 0x00, 0x0a, 0x03,
        ]);
        // mload(from + new) & ~mask | mload(to + old) & mask
        asm.code
            .extend([0x80, 0x19, 0x83, 0x60, new, 0x01, 0x51, 0x16, 0x90]);
        if is_longer {
            asm.code.extend([0x60, 0x08, 0x1b, 0x60, 0xff, 0x17]);
        }
        asm.code.extend([0x82, 0x60, old, 0x01, 0x51, 0x16, 0x17]);
        asm.code.extend([0x81, 0x60, to, 0x01, 0x52]);
    }
    asm.code.extend([0x50, 0x50, 0x50, 0x56]);

    asm.place(poke);
    asm.code
        .extend([0x60, 7, 0x61, 0x02, rng.pick(&[0, 4, 0x20]), 0x52, 0x56]);
    asm.finish()
}

#[test]
fn what_a_loop_copied_is_what_was_there() {
    let seeds: Vec<u64> = (0..scaled(3_000)).collect();
    let pool =
        [0, 1, 4, 0x1f, 0x20, 0x21, 0x3f, 0x40, 0x44, 0x60, 0x80].map(|n: u64| U256::from(n));
    let copied = AtomicUsize::new(0);
    let results = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = copy_loop_program(&mut rng, seed % 2 == 0);
        let mut tally = Tally::default();
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, [0; 4], mode) else {
                continue;
            };
            for _ in 0..8 {
                let mut input = Input::random(&mut rng, &[[0; 4]], &interesting_words());
                input.calldata.resize(100, 0);
                for at in [4, 36, 68] {
                    if rng.below(2) == 0 {
                        input.calldata[at..at + 32].copy_from_slice(&rng.pick(&pool).to_be());
                    }
                }
                tally.compare(&code, &input, &lifted, GENERATED_STEPS);
            }
            copied.fetch_add(1, Ordering::Relaxed);
        }
        tally
    });
    let total = Tally::sum(results);
    assert_eq!(total.differences, [""; 0]);
    let (_, known, starts) = total.reads[&0x20];
    assert!(copied.into_inner() > 5_800, "{total:?}");
    assert!(
        total.runs > 46_000 && known > 600 && starts > 200,
        "{total:?}"
    );
}

/// `code` with other words in every `PUSH32` that can run and in its last `behind` words, as if another constructor had
/// written them. What begins with ones stays, and so does what may be the address of a function: solc keeps two of them
/// in one word, each in 32 bits. Four bytes are a selector and stay one.
fn redeployed(code: &[u8], claims: &Claims, behind: usize, rng: &mut Rng) -> Vec<u8> {
    let mut code = code.to_vec();
    let mut last = U256::ZERO;
    let mut other = |rng: &mut Rng, word: U256| {
        last = match rng.below(6) {
            0 | 1 => U256::ZERO,
            2 => 1.into(),
            3 => last,
            4 => (rng.below(300) as u64).into(),
            _ => word,
        };
        last
    };
    let end = code.len();
    for word in code[end - 32 * behind..].chunks_mut(32) {
        word.copy_from_slice(&other(rng, U256::from_be(word)).to_be());
    }
    for block in &claims.from_start.0 {
        let block = &claims.cfg.blocks[block];
        for insn in &claims.insns[block.insn_start..block.insn_end] {
            let Ok(word) = <[u8; 32]>::try_from(&insn.immediate[..]) else {
                continue;
            };
            let is_target = |four: &[u8]| {
                let pc = four.iter().fold(0, |pc, &byte| pc << 8 | usize::from(byte));
                word[..24] == [0; 24] && claims.cfg.valid_jumpdests.contains(&pc)
            };
            if word[0] == 0xff || is_target(&word[24..28]) || is_target(&word[28..]) {
                continue;
            }
            let is_selector = word[..4] != [0; 4] && word[4..] == [0; 28];
            let new = match is_selector {
                true => U256::from(rng.next() >> 32).shl(224),
                false => other(rng, U256::from_be(&word)),
            };
            code[insn.pc + 1..insn.pc + 33].copy_from_slice(&new.to_be());
        }
    }
    code
}

/// What was lifted from one deployment is right for every other one: an `immutable` decides no branch, and nothing
/// is computed from it in advance.
#[test]
fn lifted_functions_are_right_whatever_the_constructor_wrote() {
    let matrices = [
        include_str!("../fixtures/immutable_branches/matrix.txt"),
        include_str!("../fixtures/wide_immutables/matrix.txt"),
    ];
    let rows = matrices.iter().flat_map(|matrix| matrix.lines());
    let contracts = parse(rows.filter(|row| !row.starts_with('#'))).into_iter();
    // Vyper keeps them behind the code.
    let words = |label: &str| if label.starts_with("vyper") { 4 } else { 0 };
    let contracts = contracts.map(|(label, code)| (words(&label), label, code));
    let others = compiled().into_iter();
    let others = others.map(|(label, code)| (0, label, code));
    let contracts: Vec<_> = contracts.chain(others).collect();
    let results = in_parallel(&contracts, |(behind, label, code)| {
        let claims = Claims::new(code);
        let pool = claims.pool();
        let mut tally = Tally::default();
        let mut rng = Rng(code.len() as u64);
        for (selector, mode) in selectors(code, &claims)
            .into_iter()
            .flat_map(|selector| MODES.map(|mode| (selector, mode)))
        {
            let Some(lifted) = tally.lift(code, selector, mode) else {
                continue;
            };
            for _ in 0..16 {
                let other = redeployed(code, &claims, *behind, &mut rng);
                let input = Input::random(&mut rng, &[selector], &pool);
                tally.compare(&other, &input, &lifted, CONTRACT_STEPS);
            }
        }
        (label, tally)
    });
    for (label, tally) in &results {
        assert_eq!(tally.differences, [""; 0], "{label}");
    }
    let total = Tally::sum(results.into_iter().map(|(_, tally)| tally));
    assert!(total.runs > 25_000 && total.effects > 200_000, "{total:?}");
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
        for mode in MODES {
            let Some(lifted) = tally.lift(&code, selector, mode) else {
                continue;
            };
            for _ in 0..20 {
                let input = Input::random(&mut rng, &[selector], &interesting_words());
                tally.compare(&code, &input, &lifted, CONTRACT_STEPS);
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
    let mut noticed: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (_, code) in compiled().iter().step_by(7) {
        let claims = Claims::new(code);
        for (entry, ..) in &claims.functions {
            let mut selector = [0; 4];
            let digits = entry.selector.trim_start_matches("0x");
            hex::decode_to_slice(digits, &mut selector).expect("selector");
            let mut rng = Rng(7);
            let pool = claims.pool();
            let inputs = (0..60).map(|_| Input::random(&mut rng, &[selector], &pool));
            let inputs: Vec<Input> = inputs.collect();
            for mode in MODES {
                let Some(lifted) = Tally::default().lift(code, selector, mode) else {
                    continue;
                };
                for (kind, lifted) in damaged(&lifted) {
                    let differs = |input| difference(code, input, &lifted, 5_000).is_err();
                    let count = noticed.entry(format!("{kind}, {mode:?}")).or_default();
                    count.0 += usize::from(inputs.iter().any(differs));
                    count.1 += 1;
                }
            }
        }
    }
    println!("{noticed:?}");
    assert_eq!(noticed.len(), 9 + 11);
    for (kind, (noticed, all)) in noticed {
        // It takes an input that reaches the damage, and for loops one with a second turn.
        assert!(noticed * 3 > all, "{kind}: {noticed} of {all}");
    }
}

/// `lifted` with one thing changed, for every kind of change that applies to one of its functions.
fn damaged(lifted: &Lifted) -> Vec<(&'static str, Lifted)> {
    let mut out = Vec::new();
    let mut change = |kind, edit: &dyn Fn(&mut Function, &mut Vec<Statement>) -> bool| {
        let mut lifted = lifted.clone();
        if lifted.functions.iter_mut().any(|(f, body)| edit(f, body)) {
            out.push((kind, lifted));
        }
    };
    // The first item that differs from the one before it, and that one.
    let swap = |items: &mut Vec<ValueId>| {
        let at = items.windows(2).position(|pair| pair[0] != pair[1]);
        at.is_some_and(|at| {
            items.swap(at, at + 1);
            true
        })
    };
    change("swapped arguments", &|function, _| {
        function
            .blocks
            .iter_mut()
            .any(|block| match &mut block.exit {
                Exit::Call { args, .. } => swap(args),
                _ => false,
            })
    });
    change("swapped results", &|function, _| {
        function
            .blocks
            .iter_mut()
            .any(|block| match &mut block.exit {
                Exit::Return(items) => swap(items),
                _ => false,
            })
    });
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
    change("wrong data", &|function, _| {
        let effects = function.blocks.iter_mut().flat_map(|b| &mut b.effects);
        let data = effects.filter_map(|e| e.data.as_mut().filter(|_| e.op == 0x20));
        let mut data = data.map(|data| &mut data.pieces);
        data.any(|data| {
            let is_found = data.len() > 1 && data[0].value != data[1].value;
            if is_found {
                data.swap(0, 1);
            }
            is_found
        })
    });
    change("missing copy", &|function, _| {
        let blocks = function.blocks.iter_mut();
        let mut data = blocks.filter_map(|block| match &mut block.exit {
            Exit::Halt { data, .. } => data.as_mut(),
            _ => None,
        });
        data.any(|data| {
            let is_copied = matches!(data.rest, Rest::Copied(_));
            if is_copied {
                data.rest = Rest::Nothing;
            }
            is_copied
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
    change("other operator", &|_, body| {
        first(body, &mut |statement| match statement {
            Statement::If { condition, .. } => match condition {
                Condition::All(pair) => {
                    *condition = Condition::Any(pair.clone());
                    true
                }
                Condition::Any(pair) => {
                    *condition = Condition::All(pair.clone());
                    true
                }
                _ => false,
            },
            _ => false,
        })
    });
    change("missing right side", &|_, body| {
        first(body, &mut |statement| match statement {
            Statement::If { condition, .. } => match condition {
                Condition::All(pair) | Condition::Any(pair) => {
                    *condition = pair.left.clone();
                    true
                }
                _ => false,
            },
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
                let again = Statement::Continue(next);
                while first(body, &mut |statement| {
                    let is_found = *statement == again;
                    if is_found {
                        *statement = Statement::Break(next);
                    }
                    is_found
                }) {}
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
    let mode = match std::env::var_os("LIFT_COPIES") {
        Some(_) => Mode::Copies,
        None => Mode::Calls,
    };
    let results = in_parallel(&contracts, |(label, code)| (label, check(code, 10, mode)));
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

/// solc says where its internal functions are and how many items they take and return.
#[test]
fn internal_functions_are_the_ones_that_the_compiler_made() {
    let rows = include_str!("../fixtures/internal_functions/matrix.txt").lines();
    let contracts = parse(rows.filter(|row| !row.starts_with('#')));
    let mut count = 0;
    for (label, code) in &contracts {
        let (label, truth) = label.rsplit_once(' ').expect("functions");
        let mut found = internal_functions(code);
        for function in truth.split(',') {
            let fields: Vec<&str> = function.split(':').collect();
            let [name, address, arguments, results] = fields[..] else {
                panic!("{function}");
            };
            let [address, mut arguments, mut results] =
                [address, arguments, results].map(|n| n.parse::<usize>().expect("a number"));
            // solc has no numbers for the getters of legacy code and says 0.
            let getters = [("@total_", 0), ("@balances_", 1), ("@grid_", 2)];
            if let Some((_, keys)) = getters.iter().find(|(getter, _)| name.starts_with(getter)) {
                (arguments, results) = (*keys, 1);
            }
            let here: Vec<_> = found.iter().filter(|f| f.0 == address).copied().collect();
            // Code from Yul jumps to these without an address to return to.
            let can_be_missed = ["external_fun_", "revert_error_", "panic_error_"]
                .iter()
                .any(|kind| name.starts_with(kind));
            // It gets the selector out of the calldata, and what does that is always copied.
            let can_be_missed = can_be_missed || name == "shift_right_unsigned";
            assert!(!here.is_empty() || can_be_missed, "{label} {function}");
            for f in here {
                let is_same = f.1 == arguments && f.2.is_none_or(|n| n == results);
                assert!(is_same, "{label} {function}: {f:?}");
                found.remove(&f);
                count += 1;
            }
        }
        assert!(found.is_empty(), "{label}: no functions of solc: {found:?}");
    }
    assert!(count > 500, "{count}");
}

/// Prints the internal functions of each contract: address, arguments, and results (`-` if it never returns).
#[test]
#[ignore = "needs ORACLE_CORPUS"]
fn internal_functions_corpus() {
    let path = std::env::var("ORACLE_CORPUS").expect("ORACLE_CORPUS");
    let text = std::fs::read_to_string(path).expect("corpus file");
    let contracts = parse(text.lines());
    let results = in_parallel(&contracts, |(label, code)| {
        let functions = internal_functions(code)
            .into_iter()
            .map(|(pc, args, results)| {
                let results = results.map_or("-".into(), |n| n.to_string());
                format!(" {pc}:{args}:{results}")
            });
        format!("{label}{}", functions.collect::<String>())
    });
    results.iter().for_each(|line| println!("{line}"));
}

/// Address, arguments, and results, if it returns.
fn internal_functions(code: &[u8]) -> BTreeSet<(usize, usize, Option<usize>)> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let programs = Claims::new(code).selectors().into_iter();
    let programs = programs.filter_map(|s| lift_with_calls(code, &insns, &cfg, s).ok());
    let functions = programs.flat_map(|p| p.functions.into_iter().skip(1));
    let functions = functions.map(|f| (f.blocks[0].pc, f.arguments, f.results));
    functions.collect()
}
