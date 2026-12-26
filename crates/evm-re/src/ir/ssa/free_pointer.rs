//! Whether the free memory pointer of Solidity does what `Memory` takes for granted: a word that is loaded
//! from 0x40 and not known is at least where the heap starts, so what is written behind it hits neither the
//! pointer nor the scratch space.
//!
//! This is an induction over the steps of a call. It holds at each load if the pointer was set before, and if
//! all that wrote to it since then stored a constant of at least that much, or a pointer plus something of at most
//! `MAX_BITS` bits. No call has the gas for enough additions to exceed 256 bits.
//!
//! solc before 0.8 adds lengths that it never checks. They are still small, because it copies as many bytes right
//! after that, see `limits`. If one is not, the call runs out of gas before it loads the pointer again.
//!
//! Loops that copy write at `pointer + 32 + i`. That this is behind the pointer is taken for granted as well,
//! and shown the same way: a counter that starts small and only grows by small numbers stays small.

use super::limits::{ACCESS_BITS, AtMost, Facts, Limits, Place, Shown, natures};
use super::{Effect, Exit, Function, Value, ValueId, number};
use std::collections::{BTreeMap, BTreeSet};

/// Where the pointer is.
pub(super) const POINTER: usize = 0x40;

/// Where the memory starts that the pointer can lead to. solc before 0.4.22 has no word of zeros in front of it.
/// What follows from this is shown, so a wrong guess only loses facts.
pub(super) fn heap_start(code: &[u8]) -> usize {
    let is_old = code.starts_with(&[0x60, 0x60, 0x60, POINTER as u8, 0x52]);
    if is_old { 0x60 } else { 0x80 }
}

/// 2^64 numbers with this many bits, added to a small one, still have less than 256.
const MAX_BITS: usize = 160;
/// What a counter starts with and what is added to it has at most this many bits.
const MAX_STEP_BITS: usize = 64;
/// So this many are enough for the counter, because no call has the gas for 2^64 steps.
const COUNTER_BITS: usize = 129;
/// Sums and products of counters that are looked at together.
const MAX_COUNTERS: usize = 4;
/// Operands of operands that are looked at for the size of a number.
const MAX_DEPTH: usize = 8;
/// Operands that are looked at to tell which one of a sum is the pointer.
const MAX_WORK_PER_SUM: usize = 64;
/// Values that are looked at in one program.
const MAX_WORK: usize = 20_000;
/// Edges, calls, and returns that are looked at for what they set a value to. Real programs need up to 1.2 million.
const MAX_SOURCES: usize = 1 << 21;
/// Values whose size is looked at in one program. Sums can share their operands.
const MAX_SIZES: usize = 200_000;

/// What has to be shown for one value of a function: that it is a pointer, or that it is small. Without a place,
/// it has to hold everywhere.
type Claim = (usize, ValueId, Option<Place>);

/// A value that edges, callers, or functions set, by function, and what counts there. Where it is asked for does not
/// matter to what sets it.
type Variable = (usize, ValueId, Option<Facts>);

fn variable((n, id, place): Claim) -> Variable {
    (n, id, place.map(|place| place.facts))
}

/// The claims that one claim depends on.
#[derive(Default)]
struct Queue {
    waiting: Vec<Claim>,
    seen: BTreeSet<Claim>,
    /// Those for which all that sets them is in `seen` or `waiting`. In a loop with many edges, each edge asks for
    /// every variable at another place.
    variables: BTreeSet<Variable>,
}

impl Queue {
    fn new(claim: Claim) -> Self {
        Self {
            waiting: vec![claim],
            ..Self::default()
        }
    }

    fn push(&mut self, claim: Claim) {
        self.waiting.push(claim);
    }

    /// The next one that was not there before.
    fn pop(&mut self) -> Option<Claim> {
        loop {
            let claim = self.waiting.pop()?;
            if self.seen.insert(claim) {
                return Some(claim);
            }
        }
    }
}

/// Values that were taken for pointers, and the loads that gave them: their blocks and program counters.
pub(super) type Pointers = BTreeMap<ValueId, BTreeSet<(usize, usize)>>;

/// Writes that were taken to be behind a pointer, or a constant if there is none, because what is added to it is
/// small: by block, each with its program counter, the pointer, and the number that is added.
pub(super) type Sums = BTreeMap<usize, Vec<(usize, Option<ValueId>, ValueId)>>;

/// A function and all that was taken for granted to lift it.
pub(super) struct Lifted {
    pub(super) function: Function,
    pub(super) pointers: Pointers,
    pub(super) sums: Sums,
    /// What it took to follow known branches.
    pub(super) work: usize,
}

/// The program counters of loads that cannot be shown to give a pointer and of writes that cannot be shown to be
/// behind one, even if only the others are trusted. If there are none, everything that was taken for granted holds.
/// Also returns how much was looked at to find out.
pub(super) fn doubtful(functions: &[Lifted], heap: usize) -> (BTreeSet<usize>, usize) {
    let natures = natures(functions);
    let limits = functions
        .iter()
        .map(|lifted| Limits::new(&lifted.function, &natures));
    let limits: Vec<Limits> = limits.collect();
    let mut checker = Checker {
        functions,
        new_values: functions
            .iter()
            .map(|lifted| lifted.function.new_values())
            .collect(),
        limits: &limits,
        heap,
        doubted: BTreeSet::new(),
        shown: BTreeSet::new(),
        shown_variables: BTreeSet::new(),
        counters: BTreeMap::new(),
        limited: BTreeMap::new(),
        returned: BTreeMap::new(),
        had_choice: false,
        work: 0,
        sources: 0,
        sizes: 0,
    };
    let blocks = functions.iter().flat_map(|lifted| &lifted.function.blocks);
    let size: usize = blocks.map(|block| 1 + block.effects.len()).sum();
    let mut work = limits.iter().map(|limits| limits.walked).sum();
    loop {
        work += size;
        let mut new = loads_before_sets(functions, &checker.steps());
        for (n, lifted) in functions.iter().enumerate() {
            for (&id, loads) in &lifted.pointers {
                for &(block, pc) in loads {
                    if !checker.doubted.contains(&pc)
                        && !checker.is_pointer((n, id, lifted.place(block, pc)))
                    {
                        new.insert(pc);
                    }
                }
            }
            for (&block, sums) in &lifted.sums {
                for &(pc, pointer, more) in sums {
                    let at = lifted.place(block, pc);
                    let holds = checker.doubted.contains(&pc)
                        || (pointer.is_none_or(|id| checker.is_pointer((n, id, at)))
                            && checker.is_small((n, more, at), 0));
                    if !holds {
                        new.insert(pc);
                    }
                }
            }
        }
        if new.is_subset(&checker.doubted) {
            work += checker.work + checker.sources + checker.sizes;
            return (checker.doubted, work);
        }
        checker.doubted.append(&mut new);
        checker.shown.clear();
        checker.shown_variables.clear();
    }
}

impl Lifted {
    /// Where the effect at `pc` is, if its block is still there.
    fn place(&self, block: usize, pc: usize) -> Option<Place> {
        let effects = &self.function.blocks.get(block)?.effects;
        let index = effects.iter().position(|effect| effect.pc == pc)?;
        Some(Place {
            block,
            index,
            facts: Facts::All,
        })
    }

    /// How likely this is the pointer in a sum: 2 if it is computed from one, 1 if that depends on edges or calls.
    fn may_be_pointer(&self, id: ValueId) -> usize {
        let Lifted {
            function, pointers, ..
        } = self;
        let mut waiting = vec![id];
        let mut most = 0;
        for _ in 0..MAX_WORK_PER_SUM {
            let Some(id) = waiting.pop() else {
                break;
            };
            most = most.max(match function.value(id) {
                _ if pointers.contains_key(&id) => 2,
                Value::Param { .. } | Value::Argument(_) | Value::Returned { .. } => 1,
                Value::Op {
                    op: 0x01 | 0x16,
                    args,
                } => {
                    waiting.extend(args);
                    0
                }
                _ => 0,
            });
        }
        most
    }
}

/// What matters about an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The program counter, if the result is trusted.
    Loads(usize),
    /// Whether it holds a pointer from now on.
    Writes(bool),
}

/// The steps of each block of each function.
type Steps = Vec<Vec<Vec<Step>>>;

/// The loads to which some way leads on which the pointer was never set, or overwritten since. This assumes the
/// best everywhere but at the start of the call, and takes back what does not hold until nothing changes.
fn loads_before_sets(functions: &[Lifted], steps: &Steps) -> BTreeSet<usize> {
    let mut is_set: Vec<Vec<bool>> = steps
        .iter()
        .map(|blocks| vec![true; blocks.len()])
        .collect();
    is_set[0][0] = false;
    // The same for the ends of each function.
    let mut stays_set = vec![true; functions.len()];
    let after = |is_set: bool, steps: &[Step]| {
        let writes = steps.iter().filter_map(|step| match step {
            Step::Writes(is_pointer) => Some(*is_pointer),
            Step::Loads(_) => None,
        });
        writes.fold(is_set, |_, is_pointer| is_pointer)
    };
    let mut is_changed = true;
    while std::mem::take(&mut is_changed) {
        for (n, Lifted { function, .. }) in functions.iter().enumerate() {
            for (at, block) in function.blocks.iter().enumerate() {
                let ends_set = after(is_set[n][at], &steps[n][at]);
                let mut behind = ends_set;
                if let Exit::Call { function, .. } = block.exit {
                    is_changed |= !ends_set && std::mem::take(&mut is_set[function][0]);
                    behind = stays_set[function];
                }
                if behind {
                    continue;
                }
                if matches!(block.exit, Exit::Return(_)) {
                    is_changed |= std::mem::take(&mut stays_set[n]);
                }
                for edge in block.exit.edges() {
                    is_changed |= std::mem::take(&mut is_set[n][edge.target]);
                }
            }
        }
    }
    let mut found = BTreeSet::new();
    for (steps, &is_set) in steps.iter().flatten().zip(is_set.iter().flatten()) {
        let mut is_set = is_set;
        for step in steps {
            match *step {
                Step::Loads(pc) if !is_set => {
                    found.insert(pc);
                }
                Step::Loads(_) => {}
                Step::Writes(is_pointer) => is_set = is_pointer,
            }
        }
    }
    found
}

impl Function {
    pub(super) fn small(&self, id: ValueId) -> Option<usize> {
        match self.value(id) {
            Value::Const(word) => number(word),
            _ => None,
        }
    }

    /// All that edges set each parameter to, with the blocks where these edges start.
    fn new_values(&self) -> BTreeMap<ValueId, Vec<(usize, ValueId)>> {
        let mut assigned: BTreeMap<ValueId, Vec<(usize, ValueId)>> = BTreeMap::new();
        for (from, block) in self.blocks.iter().enumerate() {
            for &(param, new) in block.exit.edges().flat_map(|edge| &edge.assign) {
                assigned.entry(param).or_default().push((from, new));
            }
        }
        assigned
    }

    /// This argument, if the function uses it.
    fn argument(&self, argument: usize) -> Option<ValueId> {
        let is_it = |value: &Value| *value == Value::Argument(argument);
        let at = self.values.iter().position(is_it)?;
        Some(ValueId(at as u32))
    }

    /// The operation whose result this is.
    fn origin(&self, id: ValueId) -> Option<&Effect> {
        let Value::Result { block, pc } = self.value(id) else {
            return None;
        };
        let effects = &self.blocks.get(*block)?.effects;
        effects.iter().find(|effect| effect.pc == *pc)
    }
}

struct Checker<'a> {
    functions: &'a [Lifted],
    /// See `Function::new_values`.
    new_values: Vec<BTreeMap<ValueId, Vec<(usize, ValueId)>>>,
    /// What each of them tells about numbers.
    limits: &'a [Limits<'a>],
    heap: usize,
    /// Loads that are not trusted any more.
    doubted: BTreeSet<usize>,
    shown: BTreeSet<Claim>,
    /// Those for which all that sets them is in `shown`.
    shown_variables: BTreeSet<Variable>,
    /// Whether these are small whatever is trusted.
    counters: BTreeMap<Claim, bool>,
    /// How many bits these have at most, if memory accesses or branches show it.
    limited: BTreeMap<Claim, Option<usize>>,
    /// The same for arguments of functions that have returned, by function and argument.
    returned: BTreeMap<(usize, usize), Option<usize>>,
    /// Whether nothing told which operand of a sum is the pointer.
    had_choice: bool,
    work: usize,
    /// See `MAX_SOURCES`.
    sources: usize,
    sizes: usize,
}

impl Checker<'_> {
    fn steps(&mut self) -> Steps {
        let functions = self.functions.iter().enumerate();
        let steps = functions.map(|(n, Lifted { function, .. })| {
            let blocks = function.blocks.iter().enumerate().map(|(at, block)| {
                let steps = block
                    .effects
                    .iter()
                    .enumerate()
                    .filter_map(|(index, effect)| {
                        if self.is_trusted(n, effect) {
                            return Some(Step::Loads(effect.pc));
                        }
                        let place = Place {
                            block: at,
                            index,
                            facts: Facts::All,
                        };
                        self.write(n, effect, place).map(Step::Writes)
                    });
                steps.collect()
            });
            blocks.collect()
        });
        steps.collect()
    }

    /// Whether the result of this effect is used as a pointer because it was loaded from `POINTER`.
    fn is_trusted(&self, n: usize, effect: &Effect) -> bool {
        let Lifted {
            function, pointers, ..
        } = &self.functions[n];
        let is_load = effect.op == 0x51 && function.small(effect.args[0]) == Some(POINTER);
        let is_pointer = effect.result.is_some_and(|id| pointers.contains_key(&id));
        is_load && is_pointer && !self.doubted.contains(&effect.pc)
    }

    /// Whether this leaves a pointer at `POINTER`, if it writes there.
    fn write(&mut self, n: usize, effect: &Effect, place: Place) -> Option<bool> {
        let function = &self.functions[n].function;
        let args = &effect.args;
        let (at, len) = match effect.op {
            0x52 => (args[0], Some(32)),
            0x53 => (args[0], Some(1)),
            0x37 | 0x39 | 0x3e | 0x5e => (args[0], function.small(args[2])),
            0x3c => (args[1], function.small(args[3])),
            0xf1 | 0xf2 => (args[5], function.small(args[6])),
            0xf4 | 0xfa => (args[4], function.small(args[5])),
            _ => return None,
        };
        if len == Some(0) {
            return None;
        }
        if !matches!(function.value(at), Value::Const(_)) {
            // Anything that is no pointer may be the address of this one.
            return (!self.is_pointer((n, at, Some(place)))).then_some(false);
        }
        let first = function.small(at).unwrap_or(usize::MAX);
        let end = len.map_or(usize::MAX, |len| first.saturating_add(len));
        if effect.op == 0x52 && first == POINTER {
            let facts = Facts::AndLater;
            return Some(self.is_pointer((n, args[1], Some(Place { facts, ..place }))));
        }
        (first < POINTER + 32 && end > POINTER).then_some(false)
    }

    fn is_exhausted(&self) -> bool {
        self.work > MAX_WORK || self.sources > MAX_SOURCES
    }

    /// Whether this value is in the heap or behind it, if all pointers that were loaded are.
    fn is_pointer(&mut self, claim: Claim) -> bool {
        // Where nothing tells which operand of a sum is the pointer, take the first one, and then the last one.
        self.had_choice = false;
        self.all_follow(claim, false) || (self.had_choice && self.all_follow(claim, true))
    }

    fn all_follow(&mut self, claim: Claim, takes_last: bool) -> bool {
        let mut queue = Queue::new(claim);
        while let Some(claim) = queue.pop() {
            if self.shown.contains(&claim) {
                continue;
            }
            self.work += 1;
            if self.is_exhausted() || !self.follows(claim, takes_last, &mut queue) {
                return false;
            }
        }
        self.shown.append(&mut queue.seen);
        self.shown_variables.append(&mut queue.variables);
        true
    }

    /// Whether this follows from what is added to `queue`.
    fn follows(&mut self, claim: Claim, takes_last: bool, queue: &mut Queue) -> bool {
        let (n, id, place) = claim;
        let lifted = &self.functions[n];
        let function = &lifted.function;
        let heap = self.heap;
        let is_free = |id: ValueId| function.small(id).is_some_and(|at| at >= heap);
        if let Value::Op { op: 0x01, args } = function.value(id) {
            let [a, b] = [args[0], args[1]].map(|id| lifted.may_be_pointer(id));
            self.had_choice |= a == b;
        }
        let mut is_small = |id: ValueId| {
            self.bits((n, id, place), 0) <= MAX_BITS || self.is_small((n, id, place), 0)
        };
        match function.value(id) {
            Value::Const(_) if is_free(id) => {}
            Value::Op { op: 0x01, args } => match args[..] {
                [a, b] | [b, a] if is_free(a) && is_small(b) => {}
                // Where a pointer was used, it is a small number, too, so that does not tell them apart.
                [a, b] | [b, a]
                    if (lifted.may_be_pointer(a), takes_last == (a == args[1]))
                        > (lifted.may_be_pointer(b), takes_last == (b == args[1]))
                        && is_small(b) =>
                {
                    queue.push((n, a, place));
                }
                // Or it was compared with the pointer: `if (new > 2^64 - 1 || new < old) panic()`.
                [a, b] if self.limit((n, id, place)).is_some() => {
                    let mut is_less = |old| self.is_at_most((n, old, place), id);
                    match (is_less(a), is_less(b)) {
                        (true, _) => queue.push((n, a, place)),
                        (_, true) => queue.push((n, b, place)),
                        _ => return false,
                    }
                }
                _ => return false,
            },
            // Rounded down to a multiple of something. The start of the heap is one, too.
            Value::Op { op: 0x16, args } => {
                let is_mask = |id: ValueId| match function.value(id) {
                    Value::Const(word) => {
                        word[..31] == [0xff; 31]
                            && word[31] >= 0x80
                            && word[31].count_zeros() == word[31].trailing_zeros()
                            && heap.trailing_zeros() >= word[31].trailing_zeros()
                    }
                    _ => false,
                };
                match args[..] {
                    [mask, a] | [a, mask] if is_mask(mask) => queue.push((n, a, place)),
                    _ => return false,
                }
            }
            Value::Param { .. } | Value::Argument(_) | Value::Returned { .. } => {
                if !self.shown_variables.contains(&variable(claim)) {
                    self.push_sources(claim, queue);
                }
            }
            Value::Result { .. } => match function.origin(id) {
                // Nothing sets it, so nothing uses it either.
                None => {}
                Some(effect) if self.is_trusted(n, effect) => {}
                Some(_) => return false,
            },
            _ => return false,
        }
        true
    }

    /// The end of a block, if the place matters.
    fn end(&self, n: usize, block: usize, place: Option<Place>) -> Option<Place> {
        place.map(|place| Place {
            block,
            index: self.functions[n].function.blocks[block].effects.len(),
            facts: place.facts,
        })
    }

    /// All that a variable is set to: a parameter by edges, an argument by callers, a result by what is called.
    fn push_sources(&mut self, claim: Claim, queue: &mut Queue) {
        if !queue.variables.insert(variable(claim)) {
            return;
        }
        let (n, id, place) = claim;
        let functions = self.functions;
        match *functions[n].function.value(id) {
            Value::Param { .. } => {
                let new = self.new_values[n].get(&id).into_iter().flatten();
                for &(from, new) in new {
                    self.sources += 1;
                    queue.push((n, new, self.end(n, from, place)));
                }
            }
            Value::Argument(at) => {
                for (caller, Lifted { function, .. }) in functions.iter().enumerate() {
                    self.sources += function.blocks.len();
                    for (from, block) in function.blocks.iter().enumerate() {
                        if let Exit::Call { function, args, .. } = &block.exit
                            && *function == n
                        {
                            queue.push((caller, args[at], self.end(caller, from, place)));
                        }
                    }
                }
            }
            Value::Returned { block, index } => {
                // The block may be gone. Nothing uses the value then.
                let call = functions[n].function.blocks.get(block);
                if let Some(&Exit::Call { function, .. }) = call.map(|block| &block.exit) {
                    let blocks = &functions[function].function.blocks;
                    self.sources += blocks.len();
                    for (from, block) in blocks.iter().enumerate() {
                        if let Exit::Return(items) = &block.exit {
                            queue.push((function, items[index], self.end(function, from, place)));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether this value has at most `MAX_BITS` bits: a sum of a few counters, maybe times small constants.
    fn is_small(&mut self, claim: Claim, depth: usize) -> bool {
        let (n, id, place) = claim;
        let function = &self.functions[n].function;
        if depth < MAX_COUNTERS
            && let Value::Op { op, args } = function.value(id)
        {
            let small = |id: ValueId| function.small(id).is_some_and(|n| n <= 0xff);
            match (op, &args[..]) {
                (0x01, &[a, b]) => {
                    return self.is_small((n, a, place), depth + 1)
                        && self.is_small((n, b, place), depth + 1);
                }
                (0x02, &[a, b] | &[b, a]) if small(b) => {
                    return self.is_small((n, a, place), depth + 1);
                }
                // At most 2^8 times as much.
                (0x1b, &[by, a]) if function.small(by).is_some_and(|by| by <= 8) => {
                    return self.is_small((n, a, place), depth + 1);
                }
                _ => {}
            }
        }
        self.bits(claim, 0) <= COUNTER_BITS || self.is_counter(claim)
    }

    /// Whether this value counts up in small steps, so that it has at most `COUNTER_BITS` bits.
    fn is_counter(&mut self, claim: Claim) -> bool {
        if let Some(&known) = self.counters.get(&claim) {
            return known;
        }
        let mut queue = Queue::new(claim);
        let mut is_small = true;
        while let Some(claim) = queue.pop().filter(|_| is_small) {
            self.work += 1;
            is_small = !self.is_exhausted() && self.counts(claim, &mut queue);
        }
        self.counters.insert(claim, is_small);
        is_small
    }

    /// Whether this value is a small number, or one of `queue` with a small number added or less than that.
    /// Every step of the call adds at most one, so that they do not make it large.
    fn counts(&mut self, claim: Claim, queue: &mut Queue) -> bool {
        let (n, id, place) = claim;
        let function = &self.functions[n].function;
        let mut is_step = |id: ValueId| self.bits((n, id, place), 0) <= MAX_STEP_BITS;
        if is_step(id) {
            return true;
        }
        match function.value(id) {
            Value::Op { op, args } => match (op, &args[..]) {
                (0x01, &[a, b] | &[b, a]) if is_step(b) => queue.push((n, a, place)),
                (0x16, &[a, b] | &[b, a]) if matches!(function.value(b), Value::Const(_)) => {
                    queue.push((n, a, place));
                }
                (0x04, &[a, _]) | (0x1c, &[_, a]) => queue.push((n, a, place)),
                _ => return false,
            },
            Value::Param { .. } | Value::Argument(_) | Value::Returned { .. } => {
                self.push_sources(claim, queue);
            }
            // Nothing sets it, so nothing uses it either.
            Value::Result { .. } => return function.origin(id).is_none(),
            _ => return false,
        }
        true
    }

    /// The number is less than two to the power of this.
    fn bits(&mut self, claim: Claim, depth: usize) -> usize {
        self.sizes += 1;
        if depth == MAX_DEPTH || self.sizes > MAX_SIZES {
            return 256;
        }
        let (n, id, place) = claim;
        let function = &self.functions[n].function;
        let mut of = |id: ValueId| self.bits((n, id, place), depth + 1);
        let bits = match function.value(id) {
            Value::Const(word) => {
                let zeros = word.iter().take_while(|&&b| b == 0).count();
                let first = word.get(zeros).map_or(0, |b| b.leading_zeros() as usize);
                256 - 8 * zeros - first
            }
            // The sizes of calldata and code.
            Value::Op {
                op: 0x36 | 0x38, ..
            } => 64,
            Value::Op { op, args } => match (op, &args[..]) {
                (0x01, &[a, b]) => (of(a).max(of(b)) + 1).min(256),
                (0x02, &[a, b]) => (of(a) + of(b)).min(256),
                (0x04, &[a, by]) => {
                    let by = function.small(by).and_then(usize::checked_ilog2);
                    of(a).saturating_sub(by.unwrap_or(0) as usize)
                }
                (0x10..=0x15, _) => 1,
                (0x16, &[a, b]) => of(a).min(of(b)),
                (0x17 | 0x18, &[a, b]) => of(a).max(of(b)),
                (0x1a, _) => 8,
                (0x1b, &[by, a]) => function
                    .small(by)
                    .map_or(256, |n| (of(a) + n.min(256)).min(256)),
                (0x1c, &[by, a]) => of(a).saturating_sub(function.small(by).unwrap_or(0)),
                _ => 256,
            },
            _ => match function.origin(id).map(|effect| effect.op) {
                Some(0x3b | 0x3d | 0x59 | 0x5a) => 64,
                _ => 256,
            },
        };
        // Nothing is known better than this, so do not look for it.
        if bits <= ACCESS_BITS {
            return bits;
        }
        self.limit(claim).map_or(bits, |limit| limit.min(bits))
    }

    /// How many bits this has at most, if memory accesses or branches show it.
    fn limit(&mut self, claim: Claim) -> Option<usize> {
        let (n, id, Some(place)) = claim else {
            return None;
        };
        let limits = &self.limits[n];
        let accesses = limits.accesses(id);
        let (compared, passed) = match place.facts {
            Facts::Accesses => (&[][..], &[][..]),
            _ => (limits.at_most(id), limits.passed(id)),
        };
        if accesses.is_none() && compared.is_empty() && passed.is_empty() || self.work > MAX_WORK {
            return None;
        }
        if let Some(&known) = self.limited.get(&claim) {
            return known;
        }
        let mut shown = Shown {
            effects: accesses.cloned().unwrap_or_default(),
            edges: BTreeSet::new(),
        };
        let mut limit = ACCESS_BITS;
        self.work += compared.len() + passed.len();
        for known in compared {
            if !shown.edges.contains(&known.edge)
                && let Some(bits) = self.bits_on(n, id, known)
            {
                limit = limit.max(bits);
                shown.edges.insert(known.edge);
            }
        }
        for known in passed {
            if let Some(bits) = self.bits_after(known.function, known.argument) {
                limit = limit.max(bits);
                shown.edges.insert((known.block, 0));
            }
        }
        let holds = self.holds((n, id, place), &shown);
        let limit = holds.then_some(limit);
        self.limited.insert(claim, limit);
        limit
    }

    /// How many bits this argument has at most if the function returns, wherever that is.
    fn bits_after(&mut self, n: usize, argument: usize) -> Option<usize> {
        if let Some(&known) = self.returned.get(&(n, argument)) {
            return known;
        }
        // While this is being found out, nothing follows from calls of the function to itself.
        self.returned.insert((n, argument), None);
        let function = &self.functions[n].function;
        let id = function.argument(argument)?;
        let start = Place {
            block: 0,
            index: 0,
            facts: Facts::All,
        };
        let mut most = 0;
        for (at, block) in function.blocks.iter().enumerate() {
            self.work += 1;
            if matches!(block.exit, Exit::Return(_)) {
                most = most.max(self.limit((n, id, self.end(n, at, Some(start))))?);
            }
        }
        self.returned.insert((n, argument), Some(most));
        Some(most)
    }

    /// How many bits `id` has at most on an edge, if what is known there means that it is small. This must not depend
    /// on what is being shown, so only memory accesses count.
    fn bits_on(&mut self, n: usize, id: ValueId, known: &AtMost) -> Option<usize> {
        let start = Place {
            block: 0,
            index: 0,
            facts: Facts::Accesses,
        };
        let place = self.end(n, known.edge.0, Some(start));
        let bits = match known.other.map(|other| (n, other, place)) {
            None => 0,
            Some(other) => match self.bits(other, 0) {
                bits if bits <= COUNTER_BITS => bits,
                _ if self.is_counter(other) => COUNTER_BITS,
                _ => return None,
            },
        };
        if self.limits[n].is_same(id, known.whole) {
            return Some(bits);
        }
        // No operand is larger than the sum if that has less than 256 bits. There are not many of them.
        let mut own = 0;
        for part in self.functions[n].function.addends(known.whole) {
            if self.limits[n].is_same(id, part) {
                own += 1;
            } else if self.bits((n, part, place), 0) > MAX_BITS {
                return None;
            }
        }
        (own == 1 && self.has_spare_bit((n, id, place))).then_some(bits)
    }

    /// Whether this has less than 256 bits, whatever edges, callers, or functions set it to.
    fn has_spare_bit(&mut self, claim: Claim) -> bool {
        let mut queue = Queue::new(claim);
        while let Some(claim) = queue.pop() {
            if self.bits(claim, 0) < 256 {
                continue;
            }
            self.work += 1;
            let (n, id, _) = claim;
            match self.functions[n].function.value(id) {
                _ if self.is_exhausted() => return false,
                Value::Param { .. } | Value::Argument(_) | Value::Returned { .. } => {
                    self.push_sources(claim, &mut queue);
                }
                _ => return false,
            }
        }
        true
    }

    /// Whether this is at most `other`, which is computed from it, at the same place.
    fn is_at_most(&mut self, (n, id, place): Claim, other: ValueId) -> bool {
        let known = self.limits[n].at_most(id).iter();
        let edges = known.filter(|known| known.whole == id && known.other == Some(other));
        let shown = Shown {
            effects: BTreeSet::new(),
            edges: edges.map(|known| known.edge).collect(),
        };
        place.is_some_and(|place| !shown.edges.is_empty() && self.holds((n, other, place), &shown))
    }

    fn holds(&mut self, (n, id, place): (usize, ValueId, Place), shown: &Shown) -> bool {
        let function = &self.functions[n].function;
        self.limits[n].holds(function, id, place, shown, &mut self.work)
    }
}
