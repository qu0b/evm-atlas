//! Whether the free memory pointer of Solidity does what `Memory` takes for granted: a word that is loaded
//! from 0x40 and not known is at least 0x80, so what is written behind it hits neither the pointer nor the
//! scratch space.
//!
//! This is an induction over the steps of a call. It holds at each load if the pointer was set before, and if
//! all that wrote to it since then stored a constant of at least 0x80, or a pointer plus something of at most
//! `MAX_BITS` bits. No call has the gas for enough additions to exceed 256 bits.

use super::{Edge, Effect, Exit, Function, Value, ValueId, number};
use std::collections::{BTreeMap, BTreeSet};

/// Where the pointer is, and where the memory starts that it can point to.
pub(super) const POINTER: usize = 0x40;
pub(super) const FREE: usize = 0x80;

const MAX_BITS: usize = 128;
/// Operands of operands that are looked at for the size of a number.
const MAX_DEPTH: usize = 8;
/// Values that are looked at in one program.
const MAX_WORK: usize = 20_000;

/// What has to be shown for one value of a function: that it is a pointer.
type Claim = (usize, ValueId);

/// Values that were taken for pointers, and the program counters of the loads that gave them.
pub(super) type Pointers = BTreeMap<ValueId, BTreeSet<usize>>;

pub(super) type Lifted = (Function, Pointers);

/// The program counters of loads that cannot be shown to give a pointer, even if only the others are trusted.
/// If there are none, everything that was taken for granted holds.
pub(super) fn doubtful(functions: &[Lifted]) -> BTreeSet<usize> {
    let mut checker = Checker {
        functions,
        doubted: BTreeSet::new(),
        shown: BTreeSet::new(),
        work: 0,
    };
    loop {
        let mut new = loads_before_sets(functions, &checker.steps());
        for (n, (_, pointers)) in functions.iter().enumerate() {
            for (&id, loads) in pointers {
                if !loads.is_subset(&checker.doubted) && !checker.is_pointer((n, id)) {
                    new.extend(loads);
                }
            }
        }
        if new.is_subset(&checker.doubted) {
            return checker.doubted;
        }
        checker.doubted.append(&mut new);
        checker.shown.clear();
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
        for (n, (function, _)) in functions.iter().enumerate() {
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
    fn small(&self, id: ValueId) -> Option<usize> {
        match self.value(id) {
            Value::Const(word) => number(word),
            _ => None,
        }
    }

    /// The operation whose result this is.
    fn origin(&self, id: ValueId) -> Option<&Effect> {
        let Value::Result { block, pc } = self.value(id) else {
            return None;
        };
        let effects = &self.blocks.get(*block)?.effects;
        effects.iter().find(|effect| effect.pc == *pc)
    }

    /// The number is less than two to the power of this.
    fn bits(&self, id: ValueId, depth: usize) -> usize {
        if depth == MAX_DEPTH {
            return 256;
        }
        let of = |id: ValueId| self.bits(id, depth + 1);
        match self.value(id) {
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
                (0x04, &[a, _]) => of(a),
                (0x10..=0x15, _) => 1,
                (0x16, &[a, b]) => of(a).min(of(b)),
                (0x17 | 0x18, &[a, b]) => of(a).max(of(b)),
                (0x1a, _) => 8,
                (0x1b, &[by, a]) => self
                    .small(by)
                    .map_or(256, |n| (of(a) + n.min(256)).min(256)),
                (0x1c, &[by, a]) => of(a).saturating_sub(self.small(by).unwrap_or(0)),
                _ => 256,
            },
            _ => match self.origin(id).map(|effect| effect.op) {
                Some(0x3b | 0x3d | 0x59 | 0x5a) => 64,
                _ => 256,
            },
        }
    }
}

struct Checker<'a> {
    functions: &'a [Lifted],
    /// Loads that are not trusted any more.
    doubted: BTreeSet<usize>,
    shown: BTreeSet<Claim>,
    work: usize,
}

impl Checker<'_> {
    fn steps(&mut self) -> Steps {
        let functions = self.functions.iter().enumerate();
        let steps = functions.map(|(n, (function, _))| {
            let blocks = function.blocks.iter().map(|block| {
                let steps = block.effects.iter().filter_map(|effect| {
                    if self.is_trusted(n, effect) {
                        return Some(Step::Loads(effect.pc));
                    }
                    self.write(n, effect).map(Step::Writes)
                });
                steps.collect()
            });
            blocks.collect()
        });
        steps.collect()
    }

    /// Whether the result of this effect is used as a pointer because it was loaded from `POINTER`.
    fn is_trusted(&self, n: usize, effect: &Effect) -> bool {
        let (function, pointers) = &self.functions[n];
        let is_load = effect.op == 0x51 && function.small(effect.args[0]) == Some(POINTER);
        let is_pointer = effect.result.is_some_and(|id| pointers.contains_key(&id));
        is_load && is_pointer && !self.doubted.contains(&effect.pc)
    }

    /// Whether this leaves a pointer at `POINTER`, if it writes there.
    fn write(&mut self, n: usize, effect: &Effect) -> Option<bool> {
        let function = &self.functions[n].0;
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
            return (!self.is_pointer((n, at))).then_some(false);
        }
        let first = function.small(at).unwrap_or(usize::MAX);
        let end = len.map_or(usize::MAX, |len| first.saturating_add(len));
        if effect.op == 0x52 && first == POINTER {
            return Some(self.is_pointer((n, args[1])));
        }
        (first < POINTER + 32 && end > POINTER).then_some(false)
    }

    /// Whether this value is at least 0x80, if all pointers that were loaded are.
    fn is_pointer(&mut self, claim: Claim) -> bool {
        let mut waiting = vec![claim];
        let mut seen = BTreeSet::new();
        while let Some(claim) = waiting.pop() {
            if self.shown.contains(&claim) || !seen.insert(claim) {
                continue;
            }
            self.work += 1;
            if self.work > MAX_WORK || !self.follows(claim, &mut waiting) {
                return false;
            }
        }
        self.shown.append(&mut seen);
        true
    }

    /// Whether this follows from what is added to `waiting`.
    fn follows(&self, (n, id): Claim, waiting: &mut Vec<Claim>) -> bool {
        let function = &self.functions[n].0;
        let is_free = |id: ValueId| function.small(id).is_some_and(|at| at >= FREE);
        let is_small = |id: ValueId| function.bits(id, 0) <= MAX_BITS;
        match function.value(id) {
            Value::Const(_) if is_free(id) => {}
            Value::Op { op: 0x01, args } => match args[..] {
                [a, b] | [b, a] if is_free(a) && is_small(b) => {}
                [a, b] | [b, a] if is_small(b) => waiting.push((n, a)),
                _ => return false,
            },
            // Rounded down to a multiple of at most 0x80.
            Value::Op { op: 0x16, args } => {
                let is_mask = |id: ValueId| match function.value(id) {
                    Value::Const(word) => {
                        word[..31] == [0xff; 31]
                            && word[31] >= 0x80
                            && word[31].count_zeros() == word[31].trailing_zeros()
                    }
                    _ => false,
                };
                match args[..] {
                    [mask, a] | [a, mask] if is_mask(mask) => waiting.push((n, a)),
                    _ => return false,
                }
            }
            Value::Param { .. } => {
                let edges = function.blocks.iter().flat_map(|block| block.exit.edges());
                let new = edges.flat_map(|edge: &Edge| &edge.assign);
                let new = new.filter(|(param, _)| *param == id);
                waiting.extend(new.map(|&(_, new)| (n, new)));
            }
            Value::Argument(at) => {
                for (caller, (function, _)) in self.functions.iter().enumerate() {
                    for block in &function.blocks {
                        if let Exit::Call { function, args, .. } = &block.exit
                            && *function == n
                        {
                            waiting.push((caller, args[*at]));
                        }
                    }
                }
            }
            Value::Returned { block, index } => {
                // The block may be gone. Nothing uses the value then.
                let call = function.blocks.get(*block).map(|block| &block.exit);
                if let Some(&Exit::Call { function, .. }) = call {
                    for block in &self.functions[function].0.blocks {
                        if let Exit::Return(items) = &block.exit {
                            waiting.push((function, items[*index]));
                        }
                    }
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
}
