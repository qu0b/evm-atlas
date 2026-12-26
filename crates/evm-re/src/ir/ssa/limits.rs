//! Numbers that are small wherever the code gets.
//!
//! An instruction that reads or writes `len` bytes of memory pays for all memory up to there, and for the square of
//! it. With 2^64 gas that is less than 2^42 bytes, so behind it `len` and the address are small numbers. Where a branch has found out that one
//! number is not larger than another, it is as small as that one: `if (len > 2^64 - 1) revert`, or a loop that
//! ends because `i < len` does not hold any more.
//!
//! A part of such a sum is small as well if the sum cannot exceed 256 bits, as in `end = pointer + 32 + len`.
//!
//! A function that was called and has returned went past all that its own code shows about its arguments.
//!
//! All of this only says something about one place in the code. It holds there if every way to it passes such an
//! instruction or branch and nothing sets the number again after that.

use super::free_pointer::POINTER;
use super::{Block, Edge, Effect, Exit, Function, Value, ValueId};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Enough for each address and length of a memory access.
pub(super) const ACCESS_BITS: usize = 48;
/// Operands of operands that are looked at to find what sets a number.
const MAX_OPERANDS: usize = 64;
/// The same for conditions and sums. All branches are looked at.
const MAX_PARTS: usize = 16;

/// A place between two effects of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place {
    pub(super) block: usize,
    /// The number of effects of the block that come before.
    pub(super) index: usize,
    pub(super) facts: Facts,
}

/// What counts at a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Facts {
    /// Only memory accesses, to find out what a branch tells.
    Accesses,
    All,
    /// The effect here stores the free memory pointer. That only matters to calls that load it again, so what
    /// certainly happens before that counts as well.
    AndLater,
}

/// On this edge, `part` is an operand of the sum `whole`, or the same, and that is at most `other` or zero.
#[derive(Debug, Clone, Copy)]
pub(super) struct AtMost {
    pub(super) edge: EdgeId,
    pub(super) whole: ValueId,
    pub(super) other: Option<ValueId>,
}

/// At the end of `block`, a number is what `function` is called with, as this argument.
#[derive(Debug, Clone, Copy)]
pub(super) struct Passed {
    pub(super) block: usize,
    pub(super) function: usize,
    pub(super) argument: usize,
}

/// A block and the position among its edges.
pub(super) type EdgeId = (usize, usize);

/// Where something about one value was found out.
#[derive(Debug, Default)]
pub(super) struct Shown {
    /// Block and position of the effect.
    pub(super) effects: BTreeSet<(usize, usize)>,
    pub(super) edges: BTreeSet<EdgeId>,
}

/// What the effects and branches of one function tell.
pub(super) struct Limits {
    /// A number that is always the same as this one, for each value.
    same: Vec<ValueId>,
    /// The effects that access memory at this address, or as many bytes as this.
    accesses: BTreeMap<ValueId, BTreeSet<(usize, usize)>>,
    /// The edges that tell how large this can be.
    at_most: BTreeMap<ValueId, Vec<AtMost>>,
    /// The calls that get this.
    passed: BTreeMap<ValueId, Vec<Passed>>,
    /// The edges that lead to each block.
    incoming: Vec<Vec<EdgeId>>,
}

/// The operands that are a number of bytes in memory, or the address of at least one byte.
fn accesses(effect: &Effect) -> impl Iterator<Item = ValueId> {
    let at: &[usize] = match effect.op {
        0x51..=0x53 => &[0],
        0x20 | 0xa0..=0xa4 => &[1],
        0x37 | 0x39 | 0x3e | 0x5e | 0xf0 | 0xf5 => &[2],
        0x3c => &[3],
        0xf1 | 0xf2 => &[4, 6],
        0xf4 | 0xfa => &[3, 5],
        _ => &[],
    };
    at.iter().map(|&at| effect.args[at])
}

impl Limits {
    pub(super) fn new(function: &Function) -> Self {
        let mut limits = Limits {
            same: function.same_loads(),
            accesses: BTreeMap::new(),
            at_most: BTreeMap::new(),
            passed: BTreeMap::new(),
            incoming: vec![Vec::new(); function.blocks.len()],
        };
        for (at, block) in function.blocks.iter().enumerate() {
            for (index, effect) in block.effects.iter().enumerate() {
                for id in accesses(effect) {
                    if !matches!(function.value(id), Value::Const(_)) {
                        let known = limits.accesses.entry(limits.same[id.0 as usize]);
                        known.or_default().insert((at, index));
                    }
                }
            }
            if let Exit::Call { function, args, .. } = &block.exit {
                for (argument, id) in args.iter().enumerate() {
                    let known = limits.passed.entry(limits.same[id.0 as usize]);
                    known.or_default().push(Passed {
                        block: at,
                        function: *function,
                        argument,
                    });
                }
            }
            for (side, edge) in block.exit.edges().enumerate() {
                limits.incoming[edge.target].push((at, side));
                if let Exit::Branch { condition, .. } = block.exit {
                    for (whole, other) in function.order(condition, side == 0) {
                        let edge = (at, side);
                        let known = AtMost { edge, whole, other };
                        for part in function.addends(whole).into_iter().chain([whole]) {
                            let part = limits.same[part.0 as usize];
                            limits.at_most.entry(part).or_default().push(known);
                        }
                    }
                }
            }
        }
        limits
    }

    /// Whether these are the same number whenever both are known.
    pub(super) fn is_same(&self, a: ValueId, b: ValueId) -> bool {
        self.same[a.0 as usize] == self.same[b.0 as usize]
    }

    pub(super) fn accesses(&self, id: ValueId) -> Option<&BTreeSet<(usize, usize)>> {
        self.accesses.get(&self.same[id.0 as usize])
    }

    pub(super) fn at_most(&self, id: ValueId) -> &[AtMost] {
        let known = self.at_most.get(&self.same[id.0 as usize]);
        known.map_or(&[], |known| known)
    }

    pub(super) fn passed(&self, id: ValueId) -> &[Passed] {
        let known = self.passed.get(&self.same[id.0 as usize]);
        known.map_or(&[], |known| known)
    }

    /// Whether what `shown` tells about `id` holds at `place`. What is looked at adds to `work`.
    pub(super) fn holds(
        &self,
        function: &Function,
        id: ValueId,
        place: Place,
        shown: &Shown,
        work: &mut usize,
    ) -> bool {
        let Some(sources) = function.sources(self.same[id.0 as usize]) else {
            return false;
        };
        let walk = Walk {
            function,
            shown,
            sources,
        };
        walk.always_before(place, &self.incoming, work)
            || (place.facts == Facts::AndLater && walk.always_after(place, work))
    }
}

struct Walk<'a> {
    function: &'a Function,
    shown: &'a Shown,
    /// Everything that the number depends on and that can change.
    sources: BTreeSet<ValueId>,
}

/// What a part of a way says about the number.
enum Step {
    Shows,
    Changes,
    Nothing,
}

impl Walk<'_> {
    fn effect(&self, block: usize, index: usize) -> Step {
        let effect = &self.function.blocks[block].effects[index];
        // It uses the number before it can change it.
        match effect.result {
            Some(result) if self.sources.contains(&result) => Step::Changes,
            _ if self.shown.effects.contains(&(block, index)) => Step::Shows,
            _ => Step::Nothing,
        }
    }

    fn edge(&self, (block, side): EdgeId, edge: &Edge) -> Step {
        let is_returned = |id: &ValueId| matches!(self.function.value(*id), Value::Returned { block: from, .. } if *from == block);
        let is_set = edge.assign.iter().any(|(p, _)| self.sources.contains(p));
        if is_set || self.sources.iter().any(is_returned) {
            Step::Changes
        } else if self.shown.edges.contains(&(block, side)) {
            Step::Shows
        } else {
            Step::Nothing
        }
    }

    /// Whether every way from the start to `place` shows it, and nothing changes the number after that.
    fn always_before(&self, place: Place, incoming: &[Vec<EdgeId>], work: &mut usize) -> bool {
        let mut waiting = vec![(place.block, place.index)];
        let mut seen = BTreeSet::new();
        while let Some((block, end)) = waiting.pop() {
            *work += 1 + end / 8 + incoming[block].len();
            let mut effects = (0..end).rev().map(|index| self.effect(block, index));
            match effects.find(|step| !matches!(step, Step::Nothing)) {
                Some(Step::Shows) => continue,
                Some(_) => return false,
                None if block == 0 => return false,
                None => {}
            }
            for &(from, side) in &incoming[block] {
                let from_block = &self.function.blocks[from];
                let Some(edge) = from_block.exit.edges().nth(side) else {
                    return false;
                };
                match self.edge((from, side), edge) {
                    Step::Shows => {}
                    Step::Changes => return false,
                    Step::Nothing if seen.insert(from) => {
                        waiting.push((from, from_block.effects.len()));
                    }
                    Step::Nothing => {}
                }
            }
        }
        true
    }

    /// Whether every way on from the effect at `place` shows it before the number changes and before anything can
    /// load the free memory pointer, unless the call ends first.
    fn always_after(&self, place: Place, work: &mut usize) -> bool {
        let mut waiting = vec![(place.block, place.index)];
        let mut seen = BTreeSet::new();
        while let Some((block, start)) = waiting.pop() {
            let Block { effects, exit, .. } = &self.function.blocks[block];
            *work += 1 + effects.len() / 8;
            let mut is_shown = false;
            for (index, effect) in effects.iter().enumerate().skip(start) {
                match self.effect(block, index) {
                    Step::Shows => {
                        is_shown = true;
                        break;
                    }
                    Step::Changes => return false,
                    Step::Nothing if effect.op == 0x51 && self.may_load_pointer(effect) => {
                        return false;
                    }
                    Step::Nothing => {}
                }
            }
            if is_shown {
                continue;
            }
            if matches!(exit, Exit::Call { .. } | Exit::Return(_)) {
                return false;
            }
            for (side, edge) in exit.edges().enumerate() {
                match self.edge((block, side), edge) {
                    Step::Shows => {}
                    Step::Changes => return false,
                    Step::Nothing if seen.insert(edge.target) => waiting.push((edge.target, 0)),
                    Step::Nothing => {}
                }
            }
        }
        true
    }

    /// Only loads from this constant are taken for pointers.
    fn may_load_pointer(&self, load: &Effect) -> bool {
        self.function.small(load.args[0]) == Some(POINTER)
    }
}

impl Function {
    /// Pairs of which the first number is at most the second one, or zero without one, if `condition` is not zero,
    /// or if it is.
    fn order(&self, condition: ValueId, is_true: bool) -> Vec<(ValueId, Option<ValueId>)> {
        let mut found = Vec::new();
        let mut waiting = vec![(condition, is_true)];
        for _ in 0..MAX_PARTS {
            let Some((id, is_true)) = waiting.pop() else {
                break;
            };
            if !is_true {
                found.push((id, None));
            }
            let Value::Op { op, args } = self.value(id) else {
                continue;
            };
            match (op, &args[..], is_true) {
                (0x15, &[a], _) => waiting.push((a, !is_true)),
                // Neither is zero, or both are.
                (0x16, &[a, b], true) | (0x17, &[a, b], false) => {
                    waiting.extend([(a, is_true), (b, is_true)]);
                }
                (0x10, &[a, b], true) | (0x11, &[a, b], false) => {
                    found.push((a, Some(b)));
                }
                (0x10, &[a, b], false) | (0x11, &[a, b], true) => {
                    found.push((b, Some(a)));
                }
                (0x14, &[a, b], true) => found.extend([(a, Some(b)), (b, Some(a))]),
                _ => {}
            }
        }
        found
    }

    /// The operands of a sum, and of those that are sums. Empty if this is none.
    pub(super) fn addends(&self, whole: ValueId) -> Vec<ValueId> {
        let mut found = Vec::new();
        let mut waiting = vec![(whole, true)];
        for _ in 0..MAX_PARTS {
            let Some((id, is_whole)) = waiting.pop() else {
                return found;
            };
            match self.value(id) {
                Value::Op { op: 0x01, args } => waiting.extend(args.iter().map(|&a| (a, false))),
                _ if is_whole => {}
                _ => found.push(id),
            }
        }
        Vec::new()
    }

    /// For each value the first one that is the same number. What `SLOAD` gives twice for one slot is the same if
    /// nothing in between can write to storage.
    fn same_loads(&self) -> Vec<ValueId> {
        let mut first: BTreeMap<ValueId, ValueId> = BTreeMap::new();
        for block in &self.blocks {
            let mut loaded = BTreeMap::new();
            for effect in &block.effects {
                match (effect.op, effect.result) {
                    (0x54, Some(result)) => {
                        let known = *loaded.entry(effect.args[0]).or_insert(result);
                        if known != result {
                            first.insert(result, known);
                        }
                    }
                    (0x55 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa, _) => loaded.clear(),
                    _ => {}
                }
            }
        }
        let mut same: Vec<ValueId> = (0..self.values.len() as u32).map(ValueId).collect();
        if first.is_empty() {
            return same;
        }
        // Operands come before what uses them.
        let mut known: HashMap<(u8, Vec<ValueId>), ValueId> = HashMap::new();
        for (at, value) in self.values.iter().enumerate() {
            let id = ValueId(at as u32);
            same[at] = match value {
                Value::Op { op, args } => {
                    let args = args.iter().map(|arg| same[arg.0 as usize]).collect();
                    *known.entry((*op, args)).or_insert(id)
                }
                _ => first.get(&id).copied().unwrap_or(id),
            };
        }
        same
    }

    /// What this depends on and can change during a call, or `None` if that is too much.
    fn sources(&self, id: ValueId) -> Option<BTreeSet<ValueId>> {
        let mut found = BTreeSet::new();
        let mut waiting = vec![id];
        for _ in 0..MAX_OPERANDS {
            let Some(id) = waiting.pop() else {
                return Some(found);
            };
            match self.value(id) {
                Value::Op { args, .. } => waiting.extend(args),
                Value::Hash(data) => waiting.extend(data.iter().map(|piece| piece.value)),
                Value::Param { .. } | Value::Result { .. } | Value::Returned { .. } => {
                    found.insert(id);
                }
                Value::Const(_) | Value::Argument(_) | Value::ReturnAddress => {}
            }
        }
        None
    }
}
