//! What a caller knows about an internal function that has returned, in terms of its arguments.
//!
//! solc encodes data in functions of their own: `abi_encode(p, x)` writes `x` behind `p` and returns where the
//! encoding ends. Without this, all of memory behind `p` would be unknown after that, and so would be the size.

use super::memory::{Address, Memory, Target, Written};
use super::{Lifter, Piece, Value, ValueId, Values, signed};
use std::collections::{BTreeMap, BTreeSet};

/// Operations and operands in one expression.
const MAX_VALUES: usize = 32;
/// Operands of operands in it.
const MAX_DEPTH: usize = 16;
/// Writes behind arguments, and pieces of memory that are passed on.
pub(super) const MAX_PLACES: usize = 64;

/// An argument plus a constant, or only a constant.
type Place = (Option<usize>, i64);

/// A write behind this argument, how far behind it, and of how many bytes if that is known.
pub(super) type Behind = (usize, i64, Option<usize>);

/// An expression over arguments. Operands are positions in this list, and the last value is the result.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Formula(Vec<Value>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Summary {
    /// What it returns, where that only depends on its arguments.
    results: Vec<Option<Formula>>,
    /// What memory certainly holds at the end: bytes of the value, as in `Piece`.
    contents: BTreeMap<Place, (Formula, u8, u8)>,
    /// All that it writes behind its arguments, on any path.
    behind: BTreeSet<Behind>,
    /// Everything else that it writes.
    written: Written,
}

impl Summary {
    /// What holds whichever of the two happens. Both have as many results.
    pub(super) fn join(&self, other: &Self) -> Self {
        let results = self.results.iter().zip(&other.results);
        let results = results.map(|(a, b)| a.clone().filter(|_| a == b));
        let contents = self.contents.iter();
        let contents = contents.filter(|(at, content)| other.contents.get(at) == Some(content));
        let mut behind = &self.behind | &other.behind;
        let mut written = self.written.join(other.written);
        if behind.len() > MAX_PLACES {
            behind.clear();
            written = Written::ANYWHERE;
        }
        Self {
            results: results.collect(),
            contents: contents
                .map(|(at, content)| (*at, content.clone()))
                .collect(),
            behind,
            written,
        }
    }
}

impl Values {
    /// The expression for `id`, if it is short and depends on nothing but arguments.
    fn formula(&self, id: ValueId) -> Option<Formula> {
        let mut list = Vec::new();
        self.collect(id, 0, &mut list)?;
        Some(Formula(list))
    }

    /// Append `id` behind its operands, and tell where.
    fn collect(&self, id: ValueId, depth: usize, list: &mut Vec<Value>) -> Option<ValueId> {
        if depth == MAX_DEPTH || list.len() == MAX_VALUES {
            return None;
        }
        let value = match self.get(id) {
            // What a function returned that was called here.
            Value::Returned { .. } => return self.collect(*self.same.get(&id)?, depth + 1, list),
            value @ (Value::Const(_) | Value::Argument(_)) => value.clone(),
            Value::Op { op, args } => {
                let args = args.iter().map(|&arg| self.collect(arg, depth + 1, list));
                Value::Op {
                    op: *op,
                    args: args.collect::<Option<_>>()?,
                }
            }
            _ => return None,
        };
        if list.len() == MAX_VALUES {
            return None;
        }
        list.push(value);
        Some(ValueId(list.len() as u32 - 1))
    }

    /// The value of this expression for these arguments.
    fn evaluate(&mut self, formula: &Formula, args: &[ValueId]) -> Option<ValueId> {
        let mut found: Vec<ValueId> = Vec::with_capacity(formula.0.len());
        for value in &formula.0 {
            let id = match value {
                Value::Const(word) => self.constant(*word),
                Value::Argument(n) => args[*n],
                Value::Op { op, args } => {
                    let args = args.iter().map(|arg| found[arg.0 as usize]);
                    let args = args.collect();
                    self.op(*op, args)
                }
                _ => return None,
            };
            found.push(id);
        }
        found.pop()
    }

    fn place(&self, (base, offset): Address) -> Option<Place> {
        match base.map(|base| self.get(base)) {
            None => Some((None, offset)),
            Some(Value::Argument(n)) => Some((Some(*n), offset)),
            Some(_) => None,
        }
    }
}

impl Lifter<'_> {
    /// What holds when this function returns `results`.
    pub(super) fn summary(&mut self, results: &[ValueId], memory: &Memory) -> Summary {
        self.work += results.len() + memory.size();
        let values = &self.values;
        let contents = memory.pieces().filter_map(|(at, piece)| {
            let content = (values.formula(piece.value)?, piece.skip, piece.len);
            Some((values.place(at)?, content))
        });
        let contents: BTreeMap<_, _> = contents.take(MAX_PLACES).collect();
        let results = results.iter().map(|&id| values.formula(id)).collect();
        self.work += contents.values().map(|(f, ..)| f.0.len()).sum::<usize>();
        Summary {
            results,
            contents,
            behind: memory.behind().clone(),
            written: memory.written(),
        }
    }

    /// Take into account what a function did that was called with `args`. Gives the results that are known.
    pub(super) fn apply(
        &mut self,
        summary: &Summary,
        args: &[ValueId],
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) -> Vec<Option<ValueId>> {
        memory.overwrite(summary.written);
        for &(argument, offset, len) in &summary.behind {
            let at = self.behind(args[argument], offset);
            let target: Target = self.target(at, len, is_zero);
            memory.erase(target);
        }
        // Only now, because each of them holds after all writes.
        for (&(argument, offset), (formula, skip, len)) in &summary.contents {
            self.work += formula.0.len();
            let base = match argument {
                Some(n) => args[n],
                None => self.values.constant([0; 32]),
            };
            let Some(value) = self.values.evaluate(formula, args) else {
                continue;
            };
            let at = self.behind(base, offset);
            let target = self.target(at, Some(usize::from(*len)), is_zero);
            let (skip, len) = (*skip, *len);
            let at = self.values.address(at);
            memory.insert(at, target.range.0, Piece { value, skip, len });
        }
        let results = summary.results.iter();
        let results = results.map(|formula| self.values.evaluate(formula.as_ref()?, args));
        results.collect()
    }

    fn behind(&mut self, base: ValueId, offset: i64) -> ValueId {
        let offset = self.values.constant(signed(offset));
        self.values.op(0x01, vec![base, offset])
    }
}
