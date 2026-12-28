//! What a caller knows about an internal function that has returned, in terms of its arguments.
//!
//! solc encodes data in functions of their own: `abi_encode(p, x)` writes `x` behind `p` and returns where the
//! encoding ends. Without this, all of memory would be unknown after that, and so would be the size.
//!
//! An expression counts only if it is right for every call. It consists of arguments, of what does not change during a
//! transaction, and of words that were in memory when the function was called.

use super::memory::{Address, Memory, Writes};
use super::{Lifter, Piece, Value, ValueId, Values, signed};
use std::collections::BTreeMap;

/// Operations and operands in one expression.
const MAX_VALUES: usize = 32;
/// Operands of operands in it.
const MAX_DEPTH: usize = 16;
/// Pieces of memory that are passed on.
const MAX_PIECES: usize = 64;
/// Some operations take as long as eight others.
const OPERATION_WORK: usize = 8;

/// An argument plus a constant, or only a constant.
type Place = (Option<usize>, i64);

/// An expression over arguments. Operands are positions in this list, and the last value is the result. An `MLOAD`
/// gives what was in memory when the function was called.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Formula(Vec<Value>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Summary {
    /// What it returns, as far as there is an expression for it.
    results: Vec<Option<Formula>>,
    /// What memory certainly holds at the end: bytes of the value, as in `Piece`.
    contents: BTreeMap<Place, (Formula, u8, u8)>,
    written: Writes,
}

impl Summary {
    /// How many items it returns.
    pub(super) fn count(&self) -> usize {
        self.results.len()
    }

    /// Forget what does not hold in `other` as well, which has as many results.
    pub(super) fn join(&mut self, other: &Self) {
        for (own, other) in self.results.iter_mut().zip(&other.results) {
            if own != other {
                *own = None;
            }
        }
        self.contents
            .retain(|at, content| other.contents.get(at) == Some(content));
        self.written.join(&other.written);
    }
}

impl Values {
    /// What callers have to know about a function that returns `results` and leaves `memory`. Only right once nothing
    /// in the function is run again, because a loop can change what `early` says without changing `memory`.
    pub(super) fn summary(
        &self,
        results: &[ValueId],
        memory: &Memory,
        work: &mut usize,
    ) -> Summary {
        *work += memory.size();
        let results = results.iter().map(|&id| self.formula(id, work)).collect();
        let contents = memory.pieces().filter_map(|(at, piece)| {
            let place = self.place(at)?;
            Some((
                place,
                (self.formula(piece.value, work)?, piece.skip, piece.len),
            ))
        });
        Summary {
            results,
            contents: contents.take(MAX_PIECES).collect(),
            written: memory.written().clone(),
        }
    }

    fn place(&self, (base, offset): Address) -> Option<Place> {
        match base.map(|base| self.get(base)) {
            None => Some((None, offset)),
            Some(Value::Argument(n)) => Some((Some(*n), offset)),
            Some(_) => None,
        }
    }

    /// The expression for `id`, if there is a short one.
    fn formula(&self, id: ValueId, work: &mut usize) -> Option<Formula> {
        let mut list = Vec::new();
        let found = self.collect(id, 0, &mut list);
        *work += 1 + list.len();
        found.map(|_| Formula(list))
    }

    /// Append `id` behind its operands, and tell where.
    fn collect(&self, id: ValueId, depth: usize, list: &mut Vec<Value>) -> Option<ValueId> {
        if depth == MAX_DEPTH {
            return None;
        }
        let value = match self.get(id) {
            // Of a function that was called here.
            Value::Returned { .. } => return self.collect(*self.same.get(&id)?, depth + 1, list),
            value @ (Value::Const(_) | Value::Argument(_)) => value.clone(),
            Value::Op { op, args } => {
                let args = args.iter().map(|&arg| self.collect(arg, depth + 1, list));
                Value::Op {
                    op: *op,
                    args: args.collect::<Option<_>>()?,
                }
            }
            Value::Result { .. } => Value::Op {
                op: 0x51,
                args: vec![self.collect(*self.early.get(&id)?, depth + 1, list)?],
            },
            _ => return None,
        };
        if list.len() == MAX_VALUES {
            return None;
        }
        list.push(value);
        Some(ValueId(list.len() as u32 - 1))
    }
}

impl Lifter<'_> {
    /// Take into account what a function did that was called with `args`. Gives the results that are known.
    pub(super) fn apply(
        &mut self,
        summary: &Summary,
        args: &[ValueId],
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) -> Vec<Option<ValueId>> {
        // All expressions are about memory as it was before.
        let mut evaluate = |formula: &Formula| self.evaluate(formula, args, memory);
        let results = summary.results.iter();
        let results = results.map(|formula| evaluate(formula.as_ref()?)).collect();
        let contents = summary.contents.values();
        let contents: Vec<_> = contents.map(|(formula, ..)| evaluate(formula)).collect();
        memory.overwrite(&summary.written);
        for &(argument, offset, len) in summary.written.behind() {
            let at = self.behind(args[argument], offset);
            self.write_behind(at, len, is_zero, memory);
        }
        // Only now, because each of them holds after all writes.
        for ((place, &(_, skip, len)), value) in summary.contents.iter().zip(contents) {
            let Some(value) = value else {
                continue;
            };
            let base = match place.0 {
                Some(argument) => args[argument],
                None => self.values.constant([0; 32]),
            };
            let at = self.behind(base, place.1);
            self.learn_piece(at, Piece { value, skip, len }, is_zero, memory);
        }
        results
    }

    fn behind(&mut self, base: ValueId, offset: i64) -> ValueId {
        let offset = self.values.constant(signed(offset));
        self.values.op(0x01, vec![base, offset])
    }

    /// The value of this expression for these arguments, if all words that it needs are known in this memory.
    fn evaluate(
        &mut self,
        formula: &Formula,
        args: &[ValueId],
        memory: &Memory,
    ) -> Option<ValueId> {
        self.work += OPERATION_WORK * formula.0.len();
        let mut found: Vec<ValueId> = Vec::with_capacity(formula.0.len());
        for value in &formula.0 {
            let operand = |id: &ValueId| found[id.0 as usize];
            let id = match value {
                Value::Const(word) => self.values.constant(*word),
                Value::Argument(n) => args[*n],
                Value::Op { op: 0x51, args } => self.word_at(operand(&args[0]), memory)?,
                Value::Op { op, args } => {
                    let args = args.iter().map(operand).collect();
                    self.values.op(*op, args)
                }
                _ => return None,
            };
            found.push(id);
        }
        found.pop()
    }
}
