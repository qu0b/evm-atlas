//! What a caller knows about an internal function that has returned, in terms of its arguments.
//!
//! solc encodes data in functions of their own: `abi_encode(p, x)` writes `x` behind `p` and returns where the
//! encoding ends. Without this, all of memory behind `p` would be unknown after that, and so would be the size.

use super::copy_loops::Copy;
use super::memory::{Address, Memory, Written};
use super::{Lifter, Piece, Value, ValueId, Values, signed};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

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

/// An expression over arguments. Operands are positions in this list, and the last value is the result. An `MLOAD`
/// gives what was in memory when the function was called.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Formula(Vec<Value>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Summary {
    /// What it returns, where that only depends on its arguments.
    results: Vec<Option<Formula>>,
    /// What memory certainly holds at the end: bytes of the value, as in `Piece`. No value is an `MLOAD`.
    contents: BTreeMap<Place, (Formula, u8, u8)>,
    /// The last copy that is still there: where it is, where its bytes were when the function was called, and how
    /// many there are. This only holds if nothing that the function wrote hit them there.
    copied: Option<[Formula; 3]>,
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
            copied: self.copied.clone().filter(|_| self.copied == other.copied),
            behind,
            written,
        }
    }
}

impl Values {
    /// The expression for `id`, if it is short and depends on nothing but arguments and what was in memory.
    fn formula(&self, id: ValueId) -> Option<Formula> {
        let mut list = Vec::new();
        self.collect(id, 0, &mut list)?;
        Some(Formula(list))
    }

    /// The same without loads. A free memory pointer that a function has moved is better loaded again than known as
    /// an expression, because then it only has to be shown once that it is one.
    fn formula_of_arguments(&self, id: ValueId) -> Option<Formula> {
        let formula = self.formula(id)?;
        let is_load = |value: &Value| matches!(value, Value::Op { op: 0x51, .. });
        (!formula.0.iter().any(is_load)).then_some(formula)
    }

    /// Append `id` behind its operands, and tell where.
    fn collect(&self, id: ValueId, depth: usize, list: &mut Vec<Value>) -> Option<ValueId> {
        if depth == MAX_DEPTH || list.len() == MAX_VALUES {
            return None;
        }
        let value = match self.get(id) {
            // What a function returned that was called here.
            Value::Returned { .. } => return self.collect(*self.same.get(&id)?, depth + 1, list),
            value @ (Value::Const(_) | Value::Deployed { .. } | Value::Argument(_)) => {
                value.clone()
            }
            Value::Op { op, args } => {
                let args = args.iter().map(|&arg| self.collect(arg, depth + 1, list));
                Value::Op {
                    op: *op,
                    args: args.collect::<Option<_>>()?,
                }
            }
            Value::Result { .. } if self.early.contains(&id) => Value::Op {
                op: 0x51,
                args: vec![self.collect(*self.loads.get(&id)?, depth + 1, list)?],
            },
            _ => return None,
        };
        if list.len() == MAX_VALUES {
            return None;
        }
        list.push(value);
        Some(ValueId(list.len() as u32 - 1))
    }

    /// The value of this expression for these arguments and this memory. `zero` stands for what was never written.
    /// If `is_start`, what is not known in memory is what was there when this function was called. No effect, edge,
    /// or piece may use a value that is made of such a load, see `Values::loaded`.
    fn evaluate(
        &mut self,
        formula: &Formula,
        args: &[ValueId],
        (zero, is_start): (Option<ValueId>, bool),
        memory: &Memory,
    ) -> Option<ValueId> {
        let mut found: Vec<ValueId> = Vec::with_capacity(formula.0.len());
        for value in &formula.0 {
            let id = match value {
                Value::Const(_) | Value::Deployed { .. } => self.id(value.clone()),
                Value::Argument(n) => args[*n],
                Value::Op { op: 0x51, args } => {
                    let from = found[args[0].0 as usize];
                    let at = self.address(from);
                    match self.word_at(at, zero, memory) {
                        Some(word) => word,
                        None if is_start => self.id(Value::Op {
                            op: 0x51,
                            args: vec![from],
                        }),
                        None => return None,
                    }
                }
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
            let content = values.formula_of_arguments(piece.value)?;
            let content = (content, piece.skip, piece.len);
            Some((values.place(at)?, content))
        });
        let contents: BTreeMap<_, _> = contents.take(MAX_PLACES).collect();
        let results = results.iter().map(|&id| values.formula(id)).collect();
        let copied = memory.copied().and_then(|(to, from, len)| {
            Some([
                values.formula(to)?,
                values.formula(from)?,
                values.formula(len)?,
            ])
        });
        self.work += contents.values().map(|(f, ..)| f.0.len()).sum::<usize>();
        Summary {
            results,
            contents,
            copied,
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
        // Its expressions are about memory as it was before.
        let zero = self.entry.is_none().then(|| self.values.constant([0; 32]));
        let is_start = self.entry.is_some() && memory.is_untouched();
        let contents = summary.contents.iter();
        let contents: Vec<_> = contents
            .map(|(at, (formula, ..))| {
                let known = (zero, false);
                (at, self.values.evaluate(formula, args, known, memory))
            })
            .collect();
        let mut evaluate = |formula: &Formula| {
            let known = (zero, is_start);
            self.values.evaluate(formula, args, known, memory)
        };
        let results = summary.results.iter();
        let results = results.map(|formula| evaluate(formula.as_ref()?)).collect();
        let copied = summary
            .copied
            .as_ref()
            .and_then(|[to, from, len]| Some((evaluate(to)?, evaluate(from)?, evaluate(len)?)));
        let copied = copied.map(|(to, from, len)| {
            let copy = Copy {
                len,
                data: Rc::new(self.data(from, len, memory)),
                source: Some(from),
            };
            (to, from, copy)
        });
        memory.overwrite(summary.written);
        for &(argument, offset, len) in &summary.behind {
            let at = self.behind(args[argument], offset);
            self.erase_at(at, len, is_zero, memory);
        }
        // Only now, because each of them holds after all writes. What is still there was not hit by any.
        if let Some((to, from, copy)) = copied
            && self.data(from, copy.len, memory) == *copy.data
        {
            self.place(to, copy, memory);
        }
        for (&(argument, offset), value) in contents {
            let (formula, skip, len) = &summary.contents[&(argument, offset)];
            self.work += formula.0.len();
            let base = match argument {
                Some(n) => args[n],
                None => self.values.constant([0; 32]),
            };
            let at = self.behind(base, offset);
            let target = self.target(at, Some(usize::from(*len)), is_zero);
            let at = self.values.address(at);
            let (skip, len) = (*skip, *len);
            // This may be something that was only loaded.
            if let Some(value) = value {
                memory.forget_at(target);
                memory.insert(at, target.range.0, Piece { value, skip, len });
            }
        }
        results
    }

    fn behind(&mut self, base: ValueId, offset: i64) -> ValueId {
        let offset = self.values.constant(signed(offset));
        self.values.op(0x01, vec![base, offset])
    }
}
