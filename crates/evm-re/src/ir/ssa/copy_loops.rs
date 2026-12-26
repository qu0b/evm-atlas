//! Loops that copy memory word by word, as solc writes them where there is no `MCOPY`:
//!
//! ```text
//! for (i = 0; i < size; i += 32) { mstore(to + i, mload(from + i)) }
//!
//! while (size >= 32) { mstore(to, mload(from)); to += 32; from += 32; size -= 32 }
//! mask = 256 ** (32 - size) - 1
//! mstore(to, (mload(from) & ~mask) | (mload(to) & mask))
//! ```
//!
//! What such a loop writes is what was at `from`, so if that is known, it is known at `to` as well.
//!
//! This is an induction over the turns of a loop. A block whose parameters change by 32 with each turn is taken
//! for the start of such a loop: when it has run n times, the first n words are copied. Each way back to it has to
//! show that one more word was copied and nothing else was written, and `unproven_loops` looks at that when
//! nothing changes any more. A block that fails is never tried again.

use super::memory::Memory;
use super::{Data, LiftError, Lifter, Rest, State, Value, ValueId, Values, number};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Expressions that are looked at to find out where a value comes from.
const MAX_LEAVES: usize = 256;

/// A loop that copies, seen from inside, or behind it until its last word is complete.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Copying {
    /// The block where each turn starts.
    header: usize,
    /// Parameters of that block, what they were when the loop was entered, and what each turn adds to them.
    steps: BTreeMap<ValueId, (ValueId, i64)>,
    /// What each turn copies. `None` until one was seen.
    stored: Option<Stored>,
    /// Whether the function had written nothing when the loop was entered.
    is_untouched: bool,
    /// Whether this turn has copied its word.
    is_done: bool,
    /// What was read, if only the last bytes are missing, which are less than a word.
    rest: Option<Rc<Data>>,
}

/// The first addresses. Without `from`, it is not known what was there.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Stored {
    to: ValueId,
    from: Option<ValueId>,
}

/// What was copied in all: how many bytes, and what they are.
pub(super) struct Copy {
    pub(super) len: ValueId,
    pub(super) data: Rc<Data>,
    /// Where they were when the function was called, if they are still the same.
    pub(super) source: Option<ValueId>,
}

/// What an `MSTORE` does for the loop around it or in front of it.
pub(super) enum Store {
    /// It copies the next word to somewhere behind this address.
    Word(ValueId),
    /// It copies the last bytes. With them, all are there.
    Last(ValueId, Copy),
}

impl Values {
    /// Where this address was in the first turn, if each one adds 32 to it.
    fn first(&mut self, copying: &Copying, id: ValueId) -> Option<ValueId> {
        let (base, offset) = self.address(id);
        let base = base?;
        let (other, by) = match copying.steps.get(&base) {
            Some(&(start, 32)) => (start, 0),
            Some(_) => return None,
            None => {
                let Value::Op { op: 0x01, args } = self.get(base) else {
                    return None;
                };
                let mut ways = [(args[0], args[1]), (args[1], args[0])].into_iter();
                ways.find_map(|(counter, other)| {
                    let (counter, by) = self.address(counter);
                    match copying.steps.get(&counter?) {
                        Some(&(start, 32)) => match self.address(start) {
                            (None, start) => Some((other, start + by)),
                            _ => None,
                        },
                        _ => None,
                    }
                })?
            }
        };
        let offset = self.constant(super::signed(offset + by));
        Some(self.op(0x01, vec![offset, other]))
    }

    /// How many bytes were left when the loop was entered, if this is how many are left now.
    fn all_left(&self, copying: &Copying, id: ValueId) -> Option<ValueId> {
        match copying.steps.get(&id) {
            Some(&(all, -32)) => Some(all),
            _ => None,
        }
    }

    /// The operands in the order in which `f` takes them.
    pub(super) fn either<T>(
        &self,
        op: u8,
        id: ValueId,
        f: impl Fn(ValueId, ValueId) -> Option<T>,
    ) -> Option<T> {
        match self.get(id) {
            Value::Op { op: own, args } if *own == op => {
                f(args[0], args[1]).or_else(|| f(args[1], args[0]))
            }
            _ => None,
        }
    }

    /// The two values and the number of bytes if this is the first `n` bytes of one and then the other one:
    /// `(new & ~mask) | (old & mask)` with `mask = 256 ** (32 - n) - 1`.
    fn spliced(&self, id: ValueId) -> Option<(ValueId, ValueId, ValueId)> {
        let is = |id: ValueId, n: usize| self.as_const(id).and_then(number) == Some(n);
        // Subtracting 1 can be adding -1.
        let count = |mask: ValueId| {
            let (power, -1) = self.address(mask) else {
                return None;
            };
            let Value::Op { op: 0x0a, args } = self.get(power?) else {
                return None;
            };
            let Value::Op {
                op: 0x03,
                args: left,
            } = self.get(args[1])
            else {
                return None;
            };
            (is(args[0], 256) && is(left[0], 32)).then_some(left[1])
        };
        self.either(0x17, id, |new, old| {
            let (new, mask) = self.either(0x16, new, |new, not| match self.get(not) {
                Value::Op { op: 0x19, args } => Some((new, args[0])),
                _ => None,
            })?;
            let old = self.either(0x16, old, |old, same| (same == mask).then_some(old))?;
            Some((new, old, count(mask)?))
        })
    }

    /// The same for a constant mask, or for constant bytes in front: `n` bytes of the first value, and what follows
    /// of the second one. solc puts a selector in front of a word like this.
    pub(super) fn joined_bytes(&self, id: ValueId) -> Option<(ValueId, ValueId, u8)> {
        let masked =
            |id: ValueId| self.either(0x16, id, |value, mask| Some((value, *self.as_const(mask)?)));
        self.either(0x17, id, |new, old| {
            let (old, last) = masked(old)?;
            let count = last.iter().take_while(|&&byte| byte == 0).count();
            let is_filled = |bytes: &[u8], with: u8| bytes.iter().all(|&byte| byte == with);
            let new = match self.as_const(new) {
                Some(word) => is_filled(&word[count..], 0).then_some(new)?,
                None => {
                    let (new, first) = masked(new)?;
                    let is_first =
                        is_filled(&first[..count], 0xff) && is_filled(&first[count..], 0);
                    is_first.then_some(new)?
                }
            };
            let is_split = is_filled(&last[count..], 0xff) && (1..32).contains(&count);
            is_split.then_some((new, old, count as u8))
        })
    }
}

impl Lifter<'_> {
    /// What is known when `block` starts a turn, if it may be the start of a loop that copies.
    pub(super) fn copying_at(&self, block: usize, stack: &[ValueId]) -> Option<Rc<Copying>> {
        let draft = &self.blocks[block];
        if draft.copies_nothing || draft.incoming.len() < 2 {
            return None;
        }
        let entered = draft.incoming.get(&draft.first?)?;
        let others = draft.incoming.iter();
        let others = others.filter(|(edge, _)| Some(**edge) != draft.first);
        let others: Vec<&State> = others.map(|(_, state)| state).collect();
        let mut steps = BTreeMap::new();
        for (index, &param) in stack.iter().enumerate() {
            if *self.values.get(param) != (Value::Param { block, index }) {
                continue;
            }
            let start = entered.stack[index];
            let step = |state: &&State| {
                let (base, to) = self.values.address(state.stack[index]);
                let (first, from) = self.values.address(start);
                match base {
                    Some(base) if base == param => Some(to),
                    // From the first turn, which started with other values.
                    _ if base == first => Some(to - from),
                    _ => None,
                }
            };
            let by = others.first().and_then(step);
            if let Some(by @ (32 | -32)) = by
                && others.iter().all(|state| step(state) == Some(by))
            {
                steps.insert(param, (start, by));
            }
        }
        if steps.is_empty() {
            return None;
        }
        let known = others.iter().filter_map(|state| state.copying.as_ref());
        let mut known = known.filter(|copying| copying.header == block && copying.is_done);
        Some(Rc::new(Copying {
            header: block,
            steps,
            stored: known.next().and_then(|copying| copying.stored),
            is_untouched: self.entry.is_some() && entered.memory.is_untouched(),
            is_done: false,
            rest: None,
        }))
    }

    /// Blocks that were taken for the start of a loop that copies, but are none.
    pub(super) fn unproven_loops(&mut self) -> Result<Vec<usize>, LiftError> {
        let mut found = Vec::new();
        for block in 0..self.blocks.len() {
            let copying = self.blocks[block].entry.copying.clone();
            let copying = copying.filter(|copying| copying.header == block && !copying.is_done);
            // Behind the loop, the last turn may still be known where another one starts.
            if let Some(copying) = copying
                && !self.blocks[block].incoming.is_empty()
                && !self.is_proven(block, &copying)?
            {
                found.push(block);
            }
        }
        Ok(found)
    }

    fn is_proven(&mut self, header: usize, copying: &Copying) -> Result<bool, LiftError> {
        let draft = &self.blocks[header];
        let Some(stored) = copying.stored else {
            return Ok(false);
        };
        let Some(first) = draft.first else {
            return Ok(false);
        };
        for (edge, state) in &draft.incoming {
            let holds =
                draft
                    .entry
                    .stack
                    .iter()
                    .zip(&state.stack)
                    .all(|(param, &new)| match copying.steps.get(param) {
                        Some(&(start, _)) if *edge == first => new == start,
                        Some(&(_, by)) => self.values.address(new) == (Some(*param), by),
                        None => true,
                    });
            let copied = state.copying.as_ref().is_some_and(|own| {
                own.header == header
                    && own.is_done
                    && own.stored == Some(stored)
                    && own.steps == copying.steps
            });
            if !holds || (*edge != first && !copied) {
                return Ok(false);
            }
        }
        // All blocks of the loop: those that lead back without passing its start.
        let mut inside = BTreeSet::from([header]);
        let ways_back = draft.incoming.keys().filter(|edge| **edge != first);
        let mut waiting: Vec<usize> = ways_back.map(|edge| edge.0).collect();
        let mut work = 0;
        while let Some(block) = waiting.pop() {
            if inside.insert(block) {
                let Some(draft) = self.blocks.get(block) else {
                    // The start of the function.
                    return Ok(false);
                };
                work += 1 + draft.incoming.len();
                waiting.extend(draft.incoming.keys().map(|edge| edge.0));
            }
        }
        self.spend(work)?;
        // A value from within the loop would be another one in each turn.
        let mut waiting: Vec<ValueId> = copying.steps.values().map(|&(start, _)| start).collect();
        waiting.push(stored.to);
        waiting.extend(stored.from);
        let mut seen = BTreeSet::new();
        while let Some(id) = waiting.pop() {
            if !seen.insert(id) {
                continue;
            }
            if seen.len() > MAX_LEAVES {
                return Ok(false);
            }
            match self.values.get(id) {
                Value::Op { args, .. } => waiting.extend(args),
                Value::Hash(pieces) => waiting.extend(pieces.iter().map(|piece| piece.value)),
                Value::Param { block, .. }
                | Value::Result { block, .. }
                | Value::Returned { block, .. } => {
                    if inside.contains(block) {
                        return Ok(false);
                    }
                }
                Value::Const(_) | Value::Argument(_) | Value::ReturnAddress => {}
            }
        }
        Ok(true)
    }

    /// Go on where `tested` is zero or not. If that ends the loop, all of it is copied, or all but the last bytes.
    pub(super) fn leave_loop(
        &mut self,
        state: &mut State,
        tested: ValueId,
        is_zero: bool,
        is_first: bool,
    ) {
        let Some(copying) = state.copying.clone() else {
            return;
        };
        // Only where the turn starts, memory is as it was on each way there.
        let is_start = is_first && copying.header == self.here.0 && !copying.is_done;
        let (Some(stored), true) = (copying.stored, is_start) else {
            return;
        };
        let (
            Some(from),
            Value::Op {
                op: op @ (0x10 | 0x11),
                args,
            },
        ) = (stored.from, self.values.get(tested))
        else {
            return;
        };
        let (less, more) = if *op == 0x10 {
            (args[0], args[1])
        } else {
            (args[1], args[0])
        };
        let is = |id: ValueId, n: usize| self.values.as_const(id).and_then(number) == Some(n);
        if is_zero
            && let Some(&(start, 32)) = copying.steps.get(&less)
            && is(start, 0)
        {
            let data = self.data(from, more, &state.memory);
            state.copying = None;
            let copy = Copy {
                len: more,
                data: Rc::new(data),
                source: copying.is_untouched.then_some(from),
            };
            self.place(stored.to, copy, &mut state.memory);
            return;
        }
        let left = if is_zero && is(less, 31) {
            more
        } else if !is_zero && is(more, 32) {
            less
        } else {
            return;
        };
        if let Some(all) = self.values.all_left(&copying, left) {
            let rest = Some(Rc::new(self.data(from, all, &state.memory)));
            state.copying = Some(Rc::new(Copying {
                rest,
                ..(*copying).clone()
            }));
        }
    }

    /// What storing `value` at `at` does for the loop that copies, if it is a part of one.
    pub(super) fn loop_store(
        &mut self,
        copying: &Copying,
        at: ValueId,
        value: ValueId,
    ) -> Option<Store> {
        if copying.is_done {
            return None;
        }
        let to = self.values.first(copying, at)?;
        // Where the word was loaded, if that was in this turn.
        let source = |lifter: &Self, value: ValueId| match lifter.values.get(value) {
            Value::Result { block, .. } if *block == lifter.here.0 => {
                lifter.values.loads.get(&value).copied()
            }
            _ => None,
        };
        let Some(data) = &copying.rest else {
            return Some(Store::Word(to));
        };
        let stored = copying.stored.filter(|stored| stored.to == to)?;
        let (new, old, left) = self.values.spliced(value)?;
        let all = self.values.all_left(copying, left)?;
        let new = source(self, new)?;
        let old = source(self, old)?;
        let is_same = self.values.address(old) == self.values.address(at)
            && self.values.first(copying, new) == stored.from;
        let copy = Copy {
            len: all,
            data: data.clone(),
            source: stored.from.filter(|_| copying.is_untouched),
        };
        is_same.then_some(Store::Last(to, copy))
    }

    /// The same loop when this turn has copied `value`.
    pub(super) fn next_word(
        &mut self,
        copying: &Copying,
        to: ValueId,
        value: ValueId,
        is_hit: bool,
    ) -> Option<Rc<Copying>> {
        let from = match self.values.get(value) {
            Value::Result { block, .. } if *block == self.here.0 => {
                self.values.loads.get(&value).copied()
            }
            _ => None,
        };
        let from = from.and_then(|from| self.values.first(copying, from));
        let stored = Some(Stored {
            to,
            from: from.filter(|_| !is_hit),
        });
        Some(Rc::new(Copying {
            stored,
            is_done: true,
            ..copying.clone()
        }))
    }

    /// The address in memory that the loop copies from.
    pub(super) fn copied_from(&mut self, copying: &Copying, value: ValueId) -> Option<ValueId> {
        let from = self.values.loads.get(&value).copied()?;
        self.values.first(copying, from)
    }

    /// From now on, this copy is at `to`. What was there has to be erased.
    pub(super) fn place(&mut self, to: ValueId, copy: Copy, memory: &mut Memory) {
        let lowest = self.range(to, &BTreeMap::new()).0;
        self.work += copy.data.pieces.len();
        let is_constant = self.values.as_const(copy.len).is_some();
        if let Some(pieces) = copy.data.whole().filter(|_| is_constant) {
            memory.insert_all(self.values.address(to), lowest, pieces);
        } else if !copy.data.pieces.is_empty()
            || copy.data.rest != Rest::Unknown
            || copy.source.is_some()
        {
            memory.keep(self.values.address(to), to, lowest, copy);
        }
    }
}
