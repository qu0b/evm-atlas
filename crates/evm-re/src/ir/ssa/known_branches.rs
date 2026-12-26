//! Branches whose outcome is known on an edge that leads to them.
//!
//! solc evaluates `a && b` to a value and then tests that value: where `a` is zero, it jumps to the test with
//! `a` still on the stack. Such an edge can go on to where the test leads. If only one other edge is left,
//! its block can end with the test itself, and what remains are the branches that the source has.
//!
//! Between two tests there can be a block that only passes the value on, as in `a && (b || c)`. Every edge to
//! such a block can go on behind it.

use super::{Edge, Exit, Function, Value, ValueId};

/// Pairs of assignments that are looked at. Hostile code can have many edges to each of many tests.
const MAX_WORK: usize = 1 << 20;
/// Operands that are looked at to find out what a value depends on.
const MAX_OPERANDS: usize = 64;

/// An edge by its block and its position among the edges of that block.
type EdgeId = (usize, usize);

/// The condition of a branch and whether it is zero.
type Known = (ValueId, bool);
type Assign = Vec<(ValueId, ValueId)>;

/// The constants that a tested value can be replaced with.
struct Flags {
    zero: ValueId,
    one: ValueId,
}

impl Function {
    /// Returns the new number of each block, or `usize::MAX` if it is gone, and how much was looked at.
    pub(super) fn follow_known_branches(&mut self) -> (Vec<usize>, usize) {
        let count = self.blocks.len();
        let mut incoming: Vec<Vec<EdgeId>> = vec![Vec::new(); count];
        for (from, block) in self.blocks.iter().enumerate() {
            for (side, edge) in block.exit.edges().enumerate() {
                incoming[edge.target].push((from, side));
            }
        }
        let flags = Flags {
            zero: self.constant(0),
            one: self.constant(1),
        };
        let mut work = 0;
        // Edges only move on to later blocks or to the start of a loop, so one pass finds all of them.
        for test in 1..count {
            // Going past the start of a loop would give the loop a second entry.
            let is_loop = incoming[test].iter().any(|&(from, _)| from >= test);
            let block = &self.blocks[test];
            if is_loop
                || !block.effects.is_empty()
                || !matches!(block.exit, Exit::Goto(_) | Exit::Branch { .. })
            {
                continue;
            }
            // What finds out a value for a later test, like `b` in `a && b`, stays a block.
            let passes_on = |(_, new): &(ValueId, ValueId)| match self.value(*new) {
                Value::Const(_) => true,
                Value::Param { block, .. } => *block == test,
                _ => false,
            };
            if matches!(&block.exit, Exit::Goto(next) if !next.assign.iter().all(passes_on)) {
                continue;
            }
            let mut left = Vec::new();
            for id in std::mem::take(&mut incoming[test]) {
                let behind = self.blocks[test].exit.edges().map(|e| e.assign.len() + 1);
                work += (self.edge(id).assign.len() + 1) * behind.sum::<usize>();
                if work > MAX_WORK {
                    return (self.renumber(), work);
                }
                match self.beyond(id, test, &flags) {
                    Some(edge) => {
                        incoming[edge.target].push(id);
                        *self.edge_mut(id) = edge;
                    }
                    None => left.push(id),
                }
            }
            if let [(from, _)] = left[..]
                && let Some(exit) = self.with_test(from, test, &flags)
            {
                for (side, edge) in exit.edges().enumerate() {
                    incoming[edge.target].push((from, side));
                }
                self.blocks[from].exit = exit;
                left.clear();
            }
            if left.is_empty() {
                // Nothing leads here any more, so what this block leads to has a way in less.
                for edge in self.blocks[test].exit.edges() {
                    incoming[edge.target].retain(|&(from, _)| from != test);
                }
            }
            incoming[test] = left;
        }
        (self.renumber(), work)
    }

    fn constant(&mut self, number: usize) -> ValueId {
        let value = Value::Const(super::word(number));
        let known = self.values.iter().position(|known| *known == value);
        let at = known.unwrap_or_else(|| {
            self.values.push(value);
            self.values.len() - 1
        });
        ValueId(at as u32)
    }

    fn edge(&self, (from, side): EdgeId) -> &Edge {
        let edge = self.blocks[from].exit.edges().nth(side);
        edge.expect("edges keep their position")
    }

    fn edge_mut(&mut self, (from, side): EdgeId) -> &mut Edge {
        let edge = self.blocks[from].exit.edges_mut().nth(side);
        edge.expect("edges keep their position")
    }

    /// `id` without the `ISZERO` around it, and whether their number is odd.
    pub(in crate::ir) fn tested(&self, mut id: ValueId) -> (ValueId, bool) {
        let mut is_inverted = false;
        for _ in 0..MAX_OPERANDS {
            let Value::Op { op: 0x15, args } = self.value(id) else {
                break;
            };
            id = args[0];
            is_inverted = !is_inverted;
        }
        (id, is_inverted)
    }

    /// Whether `id` is zero, if it is a constant or `known` says it.
    fn is_zero(&self, id: ValueId, known: Option<Known>) -> Option<bool> {
        if let Value::Const(word) = self.value(id) {
            return Some(*word == [0; 32]);
        }
        let (condition, condition_is_zero) = known?;
        let ((id, is_inverted), (tested, around)) = (self.tested(id), self.tested(condition));
        (id == tested).then_some(condition_is_zero ^ around ^ is_inverted)
    }

    /// What the edge sets, with constants for flags that `known` tells.
    fn assigned(&self, edge: &Edge, known: Option<Known>, flags: &Flags) -> Assign {
        let new = |id: ValueId| {
            let is_flag = matches!(
                self.value(id),
                Value::Op {
                    op: 0x10..=0x15,
                    ..
                }
            );
            match self.is_zero(id, known) {
                Some(true) => flags.zero,
                Some(false) if is_flag => flags.one,
                _ => id,
            }
        };
        let assign = edge.assign.iter();
        assign.map(|&(param, id)| (param, new(id))).collect()
    }

    /// Where the edge `id` leads behind `test`, if that only depends on what is known there.
    fn beyond(&self, id: EdgeId, test: usize, flags: &Flags) -> Option<Edge> {
        let edge = self.edge(id);
        let known = match self.blocks[id.0].exit {
            Exit::Branch { condition, .. } => Some((condition, id.1 == 1)),
            _ => None,
        };
        let next = match &self.blocks[test].exit {
            Exit::Goto(next) => next,
            Exit::Branch {
                condition,
                then,
                otherwise,
            } => {
                let (tested, is_inverted) = self.tested(*condition);
                let tested = new_value(&edge.assign, tested)?;
                if self.is_zero(tested, known)? ^ is_inverted {
                    otherwise
                } else {
                    then
                }
            }
            _ => return None,
        };
        self.joined(self.assigned(edge, known, flags), next)
    }

    /// The end of `from`, which goes to `test` and nowhere else, with the branch there.
    fn with_test(&self, from: usize, test: usize, flags: &Flags) -> Option<Exit> {
        let (
            Exit::Goto(edge),
            Exit::Branch {
                condition,
                then,
                otherwise,
            },
        ) = (&self.blocks[from].exit, &self.blocks[test].exit)
        else {
            return None;
        };
        let (tested, is_inverted) = self.tested(*condition);
        let (condition, arms) = match new_value(&edge.assign, tested) {
            Some(new) if is_inverted => (new, [otherwise, then]),
            Some(new) => (new, [then, otherwise]),
            None if self.depends_on(*condition, &edge.assign) => return None,
            None => (*condition, [then, otherwise]),
        };
        let arm = |next, is_zero| {
            let known = Some((condition, is_zero));
            self.joined(self.assigned(edge, known, flags), next)
        };
        Some(Exit::Branch {
            condition,
            then: arm(arms[0], false)?,
            otherwise: arm(arms[1], true)?,
        })
    }

    /// `next` for a way to its block that sets `assign`. That is still needed, because the code behind can use it.
    fn joined(&self, assign: Assign, next: &Edge) -> Option<Edge> {
        let mut all = assign.clone();
        for &(param, id) in &next.assign {
            let new = new_value(&assign, id);
            if new.is_none() && self.depends_on(id, &assign) {
                return None;
            }
            all.push((param, new.unwrap_or(id)));
        }
        Some(Edge {
            target: next.target,
            assign: all,
        })
    }

    /// Whether `id` may change with `assign`.
    fn depends_on(&self, id: ValueId, assign: &Assign) -> bool {
        let mut left = vec![id];
        for _ in 0..MAX_OPERANDS {
            let Some(id) = left.pop() else {
                return false;
            };
            match self.value(id) {
                Value::Op { args, .. } => left.extend(args),
                Value::Hash(data) => left.extend(data.iter().map(|piece| piece.value)),
                Value::Param { .. } if new_value(assign, id).is_some() => return true,
                _ => {}
            }
        }
        true
    }

    /// Remove the blocks that nothing leads to any more.
    fn renumber(&mut self) -> Vec<usize> {
        let mut is_reached = vec![false; self.blocks.len()];
        let mut found = vec![0];
        while let Some(block) = found.pop() {
            if !std::mem::replace(&mut is_reached[block], true) {
                found.extend(self.blocks[block].exit.edges().map(|edge| edge.target));
            }
        }
        let mut left = 0;
        let numbers = is_reached.iter().map(|&is_reached| {
            left += usize::from(is_reached);
            left - usize::from(is_reached)
        });
        let numbers: Vec<usize> = numbers.collect();
        let mut kept = is_reached.iter();
        self.blocks.retain(|_| kept.next() == Some(&true));
        for edge in self.blocks.iter_mut().flat_map(|b| b.exit.edges_mut()) {
            edge.target = numbers[edge.target];
        }
        self.number_values(&numbers);
        let kept = numbers.into_iter().zip(is_reached);
        kept.map(|(number, is_reached)| if is_reached { number } else { usize::MAX })
            .collect()
    }
}

fn new_value(assign: &[(ValueId, ValueId)], id: ValueId) -> Option<ValueId> {
    let mut found = assign.iter().filter(|(param, _)| *param == id);
    found.next().map(|&(_, new)| new)
}
