//! Nested statements instead of jumps, for the blocks of a `Function`.
//!
//! Follows N. Ramsey, "Beyond Relooper" (ICFP 2022): a block that several edges lead to is placed behind
//! a labeled statement around its immediate dominator, and every edge to it leaves that statement. This
//! gives nested statements for every graph whose loops have one entry, without copying code and without
//! variables that hold a state. Code behind a loop is placed behind it, not in it.

use super::ssa::{Edge, Exit, Function, ValueId};
use std::fmt;

/// Labels, loops, and branches around a statement. Bounds the recursion here and in what walks the result.
const MAX_DEPTH: usize = 100;
/// `if` statements in each other that `fall_through` makes. Without them the result has a `Leave` more.
const MAX_ELSE_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// The effects of this block of the function, the call that follows them, and what it returns or reverts
    /// with, if it ends there.
    Run(usize),
    /// Set the first of each pair to the second. All are read before any is written.
    Assign(Vec<(ValueId, ValueId)>),
    /// `then` runs if `condition` is not zero.
    If {
        condition: ValueId,
        then: Vec<Statement>,
        otherwise: Vec<Statement>,
    },
    /// Repeats forever, until something in it leaves it. Named after its first block.
    Loop { block: usize, body: Vec<Statement> },
    /// Go on with the next turn of this loop.
    Continue(usize),
    /// Only serves as a target for `Leave`. Named after the block that follows it.
    Labeled { next: usize, body: Vec<Statement> },
    /// Go on behind the statement with this name.
    Leave(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructureError {
    /// This block starts a loop that can also be entered elsewhere.
    SeveralEntries(usize),
    TooDeep,
}

impl fmt::Display for StructureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StructureError::SeveralEntries(block) => {
                write!(f, "the loop at block {block} has several entries")
            }
            StructureError::TooDeep => write!(f, "statements are nested too deeply"),
        }
    }
}

impl std::error::Error for StructureError {}

pub fn structure(function: &Function) -> Result<Vec<Statement>, StructureError> {
    let graph = Graph::new(function)?;
    let mut writer = Writer {
        function,
        graph: &graph,
        leaves: vec![0; function.blocks.len()],
    };
    let mut out = Vec::new();
    writer.block(0, &mut out, 0)?;
    Ok(out)
}

struct Graph {
    is_loop: Vec<bool>,
    /// Blocks that are placed behind a statement around this one, in the order of the function.
    behind: Vec<Vec<usize>>,
    /// The same for the statement around the loop that starts here.
    behind_loop: Vec<Vec<usize>>,
    is_behind: Vec<bool>,
    /// Blocks that are written where the only edge to this one is, including it.
    size: Vec<usize>,
}

impl Graph {
    fn new(function: &Function) -> Result<Self, StructureError> {
        let count = function.blocks.len();
        let mut before: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (from, block) in function.blocks.iter().enumerate() {
            for edge in block.exit.edges() {
                before[edge.target].push(from);
            }
        }
        // Cooper, Harvey, Kennedy: "A Simple, Fast Dominance Algorithm". One pass is enough without
        // loops, and edges that close loops with one entry change nothing.
        let mut dominator = vec![0; count];
        for block in 1..count {
            let forward = before[block].iter().copied().filter(|&from| from < block);
            dominator[block] = forward
                .reduce(|mut a, mut b| {
                    while a != b {
                        if a > b {
                            a = dominator[a];
                        } else {
                            b = dominator[b];
                        }
                    }
                    a
                })
                .unwrap_or(0);
        }
        let dominates = |a: usize, mut b: usize| {
            while b > a {
                b = dominator[b];
            }
            a == b
        };
        let mut is_loop = vec![false; count];
        for (block, before) in before.iter().enumerate() {
            for &from in before.iter().filter(|&&from| from >= block) {
                if !dominates(block, from) {
                    return Err(StructureError::SeveralEntries(block));
                }
                is_loop[block] = true;
            }
        }
        let around = loops_around(&before, &is_loop);
        let loops = |block: usize| -> Vec<usize> {
            let own = is_loop[block].then_some(block);
            let loops = std::iter::successors(own.or(around[block]), |&outer| around[outer]);
            loops.take(MAX_DEPTH + 1).collect()
        };

        let mut behind = vec![Vec::new(); count];
        let mut behind_loop = vec![Vec::new(); count];
        let mut is_behind = vec![false; count];
        let mut size = vec![1; count];
        for block in (1..count).rev() {
            let dominator = dominator[block];
            let around = loops(block);
            if around.len() > MAX_DEPTH {
                return Err(StructureError::TooDeep);
            }
            // The outermost loop that is left on the way here. Loops start at smaller numbers further out.
            let is_left = |outer: &usize| around.binary_search_by(|a| outer.cmp(a)).is_err();
            let left = loops(dominator).into_iter().take_while(is_left).last();
            let edges = before[block].iter().filter(|&&from| from < block).count();
            // `if (..) revert(..);` in a loop is better than a jump to it.
            let fails = matches!(
                function.blocks[block].exit,
                Exit::Halt {
                    op: 0xfd | 0xfe,
                    ..
                } | Exit::Call { next: None, .. }
            );
            is_behind[block] = edges > 1 || (left.is_some() && !fails);
            match left {
                _ if !is_behind[block] => size[dominator] += size[block],
                Some(outer) => behind_loop[outer].push(block),
                None => behind[dominator].push(block),
            }
        }
        for blocks in behind.iter_mut().chain(&mut behind_loop) {
            blocks.reverse();
        }
        Ok(Self {
            is_loop,
            behind,
            behind_loop,
            is_behind,
            size,
        })
    }
}

/// The innermost loop around each block, not counting the one that starts there.
fn loops_around(before: &[Vec<usize>], is_loop: &[bool]) -> Vec<Option<usize>> {
    let mut around: Vec<Option<usize>> = vec![None; before.len()];
    // Inner loops start at later blocks than the loops around them.
    for start in (0..before.len()).rev().filter(|&block| is_loop[block]) {
        let mut found: Vec<usize> = before[start].clone();
        found.retain(|&from| from >= start);
        while let Some(mut block) = found.pop() {
            while let Some(outer) = around[block].filter(|_| block != start) {
                block = outer;
            }
            if block != start {
                around[block] = Some(start);
                found.extend(&before[block]);
            }
        }
    }
    around
}

struct Writer<'a> {
    function: &'a Function,
    graph: &'a Graph,
    /// How many `Leave` statements there are for each name.
    leaves: Vec<usize>,
}

impl Writer<'_> {
    /// Write a block and everything that is placed with it.
    fn block(
        &mut self,
        mut block: usize,
        out: &mut Vec<Statement>,
        depth: usize,
    ) -> Result<(), StructureError> {
        let graph = self.graph;
        loop {
            let is_loop = graph.is_loop[block];
            let (behind, behind_loop) = (&graph.behind[block], &graph.behind_loop[block]);
            let inner = depth + behind.len() + behind_loop.len() + usize::from(is_loop);
            if inner > MAX_DEPTH {
                return Err(StructureError::TooDeep);
            }
            let mut body = vec![Statement::Run(block)];
            let next = self.exit(block, &mut body, inner)?;
            if inner == depth {
                out.append(&mut body);
                match next {
                    Some(next) => block = next,
                    None => return Ok(()),
                }
                continue;
            }
            if let Some(next) = next {
                self.block(next, &mut body, inner)?;
            }
            let mut last = self.place(behind, &mut body, inner)?;
            if is_loop {
                if let Some(last) = last {
                    self.block(last, &mut body, inner)?;
                }
                self.fall_through(&mut body, &Statement::Continue(block), 0);
                body = vec![Statement::Loop { block, body }];
                last = self.place(behind_loop, &mut body, inner)?;
            }
            out.append(&mut body);
            // Not a call, because a function can have thousands of blocks that follow each other.
            match last {
                Some(last) => block = last,
                None => return Ok(()),
            }
        }
    }

    /// Place each of the blocks behind all that comes before it. The last one is left to the caller.
    fn place(
        &mut self,
        blocks: &[usize],
        body: &mut Vec<Statement>,
        depth: usize,
    ) -> Result<Option<usize>, StructureError> {
        for (at, &next) in blocks.iter().enumerate() {
            self.fall_through(body, &Statement::Leave(next), 0);
            if self.leaves[next] > 0 {
                let labeled = std::mem::take(body);
                body.push(Statement::Labeled {
                    next,
                    body: labeled,
                });
            }
            if at + 1 < blocks.len() {
                self.block(next, body, depth)?;
            }
        }
        Ok(blocks.last().copied())
    }

    /// Write how `block` ends. Returns the block that has to follow right behind that, if any.
    fn exit(
        &mut self,
        block: usize,
        out: &mut Vec<Statement>,
        depth: usize,
    ) -> Result<Option<usize>, StructureError> {
        let function = self.function;
        match &function.blocks[block].exit {
            Exit::Halt { .. } | Exit::Return(_) | Exit::Call { next: None, .. } => Ok(None),
            Exit::Goto(edge)
            | Exit::Call {
                next: Some(edge), ..
            } => Ok(self.edge(block, edge, out)),
            Exit::Branch {
                condition,
                then,
                otherwise,
            } => {
                let size = |edge: &Edge| {
                    let is_inline = edge.target > block && !self.graph.is_behind[edge.target];
                    if is_inline {
                        self.graph.size[edge.target]
                    } else {
                        0
                    }
                };
                // No arm reaches its end, so one of them does not have to be nested. With the larger one
                // outside, the depth is at most the logarithm of the size.
                let then_is_nested = size(then) <= size(otherwise);
                let (nested, outside) = if then_is_nested {
                    (then, otherwise)
                } else {
                    (otherwise, then)
                };
                let mut arm = Vec::new();
                if let Some(next) = self.edge(block, nested, &mut arm) {
                    self.block(next, &mut arm, depth + 1)?;
                }
                let (then, otherwise) = if then_is_nested {
                    (arm, Vec::new())
                } else {
                    (Vec::new(), arm)
                };
                out.push(Statement::If {
                    condition: *condition,
                    then,
                    otherwise,
                });
                Ok(self.edge(block, outside, out))
            }
        }
    }

    fn edge(&mut self, from: usize, edge: &Edge, out: &mut Vec<Statement>) -> Option<usize> {
        if !edge.assign.is_empty() {
            out.push(Statement::Assign(edge.assign.clone()));
        }
        if edge.target <= from {
            out.push(Statement::Continue(edge.target));
        } else if self.graph.is_behind[edge.target] {
            self.leaves[edge.target] += 1;
            out.push(Statement::Leave(edge.target));
        } else {
            return Some(edge.target);
        }
        None
    }

    /// Remove `jump` where it leads to the end of `body` anyway. If a branch ends with it, what follows the
    /// branch belongs to the other arm.
    fn fall_through(&mut self, body: &mut Vec<Statement>, jump: &Statement, depth: usize) {
        if body.last() == Some(jump) {
            body.pop();
            if let Statement::Leave(next) = jump {
                self.leaves[*next] -= 1;
            }
        }
        if depth == MAX_ELSE_DEPTH {
            return;
        }
        let jumps = |arm: &[Statement]| arm.last() == Some(jump);
        let branch = body.iter().position(|statement| {
            matches!(statement, Statement::If { then, otherwise, .. } if jumps(then) != jumps(otherwise))
        });
        let rest = branch.map(|at| body.split_off(at + 1));
        if let Some(Statement::If {
            then, otherwise, ..
        }) = body.last_mut()
        {
            let other = if jumps(then) {
                &mut *otherwise
            } else {
                &mut *then
            };
            other.extend(rest.into_iter().flatten());
            self.fall_through(then, jump, depth + 1);
            self.fall_through(otherwise, jump, depth + 1);
        }
    }
}
