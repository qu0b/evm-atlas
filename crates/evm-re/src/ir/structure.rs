//! Nested statements instead of jumps, for the blocks of a `Function`.
//!
//! Follows N. Ramsey, "Beyond Relooper" (ICFP 2022): a block that several edges lead to is placed behind
//! a labeled statement around its immediate dominator, and every edge to it leaves that statement. This
//! gives nested statements for every graph whose loops have one entry, without copying code and without
//! variables that hold a state. Only a `return` or `revert` with nothing before it can be written several
//! times. Code behind a loop is placed behind it, not in it.
//!
//! Before that, branches that share a target become one with `&&` or `||`, if what runs between them only
//! serves to find out the second condition.

use super::ssa::{Edge, Exit, Function, ValueId};
use std::fmt;

/// Labels, loops, and branches around a statement. Bounds the recursion here and in what walks the result.
const MAX_DEPTH: usize = 100;
/// `if` statements in each other that `fall_through` makes. Without them the result has a `Leave` more.
const MAX_ELSE_DEPTH: usize = 16;
/// `All` and `Any` in each other.
const MAX_CONDITION_DEPTH: usize = 32;

/// Evaluated from the left, and only as far as needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    IsNotZero(ValueId),
    IsZero(ValueId),
    /// `left && right`
    All(Box<Pair>),
    /// `left || right`
    Any(Box<Pair>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub left: Condition,
    /// The effects of this block run between the two, so only if `right` is needed.
    pub block: usize,
    pub right: Condition,
}

impl Condition {
    /// Turn it into the opposite, with the same order.
    fn invert(&mut self) {
        if let Condition::All(pair) | Condition::Any(pair) = self {
            pair.left.invert();
            pair.right.invert();
        }
        let old = std::mem::replace(self, Condition::IsZero(ValueId::default()));
        *self = match old {
            Condition::IsNotZero(id) => Condition::IsZero(id),
            Condition::IsZero(id) => Condition::IsNotZero(id),
            Condition::All(pair) => Condition::Any(pair),
            Condition::Any(pair) => Condition::All(pair),
        };
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// The effects of this block of the function, the call that follows them, and what it returns or reverts
    /// with, if it ends there.
    Run(usize),
    /// Set the first of each pair to the second. All are read before any is written.
    Assign(Vec<(ValueId, ValueId)>),
    If {
        condition: Condition,
        then: Vec<Statement>,
        otherwise: Vec<Statement>,
    },
    /// Repeats forever, until something in it leaves it. Named after its first block.
    Loop { block: usize, body: Vec<Statement> },
    /// Go on with the next turn of this loop.
    Continue(usize),
    /// Go on behind this loop.
    Break(usize),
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
    let exits = join_branches(function);
    let graph = Graph::new(function, &exits)?;
    let mut writer = Writer {
        function,
        exits,
        graph: &graph,
        leaves: vec![0; function.blocks.len()],
    };
    let mut out = Vec::new();
    writer.block(0, &mut out, 0)?;
    Ok(out)
}

/// How a block ends, after branches were joined.
enum Joined<'a> {
    Branch {
        condition: Condition,
        then: &'a Edge,
        otherwise: &'a Edge,
        depth: usize,
    },
    /// Where it goes on, if it does.
    Other(Option<&'a Edge>),
    /// It runs as part of a condition.
    InCondition,
}

impl<'a> Joined<'a> {
    fn new(function: &'a Function, block: &'a Exit) -> Self {
        match block {
            Exit::Branch {
                condition,
                then,
                otherwise,
            } => {
                let (tested, is_inverted) = function.tested(*condition);
                let condition = if is_inverted {
                    Condition::IsZero(tested)
                } else {
                    Condition::IsNotZero(tested)
                };
                Joined::Branch {
                    condition,
                    then,
                    otherwise,
                    depth: 0,
                }
            }
            exit => Joined::Other(exit.edges().next()),
        }
    }

    fn edges(&self) -> impl Iterator<Item = &'a Edge> + use<'a> {
        let (first, second) = match self {
            Joined::Branch {
                then, otherwise, ..
            } => (Some(*then), Some(*otherwise)),
            Joined::Other(edge) => (*edge, None),
            Joined::InCondition => (None, None),
        };
        first.into_iter().chain(second)
    }
}

/// Join each branch with the ones behind it. An inner pair starts at a later block than the one around it.
fn join_branches(function: &Function) -> Vec<Joined<'_>> {
    let blocks = function.blocks.iter();
    let exits = blocks.map(|block| Joined::new(function, &block.exit));
    let mut exits: Vec<Joined> = exits.collect();
    let mut before = vec![0; exits.len()];
    // The way in from outside, which a loop at the start needs.
    before[0] = 1;
    for edge in exits.iter().flat_map(Joined::edges) {
        before[edge.target] += 1;
    }
    for block in (0..exits.len()).rev() {
        while let Some(found) = join(function, &exits, &before, block) {
            exits[block] = found.joined;
            exits[found.second] = Joined::InCondition;
            before[found.shared] -= 1;
        }
    }
    exits
}

struct Found<'a> {
    joined: Joined<'a>,
    /// The block of the second branch.
    second: usize,
    /// The block that both branches led to, which has one edge less now.
    shared: usize,
}

/// The end of `block` together with the branch that follows it.
fn join<'a>(
    function: &Function,
    exits: &[Joined<'a>],
    before: &[usize],
    block: usize,
) -> Option<Found<'a>> {
    let Joined::Branch {
        condition: left,
        then,
        otherwise,
        depth: left_depth,
    } = &exits[block]
    else {
        return None;
    };
    for (next, shared, next_is_then) in [(then, otherwise, true), (otherwise, then, false)] {
        let Joined::Branch {
            condition: right,
            then,
            otherwise,
            depth,
        } = &exits[next.target]
        else {
            continue;
        };
        let depth = 1 + depth.max(left_depth);
        let is_only_way = before[next.target] == 1 && next.assign.is_empty();
        if !is_only_way || depth > MAX_CONDITION_DEPTH || !only_reads(function, next.target) {
            continue;
        }
        // `left && right` leads to the shared target where one of them does not hold, `left || right` where
        // one does.
        let (right_leads_there, other) = if then == shared {
            (true, otherwise)
        } else if otherwise == shared {
            (false, then)
        } else {
            continue;
        };
        let mut right = right.clone();
        if right_leads_there == next_is_then {
            right.invert();
        }
        let pair = Box::new(Pair {
            left: left.clone(),
            block: next.target,
            right,
        });
        let (condition, then, otherwise) = if next_is_then {
            (Condition::All(pair), *other, *shared)
        } else {
            (Condition::Any(pair), *shared, *other)
        };
        let joined = Joined::Branch {
            condition,
            then,
            otherwise,
            depth,
        };
        return Some(Found {
            joined,
            second: next.target,
            shared: shared.target,
        });
    }
    None
}

/// Whether this block only finds something out: it reads, and what it writes to memory is there for a hash.
/// Everything else stays a statement of its own.
fn only_reads(function: &Function, block: usize) -> bool {
    let mut is_hashed = false;
    function.blocks[block].effects.iter().rev().all(|effect| {
        is_hashed |= effect.op == 0x20;
        match effect.op {
            0x20 | 0x31 | 0x3b | 0x3f | 0x47 | 0x51 | 0x54 | 0x59 | 0x5a | 0x5c => true,
            0x52 => is_hashed,
            _ => false,
        }
    })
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
    fn new(function: &Function, exits: &[Joined]) -> Result<Self, StructureError> {
        let count = function.blocks.len();
        let mut before: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (from, exit) in exits.iter().enumerate() {
            for edge in exit.edges() {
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
        let is_block = |block: &usize| !matches!(exits[*block], Joined::InCondition);
        for block in (1..count).rev().filter(is_block) {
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
    exits: Vec<Joined<'a>>,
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
        let mut follows = None;
        for &next in blocks {
            if let Some(block) = follows {
                self.block(block, body, depth)?;
            }
            let leave = Statement::Leave(next);
            let edges = self.leaves[next];
            self.fall_through(body, &leave, 0);
            follows = Some(next);
            if self.leaves[next] > 0 && self.only_ends(next) {
                replace(body, &leave, &Statement::Run(next));
                // Without a way from the end of `body`, that was all of it.
                follows = follows.filter(|_| self.leaves[next] < edges);
            } else if self.leaves[next] > 0 {
                let body_before = std::mem::take(body);
                body.push(Statement::Labeled {
                    next,
                    body: body_before,
                });
            }
        }
        Ok(follows)
    }

    /// `return` or `revert` without anything to do before, which needs no more space than a jump to it.
    fn only_ends(&self, block: usize) -> bool {
        matches!(self.exits[block], Joined::Other(None))
            && self.function.blocks[block].effects.is_empty()
    }

    /// Write how `block` ends. Returns the block that has to follow right behind that, if any.
    fn exit(
        &mut self,
        block: usize,
        out: &mut Vec<Statement>,
        depth: usize,
    ) -> Result<Option<usize>, StructureError> {
        match &self.exits[block] {
            Joined::InCondition | Joined::Other(None) => Ok(None),
            Joined::Other(Some(edge)) => Ok(self.edge(block, edge, out)),
            Joined::Branch {
                condition,
                then,
                otherwise,
                ..
            } => {
                let (then, otherwise) = (*then, *otherwise);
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
                let mut condition = condition.clone();
                let (nested, outside) = if size(then) <= size(otherwise) {
                    (then, otherwise)
                } else {
                    condition.invert();
                    (otherwise, then)
                };
                let mut arm = Vec::new();
                if let Some(next) = self.edge(block, nested, &mut arm) {
                    self.block(next, &mut arm, depth + 1)?;
                }
                out.push(Statement::If {
                    condition,
                    then: arm,
                    otherwise: Vec::new(),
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
    /// branch belongs to the other arm. If a loop is the end of `body`, the jump only has to leave the loop.
    fn fall_through(&mut self, body: &mut Vec<Statement>, jump: &Statement, depth: usize) {
        let mut replaced = 0;
        if body.last() == Some(jump) {
            body.pop();
            replaced = 1;
        }
        if let Some(Statement::Loop { block, body }) = body.last_mut() {
            replaced += replace(body, jump, &Statement::Break(*block));
        }
        if let Statement::Leave(next) = jump {
            self.leaves[*next] -= replaced;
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
            condition,
            then,
            otherwise,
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
            if then.is_empty() && !otherwise.is_empty() {
                std::mem::swap(then, otherwise);
                condition.invert();
            }
        }
    }
}

/// Returns how many there were. Statements are at most `MAX_DEPTH` deep.
fn replace(statements: &mut [Statement], old: &Statement, new: &Statement) -> usize {
    let count = statements.iter_mut().map(|statement| match statement {
        Statement::If {
            then, otherwise, ..
        } => replace(then, old, new) + replace(otherwise, old, new),
        Statement::Loop { body, .. } | Statement::Labeled { body, .. } => replace(body, old, new),
        _ if statement == old => {
            *statement = new.clone();
            1
        }
        _ => 0,
    });
    count.sum()
}
