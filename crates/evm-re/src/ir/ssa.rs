//! One external function as a graph of blocks over named values instead of a stack.
//!
//! `lift` evaluates the contract from PC 0 for calls with one selector, so that whatever the dispatcher
//! computes from it is a constant and only this function's code is left. That needs no idea of what a
//! dispatcher looks like, and guards and memory set up in front of the function are part of it.
//!
//! A block that is entered with other return addresses on the stack, or with another stack height, is
//! another block here. Internal functions are thereby copied to each place that calls them, and every
//! jump has known targets.
//!
//! `lift_with_calls` keeps internal functions apart instead, each with its arguments and results. A jump is
//! a call if the address right behind it is on the stack. That alone proves nothing, so what is called is
//! lifted without knowing anything about its caller, and it only stays a function if it never touches
//! more than its arguments and always returns the same number of items. Everything else is copied.
//! A caller knows what such a function wrote and returned as far as that follows from its arguments.
//!
//! The constructor writes each `immutable` into the code: as the word of a `PUSH32`, or behind the code in Vyper, which
//! copies it from there. Such a word is a value of its own that is computed with as if nothing was known about it. So
//! both sides of `if (IMMUTABLE)` are there as in the source, and the function is right for every deployment, whatever
//! the constructor wrote. Only where a jump leads is looked up in this one, and a `PUSH32` that begins with `0xff`
//! counts as a literal, because masks and negative numbers do.
//!
//! What an instruction computes from its operands alone is a `Value`. Everything that reads or writes
//! memory, storage, or the outside is an `Effect`, and they keep their number and order.
//!
//! What an effect reads from memory is listed as pieces of values as far as it is known, so a hash is a value
//! over what is hashed. Right behind them there can be all that one copy wrote, of a length that only a run
//! would tell: calldata that a proxy passes on, or the error of another contract. Or nothing is known about the
//! rest: solc leaves the bytes that fill up the last word of a string as they are.
//!
//! Most code writes behind the free memory pointer of Solidity, which is such a number as well. That it stays
//! away from the scratch space and from itself is assumed at first and shown for the result. Where that fails,
//! the function is lifted again without the assumption.

mod copy_loops;
mod free_pointer;
mod known_branches;
mod limits;
mod memory;
mod summary;

use crate::cfa::{Seeded, Word, fold_binary, fold_unary};
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use copy_loops::Copying;
use free_pointer::{Lifted, Pointers, Sums};
use memory::Memory;
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map};
use std::fmt;
use std::rc::Rc;
use summary::Summary;

/// Copies of blocks in one function.
const MAX_BLOCKS: usize = 4_096;
/// Instructions and stack items that are looked at. Hostile code can have long blocks and high stacks.
const MAX_WORK: usize = 4_000_000;
/// Values and effects that are made. A loop that leaves a word on the stack has a copy for each height of it, and
/// `MAX_WORK` alone lets the copies of a long body fill gigabytes. Real functions need up to 65,000.
const MAX_MADE: usize = 1 << 18;
/// The same for all functions of a contract, with everything that is lifted again. Real contracts need up to 18
/// million with calls. With copies, the largest ones need up to 264 million, but 99 of 100 less than 10 million.
const MAX_CONTRACT_WORK: usize = 1 << 26;
/// Real contracts need up to 1.9 million, 99 of 100 less than 250,000.
const MAX_CONTRACT_MADE: usize = 1 << 21;
/// Calls that wait for each other and return to the same address. More of them mean that a function calls
/// itself. A few do not, because solc keeps one copy of equal code behind different calls.
const MAX_SAME_CALLS: usize = 8;
/// Runs of one block before what is known at its start can only become less.
const MAX_FREE_VISITS: usize = 16;
const MAX_STACK: usize = 1_024;
/// Instructions of an ending that is copied. `revert(mload(0x40), end - mload(0x40))` has 8.
const MAX_ENDING: usize = 16;
/// Operations on words of the code that are looked at to tell what they give. A pointer to a function in an
/// `immutable` is shifted and masked.
const MAX_WORD_DEPTH: usize = 4;
/// How often a function is lifted again because a free memory pointer cannot be trusted.
const MAX_ROUNDS: usize = 4;

/// Where a jump to an invalid target leads.
const EXCEPTION: usize = usize::MAX;
/// Stands for the address that an internal function returns to.
const CALLER: usize = usize::MAX - 1;
const INVALID: u8 = 0xfe;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueId(u32);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    Const([u8; 32]),
    /// The 32 bytes of the code at `at`: the word of a `PUSH32`, or what was copied. If it is an `immutable`, another
    /// deployment has another one there. That cannot be seen, so hashes and selectors are here as well. Two of them can
    /// only be the same variable if the words are equal. See `Function::word`.
    Deployed {
        at: usize,
        word: [u8; 32],
    },
    /// A variable that edges set, see `Edge::assign`. `block` is where it was found, or the one behind it if
    /// that is gone, and need not be the block that these edges lead to.
    Param {
        block: usize,
        index: usize,
    },
    /// Depends on nothing but its operands during one call. The first one is the top of the stack.
    Op {
        op: u8,
        args: Vec<ValueId>,
    },
    /// `KECCAK256` of these bytes.
    Hash(Vec<Piece>),
    /// What the effect at `pc` returned when `block` last ran.
    Result {
        block: usize,
        pc: usize,
    },
    /// What this internal function was called with. The last one was on top of the stack.
    Argument(usize),
    /// What the call at the end of `block` returned when it last ran. The last one was on top of the stack.
    Returned {
        block: usize,
        index: usize,
    },
    /// Where this internal function returns to. No effect, condition, or call uses it.
    ReturnAddress,
}

/// Bytes in a row that come from one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Piece {
    pub value: ValueId,
    /// Bytes of the value before the first one that is meant. The first byte is the highest one.
    pub skip: u8,
    /// How many bytes, at least 1. `skip + len` is at most 32.
    pub len: u8,
}

/// What an instruction reads from memory: the pieces, and right behind them the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Data {
    pub pieces: Vec<Piece>,
    pub rest: Rest,
}

impl Data {
    /// The pieces, if they are all that is read.
    pub fn whole(&self) -> Option<&[Piece]> {
        (self.rest == Rest::Nothing).then_some(&self.pieces)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Rest {
    /// The pieces are everything.
    #[default]
    Nothing,
    Copied(Copied),
    /// The same, and as many bytes as it takes to fill the last word. Those are not known, but should be zero.
    Padded(Copied),
    /// The operands tell how many bytes are read. If that depends on the run, the last pieces may already be
    /// more than that.
    Unknown,
}

/// All bytes that the `CALLDATACOPY`, `CODECOPY`, `EXTCODECOPY`, `RETURNDATACOPY`, or `MCOPY` at `pc` wrote when
/// `block` last ran. Its operands tell how many, which can be none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    pub block: usize,
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub pc: usize,
    pub op: u8,
    pub args: Vec<ValueId>,
    /// The bytes that it reads from memory: what is hashed, logged, copied within memory, or passed to another
    /// contract. `None` for everything else, and for an `MLOAD`, whose value is used instead of `result`.
    pub data: Option<Data>,
    /// Where it is known what an `MLOAD`, `KECCAK256`, or `RETURNDATASIZE` gives, nothing uses this.
    pub result: Option<ValueId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    /// Index into `Function::blocks`.
    pub target: usize,
    /// Parameters and their new values, of the target and of blocks that this edge goes past. All are read
    /// before any is written.
    pub assign: Vec<(ValueId, ValueId)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    Goto(Edge),
    /// Takes `then` if `condition` is not zero.
    Branch {
        condition: ValueId,
        then: Edge,
        otherwise: Edge,
    },
    /// `STOP`, `RETURN`, `REVERT`, or `SELFDESTRUCT`. Everything that fails is `INVALID`.
    Halt {
        op: u8,
        args: Vec<ValueId>,
        /// The bytes that it returns or reverts with. `None` for the others.
        data: Option<Data>,
    },
    /// Runs another function, and then goes on at `next`. Without `next`, it never returns.
    Call {
        /// Index into `Program::functions`.
        function: usize,
        args: Vec<ValueId>,
        next: Option<Edge>,
    },
    /// Goes back to the caller of this internal function.
    Return(Vec<ValueId>),
}

impl Exit {
    pub fn edges(&self) -> impl Iterator<Item = &Edge> {
        let (first, second) = match self {
            Exit::Goto(edge) => (Some(edge), None),
            Exit::Branch {
                then, otherwise, ..
            } => (Some(then), Some(otherwise)),
            Exit::Call { next, .. } => (next.as_ref(), None),
            Exit::Halt { .. } | Exit::Return(_) => (None, None),
        };
        first.into_iter().chain(second)
    }

    fn edges_mut(&mut self) -> impl Iterator<Item = &mut Edge> {
        let (first, second) = match self {
            Exit::Goto(edge) => (Some(edge), None),
            Exit::Branch {
                then, otherwise, ..
            } => (Some(then), Some(otherwise)),
            Exit::Call { next, .. } => (next.as_mut(), None),
            Exit::Halt { .. } | Exit::Return(_) => (None, None),
        };
        first.into_iter().chain(second)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Several blocks can be copies of the code at one address.
    pub pc: usize,
    pub effects: Vec<Effect>,
    pub exit: Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    values: Vec<Value>,
    /// In reverse postorder, so only edges that close a loop lead back. The first block is the entry.
    pub blocks: Vec<Block>,
    /// How many items its callers pass. 0 for an external function.
    pub arguments: usize,
    /// How many items it returns, or `None` if it never goes back to a caller.
    pub results: Option<usize>,
}

/// An external function and the internal ones that it calls, directly or not.
///
/// The number of items on the stack of all callers together is not known here, so where the bytecode fails
/// because there are more than 1,024 of them, a program goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The first one is the external function. No two others have both the same address and number of arguments.
    pub functions: Vec<Function>,
}

impl Function {
    pub fn value(&self, id: ValueId) -> &Value {
        &self.values[id.0 as usize]
    }

    /// What `id` is in this deployment, if it is a constant or computed from words of the code.
    pub fn word(&self, id: ValueId) -> Option<[u8; 32]> {
        in_this_deployment(&self.values, id, MAX_WORD_DEPTH)
    }
}

/// The word that `id` is in this deployment, if it takes no more than `depth` operations to tell.
fn in_this_deployment(values: &[Value], id: ValueId, depth: usize) -> Option<Word> {
    let of = |id: ValueId| in_this_deployment(values, id, depth.checked_sub(1)?);
    match &values[id.0 as usize] {
        Value::Const(word) | Value::Deployed { word, .. } => Some(*word),
        Value::Op { op, args } => match args[..] {
            [a] => fold_unary(*op, &of(a)?),
            [a, b] => fold_binary(*op, &of(a)?, &of(b)?),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiftError {
    /// The target of the jump in the block at this address is not known.
    UnknownJump(usize),
    /// A function calls itself and wants to return to this address. Copying it would not end.
    Recursion(usize),
    /// What was taken for an internal function uses more in the block at this address than its arguments, or
    /// does not always return as many items. `lift_with_calls` copies such code and does not fail with this.
    NoFunction(usize),
    TooLarge,
    /// The functions of this contract are too large together. All that are lifted after this one fail as well.
    ContractTooLarge,
}

impl fmt::Display for LiftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LiftError::UnknownJump(pc) => write!(f, "unknown jump target in block {pc:#x}"),
            LiftError::Recursion(pc) => write!(f, "recursive call that returns to {pc:#x}"),
            LiftError::NoFunction(pc) => write!(f, "block {pc:#x} depends on what calls it"),
            LiftError::TooLarge => write!(f, "function is too large"),
            LiftError::ContractTooLarge => write!(f, "functions are too large together"),
        }
    }
}

impl std::error::Error for LiftError {}

/// What was looked at (see `MAX_WORK`) and made (see `MAX_MADE`) so far.
#[derive(Debug, Clone, Copy, Default)]
struct Costs {
    work: usize,
    made: usize,
}

/// A contract whose functions are lifted one after the other.
///
/// Each function has limits of its own, and all of them share another one. Without that, code with a thousand
/// selectors that lead to the same costly place would cost a thousand times as much. Which functions fail when it is
/// used up depends on their order, so start with those that matter.
pub struct Contract<'a> {
    code: &'a [u8],
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    return_addresses: BTreeSet<usize>,
    spent: Costs,
}

impl<'a> Contract<'a> {
    /// `code` is the whole deployed bytecode, because contracts copy tables and constants out of it. `insns` has to
    /// contain all of it that can run: what follows them counts as `STOP`.
    pub fn new(code: &'a [u8], insns: &'a [Instruction], cfg: &'a ControlFlowGraph) -> Self {
        Self {
            code,
            insns,
            cfg,
            return_addresses: return_addresses(insns, cfg),
            spent: Costs::default(),
        }
    }

    /// The code that runs for calls whose data starts with `selector`.
    pub fn lift(&mut self, selector: [u8; 4]) -> Result<Function, LiftError> {
        let mut functions = self.with_pointer(|contract, doubted, costs| {
            let mut lifter = Lifter::new(contract, selector, None, false, doubted);
            let explored = lifter.explore();
            *costs = lifter.costs();
            explored?;
            Ok(vec![lifter.finish(&BTreeMap::new())])
        })?;
        Ok(functions.swap_remove(0))
    }

    /// The same with internal functions of their own instead of copies, which also covers recursion.
    ///
    /// Within an internal function nothing is known about its arguments and about memory. Where the target of a
    /// jump depends on that, the function is copied to its calls, and if that is not enough, all of them are.
    pub fn lift_with_calls(&mut self, selector: [u8; 4]) -> Result<Program, LiftError> {
        let functions = self.with_pointer(|contract, doubted, costs| {
            find_calls(contract, selector, doubted, costs)
        });
        let functions = functions.or_else(|_| self.lift(selector).map(|function| vec![function]));
        functions.map(|functions| Program { functions })
    }

    /// Lift as if the free memory pointer of Solidity never leads into the scratch space or to itself. Where that
    /// cannot be shown for the result, lift again without trusting the instructions in question. `lift` gets how
    /// often each of them was doubted, or nothing if it shall not trust any, and tells what it has cost.
    fn with_pointer(
        &mut self,
        lift: impl Fn(&Self, Option<&Doubts>, &mut Costs) -> Result<Vec<Lifted>, LiftError>,
    ) -> Result<Vec<Function>, LiftError> {
        let mut doubted = Doubts::new();
        let mut round = 0;
        loop {
            let trusted = (round < MAX_ROUNDS).then_some(&doubted);
            let mut costs = Costs::default();
            let result = self.check().and_then(|()| lift(self, trusted, &mut costs));
            self.spent.work += costs.work;
            self.spent.made += costs.made;
            // Only one result at a time is in memory.
            let functions = result?;
            self.spent.work += functions.iter().map(|lifted| lifted.work).sum::<usize>();
            let heap = free_pointer::heap_start(self.code);
            let (new, work) = free_pointer::doubtful(&functions, heap);
            self.spent.work += work;
            if new.is_empty() {
                let functions = functions.into_iter();
                return Ok(functions.map(|lifted| lifted.function).collect());
            }
            for pc in new {
                *doubted.entry(pc).or_default() += 1;
            }
            round += 1;
        }
    }

    /// Whether anything is left for the next function.
    fn check(&self) -> Result<(), LiftError> {
        if self.spent.work > MAX_CONTRACT_WORK || self.spent.made > MAX_CONTRACT_MADE {
            return Err(LiftError::ContractTooLarge);
        }
        Ok(())
    }
}

/// `Contract::lift` for one function.
pub fn lift(
    code: &[u8],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector: [u8; 4],
) -> Result<Function, LiftError> {
    Contract::new(code, insns, cfg).lift(selector)
}

/// `Contract::lift_with_calls` for one function.
pub fn lift_with_calls(
    code: &[u8],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector: [u8; 4],
) -> Result<Program, LiftError> {
    Contract::new(code, insns, cfg).lift_with_calls(selector)
}

/// Lift every function that is called, and go on behind a call once it is known what comes back.
///
/// A function counts as one that never returns until a way back is found. What is known about it only
/// changes from there to a number of results and to code that has to be copied, so this ends.
fn find_calls(
    contract: &Contract,
    selector: [u8; 4],
    doubted: Option<&Doubts>,
    costs: &mut Costs,
) -> Result<Vec<Lifted>, LiftError> {
    let new = |entry| Lifter::new(contract, selector, entry, true, doubted);
    let mut lifters = BTreeMap::from([(None, new(None))]);
    let mut callees: BTreeMap<Entry, Callee> = BTreeMap::new();
    let mut callers: BTreeMap<Entry, BTreeSet<Option<Entry>>> = BTreeMap::new();
    let mut waiting = vec![None];
    while let Some(entry) = waiting.pop() {
        let Some(lifter) = lifters.get_mut(&entry) else {
            continue;
        };
        (lifter.work, lifter.values.made) = (costs.work, costs.made);
        let result = lifter.explore().and_then(|()| lifter.outcome());
        *costs = lifter.costs();
        let mut found = Vec::new();
        for callee in std::mem::take(&mut lifter.new_callees) {
            callers.entry(callee).or_default().insert(entry);
            match callees.entry(callee) {
                btree_map::Entry::Occupied(known) => {
                    lifter.learn(callee, known.get());
                }
                btree_map::Entry::Vacant(unknown) => {
                    unknown.insert(Callee::NeverReturns);
                    found.push(callee);
                }
            }
        }
        if !lifter.waiting.is_empty() {
            waiting.push(entry);
        }
        for callee in found {
            lifters.insert(Some(callee), new(Some(callee)));
            waiting.push(Some(callee));
        }
        let (callee, outcome) = match (entry, result) {
            (_, Err(LiftError::TooLarge)) => return Err(LiftError::TooLarge),
            (Some(callee), result) => (callee, result.unwrap_or(Callee::Copied)),
            (None, result) => {
                result?;
                continue;
            }
        };
        let old = &callees[&callee];
        let new = old.clone().join(outcome);
        let is_new = new != *old;
        if new == Callee::Copied {
            lifters.remove(&entry);
        }
        if is_new {
            for caller in callers.get(&callee).into_iter().flatten() {
                if let Some(lifter) = lifters.get_mut(caller) {
                    lifter.learn(callee, &new);
                    waiting.push(*caller);
                }
            }
            callees.insert(callee, new);
        }
    }

    let mut order = vec![None];
    let mut numbers = BTreeMap::new();
    let mut at = 0;
    while let Some(entry) = order.get(at) {
        let called = lifters.get(entry).map(Lifter::called).unwrap_or_default();
        for callee in called {
            if let btree_map::Entry::Vacant(number) = numbers.entry(callee) {
                number.insert(order.len());
                order.push(Some(callee));
            }
        }
        at += 1;
    }
    let functions = order.iter().filter_map(|entry| lifters.remove(entry));
    let functions = functions.map(|lifter| lifter.finish(&numbers));
    Ok(functions.collect())
}

/// Code addresses that are written down for later: as a literal that no jump uses at once, or as `n + PC`
/// in Vyper before 0.3. Compilers give all literals of this kind the width that the largest one needs, so
/// shorter ones are data.
fn return_addresses(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeSet<usize> {
    let behind = insns.iter().skip(1).map(|insn| insn.opcode.byte);
    let literals = insns.iter().zip(behind.chain([0]));
    let width = 1 + usize::from(insns.last().is_some_and(|insn| insn.pc > 0xff));
    let literals = literals
        .filter(|(insn, next)| insn.immediate.len() >= width && !matches!(next, 0x56 | 0x57));
    let literals = literals.filter_map(|(insn, _)| insn.imm_as_word32().as_ref().and_then(number));
    let relative = insns.windows(3).filter_map(|w| match w {
        [n, pc, add] if (pc.opcode.byte, add.opcode.byte) == (0x58, 0x01) => {
            number(&n.imm_as_word32()?)?.checked_add(pc.pc)
        }
        _ => None,
    });
    let is_target = |pc: &usize| cfg.valid_jumpdests.contains(pc);
    literals.chain(relative).filter(is_target).collect()
}

fn number(word: &Word) -> Option<usize> {
    let (high, low) = word.split_last_chunk::<8>()?;
    let low = usize::try_from(u64::from_be_bytes(*low)).ok()?;
    high.iter().all(|&b| b == 0).then_some(low)
}

fn word(number: usize) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&(number as u64).to_be_bytes());
    word
}

fn signed(number: i64) -> Word {
    let mut word = [if number < 0 { 0xff } else { 0 }; 32];
    word[24..].copy_from_slice(&number.to_be_bytes());
    word
}

/// Whether the result depends on nothing but the operands and the call. `op` is a defined opcode.
fn is_pure(op: u8) -> bool {
    matches!(op, 0x01..=0x1e | 0x30 | 0x32..=0x36 | 0x3a | 0x40..=0x46 | 0x48..=0x4a)
}

/// Equal values have equal numbers, and operands have smaller ones than what uses them.
struct Values {
    list: Vec<Value>,
    /// See `MAX_MADE`. Effects are counted here as well, and what other functions of the same program have made.
    made: usize,
    ids: HashMap<Value, ValueId, Seeded>,
    selector: [u8; 4],
    /// Expressions with the same number as a `Value::Returned`, to tell where in memory something is.
    same: HashMap<ValueId, ValueId>,
    /// The addresses that results of `MLOAD` were loaded from.
    loads: HashMap<ValueId, ValueId>,
    /// What such a result is made of, if it is more than one value.
    parts: HashMap<ValueId, Vec<Piece>>,
    /// Those that were loaded before this function wrote anything, so its caller may know them.
    early: BTreeSet<ValueId>,
    /// Expressions with an `MLOAD` in them, which stands for a word that was in memory when this function was called.
    /// They only tell where in memory something is and how much, like `same`.
    loaded: BTreeSet<ValueId>,
    /// See `free_pointer::heap_start`.
    heap: usize,
    /// Taken for addresses of at least `heap`, see `free_pointer`.
    pointers: Pointers,
    /// Taken for addresses behind a pointer, see `free_pointer`.
    sums: Sums,
}

impl Values {
    fn new(selector: [u8; 4], heap: usize) -> Self {
        Self {
            list: Vec::new(),
            made: 0,
            ids: HashMap::default(),
            selector,
            same: HashMap::new(),
            loads: HashMap::new(),
            parts: HashMap::new(),
            early: BTreeSet::new(),
            loaded: BTreeSet::new(),
            heap,
            pointers: Pointers::new(),
            sums: Sums::new(),
        }
    }

    fn id(&mut self, value: Value) -> ValueId {
        if let Some(&id) = self.ids.get(&value) {
            return id;
        }
        // `MAX_MADE` keeps this far below 2^32.
        self.made += 1;
        let id = ValueId(self.list.len() as u32);
        if let Value::Op { op, args } = &value
            && (*op == 0x51 || args.iter().any(|arg| self.loaded.contains(arg)))
        {
            self.loaded.insert(id);
        }
        self.list.push(value.clone());
        self.ids.insert(value, id);
        id
    }

    fn get(&self, id: ValueId) -> &Value {
        &self.list[id.0 as usize]
    }

    fn known(&self, value: &Value) -> Option<ValueId> {
        self.ids.get(value).copied()
    }

    /// Whether this is `CALLDATALOAD(0)`, which starts with the selector.
    fn is_first_word(&self, id: ValueId) -> bool {
        match self.get(id) {
            Value::Op { op: 0x35, args } => self.as_const(args[0]) == Some(&[0; 32]),
            _ => false,
        }
    }

    fn constant(&mut self, word: Word) -> ValueId {
        self.id(Value::Const(word))
    }

    fn as_const(&self, id: ValueId) -> Option<&Word> {
        match self.get(id) {
            Value::Const(word) => Some(word),
            _ => None,
        }
    }

    /// The value and the constant that it is compared with, if `id` tells whether it is less.
    fn limit(&self, id: ValueId) -> Option<(ValueId, usize)> {
        let (less, limit) = match self.get(id) {
            Value::Op { op: 0x10, args } => (args[0], args[1]),
            Value::Op { op: 0x11, args } => (args[1], args[0]),
            _ => return None,
        };
        Some((less, self.as_const(limit).and_then(number)?))
    }

    /// What branches that found out `is_zero` say about how large values can be at most.
    fn limits(&self, is_zero: &BTreeMap<ValueId, bool>) -> BTreeMap<ValueId, usize> {
        let mut limits = BTreeMap::new();
        for (&fact, _) in is_zero.iter().filter(|(_, is_zero)| !**is_zero) {
            if let Some((less, limit)) = self.limit(fact).filter(|&(_, limit)| limit > 0) {
                let last = limits.entry(less).or_insert(usize::MAX);
                *last = (limit - 1).min(*last);
            }
        }
        limits
    }

    /// The smallest and the largest number that `id` can be if a memory access there succeeds. Adds the
    /// number of values looked at to `work`.
    fn range(
        &self,
        id: ValueId,
        limits: &BTreeMap<ValueId, usize>,
        depth: usize,
        work: &mut usize,
    ) -> (usize, usize) {
        const UNKNOWN: (usize, usize) = (0, usize::MAX);
        // Addresses of elements are short expressions.
        if depth == 8 {
            return UNKNOWN;
        }
        *work += 1;
        let mut of = |id: ValueId| self.range(id, limits, depth + 1, work);
        // A pointer can be larger than its range says, and what is computed from it then as well.
        let is_exact = |last: usize| last < memory::MAX_ADDRESS as usize;
        let (first, last) = match self.get(id) {
            Value::Const(word) => number(word).map_or(UNKNOWN, |n| (n, n)),
            _ if self.pointers.contains_key(&id) => (self.heap, memory::MAX_ADDRESS as usize),
            Value::Op { op, args } if args.len() == 2 => {
                let (a, b) = (of(args[0]), of(args[1]));
                let of_both =
                    |f: fn(usize, usize) -> Option<usize>| Some((f(a.0, b.0)?, f(a.1, b.1)?));
                // Results that do not fit are unknown, as they could also exceed 256 bits.
                match op {
                    0x01 => of_both(usize::checked_add).unwrap_or(UNKNOWN),
                    0x02 => of_both(usize::checked_mul).unwrap_or(UNKNOWN),
                    0x06 if b.0 > 0 && is_exact(b.1) => (0, b.1 - 1),
                    0x16 if is_exact(a.1.min(b.1)) => (0, a.1.min(b.1)),
                    _ => UNKNOWN,
                }
            }
            Value::Returned { .. } => self.same.get(&id).map_or(UNKNOWN, |&same| of(same)),
            _ => UNKNOWN,
        };
        (
            first,
            limits.get(&id).map_or(last, |&limit| last.min(limit)),
        )
    }

    /// `id` without the `ISZERO` around it, and whether their number is odd.
    fn tested(&self, mut id: ValueId) -> (ValueId, bool) {
        let mut is_inverted = false;
        while let Value::Op { op: 0x15, args } = self.get(id) {
            id = args[0];
            is_inverted = !is_inverted;
        }
        (id, is_inverted)
    }

    fn op(&mut self, op: u8, args: Vec<ValueId>) -> ValueId {
        let constants: Vec<_> = args.iter().map(|&arg| self.as_const(arg)).collect();
        let folded = match constants[..] {
            [Some(a)] => fold_unary(op, a),
            [Some(a), Some(b)] => fold_binary(op, a, b),
            _ => None,
        };
        let same = |args: &[ValueId]| args.len() == 2 && args[0] == args[1];
        let folded = folded.or_else(|| match op {
            0x03 | 0x10..=0x13 | 0x18 if same(&args) => Some(word(0)),
            0x14 if same(&args) => Some(word(1)),
            0x03 => match (self.address(args[0]), self.address(args[1])) {
                ((a, to), (b, from)) if a == b => Some(signed(to - from)),
                _ => None,
            },
            _ => self.known_from_selector(op, &args),
        });
        if let Some(word) = folded {
            return self.constant(word);
        }
        // A `switch` in Yul compares with 0.
        let is = |id: ValueId, word: Word| self.as_const(id) == Some(&word);
        let is_zero = |id: ValueId| is(id, [0; 32]);
        match (op, &args[..]) {
            (0x14, &[x, zero] | &[zero, x]) if is_zero(zero) => self.op(0x15, vec![x]),
            // Code from Yul that was not optimized is full of operations that change nothing.
            (0x01 | 0x17 | 0x18, &[x, n] | &[n, x]) | (0x03, &[x, n]) | (0x1b..=0x1d, &[n, x])
                if is_zero(n) =>
            {
                x
            }
            (0x02 | 0x16, &[_, n] | &[n, _]) if is_zero(n) => n,
            (0x02, &[x, n] | &[n, x]) | (0x04, &[x, n]) if is(n, word(1)) => x,
            (0x16, &[x, n] | &[n, x]) if is(n, [0xff; 32]) => x,
            // The size of what was written up to `a`.
            (0x03, &[a, b])
                if let Some((rest, offset)) = self.difference(a, b)
                    && (!self.loaded.contains(&rest) || self.loaded.contains(&a)) =>
            {
                let offset = self.constant(signed(offset));
                self.op(0x01, vec![offset, rest])
            }
            (0x03, &[a, b]) => match self.shorter_difference(a, b) {
                Some(sum) => sum,
                None => self.id(Value::Op { op, args }),
            },
            _ => self.id(Value::Op { op, args }),
        }
    }

    /// `a - b` as a sum, which tells where in memory it is. Both of these hold for all numbers of 256 bits.
    fn shorter_difference(&mut self, a: ValueId, b: ValueId) -> Option<ValueId> {
        if let Some(by) = self.as_const(b).copied() {
            // `x + n - by`
            let (n, x) = self.either(0x01, a, |n, x| Some((*self.as_const(n)?, x)))?;
            let left = fold_binary(0x03, &n, &by)?;
            let left = self.constant(left);
            return Some(self.op(0x01, vec![left, x]));
        }
        // `x + n - (n & mask)`: legacy solc looks for the word in which a string ends like this.
        let (n, mask) = self.either(0x16, b, |n, mask| Some((n, *self.as_const(mask)?)))?;
        let others = self.constant(mask.map(|byte| !byte));
        let start = self.op(0x16, vec![others, n]);
        if a == n {
            return Some(start);
        }
        let (x, by) = self.difference(a, n)?;
        if self.loaded.contains(&x) && !self.loaded.contains(&a) {
            return None;
        }
        let by = self.constant(signed(by));
        let sum = self.op(0x01, vec![x, start]);
        Some(self.op(0x01, vec![by, sum]))
    }

    /// A value and a constant whose sum is `a - b`, if `a` is a sum with `b` in it.
    fn difference(&self, a: ValueId, b: ValueId) -> Option<(ValueId, i64)> {
        let ((Some(sum), to), (b, from)) = (self.address(a), self.address(b)) else {
            return None;
        };
        let Value::Op { op: 0x01, args } = self.get(sum) else {
            return None;
        };
        [(args[0], args[1]), (args[1], args[0])]
            .into_iter()
            .find_map(|(same, rest)| {
                let (same, by) = self.address(same);
                (same == b).then_some((rest, to + by - from))
            })
    }

    /// What follows from the first four bytes of the calldata, and from their existence.
    fn known_from_selector(&self, op: u8, args: &[ValueId]) -> Option<Word> {
        let is = |id: ValueId, opcode: u8| matches!(self.list[id.0 as usize], Value::Op { op, .. } if op == opcode);
        let is_first_word = |id: ValueId| self.is_first_word(id);
        let small = |id: ValueId| self.as_const(id).and_then(number);
        let flag = |set: bool| word(usize::from(set));
        let mut first = [0; 32];
        first[..4].copy_from_slice(&self.selector);
        let mut unit = [0; 32];
        unit[3] = 1;
        let shift = word(224);
        match (op, args) {
            (0x15, &[size]) if is(size, 0x36) => Some(flag(false)),
            (0x10, &[size, n]) | (0x11, &[n, size]) if is(size, 0x36) && small(n)? <= 4 => {
                Some(flag(false))
            }
            (0x11, &[size, n]) | (0x10, &[n, size]) if is(size, 0x36) && small(n)? < 4 => {
                Some(flag(true))
            }
            (0x1c, &[n, first_word])
                if is_first_word(first_word) && self.as_const(n)? == &shift =>
            {
                fold_binary(0x1c, &shift, &first)
            }
            (0x04, &[first_word, n]) if is_first_word(first_word) && self.as_const(n)? == &unit => {
                fold_binary(0x1c, &shift, &first)
            }
            (0x16, &[first_word, mask] | &[mask, first_word]) if is_first_word(first_word) => {
                let mask = self.as_const(mask)?;
                let only_selector = mask[4..].iter().all(|&b| b == 0);
                only_selector.then(|| fold_binary(0x16, mask, &first))?
            }
            _ => None,
        }
    }
}

/// Address, stack height, the return addresses on the stack and in memory by position, and where an ending
/// that has a copy for each edge comes from.
type Context = (
    usize,
    usize,
    Vec<(usize, usize)>,
    Vec<(usize, usize)>,
    Option<EdgeId>,
);

/// What is known when a block is entered.
#[derive(Debug, Clone, PartialEq)]
struct State {
    /// An item is the block's own parameter if it differs between the edges that lead here.
    stack: Vec<ValueId>,
    /// Whether values on the stack are zero, from branches on the way. Legacy solc tests the result of a
    /// `try` twice, and where the tests seem to disagree, the stack does not fit the code.
    is_zero: BTreeMap<ValueId, bool>,
    /// What has the same value on all paths. Vyper keeps its variables in memory, and return addresses as
    /// well before 0.4.
    memory: Memory,
    /// `RETURNDATASIZE`, which only changes with a call.
    returned: Option<ValueId>,
    /// The loop that copies memory in which this is, or that has just ended.
    copying: Option<Rc<Copying>>,
}

impl State {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            is_zero: BTreeMap::new(),
            memory: Memory::new(),
            returned: None,
            copying: None,
        }
    }

    /// Forget what does not hold in `other` as well.
    fn restrict_facts(&mut self, other: &Self) {
        self.is_zero
            .retain(|id, known| other.is_zero.get(id) == Some(known));
        self.memory.restrict(&other.memory);
        self.returned = self.returned.filter(|_| self.returned == other.returned);
        if self.copying != other.copying {
            self.copying = None;
        }
    }

    fn size(&self) -> usize {
        1 + self.stack.len() + self.is_zero.len() + self.memory.size()
    }
}

/// An edge by the block it starts in, and whether it is where a `JUMPI` goes on if it does not jump.
type EdgeId = (usize, bool);

/// How often what was taken for granted at a program counter could not be shown.
type Doubts = BTreeMap<usize, usize>;
/// Where the call starts, which is an edge like any other if the code jumps back there.
const START: EdgeId = (usize::MAX, false);

struct Draft {
    pc: usize,
    /// What all of `incoming` agree on.
    entry: State,
    incoming: BTreeMap<EdgeId, State>,
    /// The edge that led here first. For a loop, it comes from outside.
    first: Option<EdgeId>,
    /// Whether this is known not to be the start of a loop that copies, see `copy_loops`.
    copies_nothing: bool,
    visits: usize,
    effects: Vec<Effect>,
    exit: DraftExit,
}

/// Address and number of arguments of an internal function.
type Entry = (usize, usize);

/// What a caller has to know about an internal function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Callee {
    NeverReturns,
    Returns {
        count: usize,
        summary: Rc<Summary>,
        /// Where the return address still is among the results, not counted in `count`. Getters of legacy
        /// solc go back with `DUP2 JUMP`.
        address_at: Option<usize>,
    },
    /// Not a function of its own.
    Copied,
}

impl Callee {
    /// What holds whichever of the two happens.
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Callee::NeverReturns, known) | (known, Callee::NeverReturns) => known,
            (
                Callee::Returns {
                    count,
                    summary: a,
                    address_at,
                },
                Callee::Returns {
                    count: same,
                    summary: b,
                    address_at: same_place,
                },
            ) if (count, address_at) == (same, same_place) => Callee::Returns {
                count,
                summary: Rc::new(a.join(&b)),
                address_at,
            },
            _ => Callee::Copied,
        }
    }
}

/// Blocks by number.
#[derive(Clone)]
enum DraftExit {
    Goto(usize, EdgeId),
    Branch(ValueId, usize, usize),
    Halt(u8, Vec<ValueId>, Option<Data>),
    /// Goes on along the edge that a jump would take.
    Call(Entry, Vec<ValueId>, Option<usize>),
    /// The results, and what else the caller has to know.
    Return(Vec<ValueId>, Callee),
}

struct Lifter<'a> {
    code: &'a [u8],
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    values: Values,
    blocks: Vec<Draft>,
    ids: HashMap<Context, usize>,
    return_addresses: &'a BTreeSet<usize>,
    waiting: BTreeSet<usize>,
    work: usize,
    /// The internal function that is lifted, if it is one.
    entry: Option<Entry>,
    finds_calls: bool,
    /// The block and the program counter that are looked at.
    here: (usize, usize),
    /// Loads that are no longer trusted to give a pointer, and writes that are not behind what was taken for one,
    /// or `None` if nothing is trusted. See `free_pointer`.
    doubted: Option<&'a Doubts>,
    /// What is known about the functions that are called here.
    callees: BTreeMap<Entry, Callee>,
    /// The blocks that call each of them. Some may do something else by now.
    calls: BTreeMap<Entry, BTreeSet<usize>>,
    /// Those that were not called here before.
    new_callees: Vec<Entry>,
    /// Addresses that were returned to and are still on the stack. Nothing returns there again.
    used_up: BTreeSet<usize>,
}

impl<'a> Lifter<'a> {
    fn new(
        contract: &'a Contract,
        selector: [u8; 4],
        entry: Option<Entry>,
        finds_calls: bool,
        doubted: Option<&'a Doubts>,
    ) -> Self {
        Self {
            code: contract.code,
            insns: contract.insns,
            cfg: contract.cfg,
            values: Values::new(selector, free_pointer::heap_start(contract.code)),
            blocks: Vec::new(),
            ids: HashMap::new(),
            return_addresses: &contract.return_addresses,
            waiting: BTreeSet::new(),
            work: 0,
            entry,
            finds_calls,
            here: (0, 0),
            doubted,
            callees: BTreeMap::new(),
            calls: BTreeMap::new(),
            new_callees: Vec::new(),
            used_up: BTreeSet::new(),
        }
    }
}

impl Lifter<'_> {
    fn costs(&self) -> Costs {
        Costs {
            work: self.work,
            made: self.values.made,
        }
    }

    fn start(&mut self) -> Result<(), LiftError> {
        let mut state = State::new();
        if let Some((_, arguments)) = self.entry {
            state.stack.push(self.values.id(Value::ReturnAddress));
            let arguments = (0..arguments).map(|n| self.values.id(Value::Argument(n)));
            state.stack.extend(arguments);
        } else {
            state.returned = Some(self.values.constant(word(0)));
        }
        self.enter(START, self.entry.map_or(0, |(pc, _)| pc), state)?;
        Ok(())
    }

    /// Take into account what was found out about a function that is called here.
    fn learn(&mut self, callee: Entry, known: &Callee) {
        if self.callees.get(&callee) != Some(known) {
            self.callees.insert(callee, known.clone());
            self.waiting
                .extend(self.calls.get(&callee).into_iter().flatten());
        }
    }

    /// What callers have to know about this function, as far as it was explored.
    fn outcome(&self) -> Result<Callee, LiftError> {
        let mut outcome = Callee::NeverReturns;
        for draft in &self.blocks {
            if let DraftExit::Return(_, returns) = &draft.exit {
                outcome = outcome.join(returns.clone());
                if outcome == Callee::Copied {
                    return Err(LiftError::NoFunction(draft.pc));
                }
            }
        }
        Ok(outcome)
    }

    /// The functions that are called, in the order of the blocks.
    fn called(&self) -> Vec<Entry> {
        let exits = self.reverse_postorder().into_iter();
        let exits = exits.map(|block| &self.blocks[block].exit);
        let called = exits.filter_map(|exit| match exit {
            DraftExit::Call(callee, ..) => Some(*callee),
            _ => None,
        });
        called.collect()
    }

    /// Run blocks until what is known at the start of each one holds on every edge that leads there.
    fn explore(&mut self) -> Result<(), LiftError> {
        if self.blocks.is_empty() {
            self.start()?;
        }
        loop {
            while let Some(block) = self.waiting.pop_first() {
                self.visit(block)?;
            }
            self.forget_unreachable()?;
            if !self.waiting.is_empty() {
                continue;
            }
            for block in self.unproven_loops()? {
                self.blocks[block].copies_nothing = true;
                self.join(block)?;
            }
            if self.waiting.is_empty() {
                return Ok(());
            }
        }
    }

    fn visit(&mut self, block: usize) -> Result<(), LiftError> {
        if self.blocks[block].incoming.is_empty() {
            // Nothing leads here any more. If that changes, run it again whatever is known then.
            self.blocks[block].visits = 0;
            return Ok(());
        }
        let before = [false, true].map(|side| self.successor(block, side));
        let (effects, exit) = self.run(block)?;
        self.values.made += effects.len();
        let draft = &mut self.blocks[block];
        (draft.effects, draft.exit) = (effects, exit);
        draft.visits += 1;
        for (old, side) in before.into_iter().zip([false, true]) {
            if let Some(old) = old.filter(|_| old != self.successor(block, side)) {
                self.blocks[old].incoming.remove(&(block, side));
                self.join(old)?;
            }
        }
        Ok(())
    }

    /// Blocks that were reached only while less was known must not affect the others.
    fn forget_unreachable(&mut self) -> Result<(), LiftError> {
        self.spend(self.blocks.len())?;
        let mut is_reached = vec![false; self.blocks.len()];
        for block in self.reverse_postorder() {
            is_reached[block] = true;
        }
        for block in (0..self.blocks.len()).filter(|&block| !is_reached[block]) {
            let successors = [false, true].map(|side| Some((self.successor(block, side)?, side)));
            self.blocks[block].exit = DraftExit::Halt(INVALID, Vec::new(), None);
            self.blocks[block].visits = 0;
            for (next, side) in successors.into_iter().flatten() {
                self.blocks[next].incoming.remove(&(block, side));
                if is_reached[next] {
                    self.join(next)?;
                }
            }
        }
        Ok(())
    }

    /// Reachable blocks. Without the edges that close loops, each one comes before what it leads to.
    fn reverse_postorder(&self) -> Vec<usize> {
        let mut seen = vec![false; self.blocks.len()];
        let mut order = Vec::new();
        let successors = |block: usize| [true, false].map(|side| self.successor(block, side));
        seen[0] = true;
        let mut path = vec![(0, successors(0).into_iter().flatten())];
        while let Some((block, left)) = path.last_mut() {
            match left.next() {
                Some(next) if !std::mem::replace(&mut seen[next], true) => {
                    path.push((next, successors(next).into_iter().flatten()));
                }
                Some(_) => {}
                None => {
                    order.push(*block);
                    path.pop();
                }
            }
        }
        order.reverse();
        order
    }

    fn successor(&self, block: usize, side: bool) -> Option<usize> {
        match self.blocks[block].exit {
            DraftExit::Goto(to, edge) => (edge.1 == side).then_some(to),
            DraftExit::Branch(_, then, otherwise) => Some(if side { otherwise } else { then }),
            DraftExit::Call(_, _, next) => next.filter(|_| !side),
            DraftExit::Halt(..) | DraftExit::Return(..) => None,
        }
    }

    fn spend(&mut self, work: usize) -> Result<(), LiftError> {
        self.work += work;
        if self.work > MAX_WORK || self.values.made > MAX_MADE {
            return Err(LiftError::TooLarge);
        }
        Ok(())
    }

    fn is_return_address(&self, id: ValueId) -> bool {
        matches!(self.values.get(id), Value::ReturnAddress)
    }

    /// The address that a value certainly is, if the code writes it as one.
    fn return_address(&self, id: ValueId) -> Option<usize> {
        if self.is_return_address(id) {
            return Some(CALLER);
        }
        let (Value::Const(word) | Value::Deployed { word, .. }) = self.values.get(id) else {
            return None;
        };
        let target = number(word)?;
        self.return_addresses.contains(&target).then_some(target)
    }

    /// Whether the code at `pc` only returns or reverts with what is in memory. Compilers keep one copy of such
    /// code for all errors. Here each edge that leads to it has its own, so that they are not mixed up. Only a
    /// function that is very large keeps the rest of them together.
    fn is_ending(&self, pc: usize) -> bool {
        let code = self.cfg.blocks.get(&pc);
        let code = code.map(|code| &self.insns[code.insn_start..code.insn_end]);
        let code = code.filter(|code| code.len() <= MAX_ENDING);
        let Some((last, before)) = code.and_then(|code| code.split_last()) else {
            return false;
        };
        let is_quiet = |op: u8| matches!(op, 0x50 | 0x51 | 0x5b | 0x5f..=0x9f) || is_pure(op);
        matches!(last.opcode.byte, 0xf3 | 0xfd)
            && before.iter().all(|insn| is_quiet(insn.opcode.byte))
    }

    /// The block for code at `pc` that is entered in `state` along `edge`.
    fn block(&mut self, edge: EdgeId, pc: usize, state: &State) -> Result<usize, LiftError> {
        let on_stack = state.stack.iter().enumerate();
        let on_stack = on_stack.filter_map(|(at, &id)| Some((at, self.return_address(id)?)));
        let on_stack: Vec<(usize, usize)> = on_stack.collect();
        let in_memory = state.memory.words();
        let in_memory = in_memory.filter_map(|(at, id)| Some((at, self.return_address(id)?)));
        let is_copied = self.blocks.len() < MAX_BLOCKS / 4 && self.is_ending(pc);
        let edge = is_copied.then_some(edge);
        let context = (pc, state.stack.len(), on_stack, in_memory.collect(), edge);
        if let Some(&block) = self.ids.get(&context) {
            return Ok(block);
        }
        let mut calls: BTreeMap<usize, usize> = BTreeMap::new();
        for &(_, target) in context.2.iter().filter(|(_, target)| *target != CALLER) {
            let count = calls.entry(target).or_default();
            *count += 1;
            // Each one is a call that has not returned yet.
            if *count > MAX_SAME_CALLS {
                return Err(LiftError::Recursion(target));
            }
        }
        let block = self.blocks.len();
        if block == MAX_BLOCKS {
            return Err(LiftError::TooLarge);
        }
        self.ids.insert(context, block);
        self.blocks.push(Draft {
            pc,
            entry: State::new(),
            incoming: BTreeMap::new(),
            first: None,
            copies_nothing: false,
            visits: 0,
            effects: Vec::new(),
            exit: DraftExit::Halt(INVALID, Vec::new(), None),
        });
        Ok(block)
    }

    fn enter(&mut self, edge: EdgeId, pc: usize, mut state: State) -> Result<usize, LiftError> {
        self.spend(state.size())?;
        // Going back to an address uses it up. Without this, what earlier calls left in memory would tell
        // blocks apart.
        if self.return_addresses.contains(&pc)
            && let Some(used_up) = self.values.known(&Value::Const(word(pc)))
        {
            state.memory.forget(used_up);
        }
        if !state.is_zero.is_empty() {
            let tested = state.stack.iter().map(|&id| self.values.tested(id).0);
            let tested: BTreeSet<ValueId> = tested.collect();
            let values = &self.values;
            // A limit of an index is of use for as long as the index is.
            let is_limited = |id| values.limit(id).is_some_and(|(id, _)| tested.contains(&id));
            state
                .is_zero
                .retain(|&id, _| tested.contains(&id) || is_limited(id));
        }
        let block = self.block(edge, pc, &state)?;
        let old = self.blocks[block].incoming.get(&edge);
        if old != Some(&state) {
            self.blocks[block].incoming.insert(edge, state);
            self.blocks[block].first.get_or_insert(edge);
            self.join(block)?;
        }
        Ok(block)
    }

    /// Find out what holds on all edges that lead to `block`, and run it again if that has changed.
    fn join(&mut self, block: usize) -> Result<(), LiftError> {
        let draft = &self.blocks[block];
        let work = draft.incoming.values().map(State::size).sum();
        self.spend(work)?;
        let draft = &self.blocks[block];
        let mut states = draft.incoming.values();
        // Without edges, nothing leads here any more.
        let Some(mut new) = states.next().cloned() else {
            return Ok(());
        };
        // Going through states from better to worse ones ends. Going back and forth might not.
        let is_final = draft.visits >= MAX_FREE_VISITS;
        let states: Vec<&State> = states.chain(is_final.then_some(&draft.entry)).collect();
        for state in &states {
            new.restrict_facts(state);
        }
        for (index, item) in new.stack.iter_mut().enumerate() {
            let own = Value::Param { block, index };
            let known = self.values.known(&own);
            let is_own = |id: ValueId| Some(id) == known;
            // An edge that passes the parameter on as it is allows any value.
            let items = states.iter().map(|state| state.stack[index]);
            let mut items = std::iter::once(*item)
                .chain(items)
                .filter(|&id| !is_own(id));
            let first = items.next();
            let differs = items.any(|id| Some(id) != first);
            let was_param = is_final && is_own(draft.entry.stack[index]);
            *item = match first {
                Some(id) if !differs && !was_param => id,
                _ => self.values.id(own),
            };
        }
        if is_final {
            self.blocks[block].copies_nothing = true;
        }
        if let Some(copying) = self.copying_at(block, &new.stack) {
            new.copying = Some(copying);
        }
        let draft = &self.blocks[block];
        if draft.visits == 0 || new != draft.entry {
            self.blocks[block].entry = new;
            self.waiting.insert(block);
        }
        Ok(())
    }

    fn run(&mut self, block: usize) -> Result<(Vec<Effect>, DraftExit), LiftError> {
        let Draft { pc, ref entry, .. } = self.blocks[block];
        let mut state = entry.clone();
        let mut stack = std::mem::take(&mut state.stack);
        let mut effects = Vec::new();
        let failure = |effects| Ok((effects, DraftExit::Halt(INVALID, Vec::new(), None)));
        if pc == EXCEPTION {
            return failure(effects);
        }
        let (insns, cfg) = (self.insns, self.cfg);
        let Some(code) = cfg.blocks.get(&pc) else {
            return Ok((effects, DraftExit::Halt(0x00, Vec::new(), None)));
        };
        let next = code.end_pc;
        self.work += stack.len() + code.insn_end - code.insn_start;
        self.values.sums.remove(&block);
        for insn in &insns[code.insn_start..code.insn_end] {
            self.here = (block, insn.pc);
            let op = insn.opcode.byte;
            let depth = match op {
                0x80..=0x8f => usize::from(op - 0x7f),
                0x90..=0x9f => usize::from(op - 0x8e),
                _ => usize::from(insn.opcode.inputs),
            };
            let Some(bottom) = stack.len().checked_sub(depth) else {
                if self.entry.is_some() {
                    return Err(LiftError::NoFunction(pc));
                }
                return failure(effects);
            };
            match op {
                0x5b => {}
                0x50 => {
                    stack.pop();
                }
                // The constructor changes words of the code, but not how many there are.
                0x38 => stack.push(self.values.constant(word(self.code.len()))),
                0x58 => stack.push(self.values.constant(word(insn.pc))),
                0x5f..=0x7f => {
                    let word = insn.imm_as_word32().unwrap_or_default();
                    // Masks and negative numbers meet other constants everywhere, and they begin with ones.
                    let may_be_immutable = op == 0x7f && word[0] != 0xff;
                    stack.push(self.values.id(match may_be_immutable {
                        true => Value::Deployed {
                            at: insn.pc + 1,
                            word,
                        },
                        false => Value::Const(word),
                    }));
                }
                0x80..=0x8f => stack.push(stack[bottom]),
                0x90..=0x9f => {
                    let top = stack.len() - 1;
                    stack.swap(bottom, top);
                }
                _ if insn.opcode.is_unknown() || op == INVALID => {
                    return failure(effects);
                }
                _ => {
                    let args: Vec<ValueId> = stack.drain(bottom..).rev().collect();
                    let is_jump = matches!(op, 0x56 | 0x57);
                    let mut used = args.iter().skip(usize::from(is_jump));
                    if used.any(|&id| self.is_return_address(id)) {
                        return Err(LiftError::NoFunction(pc));
                    }
                    match op {
                        0x00 | 0xf3 | 0xfd | 0xff => {
                            let data = self.read_memory(op, &args, &state.memory);
                            return Ok((effects, DraftExit::Halt(op, args, data)));
                        }
                        0x56 | 0x57 => {
                            state.stack = stack;
                            let exit = self.jump(block, next, &args, state)?;
                            return Ok((effects, exit));
                        }
                        _ if is_pure(op) => stack.push(self.values.op(op, args)),
                        _ => {
                            let pc = insn.pc;
                            let result = (insn.opcode.outputs > 0)
                                .then(|| self.values.id(Value::Result { block, pc }));
                            let data = self.read_memory(op, &args, &state.memory);
                            let known = match &data {
                                _ if op == 0x3d => state.returned,
                                _ if op == 0x51 => result.and_then(|new| {
                                    let State {
                                        is_zero, memory, ..
                                    } = &mut state;
                                    self.values.loads.insert(new, args[0]);
                                    if memory.is_untouched() {
                                        self.values.early.insert(new);
                                    } else {
                                        self.values.early.remove(&new);
                                    }
                                    self.load(pc, args[0], new, is_zero, memory)
                                }),
                                Some(data) if op == 0x20 => data
                                    .whole()
                                    .map(|pieces| self.values.id(Value::Hash(pieces.to_vec()))),
                                _ => None,
                            };
                            match op {
                                0x3d => state.returned = known.or(result),
                                0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa => state.returned = None,
                                _ => {}
                            }
                            let at = Copied { block, pc };
                            let read = data.as_ref();
                            self.write_memory(op, &args, read, at, &mut state);
                            stack.extend(known.or(result));
                            effects.push(Effect {
                                pc,
                                op,
                                args,
                                data,
                                result,
                            });
                        }
                    }
                }
            }
            if stack.len() > MAX_STACK {
                return failure(effects);
            }
        }
        state.stack = stack;
        let edge = (block, false);
        Ok((
            effects,
            DraftExit::Goto(self.enter(edge, next, state)?, edge),
        ))
    }

    /// Where on the stack the address may be that a call at the end of `block` returns to, the likeliest place
    /// first. Empty if it is no call. It is one if `next` is there, the address right behind the jump, or if
    /// another address is there that this block pushed, or that any block pushed if no code runs into
    /// `target` from above. Otherwise it is likely where the two arms of a branch meet, as in `f(a ? b : c)`.
    ///
    /// solc shares equal code behind different calls, so they do not always return to `next`. Then the
    /// address that is pushed last can also be one of shared code that goes on at `next`. An argument that
    /// looks like an address is why there can be several places.
    fn return_places(
        &mut self,
        block: usize,
        next: usize,
        target: usize,
        stack: &[ValueId],
    ) -> Vec<usize> {
        let back = self.values.known(&Value::Const(word(next)));
        let back = back.filter(|_| self.cfg.valid_jumpdests.contains(&next));
        let mut places = Vec::new();
        for at in (0..stack.len()).rev() {
            // What the caller itself returns to is no argument.
            if self.is_return_address(stack[at]) {
                break;
            }
            if back == Some(stack[at]) && next != target {
                places.push(at);
                return places;
            }
            let address = self.return_address(stack[at]);
            if address == Some(target) {
                // This is a variable for the function that is called, if there is an address to return to
                // above it. Otherwise it is the way back from a call that was copied.
                if places.is_empty() {
                    self.used_up.insert(target);
                    return Vec::new();
                }
                continue;
            }
            if address.is_some_and(|address| !self.used_up.contains(&address)) {
                places.push(at);
            }
        }
        let above = self.cfg.blocks.get(&target);
        let above = above.and_then(|code| self.insns.get(code.insn_start.checked_sub(1)?));
        if above.is_none_or(|insn| !matches!(insn.opcode.byte, 0x00 | 0x56 | 0xf3 | 0xfd..=0xff)) {
            let before = &self.blocks[block].entry.stack;
            places.retain(|&at| !before.contains(&stack[at]));
        }
        places
    }

    fn jump(
        &mut self,
        block: usize,
        next: usize,
        args: &[ValueId],
        mut state: State,
    ) -> Result<DraftExit, LiftError> {
        let (jumps, falls) = ((block, false), (block, true));
        let condition = args.get(1).copied();
        let taken = condition.map_or(Some(true), |id| {
            if let Some(word) = self.values.as_const(id) {
                return Some(*word != [0; 32]);
            }
            let (tested, is_inverted) = self.values.tested(id);
            Some(*state.is_zero.get(&tested)? == is_inverted)
        });
        if taken == Some(false) {
            return Ok(DraftExit::Goto(self.enter(falls, next, state)?, falls));
        }
        let pc = self.blocks[block].pc;
        if self.is_return_address(args[0]) {
            let mut results = state.stack;
            let address_at = results.iter().position(|&id| self.is_return_address(id));
            if let Some(at) = address_at {
                results.remove(at);
            }
            if taken.is_none() || results.iter().any(|&id| self.is_return_address(id)) {
                return Err(LiftError::NoFunction(pc));
            }
            let summary = Rc::new(self.summary(&results, &state.memory));
            let returns = Callee::Returns {
                count: results.len(),
                summary,
                address_at,
            };
            return Ok(DraftExit::Return(results, returns));
        }
        let target = in_this_deployment(&self.values.list, args[0], MAX_WORD_DEPTH);
        let target = target.ok_or(LiftError::UnknownJump(pc))?;
        let target = number(&target).filter(|pc| self.cfg.valid_jumpdests.contains(pc));
        if let Some(target) = target.filter(|_| self.finds_calls && condition.is_none()) {
            self.work += state.stack.len();
            // Within a function of its own, the selector would not be known. Unoptimized code from Yul has one
            // that shifts the first word of the calldata.
            let mut items = state.stack.iter();
            let first_word = items.rposition(|&id| self.values.is_first_word(id));
            for at in self.return_places(block, next, target, &state.stack) {
                if first_word.is_some_and(|argument| argument > at) {
                    continue;
                }
                let callee = (target, state.stack.len() - at - 1);
                self.calls.entry(callee).or_default().insert(block);
                let known = self.callees.entry(callee).or_insert_with(|| {
                    self.new_callees.push(callee);
                    Callee::NeverReturns
                });
                let known = known.clone();
                let (count, summary, address_at) = match known {
                    Callee::Copied => continue,
                    Callee::NeverReturns => {
                        let args = state.stack.split_off(at + 1);
                        return Ok(DraftExit::Call(callee, args, None));
                    }
                    Callee::Returns {
                        count,
                        summary,
                        address_at,
                    } => (count, summary, address_at),
                };
                let back = self.return_address(state.stack[at]);
                let back = back.ok_or(LiftError::UnknownJump(pc))?;
                let args = state.stack.split_off(at + 1);
                let address = state.stack.pop();
                let known = self.apply(&summary, &args, &state.is_zero, &mut state.memory);
                for (index, known) in (0..count).zip(known) {
                    let id = self.values.id(Value::Returned { block, index });
                    state.stack.push(id);
                    let old = match known {
                        Some(same) => self.values.same.insert(id, same),
                        None => self.values.same.remove(&id),
                    };
                    // `id` stays the same, so nothing else would tell the blocks that have used this.
                    if old.is_some() && old != known {
                        self.waiting.extend(0..self.blocks.len());
                    }
                }
                if let Some((among_results, address)) = address_at.zip(address) {
                    state.stack.insert(at + among_results, address);
                    self.used_up.insert(back);
                }
                state.returned = None;
                state.copying = None;
                let next = self.enter(jumps, back, state)?;
                return Ok(DraftExit::Call(callee, args, Some(next)));
            }
        }
        let (mut then, mut otherwise) = (state.clone(), state);
        if let Some(id) = condition.filter(|_| taken.is_none()) {
            let (tested, is_inverted) = self.values.tested(id);
            then.is_zero.insert(tested, is_inverted);
            otherwise.is_zero.insert(tested, !is_inverted);
            self.leave_loop(&mut then, tested, is_inverted);
            self.leave_loop(&mut otherwise, tested, !is_inverted);
        }
        // Blocks that are found first run first. Loops go on where they do not jump, and what follows them should
        // only run once all is known about them.
        let condition = condition.filter(|_| taken.is_none());
        let otherwise = match condition {
            Some(_) => Some(self.enter(falls, next, otherwise)?),
            None => None,
        };
        let then = match target {
            Some(target) => self.enter(jumps, target, then)?,
            None => self.enter(jumps, EXCEPTION, State::new())?,
        };
        Ok(match condition.zip(otherwise) {
            Some((condition, otherwise)) => DraftExit::Branch(condition, then, otherwise),
            None => DraftExit::Goto(then, jumps),
        })
    }
}

impl Lifter<'_> {
    /// The reachable blocks, numbered in reverse postorder, in the values as well. `functions` has the
    /// numbers of all functions that are called.
    fn finish(mut self, functions: &BTreeMap<Entry, usize>) -> Lifted {
        let order = self.reverse_postorder();
        // They take most of the memory, so there should not be two of each.
        self.values.ids = HashMap::default();
        let effects = |draft: &mut Draft| std::mem::take(&mut draft.effects);
        let mut effects: Vec<_> = self.blocks.iter_mut().map(effects).collect();
        // An internal function can start with a loop, whose parameters are the arguments at first.
        let start = &self.blocks[0];
        let starts_with_params = start.incoming.get(&START).is_some_and(|state| {
            let mut items = start.entry.stack.iter().zip(&state.stack);
            items.any(|(item, argument)| item != argument)
        });
        let mut numbers = vec![usize::MAX; self.blocks.len()];
        for (number, &block) in order.iter().enumerate() {
            numbers[block] = number + usize::from(starts_with_params);
        }
        let edge = |target: usize, id: EdgeId| {
            let draft = &self.blocks[target];
            let new = draft.incoming.get(&id).map_or(&[][..], |s| &s.stack);
            let items = draft.entry.stack.iter().copied().zip(new.iter().copied());
            let assign = items.enumerate().filter(|&(index, (item, new))| {
                let own = Value::Param {
                    block: target,
                    index,
                };
                item != new && *self.values.get(item) == own
            });
            Edge {
                target: numbers[target],
                assign: assign.map(|(_, pair)| pair).collect(),
            }
        };
        let first = starts_with_params.then(|| Block {
            pc: start.pc,
            effects: Vec::new(),
            exit: Exit::Goto(edge(0, START)),
        });
        let blocks = order.iter().map(|&block| {
            let draft = &self.blocks[block];
            let exit = match &draft.exit {
                DraftExit::Goto(to, id) => Exit::Goto(edge(*to, *id)),
                DraftExit::Branch(condition, then, otherwise) => Exit::Branch {
                    condition: *condition,
                    then: edge(*then, (block, false)),
                    otherwise: edge(*otherwise, (block, true)),
                },
                DraftExit::Halt(op, args, data) => Exit::Halt {
                    op: *op,
                    args: args.clone(),
                    data: data.clone(),
                },
                DraftExit::Call(callee, args, next) => Exit::Call {
                    function: functions[callee],
                    args: args.clone(),
                    next: next.map(|to| edge(to, (block, false))),
                },
                DraftExit::Return(items, _) => Exit::Return(items.clone()),
            };
            Block {
                pc: draft.pc,
                effects: std::mem::take(&mut effects[block]),
                exit,
            }
        });
        let results = self.blocks.iter().find_map(|draft| match &draft.exit {
            DraftExit::Return(items, _) => Some(items.len()),
            _ => None,
        });
        let mut function = Function {
            blocks: first.into_iter().chain(blocks).collect(),
            arguments: self.entry.map_or(0, |(_, arguments)| arguments),
            results,
            values: self.values.list,
        };
        function.number_values(&numbers);
        function.drop_unused_params();
        let (behind, work) = function.follow_known_branches();
        function.drop_unused_params();
        // What was taken for granted in blocks that are gone does not matter.
        let number = |block: usize| {
            behind
                .get(numbers[block])
                .copied()
                .filter(|&n| n != usize::MAX)
        };
        let loads = |loads: BTreeSet<(usize, usize)>| {
            let loads = loads.into_iter();
            loads
                .filter_map(|(block, pc)| Some((number(block)?, pc)))
                .collect()
        };
        let pointers = self.values.pointers.into_iter();
        let sums = self.values.sums.into_iter();
        Lifted {
            function,
            pointers: pointers.map(|(id, all)| (id, loads(all))).collect(),
            sums: sums
                .filter_map(|(block, sums)| Some((number(block)?, sums)))
                .collect(),
            work,
        }
    }
}

impl Function {
    /// Values of blocks that are gone have no number, and nothing uses them.
    fn number_values(&mut self, numbers: &[usize]) {
        for value in &mut self.values {
            if let Value::Param { block, .. }
            | Value::Result { block, .. }
            | Value::Returned { block, .. } = value
            {
                *block = numbers.get(*block).copied().unwrap_or(usize::MAX);
            }
        }
        for block in &mut self.blocks {
            let end = match &mut block.exit {
                Exit::Halt { data, .. } => data.as_mut(),
                _ => None,
            };
            let data = block.effects.iter_mut().filter_map(|e| e.data.as_mut());
            for data in data.chain(end) {
                if let Rest::Copied(copied) | Rest::Padded(copied) = &mut data.rest {
                    copied.block = numbers.get(copied.block).copied().unwrap_or(usize::MAX);
                }
            }
        }
    }

    /// Drop parameters that no effect, condition, or end depends on.
    fn drop_unused_params(&mut self) {
        let mut sources: BTreeMap<ValueId, Vec<ValueId>> = BTreeMap::new();
        let mut used = Vec::new();
        for block in &self.blocks {
            used.extend(block.effects.iter().flat_map(|effect| &effect.args));
            let data = block.effects.iter().flat_map(|effect| &effect.data);
            used.extend(data.flat_map(|data| &data.pieces).map(|piece| piece.value));
            match &block.exit {
                Exit::Halt { args, data, .. } => {
                    used.extend(args);
                    let pieces = data.iter().flat_map(|data| &data.pieces);
                    used.extend(pieces.map(|piece| piece.value));
                }
                Exit::Call { args, .. } | Exit::Return(args) => used.extend(args),
                Exit::Branch { condition, .. } => used.push(*condition),
                Exit::Goto(_) => {}
            }
            for &(param, new) in block.exit.edges().flat_map(|edge| &edge.assign) {
                sources.entry(param).or_default().push(new);
            }
        }
        let mut is_live = vec![false; self.values.len()];
        while let Some(id) = used.pop() {
            if std::mem::replace(&mut is_live[id.0 as usize], true) {
                continue;
            }
            match self.value(id) {
                Value::Op { args, .. } => used.extend(args),
                Value::Hash(data) => used.extend(data.iter().map(|piece| piece.value)),
                Value::Param { .. } => used.extend(sources.get(&id).into_iter().flatten()),
                Value::Const(_)
                | Value::Deployed { .. }
                | Value::Result { .. }
                | Value::Argument(_)
                | Value::Returned { .. }
                | Value::ReturnAddress => {}
            }
        }
        for edge in self.blocks.iter_mut().flat_map(|b| b.exit.edges_mut()) {
            edge.assign.retain(|(param, _)| is_live[param.0 as usize]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    /// What lifting this costs in all.
    fn work(code: &[u8]) -> usize {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        let mut contract = Contract::new(code, &insns, &cfg);
        assert!(contract.lift([0; 4]).is_ok());
        contract.spent.work
    }

    /// Showing that pointers are pointers can cost more than lifting.
    #[test]
    fn proofs_count_as_work() {
        // x = mload(0x40); and often x += calldataload(4) & 0xff; mstore(x, 1);
        let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x60, 0x40, 0x51];
        let write = [
            0x60, 0x04, 0x35, 0x60, 0xff, 0x16, 0x01, 0x60, 0x01, 0x81, 0x52,
        ];
        code.extend(write.repeat(400));
        // Each instruction is looked at once.
        assert!(work(&code) > 10 * code.len(), "{}", work(&code));
    }

    /// Edges that go past a test are compared item by item.
    #[test]
    fn known_branches_count_as_work() {
        // x = calldataload(0) ? 1 : 0; if (x) sstore(1, 1);
        let code = [
            0x5f, 0x35, 0x60, 0x09, 0x57, 0x5f, 0x60, 0x0c, 0x56, 0x5b, 0x60, 0x01, 0x5b, 0x60,
            0x11, 0x57, 0x00, 0x5b, 0x60, 0x01, 0x80, 0x55, 0x00,
        ];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let mut contract = Contract::new(&code, &insns, &cfg);
        let trusted = Doubts::new();
        let mut lifter = Lifter::new(&contract, [0; 4], None, false, Some(&trusted));
        assert_eq!(lifter.explore(), Ok(()));
        let work = lifter.work;
        let lifted = lifter.finish(&BTreeMap::new());
        let branches = lifted.work;
        let (doubted, proof) = free_pointer::doubtful(&[lifted], 0x80);
        assert!(branches > 0 && proof > 0 && doubted.is_empty());
        assert!(contract.lift([0; 4]).is_ok());
        assert_eq!(contract.spent.work, work + branches + proof);
    }
}
