//! Does an unmatched call reach a `DELEGATECALL` that passes the caller's calldata on, and where
//! does the target address come from?
//!
//! The walk starts at PC 0 with a selector the bytecode never mentions, so dispatchers of any shape
//! fall through to the fallback. Only the first calldata word has a concrete value. Everything else
//! the caller or the chain controls is symbolic, and a branch on it is followed both ways.
//!
//! Because the walk is an execution, creation code embedded in a factory, library calls with
//! re-encoded arguments, and slot constants that are merely mentioned are not evidence.
//!
//! Four approximations: memory writes whose distance is not a constant are assumed not to overlap, except
//! that the address of a contract may be replaced by one that is not known, an address computed twice from
//! unknown values is assumed to be the same address, a copy or an answer of unknown length is either
//! complete or empty, and the walk stops after [`MAX_STEPS`], in which case targets found so far are kept.

use super::word::Word;
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use tiny_keccak::{Hasher, Keccak};

/// Instruction budget. Copying or scanning a state is charged by its size.
const MAX_STEPS: usize = 100_000;
const MAX_STACK: usize = 1024;
/// Words tracked in memory per path; later writes are forgotten.
const MAX_MEMORY_WORDS: usize = 128;
/// Terms in a linear expression before it becomes opaque.
const MAX_TERMS: usize = 4;
/// Words read from one `CODECOPY`.
const MAX_CODE_WORDS: usize = 4;

/// Targets that are listed for each kind of call. Proxies have one or two, but a loop of a few bytes can compute
/// another one on every turn.
const MAX_TARGETS: usize = 64;

/// Longest constant preimage hashed exactly.
const MAX_HASHED_BYTES: usize = 256;

/// Where the address of a forwarding `DELEGATECALL` comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Origin {
    /// Embedded in the code: a literal, or an immutable.
    Constant([u8; 20]),
    /// Low 160 bits of the storage word at a fixed slot.
    Slot([u8; 32]),
    /// Chosen by the function selector, as in an EIP-2535 facet table.
    Selector,
    /// Returned by another contract, which was asked for `implementation()` or something else.
    Answer { from: Place, implementation: bool },
    /// Zero or a precompile. No contract can be there.
    Nowhere,
    /// Anything else, such as a packed slot, a mapping entry, or an unmodeled value.
    Unresolved,
}

/// Where the address of a contract that is asked for the target comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Place {
    Constant([u8; 20]),
    Slot([u8; 32]),
    Unknown,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Constant(address) => write!(f, "0x{}", hex::encode(address)),
            Self::Slot(slot) => write!(f, "slot 0x{}", hex::encode(slot)),
            Self::Selector => f.write_str("chosen by the selector"),
            Self::Answer { from, .. } => match from {
                Place::Constant(address) => write!(f, "answer of 0x{}", hex::encode(address)),
                Place::Slot(slot) => write!(f, "answer of slot 0x{}", hex::encode(slot)),
                Place::Unknown => f.write_str("answer of an unknown contract"),
            },
            Self::Nowhere => f.write_str("no contract"),
            Self::Unresolved => f.write_str("unknown"),
        }
    }
}

/// What a call with an unknown selector can do.
#[derive(Debug, Default)]
pub(crate) struct Forwarding {
    /// Targets that get the caller's calldata.
    pub origins: BTreeSet<Origin>,
    /// Targets of the other `DELEGATECALL`s and `CALLCODE`s on the way. Their code runs on the same storage.
    pub others: BTreeSet<Origin>,
    /// Some way was not followed to its end, because the budget ran out or a jump target is unknown, or there are
    /// more targets than [`MAX_TARGETS`].
    pub is_partial: bool,
    /// Fixed storage slots read on the way.
    pub slots_read: BTreeSet<[u8; 32]>,
}

impl Forwarding {
    /// `forwards` tells whether it gets the caller's calldata.
    fn add_target(&mut self, origin: Origin, forwards: bool) {
        let targets = if forwards {
            &mut self.origins
        } else {
            &mut self.others
        };
        if targets.len() < MAX_TARGETS || targets.contains(&origin) {
            targets.insert(origin);
        } else {
            self.is_partial = true;
        }
    }
}

pub(crate) fn walk(code: &[u8], insns: &[Instruction]) -> Forwarding {
    let mut walker = Walker::new(code, insns);
    walker.run();
    walker.found
}

type Id = u32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Expr {
    Const(Word),
    /// `CALLDATALOAD(0)`.
    Head,
    CalldataSize,
    /// `sum(coefficient * term) + constant`, modulo 2**256.
    Sum(Vec<(Id, Word)>, Word),
    /// A pure function of its operands.
    Op(u8, Id, Id),
    /// Storage word at a slot.
    Load(Id),
    /// First word returned by a call to a contract with this selector.
    Answer(Id, Option<u32>),
    /// Only this many leading bytes of the word are known: the end of a string copied from code.
    Prefix(Word, usize),
    /// `ADDRESS`.
    This,
    /// Unmodeled value produced at a PC.
    Opaque(usize),
}

/// How a value differs between all selectors that the code does not name. The walked one stands for them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// It is the same for each of them, or does not depend on the selector.
    Same,
    /// The whole selector, from this bit on.
    Selector(u32),
    /// Zero for one selector at most, which the code names.
    Difference,
    /// Read from a table in the code.
    LookedUp,
    /// A range of them, or a part of the four bytes, can make a difference.
    Varies,
}

struct Node {
    expr: Expr,
    /// Value in the walked call, if it depends only on the code and the first calldata word.
    value: Option<Word>,
    /// Depends on the first calldata word.
    from_head: bool,
    /// Can have another value when it is computed again: storage, answers, and unmodeled values.
    varies: bool,
    scope: Scope,
}

#[derive(Default)]
struct Arena {
    nodes: Vec<Node>,
    ids: HashMap<Expr, Id>,
    head_value: Option<Word>,
}

impl Arena {
    fn node(&self, id: Id) -> &Node {
        &self.nodes[id as usize]
    }

    fn value(&self, id: Id) -> Option<Word> {
        self.node(id).value
    }

    fn constant(&self, id: Id) -> Option<Word> {
        match self.node(id).expr {
            Expr::Const(word) => Some(word),
            _ => None,
        }
    }

    fn add(&mut self, expr: Expr) -> Id {
        if let Some(&id) = self.ids.get(&expr) {
            return id;
        }
        let (value, from_head) = match &expr {
            Expr::Const(word) => (Some(*word), false),
            Expr::Head => (self.head_value, true),
            Expr::Op(op, a, b) => (
                self.value(*a)
                    .zip(self.value(*b))
                    .and_then(|(a, b)| Word::apply(*op, a, b)),
                self.node(*a).from_head || self.node(*b).from_head,
            ),
            Expr::Load(slot) => (None, self.node(*slot).from_head),
            // Sums are only added by `linear`, which knows the value.
            Expr::Sum(..)
            | Expr::CalldataSize
            | Expr::Answer(..)
            | Expr::Prefix(..)
            | Expr::This
            | Expr::Opaque(_) => (None, false),
        };
        self.insert(expr, value, from_head)
    }

    fn insert(&mut self, expr: Expr, value: Option<Word>, from_head: bool) -> Id {
        let id = self.nodes.len() as Id;
        let varies = match &expr {
            Expr::Load(_) | Expr::Answer(..) | Expr::Opaque(_) => true,
            Expr::Op(_, a, b) => self.node(*a).varies || self.node(*b).varies,
            Expr::Sum(terms, _) => terms.iter().any(|&(term, _)| self.node(term).varies),
            Expr::Const(_) | Expr::Head | Expr::CalldataSize | Expr::Prefix(..) | Expr::This => {
                false
            }
        };
        let scope = self.scope(&expr);
        self.ids.insert(expr.clone(), id);
        self.nodes.push(Node {
            expr,
            value,
            from_head,
            varies,
            scope,
        });
        id
    }

    fn word(&mut self, word: Word) -> Id {
        self.add(Expr::Const(word))
    }

    /// `word`, read from code at an offset that depends on the selector.
    fn looked_up(&mut self, from: Id, word: Word) -> Id {
        let found = self.word(word);
        let expr = Expr::Op(0x39, from, found);
        match self.ids.get(&expr) {
            Some(&id) => id,
            None => self.insert(expr, Some(word), true),
        }
    }

    fn unary(&mut self, op: u8, a: Id) -> Id {
        if let Some(word) = self.constant(a).and_then(|a| Word::apply_unary(op, a)) {
            return self.word(word);
        }
        let expr = Expr::Op(op, a, a);
        if let Some(&id) = self.ids.get(&expr) {
            return id;
        }
        let value = self.value(a).and_then(|a| Word::apply_unary(op, a));
        let from_head = self.node(a).from_head;
        self.insert(expr, value, from_head)
    }

    /// `a` is the top of the stack and `b` the item below it.
    fn binary(&mut self, op: u8, a: Id, b: Id) -> Id {
        if let (Some(x), Some(y)) = (self.constant(a), self.constant(b))
            && let Some(word) = Word::apply(op, x, y)
        {
            return self.word(word);
        }
        // `after - before` is not zero because both were read by the same instruction, so a value
        // that is only known because such terms cancel must not decide a branch.
        if matches!(op, 0x01 | 0x03)
            && let Some(id) = self.linear(op, a, b)
            && (self.value(id).is_none() || !(self.node(a).varies || self.node(b).varies))
        {
            return id;
        }
        self.add(Expr::Op(op, a, b))
    }

    /// `ADD`/`SUB` in canonical form, so that `(p + n) - p` is `n` again.
    fn linear(&mut self, op: u8, a: Id, b: Id) -> Option<Id> {
        let (left, x) = self.terms(a);
        let (right, y) = self.terms(b);
        let mut terms: BTreeMap<Id, Word> = left.into_iter().collect();
        for (term, coefficient) in right {
            let entry = terms.entry(term).or_insert(Word::ZERO);
            *entry = Word::apply(op, *entry, coefficient)?;
        }
        terms.retain(|_, coefficient| *coefficient != Word::ZERO);
        let constant = Word::apply(op, x, y)?;
        let terms: Vec<_> = terms.into_iter().collect();
        match terms.as_slice() {
            [] => Some(self.word(constant)),
            [(term, Word::ONE)] if constant == Word::ZERO => Some(*term),
            _ if terms.len() > MAX_TERMS => None,
            _ => {
                let expr = Expr::Sum(terms, constant);
                if let Some(&id) = self.ids.get(&expr) {
                    return Some(id);
                }
                let value = self
                    .value(a)
                    .zip(self.value(b))
                    .and_then(|(a, b)| Word::apply(op, a, b));
                let from_head = self.node(a).from_head || self.node(b).from_head;
                Some(self.insert(expr, value, from_head))
            }
        }
    }

    fn terms(&self, id: Id) -> (Vec<(Id, Word)>, Word) {
        match &self.node(id).expr {
            Expr::Const(word) => (Vec::new(), *word),
            Expr::Sum(terms, constant) => (terms.clone(), *constant),
            _ => (vec![(id, Word::ONE)], Word::ZERO),
        }
    }

    /// `a - b` for two addresses, if it is the same on every path.
    fn distance(&mut self, a: Id, b: Id) -> Option<Word> {
        let difference = self.linear(0x03, a, b)?;
        self.constant(difference)
    }

    /// Whether `size` bytes hold all calldata, possibly followed by appended data.
    fn covers_calldata(&self, size: Id) -> bool {
        let (terms, constant) = self.terms(size);
        // Whatever is added to it must not be able to make it shorter.
        !constant.is_negative()
            && terms.iter().all(|(_, c)| !c.is_negative())
            && terms
                .iter()
                .any(|&(t, c)| c == Word::ONE && self.node(t).expr == Expr::CalldataSize)
    }

    /// How `expr` differs between the calls that the walked one stands for.
    fn scope(&self, expr: &Expr) -> Scope {
        use Scope::{Difference, LookedUp, Same, Selector, Varies};
        let small = |n: Word| n.as_usize().and_then(|n| u32::try_from(n).ok());
        let power = |w: Word| w.is_power_of_two().then(|| w.trailing_zeros());
        let lower = |at: u32, by: Option<u32>| by.and_then(|by| at.checked_sub(by));
        let masked = |at: u32, mask: Word| keeps(mask, at, 32).then_some(at);
        let (op, a, b) = match expr {
            Expr::Head => return Selector(224),
            Expr::Op(op, a, b) => (*op, *a, *b),
            Expr::Sum(terms, _) if terms.iter().all(|&(t, _)| self.node(t).scope == Same) => {
                return Same;
            }
            Expr::Sum(terms, _) => {
                return match terms[..] {
                    [(term, factor)] if factor == Word::ONE || factor == Word::MAX => {
                        match self.node(term).scope {
                            Selector(_) => Difference,
                            _ => Varies,
                        }
                    }
                    _ => Varies,
                };
            }
            _ => return Same,
        };
        let moved = match (op, self.node(a).scope, self.node(b).scope) {
            (0x39, ..) => return LookedUp,
            (_, Same, Same) => return Same,
            (0x15, Selector(_) | Difference, _) => return Same,
            (0x14, Selector(_), Same | LookedUp) | (0x14, Same | LookedUp, Selector(_)) => {
                return Same;
            }
            (0x18, Selector(_), Same | LookedUp) | (0x18, Same | LookedUp, Selector(_)) => {
                return Difference;
            }
            (0x1c, _, Selector(at)) => lower(at, self.constant(a).and_then(small)),
            (0x04, Selector(at), _) => lower(at, self.constant(b).and_then(power)),
            (0x16, _, Selector(at)) => self.constant(a).and_then(|mask| masked(at, mask)),
            (0x16, Selector(at), _) => self.constant(b).and_then(|mask| masked(at, mask)),
            _ => None,
        };
        moved.map_or(Varies, Selector)
    }

    fn origin(&self, target: Id) -> Origin {
        if self.node(target).from_head {
            return Origin::Selector;
        }
        match self.place(target) {
            // The range of the precompiles.
            Place::Constant(address) if address[..18] == [0; 18] => Origin::Nowhere,
            Place::Constant(address) => Origin::Constant(address),
            Place::Slot(slot) => Origin::Slot(slot),
            Place::Unknown => match self.node(self.address_source(target)).expr {
                Expr::Answer(callee, selector) => Origin::Answer {
                    from: self.place(callee),
                    implementation: selector == Some(0x5c60_da1b),
                },
                _ => Origin::Unresolved,
            },
        }
    }

    fn place(&self, target: Id) -> Place {
        if let Some(word) = self.constant(target) {
            return Place::Constant(low_address(word));
        }
        match self.node(self.address_source(target)).expr {
            Expr::Load(slot) => {
                (self.constant(slot)).map_or(Place::Unknown, |slot| Place::Slot(slot.to_be_bytes()))
            }
            _ => Place::Unknown,
        }
    }

    /// Strip masks and shifts under which the low 160 bits of the result are still the low 160 bits
    /// of the source. An address packed at another offset is not stripped and stays unresolved.
    fn address_source(&self, id: Id) -> Id {
        /// Highest position at which 160 bits still fit in a word.
        const HIGHEST: u32 = 96;
        /// Compilers need a handful. Each call looks at all of them again.
        const MAX_STRIPPED: usize = 32;
        let mut source = id;
        // The address is bits `at..at + 160` of `source`.
        let mut at = 0u32;
        for _ in 0..MAX_STRIPPED {
            let Expr::Op(op, a, b) = self.node(source).expr else {
                return if at == 0 { source } else { id };
            };
            let (x, y) = (self.constant(a), self.constant(b));
            let distance = |n: Word| n.as_usize().and_then(|n| u32::try_from(n).ok());
            let power = |w: Word| w.is_power_of_two().then(|| w.trailing_zeros());
            let (next, moved) = match (op, x, y) {
                (0x16, Some(mask), _) if keeps(mask, at, 160) => (b, Some(at)),
                (0x16, _, Some(mask)) if keeps(mask, at, 160) => (a, Some(at)),
                (0x1c, Some(n), _) => (b, distance(n).and_then(|n| at.checked_add(n))),
                (0x1b, Some(n), _) => (b, distance(n).and_then(|n| at.checked_sub(n))),
                // Before Constantinople, solc shifted with DIV and MUL.
                (0x04, _, Some(d)) => (a, power(d).and_then(|n| at.checked_add(n))),
                (0x02, Some(m), _) => (b, power(m).and_then(|n| at.checked_sub(n))),
                (0x02, _, Some(m)) => (a, power(m).and_then(|n| at.checked_sub(n))),
                _ => return id,
            };
            match moved {
                Some(moved) if moved <= HIGHEST => (source, at) = (next, moved),
                _ => return id,
            }
        }
        id
    }
}

/// Whether `mask` keeps all of the bits `at..at + len`.
fn keeps(mask: Word, at: u32, len: u32) -> bool {
    let shifted = |word, by: u32| Word::apply(0x1c, Word::new(by.into()), word);
    let ones = shifted(Word::MAX, 256 - len);
    let kept = shifted(mask, at).zip(ones);
    ones.is_some() && kept.and_then(|(mask, ones)| Word::apply(0x16, mask, ones)) == ones
}

fn low_address(word: Word) -> [u8; 20] {
    let mut address = [0; 20];
    address.copy_from_slice(&word.to_be_bytes()[12..]);
    address
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    /// Index of the next instruction.
    at: usize,
    stack: Vec<Id>,
    /// Memory words by offset expression.
    memory: BTreeMap<Id, Id>,
    /// First word returned by the latest call, or `None` if nothing was returned.
    answer: Option<Id>,
    /// Whether what runs from here on only adds targets and does not tell what kind of proxy this is: the caller's
    /// calldata was passed on already, a copy was empty, or a word in memory was replaced.
    is_aside: bool,
    /// Whether anything was written to memory, which starts out zeroed.
    written: bool,
    /// Whether something was written to an unknown place, which can be that of any word in `memory`.
    may_overlap: bool,
    /// An `MSIZE` that is behind all words in `memory`.
    end: Option<Id>,
}

impl State {
    fn pop(&mut self) -> Option<Id> {
        self.stack.pop()
    }

    fn size(&self) -> usize {
        self.stack.len() + self.memory.len()
    }
}

struct Walker<'a> {
    code: &'a [u8],
    insns: &'a [Instruction],
    /// Instruction index of every `JUMPDEST`.
    destinations: HashMap<usize, usize>,
    arena: Arena,
    queue: VecDeque<State>,
    seen: HashSet<State>,
    steps: usize,
    found: Forwarding,
}

impl<'a> Walker<'a> {
    fn new(code: &'a [u8], insns: &'a [Instruction]) -> Self {
        let destinations = insns
            .iter()
            .enumerate()
            .filter(|(_, insn)| insn.opcode.byte == 0x5b)
            .map(|(idx, insn)| (insn.pc, idx))
            .collect();
        let selector = Word::new(unmentioned_selector(code).into());
        Self {
            code,
            insns,
            destinations,
            arena: Arena {
                head_value: Word::apply(0x1b, Word::new(224), selector),
                ..Arena::default()
            },
            queue: VecDeque::new(),
            seen: HashSet::new(),
            steps: 0,
            found: Forwarding::default(),
        }
    }

    /// Breadth-first, so a loop with a symbolic bound cannot starve the paths that leave it.
    fn run(&mut self) {
        self.queue.push_back(State {
            at: 0,
            stack: Vec::new(),
            memory: BTreeMap::new(),
            answer: None,
            is_aside: false,
            written: false,
            may_overlap: false,
            end: None,
        });
        while let Some(mut state) = self.queue.pop_front() {
            while self.step(&mut state).is_some() {
                if self.steps >= MAX_STEPS {
                    self.found.is_partial = true;
                    return;
                }
            }
        }
    }

    fn enqueue(&mut self, state: State) {
        self.steps += state.size();
        if self.seen.insert(state.clone()) {
            self.queue.push_back(state);
        }
    }

    /// Execute one instruction. `None` ends the path, including every exceptional halt.
    fn step(&mut self, state: &mut State) -> Option<()> {
        self.steps += 1;
        let insn = self.insns.get(state.at)?;
        state.at += 1;
        let op = insn.opcode.byte;
        match op {
            0x5f..=0x7f => {
                let word = Word::from_be_bytes(insn.imm_as_word32()?);
                state.stack.push(self.arena.word(word));
            }
            0x80..=0x8f => {
                let index = state.stack.len().checked_sub(usize::from(op - 0x7f))?;
                state.stack.push(state.stack[index]);
            }
            0x90..=0x9f => {
                let top = state.stack.len().checked_sub(1)?;
                let other = top.checked_sub(usize::from(op - 0x8f))?;
                state.stack.swap(top, other);
            }
            0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
                let (a, b) = (state.pop()?, state.pop()?);
                state.stack.push(self.arena.binary(op, a, b));
            }
            0x15 | 0x19 => {
                let a = state.pop()?;
                state.stack.push(self.arena.unary(op, a));
            }
            0x20 => {
                let (offset, len) = (state.pop()?, state.pop()?);
                let hash = self.hash(state, offset, len, insn.pc);
                state.stack.push(hash);
            }
            0x30 => state.stack.push(self.arena.add(Expr::This)),
            0x35 => {
                let offset = state.pop()?;
                let expr = if self.arena.value(offset) == Some(Word::ZERO) {
                    Expr::Head
                } else {
                    Expr::Opaque(insn.pc)
                };
                state.stack.push(self.arena.add(expr));
            }
            0x36 => state.stack.push(self.arena.add(Expr::CalldataSize)),
            0x37 | 0x39 | 0x3e | 0x5e => {
                let (to, from, len) = (state.pop()?, state.pop()?, state.pop()?);
                self.copy(state, op, to, from, len);
            }
            0x38 => {
                let len = Word::new(self.code.len() as u128);
                state.stack.push(self.arena.word(len));
            }
            // Known at every location. Clones use it at address 0 as a one-byte zero.
            0x58 => {
                let pc = Word::new(insn.pc as u128);
                state.stack.push(self.arena.word(pc));
            }
            0x3c => {
                state.pop()?;
                let (to, _, len) = (state.pop()?, state.pop()?, state.pop()?);
                self.clobber(state, to, self.arena.constant(len));
            }
            // Zero until a contract is called or created. Clones use it as a one-byte zero.
            0x3d if state.answer.is_none() => state.stack.push(self.arena.word(Word::ZERO)),
            0x51 => {
                let offset = state.pop()?;
                let word = match state.memory.get(&offset) {
                    Some(&word) => word,
                    None => self.arena.add(Expr::Opaque(insn.pc)),
                };
                // Pointers are not told apart, only what can be the address of a contract.
                if state.may_overlap && self.is_place(word) {
                    let mut other = state.clone();
                    other.is_aside = true;
                    other.stack.push(self.arena.add(Expr::Opaque(insn.pc)));
                    self.enqueue(other);
                }
                state.stack.push(word);
            }
            0x52 => {
                let (offset, word) = (state.pop()?, state.pop()?);
                self.clobber(state, offset, Some(Word::new(32)));
                self.remember(state, offset, word);
            }
            0x53 => {
                let (offset, _) = (state.pop()?, state.pop()?);
                self.clobber(state, offset, Some(Word::ONE));
            }
            // Vyper copies the calldata to there.
            0x59 => {
                let end = self.arena.add(Expr::Opaque(insn.pc));
                state.end = Some(end);
                state.stack.push(end);
            }
            0x54 => {
                let slot = state.pop()?;
                if let Some(slot) = self.arena.constant(slot).filter(|_| !state.is_aside) {
                    self.found.slots_read.insert(slot.to_be_bytes());
                }
                state.stack.push(self.arena.add(Expr::Load(slot)));
            }
            0x56 => {
                let target = state.pop()?;
                state.at = self.destination(target)?;
                self.enqueue(state.clone());
                return None;
            }
            0x57 => {
                let (target, condition) = (state.pop()?, state.pop()?);
                let taken = (self.arena.value(condition))
                    .filter(|_| {
                        !matches!(
                            self.arena.node(condition).scope,
                            Scope::Varies | Scope::LookedUp
                        )
                    })
                    .map(|c| c != Word::ZERO);
                if taken != Some(true) {
                    self.enqueue(state.clone());
                }
                if taken != Some(false) {
                    state.at = self.destination(target)?;
                    self.enqueue(state.clone());
                }
                return None;
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => self.call(state, op, insn.pc)?,
            _ if insn.opcode.is_terminator || insn.opcode.is_unknown() => return None,
            _ => {
                for _ in 0..insn.opcode.inputs {
                    state.pop()?;
                }
                for _ in 0..insn.opcode.outputs {
                    state.stack.push(self.arena.add(Expr::Opaque(insn.pc)));
                }
                // A constructor that reverts returns data.
                if matches!(op, 0xf0 | 0xf5) {
                    state.answer = Some(self.arena.add(Expr::Opaque(insn.pc)));
                }
            }
        }
        (state.stack.len() <= MAX_STACK).then_some(())
    }

    /// Whether a word can be the address of a contract that is known.
    fn is_place(&self, word: Id) -> bool {
        !matches!(
            self.arena.origin(word),
            Origin::Nowhere | Origin::Unresolved | Origin::Selector
        )
    }

    fn destination(&mut self, target: Id) -> Option<usize> {
        let node = self.arena.node(target);
        // Another selector can have another target. In a table of the code, the walked one stands for all of them.
        self.found.is_partial |= matches!(
            node.scope,
            Scope::Selector(_) | Scope::Difference | Scope::Varies
        );
        let Some(pc) = node.value else {
            self.found.is_partial = true;
            return None;
        };
        self.destinations.get(&pc.as_usize()?).copied()
    }

    fn call(&mut self, state: &mut State, op: u8, pc: usize) -> Option<()> {
        state.pop()?;
        let callee = state.pop()?;
        if matches!(op, 0xf1 | 0xf2) {
            state.pop()?;
        }
        let (input, input_len) = (state.pop()?, state.pop()?);
        let (output, output_len) = (state.pop()?, state.pop()?);

        let head = self.arena.add(Expr::Head);
        if matches!(op, 0xf2 | 0xf4)
            && self.arena.node(self.arena.address_source(callee)).expr != Expr::This
        {
            let origin = self.arena.origin(callee);
            let forwards = op == 0xf4
                && !state.is_aside
                && state.memory.get(&input) == Some(&head)
                && self.arena.covers_calldata(input_len);
            self.found.add_target(origin, forwards);
            state.is_aside |= forwards;
        }

        let selector = self.outgoing_selector(state, input);
        let answer = self.arena.add(Expr::Answer(callee, selector));
        let len = self.arena.constant(output_len);
        state.stack.push(self.arena.add(Expr::Opaque(pc)));
        self.overwrite(state, output, len, |before| before.answer = None);
        if len.is_some_and(|n| n >= Word::new(32)) {
            self.remember(state, output, answer);
        }
        state.answer = Some(answer);
        Some(())
    }

    /// Selector at the start of call input: the high bytes of a word written there, or the low
    /// bytes of a word written 28 bytes earlier (`mstore(0, selector)` with input at `0x1c`).
    fn outgoing_selector(&mut self, state: &State, input: Id) -> Option<u32> {
        let word_at = |arena: &Arena, offset: Id| {
            let word = arena.constant(*state.memory.get(&offset)?)?;
            Some(word.to_be_bytes())
        };
        let be = |bytes: &[u8]| bytes.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        if let Some(word) = word_at(&self.arena, input) {
            return Some(be(&word[..4]));
        }
        let gap = self.arena.word(Word::new(28));
        let earlier = self.arena.binary(0x03, input, gap);
        word_at(&self.arena, earlier).map(|word| be(&word[28..]))
    }

    fn copy(&mut self, state: &mut State, op: u8, to: Id, from: Id, len: Id) {
        let moved = state.memory.get(&from).copied();
        let zeroed = !state.written;
        let len = self.arena.constant(len);
        if len.is_some() {
            self.clobber(state, to, len);
        } else {
            self.overwrite(state, to, len, |before| {
                if op == 0x3e {
                    before.answer = None;
                }
            });
        }
        let from_start = self.arena.value(from) == Some(Word::ZERO);
        let whole_word = len.is_none_or(|n| n >= Word::new(32));
        let word = match op {
            0x37 if from_start && whole_word => Some(self.arena.add(Expr::Head)),
            0x3e if from_start && whole_word => state.answer,
            0x5e if whole_word => moved,
            0x39 => return self.copy_code(state, to, from, len, zeroed),
            _ => None,
        };
        if let Some(word) = word {
            self.remember(state, to, word);
        }
    }

    /// Constants and strings that solc keeps in data, Vyper immutables, and Vyper jump tables. A
    /// table entry is two bytes copied to the end of a word that is still `zeroed`.
    fn copy_code(&mut self, state: &mut State, to: Id, from: Id, len: Option<Word>, zeroed: bool) {
        let (Some(start), Some(len)) = (
            self.arena.value(from).and_then(Word::as_usize),
            len.and_then(Word::as_usize),
        ) else {
            return;
        };
        let aligned = self.arena.constant(to).and_then(Word::as_usize);
        let (lead, zeroed) = match aligned {
            Some(to) if zeroed => (to % 32, true),
            _ => (0, false),
        };
        let back = self.arena.word(Word::new(lead as u128));
        let first = self.arena.binary(0x03, to, back);
        let end = len.saturating_add(lead);
        for word_index in 0..end.div_ceil(32).min(MAX_CODE_WORDS) {
            let mut bytes = [0u8; 32];
            let known = end - 32 * word_index;
            for (i, byte) in bytes.iter_mut().enumerate().take(known) {
                let at = (32 * word_index + i).checked_sub(lead);
                let at = at.and_then(|at| at.checked_add(start));
                *byte = at.and_then(|at| self.code.get(at)).copied().unwrap_or(0);
            }
            let word = Word::from_be_bytes(bytes);
            let id = if known < 32 && !zeroed {
                self.arena.add(Expr::Prefix(word, known))
            } else if self.arena.node(from).from_head {
                self.arena.looked_up(from, word)
            } else {
                self.arena.word(word)
            };
            let by = self.arena.word(Word::new(32 * word_index as u128));
            let offset = self.arena.binary(0x01, first, by);
            self.remember(state, offset, id);
        }
    }

    /// `KECCAK256`: exact if every hashed byte is a constant, as in `keccak256("app.proxy.slot")`.
    /// Otherwise only what the hashed words depend on is kept.
    fn hash(&mut self, state: &State, offset: Id, len: Id, pc: usize) -> Id {
        let len = self.arena.constant(len);
        self.steps += state.memory.len();
        if let Some(bytes) = self.constant_bytes(state, offset, len) {
            let mut hash = [0u8; 32];
            let mut hasher = Keccak::v256();
            hasher.update(&bytes);
            hasher.finalize(&mut hash);
            return self.arena.word(Word::from_be_bytes(hash));
        }
        let mut hash = self.arena.add(Expr::Opaque(pc));
        for (&at, &word) in &state.memory {
            if let Some(distance) = self.arena.distance(at, offset)
                && len.is_none_or(|len| distance < len)
            {
                hash = self.arena.add(Expr::Op(0x20, hash, word));
            }
        }
        hash
    }

    fn constant_bytes(&mut self, state: &State, offset: Id, len: Option<Word>) -> Option<Vec<u8>> {
        let len = len?.as_usize().filter(|&n| n <= MAX_HASHED_BYTES)?;
        let mut bytes = Vec::with_capacity(len.next_multiple_of(32));
        while bytes.len() < len {
            let by = self.arena.word(Word::new(bytes.len() as u128));
            let at = self.arena.binary(0x01, offset, by);
            let word = match self.arena.node(*state.memory.get(&at)?).expr {
                Expr::Const(word) => word,
                Expr::Prefix(word, known) if len - bytes.len() <= known => word,
                _ => return None,
            };
            bytes.extend(word.to_be_bytes());
        }
        bytes.truncate(len);
        Some(bytes)
    }

    fn remember(&self, state: &mut State, offset: Id, word: Id) {
        if state.memory.len() < MAX_MEMORY_WORDS {
            state.memory.insert(offset, word);
        }
    }

    /// [`Self::clobber`] for data that may be empty. If a known word is there, a way on which it stays is followed as well,
    /// after `empty` has told its state so.
    fn overwrite(
        &mut self,
        state: &mut State,
        offset: Id,
        len: Option<Word>,
        empty: impl FnOnce(&mut State),
    ) {
        let mut before = state.clone();
        self.clobber(state, offset, len);
        if state.memory.len() < before.memory.len() {
            empty(&mut before);
            before.is_aside = true;
            self.enqueue(before);
        }
    }

    /// Forget words overlapping `len` bytes at `offset` (to the end of memory if unknown).
    fn clobber(&mut self, state: &mut State, offset: Id, len: Option<Word>) {
        if len == Some(Word::ZERO) {
            return;
        }
        state.written = true;
        let is_behind_all = state.end == Some(offset);
        if !is_behind_all {
            state.end = None;
        }
        self.steps += state.memory.len();
        let arena = &mut self.arena;
        let may_overlap = &mut state.may_overlap;
        state.memory.retain(|&at, _| {
            let Some(distance) = arena.distance(at, offset) else {
                *may_overlap |= !is_behind_all;
                return true;
            };
            let ends_before = distance.is_negative()
                && Word::apply(0x01, distance, Word::new(32))
                    .is_some_and(|end| end.is_negative() || end == Word::ZERO);
            let starts_after = !distance.is_negative() && len.is_some_and(|len| distance >= len);
            ends_before || starts_after
        });
    }
}

/// Four bytes that occur nowhere in the code, so that no dispatcher can match them.
fn unmentioned_selector(code: &[u8]) -> u32 {
    let mentioned: HashSet<&[u8]> = code.windows(4).collect();
    let mut selector = 0x9e37_79b9u32;
    while mentioned.contains(selector.to_be_bytes().as_slice()) {
        selector = selector.wrapping_add(0x9e37_79b9);
    }
    selector
}
