//! Follows one call through the code, on each way that it can go.
//!
//! The arguments of the call are unknown, but well-formed: a `uint8` is a word of which only the lowest
//! byte is unknown. The checks that solc makes on arguments then have a known result, and so has nearly
//! everything else in a function that only returns a variable. A jump that depends on something unknown
//! splits the call in two, and both parts go on with what the jump says about it. An instruction whose
//! effect is not followed ends the walk without a result, so what is found holds for every such call in
//! every state of the chain.
//!
//! `SSTORE` and `LOG` are followed. Each write begins a new [state](State) of the storage, and what is read
//! later belongs to that state, unless the slot is certainly another one. As in all Solidity code, places
//! that are hashes of different things count as different, and as none of the first slots.
//!
//! A `STATICCALL` has no effect. It is followed if the code treats its result as solc does: a failure is
//! passed on, a result that is too short is refused, and what is behind the result changes nothing. Vyper up to
//! 0.3.0 does not pass a failure on but refuses it without data, which is the other way that is followed.
//!
//! The contract that a `CALL` runs can do anything, also call this one. So a `CALL` begins a new state in which
//! every slot, balance, and code may be another one. If the code asks for words, it has to treat them as solc
//! does. Otherwise it gets a flag that says whether the call succeeded, and data of unknown size, on which
//! nothing may depend but a `REVERT` with all of it. If something does, the call is followed for an answer of no bytes,
//! of less than a word, and of a word or more: tokens return a flag or nothing, and code for both looks at that.
//!
//! A loop whose number of rounds is not known would never end. So where one begins, each word that a round changes
//! becomes [some word](Source::Carried), and the storage some storage. What is followed from there is any round, and it
//! ends where the next one begins with words that are allowed there.

use super::layout::{Layout, Marks};
use super::lengths::is_same_inside_a_word;
use crate::cfa::hash::Seeded;
use crate::disasm::Instruction;
use crate::selector::word::Word;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use tiny_keccak::{Hasher, Keccak};

/// Tables that contracts choose the keys of. See [`Seeded`].
type HashMap<K, V> = std::collections::HashMap<K, V, Seeded>;
type HashSet<T> = std::collections::HashSet<T, Seeded>;

/// Bytes of memory that a call may use.
const MAX_MEMORY: usize = 1 << 14;
/// Sources nested in one another that are kept apart. Deeper ones are just some word. What a share in a pool is worth
/// takes about twelve.
const MAX_DEPTH: u8 = 24;
const MAX_STACK: usize = 1024;
/// Bytes of a word.
const WORD: usize = 32;
/// Bytes that are hashed at once and kept. Nobody could read an expression for more.
const MAX_HASHED: usize = 512;
/// Writes and events of one call, and bytes of data in one event.
const MAX_EFFECTS: usize = 32;
const MAX_LOGGED: usize = 1024;
/// Hashes that are looked into to tell two slots apart.
const MAX_COMPARED: usize = 16;
/// Jumps of one call that may depend on something unknown, on all of its ways and on one. A way is followed inside of
/// the one that it has split off from, which takes stack.
pub(super) const MAX_FORKS: usize = 64;
/// So many are enough for nearly all functions. Those that need more are followed again, see `Bodies::body`.
pub(super) const USUAL_FORKS: usize = 16;
const MAX_NESTED: usize = 16;
/// Places in the code where loops begin, and words that one of them changes.
const MAX_LOOPS: usize = 4;
/// Loops that a call may be in or have been in. Each is followed inside of the ones before, which takes stack.
const MAX_ROUNDS: usize = 8;
const MAX_CHANGED: usize = 32;
/// The word of memory in which solc keeps the first address that is free. If a loop moves it, all that is written then
/// has no known address.
const FREE_POINTER: Place = Place::Memory(2);
/// How often a call may go another way than all calls that the ABI wants, because of bits that a type does not have.
/// Code that looks at them refuses the call the first time.
const MAX_STRAYED: usize = 16;
/// What solc keeps back when it sends all gas, as long as it does not count on EIP-150: 10 for `SUB` and for what comes
/// with it, 40 or 700 for the call, 9,000 more if it can have a value, and 25,000 if nobody knows if the account exists.
const KEPT_BACK: [usize; 8] = [50, 710, 9_050, 9_710, 25_050, 25_710, 34_050, 34_710];
/// The contract that returns what it is given, and the gas that it takes, for each call and for each word.
const IDENTITY: Word = Word::new(4);
const IDENTITY_GAS: [usize; 2] = [15, 3];
/// The contract that says who has signed something, and the gas that it takes.
const ECRECOVER: Word = Word::new(1);
const ECRECOVER_GAS: usize = 3_000;
/// The place behind a jump that fails, because its target is no `JUMPDEST`. That is how the first releases of solc
/// wrote `throw`. For a caller it is the same as `INVALID`: all gas is lost, and nothing is returned.
const NOWHERE: usize = usize::MAX;

/// The number of a word in [`Sources`]: equal words have equal numbers.
type Term = u32;

/// Where unknown bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Source {
    /// The argument with this number, and whether it is a `bool`.
    Argument(u32, bool),
    /// The argument with this number, if it is a number of so many bytes with a sign. The word is filled with
    /// copies of the sign.
    Signed(u32, u8),
    /// The word that this slot had before the call.
    Load(Term),
    /// The word that this slot has in this state of the storage, whose last write may have changed it.
    Reload(Term, State),
    /// `keccak256(first . second)`.
    Hash(Term, Term),
    /// `keccak256(slot)` for a slot that is not known.
    Data(Term),
    /// A number of words behind a hash.
    Behind(Term, u64),
    /// `keccak256` of this one of [`Sources::hashed`], which is neither one word nor two.
    Packed(u32),
    /// The account that has signed this one of [`Sources::hashed`], which is a hash and a signature, or zero.
    Signer(u32),
    /// The lowest bytes of a word, so many of them, as a number with a sign: `SIGNEXTEND`.
    Extended(Term, u8),
    /// Whether a word is zero, or not zero.
    IsZero(Term),
    IsNotZero(Term),
    /// Whether two words are in this relation: `LT`, `SLT`, or `EQ`.
    Compared(u8, Term, Term),
    /// `SUB` or `XOR` of two words, which is zero if they are equal. solc jumps on it instead of `EQ ISZERO`.
    Difference(u8, Term, Term),
    /// `ADD`, `MUL`, `DIV`, `MOD`, or `EXP` of two words, or `AND` or `OR` of two words that are zero or one.
    Computed(u8, Term, Term),
    /// What an instruction without operands gives, the same during the whole call.
    Environment(u8),
    /// What an instruction says about a word: `BALANCE`, `EXTCODEHASH`, or `BLOCKHASH`. The first two may
    /// change with each `CALL`, so they belong to the state that the last one has begun.
    About(u8, Term, State),
    /// What `GAS` gives, with a number of its own.
    Gas(u32),
    /// The size of the code at an address, also since the last `CALL`.
    CodeSize(Term, State),
    /// Whether this one of [`Sources::calls`] succeeds.
    Sent(u32),
    /// A word that this one of [`Sources::calls`] returns, and the size of the data that it fails with.
    Returned(u32, u32),
    FailureSize(u32),
    /// How many bytes this one of [`Sources::calls`] returns, or fails with, if it does not have to return any.
    AnswerSize(u32),
    /// Those bytes if they are less than a word.
    Cut(u32),
    /// A value of the call with this number as the caller writes it, see [`Sources::given`].
    Given(u32),
    /// What the loop with this number has at a place when a round begins, and whether that is zero or one.
    Carried(u32, Place, bool),
    /// Anything else, with a number of its own, and whether it is zero or one.
    Other(u32, bool),
}

/// Where a word is: on the stack, counted from the bottom, or in memory, counted in words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Place {
    Stack(u32),
    Memory(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Byte {
    Literal(u8),
    /// A byte of a source, counted from the lowest one.
    Of(u32, u8),
}

pub(super) const ZERO: Byte = Byte::Literal(0);

/// Bytes of a word from the lowest to the highest.
pub(super) type Bytes = [Byte; 32];

/// No instruction takes more than seven.
const NO_INPUTS: [Bytes; 7] = [[ZERO; 32]; 7];

/// Bytes of one source that are next to each other in a word that is zero otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Run {
    /// Place in the word, place in the source, and number of bytes.
    pub(super) at: u8,
    pub(super) from: u8,
    pub(super) len: u8,
    pub(super) source: Source,
}

/// How another contract is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    /// `STATICCALL` with all gas.
    Static,
    /// `CALL` with all gas.
    Call,
    /// `CALL` with 2300 gas if no value is sent, and none otherwise: `send` and `transfer`.
    Send,
}

/// A call that has to return some words. No two calls on one way are the same, also if they ask the same in the same
/// state: a `view` function can tell them apart by the gas that it has, or by whether a slot was read before, which
/// costs less the second time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Request {
    /// How many calls were made before it.
    pub(super) nth: usize,
    pub(super) kind: Kind,
    /// The state in which it is made.
    pub(super) state: State,
    pub(super) target: Bytes,
    pub(super) value: Bytes,
    pub(super) data: Vec<Byte>,
    pub(super) words: usize,
}

/// The storage after some writes and calls, as a number in [`Sources`]. Zero is what the call found.
pub(super) type State = u32;

/// A write, and the state before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Write {
    pub(super) before: State,
    pub(super) slot: Bytes,
    pub(super) word: Bytes,
}

/// What leads to another state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Change {
    Write(Box<Write>),
    /// This one of [`Sources::calls`], which knows the state before it.
    Call(u32),
    /// Some rounds of the loop with this number, which began in this state.
    Loop(u32, State),
}

/// An event: its topics, and its data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Event {
    pub(super) topics: Vec<Bytes>,
    pub(super) data: Vec<Byte>,
}

pub(super) fn literal(word: Word) -> Bytes {
    let bytes = word.to_be_bytes();
    std::array::from_fn(|i| Byte::Literal(bytes[31 - i]))
}

pub(super) fn known(bytes: &Bytes) -> Option<Word> {
    let mut word = [0; 32];
    for (byte, out) in bytes.iter().zip(word.iter_mut().rev()) {
        let Byte::Literal(value) = byte else {
            return None;
        };
        *out = *value;
    }
    Some(Word::from_be_bytes(word))
}

fn small(bytes: &Bytes) -> Option<usize> {
    known(bytes)?.as_usize().filter(|&n| n < 1 << 31)
}

pub(super) fn keccak(bytes: &[u8]) -> Word {
    let mut hash = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut hash);
    Word::from_be_bytes(hash)
}

/// A word as it is looked up. Hashing 32 bytes one by one takes longer than most instructions, and nearly all words
/// are a literal or the lowest bytes of one source.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Key {
    Literal(Word),
    Lowest(u32, u8),
    Mixed(Box<Bytes>),
}

impl Key {
    fn of(bytes: &Bytes) -> Self {
        if let Some(word) = known(bytes) {
            return Self::Literal(word);
        }
        if let Byte::Of(source, 0) = bytes[0] {
            let copied = (0u8..).zip(bytes);
            let len = copied.take_while(|&(at, byte)| *byte == Byte::Of(source, at));
            let len = len.count();
            if bytes[len..].iter().all(|byte| *byte == ZERO) {
                return Self::Lowest(source, len as u8);
            }
        }
        Self::Mixed(Box::new(*bytes))
    }
}

/// All words that something was done with, and all sources, so that a number can stand for each.
#[derive(Debug, Default)]
pub(super) struct Sources {
    words: Vec<Bytes>,
    terms: HashMap<Key, Term>,
    list: Vec<(Source, u8)>,
    numbers: HashMap<Source, u32>,
    /// Calls of other contracts, and how deep their sources are nested.
    calls: Vec<(Request, u8)>,
    /// Data of other sizes than one or two words that was hashed, and how deep its sources are nested.
    hashed: Vec<(Vec<Byte>, u8)>,
    hashes: HashMap<Vec<Byte>, u32>,
    /// What led to each state but the first.
    changes: Vec<Change>,
    states: HashMap<Change, State>,
    events: Vec<Event>,
    event_numbers: HashMap<Event, u32>,
    others: u32,
    /// The loops that a call goes through: where they begin, and how many it was in before.
    loops: Vec<(Head, usize)>,
    /// The places where loops begin that this walk has to look at as such.
    heads: Vec<Head>,
    /// Such a place that was not known yet.
    found: Option<Head>,
    /// What a round of the loop with this number has changed although it was thought to stay the same.
    missed: Option<(u32, Changed)>,
    /// Whether the last call that asked for a word may go on without one, or tells its failure in a way of its own.
    is_optional: bool,
    /// The addresses of such calls.
    pub(super) optional: BTreeSet<usize>,
    /// Whether a walk ended because it had no forks left.
    pub(super) lacks_forks: bool,
    /// What the ABI says about the call, if it is to be found out what depends on more than that.
    pub(super) layout: Option<Layout>,
    /// The values of the call as the ABI wants them, if it is to be found out what depends on the bits that their
    /// types do not have.
    pub(super) given: Option<Vec<Bytes>>,
}

impl Sources {
    pub(super) fn term(&mut self, bytes: &Bytes) -> Term {
        let next = self.words.len() as Term;
        let term = *self.terms.entry(Key::of(bytes)).or_insert(next);
        if term == next {
            self.words.push(*bytes);
        }
        term
    }

    pub(super) fn bytes(&self, term: Term) -> Bytes {
        self.words[term as usize]
    }

    /// The word that storage has in `slot`.
    pub(super) fn load(&mut self, slot: &Bytes) -> Bytes {
        let slot = self.term(slot);
        self.word(Source::Load(slot), 32)
    }

    /// `value` as the caller may write it: only the bytes that are `used` have to be what the type says. Of a `bool`,
    /// which is one bit, none is.
    ///
    /// The ABI wants the others to be zero or a sign. Some decoders refuse everything else, and others ignore it. In
    /// either case the code does nothing that it does not do for some value of the type, and that is what
    /// [`Program::follow`] demands.
    pub(super) fn given(&mut self, value: Bytes, used: std::ops::Range<usize>) -> Bytes {
        let Some(given) = &mut self.given else {
            return value;
        };
        given.push(value);
        let number = given.len() as u32 - 1;
        let mut word = self.word(Source::Given(number), 32);
        word[used.clone()].copy_from_slice(&value[used]);
        word
    }

    /// What the ABI wants this byte to be, if it is one that the caller may write in another way.
    fn wanted(&self, byte: Byte) -> Option<Byte> {
        let Byte::Of(source, at) = byte else {
            return None;
        };
        let Source::Given(number) = self.list[source as usize].0 else {
            return None;
        };
        Some(self.given.as_ref()?.get(number as usize)?[usize::from(at)])
    }

    /// A byte of the call, where these are what the ABI wants.
    fn checked(&self, byte: Byte, settled: &HashSet<Byte>) -> Byte {
        match settled.contains(&byte) {
            true => self.wanted(byte).unwrap_or(byte),
            false => byte,
        }
    }

    /// The word that the ABI wants, if the caller may write another one.
    fn as_wanted(&self, word: &Bytes) -> Option<Bytes> {
        let mut wanted = *word;
        for byte in &mut wanted {
            *byte = self.wanted(*byte).unwrap_or(*byte);
        }
        (wanted != *word).then_some(wanted)
    }

    /// The same question about the words that the ABI wants, if it is about others.
    fn wanted_question(&mut self, question: &Bytes) -> Option<Bytes> {
        match self.run(question)?.source {
            Source::Compared(op, a, b) => {
                let words = [self.bytes(a), self.bytes(b)];
                let wanted = words.map(|word| self.as_wanted(&word));
                if wanted == [None; 2] {
                    return None;
                }
                let [a, b] = [0, 1].map(|i| wanted[i].unwrap_or(words[i]));
                Some(self.binary(op, &a, &b))
            }
            Source::IsZero(word) => {
                let word = self.as_wanted(&self.bytes(word))?;
                Some(self.is_zero(&word))
            }
            _ => None,
        }
    }

    /// The bytes that certainly are what the ABI wants if the answer to `question` is `answer`.
    fn settled(&self, question: &Bytes, answer: bool) -> Vec<Byte> {
        let Some(run) = self.run(question) else {
            return Vec::new();
        };
        let mut settled = Vec::new();
        let mut add = |byte: Byte, is_equal: &dyn Fn(Byte) -> bool| {
            settled.extend((self.wanted(byte).is_some_and(is_equal)).then_some(byte));
        };
        match run.source {
            Source::Compared(0x14, a, b) if answer => {
                for (a, b) in self.bytes(a).into_iter().zip(self.bytes(b)) {
                    add(a, &|wanted| wanted == b);
                    add(b, &|wanted| wanted == a);
                }
            }
            Source::IsZero(word) if answer => {
                (self.bytes(word).into_iter()).for_each(|byte| add(byte, &|wanted| wanted == ZERO));
            }
            // A number with a byte that is not zero is at least the smallest one with it.
            Source::Compared(0x10, a, b) => {
                let (word, limit) = match answer {
                    true => (self.bytes(a), known(&self.bytes(b))),
                    false => (
                        self.bytes(b),
                        known(&self.bytes(a)).and_then(|a| Word::apply(0x01, a, Word::ONE)),
                    ),
                };
                let limit = limit.filter(|&limit| limit > Word::ZERO);
                let is_flag = limit == Some(Word::new(2)) && self.is_given_flag(&word);
                for (at, byte) in word.into_iter().enumerate() {
                    let least = Word::apply(0x1b, Word::new(8 * at as u128), Word::ONE);
                    let is_zero = limit.is_some() && limit <= least;
                    add(byte, &|wanted| is_flag || is_zero && wanted == ZERO);
                }
            }
            _ => {}
        }
        settled
    }

    /// Whether `word` is a `bool` that the caller may write as any other number.
    fn is_given_flag(&self, word: &Bytes) -> bool {
        let is_whole = |run: &Run| (run.at, run.from, run.len) == (0, 0, 32);
        let run = self.run(word).filter(is_whole);
        run.is_some_and(|run| matches!(run.source, Source::Given(_)))
    }

    /// The state after a change.
    fn changed(&mut self, change: Change) -> State {
        let next = self.changes.len() as State + 1;
        let state = *self.states.entry(change.clone()).or_insert(next);
        if state == next {
            self.changes.push(change);
        }
        state
    }

    fn change(&self, state: State) -> Option<&Change> {
        Some(&self.changes[state.checked_sub(1)? as usize])
    }

    /// The write that led to `state`, if it was one.
    pub(super) fn write(&self, state: State) -> Option<Write> {
        match self.change(state)? {
            Change::Write(write) => Some(**write),
            Change::Call(_) | Change::Loop(..) => None,
        }
    }

    /// The state behind `call`, which is the one before it for a `STATICCALL`.
    pub(super) fn state_behind(&mut self, call: u32) -> State {
        let Request { kind, state, .. } = *self.called(call);
        match kind {
            Kind::Static => state,
            Kind::Call | Kind::Send => self.changed(Change::Call(call)),
        }
    }

    /// The state that the last `CALL` before `state` has begun. Writes do not change what it changes elsewhere.
    pub(super) fn last_call(&self, mut state: State) -> State {
        while let Some(write) = self.write(state) {
            state = write.before;
        }
        state
    }

    fn event(&mut self, event: Event) -> u32 {
        let next = self.events.len() as u32;
        let number = *self.event_numbers.entry(event.clone()).or_insert(next);
        if number == next {
            self.events.push(event);
        }
        number
    }

    pub(super) fn logged(&self, event: u32) -> &Event {
        &self.events[event as usize]
    }

    /// The word that `slot` has in `state`.
    pub(super) fn stored(&mut self, slot: &Bytes, state: State) -> Bytes {
        let mut at = state;
        while let Some(change) = self.change(at) {
            match change {
                Change::Write(write) if write.slot == *slot => return write.word,
                Change::Write(write)
                    if self.are_different(slot, &write.slot, &mut { MAX_COMPARED }) =>
                {
                    at = write.before;
                }
                _ => {
                    let slot = self.term(slot);
                    return self.word(Source::Reload(slot, at), 32);
                }
            }
        }
        self.load(slot)
    }

    /// Whether two slots are certainly not the same one. Looks into so many hashes that are `left`.
    fn are_different(&self, a: &Bytes, b: &Bytes, left: &mut usize) -> bool {
        let differ = |(a, b): (&Byte, &Byte)| matches!((a, b), (Byte::Literal(a), Byte::Literal(b)) if a != b);
        if a.iter().zip(b).any(differ) {
            return true;
        }
        let Some(rest) = left.checked_sub(1) else {
            return false;
        };
        *left = rest;
        let hashed = |word: &Bytes| {
            let run = self.run(word).filter(|run| run.len == 32)?;
            let (start, by) = match run.source {
                Source::Behind(start, by) => (self.run(&self.bytes(start))?.source, by),
                source => (source, 0),
            };
            matches!(start, Source::Hash(..) | Source::Data(_)).then_some((start, by))
        };
        let is_low = |word: &Bytes| known(word).is_some_and(|word| word < Word::new(1 << 64));
        match (hashed(a), hashed(b)) {
            (Some(_), None) => is_low(b),
            (None, Some(_)) => is_low(a),
            (Some((a, m)), Some((b, n))) => match (a, b) {
                // Places at different distances from one hash, or from two that are not the same.
                _ if m != n => true,
                _ if a == b => false,
                (Source::Data(a), Source::Data(b)) => {
                    self.are_different(&self.bytes(a), &self.bytes(b), left)
                }
                (Source::Hash(a, c), Source::Hash(b, d)) => [(a, b), (c, d)]
                    .iter()
                    .any(|(a, b)| self.are_different(&self.bytes(*a), &self.bytes(*b), left)),
                _ => true,
            },
            _ => false,
        }
    }

    /// Whether `gas` is all that is left, for the source. What the call itself costs may be missing, see [`KEPT_BACK`].
    fn is_all_gas(&self, gas: &Bytes) -> bool {
        let whole = |word: &Bytes| {
            let run = self.run(word).filter(|run| run.len == 32)?;
            Some(run.source)
        };
        match whole(gas) {
            Some(Source::Gas(_)) => true,
            Some(Source::Difference(0x03, all, kept)) => {
                let is_known = |kept: usize| KEPT_BACK.contains(&kept);
                matches!(whole(&self.bytes(all)), Some(Source::Gas(_)))
                    && small(&self.bytes(kept)).is_some_and(is_known)
            }
            _ => false,
        }
    }

    /// Whether `gas` is what solc gives to a contract that `value` is sent to with `send` or `transfer`: 2300 if
    /// the value is zero, and nothing otherwise, as the EVM adds that itself. The new code generator jumps on the
    /// value, and then the `answers` say what it is.
    fn is_stipend(&mut self, gas: &Bytes, value: &Bytes, answers: &[(Bytes, bool)]) -> bool {
        let is_zero = self.is_zero(value);
        if self.binary(0x02, &is_zero, &literal(Word::new(2300))) == *gas {
            return true;
        }
        let expected = match known(gas).and_then(Word::as_usize) {
            Some(2300) => true,
            Some(0) => false,
            _ => return false,
        };
        self.question(&is_zero).is_some_and(|(question, if_zero)| {
            let mut answers = answers.iter();
            answers.any(|(asked, answer)| *asked == question && (*answer == if_zero) == expected)
        })
    }

    /// The number of `call`.
    fn call(&mut self, call: Request) -> u32 {
        let known = self.calls.iter().position(|(known, _)| *known == call);
        known.unwrap_or_else(|| {
            let depth = [&call.target, &call.value, &call.data[..]].map(|part| self.depth_of(part));
            let depth = depth.into_iter().max().unwrap_or(0);
            self.calls.push((call, depth));
            self.calls.len() - 1
        }) as u32
    }

    /// The first `len` bytes that a call returns. Those behind the words that it has to return are not known.
    /// If it does not have to return any, all are the same as before if they are read again.
    fn returned(&mut self, outcome: &Outcome, len: usize) -> Vec<Byte> {
        let words = match outcome {
            Outcome::Words(call, _) => self.called(*call).words,
            _ => 0,
        };
        let mut data = Vec::new();
        for word in 0..len.div_ceil(32) {
            let word = match outcome {
                Outcome::Words(call, _) if word < words => {
                    self.word(Source::Returned(*call, word as u32), 32)
                }
                Outcome::Any(call, size) if *size < 32 => self.word(Source::Cut(*call), 32),
                Outcome::Any(call, _) => self.word(Source::Returned(*call, word as u32), 32),
                _ => self.other(false),
            };
            data.extend(word.iter().rev());
        }
        data.truncate(len);
        data
    }

    /// How a call ends if this one of [`Self::calls`] returns nothing, less than a word, or more.
    fn by_size(&mut self, call: u32, ends: [End; 3]) -> End {
        // Code asks first whether it has succeeded.
        let flag = self.word(Source::Sent(call), 1);
        let is_about_flag = |end: &End| matches!(end, End::Either(either) if either.0 == flag);
        if ends.iter().all(is_about_flag) {
            let mut ways = [Vec::new(), Vec::new()];
            for end in ends {
                if let End::Either(either) = end {
                    let [yes, no] = either.1;
                    ways[0].push(yes);
                    ways[1].push(no);
                }
            }
            let [yes, no] = ways.map(|ends| match <[End; 3]>::try_from(ends) {
                Ok(ends) => self.by_size(call, ends),
                Err(_) => End::Invalid,
            });
            return Self::either(flag, yes, no);
        }
        let size = self.word(Source::AnswerSize(call), 32);
        let is_none = self.is_zero(&size);
        let is_short = self.binary(0x10, &size, &literal(Word::new(32)));
        let [none, short, word] = ends;
        if none == short {
            return Self::either(is_short, short, word);
        }
        let longer = Self::either(is_short, short, word);
        match none.is_without_data(&longer, call) {
            true => longer,
            false => Self::either(is_none, none, longer),
        }
    }

    fn either(question: Bytes, yes: End, no: End) -> End {
        match yes == no {
            true => yes,
            false => End::Either(Box::new((question, [yes, no]))),
        }
    }

    /// Numbers of words that the calls have to return.
    pub(super) fn answers(&self) -> Vec<usize> {
        self.calls.iter().map(|(call, _)| call.words).collect()
    }

    /// Whether another contract was called that does not have to return anything, see [`Call::optional`].
    pub(super) fn has_optional(&self) -> bool {
        let is_optional = |call: &Request| call.kind == Kind::Call && call.words == 0;
        !self.optional.is_empty() || self.calls.iter().any(|(call, _)| is_optional(call))
    }

    /// Whether the call that is made now is at one of the [places](Call::optional) where the word may be missing.
    fn asks_optionally(&self) -> bool {
        (self.layout.as_ref()).is_some_and(|layout| layout.is_optional)
    }

    pub(super) fn called(&self, call: u32) -> &Request {
        &self.calls[call as usize].0
    }

    /// `keccak256` of `data`, which is not known in full.
    fn packed(&mut self, data: &[Byte]) -> Bytes {
        if data.len() > MAX_HASHED {
            return self.other(false);
        }
        let number = self.numbered(data);
        self.word(Source::Packed(number), 32)
    }

    /// The number of `data` in [`Self::hashed`].
    fn numbered(&mut self, data: &[Byte]) -> u32 {
        let next = self.hashed.len() as u32;
        let number = *self.hashes.entry(data.to_vec()).or_insert(next);
        if number == next {
            self.hashed.push((data.to_vec(), self.depth_of(data)));
        }
        number
    }

    /// The word for who has signed `data`: a hash, and the signature in three words. `None` if the second one can be more
    /// than a `uint8`: the contract looks at all of it.
    fn signer(&mut self, data: &[Byte]) -> Option<Bytes> {
        let is_narrow = data[32..63].iter().all(|byte| *byte == ZERO);
        let number = is_narrow.then(|| self.numbered(data))?;
        Some(self.word(Source::Signer(number), 20))
    }

    /// The data that [`Source::Packed`] with this number is the hash of, or that [`Source::Signer`] has signed.
    pub(super) fn hashed(&self, number: u32) -> &[Byte] {
        &self.hashed[number as usize].0
    }

    fn depth(&self, term: Term) -> u8 {
        self.depth_of(&self.words[term as usize])
    }

    fn depth_of(&self, bytes: &[Byte]) -> u8 {
        let depth = |byte: &Byte| match byte {
            Byte::Literal(_) => 0,
            Byte::Of(source, _) => self.list[*source as usize].1,
        };
        bytes.iter().map(depth).max().unwrap_or(0)
    }

    /// The word of which the lowest `len` bytes come from `source`, and the others are zero.
    pub(super) fn word(&mut self, source: Source, len: usize) -> Bytes {
        let depth = match source {
            Source::Load(a) | Source::Reload(a, _) | Source::Data(a) | Source::Behind(a, _) => {
                1 + self.depth(a)
            }
            Source::IsZero(a)
            | Source::IsNotZero(a)
            | Source::CodeSize(a, _)
            | Source::Extended(a, _)
            | Source::About(_, a, _) => 1 + self.depth(a),
            Source::Packed(number) | Source::Signer(number) => 1 + self.hashed[number as usize].1,
            Source::Returned(call, _)
            | Source::FailureSize(call)
            | Source::AnswerSize(call)
            | Source::Cut(call)
            | Source::Sent(call) => 1 + self.calls[call as usize].1,
            Source::Hash(a, b)
            | Source::Compared(_, a, b)
            | Source::Difference(_, a, b)
            | Source::Computed(_, a, b) => 1 + self.depth(a).max(self.depth(b)),
            _ => 0,
        };
        if depth > MAX_DEPTH {
            return self.other(len == 1);
        }
        let next = self.list.len() as u32;
        let number = *self.numbers.entry(source).or_insert(next);
        if number == next {
            self.list.push((source, depth));
        }
        std::array::from_fn(|i| {
            if i < len {
                Byte::Of(number, i as u8)
            } else {
                ZERO
            }
        })
    }

    /// A word that nothing is known about.
    pub(super) fn unknown(&mut self) -> Bytes {
        self.other(false)
    }

    fn other(&mut self, is_bool: bool) -> Bytes {
        self.others += 1;
        self.word(
            Source::Other(self.others, is_bool),
            if is_bool { 1 } else { 32 },
        )
    }

    /// What an instruction decides or does that could differ with the length of an argument.
    fn decisions(&self, op: u8, inputs: &[Bytes; 7]) -> [Option<Decision>; 2] {
        let [a, b, c, d, e, f, g] = inputs;
        let zero = literal(Word::ZERO);
        let exact = |word: &Bytes| known(word).unwrap_or(Word::ZERO);
        // A word that is not known is compared with something by the bounds that it has.
        let between = |a: &Bytes, b: &Bytes| {
            let of =
                |f: fn(&Self, &Bytes) -> Word| Some(Decision::Between(op, f(self, a), f(self, b)));
            match (known(a), known(b)) {
                (None, None) => [None; 2],
                (Some(_), Some(_)) => [of(Self::smallest), None],
                _ => [of(Self::smallest), of(Self::largest)],
            }
        };
        let uneven = |a: &Bytes, b: &Bytes| Some(Decision::Uneven(op, exact(a), exact(b)));
        let memory = |from: &Bytes, len: &Bytes| Some(Decision::Memory(exact(from), exact(len)));
        let word = literal(Word::new(32));
        // solc adds the complement to subtract a constant.
        let subtracted = |word: &Bytes| known(word).filter(|&word| is_negative(word)).map(negated);
        match op {
            0x01 => match (subtracted(a), subtracted(b)) {
                (None, Some(constant)) => between(a, &constant),
                (Some(constant), None) => between(b, &constant),
                _ => [None; 2],
            },
            0x02 => [uneven(a, b), None],
            0x03 | 0x10..=0x14 | 0x18 => between(a, b),
            0x15 => between(&size_of(a), &zero),
            0x57 => [between(&size_of(b), &zero)[0], uneven(a, &zero)],
            0x56 => [uneven(a, &zero), None],
            0x04..=0x0b | 0x16 | 0x17 | 0x19..=0x1d => [uneven(a, b), None],
            0x20 | 0xa0..=0xa4 | 0xf3 | 0xfd => [memory(a, b), None],
            0x37 => [memory(a, c), None],
            // What is there can be anything, so it has to be the same place.
            0x39 | 0x3e => [memory(a, c), uneven(b, &zero)],
            0x5e => [memory(a, c), memory(b, c)],
            0x51..=0x53 => [memory(a, &word), None],
            0xf1 => [memory(d, e), memory(f, g)],
            0xfa => [memory(c, d), memory(e, f)],
            _ => [None; 2],
        }
    }

    /// The first slot that was read.
    pub(super) fn first_load(&self) -> Option<Bytes> {
        self.list.iter().find_map(|(source, _)| match source {
            Source::Load(slot) => Some(self.bytes(*slot)),
            _ => None,
        })
    }

    /// The only source of `bytes`, if they are one piece of it and zeros.
    pub(super) fn run(&self, bytes: &Bytes) -> Option<Run> {
        let is_known = |byte: &Byte| matches!(byte, Byte::Literal(_));
        let at = bytes.iter().position(|byte| !is_known(byte))?;
        let len = bytes[at..]
            .iter()
            .take_while(|byte| !is_known(byte))
            .count();
        let Byte::Of(source, from) = bytes[at] else {
            return None;
        };
        let is_piece = (bytes[at..at + len].iter().enumerate())
            .all(|(i, byte)| *byte == Byte::Of(source, from + i as u8));
        let mut rest = bytes[..at].iter().chain(&bytes[at + len..]);
        (is_piece && rest.all(|byte| *byte == ZERO)).then(|| Run {
            at: at as u8,
            from,
            len: len as u8,
            source: self.list[source as usize].0,
        })
    }

    /// How many bytes a variable needs for this word, or zero if one bit is enough.
    fn width(&self, word: &Bytes) -> u8 {
        let is_zero = |byte: &&Byte| **byte == ZERO;
        match self.is_bool(word) {
            true => 0,
            false => 32 - word.iter().rev().take_while(is_zero).count() as u8,
        }
    }

    /// The number of the loop that begins here if the call was in so many others before.
    fn loop_at(&mut self, head: Head, before: usize) -> u32 {
        let known = self.loops.iter().position(|known| *known == (head, before));
        known.unwrap_or_else(|| {
            self.loops.push((head, before));
            self.loops.len() - 1
        }) as u32
    }

    /// The places whose words matter in a loop with this number, of which each round ends with `end`: something depends
    /// on them, or another one that matters. And the number of bytes that were looked at for that.
    fn used(&self, number: u32, end: &End) -> (BTreeSet<Place>, usize) {
        let mut words = Words {
            sources: self,
            seen: HashSet::default(),
            left: Vec::new(),
            places: BTreeSet::new(),
            number,
            bytes: 0,
        };
        words.add_end(end);
        let mut again = Vec::new();
        rounds_of(end, number, &mut again);
        let mut used = BTreeSet::new();
        loop {
            words.look();
            let new: Vec<Place> = words.places.difference(&used).copied().collect();
            if new.is_empty() {
                return (used, words.bytes);
            }
            for variable in again.iter().copied().flatten() {
                if new.contains(&variable.place) {
                    words.add(&variable.word);
                }
            }
            used.extend(new);
        }
    }

    pub(super) fn is_bool(&self, bytes: &Bytes) -> bool {
        self.largest(bytes) <= Word::ONE
    }

    /// The largest number that `bytes` can be.
    fn largest(&self, bytes: &Bytes) -> Word {
        let mut word = [0; 32];
        for (byte, out) in bytes.iter().zip(word.iter_mut().rev()) {
            *out = match byte {
                Byte::Literal(value) => *value,
                Byte::Of(source, 0) => match self.list[*source as usize].0 {
                    Source::Argument(_, true)
                    | Source::IsZero(_)
                    | Source::IsNotZero(_)
                    | Source::Compared(..)
                    | Source::Computed(0x16 | 0x17, ..)
                    | Source::Sent(_)
                    | Source::Carried(_, _, true)
                    | Source::Other(_, true) => 1,
                    _ => 0xff,
                },
                Byte::Of(..) => 0xff,
            };
        }
        Word::from_be_bytes(word)
    }

    /// The smallest number that `bytes` can be.
    pub(super) fn smallest(&self, bytes: &Bytes) -> Word {
        let is_literal = |byte: Byte| matches!(byte, Byte::Literal(_));
        known(&bytes.map(|byte| if is_literal(byte) { byte } else { ZERO })).unwrap_or(Word::ZERO)
    }

    fn is_zero(&mut self, bytes: &Bytes) -> Bytes {
        // All other numbers than zero are `true`.
        if self.is_given_flag(bytes)
            && let Some(flag) = self.as_wanted(bytes)
        {
            return self.is_zero(&flag);
        }
        if self.smallest(bytes) > Word::ZERO {
            return literal(Word::ZERO);
        }
        if known(bytes).is_some() {
            return literal(Word::ONE);
        }
        if let Some(run) = self.run(bytes)
            && let Source::Difference(_, a, b) = run.source
            && run.len == 32
        {
            return self.binary(0x14, &self.bytes(a), &self.bytes(b));
        }
        // Nothing is left of a number that is below the divisor. Vyper asks with `x >> 1` whether `x` is a `bool`. Other
        // quotients stay what they are, because they may be divisors themselves, which this shows not to be zero.
        if let Some(run) = self.run(bytes)
            && let Source::Computed(0x04, number, divisor) = run.source
            && run.len == 32
            && known(&self.bytes(divisor)).is_some_and(|divisor| divisor > Word::ZERO)
        {
            let number = self.bytes(number);
            let is_below = self.binary(0x10, &number, &self.bytes(divisor));
            if known(&is_below).is_some() || self.is_given_flag(&number) {
                return is_below;
            }
        }
        if self.is_bool(bytes)
            && let Some(run) = self.run(bytes)
        {
            match run.source {
                Source::IsZero(inner) if self.is_bool(&self.bytes(inner)) => {
                    return self.bytes(inner);
                }
                Source::IsZero(inner) => return self.word(Source::IsNotZero(inner), 1),
                Source::IsNotZero(inner) => return self.word(Source::IsZero(inner), 1),
                _ => {}
            }
        }
        let term = self.term(bytes);
        self.word(Source::IsZero(term), 1)
    }

    /// The question that the answer `flag`, zero or one, belongs to, and which answer to it `flag == 1`
    /// is. All ways to ask the same give the same question, which is a word itself.
    fn question(&mut self, flag: &Bytes) -> Option<(Bytes, bool)> {
        let (mut flag, mut answer) = (*flag, true);
        loop {
            let run = self.run(&flag).filter(|_| self.is_bool(&flag))?;
            let inner = match run.source {
                Source::IsZero(inner) if self.is_bool(&self.bytes(inner)) => self.bytes(inner),
                Source::IsNotZero(inner) => self.word(Source::IsZero(inner), 1),
                _ => return Some((flag, answer)),
            };
            (flag, answer) = (inner, !answer);
        }
    }

    /// A source that is known to be a small number after this answer, and its bytes. solc compares what a
    /// call returns with the same word without the bytes that its type does not have, or as a flag.
    fn narrowed(&self, question: &Bytes, answer: bool) -> Option<(u32, Bytes)> {
        let Source::Compared(0x14, a, b) = self.run(question)?.source else {
            return None;
        };
        let words = [self.bytes(a), self.bytes(b)];
        let [a, b] = &words;
        [(a, b), (b, a)].into_iter().find_map(|(word, clean)| {
            let Byte::Of(source, 0) = word[0] else {
                return None;
            };
            let is_whole = (0..)
                .zip(word)
                .all(|(i, byte)| *byte == Byte::Of(source, i));
            let is_part = (word.iter().zip(clean)).all(|(a, b)| a == b || *b == ZERO);
            let is_flag = (self.run(clean)).is_some_and(|run| match run.source {
                Source::IsNotZero(inner) => self.bytes(inner) == *word,
                _ => false,
            });
            (answer && is_whole && (is_part || is_flag)).then_some((source, *clean))
        })
    }

    /// Whether `a` and `b` are in the relation `op`, if that is not known.
    fn compared(&mut self, op: u8, a: &Bytes, b: &Bytes) -> Bytes {
        let (op, a, b) = match op {
            0x11 | 0x13 => (op - 1, b, a),
            _ => (op, a, b),
        };
        let (x, y) = (known(a), known(b));
        if op == 0x10 && x == Some(Word::ZERO) {
            let is_zero = self.is_zero(b);
            return self.is_zero(&is_zero);
        }
        if op == 0x10 && y == Some(Word::ONE) {
            return self.is_zero(a);
        }
        let (mut a, mut b) = (self.term(a), self.term(b));
        if op == 0x14 && a > b {
            (a, b) = (b, a);
        }
        self.word(Source::Compared(op, a, b), 1)
    }

    pub(super) fn binary(&mut self, op: u8, a: &Bytes, b: &Bytes) -> Bytes {
        let (x, y) = (known(a), known(b));
        if let (Some(x), Some(y)) = (x, y)
            && let Some(result) = (Word::apply(op, x, y))
                .or_else(|| signed(op, x, y))
                .or_else(|| wide(op, x, y))
        {
            return literal(result);
        }
        // solc adds the complement to subtract a constant.
        for (from, constant) in [(a, y), (b, x)] {
            if let Some(constant) = constant.filter(|&word| op == 0x01 && is_negative(word)) {
                return self.binary(0x03, from, &negated(constant));
            }
        }
        let by_bytes = |f: fn(Byte, Byte) -> Option<Byte>| -> Option<Bytes> {
            let mut out = [ZERO; 32];
            for (i, out) in out.iter_mut().enumerate() {
                *out = f(a[i], b[i]).or_else(|| f(b[i], a[i]))?;
            }
            Some(out)
        };
        let found = match op {
            0x01 if x == Some(Word::ZERO) => Some(*b),
            0x01 | 0x03 if y == Some(Word::ZERO) => Some(*a),
            0x03 if a == b => Some(literal(Word::ZERO)),
            0x01 => (small(b).map(|by| (a, by)))
                .or_else(|| small(a).map(|by| (b, by)))
                .and_then(|(hash, by)| self.behind(hash, by as u64)),
            0x02 if x == Some(Word::ZERO) || y == Some(Word::ZERO) => Some(literal(Word::ZERO)),
            0x04 | 0x06 if x == Some(Word::ZERO) || y == Some(Word::ZERO) => {
                Some(literal(Word::ZERO))
            }
            0x0b if self.is_extended(a, b) => Some(*b),
            // From the last byte on there is nothing to fill.
            0x0b if x >= Some(Word::new(31)) => Some(*b),
            0x0b => small(a).map(|last| self.extended(b, last + 1)),
            0x10..=0x13 if a == b => Some(literal(Word::ZERO)),
            0x02 => (x.and_then(byte_shift).map(|by| shifted(b, by as isize)))
                .or_else(|| y.and_then(byte_shift).map(|by| shifted(a, by as isize))),
            // solc halves the lowest byte of a text's slot to get its length.
            0x04 if y == Some(Word::new(2)) => self.halved(a),
            0x1c if x == Some(Word::ONE) => self.halved(b),
            0x04 => (y.and_then(byte_shift)).map(|by| shifted(a, -(by as isize))),
            0x06 => (y.and_then(byte_shift)).map(|len| {
                let mut low = *a;
                low[len..].fill(ZERO);
                low
            }),
            0x1b | 0x1c => (small(a).filter(|bits| bits % 8 == 0)).map(|bits| {
                let by = (bits / 8).min(32) as isize;
                shifted(b, if op == 0x1b { by } else { -by })
            }),
            0x10 | 0x11 => {
                let (a, b) = if op == 0x10 { (a, b) } else { (b, a) };
                if self.largest(a) < self.smallest(b) {
                    Some(literal(Word::ONE))
                } else if self.smallest(a) >= self.largest(b) {
                    Some(literal(Word::ZERO))
                } else {
                    None
                }
            }
            0x14 if a == b => Some(literal(Word::ONE)),
            0x14 if x == Some(Word::ZERO) => Some(self.is_zero(b)),
            0x14 if y == Some(Word::ZERO) => Some(self.is_zero(a)),
            0x14 => {
                let differs = |(a, b): (&Byte, &Byte)| matches!((a, b), (Byte::Literal(a), Byte::Literal(b)) if a != b);
                (a.iter().zip(b).any(differs)).then(|| literal(Word::ZERO))
            }
            0x16 if x == Some(Word::ONE) && self.is_bool(b) => Some(*b),
            0x16 if y == Some(Word::ONE) && self.is_bool(a) => Some(*a),
            0x16 => by_bytes(|a, b| match (a, b) {
                (Byte::Literal(a), Byte::Literal(b)) => Some(Byte::Literal(a & b)),
                (Byte::Literal(0), _) => Some(ZERO),
                (Byte::Literal(0xff), b) => Some(b),
                _ => (a == b).then_some(a),
            }),
            0x17 => by_bytes(|a, b| match (a, b) {
                (Byte::Literal(a), Byte::Literal(b)) => Some(Byte::Literal(a | b)),
                (Byte::Literal(0), b) => Some(b),
                (Byte::Literal(0xff), _) => Some(Byte::Literal(0xff)),
                _ => (a == b).then_some(a),
            }),
            0x18 => by_bytes(|a, b| match (a, b) {
                (Byte::Literal(a), Byte::Literal(b)) => Some(Byte::Literal(a ^ b)),
                (Byte::Literal(0), b) => Some(b),
                _ => (a == b).then_some(ZERO),
            }),
            _ => None,
        };
        match op {
            0x10..=0x14 => found.unwrap_or_else(|| self.compared(op, a, b)),
            0x03 | 0x18 => found.unwrap_or_else(|| {
                let (a, b) = (self.term(a), self.term(b));
                self.word(Source::Difference(op, a, b), 32)
            }),
            _ => found.unwrap_or_else(|| self.computed(op, a, b)),
        }
    }

    /// Whether `word` is a number whose sign fills all bytes behind the one with the number `last`.
    fn is_extended(&self, last: &Bytes, word: &Bytes) -> bool {
        let source = (self.run(word).filter(|run| run.len == 32)).map(|run| run.source);
        match (source, small(last)) {
            (Some(Source::Signed(_, len) | Source::Extended(_, len)), Some(last)) => {
                usize::from(len) <= last + 1
            }
            _ => false,
        }
    }

    /// The number with a sign in the lowest `len` bytes of `word`, whose other bytes do not matter.
    fn extended(&mut self, word: &Bytes, len: usize) -> Bytes {
        let mut low = *word;
        low[len..].fill(ZERO);
        if let Byte::Literal(highest) = low[len - 1] {
            let sign = if highest >= 0x80 { 0xff } else { 0 };
            low[len..].fill(Byte::Literal(sign));
            return low;
        }
        // All bytes of a number that had this sign before they were cut off.
        if let Some(run) = self.run(&low)
            && let Source::Signed(_, size) | Source::Extended(_, size) = run.source
            && (run.at, run.from) == (0, 0)
            && size <= run.len
        {
            return self.word(run.source, 32);
        }
        let low = self.term(&low);
        self.word(Source::Extended(low, len as u8), 32)
    }

    /// The number with a sign that has the lowest `len` bytes of `word`.
    pub(super) fn with_sign(&mut self, word: &Bytes, len: usize) -> Bytes {
        self.extended(word, len)
    }

    /// Some value of a type of `len` bytes that is filled with zeros, or with its sign.
    pub(super) fn some_value(&mut self, len: usize, has_sign: bool) -> Bytes {
        self.others += 1;
        match has_sign {
            // No signature has so many parameters.
            true => self.word(Source::Signed(u32::MAX - self.others, len as u8), 32),
            false => self.word(Source::Other(self.others, false), len),
        }
    }

    /// The result of `op`, which depends on what `a` and `b` are.
    fn computed(&mut self, op: u8, a: &Bytes, b: &Bytes) -> Bytes {
        let power = |bits: &Bytes| {
            let bits = known(bits).filter(|bits| *bits < Word::new(256))?;
            Some(literal(Word::apply(0x1b, bits, Word::ONE)?))
        };
        let (op, a, b, len) = match op {
            0x01 | 0x02 | 0x04 | 0x06 | 0x0a => (op, *a, *b, 32),
            0x16 | 0x17 if self.is_bool(a) && self.is_bool(b) => (op, *a, *b, 1),
            0x1b | 0x1c => match power(a) {
                Some(power) => (if op == 0x1b { 0x02 } else { 0x04 }, *b, power, 32),
                None => return self.other(false),
            },
            _ => return self.other(false),
        };
        let (mut a, mut b) = (self.term(&a), self.term(&b));
        if matches!(op, 0x01 | 0x02 | 0x16 | 0x17) && a > b {
            (a, b) = (b, a);
        }
        self.word(Source::Computed(op, a, b), len)
    }

    /// Half of the number `bytes`, if some of it is known to be something else than zero. Bytes that are not
    /// known in full are just some bytes then.
    fn halved(&mut self, bytes: &Bytes) -> Option<Bytes> {
        if self.smallest(bytes) == Word::ZERO {
            return None;
        }
        let other = self.other(false);
        Some(std::array::from_fn(|i| {
            match (bytes[i], bytes.get(i + 1).copied().unwrap_or(ZERO)) {
                (Byte::Literal(low), Byte::Literal(high)) => Byte::Literal(low >> 1 | high << 7),
                _ => other[i],
            }
        }))
    }

    /// The word `by` slots behind `hash`.
    fn behind(&mut self, hash: &Bytes, by: u64) -> Option<Bytes> {
        let run = self.run(hash).filter(|run| run.len == 32)?;
        match run.source {
            Source::Hash(..) | Source::Data(_) => {
                let start = self.term(hash);
                Some(self.word(Source::Behind(start, by), 32))
            }
            Source::Behind(start, at) => {
                let at = at.checked_add(by)?;
                Some(self.word(Source::Behind(start, at), 32))
            }
            _ => None,
        }
    }

    /// `keccak256` of the only word `slot`: where solc puts the data of what is in this slot.
    pub(super) fn data(&mut self, slot: &Bytes) -> Bytes {
        match known(slot) {
            Some(slot) => literal(keccak(&slot.to_be_bytes())),
            None => {
                let slot = self.term(slot);
                self.word(Source::Data(slot), 32)
            }
        }
    }
}

fn is_negative(word: Word) -> bool {
    word.to_be_bytes()[0] >= 0x80
}

/// `SLT` and `SGT`, which solc uses to check the length of the calldata.
fn signed(op: u8, a: Word, b: Word) -> Option<Word> {
    let is_less = |a: Word, b: Word| match (is_negative(a), is_negative(b)) {
        (true, false) => true,
        (false, true) => false,
        _ => a < b,
    };
    match op {
        0x12 => Some(Word::from_bool(is_less(a, b))),
        0x13 => Some(Word::from_bool(is_less(b, a))),
        _ => None,
    }
}

/// `MUL` and `EXP` of numbers of any size, except for exponents that solc writes no constant with, and `MOD`
/// by a power of two. Vyper before 0.3 rounds a length with `(length - 1) % 32`, also if it is zero.
fn wide(op: u8, a: Word, b: Word) -> Option<Word> {
    match op {
        0x02 => Some(product(a, b)),
        0x06 => {
            let below = Word::apply(0x03, b, Word::ONE)?;
            let is_power = Word::apply(0x16, b, below)? == Word::ZERO;
            Word::apply(0x16, a, below).filter(|_| is_power)
        }
        0x0a => {
            let mut exponent = b.as_usize().filter(|&n| n < 256)?;
            let (mut power, mut square) = (Word::ONE, a);
            while exponent > 0 {
                if exponent % 2 == 1 {
                    power = product(power, square);
                }
                square = product(square, square);
                exponent /= 2;
            }
            Some(power)
        }
        _ => None,
    }
}

/// The lowest 256 bits of `a * b`.
fn product(a: Word, b: Word) -> Word {
    // Digits of 64 bits, the lowest first.
    let digits = |word: Word| -> [u128; 4] {
        let bytes = word.to_be_bytes();
        std::array::from_fn(|i| {
            let digit = &bytes[24 - 8 * i..32 - 8 * i];
            digit
                .iter()
                .fold(0, |digit, &byte| digit << 8 | u128::from(byte))
        })
    };
    let (a, b) = (digits(a), digits(b));
    let mut sum = [0u128; 4];
    for i in 0..4 {
        let mut carry = 0;
        for j in 0..4 - i {
            let digit = a[i] * b[j] + sum[i + j] + carry;
            sum[i + j] = digit & u128::from(u64::MAX);
            carry = digit >> 64;
        }
    }
    let mut bytes = [0; 32];
    for (out, digit) in bytes.rchunks_exact_mut(8).zip(sum) {
        out.copy_from_slice(&digit.to_be_bytes()[8..]);
    }
    Word::from_be_bytes(bytes)
}

/// The address that a word stands for.
fn address(word: &Bytes) -> Bytes {
    let mut address = *word;
    address[20..].fill(ZERO);
    address
}

fn negated(word: Word) -> Bytes {
    literal(Word::apply(0x03, Word::ZERO, word).unwrap_or(Word::ZERO))
}

/// A word that is zero if `word` is, and only then: its negative if it is negative. solc jumps on `0 - size` to ask whether
/// a size is not zero, and that would be a huge number.
fn size_of(word: &Bytes) -> Bytes {
    match known(word).filter(|&word| is_negative(word)) {
        Some(word) => negated(word),
        None => *word,
    }
}

/// `2**(8 * n)` as `n`.
fn byte_shift(word: Word) -> Option<usize> {
    let bytes = word.to_be_bytes();
    let at = bytes.iter().position(|&b| b != 0)?;
    let is_power = bytes[at] == 1 && bytes[at + 1..].iter().all(|&b| b == 0);
    is_power.then_some(31 - at)
}

/// `bytes` moved to the high end by a number of places.
fn shifted(bytes: &Bytes, by: isize) -> Bytes {
    std::array::from_fn(|i| {
        let from = usize::try_from(i as isize - by).ok();
        from.and_then(|from| bytes.get(from))
            .copied()
            .unwrap_or(ZERO)
    })
}

/// How a call ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum End {
    /// Data from the lowest address on.
    Return(Vec<Byte>),
    Revert(Vec<Byte>),
    /// A word that is zero or one, the end if it is one, and the end if it is zero.
    Either(Box<(Bytes, [End; 2])>),
    /// This one of [`Sources::calls`] is made, whether it succeeds or not, and what happens then.
    Sent(u32, Box<End>),
    /// This one of [`Sources::calls`] is made. If it fails, its data is passed on, or the end is a `REVERT`
    /// without data if this is `true`. The latter is the end also if it returns fewer words. Otherwise this is the
    /// end.
    Called(u32, bool, Box<End>),
    /// `REVERT` with the data that a call failed with.
    Forwarded(u32),
    /// The write that leads to this state, and what happens then.
    Wrote(State, Box<End>),
    /// This one of [`Sources::logged`] is emitted, and what happens then.
    Logged(u32, Box<End>),
    /// `INVALID`, which solc before 0.8 uses for `assert` and its own checks. All gas is lost.
    Invalid,
    /// A loop, and what a round of it does.
    Loop(Box<Repeated>),
    /// The next round of the loop with this number begins, with these words.
    Again(u32, Vec<Carried>),
}

/// A loop that is at its beginning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Repeated {
    pub(super) number: u32,
    /// What the first round begins with.
    pub(super) first: Vec<Carried>,
    /// The state before the loop, and the one that each round begins with.
    pub(super) states: [State; 2],
    /// How a call ends that is at the beginning of any round.
    pub(super) end: End,
}

/// A word that is not the same in each round of a loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Carried {
    pub(super) place: Place,
    /// How many bytes it needs, or zero if one bit is enough.
    pub(super) width: u8,
    pub(super) word: Bytes,
    /// Whether it is the same for all sizes that a caller may choose.
    pub(super) is_settled: bool,
}

impl End {
    /// Whether a call that ends like this if `call` returns no data ends with `other` if it does. Then there is no
    /// difference between a `REVERT` with that data and one without any.
    pub(super) fn is_without_data(&self, other: &Self, call: u32) -> bool {
        match (self, other) {
            (Self::Revert(data), Self::Forwarded(of)) => data.is_empty() && *of == call,
            (Self::Either(a), Self::Either(b)) => {
                let mut ends = a.1.iter().zip(&b.1);
                a.0 == b.0 && ends.all(|(a, b)| a.is_without_data(b, call))
            }
            (Self::Sent(m, a), Self::Sent(n, b))
            | (Self::Wrote(m, a), Self::Wrote(n, b))
            | (Self::Logged(m, a), Self::Logged(n, b)) => m == n && a.is_without_data(b, call),
            (Self::Called(m, is_silent, a), Self::Called(n, other, b)) => {
                m == n && is_silent == other && a.is_without_data(b, call)
            }
            _ => self == other,
        }
    }

    /// Whether nothing is left of a call that ends like this.
    pub(super) fn is_refusal(&self) -> bool {
        match self {
            Self::Revert(_) | Self::Forwarded(_) | Self::Invalid => true,
            Self::Return(_) | Self::Loop(_) | Self::Again(..) => false,
            Self::Either(ends) => ends.1.iter().all(Self::is_refusal),
            Self::Sent(_, end)
            | Self::Called(_, _, end)
            | Self::Wrote(_, end)
            | Self::Logged(_, end) => end.is_refusal(),
        }
    }

    /// Whether another round of this loop may begin.
    pub(super) fn has_round(&self, number: u32) -> bool {
        match self {
            Self::Again(of, _) => *of == number,
            Self::Return(_) | Self::Revert(_) | Self::Forwarded(_) | Self::Invalid => false,
            Self::Either(ends) => ends.1.iter().any(|end| end.has_round(number)),
            Self::Loop(inner) => inner.end.has_round(number),
            Self::Sent(_, end)
            | Self::Called(_, _, end)
            | Self::Wrote(_, end)
            | Self::Logged(_, end) => end.has_round(number),
        }
    }

    /// Whether the call may end in another way than with a failure.
    pub(super) fn may_return(&self) -> bool {
        match self {
            Self::Return(_) => true,
            Self::Revert(_) | Self::Forwarded(_) | Self::Invalid | Self::Again(..) => false,
            Self::Either(ends) => ends.1.iter().any(Self::may_return),
            Self::Loop(inner) => inner.end.may_return(),
            Self::Sent(_, end)
            | Self::Called(_, _, end)
            | Self::Wrote(_, end)
            | Self::Logged(_, end) => end.may_return(),
        }
    }

    /// Forgets all words of this loop that are at other places than these.
    fn keep(&mut self, number: u32, places: &BTreeSet<Place>) {
        match self {
            Self::Again(of, words) if *of == number => {
                words.retain(|variable| places.contains(&variable.place));
            }
            Self::Again(..)
            | Self::Return(_)
            | Self::Revert(_)
            | Self::Forwarded(_)
            | Self::Invalid => {}
            Self::Either(ends) => ends.1.iter_mut().for_each(|end| end.keep(number, places)),
            Self::Loop(inner) => inner.end.keep(number, places),
            Self::Sent(_, end)
            | Self::Called(_, _, end)
            | Self::Wrote(_, end)
            | Self::Logged(_, end) => end.keep(number, places),
        }
    }
}

/// The instruction behind a place in the code, and the number of words on the stack there.
type Head = (usize, usize);

/// The words on the stack that are places in the code, with the places that they are at. Functions return there.
type Returns = Vec<(usize, usize)>;

/// What the rounds of a loop change.
#[derive(Debug, Clone, Default)]
struct Changed {
    /// How many bytes the word at each place needs, or zero if one bit is enough.
    places: BTreeMap<Place, u8>,
    has_state: bool,
    has_outcome: bool,
}

impl Changed {
    /// Adds what was found later, or gives `None` if that is too much.
    fn add(&mut self, more: Self) -> Option<()> {
        for (place, width) in more.places {
            let known = self.places.entry(place).or_default();
            *known = width.max(*known);
        }
        self.has_state |= more.has_state;
        self.has_outcome |= more.has_outcome;
        let is_known = self.places.len() <= MAX_CHANGED && !self.places.contains_key(&FREE_POINTER);
        is_known.then_some(())
    }
}

/// A loop that a path is in, or was in.
#[derive(Debug)]
struct Round {
    number: u32,
    /// Where the functions return to that the loop is in.
    returns: Returns,
    /// What any round begins with.
    start: Path,
    changed: Changed,
}

/// What each end of a round begins the next one with.
fn rounds_of<'a>(end: &'a End, number: u32, found: &mut Vec<&'a [Carried]>) {
    match end {
        End::Again(of, words) if *of == number => found.push(words),
        End::Again(..) | End::Return(_) | End::Revert(_) | End::Forwarded(_) | End::Invalid => {}
        End::Either(ends) => (ends.1.iter()).for_each(|end| rounds_of(end, number, found)),
        End::Loop(inner) => rounds_of(&inner.end, number, found),
        End::Sent(_, end) | End::Called(_, _, end) | End::Wrote(_, end) | End::Logged(_, end) => {
            rounds_of(end, number, found);
        }
    }
}

/// Looks for the words of one loop in all that others are computed from.
struct Words<'a> {
    sources: &'a Sources,
    number: u32,
    seen: HashSet<u32>,
    left: Vec<u32>,
    places: BTreeSet<Place>,
    /// How many bytes it has looked at.
    bytes: usize,
}

impl Words<'_> {
    fn add(&mut self, bytes: &[Byte]) {
        self.bytes += bytes.len();
        for byte in bytes {
            if let Byte::Of(source, _) = byte
                && self.seen.insert(*source)
            {
                self.left.push(*source);
            }
        }
    }

    fn add_end(&mut self, end: &End) {
        let sources = self.sources;
        match end {
            End::Return(data) | End::Revert(data) => self.add(data),
            End::Forwarded(_) | End::Invalid => {}
            End::Either(either) => {
                self.add(&either.0);
                either.1.iter().for_each(|end| self.add_end(end));
            }
            End::Sent(call, end) | End::Called(call, _, end) => {
                self.add_call(*call);
                self.add_end(end);
            }
            End::Wrote(state, end) => {
                if let Some(write) = sources.write(*state) {
                    self.add(&write.slot);
                    self.add(&write.word);
                }
                self.add_end(end);
            }
            End::Logged(event, end) => {
                let event = sources.logged(*event);
                event.topics.iter().for_each(|topic| self.add(topic));
                self.add(&event.data);
                self.add_end(end);
            }
            End::Loop(inner) => {
                inner
                    .first
                    .iter()
                    .for_each(|variable| self.add(&variable.word));
                self.add_end(&inner.end);
            }
            End::Again(of, _) if *of == self.number => {}
            End::Again(_, words) => words.iter().for_each(|variable| self.add(&variable.word)),
        }
    }

    fn add_call(&mut self, call: u32) {
        let sources = self.sources;
        let request = sources.called(call);
        self.add(&request.target);
        self.add(&request.value);
        self.add(&request.data);
    }

    /// Goes through what the words are computed from that were added.
    fn look(&mut self) {
        let sources = self.sources;
        while let Some(source) = self.left.pop() {
            let terms = match sources.list[source as usize].0 {
                Source::Carried(number, place, _) => {
                    if number == self.number {
                        self.places.insert(place);
                    }
                    continue;
                }
                Source::Packed(number) | Source::Signer(number) => {
                    self.add(sources.hashed(number));
                    continue;
                }
                Source::Sent(call)
                | Source::Returned(call, _)
                | Source::FailureSize(call)
                | Source::AnswerSize(call)
                | Source::Cut(call) => {
                    self.add_call(call);
                    continue;
                }
                Source::Load(a)
                | Source::Reload(a, _)
                | Source::Data(a)
                | Source::Behind(a, _)
                | Source::Extended(a, _)
                | Source::IsZero(a)
                | Source::IsNotZero(a)
                | Source::About(_, a, _)
                | Source::CodeSize(a, _) => [a, a],
                Source::Hash(a, b)
                | Source::Compared(_, a, b)
                | Source::Difference(_, a, b)
                | Source::Computed(_, a, b) => [a, b],
                Source::Argument(..)
                | Source::Signed(..)
                | Source::Environment(_)
                | Source::Gas(_)
                | Source::Given(_)
                | Source::Other(..) => continue,
            };
            for term in terms {
                self.add(&sources.bytes(term));
            }
        }
    }
}

/// What the last call has returned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Outcome {
    #[default]
    Nothing,
    /// So many bytes, which start with the words that the call has to return.
    Words(u32, usize),
    /// So many bytes that are not known.
    Short(usize),
    /// So many bytes from a call that may have failed.
    Any(u32, usize),
    Failed(u32),
    /// The data of a failure is in memory from this byte on. Whatever was there is lost.
    Copied(u32, usize),
    /// Something else in each round of a loop.
    Unclear,
}

/// Something that a call does before it ends.
#[derive(Debug, Clone, Copy)]
enum Effect {
    Sent(u32),
    Wrote(State),
    Logged(u32),
}

impl Effect {
    fn before(self, end: End) -> End {
        let end = Box::new(end);
        match self {
            Self::Sent(call) => End::Sent(call, end),
            Self::Wrote(state) => End::Wrote(state, end),
            Self::Logged(event) => End::Logged(event, end),
        }
    }
}

/// Where a call cannot be followed any further in one way only.
#[derive(Debug)]
enum Stop {
    End(End),
    /// A call at this address that returns `size` bytes to this place in memory, if it succeeds.
    Asked {
        pc: usize,
        asked: u32,
        to: usize,
        size: usize,
    },
    /// A call that does not have to return anything, but what it returns may matter. The first word of that is in memory
    /// if there is a place for it.
    Any {
        asked: u32,
        to: Option<usize>,
    },
    /// A jump to this instruction, unless the answer to the question is the one to go on.
    Question {
        question: Box<Bytes>,
        to_go_on: bool,
        target: usize,
    },
    /// A place where a loop begins.
    Head,
}

/// What a call has done so far.
#[derive(Debug, Clone, Default)]
struct Path {
    /// The next instruction.
    at: usize,
    stack: Vec<Bytes>,
    memory: Vec<Byte>,
    outcome: Outcome,
    state: State,
    /// Number of writes, events, and calls that may have an effect.
    effects: usize,
    /// Number of calls.
    calls: usize,
    /// Requests that a jump depended on, and the answers that lead here.
    answers: Vec<(Bytes, bool)>,
    /// The words on the stack that are results of comparisons, by their place from the bottom. Only if there is a
    /// [log](Call::log).
    flags: BTreeMap<usize, Flag>,
    /// What follows from the choices that a caller has. Only if there is a [layout](Sources::layout).
    marks: Marks,
    /// Bytes of the call that are what the ABI wants on this path, as it has checked them. Vyper reads an argument
    /// again after that. Only if there are [others](Sources::given).
    settled: HashSet<Byte>,
    /// What it did since the last stop.
    done: Vec<Effect>,
    /// How often it went another way than the calls that the ABI wants, with only one way for those.
    strayed: usize,
    /// Each `JUMPDEST` that it came through, with the number of words on the stack there.
    trail: Vec<Head>,
    /// The jumps that depended on something unknown, where the functions returned to then, and the length of the trail.
    asked: Vec<(Head, Returns, usize)>,
    /// The loops that it is in, or was in.
    rounds: Vec<Rc<Round>>,
    /// How many of the forks it came through.
    nested: usize,
}

impl Path {
    /// Takes one of the `forks` for this path.
    fn split(&mut self, forks: &mut usize) -> Option<()> {
        *forks = forks.checked_sub(1)?;
        self.nested += 1;
        (self.nested <= MAX_NESTED).then_some(())
    }

    /// Where the loop begins that this path is in, if it has come to the jump that it is at before. That is the first
    /// place that the way from there to here has in common with the way that led there. `returns` is where the functions
    /// return to that it is in: two calls of one function are no loop.
    fn loop_head(&mut self, returns: Returns) -> Option<Head> {
        let (jump, now) = ((self.at, self.stack.len()), self.trail.len());
        let earlier = (self.asked.iter().rev())
            .find(|(asked, returned, _)| *asked == jump && *returned == returns)
            .map(|(.., then)| *then);
        self.asked.push((jump, returns, now));
        let ways = [&self.trail[..earlier?], &self.trail[..now]];
        let [first, second] = ways.map(|way| way.iter().rev());
        first
            .zip(second)
            .take_while(|(a, b)| a == b)
            .last()
            .map(|(head, _)| *head)
    }

    fn word(&self, place: Place) -> Bytes {
        match place {
            Place::Stack(at) => self.stack[at as usize],
            Place::Memory(nth) => {
                let end = 32 * nth as usize + 31;
                std::array::from_fn(|i| self.memory.get(end - i).copied().unwrap_or(ZERO))
            }
        }
    }

    /// Whether the word at this place is the same for all sizes that a caller may choose.
    fn is_settled(&self, place: Place) -> bool {
        match place {
            Place::Stack(at) => self.marks.at(at as usize).is_none(),
            // What is written in a loop has no mark.
            Place::Memory(nth) => self.marks.is_plain(32 * nth as usize, 32),
        }
    }

    /// Puts any value at each place that the loop with this number changes.
    fn vary(&mut self, number: u32, changed: &Changed, sources: &mut Sources) {
        for (&place, &width) in &changed.places {
            let len = usize::from(width.max(1));
            let word = sources.word(Source::Carried(number, place, width == 0), len);
            match place {
                Place::Stack(at) => {
                    let at = at as usize;
                    self.stack[at] = word;
                    self.flags.remove(&at);
                    self.marks.forget(at);
                }
                Place::Memory(nth) => {
                    let from = 32 * nth as usize;
                    if self.memory.len() < from + 32 {
                        self.memory.resize(from + 32, ZERO);
                    }
                    for (i, byte) in word.iter().enumerate() {
                        self.memory[from + 31 - i] = *byte;
                    }
                    self.marks.overwrite(from, 32);
                }
            }
        }
        if changed.has_state {
            self.state = sources.changed(Change::Loop(number, self.state));
        }
        if changed.has_outcome {
            self.outcome = Outcome::Unclear;
        }
    }

    /// This path if the answer to `question` is `answer`, which everything computed from it now shows.
    fn assume(mut self, question: Bytes, answer: bool, sources: &mut Sources) -> Self {
        let mut seen = HashMap::default();
        let narrow = sources.narrowed(&question, answer);
        let settled = sources.settled(&question, answer);
        self.settled.extend(settled.iter().copied());
        for byte in self.stack.iter_mut().flatten().chain(&mut self.memory) {
            if settled.contains(byte) {
                *byte = sources.wanted(*byte).unwrap_or(*byte);
            }
            if let (Some((source, clean)), Byte::Of(of, at)) = (&narrow, *byte)
                && of == *source
            {
                *byte = clean[usize::from(at)];
            }
            let Byte::Of(source, 0) = *byte else {
                continue;
            };
            let answered = *seen.entry(source).or_insert_with(|| {
                let word = sources.word(sources.list[source as usize].0, 1);
                let (asked, expected) = sources.question(&word)?;
                (asked == question).then_some(expected == answer)
            });
            if let Some(is_one) = answered {
                *byte = Byte::Literal(u8::from(is_one));
            }
        }
        self.answers.push((question, answer));
        self
    }
}

impl Round {
    /// The end of a round that has led to `path`, where the next one begins. If something has changed that is the same
    /// in each round so far, it is [noted](Sources::missed), and there is no end.
    fn again(&self, path: &Path, sources: &mut Sources) -> Option<End> {
        // Otherwise the places and marks of the memory are no longer those of the first round.
        if !path.marks.are_plain_since(&self.start.marks) {
            return None;
        }
        let stack = (0..path.stack.len() as u32).map(Place::Stack);
        let words = self.start.memory.len().max(path.memory.len()) / 32;
        let memory = (0..words as u32).map(Place::Memory);
        let mut missed = Changed::default();
        let mut variables = Vec::new();
        for place in stack.chain(memory) {
            let (old, word) = (self.start.word(place), path.word(place));
            let width = sources.width(&word);
            let known = self.changed.places.get(&place);
            if let Some(&width) = known.filter(|&&known| known >= width) {
                let is_settled = path.is_settled(place);
                variables.push(Carried {
                    place,
                    width,
                    word,
                    is_settled,
                });
                continue;
            }
            let is_same = match place {
                Place::Stack(at) => {
                    let (at, start) = (at as usize, &self.start);
                    start.flags.get(&at) == path.flags.get(&at)
                        && start.marks.at(at) == path.marks.at(at)
                }
                Place::Memory(_) => true,
            };
            if known.is_some() || old != word || !is_same {
                missed.places.insert(place, width.max(sources.width(&old)));
            }
        }
        missed.has_state = !self.changed.has_state && path.state != self.start.state;
        missed.has_outcome = !self.changed.has_outcome && path.outcome != self.start.outcome;
        if missed.has_state || missed.has_outcome || !missed.places.is_empty() {
            sources.missed = Some((self.number, missed));
            return None;
        }
        Some(End::Again(self.number, variables))
    }
}

pub(super) struct Program<'a> {
    pub(super) code: &'a [u8],
    pub(super) insns: &'a [Instruction],
    pub(super) jumpdests: &'a BTreeSet<usize>,
}

/// Something in a call that may depend on how long its arguments are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    /// An instruction whose result depends on which of two numbers is larger, or whether they are equal.
    Between(u8, Word, Word),
    /// An instruction whose result does not grow evenly with its operands.
    Uneven(u8, Word, Word),
    /// So many bytes of memory are read or written from this one on.
    Memory(Word, Word),
    /// The result of [`Self::Between`] for these numbers is used for something else than a jump. Together with
    /// others, it can then change what happens although no single one of them does.
    Mixed(u8, Word, Word),
}

/// What a zero or one on the stack says about known numbers: the decisions that it is the result of.
type Flag = [Option<Decision>; 2];

/// Forgets that data was copied to memory if the only thing that happened to it is the `REVERT` with all of it
/// that comes last. Then it does not matter what it has overwritten.
fn forget_copy(log: &mut Vec<(usize, Decision)>) {
    if let [.., (_, copied @ Decision::Memory(..)), (_, passed_on)] = log[..]
        && copied == passed_on
    {
        log.truncate(log.len() - 2);
    }
}

/// The decisions of a call, each with its place in the code: twice the address of the instruction, and one more for
/// its second decision.
pub(super) type Log = RefCell<Vec<(usize, Decision)>>;

pub(super) struct Call<'a> {
    pub(super) calldata: &'a [Byte],
    /// Whether it may come with a value. Otherwise it has none.
    pub(super) may_have_value: bool,
    /// What is in some slots.
    pub(super) storage: &'a [(Bytes, Bytes)],
    /// Number of bytes that each call of another contract returns behind what it is asked for, or at all if it is
    /// asked for nothing. Those that are missing return [some](some_behind).
    pub(super) behind: &'a [usize],
    /// Whether all sizes of answers that are too short are looked at, and not only some.
    pub(super) tries_short: bool,
    /// If this is given, the end may depend on what a `CALL` returns that does not have to return anything: nothing, less
    /// than a word, or more. Which size it is among those of one kind still must not matter. Such a call asks for no
    /// bytes, or it is at one of these [places](Sources::optional) and asks for a word.
    pub(super) optional: Option<&'a BTreeSet<usize>>,
    /// Where to write down what may depend on the length of the calldata.
    pub(super) log: Option<&'a Log>,
}

impl Call<'_> {
    /// Whether loops are looked at as such. The one that copies a text from storage is followed to its end, for each of
    /// some lengths that the text has then.
    fn may_repeat(&self) -> bool {
        self.storage.is_empty()
    }

    /// Forgets the decisions of a walk that begins again.
    fn forget_since(&self, logged: usize) {
        if let Some(log) = self.log {
            log.borrow_mut().truncate(logged);
        }
    }

    fn behind(&self, call: u32) -> usize {
        let known = self.behind.get(call as usize).copied();
        known.unwrap_or_else(|| some_behind(call as usize))
    }
}

/// Some number of bytes for what the call with this number returns behind the words that it has to return. It is
/// different for each. If it was zero, a `REVERT` with that data would look like one without data.
pub(super) const fn some_behind(call: usize) -> usize {
    20 + 64 * call
}

impl Program<'_> {
    /// How `call` ends, or `None` if it has an effect other than the result, jumps to an unknown place,
    /// takes more than `budget`, or has more than `forks` jumps that depend on something unknown.
    pub(super) fn follow(
        &self,
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: usize,
    ) -> Option<End> {
        let logged = call.log.map_or(0, |log| log.borrow().len());
        loop {
            sources.found = None;
            let mut left = forks;
            let end = self.go_on(Path::default(), call, sources, budget, &mut left);
            if end.is_some() {
                return end;
            }
            sources.lacks_forks |= left == 0;
            let head = sources.found.take()?;
            if !call.may_repeat()
                || sources.heads.len() == MAX_LOOPS
                || sources.heads.contains(&head)
            {
                return None;
            }
            sources.heads.push(head);
            call.forget_since(logged);
        }
    }

    /// The words on the stack that are places in the code, and where they are: functions return there.
    fn returns(&self, stack: &[Bytes]) -> Returns {
        let places = (stack.iter().enumerate()).map(|(at, word)| Some((at, small(word)?)));
        let is_place = |(_, pc): &(usize, usize)| self.jumpdests.contains(pc);
        places.flatten().filter(is_place).collect()
    }

    /// Notes which comparisons of known numbers the words come from that a loop changes. A round begins with the result
    /// itself, so this is another use than a jump.
    fn mix(&self, path: &Path, changed: &Changed, call: &Call<'_>) {
        let Some(log) = call.log else {
            return;
        };
        let Some(insn) = path.at.checked_sub(1).and_then(|at| self.insns.get(at)) else {
            return;
        };
        let flags = changed.places.keys().filter_map(|place| match place {
            Place::Stack(at) => path.flags.get(&(*at as usize)),
            Place::Memory(_) => None,
        });
        for decision in flags.flatten().flatten() {
            if let Decision::Between(op, a, b) = *decision {
                (log.borrow_mut()).push((2 * insn.pc, Decision::Mixed(op, a, b)));
            }
        }
    }

    /// Follows any round of the loop that `path` is at the beginning of. What a round changes is found out by following
    /// one, and then the next one with that, until nothing is missing.
    fn repeat(
        &self,
        path: &Path,
        returns: &[(usize, usize)],
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<End> {
        if path.rounds.len() == MAX_ROUNDS {
            return None;
        }
        let head = (path.at, path.stack.len());
        let number = sources.loop_at(head, path.rounds.len());
        let logged = call.log.map_or(0, |log| log.borrow().len());
        let mut changed = Changed::default();
        loop {
            let words = path.stack.len() + path.memory.len() / 32 + path.trail.len() / 16;
            *budget = budget.checked_sub(2 * words)?;
            let mut start = path.clone();
            start.marks.forget_copy();
            start.vary(number, &changed, sources);
            let mut inner = start.clone();
            (start.trail, start.asked, start.rounds) = Default::default();
            let state = start.state;
            inner.rounds.push(Rc::new(Round {
                number,
                returns: returns.to_vec(),
                start,
                changed: changed.clone(),
            }));
            let mut left = *forks;
            let end = self.go_on(inner, call, sources, budget, &mut left);
            if let Some((of, more)) = sources.missed.take() {
                if of != number {
                    sources.missed = Some((of, more));
                    return None;
                }
                changed.add(more)?;
                call.forget_since(logged);
                continue;
            }
            let mut end = end?;
            *forks = left;
            self.mix(path, &changed, call);
            let (used, bytes) = sources.used(number, &end);
            *budget = budget.checked_sub(bytes / 32)?;
            end.keep(number, &used);
            let first = (changed.places.iter()).filter(|(place, _)| used.contains(place));
            let first = first.map(|(&place, &width)| Carried {
                place,
                width,
                word: path.word(place),
                is_settled: path.is_settled(place),
            });
            return Some(End::Loop(Box::new(Repeated {
                number,
                first: first.collect(),
                states: [path.state, state],
                end,
            })));
        }
    }

    /// Follows `path` to its end. This calls itself for each way that it splits into, and a thread has little stack for
    /// that. So each split takes one of the `forks` or of the [strays](MAX_STRAYED), and the words that instructions work
    /// with are in [`Self::run`], which has returned by then.
    fn go_on(
        &self,
        mut path: Path,
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<End> {
        let mut done = Vec::new();
        let end = loop {
            let stop = self.run(&mut path, call, sources, budget)?;
            done.append(&mut path.done);
            path = match stop {
                Stop::End(end) => break end,
                Stop::Asked {
                    pc,
                    asked,
                    to,
                    size,
                } => {
                    let end =
                        self.answer(&mut path, (asked, to, size), call, sources, budget, forks);
                    let is_optional = std::mem::take(&mut sources.is_optional);
                    if is_optional && sources.called(asked).kind == Kind::Call {
                        sources.optional.insert(pc);
                    }
                    break end?;
                }
                Stop::Any { asked, to } => {
                    break self.any_answer(&mut path, (asked, to), call, sources, budget, forks)?;
                }
                Stop::Head => {
                    *budget = budget.checked_sub(path.stack.len() + path.memory.len() / 32)?;
                    let returns = self.returns(&path.stack);
                    let is_here = |round: &&Rc<Round>| {
                        let head = (round.start.at, round.start.stack.len());
                        head == (path.at, path.stack.len()) && round.returns == returns
                    };
                    let round = path.rounds.iter().rev().find(is_here).cloned();
                    break match round {
                        Some(round) => {
                            self.mix(&path, &round.changed, call);
                            round.again(&path, sources)?
                        }
                        None => self.repeat(&path, &returns, call, sources, budget, forks)?,
                    };
                }
                Stop::Question {
                    question,
                    to_go_on,
                    target,
                } => {
                    let words = path.stack.len() + path.memory.len() / 32 + path.trail.len() / 16;
                    *budget = budget.checked_sub(words)?;
                    let returns = self.returns(&path.stack);
                    if let Some(head) = path.loop_head(returns) {
                        sources.found.get_or_insert(head);
                    }
                    let mut jumped = path.clone();
                    jumped.at = target;
                    let ways = match to_go_on {
                        true => [path, jumped],
                        false => [jumped, path],
                    };
                    match sources.wanted_question(&question) {
                        None => {
                            break self.either(*question, ways, call, sources, budget, forks)?;
                        }
                        Some(wanted) => {
                            let asked = (*question, wanted);
                            match self.as_wanted(asked, ways, call, sources, budget, forks)? {
                                Ok(usual) => usual,
                                Err(end) => break end,
                            }
                        }
                    }
                }
            };
        };
        Some((done.into_iter().rev()).fold(end, |end, effect| effect.before(end)))
    }

    /// How the call goes on if the answer to `question` is yes, and if it is no.
    fn either(
        &self,
        question: Bytes,
        [mut yes, mut no]: [Path; 2],
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<End> {
        yes.split(forks)?;
        no.nested = yes.nested;
        let yes = yes.assume(question, true, sources);
        let yes = self.go_on(yes, call, sources, budget, forks)?;
        let no = no.assume(question, false, sources);
        let no = self.go_on(no, call, sources, budget, forks)?;
        Some(End::Either(Box::new((question, [yes, no]))))
    }

    /// The same for a question about bits that the caller may choose, if `wanted` is the one about those that the ABI
    /// wants. The path that goes on if the ABI leaves one answer only, and the end otherwise.
    fn as_wanted(
        &self,
        (question, wanted): (Bytes, Bytes),
        [mut yes, mut no]: [Path; 2],
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<Result<Path, End>> {
        // One answer is only given to other calls than the ABI wants, or to some of all.
        let is_known = known(&wanted).map(|wanted| wanted != Word::ZERO);
        let answer = match is_known {
            Some(answer) => answer,
            None => {
                yes.split(forks)?;
                no.nested = yes.nested;
                let settles = |answer| !sources.settled(&question, answer).is_empty();
                [true, false].into_iter().find(|&answer| settles(answer))?
            }
        };
        let (usual, mut other) = if answer { (yes, no) } else { (no, yes) };
        if is_known.is_some() {
            other.strayed += 1;
            if other.strayed > MAX_STRAYED {
                return None;
            }
        }
        let other = other.assume(question, !answer, sources);
        let refused = self.go_on(other, call, sources, budget, forks)?;
        if !refused.is_refusal() {
            return None;
        }
        let mut usual = usual.assume(question, answer, sources);
        if is_known.is_some() {
            return Some(Ok(usual));
        }
        let (asked, if_one) = sources.question(&wanted)?;
        usual.answers.push((asked, answer == if_one));
        let usual = self.go_on(usual, call, sources, budget, forks)?;
        let ends = match answer == if_one {
            true => [usual, refused],
            false => [refused, usual],
        };
        Some(Err(End::Either(Box::new((asked, ends)))))
    }

    /// How the call goes on after another contract was `asked` for `size` bytes, which are in memory from `to` on.
    fn answer(
        &self,
        path: &mut Path,
        (asked, to, size): (u32, usize, usize),
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<End> {
        path.split(forks)?;
        *budget = budget.checked_sub(5 * (path.stack.len() + path.memory.len() / 32))?;
        let log = call.log;
        let mut after = |sources: &mut Sources, outcome, flag, written: usize| {
            let mut path = path.clone();
            let data = sources.returned(&outcome, written);
            path.memory[to..to + written].copy_from_slice(&data);
            path.outcome = outcome;
            path.stack.push(literal(flag));
            self.go_on(path, call, sources, budget, forks)
        };
        // The data is in memory also if the call fails.
        let failed = after(sources, Outcome::Failed(asked), Word::ZERO, size)?;
        let is_silent = failed == End::Revert(Vec::new());
        if !is_silent && failed != End::Forwarded(asked) {
            sources.is_optional = size == WORD;
            return None;
        }
        let mut refuses = |sources: &mut Sources, len: usize| -> Option<Vec<_>> {
            let start = log.map_or(0, |log| log.borrow().len());
            let short = after(sources, Outcome::Short(len), Word::ONE, len)?;
            let decided = log.map_or(Vec::new(), |log| log.borrow()[start..].to_vec());
            let is_refused = short == End::Revert(Vec::new());
            sources.is_optional |= !is_refused && (len, size) == (0, WORD);
            is_refused.then_some(decided)
        };
        for word in (0..size).step_by(32) {
            if word == 0 || call.tries_short {
                refuses(sources, word)?;
            }
            if call.tries_short {
                let lengths = [word + 1, word + 16, word + 31];
                let [a, b, c] = lengths.map(|len| refuses(sources, len));
                if !is_same_inside_a_word(lengths, [&a?, &b?, &c?]) {
                    return None;
                }
            }
        }
        if size > 0 {
            refuses(sources, size - 1)?;
        }
        let outcome = Outcome::Words(asked, size + call.behind(asked));
        let end = after(sources, outcome, Word::ONE, size)?;
        Some(End::Called(asked, is_silent, Box::new(end)))
    }

    /// How the call goes on after another contract was `asked` that does not have to return anything, for each kind of
    /// [answer](Call::optional).
    fn any_answer(
        &self,
        path: &mut Path,
        (asked, to): (u32, Option<usize>),
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
        forks: &mut usize,
    ) -> Option<End> {
        path.split(forks)?;
        *forks = forks.checked_sub(1)?;
        *budget = budget.checked_sub(3 * (path.stack.len() + path.memory.len() / 32))?;
        let some = some_behind(asked as usize);
        let mut sizes = [0, WORD - 1, WORD + some];
        let chosen = call.behind.get(asked as usize);
        if let Some(&size) = chosen.filter(|&&size| size != some) {
            sizes[usize::from(size > 0) + usize::from(size >= WORD)] = size;
        }
        let mut after = |size: usize| {
            let mut path = path.clone();
            path.outcome = Outcome::Any(asked, size);
            if let Some(to) = to.filter(|_| size > 0) {
                // Less than a word leaves the last byte as it was, and the others can be anything.
                let (word, len) = match size >= WORD {
                    true => (sources.word(Source::Returned(asked, 0), WORD), WORD),
                    false => (sources.other(false), WORD - 1),
                };
                let first = word.into_iter().rev().take(len);
                for (byte, written) in path.memory[to..].iter_mut().zip(first) {
                    *byte = written;
                }
                path.marks.overwrite(to, len);
            }
            self.go_on(path, call, sources, budget, forks)
        };
        let ends = [after(sizes[0])?, after(sizes[1])?, after(sizes[2])?];
        Some(sources.by_size(asked, ends))
    }

    /// Follows `path` until it ends or can go on in several ways.
    fn run(
        &self,
        path: &mut Path,
        call: &Call<'_>,
        sources: &mut Sources,
        budget: &mut usize,
    ) -> Option<Stop> {
        loop {
            let Path {
                at,
                stack,
                memory,
                outcome,
                state,
                effects,
                calls,
                answers,
                flags,
                marks,
                settled,
                done,
                strayed: _,
                trail,
                asked: _,
                rounds: _,
                nested: _,
            } = &mut *path;
            *budget = budget.checked_sub(1)?;
            if *at == NOWHERE {
                return Some(Stop::End(End::Invalid));
            }
            let insn = self.insns.get(*at)?;
            *at += 1;
            let op = insn.opcode;
            if op.is_unknown() || stack.len() >= MAX_STACK {
                return None;
            }
            if op.is_push() {
                // A `PUSH` that the end of the code cuts off.
                if insn.immediate.len() != usize::from(op.immediate_len) {
                    return None;
                }
                stack.push(literal(Word::from_be_bytes(insn.imm_as_word32()?)));
                continue;
            }
            if let Some(depth) = op.dup_depth() {
                let from = stack.len().checked_sub(depth.into())?;
                if let Some(flag) = flags.get(&from) {
                    flags.insert(stack.len(), *flag);
                }
                marks.copy(from, stack.len());
                stack.push(stack[from]);
                continue;
            }
            if let Some(depth) = op.swap_depth() {
                let top = stack.len().checked_sub(1)?;
                let other = top.checked_sub(depth.into())?;
                stack.swap(top, other);
                let [a, b] = [top, other].map(|at| flags.remove(&at));
                flags.extend(a.map(|flag| (other, flag)));
                flags.extend(b.map(|flag| (top, flag)));
                marks.swap(top, other);
                continue;
            }
            let mut inputs = NO_INPUTS;
            for input in inputs.get_mut(..op.inputs.into())? {
                *input = stack.pop()?;
            }
            let [a, b, c, ..] = &inputs;
            // What follows from a choice of the caller may lead to nothing that another choice does not lead to.
            let mut mark = None;
            if let Some(layout) = &mut sources.layout {
                *budget = budget.checked_sub(marks.work(op.byte))?;
                if matches!(op.byte, 0x3d | 0x3e) {
                    // One that returns nothing at all is followed by itself.
                    layout.ask(match *outcome {
                        Outcome::Words(asked, 1..) | Outcome::Any(asked, 1..) => {
                            let Request { kind, words, .. } = sources.calls[asked as usize].0;
                            let is_optional =
                                call.optional.is_some() && kind == Kind::Call && words == 0;
                            Some(match *outcome {
                                Outcome::Any(_, WORD..) if is_optional => (asked, WORD, false),
                                Outcome::Any(..) if is_optional => (asked, 1, true),
                                _ => (asked, (WORD * words).max(1), false),
                            })
                        }
                        _ => None,
                    });
                }
                layout.is_optional = op.byte == 0xf1
                    && (call.optional).is_some_and(|places| places.contains(&insn.pc));
                let words = &inputs[..op.inputs.into()];
                mark = marks.step(layout, op.byte, stack.len(), words)?;
                // The same way for every call.
                if op.byte == 0x57
                    && mark
                        .as_ref()
                        .is_some_and(|mark| !layout.has_one_truth(mark))
                {
                    return None;
                }
            }
            let log = call.log;
            // What the result says about numbers, if it is known.
            let mut flag = None;
            if let Some(log) = log {
                let mut decisions = sources.decisions(op.byte, &inputs);
                let mut used = flags.split_off(&stack.len());
                match op.byte {
                    0x15 => flag = used.pop_last().map(|(_, flag)| flag),
                    // The condition is below the target.
                    0x57 => flag = used.remove(&stack.len()),
                    0x50 => used.clear(),
                    _ => {}
                }
                let mut log = log.borrow_mut();
                for decision in used.into_values().flatten().flatten() {
                    if let Decision::Between(op, a, b) = decision {
                        log.push((2 * insn.pc, Decision::Mixed(op, a, b)));
                    }
                }
                if flag.is_some() {
                    // Which way it goes was decided before.
                    decisions[0] = None;
                } else if matches!(op.byte, 0x10..=0x15 | 0x18) {
                    flag = Some(decisions);
                }
                for (nth, decision) in decisions.into_iter().enumerate() {
                    log.extend(decision.map(|decision| (2 * insn.pc + nth, decision)));
                }
            }
            if let Outcome::Copied(call, start) = *outcome {
                match op.byte {
                    0xfd if small(a) == Some(start)
                        && *b == sources.word(Source::FailureSize(call), 32) =>
                    {
                        return Some(Stop::End(End::Forwarded(call)));
                    }
                    0x20
                    | 0x37
                    | 0x39
                    | 0x3c
                    | 0x3e
                    | 0x51..=0x53
                    | 0x5e
                    | 0xa0..=0xa4
                    | 0xf0..=0xff => {
                        return None;
                    }
                    _ => {}
                }
            }
            // The start of `len` bytes of memory, which exist from now on.
            let mut room = |from: &Bytes, len: usize| {
                if len == 0 {
                    return Some(0);
                }
                let from = small(from)?;
                let end = from.checked_add(len).filter(|&end| end <= MAX_MEMORY)?;
                *budget = budget.checked_sub(len / 32)?;
                if memory.len() < end {
                    memory.resize(end.next_multiple_of(32), ZERO);
                }
                Some(from)
            };
            let result = match op.byte {
                0x00 => return Some(Stop::End(End::Return(Vec::new()))),
                0xfe => return Some(Stop::End(End::Invalid)),
                0xf3 | 0xfd => {
                    let len = small(b)?;
                    let from = room(a, len)?;
                    let data = memory[from..from + len].to_vec();
                    return Some(Stop::End(match *outcome {
                        _ if op.byte == 0xf3 => End::Return(data),
                        Outcome::Any(asked, size)
                            if size == len && len > 0 && data == sources.returned(outcome, len) =>
                        {
                            if let Some(log) = log {
                                forget_copy(&mut log.borrow_mut());
                            }
                            End::Forwarded(asked)
                        }
                        _ => End::Revert(data),
                    }));
                }
                0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
                    sources.binary(op.byte, a, b)
                }
                0x15 => sources.is_zero(a),
                0x19 => sources.binary(0x18, a, &[Byte::Literal(0xff); 32]),
                0x20 => {
                    let len = small(b)?;
                    let from = room(a, len)?;
                    let data = &memory[from..from + len];
                    let word = |at: usize| -> Bytes { std::array::from_fn(|i| data[at + 31 - i]) };
                    let literals = data.iter().map(|byte| match byte {
                        Byte::Literal(byte) => Some(*byte),
                        Byte::Of(..) => None,
                    });
                    match (literals.collect::<Option<Vec<u8>>>(), len) {
                        (_, 32) => sources.data(&word(0)),
                        (_, 64) => {
                            let (key, slot) = (sources.term(&word(0)), sources.term(&word(32)));
                            sources.word(Source::Hash(key, slot), 32)
                        }
                        (Some(bytes), _) => literal(keccak(&bytes)),
                        _ => sources.packed(data),
                    }
                }
                0x34 if call.may_have_value => sources.word(Source::Environment(op.byte), 32),
                0x34 => literal(Word::ZERO),
                0x35 => {
                    // Arguments that are not there read as zero, but then the call is not well-formed.
                    let from = small(a)?;
                    let end = from.checked_add(32)?;
                    let is_selector = from == 0;
                    if end > call.calldata.len() && !is_selector {
                        return None;
                    }
                    let byte = |i: usize| call.calldata.get(from + 31 - i).copied();
                    std::array::from_fn(|i| sources.checked(byte(i).unwrap_or(ZERO), settled))
                }
                0x36 => literal(Word::new(call.calldata.len() as u128)),
                0x37 | 0x39 | 0x5e => {
                    let len = small(c)?;
                    let from = small(b)?;
                    let to = room(a, len)?;
                    if op.byte == 0x5e {
                        let from = room(b, len)?;
                        memory.copy_within(from..from + len, to);
                    } else if op.byte == 0x37 && from == call.calldata.len() {
                        // What is behind the calldata reads as zero. Vyper clears memory with this. A number
                        // that is the size of this call by chance is not the size of a longer one.
                        memory[to..to + len].fill(ZERO);
                    } else {
                        for i in 0..len {
                            memory[to + i] = if op.byte == 0x37 {
                                sources.checked(*call.calldata.get(from + i)?, settled)
                            } else {
                                Byte::Literal(self.code.get(from + i).copied().unwrap_or(0))
                            };
                        }
                    }
                    continue;
                }
                0x38 => literal(Word::new(self.code.len() as u128)),
                0x3b => {
                    let address = sources.term(&address(a));
                    let since = sources.last_call(*state);
                    sources.word(Source::CodeSize(address, since), 32)
                }
                0x3d => match *outcome {
                    Outcome::Nothing => literal(Word::ZERO),
                    Outcome::Words(_, len) | Outcome::Short(len) | Outcome::Any(_, len) => {
                        literal(Word::new(len as u128))
                    }
                    Outcome::Failed(call) | Outcome::Copied(call, _) => {
                        sources.word(Source::FailureSize(call), 32)
                    }
                    Outcome::Unclear => return None,
                },
                0x3e => {
                    match *outcome {
                        Outcome::Failed(call) => {
                            if small(b)? != 0 || *c != sources.word(Source::FailureSize(call), 32) {
                                return None;
                            }
                            *outcome = Outcome::Copied(call, small(a)?);
                        }
                        Outcome::Words(_, len) | Outcome::Short(len) | Outcome::Any(_, len) => {
                            let (from, count) = (small(b)?, small(c)?);
                            // Reading more than there is fails, and all gas is lost.
                            let end = from.checked_add(count).filter(|&end| end <= len)?;
                            let to = room(a, count)?;
                            *budget = budget.checked_sub(end / 32)?;
                            let data = sources.returned(outcome, end);
                            memory[to..to + count].copy_from_slice(&data[from..]);
                        }
                        _ => return None,
                    }
                    continue;
                }
                0x5a => {
                    sources.others += 1;
                    sources.word(Source::Gas(sources.others), 32)
                }
                0xf1 | 0xfa => {
                    let (value, [c, d, e, f]) = match (op.byte, &inputs) {
                        (0xf1, [_, _, value, rest @ ..]) => (*value, rest),
                        (_, [_, _, rest @ .., _]) => (literal(Word::ZERO), rest),
                    };
                    let kind = match op.byte {
                        0xfa => Kind::Static,
                        _ if sources.is_stipend(a, &value, answers) => Kind::Send,
                        _ => Kind::Call,
                    };
                    // Compilers copy memory like this. It is no call for the source, and nothing is known to look at the
                    // size of the answer.
                    if known(&address(b)) == Some(IDENTITY) && known(&value) == Some(Word::ZERO) {
                        let len = small(d).filter(|&len| small(f) == Some(len))?;
                        let [once, for_word] = IDENTITY_GAS;
                        let needed = once + for_word * len.div_ceil(32);
                        let is_copied = match small(a) {
                            Some(gas) => {
                                // What is enough for this length may be too little for a longer one. This is the third
                                // decision of the instruction, so it takes the place behind it.
                                if let Some(log) = log {
                                    let [gas, needed] = [gas, needed].map(|n| Word::new(n as u128));
                                    let decision = Decision::Between(0x10, gas, needed);
                                    log.borrow_mut().push((2 * insn.pc + 2, decision));
                                }
                                gas >= needed
                            }
                            None if sources.is_all_gas(a) => true,
                            None => return None,
                        };
                        // Some releases give too little if there is nothing to copy, and ignore the failure.
                        if !is_copied && len > 0 {
                            return None;
                        }
                        let from = room(c, len)?;
                        let to = room(e, len)?;
                        memory.copy_within(from..from + len, to);
                        *outcome = Outcome::Unclear;
                        let flag = match is_copied {
                            true => literal(Word::ONE),
                            false => sources.other(true),
                        };
                        marks.push(stack.len(), None);
                        stack.push(flag);
                        continue;
                    }
                    let is_all_gas = sources.is_all_gas(a);
                    let (len, size) = (small(d)?, small(f)?);
                    let from = room(c, len)?;
                    let to = room(e, size)?;
                    // For a wrong signature, it returns nothing, and the word for the answer stays what it was. Compilers clear
                    // it first, so it is zero then. In every other form, it is asked like any contract.
                    let is_recovery = known(&address(b)) == Some(ECRECOVER)
                        && known(&value) == Some(Word::ZERO)
                        && (len, size) == (4 * WORD, WORD)
                        && (is_all_gas || small(a).is_some_and(|gas| gas >= ECRECOVER_GAS))
                        && memory[to..to + size].iter().all(|byte| *byte == ZERO);
                    let signer = is_recovery.then(|| sources.signer(&memory[from..from + len]));
                    if let Some(signer) = signer.flatten() {
                        for (i, byte) in signer.iter().enumerate() {
                            memory[to + 31 - i] = *byte;
                        }
                        *outcome = Outcome::Unclear;
                        marks.push(stack.len(), None);
                        stack.push(literal(Word::ONE));
                        continue;
                    }
                    if !(is_all_gas || kind == Kind::Send) || !size.is_multiple_of(32) {
                        return None;
                    }
                    let is_optional = kind == Kind::Call
                        && (size == 0 && call.optional.is_some()
                            || size == WORD && sources.asks_optionally());
                    // Then the marks do not know what is written.
                    if !is_optional && sources.asks_optionally() {
                        return None;
                    }
                    let request = Request {
                        nth: *calls,
                        kind,
                        state: *state,
                        target: address(b),
                        value,
                        data: memory[from..from + len].to_vec(),
                        words: if is_optional { 0 } else { size / WORD },
                    };
                    *calls += 1;
                    *budget = budget.checked_sub(len / 4)?;
                    let asked = sources.call(request);
                    if kind != Kind::Static {
                        *effects += 1;
                        if *effects > MAX_EFFECTS {
                            return None;
                        }
                        *state = sources.state_behind(asked);
                    }
                    if kind != Kind::Static && (size == 0 || is_optional) {
                        done.push(Effect::Sent(asked));
                        let flag = sources.word(Source::Sent(asked), 1);
                        if is_optional {
                            stack.push(flag);
                            let to = (size > 0).then_some(to);
                            return Some(Stop::Any { asked, to });
                        }
                        *outcome = Outcome::Any(asked, call.behind(asked));
                        flag
                    } else {
                        let pc = insn.pc;
                        return Some(Stop::Asked {
                            pc,
                            asked,
                            to,
                            size,
                        });
                    }
                }
                0x30 | 0x32 | 0x33 | 0x41 => sources.word(Source::Environment(op.byte), 20),
                0x3a | 0x42 | 0x43 | 0x45 | 0x46 => sources.word(Source::Environment(op.byte), 32),
                0x31 | 0x3f | 0x40 => {
                    let (about, since) = match op.byte {
                        0x40 => (*a, 0),
                        _ => (address(a), sources.last_call(*state)),
                    };
                    let about = sources.term(&about);
                    sources.word(Source::About(op.byte, about, since), 32)
                }
                0x47 => {
                    let this = sources.word(Source::Environment(0x30), 20);
                    let this = sources.term(&this);
                    let since = sources.last_call(*state);
                    sources.word(Source::About(0x31, this, since), 32)
                }
                0x50 => continue,
                0x5b => {
                    let head = (*at, stack.len());
                    trail.push(head);
                    if call.may_repeat() && sources.heads.contains(&head) {
                        return Some(Stop::Head);
                    }
                    continue;
                }
                0x51 => {
                    let from = room(a, 32)?;
                    std::array::from_fn(|i| memory[from + 31 - i])
                }
                0x52 => {
                    let to = room(a, 32)?;
                    for (i, byte) in b.iter().enumerate() {
                        memory[to + 31 - i] = *byte;
                    }
                    continue;
                }
                0x53 => {
                    let to = room(a, 1)?;
                    memory[to] = b[0];
                    continue;
                }
                0x54 => match call.storage.iter().find(|(slot, _)| slot == a) {
                    Some((_, word)) => *word,
                    None => {
                        // It is compared with what was written.
                        *budget = budget.checked_sub(*effects)?;
                        sources.stored(a, *state)
                    }
                },
                0x55 | 0xa0..=0xa4 => {
                    *effects += 1;
                    if *effects > MAX_EFFECTS {
                        return None;
                    }
                    if op.byte == 0x55 {
                        let (before, slot, word) = (*state, *a, *b);
                        let write = Write { before, slot, word };
                        *state = sources.changed(Change::Write(Box::new(write)));
                        done.push(Effect::Wrote(*state));
                        continue;
                    }
                    let len = small(b).filter(|&len| len <= MAX_LOGGED)?;
                    let from = room(a, len)?;
                    *budget = budget.checked_sub(len / 4)?;
                    let event = Event {
                        topics: inputs[2..usize::from(op.inputs)].to_vec(),
                        data: memory[from..from + len].to_vec(),
                    };
                    done.push(Effect::Logged(sources.event(event)));
                    continue;
                }
                0x56 | 0x57 => {
                    let is_zero = match op.byte {
                        0x56 => literal(Word::ZERO),
                        _ => sources.is_zero(b),
                    };
                    let target = || {
                        known(a)?;
                        // Another byte is no `JUMPDEST`, wherever the code ends and its data begin.
                        if small(a).and_then(|target| self.code.get(target)) != Some(&0x5b) {
                            return Some(NOWHERE);
                        }
                        let target = small(a).filter(|target| self.jumpdests.contains(target))?;
                        (self.insns)
                            .binary_search_by_key(&target, |insn| insn.pc)
                            .ok()
                    };
                    if let Some(is_zero) = known(&is_zero) {
                        if is_zero == Word::ZERO {
                            *at = target()?;
                        }
                        continue;
                    }
                    let (question, to_go_on) = sources.question(&is_zero)?;
                    let asked = answers.iter().find(|(asked, _)| *asked == question);
                    if let Some((_, answer)) = asked {
                        if *answer != to_go_on {
                            *at = target()?;
                        }
                        continue;
                    }
                    return Some(Stop::Question {
                        question: Box::new(question),
                        to_go_on,
                        target: target()?,
                    });
                }
                0x58 => literal(Word::new(insn.pc as u128)),
                // What these give is not known, but they have no effect.
                0x08 | 0x09 | 0x44 | 0x48..=0x4a | 0x5c => sources.other(false),
                _ => return None,
            };
            if let Some(flag) = flag.filter(|_| known(&result).is_some()) {
                flags.insert(stack.len(), flag);
            }
            marks.push(stack.len(), mark);
            stack.push(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::ControlFlowGraph;
    use crate::disasm::disassemble;

    fn follow(body: &str, calldata: &[Byte], budget: &mut usize) -> (Option<End>, Sources) {
        let code = hex::decode(body.replace(' ', "")).unwrap();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = Program {
            code: &code,
            insns: &insns,
            jumpdests: &cfg.valid_jumpdests,
        };
        let call = Call {
            calldata,
            may_have_value: false,
            storage: &[],
            behind: &[],
            tries_short: false,
            optional: None,
            log: None,
        };
        let mut sources = Sources::default();
        let end = program.follow(&call, &mut sources, budget, 0);
        (end, sources)
    }

    /// The word that `body` leaves on the stack, computed from two slots that are read first.
    fn word(body: &str) -> Option<(Bytes, Sources)> {
        let code = format!("6001 54 5f 54 {body} 5f 52 6020 5f f3");
        let (end, sources) = follow(&code, &[], &mut 1000);
        let Some(End::Return(data)) = end else {
            return None;
        };
        assert_eq!(data.len(), 32);
        Some((std::array::from_fn(|i| data[31 - i]), sources))
    }

    /// Place, place in the slot, and number of bytes of slot 0 in the word that `body` computes from it.
    fn piece(body: &str) -> Option<(u8, u8, u8)> {
        let (word, sources) = word(body)?;
        let run = sources.run(&word)?;
        let is_slot = matches!(run.source, Source::Load(slot) if sources.bytes(slot) == [ZERO; 32]);
        is_slot.then_some((run.at, run.from, run.len))
    }

    #[test]
    fn shifts_and_masks_by_bytes_move_them() {
        assert_eq!(piece(""), Some((0, 0, 32)));
        assert_eq!(piece("60ff 16"), Some((0, 0, 1)));
        assert_eq!(piece("60a0 1c 60ff 16"), Some((0, 20, 1)));
        assert_eq!(piece("610100 90 04 61ffff 16"), Some((0, 1, 2)));
        assert_eq!(piece("60e0 1b"), Some((28, 0, 4)));
        assert_eq!(piece("610100 02"), Some((1, 0, 31)));
        assert_eq!(piece("610100 1c"), None);
    }

    /// What looks like a part of the slot, but is not.
    #[test]
    fn other_operations_give_other_words() {
        for body in [
            "607f 16",                 // some bits of a byte
            "6001 1c",                 // half of it
            "6003 1b",                 // eight times
            "6001 01",                 // one more
            "600a 90 04",              // a tenth
            "6001 18",                 // the lowest bit flipped
            "19",                      // all bits flipped
            "60ff 17",                 // the lowest byte set
            "02",                      // times another slot
            "60ff 16 60ff 6008 1b 17", // another byte set
            "5f 0b",                   // sign-extended
        ] {
            assert_eq!(piece(body), None, "{body}");
        }
    }

    /// The lowest bit of a byte is the highest one of the byte below it.
    #[test]
    fn a_number_keeps_its_sign_if_only_copies_of_it_are_cut_off() {
        let mut sources = Sources::default();
        let number = sources.word(Source::Signed(0, 8), 32);
        assert_eq!(sources.with_sign(&number, 8), number);
        assert_eq!(sources.with_sign(&number, 12), number);
        assert_ne!(sources.with_sign(&number, 4), number);
    }

    /// Which slots are certainly different: a slot of each kind, and the kinds that it differs from.
    #[test]
    fn slots_are_only_different_if_they_must_be() {
        // Words on the stack: a low number, a high one, an argument, `m[a]`, `m[b]`, `n[a]`, `m[a] + 1`, the
        // start of an array in a mapping, and an element of one.
        let hash = |key: &str, slot: &str| format!("{key} 5f 52 {slot} 6020 52 6040 5f 20");
        let (a, b) = ("6004 35", "6024 35");
        let data = format!("{} 5f 52 6020 5f 20", hash(a, "6001"));
        let slots = [
            "6005".to_string(),
            format!("7f {}", "ab".repeat(32)),
            a.to_string(),
            hash(a, "6001"),
            hash(b, "6001"),
            hash(a, "6002"),
            format!("{} 6001 01", hash(a, "6001")),
            data.clone(),
            format!("{data} 6044 35 01"),
        ];
        let mut sources = Sources::default();
        let mut calldata = vec![ZERO; 4];
        for _ in 0..3 {
            calldata.extend(sources.unknown());
        }
        // The words, read back in one run so that equal arguments are the same.
        let code: String = (slots.iter().enumerate())
            .map(|(i, slot)| format!("{slot} {:04x} 52 ", 0x610100 + 32 * i))
            .collect();
        let code = hex::decode(format!("{code} 610120 610100 f3").replace(' ', "")).unwrap();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = Program {
            code: &code,
            insns: &insns,
            jumpdests: &cfg.valid_jumpdests,
        };
        let call = Call {
            calldata: &calldata,
            may_have_value: false,
            storage: &[],
            behind: &[],
            tries_short: false,
            optional: None,
            log: None,
        };
        let end = program.follow(&call, &mut sources, &mut 1000, 0);
        let Some(End::Return(data)) = end else {
            panic!("{end:?}");
        };
        let word = |i: usize| -> Bytes { std::array::from_fn(|at| data[32 * i + 31 - at]) };
        let different = |i: usize| -> Vec<usize> {
            (0..slots.len())
                .filter(|&j| sources.are_different(&word(i), &word(j), &mut { MAX_COMPARED }))
                .collect()
        };
        assert_eq!(different(0), [1, 3, 4, 5, 6, 7]);
        assert_eq!(different(1), [0]);
        assert_eq!(different(2), [0; 0]);
        assert_eq!(different(3), [0, 5, 6, 7]);
        assert_eq!(different(4), [0, 5, 6, 7]);
        assert_eq!(different(5), [0, 3, 4, 6, 7]);
        assert_eq!(different(6), [0, 3, 4, 5, 7]);
        assert_eq!(different(7), [0, 3, 4, 5, 6]);
        assert_eq!(different(8), [0; 0]);
        // Without a budget, nothing is certain that needs a look into a hash.
        assert!(!sources.are_different(&word(0), &word(3), &mut 0));
    }

    #[test]
    fn half_of_a_number_that_is_known_in_part() {
        let low = |body: &str| known(&word(&format!("61ffff 19 16 {body} 60ff 16"))?.0);
        assert_eq!(low("610106 17 6001 1c"), Some(Word::new(0x83)));
        assert_eq!(low("6006 17 6002 90 04"), Some(Word::new(3)));
        assert_eq!(low("6001 1c 6008 1c"), None);
    }

    #[test]
    fn comparisons_are_only_decided_if_they_must_be() {
        let known_result = |body: &str| known(&word(body)?.0);
        // One byte is lower than 256, and not always lower than 255.
        assert_eq!(known_result("610100 90 60ff 16 10"), Some(Word::ONE));
        assert_eq!(known_result("60ff 90 60ff 16 10"), None);
        assert_eq!(known_result("60ff 90 60ff 16 11"), Some(Word::ZERO));
        assert_eq!(known_result("60fe 90 60ff 16 11"), None);
        // Equal to itself, never to a number with another high byte, and maybe to others.
        assert_eq!(known_result("80 14"), Some(Word::ONE));
        assert_eq!(known_result("80 03"), Some(Word::ZERO));
        assert_eq!(known_result("60ff 16 610100 14"), Some(Word::ZERO));
        assert_eq!(known_result("60ff 16 6001 14"), None);
        assert_eq!(known_result("14"), None);
        assert_eq!(known_result("60ff 17 15"), Some(Word::ZERO));
        assert_eq!(known_result("15"), None);
        // -1 < 0 with a sign, and not without.
        assert_eq!(known_result("5f 5f 19 12"), Some(Word::ONE));
        assert_eq!(known_result("5f 5f 19 10"), Some(Word::ZERO));
    }

    #[test]
    fn a_word_is_zero_or_not() {
        let source = |body: &str| {
            let (word, sources) = word(body)?;
            sources.run(&word).map(|run| run.source)
        };
        assert!(matches!(source("15"), Some(Source::IsZero(_))));
        assert!(matches!(source("15 15"), Some(Source::IsNotZero(_))));
        assert!(matches!(source("15 15 15"), Some(Source::IsZero(_))));
        assert!(matches!(source("15 15 15 15"), Some(Source::IsNotZero(_))));
        assert!(matches!(source("5f 14"), Some(Source::IsZero(_))));
        // Two words are equal if their difference is zero, and only then.
        for difference in ["03 15", "18 15", "90 03 15"] {
            let source = source(difference);
            assert!(matches!(source, Some(Source::Compared(0x14, ..))));
        }
        assert!(matches!(source("03 15 15"), Some(Source::IsZero(_))));
        assert!(matches!(source("03 60ff 16 15"), Some(Source::IsZero(_))));
        assert!(matches!(source("01 15"), Some(Source::IsZero(_))));
        let known_result = |body: &str| known(&word(body)?.0);
        assert_eq!(known_result("60ff 17 5f 03 15"), Some(Word::ZERO));
        assert_eq!(known_result("60ff 16 610100 18 15"), Some(Word::ZERO));
    }

    #[test]
    fn a_call_ends_where_it_has_more_than_one_way_or_an_effect() {
        let result = "602a 5f 52 6020 5f f3";
        let ends = |start: &str| {
            follow(&format!("{start} {result}"), &[], &mut 1000)
                .0
                .is_some()
        };
        assert!(ends(""));
        assert!(ends("5f 54 50"));
        assert!(ends("5f 5f 55 5f 5f a0"));
        assert!(ends("34 60ff 57"));
        for start in [
            "5f 54 6005 57 5b",        // a jump that depends on a slot
            "5f 54 56",                // a jump to a slot
            "6004 56 605b",            // a jump to a byte of a `PUSH` that looks like a `JUMPDEST`
            "5f 5f 5d",                // TSTORE
            "5f 5f 5f 5f 5f 5f 5f f1", // CALL without gas
            "5f 5f 5f 5f 5f 5f fa",    // STATICCALL without gas
            "5f 5f 5f f0",             // CREATE
            "5f ff",                   // SELFDESTRUCT
            "50",                      // nothing on the stack
            "80",
            "6004 35",       // an argument that the call does not have
            "5f 54 51",      // memory at an unknown place
            "630fffffff 51", // memory that is too far
            "5b 5f 56",      // no end
            "0c",            // no instruction
        ] {
            assert!(!ends(start), "{start}");
        }
        assert_eq!(follow("fe", &[], &mut 1000).0, Some(End::Invalid));
        assert!(follow("61ff", &[], &mut 1000).0.is_none());
        assert!(follow("5b", &[], &mut 1000).0.is_none());
    }

    #[test]
    fn a_jump_to_no_jumpdest_fails_like_invalid() {
        let huge = format!("7f{} 56", "ff".repeat(32));
        let ends = |code: &str| follow(code, &[], &mut 1000).0;
        for code in [
            "6002 56",          // `throw` in the first releases of solc
            "6001 56",          // into a `PUSH`
            "61ffff 56",        // behind the end
            &huge,              // no place at all
            "6001 6002 57",     // always taken
            "5f 5f 55 6002 56", // what it wrote is lost, too
        ] {
            let end = ends(code).unwrap_or_else(|| panic!("{code} has no end"));
            assert!(end.is_refusal(), "{code}: {end:?}");
        }
        assert_eq!(ends("6002 56"), Some(End::Invalid));
        // A jump that is not taken may have any target.
        assert_eq!(ends("5f 6002 57 00"), Some(End::Return(Vec::new())));
        assert_eq!(ends("5f 5f 54 57 00"), Some(End::Return(Vec::new())));
        // One way of two fails, and which one that is depends on the condition.
        let either = |code: &str| match ways(code, 1, &mut 1000) {
            Some(End::Either(ends)) => ends.1,
            other => panic!("{code}: {other:?}"),
        };
        let [taken, other] = either("5f 54 6002 57 00");
        assert_ne!(taken, other);
        assert!([taken, other].contains(&End::Invalid));
        let reverted = either("5f 54 6002 57 5f 5f fd");
        assert!(reverted.contains(&End::Invalid) && reverted.contains(&End::Revert(Vec::new())));
    }

    /// Old releases of solc keep back what a call costs, and call that all gas. Any other amount is a choice of the source.
    #[test]
    fn all_gas_can_be_less_what_the_call_costs() {
        let is_all = |gas: &str| {
            let code = format!("5f 5f 5f 5f 5f 33 {gas} f1 50 00");
            let (end, sources) = follow(&code, &[], &mut 1000);
            let Some(End::Sent(call, _)) = end else {
                assert_eq!(end, None);
                return false;
            };
            sources.called(call).kind == Kind::Call
        };
        assert!(is_all("5a"));
        for amount in KEPT_BACK {
            assert!(is_all(&format!("61{amount:04x} 5a 03")), "{amount}");
            assert!(!is_all(&format!("5a 61{amount:04x} 03")), "{amount} - gas");
            assert!(!is_all(&format!("61{amount:04x}")), "only {amount}");
            assert!(!is_all(&format!("61{amount:04x} 5a 04")), "gas / {amount}");
            for other in [amount - 1, amount + 1] {
                assert!(!is_all(&format!("61{other:04x} 5a 03")), "{other}");
            }
        }
        for gas in ["5f 54 5a 03", "6032 45 03", "6032 5f 54 03", "5f 54"] {
            assert!(!is_all(gas), "{gas}");
        }
    }

    /// The contract at address 4 returns what it is given, so a call of it copies memory. It does nothing without the gas
    /// for that, and no other contract is known.
    #[test]
    fn a_call_of_the_identity_copies_memory() {
        // Puts slot 0 at 0, asks for `sizes` bytes of an answer at 64, and does `then`.
        let run = |gas: &str, address: &str, value: &str, sizes: [&str; 2], then: &str| {
            let [given, taken] = sizes;
            let code =
                format!("5f 54 5f 52 {taken} 6040 {given} 5f {value} {address} {gas} f1 {then}");
            let (end, mut sources) = follow(&code, &[], &mut 1000);
            let slot = sources.load(&[ZERO; 32]);
            (end, slot)
        };
        let answer = "50 6020 6040 f3";
        let copies = |gas: &str, address: &str, value: &str, sizes: [&str; 2]| {
            let (end, slot) = run(gas, address, value, sizes, answer);
            end == Some(End::Return(slot.iter().rev().copied().collect()))
        };
        let word = ["6020"; 2];
        // All gas, what one word costs, and what 0.4.6 gives for it.
        for gas in ["5a", "61646e 5a 03", "6012", "6103e8"] {
            assert!(copies(gas, "6004", "5f", word), "{gas}");
        }
        for (gas, address, value, sizes) in [
            ("6011", "6004", "5f", word),
            ("5f 54", "6004", "5f", word),
            ("5a", "6003", "5f", word),
            ("5a", "6005", "5f", word),
            ("5a", "33", "5f", word),
            ("5a", "6004", "6001", word),
            ("5a", "6004", "5f 54", word),
            ("5a", "6004", "5f", ["6020", "6010"]),
            ("5a", "6004", "5f", ["6010", "6020"]),
            ("5a", "6004", "5f", ["5f 54", "6020"]),
        ] {
            assert!(
                !copies(gas, address, value, sizes),
                "{gas} {address} {value} {sizes:?}"
            );
        }
        // The other half stays what it was.
        let (end, slot) = run("6012", "6004", "5f", ["6010"; 2], answer);
        let half: Vec<Byte> = slot[16..].iter().rev().copied().chain([ZERO; 16]).collect();
        assert_eq!(end, Some(End::Return(half)));
        // The flag is known with enough gas only, and nothing else that comes back is.
        let flag = "5f 52 6020 5f f3";
        let is_one = |gas: &str, size: &str| {
            let (end, _) = run(gas, "6004", "5f", [size; 2], flag);
            matches!(end, Some(End::Return(data)) if data[31] == Byte::Literal(1))
        };
        assert!(is_one("6012", "6020") && is_one("600f", "5f"));
        assert!(!is_one("6003", "5f") && !is_one("6011", "6020"));
        assert_eq!(
            run("5a", "6004", "5f", word, "50 3d 5f 52 6020 5f f3").0,
            None
        );
    }

    /// `x / d == 0` is the same as `x < d` if `d` is not zero. A shift to the right is such a quotient.
    #[test]
    fn a_quotient_is_zero_below_the_divisor() {
        let mut sources = Sources::default();
        let number = |n: u128| literal(Word::new(n));
        let [x, y] = [0, 1].map(|n| sources.word(Source::Argument(n, false), 32));
        let small = sources.word(Source::Argument(2, false), 1);
        let flag = sources.word(Source::Argument(3, true), 1);
        // A shift that leaves nothing, and one that may leave something.
        for (word, bits, is_known) in [(flag, 1, true), (small, 9, true), (small, 7, false)] {
            let quotient = sources.binary(0x1c, &number(bits), &word);
            let is_zero = sources.is_zero(&quotient);
            assert_eq!(is_zero == number(1), is_known, "{bits}");
        }
        // The caller may write a `bool` as any number, and this asks whether it is one.
        sources.given = Some(Vec::new());
        let given = sources.given(flag, 0..0);
        for (op, a, b) in [(0x1c, number(1), given), (0x04, given, number(2))] {
            let half = sources.binary(op, &a, &b);
            let is_flag = sources.binary(0x10, &given, &number(2));
            assert_eq!(sources.is_zero(&half), is_flag);
        }
        // Nothing divided by a word that may be zero, a remainder, or a product is decided by a comparison. Of other
        // numbers, the quotient itself is asked about.
        for (op, a, by) in [
            (0x04, given, y),
            (0x04, x, number(100)),
            (0x06, x, number(100)),
            (0x02, x, number(100)),
        ] {
            let word = sources.binary(op, &a, &by);
            let is_zero = sources.is_zero(&word);
            let term = sources.term(&word);
            assert_eq!(is_zero, sources.word(Source::IsZero(term), 1), "{op:#x}");
        }
    }

    /// The contract at address 1 says who has signed a hash. For a wrong signature it says nothing, so the word for the
    /// answer has to be zero before.
    #[test]
    fn who_has_signed_a_hash_is_a_word() {
        // Puts a hash and a signature from slots at 32, asks for a word at 0, and returns it.
        let is_signer = |before: &str, v: &str, call: &str| {
            let words = format!("6001 54 6020 52 {v} 6040 52 6003 54 6060 52 6004 54 6080 52");
            let code = format!("{before} {words} {call} 50 6020 5f f3");
            let (end, sources) = follow(&code, &[], &mut 1000);
            let Some(End::Return(data)) = end else {
                return false;
            };
            let word: Bytes = std::array::from_fn(|i| data[31 - i]);
            sources.run(&word).is_some_and(|run| {
                (run.at, run.from, run.len) == (0, 0, 20) && matches!(run.source, Source::Signer(_))
            })
        };
        let (v, call) = ("6002 54 60ff 16", "6020 5f 6080 6020 5f 6001 5a f1");
        assert!(is_signer("", v, call));
        assert!(is_signer("", "601b", call));
        assert!(is_signer("5f 5f 52", v, call));
        for other in [
            "6020 5f 6080 6020 6001 5a fa",
            "6020 5f 6080 6020 6001 610bb8 fa",
            "6020 5f 6080 6020 5f 6001 6102c6 5a 03 f1",
        ] {
            assert!(is_signer("", v, other), "{other}");
        }
        // The contract looks at all of `v`, and Solidity at a `uint8`.
        assert!(!is_signer("", "6002 54", call));
        assert!(!is_signer("", "6002 54 61ffff 16", call));
        // What was there stays if the signature is wrong.
        for before in ["6001 5f 52", "5f 54 5f 52", "6001 5f 53"] {
            assert!(!is_signer(before, v, call), "{before}");
        }
        for other in [
            "6020 5f 6080 6020 6001 610bb7 fa",
            "6020 5f 6080 6020 6001 5f 54 fa",
            "6020 5f 6080 6020 6002 5a fa",
            "6020 5f 6080 6020 33 5a fa",
            "6020 5f 6060 6020 6001 5a fa",
            "6040 5f 6080 6020 6001 5a fa",
            "601f 5f 6080 6020 6001 5a fa",
            "6020 5f 6080 6020 6001 6001 5a f1",
        ] {
            assert!(!is_signer("", v, other), "{other}");
        }
    }

    /// What a slot, a balance, and the size of a code are may be something else after a `CALL`.
    #[test]
    fn a_call_begins_a_new_state() {
        let call = "5f 5f 5f 5f 5f 33 5a f1 50";
        let is_same = |ask: &str, between: &str| {
            let (end, _) = follow(
                &format!("{ask} {between} {ask} 14 5f 52 6020 5f f3"),
                &[],
                &mut 1000,
            );
            let mut end = end.unwrap();
            while let End::Sent(_, next) | End::Wrote(_, next) = end {
                end = *next;
            }
            let End::Return(data) = end else {
                panic!("{end:?}");
            };
            data.last() == Some(&Byte::Literal(1))
        };
        for ask in ["6001 54", "33 31", "33 3f", "33 3b", "47"] {
            assert!(is_same(ask, ""), "{ask}");
            assert!(is_same(ask, "6007 6002 55"), "{ask}");
            assert!(!is_same(ask, call), "{ask}");
        }
        // These are the same during the whole transaction.
        for ask in ["6001 40", "42", "33"] {
            assert!(is_same(ask, call), "{ask}");
        }
    }

    /// `send` and `transfer` give 2300 gas if there is no value, which the EVM adds itself otherwise.
    #[test]
    fn a_stipend_depends_on_the_value() {
        let kind = |gas: &str, value: &str| {
            let code = format!("5f 5f 5f 5f {value} 33 {gas} f1 50 00");
            let (end, sources) = follow(&code, &[], &mut 1000);
            let Some(End::Sent(call, _)) = end else {
                assert_eq!(end, None);
                return None;
            };
            Some(sources.called(call).kind)
        };
        let of_slot = "5f 54 15 6108fc 02";
        assert_eq!(kind(of_slot, "5f 54"), Some(Kind::Send));
        assert_eq!(kind("6108fc", "5f"), Some(Kind::Send));
        assert_eq!(kind("5f", "6001"), Some(Kind::Send));
        assert_eq!(kind("5a", "5f 54"), Some(Kind::Call));
        for (gas, value) in [
            ("6108fc", "5f 54"),
            ("5f", "5f 54"),
            ("6108fc", "6001"),
            ("5f", "5f"),
            ("6108fd", "5f"),
            ("5f 54 15 6108fd 02", "5f 54"),
            (of_slot, "6001 5f 54 01"),
            ("6103e8 5a 03", "5f"),
        ] {
            assert_eq!(kind(gas, value), None, "{gas} {value}");
        }
    }

    /// Without data, a `REVERT` with it is one without any, wherever it is. Nothing else may differ.
    #[test]
    fn a_failure_without_data_looks_like_one_with_it() {
        let forwarded = || End::Forwarded(1);
        let empty = || End::Revert(Vec::new());
        let sent = |end: End| End::Sent(1, Box::new(end));
        let either = |yes: End, no: End| End::Either(Box::new(([ZERO; 32], [yes, no])));
        assert!(empty().is_without_data(&forwarded(), 1));
        assert!(!forwarded().is_without_data(&empty(), 1));
        assert!(!End::Revert(vec![ZERO]).is_without_data(&forwarded(), 1));
        assert!(!End::Invalid.is_without_data(&forwarded(), 1));
        let some = sent(either(End::Return(Vec::new()), empty()));
        assert!(some.is_without_data(&sent(either(End::Return(Vec::new()), forwarded())), 1));
        // It is the data of another call.
        assert!(!empty().is_without_data(&forwarded(), 2));
        assert!(!some.is_without_data(&sent(either(forwarded(), End::Return(Vec::new()))), 1));
        assert!(!some.is_without_data(
            &End::Sent(2, Box::new(either(End::Return(Vec::new()), forwarded()))),
            1
        ));
    }

    /// The end of a call only asks for what makes a difference, and first of all whether the other contract has failed.
    #[test]
    fn an_optional_answer_is_one_of_three_kinds() {
        let mut sources = Sources::default();
        let call = sources.call(Request {
            nth: 0,
            kind: Kind::Call,
            state: 0,
            target: [ZERO; 32],
            value: [ZERO; 32],
            data: Vec::new(),
            words: 0,
        });
        assert!(sources.has_optional());
        let size = sources.word(Source::AnswerSize(call), 32);
        let is_none = sources.is_zero(&size);
        let is_short = sources.binary(0x10, &size, &literal(Word::new(32)));
        let flag = sources.word(Source::Sent(call), 1);
        let either = |question: Bytes, yes: &End, no: &End| {
            End::Either(Box::new((question, [yes.clone(), no.clone()])))
        };
        let [a, b] = [1, 2].map(|n| End::Return(vec![Byte::Literal(n)]));
        let (fails, passed_on) = (End::Revert(Vec::new()), End::Forwarded(call));
        let mut by_size = |none: &End, short: &End, word: &End| {
            sources.by_size(call, [none, short, word].map(End::clone))
        };
        assert_eq!(by_size(&a, &a, &a), a);
        assert_eq!(by_size(&fails, &fails, &b), either(is_short, &fails, &b));
        assert_eq!(by_size(&a, &b, &b), either(is_none, &a, &b));
        let longer = either(is_short, &fails, &b);
        assert_eq!(by_size(&a, &fails, &b), either(is_none, &a, &longer));
        // Without data, a `REVERT` with all of it is one without any.
        assert_eq!(by_size(&fails, &passed_on, &passed_on), passed_on);
        assert_ne!(by_size(&passed_on, &fails, &fails), passed_on);
        assert_eq!(
            by_size(
                &either(flag, &a, &fails),
                &either(flag, &fails, &passed_on),
                &either(flag, &b, &passed_on),
            ),
            either(flag, &either(is_none, &a, &longer), &passed_on)
        );
    }

    /// Optimized code asks with a difference from zero whether something is zero.
    #[test]
    fn a_jump_on_a_negative_size_is_about_the_size() {
        let sources = Sources::default();
        let of = |op: u8, word: Word| {
            let mut inputs = NO_INPUTS;
            inputs[usize::from(op == 0x57)] = literal(word);
            sources.decisions(op, &inputs)[0]
        };
        let minus = |n: u128| Word::apply(0x03, Word::ZERO, Word::new(n)).unwrap();
        for op in [0x15, 0x57] {
            let is_zero = |n: u128| Some(Decision::Between(op, Word::new(n), Word::ZERO));
            for n in [0, 1, 32, 4096] {
                assert_eq!(of(op, minus(n)), is_zero(n), "{op:#x} {n}");
                assert_eq!(of(op, Word::new(n)), is_zero(n), "{op:#x} {n}");
            }
        }
    }

    /// The same words about the chain are the same source, and others are not.
    #[test]
    fn what_is_asked_about_a_word_depends_on_the_word() {
        let same = |first: &str, second: &str| {
            let (word, _) = word(&format!("{first} {second} 14")).unwrap();
            known(&word) == Some(Word::ONE)
        };
        assert!(same("5f 54 31", "5f 54 31"));
        assert!(same("30 31", "47")); // the balance of this contract
        assert!(same("5f 54 40", "5f 54 40") && same("5f 54 3f", "5f 54 3f"));
        assert!(!same("5f 54 31", "6001 54 31"));
        assert!(!same("5f 54 31", "5f 54 3f") && !same("33 31", "47"));
        // Only the address counts, but the whole number of a block.
        let dirty = "5f 54 6001 60a0 1b 01";
        assert!(!same("5f 54 40", &format!("{dirty} 40")));
        assert!(same("33 31", "33 6001 60a0 1b 17 31"));
        assert!(!same("32", "33") && !same("3a", "45") && !same("41", "30"));
        assert!(!same("48", "48") && !same("44", "44"));
    }

    /// Only the size of the calldata is known to be behind it, for calls of any size.
    #[test]
    fn what_is_behind_the_calldata_is_zero() {
        // Copies a word from `from` over a memory word that is not zero, and returns it.
        let copied = |from: &str, size: usize| {
            let code = format!("5f 19 5f 52 6020 {from} 5f 37 6020 5f f3");
            let calldata = vec![Byte::Literal(7); size];
            match follow(&code, &calldata, &mut 1000).0 {
                Some(End::Return(data)) => Some(data),
                _ => None,
            }
        };
        for size in [0, 4, 36] {
            assert_eq!(copied("36", size), Some(vec![ZERO; 32]), "{size}");
        }
        // Another place is only read if the call has it.
        assert_eq!(copied("6004", 36), Some(vec![Byte::Literal(7); 32]));
        for size in [5, 35] {
            assert_eq!(copied("6004", size), None, "{size}");
        }
        assert_eq!(copied("6001 36 03", 36), None);
        assert_eq!(copied("6001 36 01", 36), None);
    }

    /// Memory that a single instruction uses is paid for.
    #[test]
    fn long_copies_use_up_the_budget() {
        // JUMPDEST, CODECOPY of 16 KB to 0, and back.
        let mut budget = 20_000;
        follow("5b 614000 5f 5f 39 5f 56", &[], &mut budget);
        assert!(budget < 0x4000 / 32, "{budget}");
        let mut steps = 100;
        assert!(
            follow("5b 614000 5f 5f 39 5f 56", &[], &mut steps)
                .0
                .is_none()
        );
        assert!(steps > 90, "{steps}");
    }

    #[test]
    fn hashes_that_never_end_become_some_word() {
        // The hash of slot 0 and the last hash, again and again.
        let mut budget = 5_000;
        let (end, sources) = follow("33 5b 5f 52 6040 5f 20 6001 56", &[], &mut budget);
        assert!(end.is_none());
        assert!(sources.list.iter().all(|(_, depth)| *depth <= MAX_DEPTH));
    }

    /// Follows `source` with up to `forks` jumps on something unknown. `name:` is a `JUMPDEST`, and `@name`
    /// a `PUSH1` of its address.
    fn ways(source: &str, forks: usize, budget: &mut usize) -> Option<End> {
        let mut labels = HashMap::default();
        let mut pc = 0;
        for word in source.split_whitespace() {
            if let Some(name) = word.strip_suffix(':') {
                labels.insert(name, pc);
            }
            pc += match word.as_bytes() {
                [.., b':'] => 1,
                [b'@', ..] => 2,
                hex => hex.len() / 2,
            };
        }
        let words = source.split_whitespace().map(|word| {
            if word.ends_with(':') {
                "5b".to_string()
            } else if let Some(name) = word.strip_prefix('@') {
                format!("60{:02x}", labels[name])
            } else {
                word.to_string()
            }
        });
        let code = hex::decode(words.collect::<String>()).unwrap();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = Program {
            code: &code,
            insns: &insns,
            jumpdests: &cfg.valid_jumpdests,
        };
        let call = Call {
            calldata: &[],
            may_have_value: false,
            storage: &[],
            behind: &[],
            tries_short: false,
            optional: None,
            log: None,
        };
        program.follow(&call, &mut Sources::default(), budget, forks)
    }

    fn count(end: &End) -> usize {
        match end {
            End::Either(either) => either.1.iter().map(count).sum(),
            End::Wrote(_, end) => count(end),
            _ => 1,
        }
    }

    /// The same question in other words is not asked again.
    #[test]
    fn an_answer_holds_until_the_end() {
        // Reverts if the first answer is zero, and fails if the second one then is.
        let again = |first: &str, second: &str| {
            let code =
                format!("5f 54 {first} @on 57 5f 5f fd on: 5f 54 {second} @end 57 fe end: 00");
            ways(&code, 2, &mut 1000).as_ref().map(count)
        };
        assert_eq!(again("", ""), Some(2));
        assert_eq!(again("", "15 15"), Some(2));
        assert_eq!(again("15", "15"), Some(2));
        assert_eq!(again("15 15", "5f 10"), Some(2)); // 0 < x
        assert_eq!(again("15", "6001 90 10"), Some(2)); // x < 1
        // Another question, or the other answer.
        assert_eq!(again("", "6007 14"), Some(3));
        let fails = |first: &str, second: &str| {
            let code = format!(
                "5f 54 {first} @on 57 5f 5f fd on: 5f 54 {second} @end 57 5f 5f 5d end: 00"
            );
            ways(&code, 2, &mut 1000).is_none()
        };
        assert!(!fails("", "") && !fails("15", "15"));
        assert!(fails("", "15") && fails("15", ""));
    }

    /// Each side knows the answer, also where it was computed before.
    #[test]
    fn what_was_asked_is_known_afterwards() {
        // Returns `x == 0`, which the jump depends on, or `x != 0`.
        let returned = |more: &str| {
            let end = ways(
                &format!("5f 54 15 80 {more} 90 @on 57 on: 5f 52 6020 5f f3"),
                1,
                &mut 1000,
            );
            let Some(End::Either(either)) = end else {
                panic!("{end:?}");
            };
            either.1.map(|end| match end {
                End::Return(data) => data[31],
                _ => panic!("{end:?}"),
            })
        };
        assert_eq!(returned(""), [1, 0].map(Byte::Literal));
        assert_eq!(returned("15"), [0, 1].map(Byte::Literal));
    }

    /// Both ways behind each condition go on, so the number of ways doubles. All of them together have a limit, too.
    #[test]
    fn ways_that_go_on_side_by_side_are_limited_together() {
        let code = |asked: usize| {
            let asks = (0..asked)
                .map(|n| format!("60{n:02x} 54 @on{n} 57 6001 60{:02x} 55 on{n}:", n + 32));
            format!("{} 00", asks.collect::<Vec<_>>().join(" "))
        };
        let most = MAX_FORKS.ilog2() as usize;
        assert!(most < MAX_NESTED);
        for asked in [1, 4, most] {
            let end = ways(&code(asked), MAX_FORKS, &mut 100_000);
            assert_eq!(end.as_ref().map(count), Some(1 << asked));
        }
        assert_eq!(ways(&code(most + 1), MAX_FORKS, &mut 100_000), None);
    }

    #[test]
    fn a_call_has_a_limited_number_of_ways() {
        // Asks whether slot `n` is zero, for each `n`, and stops at the first that is not.
        let code = |asked: usize| {
            let asks: Vec<String> = (0..asked)
                .map(|n| format!("60{n:02x} 54 @end 57"))
                .collect();
            format!("{} 00 end: 00", asks.join(" "))
        };
        for asked in [1, 5, MAX_NESTED] {
            let end = ways(&code(asked), MAX_FORKS, &mut 100_000);
            assert_eq!(end.as_ref().map(count), Some(asked + 1));
        }
        let mut budget = 100_000;
        assert_eq!(ways(&code(MAX_NESTED + 1), MAX_FORKS, &mut budget), None);
        // So does what asks something new each time and leaves another word on the stack, which is no loop.
        let growing = "5f loop: 6001 01 80 80 54 @loop 57 00";
        assert_eq!(ways(growing, MAX_FORKS, &mut budget), None);
        assert!(budget > 90_000, "{budget}");
        // Without that word, it is one.
        let counting = "5f loop: 6001 01 80 54 @loop 57 00";
        let end = ways(counting, MAX_FORKS, &mut budget);
        assert!(matches!(end, Some(End::Loop(_))), "{end:?}");
        assert!(budget > 80_000, "{budget}");
    }

    /// The loop that a call begins with.
    fn repeated(source: &str) -> Option<Repeated> {
        match ways(source, 3, &mut 4000)? {
            End::Loop(repeated) => Some(*repeated),
            other => panic!("{source}: {other:?}"),
        }
    }

    #[test]
    fn a_loop_has_a_word_for_what_each_round_changes() {
        // `for (i = 0; i < slot 0; i++) {}`
        let counts = "5f on: 5f 54 81 10 15 @end 57 6001 01 @on 56 end: 00";
        let found = repeated(counts).unwrap();
        let [counter] = &found.first[..] else {
            panic!("{found:?}");
        };
        assert_eq!((counter.place, counter.width), (Place::Stack(0), 32));
        assert_eq!(
            (counter.word, counter.is_settled),
            (literal(Word::ZERO), true)
        );
        assert_eq!(found.states, [0, 0]);
        let End::Either(either) = &found.end else {
            panic!("{found:?}");
        };
        let [End::Again(0, next), End::Return(data)] = &either.1 else {
            panic!("{either:?}");
        };
        assert!(data.is_empty());
        assert!(
            matches!(&next[..], [next] if next.place == counter.place && known(&next.word).is_none())
        );
    }

    #[test]
    fn what_no_round_needs_is_no_variable() {
        // The loop above, which also puts its counter where nothing reads it, on the stack and in memory.
        let counts = "5f 5f on: 5f 54 82 10 15 @end 57 81 5f 52 50 80 90 6001 01 90 @on 56 end: 00";
        let found = repeated(counts).unwrap();
        assert_eq!(found.first.len(), 1, "{found:?}");
        // And one that returns what it has put there.
        let returns =
            "5f 5f on: 5f 54 82 10 15 @end 57 81 5f 52 50 80 90 6001 01 90 @on 56 end: 6020 5f f3";
        let places: Vec<Place> = repeated(returns)
            .unwrap()
            .first
            .iter()
            .map(|word| word.place)
            .collect();
        assert_eq!(places, [Place::Stack(0), Place::Memory(0)]);
    }

    #[test]
    fn a_loop_that_writes_begins_a_new_state() {
        // `while (slot 0 != 0) slot 0 = slot 1;`
        let writes = "on: 5f 54 15 @end 57 6001 54 5f 55 @on 56 end: 00";
        let found = repeated(writes).unwrap();
        assert!(found.first.is_empty());
        assert!(found.states[0] == 0 && found.states[1] != 0, "{found:?}");
        assert!(found.end.has_round(found.number) && found.end.may_return());
    }

    /// Two calls of one function are no loop, although the same jump is reached twice.
    #[test]
    fn functions_that_are_called_twice_are_no_loops() {
        // f(slot 0); f(slot 1); with `if (x < 7) {}` in f
        let twice = "@one 5f 54 @f 56 one: @two 6001 54 @f 56 two: 00 f: 6007 90 10 @g 57 g: 56";
        let end = ways(twice, 3, &mut 1000).unwrap();
        assert_eq!(count(&end), 4, "{end:?}");
        assert!(matches!(end, End::Either(_)));
    }

    /// One loop is reached again and again, each time by a function that returns to another place. So each is a loop of
    /// its own, inside of the one before.
    #[test]
    fn a_call_goes_through_a_limited_number_of_loops() {
        // f() { while (slot 0 == 0) {} }, which returns to where the next call is
        let calls = |number: usize| {
            let calls: String = (0..number).map(|n| format!("@r{n} @f 56 r{n}: ")).collect();
            format!("{calls} 00 f: 5f 54 @g 57 @f 56 g: 56")
        };
        for (number, has_end) in [
            (1, true),
            (2, true),
            (MAX_ROUNDS, true),
            (MAX_ROUNDS + 1, false),
        ] {
            // After the first loop the answer is known, unless it is asked about another slot.
            let code = calls(number).replace("5f 54 @g", "5a 54 @g");
            let end = ways(&code, MAX_FORKS, &mut 100_000);
            assert_eq!(end.is_some(), has_end, "{number}");
        }
    }

    #[test]
    fn a_loop_that_cannot_be_followed_has_no_end() {
        for (code, why) in [
            (
                "5f on: 80 54 @end 57 6001 01 80 80 52 @on 56 end: 00",
                "memory without a known address",
            ),
            (
                "6080 6040 52 on: 5f 54 @end 57 6040 51 6020 01 6040 52 @on 56 end: 00",
                "the free memory moves",
            ),
            (
                "5f on: 80 54 @end 57 6001 01 @on 56 end: ff",
                "an end that is not followed",
            ),
            (
                "5f on: 80 54 @end 57 6001 01 80 @on 56 end: 00",
                "the stack grows",
            ),
        ] {
            assert!(ways(code, 3, &mut 4000).is_none(), "{why}");
        }
    }

    /// Both ways need the memory, so its copy is paid for.
    #[test]
    fn copies_of_the_memory_are_paid_for() {
        let mut budget = 2_000;
        // 16 KB of memory, and then a question.
        assert!(ways("5f 613fe0 52 5f 54 @on 57 00 on: 00", 1, &mut budget).is_some());
        assert!(budget < 2_000 - 0x4000 / 32, "{budget}");
    }

    #[test]
    fn a_remainder_by_a_power_of_two_is_known_for_any_number() {
        let max = Word::apply(0x03, Word::ZERO, Word::ONE).unwrap();
        let shifted = |bits| Word::apply(0x1b, Word::new(bits), Word::ONE).unwrap();
        for (divisor, expected) in [
            (Word::ONE, Some(Word::ZERO)),
            (Word::new(32), Some(Word::new(31))),
            (Word::new(33), None),
            (Word::new(48), None),
            (shifted(128), Some(Word::new(u128::MAX))),
            (shifted(255), Word::apply(0x1c, Word::ONE, max)),
        ] {
            assert_eq!(wide(0x06, max, divisor), expected, "{divisor:?}");
        }
    }

    /// Computed with Python.
    #[test]
    fn products_and_powers_of_any_size_are_right() {
        let cases = [
            (
                0x02,
                "00000000000000e8eb174f64cd268110f5913f13055665f0fbb3e84e0ef15212",
                "2d2c309ba0825acb80a50dd9001a6566141ec2c0e0045dce48d39be1ca37417a",
                "a85d78c2fd0d14453f222c8dd4c48c67345aa48fd50a01d415e82f6b3ab5ae94",
            ),
            (
                0x02,
                "000000000000000000000000000000016eb1135ca700bc19bafe686044f85bd6",
                "7d71435fd3cca1416868d91d937f5a1913e75c178af34e8144a15d898f61f037",
                "03e08247fb02433db0fc81cfffc58d9e9125553fe0e62788bd5f6e44fd8a5afa",
            ),
            (
                0x02,
                "2aebb812645ec1173e49986be3a6cfce654875dfce5ca601c19dc4315875d214",
                "4b584e858631af84341b6ba3c3c082eab39c15f37f54cdf7839e9e041f9ae58a",
                "9887d9fc02aea75b7cda4a0c6cf3379dd2da58ae7bafc0b07cc9025be07722c8",
            ),
            (
                0x02,
                "00000000000000000000000000000002531482a197e25086b499b0377de1673e",
                "e69421b762ae0371ff3f86ae9808b92c00cf3d1f2b22697f8c9b62b8e2e0a81b",
                "cb25ee8a11a9460918d358fe2051b3ee323f64279fc7a089439b136544c6938a",
            ),
            (
                0x02,
                "cdabb5d75f33da49e59f5d5b6aea5ff137b530d2e14f0d18c1f016b1237ca403",
                "c0a7746cffd3e0bbba2c62ffedeae059eeefc41f7e9d92c8de287052354a14fe",
                "0700085f2457e97f7534d43e444bc9dca55ef685d2ccf02089af4378fa58f6fa",
            ),
            (
                0x0a,
                "00000000000000a6765be5db81d9ec77a0713ba23c708df9095a18f59c7b00ae",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000001",
            ),
            (
                0x0a,
                "000000000000004d3c1dd00dd89b157c15a2e56aba33ce48fca61ddc73e2bd19",
                "0000000000000000000000000000000000000000000000000000000000000001",
                "000000000000004d3c1dd00dd89b157c15a2e56aba33ce48fca61ddc73e2bd19",
            ),
            (
                0x0a,
                "00000000000000000000000000000002104dfcb12d700edd2ae3b58b915afffe",
                "0000000000000000000000000000000000000000000000000000000000000003",
                "726c6d6f48e2d4bee8ad23ca23b5c3f7e2ff972482a0bb73a5323c74d043fff8",
            ),
            (
                0x0a,
                "00000000000000000000000000000002f0748b006f0b9a045fb38df8fef78545",
                "000000000000000000000000000000000000000000000000000000000000004d",
                "f2ee3f161eb904b56d6cd954cf250bcf78ab709826ea0d2e9738d5a5729b86d5",
            ),
            (
                0x0a,
                "00000000000000000000000000000000000000000000000061666b4c9ff383fa",
                "00000000000000000000000000000000000000000000000000000000000000ff",
                "8000000000000000000000000000000000000000000000000000000000000000",
            ),
        ];
        let word = |hex: &str| Word::from_be_bytes(hex::decode(hex).unwrap().try_into().unwrap());
        let mut sources = Sources::default();
        for (op, a, b, expected) in cases {
            let found = sources.binary(op, &literal(word(a)), &literal(word(b)));
            assert_eq!(known(&found), Some(word(expected)), "{a} {op:#x} {b}");
        }
    }
}
