//! Types of storage variables, read from how the code accesses them.
//!
//! A slot number says nothing about what is in the slot, but each access does. solc reads and writes
//! a variable that is narrower than a word with a mask, which tells its place and size exactly, and
//! hashes the key of a mapping after cleaning it to its type.
//!
//! The code is run once from PC 0 with unknown calldata, following both sides of every branch that
//! is not decided. Each word is described byte by byte: a byte is either a known literal or byte `n`
//! of some source, such as a storage slot. Shifts and masks by whole bytes, whatever instructions
//! spell them, only move and clear bytes, so what remains of a slot when it is used is one variable,
//! and what does not come from the slot itself when it is written is another.
//!
//! An array of fixed size has its length in the code only: solc compares each index with it and fails
//! if the index is not lower. An index that passed such a check, added to a slot, addresses an element.
//!
//! Some types have the same accesses. Those get the most common name of their group: `uint256` for
//! `int256` and `bytes32`, `address` for `uint160` and contracts, `string` for `bytes`, and `uint8`
//! for enums. Nothing is claimed for a slot whose accesses do not show the type or contradict each
//! other.

use super::immutables::Filled;
use super::returns::{Compiler, MAX_STACK, may_return_data};
use crate::ContractAnalysis;
use crate::cfg::ControlFlowGraph;
use crate::disasm::{Instruction, disassemble};
use crate::selector::word::Word;
use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tiny_keccak::{Hasher, Keccak};

/// Instructions evaluated per contract. Entering a block costs extra for its state.
const MAX_WORK: usize = 200_000;
/// Records looked at and variables found per contract while types are put together from what the walk has
/// recorded. One type can be that of many slots, and is built and printed for each of them. 99.9 % of 3,532
/// deployed contracts need at most 1,407, and the largest 5,842.
const MAX_TYPE_WORK: usize = 1 << 15;
/// Words that one call returned which are told apart.
const MAX_RETURNED_WORDS: usize = 8;
/// Memory words tracked per path.
const MAX_CELLS: usize = 128;
/// Operations nested in one another that are kept apart. Deeper ones are just some word.
const MAX_OPERATION_DEPTH: u8 = 10;
/// Words looked at to find out whether a stored value has a part of the old one in it.
const MAX_PARTS: usize = 64;
/// Return addresses, counted from the top of the stack, that keep the states of a block apart.
const MAX_CONTEXT: usize = 5;
/// Different states of a block in one context that are kept apart before the others are merged.
const MAX_VARIANTS: usize = 2;
/// Literals that one word is known to be one of: numbers, and return addresses.
const MAX_CHOICES: usize = 8;
const MAX_TARGETS: usize = 64;
/// Different sets of such literals. None of 1,670 deployed contracts needs more than 240, but merging the
/// states of a loop that shifts its stack can make 60 new ones for each word on it.
const MAX_CHOICE_SETS: usize = 4096;
/// Variables that one word can be a part of, and different sets of them.
const MAX_SHARED: usize = 64;
const MAX_SHARED_SETS: usize = 4096;
/// Different kinds of keys per mapping, most of them literals. With more, nothing is claimed.
const MAX_KEYS: usize = 64;
/// Depth of nested mappings, arrays, and structs, words of one struct, and variables in it.
const MAX_TYPE_DEPTH: usize = 6;
const MAX_STRUCT_WORDS: u64 = 64;
/// Words looked at to find out what the condition of a branch says about arguments.
const MAX_CONDITIONS: usize = 32;
/// Arguments per path whose high bytes are known to be zero.
const MAX_NARROWED: usize = 32;
/// Indices per path that are known to be lower than the length of an array.
const MAX_CHECKED: usize = 4;

/// The type of a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StorageType {
    /// A value type of at most 32 bytes, with its size.
    Value(String, u8),
    /// `string` or `bytes`.
    Text,
    Mapping(String, Box<StorageType>),
    Array(Box<StorageType>),
    /// An array of fixed size, with its length.
    Fixed(Box<StorageType>, u64),
    Struct(Vec<Field>),
}

/// A variable inside of a struct or, with word 0, of a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Field {
    pub(super) word: u64,
    /// The place of the lowest byte in the word.
    pub(super) byte: u8,
    pub(super) ty: StorageType,
}

impl StorageType {
    fn word() -> Self {
        Self::Value("uint256".to_string(), 32)
    }

    /// What is `word` slots behind the start of this, if that is known.
    fn at(&self, word: u64) -> Option<&Self> {
        match self {
            Self::Fixed(element, _) => element.at(word % element.slots()),
            Self::Struct(fields) => {
                let field = fields.iter().rfind(|field| field.word <= word)?;
                let word = word - field.word;
                (word < field.ty.slots()).then(|| field.ty.at(word))?
            }
            _ => Some(self),
        }
    }

    /// The slots that a variable of this type takes if it starts one.
    pub(super) fn slots(&self) -> u64 {
        match self {
            Self::Value(..) | Self::Text | Self::Mapping(..) | Self::Array(_) => 1,
            Self::Fixed(element, len) => match **element {
                Self::Value(_, size) => len.div_ceil(32 / u64::from(size)),
                _ => len.saturating_mul(element.slots()),
            },
            Self::Struct(fields) => {
                (fields.last()).map_or(1, |last| last.word.saturating_add(last.ty.slots()))
            }
        }
    }
}

/// What the code shows about the variables in the slots below `2**64`. The analysis knows which of
/// them are mappings, so a slot can be in both lists.
#[derive(Debug, Default)]
pub(super) struct StorageTypes {
    /// The variables in each slot if it is not a mapping, by place.
    pub(super) values: BTreeMap<u64, Vec<Field>>,
    pub(super) mappings: BTreeMap<u64, StorageType>,
}

/// Where a word is stored: a number of words behind a base, see [`Base`].
type Location = (usize, u64);
/// The lowest byte and the number of the bytes of a slot that are at the low end of a word.
type Part = (Location, u8, u8);

/// Start of an area of storage. Every element of a mapping or array has the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Base {
    Slot(u64),
    /// `keccak256(key . slot)` for the slot at this location.
    Mapping(Location),
    /// `keccak256(slot)`, where solc keeps the elements of a dynamic array.
    Data(Location),
    /// The elements of an array of fixed size at this location.
    Fixed(Location, Elements),
    /// One of several slots, all of which this code accesses. The number of a [`Source::OneOf`].
    OneOf(u32),
}

/// How the elements of an array of fixed size are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Elements {
    len: u64,
    /// Words from one element to the next, or 1 if several share a word.
    stride: u64,
    per_word: u64,
}

/// Index into [`Terms::words`]: equal words have equal numbers.
type Term = u32;

/// Where the bytes of a word come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    /// Nothing is known, not even whether the word was cleaned.
    Unknown,
    /// A word that may use all bits, and was not cleaned.
    Full,
    /// An address that the EVM provides.
    Address,
    /// Zero or one.
    Bool,
    /// Whether this word of the calldata, or of what a call returned, is above the largest value of this many
    /// bytes, or of a `bool` if it is none.
    Above(Term, u8),
    /// Whether the first word is the second one, which is what a cleanup leaves of it.
    Clean(Term, Term),
    /// Whether it is not.
    Unclean(Term, Term),
    /// A number that was sign-extended from this many bytes.
    Signed(u8),
    Load(Location),
    /// The word of the calldata at this offset.
    Input(Term),
    /// The word at this offset of what the call at this PC returned. Like [`Source::Unknown`] until the code
    /// checks it.
    Returned(u32, u32),
    /// The start of a hashed area.
    Hash(usize),
    /// One of several literals, see [`Terms::choices`].
    OneOf(u32),
    /// A part of one of these variables on some of the paths that lead here, and anything on the others, see
    /// [`Terms::shared`].
    Shared(u32),
    Operation(u8, Term, Term),
}

impl Source {
    fn is_flag(self) -> bool {
        matches!(
            self,
            Self::Bool | Self::Above(..) | Self::Clean(..) | Self::Unclean(..)
        )
    }

    /// A word that others choose, which the code has to check before it is a value of a type.
    fn is_external(self) -> bool {
        matches!(self, Self::Input(_) | Self::Returned(..))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Byte {
    Literal(u8),
    /// A byte of a source, counted from the lowest one.
    Of(u32, u8),
}

const ZERO: Byte = Byte::Literal(0);

/// Bytes of a word from the lowest to the highest.
type Bytes = [Byte; 32];

/// Bytes next to each other that are also next to each other in one source.
#[derive(Debug, Clone, Copy)]
struct Run {
    at: u8,
    len: u8,
    source: u32,
    from: u8,
}

fn runs(bytes: &Bytes) -> Vec<Run> {
    let mut found: Vec<Run> = Vec::new();
    for (at, byte) in (0u8..).zip(bytes) {
        let &Byte::Of(source, from) = byte else {
            continue;
        };
        match found.last_mut() {
            Some(run)
                if run.at + run.len == at && run.source == source && run.from + run.len == from =>
            {
                run.len += 1;
            }
            _ => found.push(Run {
                at,
                len: 1,
                source,
                from,
            }),
        }
    }
    found
}

/// How a value is used, as far as that tells a `bool` from a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Use {
    Truth,
    Number,
    /// Moved to a fixed place in memory, from where it may be read again to be cleaned. What is hashed, logged,
    /// returned, or passed on from there was not, see [`Machine::use_memory`].
    Spill,
    /// The amount of a shift, or a factor. See [`Evidence::counted`].
    Count,
}

/// What the accesses to one variable show besides its place.
#[derive(Debug, Clone, Copy, Default)]
struct Traits {
    truth: bool,
    number: bool,
    signed: bool,
    /// Moved to or from the high end of a word, where `bytesN` are kept.
    left: bool,
}

impl Traits {
    fn merge(&mut self, other: Self) {
        self.truth |= other.truth;
        self.number |= other.number;
        self.signed |= other.signed;
        self.left |= other.left;
    }

    fn value(self, size: u8) -> StorageType {
        let bits = 8 * u32::from(size);
        let name = match size {
            32 => "uint256".to_string(),
            // Not `bytes20`: addresses are moved to the high end as well, to be packed or hashed.
            20 if !self.signed => "address".to_string(),
            _ if self.signed => format!("int{bits}"),
            _ if self.left => format!("bytes{size}"),
            1 if self.truth && !self.number => "bool".to_string(),
            _ => format!("uint{bits}"),
        };
        StorageType::Value(name, size)
    }
}

/// Places in a word, as the lowest byte and the number of bytes.
type Places = BTreeMap<(u8, u8), Traits>;

#[derive(Debug, Default)]
struct Evidence {
    read: Places,
    /// Read by code that several functions share, after it was no longer clear which variable the word is. Some of
    /// that may be meant for another one, so it only counts where nothing else is known.
    shared: Places,
    /// Written while the rest of the slot was kept, or together with other variables.
    written: Places,
    /// Written, but it may be several variables or only a part of one.
    vague: Places,
    /// Elements of an array of which several share a slot, at byte 0.
    packed: Places,
    read_whole: bool,
    written_whole: bool,
    /// Narrower values that were written without keeping the rest. For solc, each is a number that was
    /// widened, or the first of several variables that are written together. Solar also writes a variable
    /// like this if it is alone in its slot.
    widened: Places,
    /// The lowest bit was tested, which tells long texts from short ones.
    low_bit: bool,
    /// The length of a short text was taken from the lowest byte.
    short_length: bool,
    /// The bits that are set in any of the literal bytes that were written, from the lowest byte to the highest.
    literal_bits: [u8; 32],
    /// Literal bytes other than zero that were written next to something else. Each belongs to a variable, while
    /// a word that is one literal can also be all members of a struct of which nothing else is known.
    is_placed: [bool; 32],
    /// A word that was written is neither a short text nor the length of a long one.
    no_text: bool,
    /// Bytes of one value that were written to this very word, not to one of several, while those behind them
    /// were cleared: a variable, or the lower bytes of one.
    parts: Places,
    /// Used as the amount of a shift or as a factor. A variable is a number then, but this does not show that
    /// there is one: bytes of packed elements are moved like this, too.
    counted: Places,
}

impl Evidence {
    fn merge(&mut self, other: &Self) {
        for (places, others) in [
            (&mut self.read, &other.read),
            (&mut self.shared, &other.shared),
            (&mut self.written, &other.written),
            (&mut self.vague, &other.vague),
            (&mut self.packed, &other.packed),
            (&mut self.widened, &other.widened),
            (&mut self.parts, &other.parts),
            (&mut self.counted, &other.counted),
        ] {
            for (place, traits) in others {
                places.entry(*place).or_default().merge(*traits);
            }
        }
        self.read_whole |= other.read_whole;
        self.written_whole |= other.written_whole;
        self.low_bit |= other.low_bit;
        self.short_length |= other.short_length;
        for (known, bits) in self.literal_bits.iter_mut().zip(other.literal_bits) {
            *known |= bits;
        }
        for (known, is_placed) in self.is_placed.iter_mut().zip(other.is_placed) {
            *known |= is_placed;
        }
        self.no_text |= other.no_text;
    }

    fn add_literals(&mut self, bytes: &Bytes) {
        for (known, byte) in self.literal_bits.iter_mut().zip(bytes) {
            if let Byte::Literal(bits) = byte {
                *known |= bits;
            }
        }
    }

    /// Whether other variables fill this place, so that it is only copied together.
    fn is_tiled(&self, (start, size): (u8, u8)) -> bool {
        let mut at = start;
        while at < start + size {
            let next = (self.read.keys().chain(self.written.keys()))
                .filter(|&&(from, len)| from == at && len < size && at + len <= start + size)
                .map(|&(_, len)| len)
                .max();
            let Some(len) = next else {
                return false;
            };
            at += len;
        }
        true
    }

    /// Whether the length of a text was taken from this word. Texts are written as whole words.
    fn is_text(&self) -> bool {
        self.low_bit && self.short_length && self.written.is_empty() && !self.no_text
    }

    /// The variables in this word, by place.
    fn variables(&self, is_solar: bool) -> Vec<Field> {
        let value = |((byte, size), traits): (&(u8, u8), &Traits)| Field {
            word: 0,
            byte: *byte,
            ty: traits.value(*size),
        };
        let whole = vec![Field {
            word: 0,
            byte: 0,
            ty: StorageType::word(),
        }];
        if self.is_text() {
            return vec![Field {
                word: 0,
                byte: 0,
                ty: StorageType::Text,
            }];
        }
        // Reading a word without a mask means less than keeping parts of it: assembly does that.
        let widest = self.widened.keys().next_back();
        let is_narrow = is_solar && widest.is_some_and(|place| self.read.contains_key(place));
        let is_widened =
            !self.widened.is_empty() && !is_narrow && self.read.keys().all(|(at, _)| *at == 0);
        if self.written_whole || ((self.read_whole || is_widened) && self.written.is_empty()) {
            return whole;
        }
        if let ([element], true) = (
            self.packed.iter().collect::<Vec<_>>().as_slice(),
            self.read.is_empty() && self.written.is_empty(),
        ) {
            return vec![value(*element)];
        }
        let (none, mut chosen) = (Places::new(), Places::new());
        let overlaps = |chosen: &Places, (at, size): (u8, u8)| {
            (chosen.keys()).any(|&(other, len)| at < other + len && other < at + size)
        };
        for (is_vague, places) in [
            (false, &self.written),
            (false, &self.read),
            (true, &self.vague),
            (true, if is_narrow { &self.widened } else { &none }),
        ] {
            let mut places: Vec<_> = places.iter().collect();
            places.sort_by_key(|((at, size), _)| (std::cmp::Reverse(*size), *at));
            for (&place, traits) in places {
                if !self.written.contains_key(&place) && self.is_tiled(place) {
                    continue;
                }
                if !overlaps(&chosen, place) {
                    chosen.insert(place, *traits);
                } else if let Some(known) = chosen.get_mut(&place) {
                    known.merge(*traits);
                } else if !is_vague
                    && !(chosen.keys()).any(|&(at, len)| {
                        at <= place.0 && place.0 + place.1 <= at + len
                            || place.0 <= at && at + len <= place.0 + place.1
                    })
                {
                    return whole;
                }
            }
        }
        if chosen.is_empty() {
            for (&place, traits) in &self.shared {
                if overlaps(&chosen, place) {
                    return whole;
                }
                chosen.insert(place, *traits);
            }
        }
        // None of these reaches into two variables.
        for (&(at, size), traits) in &self.parts {
            let around =
                (chosen.keys()).any(|&(other, len)| other <= at && at + size <= other + len);
            if !around && overlaps(&chosen, (at, size)) {
                return whole;
            }
            if !around && !chosen.is_empty() {
                chosen.insert((at, size), *traits);
            }
        }
        if chosen.is_empty() {
            return whole;
        }
        let mut at = 0;
        while at < 32 {
            let is_left = |&at: &u8| self.is_placed[usize::from(at)] && !overlaps(&chosen, (at, 1));
            let size = (at..32).take_while(is_left).count() as u8;
            if size > 0 {
                let traits = Traits {
                    truth: self.literal_bits[usize::from(at)] == 1,
                    ..Traits::default()
                };
                chosen.insert((at, size), traits);
            }
            at += size.max(1);
        }
        for (&(at, size), traits) in &mut chosen {
            traits.number |= size == 1 && self.literal_bits[usize::from(at)] > 1;
            for places in [&self.widened, &self.parts, &self.counted] {
                if let Some(alone) = places.get(&(at, size)) {
                    traits.truth |= alone.truth;
                    traits.number |= alone.number;
                }
            }
        }
        chosen.iter().map(value).collect()
    }
}

/// Evidence for the type of a mapping's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Text,
    /// Not cleaned.
    Full,
    /// A word of the calldata as it is. That is a whole word too, unless [`Terms::has_raw_getters`].
    Argument,
    Value(u8, bool, bool),
    Bool,
    Literal(Word),
}

/// A source and what was found out about it when it was first seen.
#[derive(Debug, Clone, Copy)]
struct Origin {
    source: Source,
    /// Operations nested in one another.
    depth: u8,
    /// This is an address that was hashed, or something behind one.
    is_hashed: bool,
    /// This could be any address.
    is_vague: bool,
}

/// What a slot that is not a mapping is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    Array,
    Values,
}

struct Terms {
    /// Solar built the code, not solc.
    is_solar: bool,
    filled: Filled,
    words: Vec<Bytes>,
    /// The values of `words` that are literals, and the sources of those that are exact copies.
    literals: Vec<Option<Word>>,
    copies: Vec<Option<Source>>,
    numbers: HashMap<Bytes, Term>,
    /// Those of literals and of the lowest bytes of a source once more, because hashing 32 bytes one by one for
    /// each `PUSH` takes longer than all the rest.
    literal_numbers: HashMap<Word, Term>,
    copy_numbers: HashMap<(u32, u8), Term>,
    sources: Vec<Origin>,
    source_numbers: HashMap<Source, u32>,
    bases: Vec<Base>,
    base_numbers: HashMap<Base, usize>,
    /// The words behind each base that are the slot of a mapping or array.
    parents: BTreeMap<usize, BTreeSet<u64>>,
    /// Hashes that the optimizer computed: where the data of an array in a known slot starts.
    data: BTreeMap<Word, u64>,
    results: HashMap<(u8, Term, Term), Term>,
    choices: Vec<BTreeSet<u64>>,
    choice_numbers: HashMap<BTreeSet<u64>, u32>,
    /// Variables that one word is a part of on some of the paths that lead to a place. Functions share the code
    /// that cleans and returns a value, and what it does to the word shows the type of all of them.
    shared: Vec<BTreeSet<Part>>,
    shared_numbers: HashMap<BTreeSet<Part>, u32>,
    /// Results of [`Self::join`].
    joined: HashMap<(Term, Term), Term>,
    /// Where jumps can go.
    targets: BTreeSet<u64>,
    evidence: BTreeMap<Location, Evidence>,
    keys: BTreeMap<usize, Vec<Key>>,
    /// Words from one element of an array to the next.
    strides: BTreeMap<usize, u64>,
    recorded: HashSet<(Term, Use)>,
    /// Sums of a slot and a checked index, and the elements they address. `None` if the checks differ.
    elements: HashMap<Term, Option<usize>>,
    /// The arrays of fixed size at each location, and their elements.
    fixed: BTreeMap<Location, BTreeMap<Elements, usize>>,
    /// Results of [`Self::locate`].
    located: HashMap<Term, Option<Location>>,
    /// Words and what they are after a cleanup that is not a mask.
    cleaned: HashSet<(Term, Term)>,
    /// The getters of public mappings use their arguments as they are, see [`is_before_0_4_7`].
    has_raw_getters: bool,
    /// What is left of [`MAX_TYPE_WORK`].
    type_work: Cell<usize>,
}

impl Terms {
    fn new(slots: impl Iterator<Item = u64>, targets: BTreeSet<u64>, is_solar: bool) -> Self {
        let hash = |slot: u64| {
            let mut word = [0; 32];
            word[24..].copy_from_slice(&slot.to_be_bytes());
            let mut hash = [0; 32];
            let mut hasher = Keccak::v256();
            hasher.update(&word);
            hasher.finalize(&mut hash);
            Word::from_be_bytes(hash)
        };
        Self {
            is_solar,
            filled: Filled::default(),
            words: Vec::new(),
            literals: Vec::new(),
            copies: Vec::new(),
            numbers: HashMap::new(),
            literal_numbers: HashMap::new(),
            copy_numbers: HashMap::new(),
            sources: Vec::new(),
            source_numbers: HashMap::new(),
            bases: Vec::new(),
            base_numbers: HashMap::new(),
            parents: BTreeMap::new(),
            data: slots.map(|slot| (hash(slot), slot)).collect(),
            results: HashMap::new(),
            choices: Vec::new(),
            choice_numbers: HashMap::new(),
            shared: Vec::new(),
            shared_numbers: HashMap::new(),
            joined: HashMap::new(),
            targets,
            evidence: BTreeMap::new(),
            keys: BTreeMap::new(),
            strides: BTreeMap::new(),
            recorded: HashSet::new(),
            elements: HashMap::new(),
            fixed: BTreeMap::new(),
            located: HashMap::new(),
            cleaned: HashSet::new(),
            has_raw_getters: false,
            type_work: Cell::new(MAX_TYPE_WORK),
        }
    }

    fn term(&mut self, bytes: Bytes) -> Term {
        let next = self.words.len() as Term;
        match self.numbers.entry(bytes) {
            Entry::Occupied(known) => return *known.get(),
            Entry::Vacant(new) => new.insert(next),
        };
        let mut literal = [0; 32];
        let is_literal = (bytes.iter().zip(literal.iter_mut().rev())).all(|(byte, out)| {
            let Byte::Literal(value) = byte else {
                return false;
            };
            *out = *value;
            true
        });
        let copied = match bytes[0] {
            Byte::Of(source, 0)
                if (0u8..)
                    .zip(&bytes)
                    .all(|(i, byte)| *byte == Byte::Of(source, i)) =>
            {
                Some(self.sources[source as usize].source)
            }
            _ => None,
        };
        self.words.push(bytes);
        self.literals
            .push(is_literal.then(|| Word::from_be_bytes(literal)));
        self.copies.push(copied);
        next
    }

    fn constant(&mut self, word: Word) -> Term {
        if let Some(&known) = self.literal_numbers.get(&word) {
            return known;
        }
        let term = self.term(literal_bytes(word));
        self.literal_numbers.insert(word, term);
        term
    }

    fn word(&self, term: Term) -> Option<Word> {
        self.literals[term as usize]
    }

    /// Whether `term` is zero in every deployment, if that is known.
    fn is_zero(&self, term: Term) -> Option<bool> {
        let word = self
            .word(term)
            .filter(|word| !self.filled.contains(*word))?;
        Some(word == Word::ZERO)
    }

    fn small(&self, term: Term) -> Option<usize> {
        self.word(term)?.as_usize().filter(|&n| n < 1 << 31)
    }

    /// The word that `source` gives, of which only the lowest `len` bytes can be other than zero.
    fn source(&mut self, source: Source, len: u8) -> Term {
        let depth = match source {
            Source::Operation(_, a, b) => 1 + self.depth(a).max(self.depth(b)),
            Source::Input(at) => 1 + self.depth(at),
            _ => 0,
        };
        if depth > MAX_OPERATION_DEPTH {
            return self.source(Source::Full, 32);
        }
        let next = self.sources.len() as u32;
        let number = *self.source_numbers.entry(source).or_insert(next);
        if number == next {
            let (is_hashed, is_vague) = match source {
                Source::Hash(_) => (true, false),
                Source::Unknown | Source::Shared(_) => (false, true),
                Source::Operation(0x01, a, b) => (
                    self.is_hashed(a) || self.is_hashed(b),
                    self.is_vague(a) || self.is_vague(b),
                ),
                _ => (false, false),
            };
            self.sources.push(Origin {
                source,
                depth,
                is_hashed,
                is_vague,
            });
        }
        if let Some(&known) = self.copy_numbers.get(&(number, len)) {
            return known;
        }
        let term = self.term(std::array::from_fn(|i| {
            if i < usize::from(len) {
                Byte::Of(number, i as u8)
            } else {
                ZERO
            }
        }));
        self.copy_numbers.insert((number, len), term);
        term
    }

    fn unknown(&mut self) -> Term {
        self.source(Source::Unknown, 32)
    }

    fn depth(&self, term: Term) -> u8 {
        let depth = |byte: &Byte| match byte {
            Byte::Literal(_) => 0,
            Byte::Of(source, _) => self.sources[*source as usize].depth,
        };
        self.words[term as usize]
            .iter()
            .map(depth)
            .max()
            .unwrap_or(0)
    }

    /// The source that this word is an exact copy of.
    fn whole(&self, term: Term) -> Option<Source> {
        self.copies[term as usize]
    }

    fn base(&mut self, base: Base) -> usize {
        let next = self.bases.len();
        let number = *self.base_numbers.entry(base).or_insert(next);
        if number == next {
            self.bases.push(base);
            if let Base::Mapping((outer, at)) | Base::Data((outer, at)) = base {
                self.parents.entry(outer).or_default().insert(at);
            }
            if let Base::Fixed(location, elements) = base {
                (self.fixed.entry(location).or_default()).insert(elements, number);
            }
        }
        number
    }

    /// The word that `slot` addresses, without the index of an element.
    fn locate(&mut self, slot: Term) -> Option<Location> {
        if let Some(&known) = self.located.get(&slot) {
            return known;
        }
        let found = self.locate_uncached(slot);
        self.located.insert(slot, found);
        found
    }

    fn locate_uncached(&mut self, slot: Term) -> Option<Location> {
        if let Some(&Some(elements)) = self.elements.get(&slot) {
            return Some((elements, 0));
        }
        if let Some(word) = self.word(slot) {
            if let Some(slot) = word.as_u128().and_then(|n| u64::try_from(n).ok()) {
                return Some((self.base(Base::Slot(slot)), 0));
            }
            let (start, &array) = self.data.range(..=word).next_back()?;
            let at = Word::apply(0x03, word, *start)?.as_usize()?;
            let slot = self.base(Base::Slot(array));
            return (at < 1 << 20).then(|| (self.base(Base::Data((slot, 0))), at as u64));
        }
        let Source::Operation(0x01, a, b) = self.whole(slot)? else {
            return match self.whole(slot)? {
                Source::Hash(base) => Some((base, 0)),
                Source::OneOf(choice) => Some((self.base(Base::OneOf(choice)), 0)),
                _ => None,
            };
        };
        for (address, offset) in [(a, b), (b, a)] {
            if let Some(found) = self.locate_member_array(address, offset) {
                return Some(found);
            }
        }
        for (address, index) in [(a, b), (b, a)] {
            // A number is only an address if the other one is not. If that is not known, the number
            // can also be the place of a member in a struct.
            let is_number = self.word(address).is_some();
            let is_vague = is_number && (self.is_hashed(index) || self.is_vague(index));
            // Behind an element, that can only be a number. Every other index was checked.
            let is_element = self.numbered_array(address).is_some() && self.word(index).is_none();
            if is_vague || is_element {
                continue;
            }
            let Some((base, at)) = self.locate(address) else {
                continue;
            };
            if let Some(offset) = self.word(index) {
                let offset = offset.as_usize().filter(|&n| n < 1 << 20)?;
                return Some((base, at + offset as u64));
            }
            let stride = match self.whole(index) {
                Some(Source::Operation(0x02, x, y)) => self.small(x).or(self.small(y)),
                Some(Source::Operation(0x1b, by, _)) => {
                    self.small(by).filter(|&by| by < 8).map(|by| 1 << by)
                }
                _ => None,
            };
            if let Some(stride) = stride.filter(|&stride| stride > 0) {
                self.strides.insert(base, stride as u64);
            }
            return Some((base, at));
        }
        None
    }

    /// The slot and layout of the array that `sum` addresses an element of, if the slot is a literal.
    fn numbered_array(&self, sum: Term) -> Option<(u64, Elements)> {
        let base = (*self.elements.get(&sum)?)?;
        let Base::Fixed((outer, at), elements) = self.bases[base] else {
            return None;
        };
        let Base::Slot(slot) = self.bases[outer] else {
            return None;
        };
        Some((slot.checked_add(at)?, elements))
    }

    /// The optimizer may add the place of an array in a struct to the index first, which looks like an
    /// array in a slot with a low number, and `address` last.
    fn locate_member_array(&mut self, address: Term, offset: Term) -> Option<Location> {
        let (place, elements) = self.numbered_array(offset)?;
        if !self.is_hashed(address) {
            return None;
        }
        let (base, start) = self.locate(address)?;
        let start = start.checked_add(place)?;
        Some((self.base(Base::Fixed((base, start), elements)), 0))
    }

    /// As [`Self::locate`]. Nothing is added to the index of an array in slot 0, so it is only an address
    /// where it is used as one.
    fn locate_element(&mut self, slot: Term, checked: &[(Term, u64)]) -> Option<Location> {
        if let Some(elements) = self.elements_at(slot, checked) {
            let zero = self.base(Base::Slot(0));
            return Some((self.base(Base::Fixed((zero, 0), elements)), 0));
        }
        self.locate(slot)
    }

    /// The array of fixed size of which `offset` selects an element, if it was computed from an index in
    /// `checked`.
    fn elements_at(&self, offset: Term, checked: &[(Term, u64)]) -> Option<Elements> {
        let index_and_layout = match self.whole(offset) {
            _ if checked.iter().any(|&(index, _)| index == offset) => (offset, 1, 1),
            Some(Source::Operation(0x02, x, y)) => match (self.small(x), self.small(y)) {
                (Some(by), _) => (y, by, 1),
                (_, Some(by)) => (x, by, 1),
                _ => return None,
            },
            Some(Source::Operation(0x04, index, by)) => (index, 1, self.small(by)?),
            Some(Source::Operation(op @ (0x1b | 0x1c), by, index)) => {
                let by = 1 << self.small(by).filter(|&by| by < 8)?;
                if op == 0x1b {
                    (index, by, 1)
                } else {
                    (index, 1, by)
                }
            }
            _ => return None,
        };
        let (index, stride, per_word) = index_and_layout;
        let &(_, len) = checked.iter().find(|&&(known, _)| known == index)?;
        let is_possible = (1..=32).contains(&per_word) && stride > 0 && len > 0;
        is_possible.then_some(Elements {
            len,
            stride: stride as u64,
            per_word: per_word as u64,
        })
    }

    /// Remember that `sum`, which is `address + offset`, addresses an element of an array of fixed size
    /// if `offset` selects one.
    fn record_element(&mut self, sum: Term, address: Term, offset: Term, checked: &[(Term, u64)]) {
        let (address, elements) = if let Some(elements) = self.elements_at(offset, checked) {
            (address, elements)
        } else {
            // The optimizer may add up the indices of nested arrays before it adds the address.
            let Some(Source::Operation(0x01, x, y)) = self.whole(offset) else {
                return;
            };
            let inner = [(x, y), (y, x)]
                .into_iter()
                .filter_map(|(outer, inner)| Some((self.elements_at(inner, checked)?, outer)))
                .min_by_key(|(elements, _)| elements.stride);
            let Some((elements, outer)) = inner else {
                return;
            };
            if self.locate(address).is_none() {
                return;
            }
            let start = self.binary(0x01, address, outer);
            self.record_element(start, address, outer, checked);
            (start, elements)
        };
        let Some(location) = self.locate(address) else {
            return;
        };
        // An index that was not checked is none: the slot is the place of a member in a struct then.
        if matches!(self.bases[location.0], Base::Slot(_)) && self.word(address).is_none() {
            return;
        }
        let base = self.base(Base::Fixed(location, elements));
        let known = self.elements.entry(sum).or_insert(Some(base));
        if *known != Some(base) {
            *known = None;
        }
        self.located.remove(&sum);
    }

    /// Where this comes from if it is an exact copy.
    fn origin(&self, term: Term) -> Option<&Origin> {
        self.copies[term as usize]?;
        match self.words[term as usize][0] {
            Byte::Of(source, _) => self.sources.get(source as usize),
            Byte::Literal(_) => None,
        }
    }

    /// Whether `term` can be told from other words: words that nothing is known about are all equal.
    fn is_distinct(&self, term: Term) -> bool {
        self.word(term).is_none()
            && !runs(&self.words[term as usize]).iter().any(|run| {
                let source = self.sources[run.source as usize].source;
                matches!(source, Source::Unknown | Source::Shared(_) | Source::Full)
            })
    }

    fn is_vague(&self, term: Term) -> bool {
        self.origin(term).is_some_and(|origin| origin.is_vague)
    }

    fn is_hashed(&self, term: Term) -> bool {
        if self.elements.contains_key(&term) {
            return true;
        }
        match self.word(term) {
            Some(word) => word.as_u128().is_none(),
            None => self.origin(term).is_some_and(|origin| origin.is_hashed),
        }
    }

    fn evidence(&mut self, location: Location) -> &mut Evidence {
        self.evidence.entry(location).or_default()
    }

    /// The slot in memory at which an element of a mapping with this key starts.
    fn mapping(&mut self, key: Key, slot: Term) -> Option<Term> {
        let parent = self.locate(slot)?;
        let base = self.base(Base::Mapping(parent));
        let keys = self.keys.entry(base).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
        Some(self.source(Source::Hash(base), 32))
    }

    fn mapping_with_value_key(&mut self, key: Term, slot: Term) -> Option<Term> {
        let parent = self.locate(slot)?;
        let base = self.base(Base::Mapping(parent));
        let mut found: Vec<Key> = self.key(key).into_iter().collect();
        found.extend(self.literals(key).into_iter().map(Key::Literal));
        let known = self.keys.entry(base).or_default();
        for key in found {
            if known.len() == MAX_KEYS {
                known[0] = Key::Full;
            } else if !known.contains(&key) {
                known.push(key);
            }
        }
        Some(self.source(Source::Hash(base), 32))
    }

    /// What a key shows about its type. `None` for literals and words of unknown origin.
    fn key(&self, key: Term) -> Option<Key> {
        let runs = runs(&self.words[key as usize]);
        let first = runs.first()?;
        let bytes = &self.words[key as usize];
        let start = bytes.iter().position(|&byte| byte != ZERO)? as u8;
        let len = bytes.iter().rposition(|&byte| byte != ZERO)? as u8 + 1 - start;
        let source = |run: &Run| self.sources[run.source as usize].source;
        match (start, len, source(first)) {
            (0, 32, Source::Unknown | Source::Shared(_) | Source::OneOf(_)) => None,
            (0, 32, Source::Signed(size)) if first.len == 32 => Some(Key::Value(size, true, false)),
            (0, 32, Source::Input(_)) => Some(Key::Argument),
            (0, 32, _) => Some(Key::Full),
            (0, 1, flag) if flag.is_flag() => Some(Key::Bool),
            // The word of a bitmap: `i / 256`, not a `uint248`. Longer shifts mostly take a field out of
            // packed data, such as the address in the highest bytes.
            (0, 31, _) if first.from == 1 => Some(Key::Full),
            (0, ..) => Some(Key::Value(len, false, false)),
            // `bytesN`, unless it is an address that is compared at this end of the word.
            (at, ..) if at + len == 32 => Some(Key::Value(len, false, true)),
            (at, ..) => Some(Key::Value(at + len, false, false)),
        }
    }

    /// Record that `term` is used for something other than moving it.
    fn record_use(&mut self, term: Term, usage: Use) {
        if !self.recorded.insert((term, usage)) {
            return;
        }
        let runs = runs(&self.words[term as usize]);
        for run in &runs {
            let traits = Traits {
                truth: usage == Use::Truth && runs.len() == 1,
                number: matches!(usage, Use::Number | Use::Count),
                signed: false,
                left: run.at > run.from && run.at + run.len == 32,
            };
            match self.sources[run.source as usize].source {
                Source::Load(location) if usage == Use::Count => {
                    let counted = &mut self.evidence(location).counted;
                    counted
                        .entry((run.from, run.len))
                        .or_default()
                        .merge(traits);
                }
                _ if usage == Use::Count => {}
                Source::Load(location) if run.len == 32 => {
                    if usage != Use::Spill {
                        self.evidence(location).read_whole = true;
                    }
                }
                Source::Load(location) => {
                    let place = (run.from, run.len);
                    let read = &mut self.evidence(location).read;
                    read.entry(place).or_default().merge(traits);
                }
                Source::Shared(set) => {
                    for (location, from, len) in self.shared[set as usize].clone() {
                        let len = len.saturating_sub(run.from).min(run.len);
                        if (1..32).contains(&len) {
                            let shared = &mut self.evidence(location).shared;
                            let place = (from + run.from, len);
                            shared.entry(place).or_default().merge(traits);
                        }
                    }
                }
                Source::Operation(op, a, b) if run.from == 0 && run.len < 32 => {
                    if let Some(location) = self.indexed_load(op, a, b) {
                        let packed = &mut self.evidence(location).packed;
                        packed.entry((0, run.len)).or_default().merge(traits);
                    }
                }
                _ => {}
            }
        }
    }

    /// The word of which this operation moves an element at an unknown place to the low end.
    fn indexed_load(&self, op: u8, a: Term, b: Term) -> Option<Location> {
        let (word, by) = match op {
            0x1c => (b, a),
            0x04 => (a, b),
            _ => return None,
        };
        let is_power = self.is_power(by);
        match self.whole(word)? {
            Source::Load(at) if self.word(by).is_none() && (op == 0x1c || is_power) => Some(at),
            _ => None,
        }
    }

    /// Whether `term` was put together from the word at `location` in a way that is not understood.
    /// Assumed of a term with too many parts to tell.
    fn keeps_part_of(&self, term: Term, location: Location) -> bool {
        let (mut work, mut seen) = (vec![term], HashSet::from([term]));
        // Code that writes to one of several slots has loaded the word from the same one.
        let is_one_of = matches!(self.bases[location.0], Base::OneOf(_));
        while let Some(term) = work.pop() {
            if seen.len() > MAX_PARTS {
                return true;
            }
            for run in runs(&self.words[term as usize]) {
                match self.sources[run.source as usize].source {
                    Source::Load(at) if at == location => return true,
                    Source::Shared(_) if is_one_of => return true,
                    Source::Operation(0x16..=0x19, a, b) => {
                        work.extend([a, b].into_iter().filter(|&term| seen.insert(term)));
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// The size of an element that is written to an unknown place in a word, whose rest is kept:
    /// `(word & ~(mask * 2**at)) | (element * 2**at)`.
    fn packed_store(&self, value: Term, location: Location) -> Option<(u8, Traits)> {
        let Some(Source::Operation(0x17, x, y)) = self.whole(value) else {
            return None;
        };
        // Setting a bit does not clear it before.
        let is_cleared = |kept| matches!(self.whole(kept), Some(Source::Operation(0x16, ..)));
        [(x, y), (y, x)].into_iter().find_map(|(kept, moved)| {
            let element = self.moved_element(moved)?;
            (is_cleared(kept) && self.keeps_part_of(kept, location)).then_some(element)
        })
    }

    /// The size of the element in `element * 2**at` or `(word * 2**at) & (mask * 2**at)`.
    fn moved_element(&self, moved: Term) -> Option<(u8, Traits)> {
        let only_run = |bytes: &Bytes| match runs(bytes).as_slice() {
            [run] if run.at == 0 && run.len < 32 => Some((run.len, self.written_traits(run))),
            _ => None,
        };
        match self.whole(moved)? {
            Source::Operation(0x02, a, b) => {
                let found = [a, b].map(|term| only_run(&self.words[term as usize]));
                found[0].or(found[1])
            }
            Source::Operation(0x1b, _, element) => only_run(&self.words[element as usize]),
            Source::Operation(0x16, a, b) => {
                [(a, b), (b, a)].into_iter().find_map(|(mask, word)| {
                    let Source::Operation(0x1b, by, mask) = self.whole(mask)? else {
                        return None;
                    };
                    let Source::Operation(0x1b, same, word) = self.whole(word)? else {
                        return None;
                    };
                    let mask = self.word(mask).filter(|_| by == same)?.to_be_bytes();
                    let zeros = mask.iter().take_while(|&&byte| byte == 0).count();
                    let mut bytes = self.words[word as usize];
                    bytes[32 - zeros..].fill(ZERO);
                    let is_mask = mask[zeros..].iter().all(|&byte| byte == 0xff);
                    only_run(&bytes).filter(|_| is_mask)
                })
            }
            _ => None,
        }
    }

    /// What a value shows about the type of the variable that it is written to.
    fn written_traits(&self, run: &Run) -> Traits {
        let source = self.sources[run.source as usize].source;
        let is_load = matches!(source, Source::Load(_));
        Traits {
            truth: source.is_flag(),
            number: !source.is_flag(),
            signed: source == Source::Signed(run.len),
            left: !is_load && run.from > 0 && run.from + run.len == 32,
        }
    }

    /// Whether `run` is a part of one value that is written to `location`. Bytes that are copied, or of which
    /// nothing is known, can be several variables next to each other.
    fn is_one_value(&self, run: &Run, location: Location) -> bool {
        !matches!(self.bases[location.0], Base::OneOf(_))
            && !matches!(
                self.sources[run.source as usize].source,
                Source::Unknown | Source::Load(_) | Source::Shared(_)
            )
    }

    fn record_store(&mut self, location: Location, value: Term) {
        self.evidence(location);
        let bytes = self.words[value as usize];
        let is_kept = |at: usize| {
            matches!(bytes[at], Byte::Of(source, from) if usize::from(from) == at
                && self.sources[source as usize].source == Source::Load(location))
        };
        let kept: [bool; 32] = std::array::from_fn(is_kept);
        let mut new = bytes;
        for (byte, kept) in new.iter_mut().zip(kept) {
            if kept {
                *byte = ZERO;
            }
        }
        let new_runs = runs(&new);
        let literals = self.literals(value);
        let evidence = self.evidence(location);
        evidence.no_text |= !is_text(&bytes);
        evidence.add_literals(&new);
        for literal in literals {
            let literal = literal_bytes(literal);
            evidence.no_text |= !is_text(&literal);
            evidence.add_literals(&literal);
        }
        if kept.contains(&true) || !new_runs.is_empty() {
            for (is_placed, byte) in evidence.is_placed.iter_mut().zip(&new) {
                *is_placed |= matches!(byte, Byte::Literal(1..));
            }
        }
        if !kept.contains(&true) && new_runs.len() < 2 {
            // The whole word. Zero clears a struct at once, and other literals can also be all
            // members of one.
            let source = new_runs
                .first()
                .filter(|run| run.len == 32)
                .map(|run| self.sources[run.source as usize].source);
            let is_known = !matches!(
                source,
                None | Some(
                    Source::Unknown | Source::Load(_) | Source::Shared(_) | Source::Returned(..)
                )
            );
            if let Some((size, traits)) = self.packed_store(value, location) {
                let packed = &mut self.evidence(location).packed;
                packed.entry((0, size)).or_default().merge(traits);
            } else if is_known && !self.keeps_part_of(value, location) {
                self.evidence(location).written_whole = true;
            }
            if let [run] = new_runs.as_slice()
                && run.len < 32
            {
                let traits = self.written_traits(run);
                let is_exact = self.is_one_value(run, location);
                let evidence = self.evidence(location);
                if run.at == 0 {
                    (evidence.widened.entry((0, run.len)).or_default()).merge(traits);
                }
                if is_exact {
                    (evidence.parts.entry((run.at, run.len)).or_default()).merge(traits);
                }
            }
            self.record_use(value, Use::Spill);
            return;
        }
        // Solar moves an element with `sstore(b, and(sload(a), mask))`. All elements have one location here, so
        // this looks like clearing what is above the value in the same element. It can be either.
        let is_element = !matches!(self.bases[location.0], Base::Slot(_));
        let low = kept.iter().take_while(|kept| **kept).count();
        let is_low = low > 0 && !kept[low..].contains(&true);
        if self.is_solar && is_element && is_low && new.iter().all(|byte| *byte == ZERO) {
            self.record_use(value, Use::Spill);
            return;
        }
        let new_term = self.term(new);
        self.record_use(new_term, Use::Number);

        // Every stretch of new bytes: the runs in it are variables, unless literals are next to them.
        let mut at = 0;
        while at < 32 {
            let end = (at..32).find(|&i| kept[i]).unwrap_or(32);
            if end > at {
                self.record_stretch(location, &new, at as u8, end as u8);
            }
            at = end + 1;
        }
    }

    fn record_stretch(&mut self, location: Location, bytes: &Bytes, start: u8, end: u8) {
        let inside: Vec<Run> = (runs(bytes).into_iter())
            .filter(|run| start <= run.at && run.at < end)
            .collect();
        let literals = &bytes[usize::from(start)..usize::from(end)];
        if inside.is_empty() {
            let is_one = literals[0] == Byte::Literal(1);
            let traits = Traits {
                truth: is_one,
                number: !is_one && literals[0] != ZERO,
                ..Traits::default()
            };
            let vague = &mut self.evidence(location).vague;
            vague.entry((start, end - start)).or_default().merge(traits);
            return;
        }
        for (i, run) in inside.iter().enumerate() {
            let traits = self.written_traits(run);
            let next = inside.get(i + 1).map_or(end, |next| next.at);
            let is_exact = self.is_one_value(run, location);
            let evidence = self.evidence(location);
            let places = if run.at + run.len == next {
                &mut evidence.written
            } else {
                // Zeros above it are its own high bytes, or another variable that is cleared. Behind them comes
                // another variable in any case.
                let zeros =
                    (run.at + run.len..next).take_while(|&at| bytes[usize::from(at)] == ZERO);
                let wide = run.len + zeros.count() as u8;
                (evidence.vague.entry((run.at, wide)).or_default()).merge(traits);
                if is_exact {
                    (evidence.parts.entry((run.at, run.len)).or_default()).merge(traits);
                }
                &mut evidence.vague
            };
            places.entry((run.at, run.len)).or_default().merge(traits);
        }
    }

    /// `op(a, b)` with `a` on top of the stack.
    fn binary(&mut self, op: u8, a: Term, b: Term) -> Term {
        if let Some(&known) = self.results.get(&(op, a, b)) {
            return known;
        }
        let result = self.evaluate(op, a, b);
        self.results.insert((op, a, b), result);
        result
    }

    fn evaluate(&mut self, op: u8, a: Term, b: Term) -> Term {
        let (x, y) = (self.word(a), self.word(b));
        if let (Some(x), Some(y)) = (x, y)
            && let Some(word) = Word::apply(op, x, y)
        {
            if !self.filled.keeps(&[x, y], word) {
                let unknown = self.unknown();
                let [a, b] = [(a, x), (b, y)].map(|(term, word)| {
                    let is_open = self.filled.contains(word);
                    if is_open { unknown } else { term }
                });
                return self.binary(op, a, b);
            }
            return self.constant(word);
        }
        // The operand that is not a literal, if one is.
        let (literal, other) = match (x, y) {
            (Some(x), None) => (Some(x), b),
            (None, Some(y)) => (Some(y), a),
            _ => (None, a),
        };
        let bytes = self.words[other as usize];
        let shift_left =
            |by: usize| std::array::from_fn(|i| if i < by { ZERO } else { bytes[i - by] });
        let shift_right = |by: usize| std::array::from_fn(|i| *bytes.get(i + by).unwrap_or(&ZERO));
        // The number of bytes in a shift by whole bytes, spelled as a factor or in bits.
        let factor = literal.and_then(byte_shift);
        let whole_bytes = (x.and_then(|x| x.as_usize()))
            .filter(|bits| bits % 8 == 0)
            .map(|bits| (bits / 8).min(32));
        let moved = match op {
            0x01 | 0x17 | 0x18 if literal == Some(Word::ZERO) => return other,
            0x03 | 0x1b | 0x1c if op != 0x03 && x == Some(Word::ZERO) => return b,
            0x03 if y == Some(Word::ZERO) => return a,
            0x02 | 0x04 if literal == Some(Word::ONE) && (op == 0x02 || y.is_some()) => {
                return other;
            }
            0x02 => factor.map(shift_left),
            0x04 if y.is_some() => factor.map(shift_right),
            0x1b if y.is_none() => whole_bytes.map(shift_left),
            0x1c if y.is_none() => whole_bytes.map(shift_right),
            0x16 | 0x17 => self.combine(op, a, b),
            // `BYTE` counts from the high end.
            0x1a if y.is_none() => x.map(|x| {
                let at = x.as_usize().and_then(|n| 31usize.checked_sub(n));
                std::array::from_fn(|i| at.filter(|_| i == 0).map_or(ZERO, |at| bytes[at]))
            }),
            _ => None,
        };
        if let Some(bytes) = moved {
            return self.term(bytes);
        }
        if matches!(op, 0x10..=0x14) {
            // Solar loads a `bool` with `0 < x`. For solc, that is a number.
            let is_test = literal == Some(Word::ZERO)
                && match op {
                    0x14 => true,
                    0x10 => self.is_solar && x == literal,
                    _ => false,
                };
            let usage = if is_test { Use::Truth } else { Use::Number };
            for operand in [a, b] {
                self.record_use(operand, usage);
            }
            let limit = y.filter(|_| self.is_solar && op == 0x11);
            return match (limit.and_then(largest), self.whole(a)) {
                (Some(size), Some(source)) if source.is_external() => {
                    self.source(Source::Above(a, size), 1)
                }
                _ => self.source(Source::Bool, 1),
            };
        }
        if op == 0x0b {
            return self.sign_extend(x, b);
        }
        self.recognize_text(op, a, b);
        // These can still be steps in moving a part of a word.
        let is_partial = match op {
            0x16..=0x18 | 0x1b | 0x1c => true,
            0x02 | 0x04 => literal.is_none() || self.halves(op, a, b),
            _ => false,
        };
        if !is_partial {
            for operand in [a, b] {
                self.record_use(operand, Use::Number);
            }
        } else if op == 0x04 && y.is_none() {
            // Bytes are moved by powers of 256, which are literals or come from `EXP`, and never by a variable.
            self.record_use(b, Use::Number);
        } else if matches!(op, 0x1b | 0x1c) {
            // How far, not what.
            self.record_use(a, Use::Count);
        } else if op == 0x02 && ![a, b].iter().any(|&factor| self.is_power(factor)) {
            for operand in [a, b] {
                self.record_use(operand, Use::Count);
            }
        }
        self.source(Source::Operation(op, a, b), 32)
    }

    /// Whether this can be the factor that moves a value to its place in a slot: `256 ** n`, or `1 << 8 * n`.
    fn is_power(&self, term: Term) -> bool {
        matches!(self.whole(term), Some(Source::Operation(0x0a | 0x1b, ..)))
    }

    /// `AND` or `OR` of bytes of which one is a literal that decides it. `None` if there are others.
    fn combine(&self, op: u8, a: Term, b: Term) -> Option<Bytes> {
        let neutral = Byte::Literal(if op == 0x16 { 0xff } else { 0 });
        let absorbing = Byte::Literal(if op == 0x16 { 0 } else { 0xff });
        let mut out = [ZERO; 32];
        for (i, out) in out.iter_mut().enumerate() {
            let (x, y) = (self.words[a as usize][i], self.words[b as usize][i]);
            *out = match (x, y) {
                _ if x == absorbing || y == absorbing => absorbing,
                _ if x == neutral || x == y => y,
                _ if y == neutral => x,
                (Byte::Literal(x), Byte::Literal(y)) => {
                    Byte::Literal(if op == 0x16 { x & y } else { x | y })
                }
                _ => return None,
            };
        }
        Some(out)
    }

    /// `SIGNEXTEND(last, value)`, which also cuts a variable out of a slot.
    fn sign_extend(&mut self, last: Option<Word>, value: Term) -> Term {
        let Some(size) = last.and_then(|last| last.as_usize()).filter(|&n| n < 31) else {
            return self.source(Source::Full, 32);
        };
        let size = size as u8 + 1;
        let mut bytes = self.words[value as usize];
        bytes[usize::from(size)..].fill(ZERO);
        if let [run] = runs(&bytes).as_slice()
            && run.at == 0
        {
            match self.sources[run.source as usize].source {
                // A value that was cut out before is a number that is converted.
                Source::Load(location)
                    if run.from + run.len == 32 || self.words[value as usize] != bytes =>
                {
                    let read = &mut self.evidence(location).read;
                    read.entry((run.from, run.len)).or_default().signed = true;
                }
                Source::Operation(op, a, b) if run.from == 0 => {
                    if let Some(location) = self.indexed_load(op, a, b) {
                        let packed = &mut self.evidence(location).packed;
                        packed.entry((0, run.len)).or_default().signed = true;
                    }
                }
                _ => {}
            }
        }
        let result = self.source(Source::Signed(size), 32);
        self.cleaned.insert((value, result));
        result
    }

    /// What the EVM uses of an operand that is an address.
    fn address(&mut self, operand: Term) -> Term {
        let mut bytes = self.words[operand as usize];
        bytes[20..].fill(ZERO);
        self.term(bytes)
    }

    /// Whether `clean` is `raw` cut down to a type. Comparing the two is how solc checks an argument,
    /// which then is used without a cleanup.
    fn is_cleaned(&self, raw: Term, clean: Term) -> bool {
        let is_known = !matches!(
            self.whole(raw),
            None | Some(Source::Unknown | Source::Shared(_) | Source::Full | Source::Returned(..))
        );
        let is_masked = |(raw, clean): (&Byte, &Byte)| *clean == ZERO || raw == clean;
        let mut bytes = (self.words[raw as usize].iter()).zip(&self.words[clean as usize]);
        is_known
            && raw != clean
            && self.word(clean).is_none()
            && (self.cleaned.contains(&(raw, clean)) || bytes.all(is_masked))
    }

    /// Which of two words that are compared is a cleaned copy of the other one, as `(raw, clean)`.
    fn cleanup(&self, a: Term, b: Term) -> Option<(Term, Term)> {
        let mut pairs = [(a, b), (b, a)].into_iter();
        pairs.find(|&(raw, clean)| self.is_cleaned(raw, clean))
    }

    /// `(raw, clean, true)` if `condition` is not zero where the two are equal, or with `false` if it is zero
    /// there.
    fn equality(&self, condition: Term) -> Option<(Term, Term, bool)> {
        let source = match self.words[condition as usize][0] {
            Byte::Of(source, 0) => self.sources[source as usize].source,
            _ => return None,
        };
        match source {
            Source::Clean(raw, clean) => Some((raw, clean, true)),
            Source::Unclean(raw, clean) => Some((raw, clean, false)),
            Source::Operation(0x03 | 0x18, a, b) if self.whole(condition).is_some() => {
                (self.cleanup(a, b)).map(|(raw, clean)| (raw, clean, false))
            }
            _ => None,
        }
    }

    /// The words of the calldata, and those that calls returned, that are narrow if `condition` is zero, with
    /// what is left of them.
    ///
    /// Solar checks an argument with `if shr(160, x) { revert(0, 0) }`, `if gt(x, 255) { .. }`, or for a
    /// `bytes4` with `if shl(32, x) { .. }`, or with several of these in an `or`, and then uses it as it is.
    /// solc compares it with the cleaned value, so that a limit like this comes from the source and says
    /// nothing about the type.
    fn narrowed_if_zero(&mut self, condition: Term) -> Vec<(Term, Term)> {
        let mut found = Vec::new();
        if !self.is_solar {
            return found;
        }
        let mut work = vec![condition];
        for _ in 0..MAX_CONDITIONS {
            let Some(term) = work.pop() else { break };
            if let Some(Source::Operation(0x17, a, b)) = self.whole(term) {
                work.extend([a, b]);
                continue;
            }
            // Bytes that do not meet are put together without an `or`. All of them are zero.
            for run in runs(&self.words[term as usize]) {
                let source = self.sources[run.source as usize].source;
                if let Source::Above(raw, size) = source {
                    let clean = match (size, self.whole(raw)) {
                        (0, _) => self.source(Source::Bool, 1),
                        (_, Some(input)) => self.source(input, size),
                        _ => continue,
                    };
                    found.push((raw, clean));
                } else if run.len < 32 && source.is_external() {
                    let raw = self.source(source, 32);
                    if run.at == 0 && run.from + run.len == 32 {
                        found.push((raw, self.source(source, run.from)));
                    } else if run.from == 0 && run.at + run.len == 32 {
                        // Only the highest bytes are left, where `bytesN` are kept.
                        let mut clean = self.words[raw as usize];
                        clean[..usize::from(run.len)].fill(ZERO);
                        found.push((raw, self.term(clean)));
                    }
                }
            }
        }
        found
    }

    /// Whether this halves the word in a slot, as code that takes the length of a text does.
    fn halves(&self, op: u8, a: Term, b: Term) -> bool {
        let (word, by, two) = match op {
            0x04 => (a, b, 2),
            0x1c => (b, a, 1),
            _ => return false,
        };
        self.word(by) == Some(Word::new(two)) && matches!(self.whole(word), Some(Source::Load(_)))
    }

    /// Look for the steps by which solc takes the length of a `string` or `bytes` out of its slot.
    fn recognize_text(&mut self, op: u8, a: Term, b: Term) {
        if op != 0x16 {
            return;
        }
        for (value, mask) in [(a, b), (b, a)] {
            match (self.whole(value), self.word(mask)) {
                (Some(Source::Load(location)), Some(Word::ONE)) => {
                    self.evidence(location).low_bit = true;
                }
                // Since 0.8: `(word >> 1) & 0x7f`. Solar: `(word >> 1) & (0x7f | -(word & 1))`.
                (Some(Source::Operation(op, x, y)), known) if self.halves(op, x, y) => {
                    let word = if op == 0x04 { x } else { y };
                    let is_mask = known
                        .map_or_else(|| self.is_solar_mask(mask, word), |m| m == Word::new(0x7f));
                    if is_mask && let Some(Source::Load(location)) = self.whole(word) {
                        self.evidence(location).short_length = true;
                    }
                }
                // Before: `word & (0x100 * !(word & 1) - 1)`, which is all or the lowest byte.
                (Some(Source::Load(location)), None) if self.is_length_mask(mask) => {
                    self.evidence(location).short_length = true;
                }
                _ => {}
            }
        }
    }

    /// `0x7f | (0 - (word & 1))`: all bits for a long text, and those of the length for a short one.
    fn is_solar_mask(&self, mask: Term, word: Term) -> bool {
        let operands = |term, wanted| match self.whole(term) {
            Some(Source::Operation(op, x, y)) if op == wanted => Some((x, y)),
            _ => None,
        };
        // The other operand of an operation whose order does not matter.
        let beside = |term, op, literal| {
            let (x, y) = operands(term, op)?;
            let is_literal = |term| self.word(term) == Some(Word::new(literal));
            [(x, y), (y, x)]
                .into_iter()
                .find(|&(x, _)| is_literal(x))
                .map(|(_, y)| y)
        };
        beside(mask, 0x17, 0x7f)
            .and_then(|negated| operands(negated, 0x03))
            .filter(|&(zero, _)| self.word(zero) == Some(Word::ZERO))
            .and_then(|(_, flag)| beside(flag, 0x16, 1))
            == Some(word)
    }

    fn is_length_mask(&self, mask: Term) -> bool {
        let minus_one = Word::apply(0x03, Word::ZERO, Word::ONE);
        let factor = match self.whole(mask) {
            Some(Source::Operation(0x03, x, y)) if self.word(y) == Some(Word::ONE) => x,
            Some(Source::Operation(0x01, x, y)) if self.word(x) == minus_one => y,
            Some(Source::Operation(0x01, x, y)) if self.word(y) == minus_one => x,
            _ => return false,
        };
        let bytes = &self.words[factor as usize];
        let is_flag = |byte| matches!(byte, Byte::Of(source, 0) if self.sources[source as usize].source.is_flag());
        is_flag(bytes[1]) && (0..32).all(|i| i == 1 || bytes[i] == ZERO)
    }

    /// All literals that `term` can be, or none if it can be something else.
    fn literals(&self, term: Term) -> Vec<Word> {
        match (self.word(term), self.one_of(term)) {
            (Some(word), _) => vec![word],
            (None, choices) => (choices.into_iter().flatten())
                .map(|n| Word::new(n.into()))
                .collect(),
        }
    }

    /// The literals that `term` is one of, if that is known.
    fn one_of(&self, term: Term) -> Option<BTreeSet<u64>> {
        if let Some(Source::OneOf(choice)) = self.whole(term) {
            return Some(self.choices[choice as usize].clone());
        }
        let literal = self.word(term)?.as_u128()?;
        Some(BTreeSet::from([u64::try_from(literal).ok()?]))
    }

    /// What two paths leave in the same place.
    fn join(&mut self, a: Term, b: Term) -> Term {
        if a == b {
            return a;
        }
        if let Some(&known) = self.joined.get(&(a, b)) {
            return known;
        }
        let joined = self.join_uncached(a, b);
        self.joined.insert((a, b), joined);
        joined
    }

    fn join_uncached(&mut self, a: Term, b: Term) -> Term {
        let (x, y) = (self.words[a as usize], self.words[b as usize]);
        let is_kind = |bytes: &Bytes, kind: fn(Source) -> bool| matches!(bytes[0], Byte::Of(source, 0) if kind(self.sources[source as usize].source));
        let is_bool = |bytes: &Bytes| is_kind(bytes, Source::is_flag) && bytes[1..] == [ZERO; 31];
        let is_literal_bool = |term| self.word(term).is_some_and(|word| word <= Word::ONE);
        if (is_bool(&x) && (is_bool(&y) || is_literal_bool(b)))
            || (is_literal_bool(a) && is_bool(&y))
        {
            return self.source(Source::Bool, 1);
        }
        if let (Some(x), Some(y)) = (self.one_of(a), self.one_of(b)) {
            let all: BTreeSet<u64> = x.union(&y).copied().collect();
            let limit = if all.is_subset(&self.targets) {
                MAX_TARGETS
            } else {
                MAX_CHOICES
            };
            if all.len() > limit {
                return self.unknown();
            }
            let next = self.choices.len() as u32;
            if self.choices.len() == MAX_CHOICE_SETS && !self.choice_numbers.contains_key(&all) {
                return self.unknown();
            }
            let choice = *self.choice_numbers.entry(all.clone()).or_insert(next);
            if choice == next {
                self.choices.push(all);
            }
            return self.source(Source::OneOf(choice), 32);
        }
        let unknown = self.share(a, b);
        let is_zero = |term| self.word(term) == Some(Word::ZERO);
        // Any other literal could be a value of a wider type than what it is joined with.
        if [a, b]
            .iter()
            .any(|&t| self.word(t).is_some() && !is_zero(t))
        {
            return unknown;
        }
        let unknown = self.words[unknown as usize];
        self.term(std::array::from_fn(|i| match (x[i], y[i]) {
            (ZERO, ZERO) => ZERO,
            _ => unknown[i],
        }))
    }

    /// The variables that `term` is a part of on some path.
    fn parts(&self, term: Term) -> BTreeSet<Part> {
        let runs = runs(&self.words[term as usize]);
        let run = (runs.first()).filter(|run| runs.len() == 1 && run.at == 0);
        match run.map(|run| (run, self.sources[run.source as usize].source)) {
            Some((run, Source::Load(at))) => BTreeSet::from([(at, run.from, run.len)]),
            Some((run, Source::Shared(set))) if run.from == 0 => (self.shared[set as usize].iter())
                .map(|&(at, from, len)| (at, from, len.min(run.len)))
                .collect(),
            _ => BTreeSet::new(),
        }
    }

    /// A word of which nothing is known but the variables that it is a part of on some path.
    fn share(&mut self, a: Term, b: Term) -> Term {
        let mut parts = self.parts(a);
        parts.append(&mut self.parts(b));
        let next = self.shared.len();
        let is_new = !self.shared_numbers.contains_key(&parts);
        if parts.is_empty() || parts.len() > MAX_SHARED || is_new && next == MAX_SHARED_SETS {
            return self.unknown();
        }
        if is_new {
            self.shared.push(parts.clone());
        }
        let number = *(self.shared_numbers.entry(parts)).or_insert(next as u32);
        self.source(Source::Shared(number), 32)
    }

    /// The words of one element that starts at `base`. Elements that are not in an array of structs
    /// have one word, unless something is known to be further behind.
    fn stride(&self, base: usize) -> Option<u64> {
        match self.bases[base] {
            Base::Data(_) => {
                let known = self.strides.get(&base);
                Some(known.map_or(1, |&words| words.min(MAX_STRUCT_WORDS)))
            }
            Base::Fixed(_, elements) => Some(elements.stride),
            _ => None,
        }
    }

    /// Pay for `steps` of putting types together. When nothing is left, nothing more is found.
    fn spend(&self, steps: usize) {
        let left = self.type_work.get();
        self.type_work.set(left.saturating_sub(steps));
    }

    /// What was recorded behind `base`, by place.
    fn recorded(&self, base: usize) -> impl Iterator<Item = (u64, &Evidence)> {
        let found = self.evidence.range((base, 0)..(base + 1, 0));
        found.map(|(&(_, place), evidence)| {
            self.spend(1);
            (place, evidence)
        })
    }

    /// Everything that was recorded about the word at `at` behind one of `bases`, which stand for the
    /// same place. Accesses to an element of an array count for all of them, also where the index is
    /// a literal.
    fn evidence_at(&self, bases: &[usize], at: u64) -> Evidence {
        let mut found = Evidence::default();
        for &base in bases {
            for (place, evidence) in self.recorded(base) {
                if self.stride(base).map_or(place, |stride| place % stride) == at {
                    found.merge(evidence);
                }
            }
        }
        found
    }

    /// The areas that `kind` gives for the word at `at` behind one of `bases`.
    fn inner(&self, bases: &[usize], at: u64, kind: fn(Location) -> Base) -> Vec<usize> {
        (bases.iter())
            .filter_map(|&base| self.base_numbers.get(&kind((base, at))).copied())
            .collect()
    }

    /// The variables in an element that starts at `bases`. Empty if nothing is known.
    fn members(&self, bases: &[usize], depth: usize) -> Vec<Field> {
        if depth == 0 || self.type_work.get() == 0 {
            return Vec::new();
        }
        let mut words = BTreeSet::new();
        for &base in bases {
            let stride = self.stride(base);
            let places = self.recorded(base).map(|(at, _)| at);
            words.extend(places.map(|at| stride.map_or(at, |stride| at % stride)));
            words.extend(self.parents.get(&base).into_iter().flatten());
            let arrays = self.fixed.range((base, 0)..(base + 1, 0));
            words.extend(arrays.map(|((_, at), _)| *at));
            if let Some(stride) = stride {
                words.retain(|&at| at < stride);
            }
        }
        if words.last().is_some_and(|&last| last >= MAX_STRUCT_WORDS) {
            return Vec::new();
        }
        let variables = |word| {
            let fields = self.variables(bases, word, depth).into_iter();
            fields.map(move |field| Field { word, ..field })
        };
        let mut fields: Vec<Field> = Vec::new();
        for field in words.into_iter().flat_map(variables) {
            // Elements of an array at a known index have slots of their own.
            let is_covered = |last: &Field| field.word - last.word >= last.ty.slots();
            if field.word == 0
                || fields
                    .last()
                    .is_none_or(|last| field.word == last.word || is_covered(last))
            {
                fields.push(field);
            }
        }
        self.spend(fields.len());
        fields
    }

    /// The type of an element that starts at `bases`.
    fn element(&self, bases: &[usize], depth: usize) -> StorageType {
        let mut fields = self.members(bases, depth);
        let stride = bases.iter().filter_map(|&base| self.stride(base)).max();
        let last = stride.unwrap_or(1) - 1;
        if stride.is_some() {
            for field in &mut fields {
                if field.word.saturating_add(field.ty.slots() - 1) > last {
                    field.ty = StorageType::word();
                }
            }
        }
        match fields.as_slice() {
            [] if last == 0 => return StorageType::word(),
            [
                Field {
                    word: 0,
                    byte: 0,
                    ty,
                },
            ] if last == 0 => return ty.clone(),
            _ => {}
        }
        if (fields.iter()).all(|field| field.word.saturating_add(field.ty.slots()) <= last) {
            fields.push(Field {
                word: last,
                byte: 0,
                ty: StorageType::word(),
            });
        }
        StorageType::Struct(fields)
    }

    /// The type of the array of fixed size in the word at `at` behind `bases`, if there is one.
    fn fixed_type(&self, bases: &[usize], at: u64, depth: usize) -> Option<StorageType> {
        let arrays = (bases.iter()).filter_map(|&base| self.fixed.get(&(base, at)));
        // Indices are also added to other numbers, which then are not used as a slot.
        let found: Vec<(Elements, usize)> = arrays
            .flatten()
            .filter(|&(_, &base)| !self.members(&[base], depth).is_empty())
            .map(|(&elements, &base)| (elements, base))
            .collect();
        let (first, _) = *found.first()?;
        if found.iter().any(|(elements, _)| *elements != first) {
            return None;
        }
        let bases: Vec<usize> = found.into_iter().map(|(_, base)| base).collect();
        let element = match self.element(&bases, depth) {
            // solc puts as many elements into a word as fit.
            StorageType::Value(_, size) if 32 / u64::from(size) != first.per_word => {
                let size = 32 / first.per_word as u8;
                StorageType::Value(format!("uint{}", 8 * u32::from(size)), size)
            }
            element @ StorageType::Value(..) => element,
            element if first.per_word == 1 => element,
            _ => return None,
        };
        Some(StorageType::Fixed(Box::new(element), first.len))
    }

    /// The optimizer adds the place of a member to the slot of the array, so each member of the
    /// structs in it seems to be an array of its own. Move them all to the first.
    fn join_members(&mut self) {
        // What they are in, layout, and place. All slots are in the same thing.
        type Place = (Option<usize>, Elements, u64);
        let mut arrays: BTreeMap<Place, usize> = BTreeMap::new();
        for (&(outer, at), found) in &self.fixed {
            let (outer, at) = match self.bases[outer] {
                Base::Slot(slot) => (None, slot.saturating_add(at)),
                _ => (Some(outer), at),
            };
            arrays.extend(
                found
                    .iter()
                    .map(|(&elements, &base)| ((outer, elements, at), base)),
            );
        }
        let mut moves = Vec::new();
        let mut first: Option<(Place, usize)> = None;
        for (&key, &base) in &arrays {
            let (outer, elements, at) = key;
            match first {
                Some(((o, e, start), target))
                    if (o, e) == (outer, elements) && at - start < elements.stride =>
                {
                    moves.push((base, target, at - start));
                }
                _ => first = Some((key, base)),
            }
        }
        for (from, target, by) in moves {
            let places: Vec<Location> = (self.evidence.range((from, 0)..(from + 1, 0)))
                .map(|(&place, _)| place)
                .collect();
            for (_, at) in places {
                if let Some(evidence) = self.evidence.remove(&(from, at)) {
                    self.evidence((target, at + by)).merge(&evidence);
                }
            }
        }
    }

    /// How the slot at the start of `base` is used. `None` if that does not say what it holds.
    fn shape(&self, base: usize) -> Option<Shape> {
        let evidence = self.evidence_at(&[base], 0);
        if evidence.is_text() {
            Some(Shape::Text)
        } else if self.base_numbers.contains_key(&Base::Data((base, 0))) {
            Some(Shape::Array)
        } else {
            let is_partial = !(evidence.read.is_empty() && evidence.written.is_empty());
            is_partial.then_some(Shape::Values)
        }
    }

    /// Those of `bases`, which may all stand for one slot, that use it in the same way.
    ///
    /// The slot itself comes first and counts most: a set of slots can have one too many, which was
    /// left on the stack by another path.
    fn agreeing(&self, bases: &[usize]) -> Vec<usize> {
        let shapes: Vec<_> = bases.iter().map(|&base| self.shape(base)).collect();
        let shape = shapes.iter().copied().flatten().next();
        (bases.iter().zip(shapes))
            .filter(|(_, found)| found.is_none() || *found == shape)
            .map(|(&base, _)| base)
            .collect()
    }

    /// The type of the mapping in the word at `at` behind `bases`, if there is one.
    fn mapping_type(&self, bases: &[usize], at: u64, depth: usize) -> Option<StorageType> {
        let elements = self.inner(bases, at, Base::Mapping);
        if elements.is_empty() || depth == 0 {
            return None;
        }
        let value = Box::new(self.element(&elements, depth - 1));
        Some(StorageType::Mapping(self.key_type(&elements), value))
    }

    /// The variables in the word at `at` behind `bases`, by place. Empty if nothing is known.
    fn variables(&self, bases: &[usize], at: u64, depth: usize) -> Vec<Field> {
        self.mapping_type(bases, at, depth).map_or_else(
            || self.values(bases, at, depth),
            |ty| {
                vec![Field {
                    word: 0,
                    byte: 0,
                    ty,
                }]
            },
        )
    }

    /// As [`Self::variables`], for a word that is not a mapping.
    fn values(&self, bases: &[usize], at: u64, depth: usize) -> Vec<Field> {
        if depth == 0 {
            return Vec::new();
        }
        let one = |ty| {
            vec![Field {
                word: 0,
                byte: 0,
                ty,
            }]
        };
        let is_known = |&base: &usize| {
            let mut places = self.recorded(base);
            places.any(|(place, _)| self.stride(base).map_or(place, |n| place % n) == at)
        };
        let found = if bases.iter().any(is_known) {
            self.evidence_at(bases, at).variables(self.is_solar)
        } else {
            Vec::new()
        };
        let is_text = matches!(found.as_slice(), [field] if field.ty == StorageType::Text);
        let elements = self.inner(bases, at, Base::Data);
        if !is_text && !self.members(&elements, depth - 1).is_empty() {
            return one(StorageType::Array(Box::new(
                self.element(&elements, depth - 1),
            )));
        }
        match self.fixed_type(bases, at, depth - 1) {
            Some(array) if !is_text => one(array),
            _ => found,
        }
    }

    /// The narrowest type that covers all keys: solc cleans each of them to the declared one, except for those of
    /// getters in old releases. Nothing but an `address` is taken for more than such a key, since every narrow
    /// number turns into a `uint256` key by itself.
    fn key_type(&self, bases: &[usize]) -> String {
        let keys: Vec<Key> = (bases.iter())
            .flat_map(|base| self.keys[base].iter().copied())
            .collect();
        if keys.contains(&Key::Text) {
            return "string".to_string();
        }
        let has_address = keys.contains(&Key::Value(20, false, false));
        // The largest size of each kind of value.
        let (mut unsigned, mut signed, mut left) = (None, None, None);
        for key in &keys {
            let (kind, size) = match *key {
                Key::Bool => (&mut unsigned, 0),
                Key::Value(size, true, _) => (&mut signed, size),
                Key::Value(size, _, true) => (&mut left, size),
                Key::Value(size, ..) => (&mut unsigned, size),
                Key::Literal(_) => continue,
                Key::Argument if self.has_raw_getters && has_address => continue,
                Key::Argument | Key::Full | Key::Text => return "uint256".to_string(),
            };
            *kind = (*kind).max(Some(size));
        }
        let (traits, size) = match (unsigned, signed, left) {
            (Some(0), None, None) => ("bool", 0),
            (Some(20), None, None) => ("address", 20),
            (Some(size), None, None) => ("uint", size),
            (_, Some(size), None) if unsigned.is_none_or(|other| other < size) => ("int", size),
            (None, None, Some(size)) => ("bytes", size),
            _ => return "uint256".to_string(),
        };
        let name = match traits {
            "bool" | "address" => traits.to_string(),
            "bytes" => format!("bytes{size}"),
            _ => format!("{traits}{}", 8 * u32::from(size)),
        };
        let is_key = |word: Word| {
            let bytes = word.to_be_bytes();
            let (high, low) = bytes.split_at(32 - usize::from(size));
            match traits {
                "bool" => word <= Word::ONE,
                "bytes" => bytes[usize::from(size)..].iter().all(|&byte| byte == 0),
                "int" if low[0] > 0x7f => high.iter().all(|&byte| byte == 0xff),
                _ => high.iter().all(|&byte| byte == 0),
            }
        };
        let fits = |key: &Key| !matches!(key, Key::Literal(word) if !is_key(*word));
        if keys.iter().all(fits) {
            name
        } else {
            "uint256".to_string()
        }
    }
}

fn literal_bytes(word: Word) -> Bytes {
    let bytes = word.to_be_bytes();
    std::array::from_fn(|i| Byte::Literal(bytes[31 - i]))
}

/// Whether solc could store this in the slot of a `string`: a short text and `2 * length`, or `2 * length + 1`.
fn is_text(bytes: &Bytes) -> bool {
    let Byte::Literal(len) = bytes[0] else {
        return true;
    };
    let unused = 32 - usize::from(len / 2).min(31);
    let is_zero = |byte: &Byte| !matches!(byte, Byte::Literal(1..));
    len % 2 == 1 || len < 64 && bytes[1..unused].iter().all(is_zero)
}

/// The size of the unsigned type with this largest value, 0 for `bool`.
fn largest(word: Word) -> Option<u8> {
    let size = (word.to_be_bytes().iter()).skip_while(|&&b| b == 0).count();
    match word.as_usize() {
        Some(1) => Some(0),
        _ if (word.to_be_bytes().iter().rev())
            .take(size)
            .any(|&b| b != 0xff) =>
        {
            None
        }
        _ => (1..32).contains(&size).then_some(size as u8),
    }
}

/// `2**(8 * n)` as `n`.
fn byte_shift(word: Word) -> Option<usize> {
    let bytes = word.to_be_bytes();
    let at = bytes.iter().position(|&b| b != 0)?;
    let is_power = bytes[at] == 1 && bytes[at + 1..].iter().all(|&b| b == 0);
    is_power.then_some(31 - at)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Machine {
    stack: Vec<Term>,
    memory: BTreeMap<usize, Term>,
    /// The words that this block stored last at addresses other than solc's scratch space, with
    /// their addresses. A text that is hashed as the key of a mapping is followed by the slot.
    appended: [Option<(Term, Term)>; 2],
    /// Indices that passed the check for an array of fixed size, with its length.
    checked: Vec<(Term, u64)>,
    /// Words of the calldata whose high bytes were found to be zero, and what is left of them.
    narrowed: BTreeMap<Term, Term>,
    /// Another contract was called or created. Until then, `RETURNDATASIZE` is zero.
    called: bool,
}

impl Machine {
    /// The words that a copy of this state holds.
    fn size(&self) -> usize {
        self.stack.len() + self.memory.len() + self.narrowed.len()
    }

    /// `index` was compared with the length of an array, which is a literal if the size is fixed.
    fn check(&mut self, index: Term, len: Option<u64>) {
        self.checked.retain(|&(known, _)| known != index);
        if let Some(len) = len {
            if self.checked.len() == MAX_CHECKED {
                self.checked.remove(0);
            }
            self.checked.push((index, len));
        }
    }

    /// Forget `len` bytes of memory from `to`. An address that is not known is that of an
    /// allocation, not of the words below `0x80` that solc reserves.
    fn clobber(&mut self, to: Option<usize>, len: Option<usize>) {
        match (to, len) {
            (_, Some(0)) => {}
            (Some(to), len) => {
                let end = len.map_or(usize::MAX, |len| to.saturating_add(len));
                self.memory.retain(|&at, _| at + 32 <= to || at >= end);
            }
            (None, _) => self.memory.retain(|&at, _| at < 0x80),
        }
    }

    /// What another contract, a hash, or a log gets from this memory. solc turns a `bool` into zero or one before
    /// that, so a byte of storage that is still as it was loaded is a number. A whole slot is not looked at,
    /// because assembly can pass on several variables at once.
    fn use_memory(&self, terms: &mut Terms, from: Term, len: Term) {
        if let (Some(from), Some(len)) = (terms.small(from), terms.small(len)) {
            for (_, &word) in self.memory.range(from..from + len) {
                if !matches!(terms.whole(word), Some(Source::Load(_) | Source::Shared(_))) {
                    terms.record_use(word, Use::Number);
                }
            }
        }
    }

    fn replace(&mut self, old: Term, new: Term) {
        for term in self.stack.iter_mut().chain(self.memory.values_mut()) {
            if *term == old {
                *term = new;
            }
        }
    }

    /// Merge `other` into this state. Returns whether that changed anything.
    fn join(&mut self, other: &Self, terms: &mut Terms) -> bool {
        let len = self.stack.len().min(other.stack.len());
        let mut is_changed = len < self.stack.len();
        self.stack.drain(..self.stack.len() - len);
        let others = &other.stack[other.stack.len() - len..];
        let mut merge = |term: &mut Term, other: Term| {
            let joined = terms.join(*term, other);
            is_changed |= joined != *term;
            *term = joined;
        };
        for (term, other) in self.stack.iter_mut().zip(others) {
            merge(term, *other);
        }
        let cells = self.memory.len();
        self.memory.retain(|at, term| {
            let other = other.memory.get(at);
            if let Some(other) = other {
                merge(term, *other);
            }
            other.is_some()
        });
        let checks = self.checked.len();
        (self.checked).retain(|check| other.checked.contains(check));
        let is_new_call = other.called && !self.called;
        self.called |= other.called;
        let narrowed = self.narrowed.len();
        (self.narrowed).retain(|raw, clean| other.narrowed.get(raw) == Some(clean));
        is_changed
            || is_new_call
            || self.memory.len() < cells
            || self.checked.len() < checks
            || self.narrowed.len() < narrowed
    }
}

enum Step {
    Next,
    Jump(Term, Option<Term>),
    Halt,
}

struct Program<'a> {
    code: &'a [u8],
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    /// PCs of the comparisons of an index with the length of an array.
    checks: HashSet<usize>,
    /// Where functions start. Those behind a jump table are not reached from PC 0.
    entries: Vec<usize>,
}

/// Whether the block at `pc` is where solc goes with an index that is out of bounds: `INVALID` before
/// solc 0.8, and `Panic(0x32)` since.
fn is_index_error(insns: &[Instruction], cfg: &ControlFlowGraph, mut pc: usize) -> bool {
    // The panic can be in a function, which is called with a return address.
    for _ in 0..3 {
        let Some(block) = cfg.blocks.get(&pc) else {
            return false;
        };
        let body = &insns[block.insn_start..block.insn_end];
        let body = match body {
            [first, rest @ ..] if first.opcode.byte == 0x5b => rest,
            _ => body,
        };
        let pushes = |value: &[u8]| {
            (body.iter()).any(|insn| insn.opcode.is_push() && insn.immediate.starts_with(value))
        };
        match body {
            [only] if only.opcode.byte == 0xfe => return true,
            // `revert(0, 0)`, with which solc's getters fail. If it is a `require` instead, the check
            // of the array itself follows and counts.
            [first, second, revert]
                if revert.opcode.byte == 0xfd
                    && [first, second].iter().all(|insn| {
                        insn.opcode.dup_depth().is_some()
                            || insn.imm_as_word32() == Some([0; 32])
                            || insn.opcode.byte == 0x5f
                    }) =>
            {
                return true;
            }
            [pushed @ .., target, jump]
                if jump.opcode.byte == 0x56
                    && target.opcode.is_push()
                    && pushed.iter().all(|insn| insn.opcode.is_push()) =>
            {
                let Some(target) = target.imm_as_word32() else {
                    return false;
                };
                let Some(target) = Word::from_be_bytes(target).as_usize() else {
                    return false;
                };
                pc = target;
            }
            _ => {
                return block.ends_with_revert
                    && pushes(&[0x4e, 0x48, 0x7b, 0x71])
                    && pushes(&[0x32]);
            }
        }
    }
    false
}

/// PCs of all `index < length` that are followed by a jump which fails if it does not hold.
fn index_checks(insns: &[Instruction], cfg: &ControlFlowGraph) -> HashSet<usize> {
    let mut checks = HashSet::new();
    for block in cfg.blocks.values() {
        let body = &insns[block.insn_start..block.insn_end];
        let [rest @ .., target, jump] = body else {
            continue;
        };
        if jump.opcode.byte != 0x57 || !target.opcode.is_push() {
            continue;
        }
        let negations = (rest.iter().rev())
            .take_while(|insn| insn.opcode.byte == 0x15)
            .count();
        let Some(compare) = rest[..rest.len() - negations].last() else {
            continue;
        };
        let failure = if negations % 2 == 0 {
            Some(block.end_pc)
        } else {
            (target.imm_as_word32()).and_then(|word| Word::from_be_bytes(word).as_usize())
        };
        if matches!(compare.opcode.byte, 0x10 | 0x11)
            && failure.is_some_and(|pc| is_index_error(insns, cfg, pc))
        {
            checks.insert(compare.pc);
        }
    }
    checks
}

impl Program<'_> {
    /// Follow all paths, as far as `budget` allows, and record the accesses in `terms`.
    ///
    /// States with the same innermost return addresses are merged, which keeps the callers of a
    /// function apart.
    fn run(&self, terms: &mut Terms, budget: &mut usize) {
        // PC, return addresses, and variant.
        type Context = (usize, Vec<(usize, usize)>, usize);
        let mut states: HashMap<Context, (Machine, usize)> = HashMap::new();
        // The contexts to visit. Those with the fewest visits come first, so that a budget that is
        // too small covers as many of them as possible.
        let mut work: BTreeSet<(usize, Context)> = BTreeSet::new();
        states.insert((0, Vec::new(), 0), (Machine::default(), 0));
        work.insert((0, (0, Vec::new(), 0)));
        let mut reached = HashSet::from([0]);
        let mut entries = self.entries.iter();
        let mut is_dispatcher = true;
        let mut called = false;
        loop {
            let Some((_, context)) = work.pop_first() else {
                let Some(&pc) = entries.find(|pc| !reached.contains(*pc)) else {
                    return;
                };
                // This is behind one of the jumps that could not be followed from the start. Solar jumps from
                // its dispatcher to each function. In other code, a call may hide in between.
                is_dispatcher = false;
                let machine = Machine {
                    called: called || !terms.is_solar,
                    ..Machine::default()
                };
                states.insert((pc, Vec::new(), 0), (machine, 0));
                work.insert((0, (pc, Vec::new(), 0)));
                continue;
            };
            let Some(block) = self.cfg.blocks.get(&context.0) else {
                continue;
            };
            let Some((state, visits)) = states.get_mut(&context) else {
                continue;
            };
            *visits += 1;
            reached.insert(context.0);
            let mut machine = state.clone();
            let cost = block.insn_end - block.insn_start + machine.size() / 8;
            let Some(rest) = budget.checked_sub(cost) else {
                *budget = 0;
                return;
            };
            *budget = rest;
            let mut next = vec![block.end_pc];
            let mut narrowed = Vec::new();
            let mut equal = None;
            for insn in &self.insns[block.insn_start..block.insn_end] {
                let step = self.step(terms, &mut machine, insn);
                if machine.stack.len() > MAX_STACK {
                    next.clear();
                    break;
                }
                match step {
                    Step::Next => {}
                    Step::Halt => {
                        next.clear();
                        break;
                    }
                    Step::Jump(target, condition) => {
                        let holds = match condition {
                            Some(condition) => terms.is_zero(condition).map(|is_zero| !is_zero),
                            None => Some(true),
                        };
                        if holds == Some(true) {
                            next.clear();
                        } else if let (None, Some(condition)) = (holds, condition) {
                            narrowed = terms.narrowed_if_zero(condition);
                            equal = terms.equality(condition);
                        }
                        if holds != Some(false) {
                            let targets = terms.one_of(target);
                            called |= is_dispatcher && targets.is_none() && machine.called;
                            let targets = targets.unwrap_or_default();
                            let targets = targets.intersection(&terms.targets);
                            next.extend(targets.map(|&pc| pc as usize));
                        }
                        break;
                    }
                }
            }
            let addresses: Vec<_> = (machine.stack.iter().rev().enumerate())
                .filter_map(|(depth, &term)| Some((depth, terms.small(term)?)))
                .filter(|(_, address)| self.cfg.valid_jumpdests.contains(address))
                .take(MAX_CONTEXT)
                .collect();
            machine.appended = [None; 2];
            // Code that is done with an index is the same for all of them.
            let stack = &machine.stack;
            machine.checked.retain(|(index, _)| stack.contains(index));
            let size = machine.size() / 8;
            // The first of the next blocks is where the condition was zero.
            let where_equal = equal.map(|(raw, clean, is_taken)| {
                let mut machine = machine.clone();
                machine.replace(raw, clean);
                (machine, is_taken)
            });
            let where_zero = (!narrowed.is_empty()).then(|| {
                let mut machine = machine.clone();
                for (raw, clean) in narrowed {
                    machine.replace(raw, clean);
                    if machine.narrowed.len() < MAX_NARROWED {
                        machine.narrowed.insert(raw, clean);
                    }
                }
                machine
            });
            for (number, pc) in next.into_iter().enumerate() {
                let known = (where_equal.as_ref())
                    .filter(|(_, is_taken)| *is_taken == (number > 0))
                    .map(|(machine, _)| machine);
                let machine = (where_zero.as_ref().filter(|_| number == 0))
                    .or(known)
                    .unwrap_or(&machine);
                // A visit pays for itself and the two ways that a branch has. A jump can have many
                // targets, and each may keep a state of its own.
                let extra = if number < 2 { 0 } else { size };
                let Some(rest) = budget.checked_sub(extra) else {
                    *budget = 0;
                    return;
                };
                *budget = rest;
                let mut context = (pc, addresses.clone(), 0);
                while context.2 < MAX_VARIANTS
                    && states
                        .get(&context)
                        .is_some_and(|(state, _)| state != machine)
                {
                    context.2 += 1;
                }
                match states.entry(context.clone()) {
                    Entry::Vacant(new) => {
                        new.insert((machine.clone(), 0));
                        work.insert((0, context));
                    }
                    Entry::Occupied(mut known) => {
                        let (state, visits) = known.get_mut();
                        if state.join(machine, terms) {
                            work.insert((*visits, context));
                        }
                    }
                }
            }
        }
    }

    fn step(&self, terms: &mut Terms, machine: &mut Machine, insn: &Instruction) -> Step {
        let op = insn.opcode;
        if op.is_push() {
            // Room for an immutable, which deployment fills in: solc pushes literals without
            // leading zeros.
            let is_immutable = op.byte == 0x7f && insn.immediate.first() == Some(&0);
            let word = insn.imm_as_word32().filter(|_| !is_immutable);
            let term = match word {
                Some(word) => terms.constant(Word::from_be_bytes(word)),
                None => terms.unknown(),
            };
            machine.stack.push(term);
            return Step::Next;
        }
        if let Some(depth) = op.dup_depth() {
            let at = machine.stack.len().checked_sub(depth.into());
            let term = at.map_or_else(|| terms.unknown(), |at| machine.stack[at]);
            machine.stack.push(term);
            return Step::Next;
        }
        if let Some((upper, lower)) = insn.swapped_depths() {
            if machine.stack.len() <= lower {
                let missing = lower + 1 - machine.stack.len();
                machine.stack.splice(0..0, vec![terms.unknown(); missing]);
            }
            let top = machine.stack.len() - 1;
            machine.stack.swap(top - upper, top - lower);
            return Step::Next;
        }
        let inputs: Vec<Term> = (0..op.inputs)
            .map(|_| machine.stack.pop().unwrap_or_else(|| terms.unknown()))
            .collect();
        machine.called |= may_return_data(op.byte);
        // Where the arguments for the memory that is read begin.
        let read = match op.byte {
            0x20 | 0xa0..=0xa4 | 0xf3 | 0xfd => Some(0),
            0xf0 | 0xf5 => Some(1),
            0xf4 | 0xfa => Some(2),
            0xf1 | 0xf2 => Some(3),
            _ => None,
        };
        if let Some(at) = read {
            machine.use_memory(terms, inputs[at], inputs[at + 1]);
        }
        let result = match (op.byte, inputs.as_slice()) {
            (0x00 | 0xf3 | 0xfd | 0xfe | 0xff, _) => return Step::Halt,
            (0x56, &[target]) => return Step::Jump(target, None),
            (0x57, &[target, condition]) => {
                terms.record_use(condition, Use::Truth);
                return Step::Jump(target, Some(condition));
            }
            (0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1c, &[a, b]) => {
                if self.checks.contains(&insn.pc) {
                    let (index, len) = if op.byte == 0x10 { (a, b) } else { (b, a) };
                    if terms.is_distinct(index) {
                        machine.check(index, terms.small(len).map(|len| len as u64));
                    }
                }
                let mut result = terms.binary(op.byte, a, b);
                if op.byte == 0x14
                    && let Some((raw, clean)) = terms.cleanup(a, b)
                {
                    result = terms.source(Source::Clean(raw, clean), 1);
                }
                // Nothing was added if the result is one of the operands, see `locate_element`.
                if op.byte == 0x01 && !machine.checked.is_empty() && result != a && result != b {
                    for (address, offset) in [(a, b), (b, a)] {
                        terms.record_element(result, address, offset, &machine.checked);
                    }
                }
                result
            }
            (0x15, &[value]) => match terms.is_zero(value) {
                Some(is_zero) => terms.constant(Word::from_bool(is_zero)),
                None => {
                    terms.record_use(value, Use::Truth);
                    let result = match terms.equality(value) {
                        Some((raw, clean, true)) => Source::Unclean(raw, clean),
                        Some((raw, clean, false)) => Source::Clean(raw, clean),
                        None => Source::Bool,
                    };
                    let result = terms.source(result, 1);
                    terms.cleaned.insert((value, result));
                    result
                }
            },
            (0x19, &[value]) => match terms.word(value).and_then(|w| Word::apply_unary(0x19, w)) {
                Some(word) => {
                    let operand = terms.word(value).unwrap_or(word);
                    match terms.filled.keeps(&[operand], word) {
                        true => terms.constant(word),
                        false => terms.unknown(),
                    }
                }
                None => terms.source(Source::Operation(0x19, value, value), 32),
            },
            (0x20, &[from, len]) => self.hash(terms, machine, from, len),
            (0x30 | 0x32 | 0x33 | 0x41 | 0xf0 | 0xf5, _) => terms.source(Source::Address, 20),
            (0x35, &[at]) => {
                let word = terms.source(Source::Input(at), 32);
                machine.narrowed.get(&word).copied().unwrap_or(word)
            }
            // Solar and code written by hand use it as a zero that costs less than `PUSH1 0`.
            (0x3d, _) if !machine.called => terms.constant(Word::ZERO),
            (0x51, &[from]) => {
                let known = terms.small(from).and_then(|at| machine.memory.get(&at));
                known.copied().unwrap_or_else(|| terms.unknown())
            }
            (0x52, &[address, value]) => {
                let to = terms.small(address);
                let usage = if to.is_some() {
                    Use::Spill
                } else {
                    Use::Number
                };
                terms.record_use(value, usage);
                machine.clobber(to, Some(32));
                match to {
                    Some(to) if machine.memory.len() < MAX_CELLS => {
                        machine.memory.insert(to, value);
                    }
                    _ => {}
                }
                if to.is_none_or(|to| to >= 0x80) {
                    machine.appended = [machine.appended[1], Some((address, value))];
                }
                return Step::Next;
            }
            (0x53, &[to, _]) => {
                machine.clobber(terms.small(to), Some(1));
                return Step::Next;
            }
            (0x39, &[to, from, len]) => {
                let (to, len) = (terms.small(to), terms.small(len));
                machine.clobber(to, len);
                // solc keeps constants that are used often behind the code.
                if let (Some(to), Some(from), Some(32)) = (to, terms.small(from), len)
                    && let Some(bytes) = self.code.get(from..from + 32)
                    && machine.memory.len() < MAX_CELLS
                {
                    let word = Word::from_be_bytes(std::array::from_fn(|i| bytes[i]));
                    machine.memory.insert(to, terms.constant(word));
                }
                return Step::Next;
            }
            (0x37 | 0x3e | 0x5e, &[to, _, len]) | (0x3c, &[_, to, _, len]) => {
                machine.clobber(terms.small(to), terms.small(len));
                return Step::Next;
            }
            (0x54, &[slot]) => match terms.locate_element(slot, &machine.checked) {
                Some(location) => {
                    terms.evidence(location);
                    terms.source(Source::Load(location), 32)
                }
                None => terms.unknown(),
            },
            (0x55, &[slot, value]) => {
                if let Some(location) = terms.locate_element(slot, &machine.checked) {
                    terms.record_store(location, value);
                }
                return Step::Next;
            }
            (0xf1 | 0xf2, &[.., to, len]) | (0xf4 | 0xfa, &[.., to, len]) => {
                let (to, len) = (terms.small(to), terms.small(len));
                machine.clobber(to, len);
                // Only the checks of Solar are read, see `narrowed_if_zero`. For others these words would take
                // room in memory and show nothing.
                if let (true, Some(to), Some(len)) = (terms.is_solar, to, len) {
                    for at in (0..len / 32).take(MAX_RETURNED_WORDS) {
                        if machine.memory.len() < MAX_CELLS {
                            let word = Source::Returned(insn.pc as u32, at as u32);
                            machine.memory.insert(to + 32 * at, terms.source(word, 32));
                        }
                    }
                }
                let target = terms.address(inputs[1]);
                terms.record_use(target, Use::Number);
                if let [_, _, value, _, _, _, _] = *inputs {
                    terms.record_use(value, Use::Number);
                }
                terms.source(Source::Bool, 1)
            }
            _ if op.is_unknown() || op.has_invalid_operand() => return Step::Halt,
            (0x50, _) => return Step::Next,
            (0x31 | 0x3b | 0x3f, &[account]) => {
                let account = terms.address(account);
                terms.record_use(account, Use::Number);
                terms.source(Source::Full, 32)
            }
            _ => {
                for &input in &inputs {
                    terms.record_use(input, Use::Number);
                }
                terms.source(Source::Full, 32)
            }
        };
        machine
            .stack
            .extend(std::iter::repeat_n(result, op.outputs.into()));
        Step::Next
    }

    /// `KECCAK256`, which gives the slots of the elements of mappings and arrays.
    fn hash(&self, terms: &mut Terms, machine: &Machine, from: Term, len: Term) -> Term {
        let (from, len) = (terms.small(from), terms.small(len));
        let cell = |at: usize| machine.memory.get(&at).copied();
        let found = match (from, len) {
            (Some(from), Some(0x20)) => cell(from).and_then(|slot| {
                let slot = terms.locate(slot)?;
                let base = terms.base(Base::Data(slot));
                Some(terms.source(Source::Hash(base), 32))
            }),
            (Some(from), Some(0x40)) => cell(from + 32).and_then(|slot| match cell(from) {
                Some(key) => terms.mapping_with_value_key(key, slot),
                None => {
                    let key = terms.unknown();
                    terms.mapping_with_value_key(key, slot)
                }
            }),
            _ => match machine.appended {
                [before, Some((address, slot))] => {
                    // A text ends at an address that depends on its length. Otherwise another word
                    // right before the slot is the key, unless it is a literal text.
                    let ends_text = matches!(terms.whole(address), Some(Source::Operation(0x01, x, y))
                        if terms.word(x).is_none() && terms.word(y).is_none());
                    match before.filter(|(_, key)| !ends_text && terms.word(*key).is_none()) {
                        Some((_, key)) => terms.mapping_with_value_key(key, slot),
                        None => terms.mapping(Key::Text, slot),
                    }
                }
                _ => None,
            },
        };
        found.unwrap_or_else(|| terms.source(Source::Full, 32))
    }
}

/// The types of the storage variables of `analysis`, as far as `code` shows them. `code` is the
/// runtime that `analysis` describes.
pub(super) fn storage_types(code: &[u8], analysis: &ContractAnalysis) -> StorageTypes {
    storage_types_within(code, analysis, &mut { MAX_WORK })
}

fn storage_types_within(
    code: &[u8],
    analysis: &ContractAnalysis,
    budget: &mut usize,
) -> StorageTypes {
    let mut types = StorageTypes::default();
    if analysis.symbolic.storage_slots.is_empty() {
        return types;
    }
    let Some(compiler) = Compiler::of(code, analysis) else {
        return types;
    };
    let insns = disassemble(code.get(..analysis.exec_len).unwrap_or(code));
    let cfg = ControlFlowGraph::build(&insns);
    let program = Program {
        code,
        insns: &insns,
        cfg: &cfg,
        checks: index_checks(&insns, &cfg),
        entries: (analysis.dispatch.functions.iter())
            .map(|function| function.entry_pc)
            .collect(),
    };
    let slots = (analysis.symbolic.storage_slots.iter())
        .filter_map(|slot| u64::from_str_radix(slot.slot.strip_prefix("0x")?, 16).ok());
    let targets = cfg.valid_jumpdests.iter().map(|&pc| pc as u64).collect();
    let mut terms = Terms::new(slots, targets, compiler.is_solar);
    terms.filled = Filled::of(&insns);
    terms.has_raw_getters = !compiler.is_solar && is_before_0_4_7(analysis, &insns);
    program.run(&mut terms, budget);
    terms.join_members();

    let mut slots: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (number, base) in terms.bases.iter().enumerate() {
        match *base {
            Base::Slot(slot) => slots.entry(slot).or_default().insert(0, number),
            Base::OneOf(choice) => {
                for &slot in &terms.choices[choice as usize] {
                    slots.entry(slot).or_default().push(number);
                }
            }
            _ => {}
        }
    }
    for (slot, bases) in slots {
        let mapping = terms.mapping_type(&bases, 0, MAX_TYPE_DEPTH);
        let values = terms.values(&terms.agreeing(&bases), 0, MAX_TYPE_DEPTH);
        terms.spend(1 + values.len());
        // What was found for this slot may be a part of its type. It and the slots behind it stay words.
        if terms.type_work.get() == 0 {
            break;
        }
        if let Some(ty) = mapping {
            types.mappings.insert(slot, ty);
        }
        if !values.is_empty() {
            types.values.insert(slot, values);
        }
    }
    drop_contradictions(&mut types, analysis);
    types
}

/// Whether solc before 0.4.7 can have built this. That release was the first to append metadata, and the first
/// to clean the arguments of getters. Without metadata, an instruction that the older ones do not know says no.
fn is_before_0_4_7(analysis: &ContractAnalysis, insns: &[Instruction]) -> bool {
    // Shifts, `EXTCODEHASH` and the size of returned data, what came with and after `CHAINID`, `PUSH0` and its
    // neighbors, `CREATE2`, `STATICCALL`, and `REVERT`.
    let is_newer = |op| matches!(op, 0x1b..=0x1d | 0x3d..=0x3f | 0x46..=0x4a | 0x5c..=0x5f | 0xf5 | 0xfa | 0xfd);
    analysis.metadata.is_none() && !insns.iter().any(|insn| is_newer(insn.opcode.byte))
}

/// Declare only the first element of an array if it would cover a variable of another kind, or a part of
/// another array.
fn drop_contradictions(types: &mut StorageTypes, analysis: &ContractAnalysis) {
    let mut others: BTreeMap<u64, StorageType> = BTreeMap::new();
    for found in &analysis.symbolic.storage_slots {
        let digits = found.slot.strip_prefix("0x").unwrap_or_default();
        let Ok(slot) = u64::from_str_radix(digits, 16) else {
            continue;
        };
        if found.is_mapping {
            let word = || Box::new(StorageType::word());
            others.insert(slot, StorageType::Mapping(String::new(), word()));
        } else if let Some([field, ..]) = types.values.get(&slot).map(Vec::as_slice) {
            others.entry(slot).or_insert_with(|| field.ty.clone());
        }
    }
    for (&slot, fields) in &mut types.values {
        let [Field { ty: array, .. }] = fields.as_slice() else {
            continue;
        };
        let StorageType::Fixed(element, _) = array else {
            continue;
        };
        let end = slot.saturating_add(array.slots());
        let mut covered = others.range(slot.saturating_add(1)..end);
        let is_contradicted = covered.any(|(&other, ty)| match ty {
            // Elements at a known index look like variables of their own.
            StorageType::Value(..) => false,
            StorageType::Fixed(..) => other.saturating_add(ty.slots()) > end,
            _ => (array.at(other - slot))
                .is_some_and(|own| std::mem::discriminant(own) != std::mem::discriminant(ty)),
        });
        if is_contradicted {
            *fields = match &**element {
                StorageType::Struct(members) => {
                    let first = members.iter().filter(|field| field.word == 0);
                    first.cloned().collect()
                }
                element => vec![Field {
                    word: 0,
                    byte: 0,
                    ty: element.clone(),
                }],
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_bytecode;

    /// `body` behind the first instructions of a contract from solc.
    fn contract(body: &[u8]) -> Vec<u8> {
        [&[0x60, 0x80, 0x60, 0x40, 0x52][..], body].concat()
    }

    /// `if (sload(slot) & 0xff == 0) sstore(slot, 0)` for each slot, one after the other.
    fn flags(count: u8) -> Vec<u8> {
        let mut body = Vec::new();
        for slot in 0..count {
            let end = (5 + body.len() + 14) as u16;
            body.extend([0x60, slot, 0x54, 0x60, 0xff, 0x16, 0x61]);
            body.extend(end.to_be_bytes());
            body.extend([0x57, 0x5f, 0x60, slot, 0x55, 0x5b]);
        }
        contract(&body)
    }

    #[test]
    fn a_small_budget_covers_what_it_reaches() {
        let code = flags(60);
        let analysis = analyze_bytecode(&code).0;
        let mut budget = MAX_WORK;
        let all = storage_types_within(&code, &analysis, &mut budget).values;
        assert_eq!(all.len(), 60);
        assert!(budget > MAX_WORK / 2, "{budget}");

        let some = storage_types_within(&code, &analysis, &mut { 200 }).values;
        assert!((1..60).contains(&some.len()), "{}", some.len());
        for (slot, fields) in some {
            assert_eq!(fields[0].ty, StorageType::Value("bool".to_string(), 1));
            assert_eq!(all[&slot], fields);
        }
        assert!(
            storage_types_within(&code, &analysis, &mut { 0 })
                .values
                .is_empty()
        );
    }

    /// 100 jumps, each to any of `targets` places, with 100 words in memory. Each jump leaves an
    /// address of its own on the stack, so that every place keeps one state per jump.
    fn jumps(targets: usize) -> Vec<u8> {
        let push = |value: usize| [&[0x61][..], &(value as u16).to_be_bytes()].concat();
        // PUSH0, SLOAD, POP: something to find.
        let mut body = vec![0x5f, 0x54, 0x50];
        for word in 0..100 {
            // CALLER, PUSH2 0xa0 + 32 * word, MSTORE
            body.extend([&[0x33][..], &push(0xa0 + 32 * word), &[0x52]].concat());
        }
        let first = 5 + body.len() + 14 * targets + 13 * 100 + 2;
        for target in 0..targets {
            // if (msg.sender.balance == 0) mstore(0x80, target)
            let end = push(5 + body.len() + 13);
            let store = [&push(first + 3 * target)[..], &[0x60, 0x80, 0x52]].concat();
            body.extend([&[0x33, 0x31][..], &end, &[0x57], &store, &[0x5b, 0x5b]].concat());
        }
        for _ in 0..100 {
            // JUMPDEST; if (msg.sender == 0) { push here; goto mload(0x80) }
            let here = 5 + body.len();
            let go = [&push(here)[..], &[0x60, 0x80, 0x51, 0x56]].concat();
            body.extend([&[0x5b, 0x33][..], &push(here + 13), &[0x57], &go].concat());
        }
        body.extend([0x5b, 0x00]);
        body.extend([0x5b, 0x50, 0x00].repeat(targets));
        contract(&body)
    }

    #[test]
    fn a_jump_pays_for_the_state_that_each_target_keeps() {
        let spent = |targets| {
            let code = jumps(targets);
            let analysis = analyze_bytecode(&code).0;
            let mut budget = MAX_WORK;
            storage_types_within(&code, &analysis, &mut budget);
            assert!(budget > 0);
            MAX_WORK - budget
        };
        let (few, many) = (spent(2), spent(40));
        // Each state is paid for when it is kept and again when it is visited.
        let kept = 100 * (40 - 2);
        assert!(many - few > 2 * kept * (100 / 8), "{few}, {many}");
    }

    /// Every value that a loop computes is new, but it stops at the budget, and a value that is
    /// nested without end becomes just some word.
    #[test]
    fn loops_that_never_settle_end() {
        // PUSH0, JUMPDEST, PUSH1 1, ADD, DUP1, SLOAD, XOR, DUP1, PUSH0, SSTORE, PUSH1 6, JUMP
        let body = [
            0x5f, 0x5b, 0x60, 1, 0x01, 0x80, 0x54, 0x18, 0x80, 0x5f, 0x55, 0x60, 6, 0x56,
        ];
        let code = contract(&body);
        let analysis = analyze_bytecode(&code).0;
        let mut budget = MAX_WORK;
        storage_types_within(&code, &analysis, &mut budget);
        assert!(budget > MAX_WORK / 2, "{budget}");
    }

    fn terms() -> Terms {
        Terms::new(0..4, BTreeSet::new(), false)
    }

    /// Behind a jump table that is not followed, a call was made if one was made in front of the table.
    #[test]
    fn functions_that_are_not_reached_run_after_the_dispatcher() {
        // Seven zeros, `op`, and POP. Jumps to an address in the calldata, or behind the next `len` bytes.
        let act = |op: u8| [&[0x5f; 7][..], &[op, 0x50]].concat();
        let table = || vec![0x5f, 0x35, 0x56];
        // JUMPDEST, RETURNDATASIZE, SLOAD, POP, STOP
        let entry = [0x5b, 0x3d, 0x54, 0x50, 0x00];
        let reads = |is_solar: bool, code: &[&[u8]], entries: &[usize]| {
            let start = |part: usize| 5 + code[..part].iter().map(|part| part.len()).sum::<usize>();
            let bytes = contract(&code.concat());
            let insns = disassemble(&bytes);
            let cfg = ControlFlowGraph::build(&insns);
            let program = Program {
                code: &bytes,
                insns: &insns,
                cfg: &cfg,
                checks: HashSet::new(),
                entries: entries.iter().map(|&part| start(part)).collect(),
            };
            let targets = cfg.valid_jumpdests.iter().map(|&pc| pc as u64).collect();
            let mut terms = Terms::new(0..4, targets, is_solar);
            program.run(&mut terms, &mut { MAX_WORK });
            !terms.evidence.is_empty()
        };
        let reads_slot = |code: &[&[u8]], entries: &[usize]| reads(true, code, entries);
        // Only of Solar it is known that nothing else runs in between.
        assert!(reads_slot(&[&table(), &entry], &[1]));
        assert!(!reads(false, &[&table(), &entry], &[1]));
        for (op, is_call) in [(0xf1, true), (0xf0, true), (0x14, false)] {
            assert_eq!(
                reads_slot(&[&act(op), &table(), &entry], &[2]),
                !is_call,
                "{op:x}"
            );
            // One of two ways to the table has the call: CALLER PUSH1 PC JUMPI, then a JUMPDEST.
            let past = [0x33, 0x60, 5 + 4 + 9, 0x57];
            let table_there = [&[0x5b][..], &table()].concat();
            assert_eq!(
                reads_slot(&[&past, &act(op), &table_there, &entry], &[3]),
                !is_call,
                "{op:x}"
            );
            // Another function that has the call, reached from the start or by its entry.
            let function = [&[0x5b][..], &act(op), &[0x00]].concat();
            let past = [0x33, 0x60, 5 + 4 + 3, 0x57];
            assert!(reads_slot(&[&past, &table(), &function, &entry], &[3]));
            // The same with a jump that is followed, to a JUMPDEST and STOP.
            let function = [&[0x5b][..], &act(op), &[0x60, 25, 0x56, 0x5b, 0x00]].concat();
            assert!(reads_slot(&[&past, &table(), &function, &entry], &[3]));
            let function = [&[0x5b][..], &act(op), &table()].concat();
            assert!(reads_slot(&[&table(), &function, &entry], &[1, 2]));
        }
    }

    /// Looking for the old value of a slot in a new one stops at a limit, and then assumes the worst.
    #[test]
    fn a_value_with_too_many_parts_is_not_a_whole_write() {
        let mut terms = terms();
        let slot = terms.constant(Word::ZERO);
        let mut inputs = Vec::new();
        for at in 0..2 * MAX_PARTS as u128 {
            let at = terms.constant(Word::new(at));
            inputs.push(terms.source(Source::Input(at), 32));
        }
        let mut join = |inputs: &[Term]| {
            let mut layer = inputs.to_vec();
            while layer.len() > 1 {
                let pairs = layer.chunks(2);
                layer = pairs
                    .map(|pair| terms.binary(0x18, pair[0], pair[1]))
                    .collect();
            }
            layer[0]
        };
        let (few, many) = (join(&inputs[..8]), join(&inputs));
        let location = terms.locate(slot).unwrap();
        assert!(!terms.keeps_part_of(few, location));
        assert!(terms.keeps_part_of(many, location));
        terms.record_store(location, many);
        assert!(!terms.evidence[&location].written_whole);
        terms.record_store(location, few);
        assert!(terms.evidence[&location].written_whole);
    }

    /// Bytes only move or vanish in shifts and masks, whatever instructions spell them.
    #[test]
    fn spellings_of_a_shift_are_the_same_word() {
        let mut terms = terms();
        let slot = terms.constant(Word::ZERO);
        let location = terms.locate(slot).unwrap();
        let word = terms.source(Source::Load(location), 32);
        let (bits, factor) = (
            terms.constant(Word::new(16)),
            terms.constant(Word::new(1 << 16)),
        );
        let shifted = terms.binary(0x1c, bits, word);
        assert_eq!(terms.binary(0x04, word, factor), shifted);
        let back = terms.binary(0x1b, bits, shifted);
        assert_eq!(terms.binary(0x02, factor, shifted), back);
        assert_ne!(back, word);
        // Clearing the lowest two bytes gives the same.
        let mask = Word::apply_unary(0x19, Word::new(0xffff)).unwrap();
        let mask = terms.constant(mask);
        assert_eq!(terms.binary(0x16, mask, word), back);
    }

    #[test]
    fn a_path_ends_where_the_stack_overflows() {
        // One word is below the copies, and the test of the flag takes two more.
        let most = MAX_STACK - 3;
        for (copies, is_flag) in [(0, true), (most, true), (most + 1, false), (5_000, false)] {
            // PUSH0, SLOAD, copies, `if (sload(0) & 0xff == 0) {}`
            let test = [0x5f, 0x54, 0x60, 0xff, 0x16, 0x15, 0x00];
            let code = contract(&[&[0x5f, 0x54][..], &vec![0x80; copies], &test].concat());
            let analysis = analyze_bytecode(&code).0;
            let found = storage_types(&code, &analysis).values;
            let flag = StorageType::Value("bool".to_string(), 1);
            let has_flag = found[&0].iter().any(|field| field.ty == flag);
            assert_eq!(has_flag, is_flag, "{copies} copies: {found:?}");
        }
    }

    /// If one path called another contract, the merged state did, and it has to be visited again.
    #[test]
    fn a_call_on_one_path_counts_for_the_merged_state() {
        let mut terms = terms();
        for (one, other) in [(false, true), (true, false), (true, true), (false, false)] {
            let path = |called| Machine {
                called,
                ..Machine::default()
            };
            let mut merged = path(one);
            assert_eq!(merged.join(&path(other), &mut terms), other && !one);
            assert_eq!(merged.called, one || other);
        }
    }

    /// Every new set of literals is kept until the end, so there is a limit. Those that are known still
    /// count behind it.
    #[test]
    fn sets_of_literals_are_limited() {
        let mut terms = terms();
        let numbers = 2 * MAX_CHOICE_SETS as u128;
        let numbers: Vec<Term> = (0..numbers).map(|n| terms.constant(Word::new(n))).collect();
        let first = terms.join(numbers[0], numbers[1]);
        let sets: BTreeSet<Term> = (numbers.windows(2))
            .map(|pair| terms.join(pair[0], pair[1]))
            .collect();
        assert_eq!(terms.choices.len(), MAX_CHOICE_SETS);
        assert_eq!(
            sets.len(),
            MAX_CHOICE_SETS + 1,
            "the sets, and one unknown word"
        );
        assert!(sets.contains(&terms.unknown()));
        assert_eq!(terms.join(numbers[1], numbers[0]), first);
    }

    /// `mapping(address => S)` in each of `slots` slots, where `S` has `outer` mappings to structs with `inner`
    /// mappings to structs of two words. All of them share the code that reads the innermost word.
    fn mappings_that_share_code(slots: usize, outer: u8, inner: u8) -> Vec<u8> {
        const START: usize = 5;
        const SLOT_LEN: usize = 18;
        let push2 = |number: usize| [0x61, (number >> 8) as u8, number as u8];
        let mut body = vec![0x33, 0x5f, 0x52]; // mstore(0, caller)
        let end = START + body.len() + slots * SLOT_LEN;
        for _ in 0..slots {
            // JUMPDEST; mstore(32, its address); sload(keccak256(0, 64)); if callvalue: go to the end
            let slot = push2(START + body.len());
            body.extend([&[0x5b][..], &slot, &[0x60, 0x20, 0x52]].concat());
            body.extend([0x60, 0x40, 0x5f, 0x20, 0x54, 0x50]);
            body.extend([&[0x34][..], &push2(end), &[0x57]].concat());
        }
        body.extend([0x5b, 0x60, 0x40, 0x5f, 0x20]);
        let value = |word| {
            [
                0x80, 0x60, word, 1, 0x60, 0x20, 0x52, 0x60, 0x40, 0x5f, 0x20,
            ]
        };
        for outer in 0..outer {
            body.extend(value(outer));
            for inner in 0..inner {
                body.extend(value(inner));
                body.extend([0x60, 1, 0x01, 0x54, 0x50]);
            }
            body.push(0x50);
        }
        contract(&body)
    }

    /// Slots that share code have the same type, and it is built and printed for each of them. So there is a
    /// limit, and a slot behind it has no type rather than a part of one.
    #[test]
    fn a_type_is_complete_or_missing() {
        let types = |slots, outer, inner| {
            let code = mappings_that_share_code(slots, outer, inner);
            storage_types(&code, &analyze_bytecode(&code).0).mappings
        };
        let few = types(2, 40, 20);
        assert_eq!(few.len(), 2);
        let ty = few.values().next().expect("a type");
        assert!(ty.fields() > 2 * 40 * 20, "{}", ty.fields());
        let many = types(64, 40, 20);
        assert!((1..64).contains(&many.len()), "{}", many.len());
        assert!(many.values().all(|other| other == ty));
        assert!(many.len() * ty.fields() < MAX_TYPE_WORK);
        // Small types of many slots are no reason to stop.
        assert_eq!(types(64, 2, 2).len(), 64);
    }

    impl StorageType {
        /// The number of members of all structs in it.
        fn fields(&self) -> usize {
            match self {
                Self::Value(..) | Self::Text => 0,
                Self::Mapping(_, inner) | Self::Array(inner) | Self::Fixed(inner, _) => {
                    inner.fields()
                }
                Self::Struct(fields) => {
                    fields.len() + fields.iter().map(|field| field.ty.fields()).sum::<usize>()
                }
            }
        }
    }
}
