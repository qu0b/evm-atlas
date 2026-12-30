//! Types of results and storage variables in code from Vyper, read from where values come from and what
//! they are used for.
//!
//! Vyper returns words as they are, so the code that encodes a result says nothing about its type.
//! But each value has one static type, and a narrow value is checked where it enters the contract:
//! an argument of type `address` is followed by `if x >> 160 != 0: revert`, and an argument without
//! such a check uses the whole word. Making a value wider takes no code, making it narrower always
//! does. So a variable has the type of the values that are written to it, and a result the type of
//! the variable that it is loaded from.
//!
//! Only numbers are compared by size: `uint256` with `LT` and `GT`, all others with `SLT` and `SGT`, also
//! those without a sign. The compiler checks an index with `LT`, whatever its type is.
//!
//! Each function is run from its entry with an empty stack, following both sides of every branch
//! that is not decided. A word is described by its [`Origin`]s. What is written to storage and what
//! is checked is collected for the whole contract, and the types are worked out at the end. A type
//! that the code does not show, such as that of a constant, is not claimed.

use super::returns::{UNKNOWN, needs_a_word};
use super::storage_types::{Field, StorageType, StorageTypes};
use crate::ContractAnalysis;
use crate::cfg::ControlFlowGraph;
use crate::disasm::{Instruction, disassemble};
use crate::selector::FunctionEntry;
use crate::selector::word::Word;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Deref;
use std::rc::Rc;

/// Instructions evaluated per contract and per function. Entering a block costs extra for its state.
const MAX_CONTRACT_WORK: usize = 1_200_000;
const MAX_FUNCTION_WORK: usize = 40_000;
/// Origins of one word that are told apart.
const MAX_ORIGINS: usize = 6;
/// Memory words tracked per path.
const MAX_CELLS: usize = 256;
/// Largest number of returned words that are declared one by one.
const MAX_RETURNED_WORDS: usize = 32;
/// Return addresses on the stack that keep the states of a block apart.
const MAX_CONTEXT: usize = 6;
/// Different states of a block in one context that are kept apart before 0.3.0, whose loops over the
/// saved variables of an internal function have to be followed round by round.
const MAX_VARIANTS: usize = 12;
const MAX_STACK: usize = 1024;
/// Checks that are joined into one condition, one for each argument.
const MAX_JOINED: usize = 32;
/// Depth of nested mappings and structs, and words of one struct.
const MAX_TYPE_DEPTH: usize = 6;
const MAX_STRUCT_WORDS: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Bool,
    Address,
    Uint(u16),
    Int(u16),
    /// The number of leading bytes that are used.
    Bytes(u16),
    /// All 256 bits: `uint256`, `int256`, or `bytes32`.
    Full,
}

impl Kind {
    fn uint(bits: usize) -> Option<Self> {
        match bits {
            1 => Some(Self::Bool),
            160 => Some(Self::Address),
            8..=248 if bits.is_multiple_of(8) => Some(Self::Uint(bits as u16)),
            _ => None,
        }
    }

    fn int(bits: usize) -> Option<Self> {
        let is_type = (8..=248).contains(&bits) && bits.is_multiple_of(8);
        is_type.then_some(Self::Int(bits as u16))
    }

    fn name(self) -> String {
        match self {
            Self::Bool => "bool".to_string(),
            Self::Address => "address".to_string(),
            Self::Uint(bits) => format!("uint{bits}"),
            Self::Int(bits) => format!("int{bits}"),
            Self::Bytes(len) => format!("bytes{len}"),
            Self::Full => "uint256".to_string(),
        }
    }

    /// Whether the literal `word` can be a value of this type.
    fn has(self, word: Word) -> bool {
        let is_below = |bits: u16| {
            Word::apply(0x1c, Word::new(bits.into()), word).is_none_or(|rest| rest == Word::ZERO)
        };
        match self {
            Self::Bool => word <= Word::ONE,
            Self::Address => is_below(160),
            Self::Uint(bits) => is_below(bits),
            Self::Int(_) | Self::Bytes(_) | Self::Full => true,
        }
    }
}

/// Number of a [`Place`].
type PlaceId = u32;

/// Where a variable is. Elements of one mapping or array share a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Place {
    Slot(Word),
    /// `keccak256(slot . key)`, the elements of a mapping.
    Hashed(PlaceId),
    /// `keccak256(slot)`, where releases before 0.3.0 keep structs and arrays.
    Area(PlaceId),
    Element(PlaceId),
    /// A number of words behind another place.
    Behind(PlaceId, u64),
    /// An immutable, which deployment puts behind the code.
    Code(usize),
    /// A constant that is as wide as an address. It has the same type wherever it is used.
    Constant(Word),
}

/// Where a word comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Origin {
    Kind(Kind),
    /// A copy of a word that was checked to be of a type, or converted to it: its number in [`Program::copies`].
    Copy(u32),
    Literal(Word),
    Variable(PlaceId),
    /// The argument of the function with this number, at this offset in the calldata.
    Argument(usize, usize),
    /// A word that a call returned, by the PC of the call.
    Output(usize, usize),
    /// The result of the arithmetic at this PC.
    Sum(usize),
    Unknown,
}

impl Origin {
    /// Whether a word from here can be anything, so that Vyper checks it before its first use if its type is
    /// narrow. It only checks any other word when it converts it.
    fn is_input(self) -> bool {
        matches!(self, Self::Argument(..) | Self::Output(..) | Self::Sum(_))
    }
}

/// Different origins in order. Nearly always there is one, which needs no allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origins {
    One([Origin; 1]),
    More(Rc<[Origin]>),
}

impl Default for Origins {
    fn default() -> Self {
        Self::One([Origin::Unknown])
    }
}

impl Deref for Origins {
    type Target = [Origin];

    fn deref(&self) -> &[Origin] {
        match self {
            Self::One(origin) => origin,
            Self::More(origins) => origins,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Value {
    origins: Origins,
    word: Option<Word>,
    /// What this addresses if it is a slot.
    place: Option<PlaceId>,
    /// If this is zero, or not zero if the flag is set, the origins are of that type.
    test: Option<(Origin, Kind, bool)>,
    /// If this is zero, each of these origins is of that type: `a >> 160 | b >> 8`, as Vyper 0.5.0 joins all
    /// checks of a function with Venom.
    joined: Option<Rc<[(Origin, Kind)]>>,
    /// This says whether the word from there is negative.
    sign_of: Option<Origin>,
    rounding: Rounding,
    /// This is `x ^ y`, or that times a flag, which is how `min` and `max` start.
    choice: Option<Choice>,
}

/// The two words of `y ^ (x ^ y) * flag`, which is one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Choice {
    of: Rc<[Origins; 2]>,
    /// The flag is in it already.
    is_made: bool,
}

/// Whether this is a length in whole words, as only that of a text has to be computed. The length of
/// an array is a multiple of the size of its elements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Rounding {
    #[default]
    None,
    /// `x % 32`
    Remainder,
    /// `x - y % 32` or `x & ~31`, and a sum with it.
    Rounded,
}

impl Value {
    fn of(origin: Origin) -> Self {
        Self {
            origins: Origins::One([origin]),
            ..Self::default()
        }
    }

    fn unknown() -> Self {
        Self::default()
    }

    fn literal(word: Word) -> Self {
        Self {
            word: Some(word),
            ..Self::of(Origin::Literal(word))
        }
    }

    fn small(&self) -> Option<usize> {
        self.word?.as_usize().filter(|&n| n < 1 << 31)
    }

    /// The only origin, if there is just one.
    fn origin(&self) -> Option<Origin> {
        match self.origins[..] {
            [origin] => Some(origin),
            _ => None,
        }
    }

    /// Whether this is an address that the EVM provides.
    fn is_address(&self) -> bool {
        self.origin() == Some(Origin::Kind(Kind::Address))
    }

    /// This word without what is only true for one path. Returns whether that changed anything.
    fn join(&mut self, other: &Self) -> bool {
        if self == other {
            return false;
        }
        let before = self.clone();
        self.origins = united(&self.origins, &other.origins);
        if self.word != other.word {
            self.word = None;
        }
        if self.place != other.place {
            self.place = None;
        }
        if self.test != other.test {
            self.test = None;
        }
        if self.joined != other.joined {
            self.joined = None;
        }
        if self.sign_of != other.sign_of {
            self.sign_of = None;
        }
        if self.rounding != other.rounding {
            self.rounding = Rounding::None;
        }
        if self.choice != other.choice {
            self.choice = None;
        }
        *self != before
    }
}

fn united(a: &Origins, b: &Origins) -> Origins {
    if a == b {
        return a.clone();
    }
    let all: BTreeSet<Origin> = a.iter().chain(b.iter()).copied().collect();
    if all.len() > MAX_ORIGINS {
        return Origins::default();
    }
    Origins::More(all.into_iter().collect())
}

/// What the code does with a variable, an argument, or a result.
#[derive(Debug, Default)]
struct Facts {
    /// Where the values that are written to it come from.
    sources: BTreeSet<Origin>,
    checks: BTreeSet<Kind>,
    /// A copy was found to be of a type of its own, so `checks` can be those of the copy.
    has_other_copy: bool,
    /// Used as an account, or compared with one.
    is_account: bool,
    /// Used in signed arithmetic, or checked in a way that is not understood.
    is_odd: bool,
    /// Added, subtracted, or multiplied, which has to be followed by a check for narrow types.
    is_sum: bool,
    /// The instruction that this is the result of.
    op: u8,
    /// Checked for whether it is too large for 256 bits.
    is_whole: bool,
    /// What this is the first operand of, if it is a quotient.
    dividend: Option<Origin>,
    /// Compared by size with `LT` or `GT`.
    is_ordered: bool,
    /// Compared by size with `SLT` or `SGT`.
    is_ordered_with_sign: bool,
}

impl Facts {
    /// Whether the sum from `origin` can be the counter of a loop, which is a sum of itself and a literal. The
    /// compiler knows that it fits, so there is no check. It leaves out no other one: `unsafe_add` of a narrow type
    /// is followed by `% 2**64`.
    fn may_count(&self, origin: Origin) -> bool {
        let is_value = |source: &Origin| !matches!(source, Origin::Literal(_) | Origin::Sum(_));
        self.sources.contains(&origin) || !self.sources.iter().any(is_value)
    }

    /// The type of a variable, `found` from its sources, after what comparisons say about it: a flag, an
    /// account, or bytes that were converted to a number look like one from then on.
    fn compared(&self, found: Finding) -> Finding {
        let is_number = self.is_ordered || self.is_ordered_with_sign;
        match found {
            // A counter that starts with `convert(x, uint256)` can be wider than `x`.
            Finding::Known(kind) if self.is_sum && kind != Kind::Full => Finding::Unclear,
            Finding::Known(Kind::Address) if self.is_ordered_with_sign && !self.is_ordered => {
                Finding::Known(Kind::Uint(160))
            }
            Finding::Known(Kind::Bool | Kind::Address | Kind::Bytes(_)) if is_number => {
                Finding::Unclear
            }
            found => found,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Machine {
    stack: Vec<Value>,
    memory: BTreeMap<usize, Value>,
}

impl Machine {
    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or_else(Value::unknown)
    }

    fn store(&mut self, at: usize, value: Value) {
        self.clobber(at, 32);
        if self.memory.len() < MAX_CELLS {
            self.memory.insert(at, value);
        }
    }

    fn clobber(&mut self, at: usize, len: usize) {
        let end = at.saturating_add(len);
        let start = at.saturating_sub(31);
        let cells: Vec<usize> = (self.memory.range(start..end.max(start)))
            .map(|(&cell, _)| cell)
            .collect();
        for cell in cells {
            self.memory.remove(&cell);
        }
    }

    fn load(&self, at: Option<usize>) -> Value {
        let known = at.and_then(|at| self.memory.get(&at));
        known.cloned().unwrap_or_else(Value::unknown)
    }

    /// The word from `origin` must not be negative, which is all that a conversion from a number with a
    /// sign to `uint256` does. Its copies can have either type from now on.
    fn widen(&mut self, origin: Origin) {
        for value in self.stack.iter_mut().chain(self.memory.values_mut()) {
            if value.origin() == Some(origin) {
                *value = Value::unknown();
            }
        }
    }

    /// The word from `origin` was checked, or converted, which looks the same. The copy on top of the stack is
    /// `copy` from now on, and no other one: variables are in memory, and arguments in the calldata. If it is not
    /// on top, none of the copies has a known type. Returns whether it was on top, if there is one at all.
    fn narrow(&mut self, origin: Origin, copy: Origin) -> Option<bool> {
        let is_copy = |value: &Value| value.origin() == Some(origin);
        if let Some(top) = self.stack.last_mut().filter(|top| is_copy(top)) {
            top.origins = Origins::One([copy]);
            return Some(true);
        }
        let mut is_on_top = None;
        for value in self.stack.iter_mut().filter(|value| is_copy(value)) {
            *value = Value::unknown();
            is_on_top = Some(false);
        }
        is_on_top
    }

    /// Merge `other` into this state. Returns whether that changed anything.
    fn join(&mut self, other: &Self) -> bool {
        let len = self.stack.len().min(other.stack.len());
        let mut is_changed = len < self.stack.len();
        self.stack.drain(..self.stack.len() - len);
        let others = &other.stack[other.stack.len() - len..];
        for (value, other) in self.stack.iter_mut().zip(others) {
            is_changed |= value.join(other);
        }
        let cells = self.memory.len();
        self.memory.retain(|at, value| {
            let other = other.memory.get(at);
            if let Some(other) = other {
                is_changed |= value.join(other);
            }
            other.is_some()
        });
        is_changed || self.memory.len() < cells
    }
}

enum Step {
    Next,
    Jump(Option<usize>, Option<Box<Value>>),
    /// What is returned, or `None` if that is not understood.
    Return(Option<Returned>),
    Halt,
}

/// What one function returns.
enum Shape {
    /// The origins of each word.
    Words(Vec<Origins>),
    Text,
}

enum Returned {
    Words(Vec<Value>),
    Text,
}

/// A word that was checked to be of a type, or converted to it.
#[derive(Debug, Clone, Copy)]
struct Copied {
    from: Origin,
    kind: Kind,
    /// Something else than the check takes this copy.
    is_used: bool,
}

struct Program<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    /// Constants that Vyper before 0.2.5 keeps in memory to check values against.
    constants: BTreeMap<usize, Word>,
    /// Since 0.3.0, what a call returns is checked like an argument.
    checks_outputs: bool,
    /// See [`keeps_variables`].
    keeps_variables: bool,
    places: HashMap<Place, PlaceId>,
    facts: BTreeMap<Origin, Facts>,
    copies: Vec<Copied>,
    copy_numbers: HashMap<(Origin, Kind), u32>,
    /// Numbers that were compared by size with `LT` or `GT`.
    ordered: HashSet<(Origin, Origin)>,
    /// Where the keys of the mapping at a place come from.
    keys: BTreeMap<PlaceId, BTreeSet<Origin>>,
    /// The function that is run changes the state, or calls something that may do so.
    has_effects: bool,
}

/// `if msg.value: revert`, as [`shape`] shows it.
const PAYABLE_CHECK: [u8; 8] = [0x34, 0x15, 0x60, 0x57, 0x60, 0x80, 0xfd, 0x5b];

/// The bytes of the instructions that `insns` starts with. `PUSH1` stands for all kinds of `PUSH`.
fn shape(insns: &[Instruction]) -> Vec<u8> {
    let byte = |insn: &Instruction| match insn.opcode {
        op if op.is_push() => 0x60,
        op => op.byte,
    };
    insns.iter().take(24).map(byte).collect()
}

/// Whether Vyper built the code. Most releases leave no metadata in it, but how they dispatch calls
/// gives them away.
fn is_vyper(insns: &[Instruction], analysis: &ContractAnalysis) -> bool {
    let metadata = analysis.metadata.as_ref();
    if let Some(name) = metadata.and_then(|m| m.compiler.as_deref()) {
        return name == "vyper";
    }
    let shape = shape(insns);
    let shape = shape.strip_prefix(&PAYABLE_CHECK).unwrap_or(&shape);
    // if calldatasize < 4: goto fallback, with a second jump instead of a negated condition
    let tests_size = shape.starts_with(&[0x60, 0x36, 0x10, 0x15, 0x60, 0x57, 0x60, 0x56])
        || shape.starts_with(&[0x60, 0x36, 0x11, 0x60, 0x57, 0x60, 0x56])
        // Venom without its optimizer. A jump destination alone would say nothing, solc can start with one too.
        || shape.starts_with(&[0x5b, 0x36, 0x60, 0x11])
        || shape.starts_with(&[0x5b, 0x36, 0x60, 0x10]);
    // Since 0.3.10: the selector stays on the stack, and a table behind the code is copied to memory, or
    // `if selector ^ x: goto next` without one.
    let has_table = (shape.strip_prefix(&[0x60, 0x35, 0x60, 0x1c])).is_some_and(|rest| {
        rest.starts_with(&[0x60, 0x81, 0x18, 0x60, 0x57])
            || (rest.starts_with(&[0x60]) && rest.iter().take(16).any(|&op| op == 0x39))
    });
    has_table || tests_size || copies_table_entry(insns)
}

/// Whether the code comes from the older one of Vyper's code generators, which keeps local variables in memory
/// and loads a copy for each use. Venom keeps them on the stack.
///
/// Only its dispatcher tests the size of the calldata with a second jump, or leaves the selector on the stack
/// below what it pushes next.
fn keeps_variables(insns: &[Instruction]) -> bool {
    let shape = shape(insns);
    let shape = shape.strip_prefix(&PAYABLE_CHECK).unwrap_or(&shape);
    shape.starts_with(&[0x60, 0x36, 0x10, 0x15, 0x60, 0x57, 0x60, 0x56])
        || shape.starts_with(&[0x60, 0x36, 0x11, 0x60, 0x57, 0x60, 0x56])
        || (shape.strip_prefix(&[0x60, 0x35, 0x60, 0x1c, 0x60])).is_some_and(|rest| {
            let next = rest.iter().find(|&&op| op != 0x60);
            matches!(next, Some(0x39 | 0x81..=0x83))
        })
}

/// Whether the first block looks a selector up in a table behind the code: it copies the 2 bytes of a
/// jump target, or the 5 bytes that describe a bucket, to the end of a word. The code generator Venom orders
/// these instructions in many ways, so that only what they do is the same. Since 0.5.0 it can do so behind
/// `if calldatasize < 4: goto fallback`.
fn copies_table_entry(insns: &[Instruction]) -> bool {
    let tests_size = matches!(
        shape(insns).as_slice(),
        [0x36, 0x60, 0x11, 0x60, 0x57, ..] | [0x60, 0x36, 0x10, 0x60, 0x57, ..]
    );
    let insns = if tests_size { &insns[5..] } else { insns };
    let first_block = insns.iter().take_while(|insn| {
        insn.opcode.is_push()
            || !matches!(insn.opcode.byte, 0x00 | 0x56 | 0x57 | 0x5b | 0xf3 | 0xfd..)
    });
    let (mut pushed, mut reads_calldata) = (BTreeSet::new(), false);
    for insn in first_block {
        match insn.opcode.byte {
            0x35 => reads_calldata = true,
            0x39 => {
                let has = |size, to| pushed.contains(&size) && pushed.contains(&to);
                return reads_calldata && (has(2, 32 - 2) || has(5, 32 - 5));
            }
            _ if insn.opcode.is_push() => pushed.extend(insn.imm_as_u64()),
            _ => {}
        }
    }
    false
}

/// Run all functions. Returns what they return, and whether they have effects.
fn explore<'a>(
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    functions: &[FunctionEntry],
) -> (Program<'a>, Vec<(Option<Shape>, bool)>) {
    let constants = (insns.windows(3).take(40))
        .filter(|w| w[0].opcode.is_push() && w[1].opcode.is_push() && w[2].opcode.byte == 0x52)
        .filter_map(|w| {
            let word = |insn: &Instruction| insn.imm_as_word32().map(Word::from_be_bytes);
            Some((word(&w[1])?.as_usize()?, word(&w[0])?))
        });
    // Older releases keep the selector at the end of the first word of memory.
    let keeps_selector = (insns.windows(3).take(40))
        .any(|w| w[0].opcode.byte == 0x35 && w[1].immediate == [0x1c] && w[2].opcode.byte == 0x52);
    let mut program = Program {
        insns,
        cfg,
        constants: constants.collect(),
        checks_outputs: !keeps_selector,
        keeps_variables: keeps_variables(insns),
        places: HashMap::new(),
        facts: BTreeMap::new(),
        copies: Vec::new(),
        copy_numbers: HashMap::new(),
        ordered: HashSet::new(),
        keys: BTreeMap::new(),
        has_effects: false,
    };
    let mut budget = MAX_CONTRACT_WORK;
    let mut returned = Vec::new();
    for (number, function) in functions.iter().enumerate() {
        program.has_effects = false;
        let found = program.run(number, function.entry_pc, &mut budget);
        returned.push((found, program.has_effects));
    }
    program.settle_copies();
    program.settle_sums();
    (program, returned)
}

/// What [`types`] finds.
pub(super) struct Types {
    /// See [`super::return_types`].
    pub(super) returns: BTreeMap<String, Vec<String>>,
    pub(super) storage: StorageTypes,
}

/// The types of results and of storage variables. `None` if Vyper did not build `code`.
pub(super) fn types(code: &[u8], analysis: &ContractAnalysis) -> Option<Types> {
    let insns = disassemble(code.get(..analysis.exec_len).unwrap_or(code));
    if !is_vyper(&insns, analysis) {
        return None;
    }
    let cfg = ControlFlowGraph::build(&insns);
    let functions = &analysis.dispatch.functions;
    let (program, returned) = explore(&insns, &cfg, functions);
    let known = program.solve();
    Some(Types {
        returns: return_types(&program, functions, returned, &known),
        storage: storage_types(&program, &known),
    })
}

/// The types that each function returns, with [`UNKNOWN`] for a word of unknown type. Functions whose
/// result is not understood are left out.
fn return_types(
    program: &Program,
    functions: &[FunctionEntry],
    returned: Vec<(Option<Shape>, bool)>,
    known: &BTreeMap<Origin, Finding>,
) -> BTreeMap<String, Vec<String>> {
    let mut types = BTreeMap::new();
    for (function, (returned, has_effects)) in functions.iter().zip(returned) {
        let names = match returned {
            // Nothing else than success is left to tell if a function has effects and always returns 1.
            Some(Shape::Words(words))
                if has_effects && words == [Origins::One([Origin::Literal(Word::ONE)])] =>
            {
                vec![Some(Kind::Bool.name())]
            }
            Some(Shape::Words(words)) => {
                let kinds = words.iter().map(|origins| program.result(origins, known));
                kinds.map(|kind| kind.map(Kind::name)).collect()
            }
            Some(Shape::Text) => vec![Some("string".to_string())],
            None => continue,
        };
        let names = (names.into_iter()).map(|name| name.unwrap_or(UNKNOWN.to_string()));
        types.insert(function.selector.clone(), names.collect());
    }
    types
}

/// The types of the storage variables. Slots about which nothing is known are left out.
///
/// Vyper stores each value in a slot of its own, so there is one variable per slot.
fn storage_types(program: &Program, known: &BTreeMap<Origin, Finding>) -> StorageTypes {
    let layout = Layout {
        program,
        known,
        operands: (program.facts.iter())
            .filter(|(origin, _)| matches!(origin, Origin::Sum(_)))
            .flat_map(|(_, facts)| facts.sources.iter().copied())
            .collect(),
        within: (program.places.iter())
            .filter_map(|(&place, &id)| match place {
                Place::Hashed(outer) | Place::Area(outer) | Place::Element(outer) => {
                    Some((outer, (place, id)))
                }
                Place::Behind(outer, _) => Some((outer, (place, id))),
                Place::Slot(_) | Place::Code(_) | Place::Constant(_) => None,
            })
            .fold(BTreeMap::new(), |mut within, (outer, inner)| {
                let all: &mut BTreeSet<(Place, PlaceId)> = within.entry(outer).or_default();
                all.insert(inner);
                within
            }),
    };
    let mut types = StorageTypes::default();
    for (&place, &id) in &program.places {
        let Place::Slot(slot) = place else {
            continue;
        };
        let Some(slot) = slot.as_u128().and_then(|slot| u64::try_from(slot).ok()) else {
            continue;
        };
        if let Some(kind) = layout.kind(id) {
            let field = Field {
                word: 0,
                byte: 0,
                ty: value(kind),
            };
            types.values.insert(slot, vec![field]);
        }
        if let Some(mapping) = layout.mapping(id, MAX_TYPE_DEPTH) {
            types.mappings.insert(slot, mapping);
        }
    }
    types
}

/// How a variable of type `kind` is declared.
fn value(kind: Kind) -> StorageType {
    let size = match kind {
        Kind::Bool => 1,
        Kind::Address => 20,
        Kind::Uint(bits) | Kind::Int(bits) => (bits / 8) as u8,
        Kind::Bytes(len) => len as u8,
        Kind::Full => 32,
    };
    StorageType::Value(kind.name(), size)
}

/// How the places of the storage are nested.
struct Layout<'a> {
    program: &'a Program<'a>,
    known: &'a BTreeMap<Origin, Finding>,
    /// The places that are found from a place.
    within: BTreeMap<PlaceId, BTreeSet<(Place, PlaceId)>>,
    /// What is added to something, multiplied, and so on.
    operands: BTreeSet<Origin>,
}

impl Layout<'_> {
    fn within(&self, place: PlaceId) -> impl Iterator<Item = (Place, PlaceId)> + '_ {
        self.within.get(&place).into_iter().flatten().copied()
    }

    /// The type of the word at `place`.
    fn kind(&self, place: PlaceId) -> Option<Kind> {
        match self.known.get(&Origin::Variable(place)) {
            Some(&Finding::Known(kind)) => Some(kind),
            _ => None,
        }
    }

    /// Whether an element of a mapping is only ever set to one, or to one and zero, and nothing is
    /// computed with it. Outside of mappings, the lock against reentrancy looks the same.
    fn is_flag(&self, place: PlaceId) -> bool {
        let facts = self.program.facts.get(&Origin::Variable(place));
        let one = Origin::Literal(Word::ONE);
        if self.operands.contains(&Origin::Variable(place)) {
            return false;
        }
        let is_number =
            |facts: &Facts| facts.is_odd || facts.is_ordered || facts.is_ordered_with_sign;
        facts
            .filter(|facts| !is_number(facts))
            .is_some_and(|facts| {
                let mut sources = facts.sources.iter();
                facts.sources.contains(&one)
                    && sources.all(|source| [one, Origin::Literal(Word::ZERO)].contains(source))
            })
    }

    /// The mapping at `place`, if its elements are used.
    fn mapping(&self, place: PlaceId, depth: usize) -> Option<StorageType> {
        let depth = depth.checked_sub(1)?;
        let is_element = |place: &Place| matches!(place, Place::Hashed(_));
        let (_, element) = self.within(place).find(|(place, _)| is_element(place))?;
        // All keys have the same type, so those that are not understood say nothing against the others.
        let keys = self.program.keys.get(&place)?.iter();
        let keys = keys.filter(|&&key| {
            let found = self.known.get(&key).copied();
            found.unwrap_or_else(|| self.program.unchecked(key)) != Finding::Unclear
        });
        let key = match self.program.kind(keys, self.known) {
            Finding::Known(kind) => kind,
            _ => Kind::Full,
        };
        let element = self.element(element, depth);
        Some(StorageType::Mapping(key.name(), Box::new(element)))
    }

    /// The type of what a mapping holds. A struct takes one word for each member.
    fn element(&self, place: PlaceId, depth: usize) -> StorageType {
        if let Some(mapping) = self.mapping(place, depth) {
            return mapping;
        }
        // Releases before 0.3.0 keep a struct behind another hash.
        let mut areas = (self.within(place)).filter(|(place, _)| matches!(place, Place::Area(_)));
        let place = areas.next().map_or(place, |(_, area)| area);
        let word = || {
            let flag = self.is_flag(place).then_some(Kind::Bool);
            value(self.kind(place).or(flag).unwrap_or(Kind::Full))
        };
        let mut fields = Vec::new();
        for (inner, id) in self.within(place) {
            match inner {
                // An array, whose length the code does not show here.
                Place::Element(_) => return word(),
                Place::Behind(_, word) if word < MAX_STRUCT_WORDS && depth > 0 => {
                    fields.push(Field {
                        word,
                        byte: 0,
                        ty: self.element(id, depth - 1),
                    });
                }
                _ => {}
            }
        }
        if fields.is_empty() {
            return word();
        }
        let first = Field {
            word: 0,
            byte: 0,
            ty: word(),
        };
        fields.insert(0, first);
        // Releases before 0.3.0 keep a struct in this one behind a hash of its own, so it takes one word
        // here. solc puts its members in place, where the next member of this one can already be.
        for next in 1..fields.len() {
            let room = fields[next].word.saturating_sub(fields[next - 1].word);
            if fields[next - 1].ty.slots() > room {
                fields[next - 1].ty = value(Kind::Full);
            }
        }
        StorageType::Struct(fields)
    }
}

/// What is known about the type of a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finding {
    /// Only literals, or nothing but itself.
    Nothing,
    Known(Kind),
    Unclear,
}

impl Finding {
    /// The type of a variable that both are written to.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Nothing, other) | (other, Self::Nothing) => other,
            // Nothing is wider, and everything can be converted to it without a trace.
            (Self::Known(Kind::Full), _) | (_, Self::Known(Kind::Full)) => Self::Known(Kind::Full),
            (a, b) if a == b => a,
            _ => Self::Unclear,
        }
    }

    /// Unclear if one of `origins` is a literal that is no value of the type.
    fn unless_a_literal_differs<'o>(self, mut origins: impl Iterator<Item = &'o Origin>) -> Self {
        match self {
            Self::Known(kind)
                if origins
                    .any(|origin| matches!(origin, Origin::Literal(word) if !kind.has(*word))) =>
            {
                Self::Unclear
            }
            found => found,
        }
    }
}

impl Program<'_> {
    /// The type of everything that something is known about.
    ///
    /// All types start out as nothing and only get wider, so this ends, whatever the order is and
    /// however the variables depend on each other. Only what changed is added to what the sources of a
    /// variable are together: code can write thousands of sources to each of many variables.
    fn solve(&self) -> BTreeMap<Origin, Finding> {
        let mut found = BTreeMap::new();
        let mut users: BTreeMap<Origin, Vec<Origin>> = BTreeMap::new();
        let mut unknown = Vec::new();
        for (&origin, facts) in &self.facts {
            let shown = self.shown(origin, facts);
            if shown.is_none() {
                unknown.push(origin);
                for &source in facts.sources.iter().filter(|&&source| source != origin) {
                    users.entry(source).or_default().push(origin);
                }
            }
            found.insert(origin, shown.unwrap_or(Finding::Nothing));
        }
        let sources = |origin: Origin| {
            let sources = self.facts[&origin].sources.iter();
            sources.filter(move |&&source| source != origin)
        };
        let together = |origin| (origin, self.together(sources(origin), &found));
        let mut work: Vec<_> = unknown.into_iter().map(together).collect();
        let mut all: BTreeMap<Origin, Finding> = BTreeMap::new();
        while let Some((origin, new)) = work.pop() {
            let known = all.entry(origin).or_insert(Finding::Nothing);
            let joined = known.and(new);
            if std::mem::replace(known, joined) == joined {
                continue;
            }
            let kind = joined.unless_a_literal_differs(sources(origin));
            let kind = self.facts[&origin].compared(kind);
            if found.insert(origin, kind) != Some(kind) {
                let users = users.get(&origin).into_iter().flatten();
                work.extend(users.map(|&user| (user, kind)));
            }
        }
        found
    }

    /// What the code shows about `origin` itself. `None` if that is up to its sources.
    fn shown(&self, origin: Origin, facts: &Facts) -> Option<Finding> {
        if facts.is_account {
            return Some(Finding::Known(Kind::Address));
        }
        let mut checks = facts.checks.iter();
        match (checks.next(), checks.next()) {
            (Some(_), None) if facts.has_other_copy => return Some(Finding::Unclear),
            (Some(&kind), None) => return Some(Finding::Known(kind)),
            (Some(_), Some(_)) => return Some(Finding::Unclear),
            _ if facts.is_odd => return Some(Finding::Unclear),
            // An input without a check may be an `int256`, or of a type that this release does not check.
            _ if facts.is_ordered_with_sign && !matches!(origin, Origin::Variable(_)) => {
                return Some(Finding::Unclear);
            }
            _ => {}
        }
        match origin {
            Origin::Sum(_) if facts.is_sum && (facts.is_whole || !facts.may_count(origin)) => {
                Some(Finding::Known(Kind::Full))
            }
            Origin::Sum(_) | Origin::Variable(_) => {
                let is_literal = |source: &Origin| matches!(source, Origin::Literal(_));
                let mut sources = facts.sources.iter().filter(|&&source| source != origin);
                sources.all(is_literal).then_some(Finding::Unclear)
            }
            _ => Some(self.unchecked(origin)),
        }
    }

    /// The type of `origin` if there is no check of it.
    fn unchecked(&self, origin: Origin) -> Finding {
        match origin {
            Origin::Kind(kind) => Finding::Known(kind),
            Origin::Copy(number) => Finding::Known(self.copies[number as usize].kind),
            Origin::Literal(_) => Finding::Nothing,
            // Everything narrower is checked before it is used.
            Origin::Argument(..) => Finding::Known(Kind::Full),
            Origin::Output(..) if self.checks_outputs => Finding::Known(Kind::Full),
            _ => Finding::Unclear,
        }
    }

    /// The type of what `origins` are written to.
    fn kind<'o>(
        &self,
        origins: impl Iterator<Item = &'o Origin> + Clone,
        known: &BTreeMap<Origin, Finding>,
    ) -> Finding {
        (self.together(origins.clone(), known)).unless_a_literal_differs(origins)
    }

    /// The type of what `origins` are written to, whatever literals are among them.
    fn together<'o>(
        &self,
        origins: impl Iterator<Item = &'o Origin>,
        known: &BTreeMap<Origin, Finding>,
    ) -> Finding {
        origins
            .map(|origin| (known.get(origin).copied()).unwrap_or_else(|| self.unchecked(*origin)))
            .fold(Finding::Nothing, Finding::and)
    }

    /// The type of a result, if it is not one that may have been converted without a trace.
    fn result(&self, origins: &[Origin], known: &BTreeMap<Origin, Finding>) -> Option<Kind> {
        let kind = match self.kind(origins.iter(), known) {
            Finding::Known(kind) => kind,
            Finding::Nothing => return constant_kind(origins),
            Finding::Unclear => return None,
        };
        // Hardly anything returns its argument as it is.
        let is_argument = |origin: &Origin| match *origin {
            Origin::Copy(number) => {
                matches!(self.copies[number as usize].from, Origin::Argument(..))
            }
            origin => matches!(origin, Origin::Argument(..)),
        };
        let is_converted = kind != Kind::Full && origins.iter().any(is_argument);
        (!is_converted).then_some(kind)
    }

    fn place(&mut self, place: Place) -> PlaceId {
        let next = self.places.len() as PlaceId;
        *self.places.entry(place).or_insert(next)
    }

    /// What `slot` addresses.
    fn addressed(&mut self, slot: &Value) -> Option<PlaceId> {
        match slot.word {
            Some(word) => Some(self.place(Place::Slot(word))),
            None => slot.place,
        }
    }

    /// The word from `origin` is no larger than those of `kind`, or the call fails.
    fn fits(&mut self, machine: &mut Machine, origin: Origin, kind: Kind) {
        if !self.keeps_variables {
            // One word on the stack can be a variable, and what it was converted to.
            if origin.is_input() {
                self.facts(origin).checks.insert(kind);
            } else {
                machine.widen(origin);
            }
            return;
        }
        let copy = self.copy(origin, kind);
        match machine.narrow(origin, copy) {
            Some(true) => {}
            // Something else is on top, so nothing says which copy was checked.
            Some(false) => {
                self.use_copy(copy);
                if origin.is_input() {
                    self.facts(origin).is_odd = true;
                }
            }
            None => {
                if origin.is_input() {
                    self.facts(origin).checks.insert(kind);
                }
            }
        }
    }

    /// Something else than the check takes the copy.
    fn use_copy(&mut self, copy: Origin) {
        if let Origin::Copy(number) = copy {
            self.copies[number as usize].is_used = true;
        }
    }

    /// A copy of the word from `origin` that is of type `kind`.
    fn copy(&mut self, origin: Origin, kind: Kind) -> Origin {
        let from = match origin {
            Origin::Copy(number) => self.copies[number as usize].from,
            _ => origin,
        };
        let next = self.copies.len() as u32;
        let number = *self.copy_numbers.entry((from, kind)).or_insert(next);
        if number == next {
            self.copies.push(Copied {
                from,
                kind,
                is_used: false,
            });
        }
        Origin::Copy(number)
    }

    /// What the copies say about the words that they were made of. If nothing uses a copy, the check was one of the
    /// word itself: before 0.3.0, an argument is loaded only to check it, and again for each use.
    fn settle_copies(&mut self) {
        let checks_outputs = self.checks_outputs;
        for number in 0..self.copies.len() {
            let copied = self.copies[number];
            if !copied.from.is_input() {
                continue;
            }
            let facts = self.facts(copied.from);
            if copied.is_used {
                facts.has_other_copy |= checks_outputs;
            } else {
                facts.checks.insert(copied.kind);
            }
        }
    }

    /// Before 0.3.0, a sum is computed twice, once to check it.
    fn settle_sums(&mut self) {
        let whole: HashSet<(u8, &BTreeSet<Origin>)> = (self.facts.values())
            .filter(|facts| facts.is_whole)
            .map(|facts| (facts.op, &facts.sources))
            .collect();
        let same: Vec<Origin> = (self.facts.iter())
            .filter(|(_, facts)| facts.is_sum && whole.contains(&(facts.op, &facts.sources)))
            .map(|(&origin, _)| origin)
            .collect();
        for origin in same {
            self.facts(origin).is_whole = true;
        }
    }

    fn facts(&mut self, origin: Origin) -> &mut Facts {
        self.facts.entry(origin).or_default()
    }

    /// Change what is known about everything that `value` may come from.
    fn note(&mut self, value: &Value, change: impl Fn(&mut Facts)) {
        for &origin in value.origins.iter() {
            if !matches!(
                origin,
                Origin::Kind(_) | Origin::Copy(_) | Origin::Unknown | Origin::Literal(_)
            ) {
                change(self.facts(origin));
            }
            if let Origin::Literal(word) = origin
                && let Some(place) = self.constant(word)
            {
                change(self.facts(place));
            }
        }
    }

    /// `value` is an account. There is no arithmetic on addresses, so if a sum seems to be called, the walk has taken one
    /// word for another.
    fn note_account(&mut self, value: &Value) {
        let is_computed = |origin: &Origin| matches!(origin, Origin::Sum(_));
        if !value.origins.iter().any(is_computed) {
            self.note(value, |facts| facts.is_account = true);
        }
    }

    /// `word` as a constant with a type of its own, if it is as long as an address.
    fn constant(&mut self, word: Word) -> Option<Origin> {
        let bytes = word.to_be_bytes();
        let is_wide = bytes[..12].iter().all(|&b| b == 0) && bytes[12..16].iter().any(|&b| b != 0);
        is_wide.then(|| Origin::Variable(self.place(Place::Constant(word))))
    }

    /// Run the function that starts at `entry`, and find out where the words come from that it returns.
    ///
    /// All paths return the same types, so one that is understood is enough, also if the budget does not
    /// cover the others. `None` if there is none, or if they do not agree on the number of words.
    fn run(&mut self, function: usize, entry: usize, budget: &mut usize) -> Option<Shape> {
        // PC, return addresses, and variant.
        type Context = (usize, Vec<(usize, usize)>, usize);
        let variants = if self.checks_outputs { 0 } else { MAX_VARIANTS };
        let mut left = MAX_FUNCTION_WORK.min(*budget);
        let limit = left;
        let start = Machine {
            memory: (self.constants.iter())
                .map(|(&at, &word)| (at, Value::literal(word)))
                .collect(),
            ..Machine::default()
        };
        let mut returned: Vec<Vec<Value>> = Vec::new();
        let mut has_text = false;
        let mut states: HashMap<Context, Machine> = HashMap::new();
        let mut work: Vec<Context> = vec![(entry, Vec::new(), 0)];
        states.insert((entry, Vec::new(), 0), start);
        let mut waiting: HashSet<Context> = HashSet::new();
        let (cfg, insns) = (self.cfg, self.insns);
        while let Some(context) = work.pop() {
            waiting.remove(&context);
            let Some(block) = cfg.blocks.get(&context.0) else {
                continue;
            };
            let mut machine = states[&context].clone();
            let cost = block.insn_end - block.insn_start
                + (machine.stack.len() + machine.memory.len()) / 2;
            let Some(rest) = left.checked_sub(cost) else {
                break;
            };
            left = rest;
            let mut next = vec![block.end_pc];
            for insn in &insns[block.insn_start..block.insn_end] {
                match self.step(function, &mut machine, insn) {
                    Step::Next => {}
                    Step::Halt => {
                        next.clear();
                        break;
                    }
                    Step::Return(found) => {
                        next.clear();
                        match found {
                            Some(Returned::Words(words)) => returned.push(words),
                            Some(Returned::Text) => has_text = true,
                            None => {}
                        }
                        break;
                    }
                    Step::Jump(target, condition) => {
                        let holds = match &condition {
                            Some(condition) => condition.word.map(|word| word != Word::ZERO),
                            None => Some(true),
                        };
                        if holds == Some(true) {
                            next.clear();
                        }
                        if holds != Some(false) {
                            next.extend(target.filter(|pc| cfg.valid_jumpdests.contains(pc)));
                        }
                        let sign_of = condition.as_ref().and_then(|c| c.sign_of);
                        if let Some(origin) = sign_of
                            && next.iter().any(|&pc| fails(cfg, insns, pc))
                        {
                            machine.widen(origin);
                        }
                        let joined = condition.as_ref().and_then(|c| c.joined.clone());
                        if next.last().is_some_and(|&pc| fails(cfg, insns, pc)) {
                            for &(origin, kind) in joined.iter().flat_map(|all| all.iter()) {
                                self.fits(&mut machine, origin, kind);
                            }
                        }
                        if let Some((origin, kind, is_negated)) = condition.and_then(|c| c.test) {
                            // One side has to fail, or this is an `if` of the source.
                            let failure = if is_negated {
                                next.first()
                            } else {
                                next.last()
                            };
                            if failure.is_some_and(|&pc| fails(cfg, insns, pc)) {
                                self.fits(&mut machine, origin, kind);
                            }
                        }
                        break;
                    }
                }
            }
            let addresses: Vec<_> = (machine.stack.iter().rev().enumerate())
                .filter_map(|(depth, value)| Some((depth, value.small()?)))
                .filter(|(_, address)| cfg.valid_jumpdests.contains(address))
                .take(MAX_CONTEXT)
                .collect();
            // Before 0.3.0, internal functions keep their return address in memory.
            let mut addresses = addresses;
            if !self.checks_outputs {
                let saved = (machine.memory.iter())
                    .filter_map(|(&at, value)| Some((MAX_STACK + at, value.small()?)))
                    .filter(|(_, address)| cfg.valid_jumpdests.contains(address));
                addresses.extend(saved.take(MAX_CONTEXT));
            }
            next.retain(|&pc| !fails(cfg, insns, pc));
            for pc in next {
                let mut context = (pc, addresses.clone(), 0);
                let is_other = |state: &Machine| *state != machine;
                while context.2 < variants && states.get(&context).is_some_and(is_other) {
                    context.2 += 1;
                }
                match states.get_mut(&context) {
                    None => {
                        states.insert(context.clone(), machine.clone());
                        waiting.insert(context.clone());
                        work.push(context);
                    }
                    Some(state) => {
                        if state.join(&machine) && waiting.insert(context.clone()) {
                            work.push(context);
                        }
                    }
                }
            }
        }
        *budget -= limit - left;
        if has_text {
            return returned.is_empty().then_some(Shape::Text);
        }
        let count = returned.first()?.len();
        let has_same_size = returned.iter().all(|words| words.len() == count);
        let origins = |i: usize| {
            let paths = returned.iter().map(|words| words[i].origins.clone());
            paths.reduce(|a, b| united(&a, &b)).unwrap_or_default()
        };
        has_same_size.then(|| Shape::Words((0..count).map(origins).collect()))
    }

    fn step(&mut self, function: usize, machine: &mut Machine, insn: &Instruction) -> Step {
        let op = insn.opcode;
        if op.is_push() {
            let word = insn.imm_as_word32().map(Word::from_be_bytes);
            let value = word.map_or_else(Value::unknown, Value::literal);
            machine.stack.push(value);
            return Step::Next;
        }
        if let Some(depth) = op.dup_depth() {
            let at = machine.stack.len().checked_sub(depth.into());
            let value = at.map_or_else(Value::unknown, |at| machine.stack[at].clone());
            machine.stack.push(value);
            return Step::Next;
        }
        if let Some(depth) = op.swap_depth() {
            let depth = usize::from(depth);
            if machine.stack.len() <= depth {
                let missing = depth + 1 - machine.stack.len();
                machine.stack.splice(0..0, vec![Value::unknown(); missing]);
            }
            let top = machine.stack.len() - 1;
            machine.stack.swap(top, top - depth);
            return Step::Next;
        }
        if op.is_unknown() || machine.stack.len() > MAX_STACK {
            return Step::Halt;
        }
        self.has_effects |=
            matches!(op.byte, 0x55 | 0x5d | 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5);
        let inputs: Vec<Value> = (0..op.inputs).map(|_| machine.pop()).collect();
        for &origin in inputs.iter().flat_map(|input| input.origins.iter()) {
            if op.byte != 0x50 {
                self.use_copy(origin);
            }
        }
        let kind = |kind| Value::of(Origin::Kind(kind));
        let compared = compared_with_a_limit(op.byte, &inputs).filter(|_| !self.keeps_variables);
        if let Some(origin) = compared {
            machine.widen(origin);
        }
        let mut result = match (op.byte, inputs.as_slice()) {
            (0x00, _) => return Step::Return(Some(Returned::Words(Vec::new()))),
            (0xf3, [from, len]) => return Step::Return(returned(machine, from, len)),
            (0xfd..=0xff, _) => return Step::Halt,
            (0x56, [target]) => return Step::Jump(target.small(), None),
            (0x57, [target, condition]) => {
                return Step::Jump(target.small(), Some(Box::new(condition.clone())));
            }
            (0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d, [a, b]) => {
                self.binary(op.byte, a, b, insn.pc)
            }
            (0x15, [value]) => match value.word {
                Some(word) => Value::literal(Word::from_bool(word == Word::ZERO)),
                None => Value {
                    test: value.test.map(|(origin, kind, flag)| (origin, kind, !flag)),
                    sign_of: value.sign_of,
                    ..kind(Kind::Bool)
                },
            },
            // `~x` is only used to check a number with a sign.
            (0x19, [value]) => match value.word.and_then(|word| Word::apply_unary(0x19, word)) {
                Some(word) => Value::literal(word),
                None => Value {
                    word: None,
                    place: None,
                    test: None,
                    joined: None,
                    ..value.clone()
                },
            },
            (0x20, [from, len]) => {
                let slot = machine.load(from.small());
                let is_place = matches!(len.small(), Some(0x20 | 0x40));
                let outer = self.addressed(&slot).filter(|_| is_place);
                let has_key = len.small() == Some(0x40);
                if let (Some(outer), Some(from), true) = (outer, from.small(), has_key) {
                    let key = machine.load(Some(from + 32));
                    let keys = self.keys.entry(outer).or_default();
                    keys.extend(key.origins.iter().copied());
                }
                let place = outer.map(|outer| {
                    self.place(match has_key {
                        true => Place::Hashed(outer),
                        false => Place::Area(outer),
                    })
                });
                Value {
                    place,
                    ..kind(Kind::Full)
                }
            }
            (0x30 | 0x32 | 0x33 | 0x41 | 0xf0 | 0xf5, _) => kind(Kind::Address),
            (0x31 | 0x3b | 0x3f, [account]) => {
                self.note_account(account);
                kind(Kind::Full)
            }
            (0x34 | 0x3a | 0x42..=0x46 | 0x48, _) => kind(Kind::Full),
            (0x35, [at]) => match at.small() {
                Some(at) if at >= 4 => Value::of(Origin::Argument(function, at)),
                _ => Value::unknown(),
            },
            // Before 0.3.0, the return address of an internal function is a number of bytes from here.
            (0x58, _) => Value::literal(Word::new(insn.pc as u128)),
            (0x50, [value]) => {
                // The copy was only made to check it, and the one below is used.
                if let Some(copy @ Origin::Copy(number)) = value.origin()
                    && let Some(top) = machine.stack.last_mut()
                    && top.origin() == Some(self.copies[number as usize].from)
                {
                    top.origins = Origins::One([copy]);
                }
                return Step::Next;
            }
            (0x51, [from]) => machine.load(from.small()),
            (0x52, [to, value]) => {
                if let Some(to) = to.small() {
                    machine.store(to, value.clone());
                }
                return Step::Next;
            }
            (0x53, [to, _]) => {
                if let Some(to) = to.small() {
                    machine.clobber(to, 1);
                }
                return Step::Next;
            }
            (0x37, [to, from, len]) => {
                if let (Some(to), Some(from), Some(len)) = (to.small(), from.small(), len.small()) {
                    machine.clobber(to, len);
                    if from >= 4 {
                        for i in 0..(len / 32).min(MAX_RETURNED_WORDS) {
                            let argument = Value::of(Origin::Argument(function, from + 32 * i));
                            machine.store(to + 32 * i, argument);
                        }
                    }
                }
                return Step::Next;
            }
            (0x39, [to, from, len]) => {
                if let (Some(to), Some(len)) = (to.small(), len.small()) {
                    machine.clobber(to, len);
                    // Immutables are behind the code, and tables for the dispatcher are shorter.
                    if let (Some(from), 32) = (from.small(), len) {
                        let place = self.place(Place::Code(from));
                        machine.store(to, Value::of(Origin::Variable(place)));
                    }
                }
                return Step::Next;
            }
            (0x3e | 0x5e, [to, _, len]) | (0x3c, [_, to, _, len]) => {
                if let (Some(to), Some(len)) = (to.small(), len.small()) {
                    machine.clobber(to, len);
                }
                return Step::Next;
            }
            (0x54, [slot]) => match self.addressed(slot) {
                Some(place) => Value::of(Origin::Variable(place)),
                None => Value::unknown(),
            },
            (0x55, [slot, value]) => {
                if let Some(place) = self.addressed(slot) {
                    let facts = self.facts(Origin::Variable(place));
                    facts.sources.extend(value.origins.iter().copied());
                }
                return Step::Next;
            }
            (0xf1 | 0xf2 | 0xf4 | 0xfa, [_, account, .., to, len]) => {
                self.note_account(account);
                if let (Some(to), Some(len)) = (to.small(), len.small()) {
                    machine.clobber(to, len);
                    for i in 0..(len / 32).min(MAX_RETURNED_WORDS) {
                        let output = Origin::Output(insn.pc, i);
                        // The elements of an array are not checked.
                        self.facts(output).is_odd |= len > 32;
                        machine.store(to + 32 * i, Value::of(output));
                    }
                }
                kind(Kind::Bool)
            }
            _ => Value::unknown(),
        };
        // A conversion compares a copy of the word that it leaves on the stack, an `assert` of the source does not.
        let top = machine.stack.last().and_then(Value::origin);
        let is_comparison = matches!(op.byte, 0x10 | 0x11);
        if compared.is_some() || is_comparison && result.test.is_some_and(|t| Some(t.0) != top) {
            result.test = None;
        }
        machine
            .stack
            .extend(std::iter::repeat_n(result, op.outputs.into()));
        Step::Next
    }

    /// `op(a, b)` with `a` on top of the stack.
    fn binary(&mut self, op: u8, a: &Value, b: &Value, pc: usize) -> Value {
        if let (Some(x), Some(y)) = (a.word, b.word)
            && let Some(word) = Word::apply(op, x, y)
        {
            return Value::literal(word);
        }
        let is_zero = |value: &Value| value.word == Some(Word::ZERO);
        // What is checked is the only origin of a word, and not a variable.
        let checked = |value: &Value| value.origin().filter(|origin| origin.is_input());
        // Anything else is only compared like this when it is converted to a narrower type.
        let tested = |value: &Value| {
            let is_known =
                |origin: &Origin| !matches!(origin, Origin::Literal(_) | Origin::Unknown);
            value.origin().filter(is_known)
        };
        // `x == signextend(15, x)`
        let extended = || {
            [(a, b), (b, a)].into_iter().find_map(|(value, other)| {
                let Origin::Kind(kind @ Kind::Int(_)) = other.origin()? else {
                    return None;
                };
                let origin = tested(value).filter(|&origin| origin != Origin::Kind(kind))?;
                Some((origin, kind))
            })
        };
        let truth = Value::of(Origin::Kind(Kind::Bool));
        self.compare(op, a, b);
        match op {
            0x10 | 0x11 => {
                // Before 0.2.5: `x < 2**160` and `x < 2`, with the former from memory.
                let (low, high) = if op == 0x10 { (a, b) } else { (b, a) };
                let limit = high.word.and_then(power_of_two).and_then(Kind::uint);
                let below = (tested(low).zip(limit)).map(|(from, kind)| (from, kind, true));
                // The same for `x > 2**127 - 1`, which converts to a number with a sign.
                let limit = low.word.and_then(sign_limit).and_then(Kind::int);
                let above = (tested(high).zip(limit)).map(|(from, kind)| (from, kind, false));
                for value in [a, b] {
                    if value.origin().is_some() {
                        self.note(value, |facts| facts.is_ordered = true);
                    }
                }
                Value {
                    // Up to 0.3.0, a conversion to a number with a sign still compares.
                    test: above.or(below.filter(|_| self.constants.contains_key(&0x20))),
                    ..truth
                }
            }
            0x12 | 0x13 => {
                let sign_of = match (is_zero(a), is_zero(b)) {
                    (true, _) => b.origin(),
                    (_, true) => a.origin(),
                    _ => None,
                };
                for (value, other) in [(a, b), (b, a)] {
                    if is_zero(other) {
                        if let Some(origin @ Origin::Variable(_)) = value.origin() {
                            self.facts(origin).is_ordered_with_sign = true;
                        }
                        continue;
                    }
                    let bits = other.word.and_then(sign_limit);
                    match (checked(value), bits.and_then(Kind::int)) {
                        (Some(origin), Some(kind)) => {
                            self.facts(origin).checks.insert(kind);
                        }
                        // Where paths meet, a word can be one of several, and not each has to be a number.
                        _ if value.origin().is_none() => {
                            self.note(value, |facts| facts.is_odd = true);
                        }
                        _ => self.note(value, |facts| facts.is_ordered_with_sign = true),
                    }
                }
                Value { sign_of, ..truth }
            }
            0x14 | 0x18 if a.is_address() || b.is_address() => {
                for value in [a, b] {
                    self.note_account(value);
                }
                truth
            }
            0x14 => Value {
                test: match (is_zero(a), is_zero(b)) {
                    (true, _) => b.test.map(|(origin, kind, flag)| (origin, kind, !flag)),
                    (_, true) => a.test.map(|(origin, kind, flag)| (origin, kind, !flag)),
                    _ => extended().map(|(origin, kind)| (origin, kind, true)),
                },
                ..truth
            },
            0x18 if let Some(words) = chosen(a, b) => {
                // A word of its own, because it can be checked and converted like any other one.
                let origin = Origin::Sum(pc);
                let facts = self.facts(origin);
                facts.sources.extend(words.iter());
                facts.op = op;
                Value::of(origin)
            }
            0x18 if let Some((origin, kind)) = extended() => Value {
                test: Some((origin, kind, false)),
                ..Value::unknown()
            },
            0x01 if is_zero(a) => b.clone(),
            0x01 | 0x03 if is_zero(b) => a.clone(),
            // The negative of a number has its type. That it is not the smallest one is checked before, so
            // that no check follows, unlike behind other differences.
            0x03 if is_zero(a) => Value {
                origins: b.origins.clone(),
                ..Value::default()
            },
            0x02 if let Some(choice) = made(a, b) => Value {
                choice: Some(choice),
                ..Value::unknown()
            },
            0x01..=0x07 | 0x0a => {
                let origin = Origin::Sum(pc);
                let is_signed = matches!(op, 0x05 | 0x07);
                // `unsafe_add` of a narrow type looks like this, and so does `(x + y) % 2**64`.
                let modulus = b.word.and_then(power_of_two).filter(|_| op == 0x06);
                let may_wrap = modulus.is_some_and(|bits| bits > 0 && bits.is_multiple_of(8))
                    && matches!(a.origin(), Some(sum @ Origin::Sum(_)) if self.facts(sum).is_sum);
                let sources = united(&a.origins, &b.origins);
                let place = (op == 0x01).then(|| self.moved(a, b)).flatten();
                let is = |value: &Value, rounding| value.rounding == rounding;
                let rounding = match op {
                    0x06 if b.word == Some(Word::new(32)) => Rounding::Remainder,
                    0x03 if is(b, Rounding::Remainder) => Rounding::Rounded,
                    0x01 if is(a, Rounding::Rounded) || is(b, Rounding::Rounded) => {
                        Rounding::Rounded
                    }
                    _ => Rounding::None,
                };
                let is_ordered = (a.origin().zip(b.origin()))
                    .is_some_and(|operands| self.ordered.contains(&operands));
                let dividend = a.origin().filter(|_| matches!(op, 0x04 | 0x05));
                let facts = self.facts(origin);
                facts.sources.extend(sources.iter());
                facts.is_odd |= is_signed || may_wrap;
                facts.is_sum |= matches!(op, 0x01..=0x03);
                facts.op = op;
                facts.is_whole |= op == 0x03 && is_ordered;
                facts.dividend = dividend;
                Value {
                    place,
                    rounding,
                    ..Value::of(origin)
                }
            }
            0x0b => {
                let kind = (a.small()).and_then(|last| Kind::int(8 * (last + 1)));
                match (checked(b), kind) {
                    (Some(origin), Some(kind)) => {
                        self.facts(origin).checks.insert(kind);
                    }
                    _ => self.note(b, |facts| facts.is_odd = true),
                }
                kind.map_or_else(Value::unknown, |kind| Value::of(Origin::Kind(kind)))
            }
            0x1c | 0x1b => {
                let bits = a.small();
                let kind = bits.and_then(|bits| match op {
                    // `x >> 127` checks the size of a number with a sign, without the sign.
                    0x1c if bits % 8 == 7 => Kind::int(bits + 1),
                    0x1c => Kind::uint(bits),
                    _ => (bits % 8 == 0 && (8..256).contains(&bits))
                        .then_some(Kind::Bytes(bits as u16 / 8)),
                });
                Value {
                    test: (tested(b).zip(kind)).map(|(origin, kind)| (origin, kind, false)),
                    ..Value::unknown()
                }
            }
            0x1d => {
                // `x >> 127 == x >> 128`, both with the sign.
                let kind = a.small().filter(|bits| bits % 8 == 7);
                match (checked(b), kind.and_then(|bits| Kind::int(bits + 1))) {
                    (Some(origin), Some(kind)) => {
                        self.facts(origin).checks.insert(kind);
                    }
                    (Some(_), None) if a.small().is_some_and(|bits| bits % 8 == 0) => {}
                    _ => self.note(b, |facts| facts.is_odd = true),
                }
                Value::unknown()
            }
            0x16 if [a, b]
                .iter()
                .any(|v| v.word == Word::apply_unary(0x19, Word::new(31))) =>
            {
                Value {
                    rounding: Rounding::Rounded,
                    ..Value::unknown()
                }
            }
            0x17 => {
                let joined = |value: &Value| {
                    let test = value.test.filter(|&(_, _, is_negated)| !is_negated);
                    let joined = value.joined.iter().flat_map(|all| all.to_vec());
                    joined
                        .chain(test.map(|(origin, kind, _)| (origin, kind)))
                        .collect::<Vec<_>>()
                };
                let mut all = joined(a);
                all.extend(joined(b));
                all.truncate(MAX_JOINED);
                let is_truth = a.origins == truth.origins && b.origins == truth.origins;
                Value {
                    joined: (!all.is_empty()).then(|| all.into()),
                    ..if is_truth { truth } else { Value::unknown() }
                }
            }
            0x16 | 0x18 if a.origins == truth.origins && b.origins == truth.origins => truth,
            0x18 => Value {
                choice: Some(Choice {
                    of: Rc::new([a.origins.clone(), b.origins.clone()]),
                    is_made: false,
                }),
                ..Value::unknown()
            },
            _ => Value::unknown(),
        }
    }

    /// Note how `a` and `b` are compared, which is how the compiler checks arithmetic with 256 bits.
    fn compare(&mut self, op: u8, a: &Value, b: &Value) {
        let is_literal = |value: &Value| matches!(value.origin(), Some(Origin::Literal(_)));
        for (value, operand) in [(a, b), (b, a)] {
            let Some(origin) = value.origin() else {
                continue;
            };
            let sum = match op {
                // `a + b < a` and `a - b > a`
                0x10 | 0x11 if !is_literal(operand) => origin,
                // `a * b / a == b`
                0x14 | 0x18 => match self.facts.get(&origin).and_then(|facts| facts.dividend) {
                    Some(product) => product,
                    None => continue,
                },
                _ => continue,
            };
            if let Some(facts) = self.facts.get_mut(&sum) {
                let mut operands = operand.origins.iter();
                facts.is_whole |= facts.is_sum && operands.all(|o| facts.sources.contains(o));
            }
        }
        // `a < b` before `a - b`
        if matches!(op, 0x10 | 0x11)
            && let Some((a, b)) = a.origin().zip(b.origin())
        {
            self.ordered.extend([(a, b), (b, a)]);
        }
    }

    /// What `a + b` addresses.
    fn moved(&mut self, a: &Value, b: &Value) -> Option<PlaceId> {
        for (start, by) in [(a, b), (b, a)] {
            if let Some(place) = start.place {
                let by = by.word.and_then(|word| word.as_u128());
                return Some(match by.and_then(|by| u64::try_from(by).ok()) {
                    Some(by) => self.place(Place::Behind(place, by)),
                    None => self.place(Place::Element(place)),
                });
            }
        }
        let start = a.word.or(b.word)?;
        let start = self.place(Place::Slot(start));
        Some(self.place(Place::Element(start)))
    }
}

/// `(x ^ y) * flag`
fn made(a: &Value, b: &Value) -> Option<Choice> {
    [(a, b), (b, a)].into_iter().find_map(|(words, flag)| {
        let is_flag = flag.origin() == Some(Origin::Kind(Kind::Bool));
        let choice = (words.choice.as_ref()).filter(|choice| is_flag && !choice.is_made)?;
        Some(Choice {
            is_made: true,
            ..choice.clone()
        })
    })
}

/// `y ^ (x ^ y) * flag` is `x` or `y`. The compiler writes `min` and `max` like this, and both words have one type.
fn chosen(a: &Value, b: &Value) -> Option<Origins> {
    [(a, b), (b, a)].into_iter().find_map(|(word, made)| {
        let choice = (made.choice.as_ref()).filter(|choice| choice.is_made)?;
        let [x, y] = &*choice.of;
        (word.origins == *x || word.origins == *y).then(|| united(x, y))
    })
}

/// The type of a result that is one of these literals, if no narrower type has them.
fn constant_kind(origins: &[Origin]) -> Option<Kind> {
    let is_whole = |origin: &Origin| matches!(origin, Origin::Literal(word) if needs_a_word(*word));
    (!origins.is_empty() && origins.iter().all(is_whole)).then_some(Kind::Full)
}

/// What `RETURN(from, len)` hands to the caller. Results of unknown size start with an offset. Only
/// texts are told apart from the others.
fn returned(machine: &Machine, from: &Value, len: &Value) -> Option<Returned> {
    if len.rounding == Rounding::Rounded {
        let start = from.small()?;
        let cell = |i: usize| machine.load(Some(start + 32 * i)).small();
        // In a struct, the text is behind the other members, and one of them is its offset.
        let is_struct = (0..MAX_RETURNED_WORDS)
            .any(|i| cell(i + 1).is_some_and(|n| n >= 0x20 && n % 32 == 0 && n / 32 > i));
        return (cell(0) == Some(0x20) && !is_struct).then_some(Returned::Text);
    }
    let (len, count) = (len.small()?, len.small()? / 32);
    if len == 0 {
        return Some(Returned::Words(Vec::new()));
    }
    let from = from.small()?;
    if len % 32 != 0 || count > MAX_RETURNED_WORDS {
        return None;
    }
    let words: Vec<Value> = (0..count)
        .map(|i| machine.load(Some(from + 32 * i)))
        .collect();
    // A text of known size takes whole words. An array of that many elements only does if there is one.
    if let [offset, size, ..] = words.as_slice()
        && offset.small() == Some(0x20)
        && (size.small()).is_some_and(|size| size > 1 && 0x40 + size.next_multiple_of(32) == len)
    {
        return Some(Returned::Text);
    }
    let is_offset =
        |value: &Value| (value.small()).is_some_and(|n| n >= 0x20 && n % 32 == 0 && n < len);
    (!words.iter().any(is_offset)).then_some(Returned::Words(words))
}

/// Whether the code at `pc` does nothing but revert.
fn fails(cfg: &ControlFlowGraph, insns: &[Instruction], pc: usize) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    let insns = &insns[block.insn_start..block.insn_end];
    insns.len() <= 8
        && matches!(insns.last(), Some(last) if matches!(last.opcode.byte, 0xfd | 0xfe))
}

/// `2**n` as `n`.
fn power_of_two(word: Word) -> Option<usize> {
    let bytes = word.to_be_bytes();
    let at = bytes.iter().position(|&b| b != 0)?;
    let is_power = bytes[at].is_power_of_two() && bytes[at + 1..].iter().all(|&b| b == 0);
    is_power.then(|| 8 * (31 - at) + bytes[at].trailing_zeros() as usize)
}

/// The word that is compared with the first or last value of a type, or tested for the size of one with a sign.
fn compared_with_a_limit(op: u8, inputs: &[Value]) -> Option<Origin> {
    let [a, b] = inputs else {
        return None;
    };
    let has_sign = matches!(op, 0x12 | 0x13);
    let is_limit = |value: &Value| {
        value.word.is_some_and(|word| {
            let next = Word::apply(0x01, word, Word::ONE);
            let negative = Word::apply(0x03, Word::ZERO, word);
            let last = Word::apply_unary(0x19, word);
            let mut near = [Some(word), next, negative, last].into_iter().flatten();
            has_sign && word == Word::ZERO
                || near.any(|word| {
                    power_of_two(word).is_some_and(|bits| bits > 6 && matches!(bits % 8, 0 | 7))
                })
        })
    };
    let value = match op {
        0x10..=0x13 if is_limit(a) => b,
        0x10..=0x13 if is_limit(b) => a,
        0x1c if a.small().is_some_and(|bits| bits % 8 == 7) => b,
        _ => return None,
    };
    let is_known = |origin: &Origin| !matches!(origin, Origin::Literal(_) | Origin::Unknown);
    value.origin().filter(is_known)
}

/// The size of the numbers with a sign of which `word` is the lowest or highest one.
fn sign_limit(word: Word) -> Option<usize> {
    let next = Word::apply(0x01, word, Word::ONE)?;
    let negative = Word::apply(0x03, Word::ZERO, word)?;
    let is_limit = |word| power_of_two(word).filter(|bits| bits % 8 == 7);
    is_limit(next).or(is_limit(negative)).map(|bits| bits + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_bytecode;

    /// What is found about slot 1 if `body` is the only function of a contract from Vyper 0.3.10.
    fn mapping(body: &str) -> Option<StorageType> {
        let body = body.replace(' ', "");
        let fail = 22 + body.len() / 2;
        let code =
            format!("5f3560e01c6312345678811860{fail:02x}576004361060{fail:02x}57{body}5b5f5ffd");
        let code = hex::decode(code).unwrap();
        let types = types(&code, &analyze_bytecode(&code).0).unwrap();
        types.storage.mappings.get(&1).cloned()
    }

    /// The analysis does not report such a slot yet, so no skeleton shows this.
    #[test]
    fn old_structs_are_behind_another_hash() {
        // keccak256(keccak256(1 . caller))
        let base = "33602052 60015f52 60405f20 5f52 60205f20";
        let first = format!("42 {base} 55");
        let to = |ty| Some(StorageType::Mapping("address".to_string(), Box::new(ty)));
        let field = |word, ty| Field { word, byte: 0, ty };
        assert_eq!(mapping(&format!("{first} 00")), to(value(Kind::Full)));
        let account = format!("33 {base} 55");
        assert_eq!(mapping(&format!("{account} 00")), to(value(Kind::Address)));
        let second = format!("33 {base} 6001 01 55");
        let members = vec![field(0, value(Kind::Full)), field(1, value(Kind::Address))];
        let found = mapping(&format!("{first} {second} 00"));
        assert_eq!(found, to(StorageType::Struct(members)));
        // An index that is not known: the elements of an array.
        let element = format!("33 {base} 600435 01 55");
        let found = mapping(&format!("{first} {second} {element} 00"));
        assert_eq!(found, to(value(Kind::Full)));
    }
    /// Whatever is in the words behind a member of a struct is no part of that member.
    #[test]
    fn a_struct_in_a_struct_leaves_the_next_member_its_word() {
        // keccak256(1 . caller), the hash of that, and the hash of the word behind that
        let new = "60015f52 33602052 60405f20";
        let old = format!("{new} 5f52 60205f20");
        let own = format!("{old} 6001 01 5f52 60205f20");
        let field = |word, ty| Field { word, byte: 0, ty };
        let full = || value(Kind::Full);
        let address = || value(Kind::Address);
        let members = |fields: Vec<Field>| {
            let members = StorageType::Struct(fields);
            Some(StorageType::Mapping("address".to_string(), members.into()))
        };
        for (base, inner) in [(old.as_str(), own), (new, format!("{new} 6001 01"))] {
            let inner = format!("42 {inner} 6001 01 55");
            let next = format!("33 {base} 6002 01 55");
            let last = format!("33 {base} 6003 01 55");
            let expected = members(vec![
                field(0, full()),
                field(1, full()),
                field(2, address()),
                field(3, address()),
            ]);
            for body in [
                format!("{inner} {next} {last} 00"),
                format!("{last} {next} {inner} 00"),
            ] {
                assert_eq!(mapping(&body), expected, "{body}");
            }
            // Nothing else is in the second word of the inner struct.
            let two = StorageType::Struct(vec![field(0, full()), field(1, full())]);
            let expected = members(vec![field(0, full()), field(1, two), field(3, address())]);
            assert_eq!(mapping(&format!("{inner} {last} 00")), expected);
        }
    }

    /// Venom leaves the same instructions in another order. What is copied tells the table from other data.
    #[test]
    fn a_selector_table_is_known_by_the_size_of_its_entries() {
        let is_table = |code: &str| {
            let code = hex::decode(code.replace(' ', "")).unwrap();
            copies_table_entry(&disassemble(&code))
        };
        // Vyper 0.4.3 with Venom for `gas`, for 16 buckets, and for `codesize`.
        assert!(is_table(
            "6002 600f 5f35 60e01c 90 81 06 6001 1b 610e08 01 601e 92 91 92 39 5f51 56"
        ));
        assert!(is_table(
            "6002 5f35 60e01c 90 81 600f16 6001 1b 610a3c 01 601e 39 5f51 56"
        ));
        assert!(is_table(
            "5f35 60e01c 80 6005 82 6001 16 6005 02 610900 01 601b 39 5f51"
        ));
        // Vyper 0.5.0b1 with Venom, and the same test spelled the other way round.
        let behind =
            "5f5f52 6002 6006 5f35 60e01c 90 81 06 6001 1b 6101dc 01 601e 92 91 92 39 5f51 56";
        assert!(is_table(&format!("36 6004 11 61007a 57 {behind}")));
        assert!(is_table(&format!("6004 36 10 61007a 57 {behind}")));
        for test in [
            "36 6004 11 15 61007a 57",
            "34 6004 11 61007a 57",
            "36 6004 11 61007a 57 34 610080 57",
        ] {
            assert!(!is_table(&format!("{test} {behind}")), "{test}");
        }
        for other in [
            // The size is tested, and no table follows.
            "36 6004 11 61007a 57 5f35 60e01c 63a86a4049 14 6010 57",
            "36 6004 11 61007a 57",
            // An entry of three bytes, one that is not at the end of a word, and mixed sizes.
            "6003 5f35 60e01c 90 81 600f16 6001 1b 610a3c 01 601e 39 5f51 56",
            "6002 5f35 60e01c 90 81 600f16 6001 1b 610a3c 01 601c 39 5f51 56",
            "6002 5f35 60e01c 90 81 600f16 6001 1b 610a3c 01 601b 39 5f51 56",
            // Nothing of the call is read, or not in the first block.
            "6002 34 600f16 6001 1b 610a3c 01 601e 39 5f51 56",
            "34 6005 57 5b 6002 5f35 60e01c 6001 1b 610a3c 01 601e 39 5f51 56",
            // Data that is pushed is no instruction.
            "6002 601e 5f35 62393939 5f52 00",
            "",
            "61",
        ] {
            assert!(!is_table(other), "{other}");
        }
    }
}
