//! Bodies of functions that return something, write to storage, and emit events.
//!
//! [`follow`](super::follow) runs a call with unknown but well-formed arguments. The bytes that it returns,
//! writes, and logs are all that the function does, and each of them is known or comes from an argument or a
//! variable. A body is written if those bytes are exactly what Solidity makes of an expression of the
//! declared variables, and if everything that decides which way the call goes is such an expression too. So
//! the body does what the code does in every state of the chain. Everything else keeps an empty body.
//!
//! One thing is taken for granted about that state: a text of solc in storage is encoded as solc writes it. Code of
//! solc before 0.8 also reads a slot in which the length and the way to store the text contradict each other. The
//! body fails there, as all code since 0.8 does.
//!
//! Writes and events are statements in the order of the code. An expression reads a variable where it is
//! used. If a write may have changed the variable since the code read it, the body keeps the old value in a
//! variable of its own right before that write.
//!
//! A write of what the slot has already changes nothing, and the optimizer of solc removes some of them, so there is
//! no statement for it. In a `STATICCALL` it fails like any other. There is no body if one could go on there.
//!
//! The optimizer often removes what shows the type of a result, above all of constants. The word is known
//! nevertheless, so the body returns it in `assembly`, and no type is claimed.
//!
//! Some storage is read in a way that no variable is: from a slot that is not declared, from an element of
//! a mapping in Vyper, which hashes the slot before the key, or without a mask that solc would apply. The
//! place is known nevertheless, so the body reads it by its number with a function of its own.
//!
//! What another contract returns is asked for by a function of its own, too, in the order in which the code
//! asks. So a call that fails does so with the same data, and at the same point. The same holds for calls that
//! may change something. Those that only give a flag are written with `call`, `send`, or `transfer`.
//!
//! An argument can be of any size, and the caller chooses where its data lies. The code has to end in the same way
//! whatever that is, see [`layout`](super::layout) and [`lengths`](super::lengths). So a body can say nothing about
//! such an argument, or about what is in it. The same goes for bits that the type of an argument does not have: the
//! code has to refuse them, or to ignore them.
//!
//! The code for a text in storage branches on its length. There the call is followed once for each of
//! some lengths, which are chosen to cover both ways to store a text.
//!
//! Vyper stores a text as its length and, in the slots behind it, its content. The declaration limits the
//! length, so the call is followed for lengths up to that limit and beyond it. A function of its own reads
//! such a text. Only lengths that no memory could hold are not compared.

use super::ParsedSig;
use super::follow::{
    Byte, Bytes, Call, Carried, Decision, End, Event, Kind, Log, MAX_FORKS, Place, Program,
    Repeated, Request, Run, Source, Sources, State, USUAL_FORKS, ZERO, keccak, known, literal,
    some_behind,
};
use super::layout::Layout;
use super::lengths::{
    Places, count_places, depends_on_rest, encode, have_unused_bits, is_same_inside_a_word,
    moved_places, parts, spread, swaps_numbers, turning_points, turning_points_of_text,
    turns_in_front, turns_together, used_bytes, width_of,
};
use super::returns::Compiler;
use super::storage::{Variable, place_name};
use super::storage_types::StorageType;
use super::types::{AbiType, TypeBase};
use crate::ContractAnalysis;
use crate::cfg::ControlFlowGraph;
use crate::disasm::{Instruction, disassemble};
use crate::selector::word::Word;
use crate::selector::{FunctionEntry, Mutability};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::LazyLock;

/// Instructions followed per contract and per call.
const MAX_CONTRACT_WORK: usize = 1_000_000;
const MAX_CALL_WORK: usize = 20_000;
/// So many of those per contract may go into the first call of each function. It shows whether the function can be
/// followed to its end. Code made to be slow never gets further, while most work for other contracts comes after that.
const MAX_FIRST_WORK: usize = 200_000;
/// And so many per contract for functions with more than [`USUAL_FORKS`] jumps, and as many again for those that call
/// contracts whose answer is optional. Otherwise a few of them would take what all others need.
const MAX_WIDE_WORK: usize = 1_000_000;
/// Texts longer than this are not repeated in the skeleton.
const MAX_TEXT: usize = 1024;
/// From this length on, a text of solc is not in its slot but behind the hash of it.
const LONG_TEXT: usize = 32;
/// The longest text of Vyper that is looked at, in words.
const MAX_PLAIN_WORDS: usize = 32;

/// Some size of data behind the arguments, which has to change nothing. Callers do append some, and with a wrong
/// signature the rest of the arguments looks like it: each selector stands for many signatures. If the one with too
/// few parameters is chosen, the code refuses all calls that seem well-formed.
const SOME_TAIL: usize = 20;
/// Bytes of calldata that are tried.
const MAX_CALLDATA: usize = 1 << 14;
/// Three sizes in bytes that leave the same rest divided by 32, for the rests that rounding treats in another way,
/// and three numbers of elements.
const SIZES: [[usize; 3]; 3] = [[32, 96, 160], [33, 97, 161], [63, 127, 191]];
const COUNTS: [[usize; 3]; 1] = [[2, 3, 5]];

/// What fits on the stack of solc's legacy code generator, whose instructions reach 16 words deep: values
/// in one `return`, parameters of a function that returns something, results that are assigned one by
/// one, and parameters and results together. Measured with solc 0.8.4 and 0.8.28.
const MAX_RETURNED_AT_ONCE: usize = 5;
const MAX_PARAMETERS: usize = 10;
const MAX_RESULTS: usize = 12;
const MAX_REACH: usize = 16;
/// Words that wait on the stack while the key of a mapping is computed: the slot, and a place in memory.
const KEY: usize = 2;
/// The right side of a comparison, which is computed before the left one.
const RIGHT_SIDE: usize = 1;
/// The first word that is hashed, the constant of a sum or a shift, and the way back from a call.
const HASHED: usize = 1;
const CONSTANT: usize = 1;
const RETURN: usize = 1;
/// Words below the arguments of a call to another contract: the way back, the target, and the selector.
const ASKED: usize = 3;
/// Words below the arguments of `call`: the target and its function, and the value if there is one.
const CALLED: usize = 2;
/// The selector below the arguments of an error.
const SELECTOR: usize = 1;
/// Words above the data that `abi.decode` reads: the way back, and where the data ends.
const DECODED: usize = 2;
/// Arguments of a call or an error without a declaration.
const MAX_ASKED: usize = 5;
/// Values in one call of `abi.encodePacked`, and words in one of `abi.encode`.
const MAX_HASHED_AT_ONCE: usize = 5;
/// Pieces of a word that is put together from several.
const MAX_PIECES: usize = 6;
/// Variables that one write changes, if they are in the same slot.
const MAX_ASSIGNED: usize = 8;
/// Values that a body keeps from before a write.
const MAX_KEPT: usize = 8;
/// Variables of loops that the stack may have at once.
const MAX_CARRIED: usize = 8;
/// Characters in the number of a slot. Hashes that contain others grow quickly.
const MAX_SLOT: usize = 512;
/// Characters in something computed. A word that is used twice is written twice.
const MAX_EXPRESSION: usize = 512;
/// Words and conditions that are written per contract and per function, also those that are thrown away: what cannot be
/// written in one way is tried in another one, at each level that they are nested.
const MAX_CONTRACT_WORDS: usize = 400_000;
const MAX_WORDS: usize = 20_000;

/// Parameters and results of a function are called this, with their number.
pub(super) const ARGUMENT: &str = "arg";
pub(super) const RESULT: &str = "result";
/// Words that other contracts returned are called this, with their number.
const ANSWER: &str = "answer";
/// Values from before a write are called this, with their number.
const KEPT: &str = "before";
/// Whether a call succeeded is called this, with its number.
const SENT: &str = "sent";
/// And what it has returned, if it does not have to return anything.
const DATA: &str = "data";
/// And of the variables that a loop changes.
const LOOP: &str = "loop";
/// Fails with the data that the last call has returned.
const FORWARD: &str =
    "assembly { returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) }";

/// The declared events by topic 0, and which of their parameters are `indexed`.
pub(super) type Events<'a> = BTreeMap<Word, (&'a ParsedSig, &'a [bool])>;

/// Writes the bodies of the functions of one contract.
pub(super) struct Bodies<'a> {
    code: &'a [u8],
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    variables: &'a [Variable],
    /// The declared custom errors, by selector.
    errors: BTreeMap<[u8; 4], &'a ParsedSig>,
    events: Events<'a>,
    /// solc hashes the key of a mapping before the slot, and others may not.
    is_solc: bool,
    /// The name of the function that writes a slot by its number.
    writer: String,
    /// The names of the functions that emit an event without a declaration, by its number of topics.
    logger: [String; 5],
    /// The name of the function that reads a slot, which nothing else in the contract has.
    loader: String,
    /// The names of the functions that read a text of Vyper, in the order of [`Speller::texts`].
    text_loader: [String; 2],
    /// The name of the function that fails like a check of solc, which nothing else has either.
    panic: String,
    /// The names of the functions that divide like the EVM, for the quotient and the remainder.
    divide: [String; 2],
    /// The names of the functions that ask another contract, in the order of [`Speller::asks`].
    ask: [String; 16],
    /// The signatures that are known, by selector.
    signatures: &'a BTreeMap<String, Vec<String>>,
    budget: usize,
    /// What is left of [`MAX_FIRST_WORK`].
    first_budget: usize,
    /// What is left of [`MAX_WIDE_WORK`] for each of the two.
    wide_budgets: [usize; 2],
    /// The jumps that a function may have now, and whether it has more.
    forks: usize,
    lacks_forks: bool,
    /// What is left of [`MAX_CONTRACT_WORDS`].
    words: Rc<Cell<usize>>,
    /// Whether it makes a call that does not have to return anything, and the places of those that ask for a word.
    has_optional: bool,
    optional: BTreeSet<usize>,
}

/// Something whose size others choose: a part of the arguments, the bytes in front of its data, the data behind all
/// arguments, or what a call returns behind the words that it has to return.
#[derive(Debug, Clone, Copy)]
enum Size {
    Argument(usize),
    /// The bytes in front of the data of an argument, see [`Places`].
    Gap(usize),
    Tail,
    Answer(usize),
}

/// The sizes of one call. Answers that are missing have [some](some_behind).
#[derive(Debug, Clone)]
struct Sizes {
    arguments: Vec<usize>,
    places: Places,
    tail: usize,
    answers: Vec<usize>,
    /// Whether the bits that a type does not have can be anything, see [`Sources::given`].
    are_given: bool,
    /// Whether an answer may be missing, see [`Call::optional`].
    are_optional: bool,
}

impl Sizes {
    fn with(&self, size: Size, length: usize) -> Self {
        let mut sizes = self.clone();
        match size {
            Size::Argument(number) => sizes.arguments[number] = length,
            Size::Gap(number) => sizes.places.gaps[number] = length,
            Size::Tail => sizes.tail = length,
            Size::Answer(call) => {
                sizes.answers = (0..=call).map(some_behind).collect();
                sizes.answers[call] = length;
            }
        }
        sizes
    }
}

/// The decisions of a call, see [`Log`].
type Decided = Vec<(usize, Decision)>;

/// A body, and whether it uses the parameters and results by name.
pub(super) struct Body {
    pub(super) text: String,
    pub(super) names_arguments: bool,
    pub(super) names_results: bool,
    /// Whether it needs [`Bodies::loader`].
    pub(super) loads: bool,
    /// Whether it needs [`Bodies::writer`].
    pub(super) stores: bool,
    /// Which functions of [`Bodies::loggers`] it needs.
    pub(super) logs: [bool; 5],
    /// Which functions of [`Bodies::text_loaders`] it needs.
    pub(super) texts: [bool; 2],
    /// Whether it needs [`Bodies::panic`].
    pub(super) panics: bool,
    /// Which functions of [`Bodies::dividers`] it needs.
    pub(super) divides: [bool; 2],
    /// Which functions of [`Bodies::askers`] it needs.
    pub(super) asks: [bool; 16],
    /// The types of the results, if they were not known and the body shows them.
    pub(super) returns: Option<Vec<AbiType>>,
}

/// A statement, and the variables that it declares for those behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Statement {
    text: String,
    declares: Vec<String>,
}

impl Statement {
    fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            text,
            declares: Vec::new(),
        }
    }

    fn declaring(name: String, text: String) -> Self {
        Self {
            text,
            declares: vec![name],
        }
    }

    /// Whether this variable is in it.
    fn has(&self, name: &str) -> bool {
        let is_part = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        self.text.match_indices(name).any(|(at, _)| {
            let behind = self.text[at + name.len()..].chars().next();
            !is_part(self.text[..at].chars().next_back()) && !is_part(behind)
        })
    }
}

fn text_of(statements: &[Statement]) -> String {
    let texts: Vec<&str> = statements.iter().map(|one| one.text.as_str()).collect();
    texts.join(" ")
}

/// How many statements at the end of both ways are the same and can be written once, behind the two. They must not use
/// a variable that one of the ways has declared before.
fn shared_end(yes: &[Statement], no: &[Statement]) -> usize {
    let ends = yes.iter().rev().zip(no.iter().rev());
    let mut shared = ends.take_while(|(a, b)| a == b).count();
    while shared > 0 {
        let (first, rest) = yes.split_at(yes.len() - shared);
        let other = &no[..no.len() - shared];
        let names = first.iter().chain(other).flat_map(|one| &one.declares);
        // Without the statement that uses it, all that come before are left out, too.
        let used = names.filter_map(|name| rest.iter().rposition(|one| one.has(name)));
        let Some(last) = used.max() else {
            break;
        };
        shared -= last + 1;
    }
    shared
}

/// Statements that a call ends with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ending {
    /// `return` with this `bool`.
    Flag(String),
    /// `revert` with this text, or with nothing.
    Revert(String),
    /// This statement, which always fails.
    Failure(String),
    /// These statements, one behind the other.
    Other(Vec<Statement>),
}

impl Ending {
    fn one(statement: impl Into<String>) -> Self {
        Self::Other(vec![Statement::new(statement)])
    }

    fn statements(self) -> Vec<Statement> {
        match self {
            Self::Flag(value) => vec![Statement::new(format!("return {value};"))],
            Self::Revert(reason) => vec![Statement::new(format!("revert({reason});"))],
            Self::Failure(statement) => vec![Statement::new(statement)],
            Self::Other(statements) => statements,
        }
    }

    /// What `first` does, and then this.
    fn behind(self, mut first: Vec<Statement>) -> Self {
        first.extend(self.statements());
        Self::Other(first)
    }
}

/// An expression, with its Solidity type.
type Typed = (String, String);

/// What a function returns.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Results {
    Types(Vec<AbiType>),
    /// So many words, of which at least one has a type that nothing shows. None is declared.
    Words(usize),
}

impl Results {
    /// Whether the results have names, because there are too many for one `return`.
    fn are_named(&self) -> bool {
        matches!(self, Self::Types(types) if types.len() > MAX_RETURNED_AT_ONCE)
    }
}

/// Something that Solidity computes only after a check. The code has that check itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    /// This sum, difference, or product does not overflow.
    InRange(u32),
    /// A word is divided by this one, which is not zero.
    NotZero(u32),
}

struct Speller<'a> {
    variables: &'a [Variable],
    errors: &'a BTreeMap<[u8; 4], &'a ParsedSig>,
    params: &'a [AbiType],
    is_solc: bool,
    events: &'a Events<'a>,
    loader: &'a str,
    writer: &'a str,
    logger: &'a [String; 5],
    panic: &'a str,
    divide: &'a [String; 2],
    ask: &'a [String; 16],
    signatures: &'a BTreeMap<String, Vec<String>>,
    /// Whether the function is declared `payable`. The functions of a library are not, but do not refuse a value
    /// either, and there is no way to write what they do with it.
    is_payable: bool,
    sources: Sources,
    uses_state: bool,
    uses_arguments: bool,
    uses_loader: bool,
    uses_writer: bool,
    /// Whether it writes to storage or emits something.
    changes: bool,
    logs: [bool; 5],
    /// The storage where the expression is that is written now, or `None` if that does not matter.
    state: Option<State>,
    /// Whether [`Speller::just_written`] is at work.
    is_searching: bool,
    /// Words of storage that are needed after a write that may change them.
    outdated: Vec<Bytes>,
    /// Those that have a variable now, with their number in `outdated`, their type, and the number of words
    /// that waited on the stack before each.
    kept: Vec<(usize, String, usize)>,
    /// Which functions are used to read a text of Vyper: the one that fails if the text is too long, or the
    /// one that leaves out what is too much.
    texts: [bool; 2],
    uses_panic: bool,
    divides: [bool; 2],
    /// Which functions are used to ask another contract: for one word or for a number of them, without or with
    /// a check that it has code, and with `STATICCALL` or with `CALL`.
    asks: [bool; 16],
    /// Calls whose results have a name where the expression is that is written now, and the number of words
    /// that waited on the stack before each.
    answers: Vec<(u32, usize)>,
    /// Those of them whose data has a name as well.
    with_data: Vec<u32>,
    /// The variables of loops: the number of the loop, the place that its code has them at, their type, and the number
    /// of words that waited on the stack before each.
    carried: Vec<(u32, Place, String, usize)>,
    /// The loops whose blocks are around the statement that is written now.
    blocks: Vec<u32>,
    /// Whether something is computed that solc would check for an overflow.
    can_wrap: bool,
    /// How this body treats overflows, tried in this order: with the checks of solc, and without them.
    is_checked: bool,
    /// Whether [`Bodies::dividers`] may be used, which is the last thing to try.
    may_divide: bool,
    /// Checks that solc makes for the expression that comes next, which have to be left to it.
    pending: Vec<Check>,
    /// Results that did not overflow where the expression is that is written now.
    in_range: Vec<u32>,
    /// What the expression that is written now always computes.
    computed: Vec<Check>,
    /// Dividend, divisor, and quotient or remainder of what it divides, always or sometimes.
    divisions: Vec<[u32; 3]>,
    /// Whether what is written now is only computed under a condition.
    is_optional: bool,
    /// Words that are not zero where the expression is that is written now.
    not_zero: Vec<u32>,
    /// Number of results that the function has.
    results: usize,
    /// Words that wait on the stack for the expression that is written now.
    waiting: usize,
    /// How deep in the stack a parameter is that is read, at most.
    reach: usize,
    /// What is left of [`MAX_CONTRACT_WORDS`] and of [`MAX_WORDS`].
    words: (Rc<Cell<usize>>, usize),
}

impl Speller<'_> {
    /// Another word or condition is written. `None` if there were too many.
    fn pay(&mut self) -> Option<()> {
        self.words.0.set(self.words.0.get().checked_sub(1)?);
        self.words.1 = self.words.1.checked_sub(1)?;
        Some(())
    }

    /// Forgets what an expression has needed that is not written after all. `state` tells whether finding
    /// out the types has read the state and the arguments.
    fn start_again(&mut self, state: (bool, bool), is_checked: bool, may_divide: bool) {
        (self.uses_state, self.uses_arguments) = state;
        (self.uses_loader, self.uses_panic) = (false, false);
        (self.uses_writer, self.changes, self.logs) = (false, false, [false; 5]);
        self.state = Some(0);
        self.kept.clear();
        (self.asks, self.divides) = ([false; 16], [false; 2]);
        self.answers.clear();
        self.with_data.clear();
        (self.reach, self.waiting) = (0, 0);
        (self.is_checked, self.may_divide, self.can_wrap) = (is_checked, may_divide, false);
        self.pending.clear();
        self.in_range.clear();
        self.carried.clear();
        self.blocks.clear();
    }
}

impl<'a> Bodies<'a> {
    pub(super) fn new(
        code: &'a [u8],
        analysis: &ContractAnalysis,
        variables: &'a [Variable],
        errors: impl Iterator<Item = &'a ParsedSig>,
        events: Events<'a>,
        taken: &BTreeSet<String>,
        signatures: &'a BTreeMap<String, Vec<String>>,
    ) -> Self {
        let unique = |name: &str| {
            let mut name = name.to_string();
            while taken.contains(&name) || variables.iter().any(|variable| variable.name == name) {
                name.insert(0, '_');
            }
            name
        };
        let insns = disassemble(code.get(..analysis.exec_len).unwrap_or(code));
        Self {
            code,
            cfg: ControlFlowGraph::build(&insns),
            insns,
            variables,
            errors: errors.map(|sig| (selector(&sig.canonical), sig)).collect(),
            events,
            is_solc: Compiler::of(code, analysis).is_some_and(|compiler| !compiler.is_solar),
            writer: unique("_store"),
            logger: ["_log0", "_log1", "_log2", "_log3", "_log4"].map(unique),
            loader: unique("_load"),
            text_loader: ["_loadText", "_loadTextUpTo"].map(unique),
            panic: unique("_panic"),
            divide: ["_div", "_mod"].map(unique),
            ask: [
                "_ask",
                "_askMany",
                "_askContract",
                "_askContractMany",
                "_call",
                "_callMany",
                "_callContract",
                "_callContractMany",
                "_askSilently",
                "_askManySilently",
                "_askContractSilently",
                "_askContractManySilently",
                "_callSilently",
                "_callManySilently",
                "_callContractSilently",
                "_callContractManySilently",
            ]
            .map(unique),
            signatures,
            budget: MAX_CONTRACT_WORK,
            first_budget: MAX_FIRST_WORK,
            wide_budgets: [MAX_WIDE_WORK; 2],
            forks: USUAL_FORKS,
            lacks_forks: false,
            words: Rc::new(Cell::new(MAX_CONTRACT_WORDS)),
            has_optional: false,
            optional: BTreeSet::new(),
        }
    }

    /// The function that bodies read slots with.
    pub(super) fn loader(&self) -> String {
        format!(
            "    /// The word of storage in `slot`, for what is not read like a declared variable.
    function {}(uint256 slot) private view returns (uint256 word) {{ assembly {{ word := sload(slot) }} }}",
            self.loader
        )
    }

    /// The function that bodies write slots with.
    pub(super) fn writer(&self) -> String {
        format!(
            "    /// Writes `word` to `slot`, for what is not written like a declared variable.
    function {}(uint256 slot, uint256 word) private {{ assembly {{ sstore(slot, word) }} }}",
            self.writer
        )
    }

    /// The functions that bodies emit events without a declaration with, as far as they are needed.
    pub(super) fn loggers(&self, logs: [bool; 5]) -> String {
        let needed = (self.logger.iter().enumerate()).zip(logs);
        needed
            .filter_map(|(named, is_needed)| is_needed.then_some(named))
            .map(|(count, name)| {
                let topics = |prefix: &str| -> String {
                    (0..count)
                        .map(|topic| format!(", {prefix}topic{topic}"))
                        .collect()
                };
                format!(
                    "    /// Emits an event with {count} topics whose declaration is not known.
    function {name}(bytes memory data{}) private {{ assembly {{ log{count}(add(data, 32), mload(data){}) }} }}
",
                    topics("uint256 "),
                    topics("")
                )
            })
            .collect()
    }

    /// The functions that bodies read a text of Vyper with, as far as they are needed.
    pub(super) fn text_loaders(&self, texts: [bool; 2]) -> String {
        let [checked, cut] = &self.text_loader;
        let copy = "text = new bytes(length);
        assembly { for { let i := 0 } and(lt(i, length), lt(i, most)) { i := add(i, 32) } { mstore(add(add(text, 32), i), sload(add(add(slot, 1), div(i, 32)))) } }";
        let whole = format!(
            "    /// The text that Vyper stores in `slot`: its length, and behind it what it says. It has to fit.
    function {checked}(uint256 slot, uint256 most) private view returns (bytes memory text) {{
        uint256 length; assembly {{ length := sload(slot) }} require(length <= most); {copy}
    }}
"
        );
        let part = format!(
            "    /// The text that Vyper stores in `slot`: its length, and behind it what it says. Zeros replace what does not
    /// fit, and a length that no memory can hold costs all gas.
    function {cut}(uint256 slot, uint256 most) private view returns (bytes memory text) {{
        uint256 length; assembly {{ length := sload(slot) if shr(32, length) {{ invalid() }} }} {copy}
    }}
"
        );
        let needed = [whole, part].into_iter().zip(texts);
        needed
            .filter_map(|(part, is_needed)| is_needed.then_some(part))
            .collect()
    }

    /// The function that bodies fail with where solc has a check.
    pub(super) fn panic(&self) -> String {
        format!(
            "    /// Fails like a check of solc: 0x11 is an overflow, and 0x12 a division by zero.
    function {}(uint256 code) private pure {{ assembly {{ mstore(0, shl(224, 0x4e487b71)) mstore(4, code) revert(0, 36) }} }}",
            self.panic
        )
    }

    /// The functions that bodies divide with where nothing says that the divisor is not zero, as far as they
    /// are needed.
    pub(super) fn dividers(&self, divides: [bool; 2]) -> String {
        let named = self.divide.iter().zip([("div", "/"), ("mod", "%")]);
        let needed = named
            .zip(divides)
            .filter_map(|(named, is_needed)| is_needed.then_some(named));
        needed
            .map(|(name, (opcode, operator))| {
                format!(
                    "    /// `a {operator} b`, and zero if `b` is zero, where Solidity fails.
    function {name}(uint256 a, uint256 b) private pure returns (uint256 result) {{ assembly {{ result := {opcode}(a, b) }} }}
"
                )
            })
            .collect()
    }

    /// The functions that bodies ask other contracts with, as far as they are needed.
    pub(super) fn askers(&self, asks: [bool; 16]) -> String {
        let mut parts = String::new();
        for (number, asks) in asks.chunks(4).enumerate() {
            let names = &self.ask[4 * number..];
            let [ask, ask_many, ask_contract, ask_contract_many] = [0, 1, 2, 3].map(|i| &names[i]);
            // The instruction, its value, and how that is declared and passed on.
            let (view, op, value, declared, passed) = match number % 2 {
                0 => (" view", "staticcall", "", "", ""),
                _ => ("", "call", " value,", " uint256 value,", " value,"),
            };
            let (bubble, fails) = match number / 2 {
                0 => (
                    "{ returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) }",
                    "as the call does, or without data if the answer is shorter",
                ),
                _ => (
                    "{ revert(0, 0) }",
                    "without data if the call fails or the answer is shorter",
                ),
            };
            if asks[0] || asks[2] {
                let _ = writeln!(
                    parts,
                    "    /// The word that `target` answers `data` with. Fails {fails}.
    function {ask}(address target,{declared} bytes memory data) private{view} returns (uint256 word) {{ assembly {{ if iszero({op}(gas(), target,{value} add(data, 32), mload(data), 0, 32)) {bubble} if lt(returndatasize(), 32) {{ revert(0, 0) }} word := mload(0) }} }}"
                );
            }
            if asks[1] || asks[3] {
                let _ = writeln!(
                    parts,
                    "    /// The first `count` words that `target` answers `data` with. Fails like `{ask}`.
    function {ask_many}(address target,{declared} bytes memory data, uint256 count) private{view} returns (uint256[] memory words) {{ words = new uint256[](count); assembly {{ if iszero({op}(gas(), target,{value} add(data, 32), mload(data), 0, 0)) {bubble} if lt(returndatasize(), mul(count, 32)) {{ revert(0, 0) }} returndatacopy(add(words, 32), 0, mul(count, 32)) }} }}"
                );
            }
            if asks[2] {
                let _ = writeln!(
                    parts,
                    "    /// The same as `{ask}`, but fails if `target` has no code.
    function {ask_contract}(address target,{declared} bytes memory data) private{view} returns (uint256) {{ assembly {{ if iszero(extcodesize(target)) {{ revert(0, 0) }} }} return {ask}(target,{passed} data); }}"
                );
            }
            if asks[3] {
                let _ = writeln!(
                    parts,
                    "    /// The same as `{ask_many}`, but fails if `target` has no code.
    function {ask_contract_many}(address target,{declared} bytes memory data, uint256 count) private{view} returns (uint256[] memory) {{ assembly {{ if iszero(extcodesize(target)) {{ revert(0, 0) }} }} return {ask_many}(target,{passed} data, count); }}"
                );
            }
        }
        parts
    }

    /// The body of `function`, if it is understood. `params` are its parameters if its signature is
    /// known, and `returns` the types of its results, as far as they are known.
    pub(super) fn body(
        &mut self,
        function: &FunctionEntry,
        params: Option<&[AbiType]>,
        returns: Option<&[Option<AbiType>]>,
    ) -> Option<Body> {
        let errors = std::mem::take(&mut self.errors);
        let events = std::mem::take(&mut self.events);
        let names = [&mut self.loader, &mut self.panic, &mut self.writer].map(std::mem::take);
        let ask = std::mem::take(&mut self.ask);
        let divide = std::mem::take(&mut self.divide);
        let logger = std::mem::take(&mut self.logger);
        let functions = (&divide, &ask, &logger);
        let declared = (&errors, &events);
        (self.lacks_forks, self.has_optional) = (false, false);
        self.optional.clear();
        let types = (params, returns);
        let mut body = self.body_with(declared, &names, functions, function, types, false);
        for are_optional in [false, true] {
            let is_tried = match are_optional {
                true => self.has_optional,
                false => self.lacks_forks,
            };
            if body.is_some() || !is_tried {
                continue;
            }
            let usual = (self.budget, self.first_budget);
            let wide = self.wide_budgets[usize::from(are_optional)];
            (self.budget, self.first_budget) = (wide, wide);
            self.forks = MAX_FORKS;
            body = self.body_with(declared, &names, functions, function, types, are_optional);
            self.forks = USUAL_FORKS;
            self.wide_budgets[usize::from(are_optional)] = self.budget;
            (self.budget, self.first_budget) = usual;
        }
        self.divide = divide;
        self.errors = errors;
        self.events = events;
        [self.loader, self.panic, self.writer] = names;
        self.ask = ask;
        self.logger = logger;
        body
    }

    fn body_with(
        &mut self,
        (errors, events): (&BTreeMap<[u8; 4], &ParsedSig>, &Events<'_>),
        [loader, panic, writer]: &[String; 3],
        (divide, ask, logger): (&[String; 2], &[String; 16], &[String; 5]),
        function: &FunctionEntry,
        (params, returns): (Option<&[AbiType]>, Option<&[Option<AbiType>]>),
        are_optional: bool,
    ) -> Option<Body> {
        let mut speller = Speller {
            variables: self.variables,
            errors,
            params: params.unwrap_or_default(),
            is_solc: self.is_solc,
            events,
            loader,
            writer,
            logger,
            panic,
            divide,
            ask,
            signatures: self.signatures,
            is_payable: function.mutability == Mutability::Payable,
            sources: Sources::default(),
            uses_state: false,
            uses_arguments: false,
            uses_loader: false,
            uses_writer: false,
            changes: false,
            logs: [false; 5],
            state: None,
            is_searching: false,
            outdated: Vec::new(),
            kept: Vec::new(),
            texts: [false; 2],
            uses_panic: false,
            divides: [false; 2],
            asks: [false; 16],
            answers: Vec::new(),
            with_data: Vec::new(),
            carried: Vec::new(),
            blocks: Vec::new(),
            can_wrap: false,
            is_checked: true,
            may_divide: false,
            pending: Vec::new(),
            in_range: Vec::new(),
            computed: Vec::new(),
            divisions: Vec::new(),
            is_optional: false,
            not_zero: Vec::new(),
            results: 0,
            waiting: 0,
            reach: 0,
            words: (self.words.clone(), MAX_WORDS),
        };
        let parts = parts(speller.params);
        if parts.len() > MAX_PARAMETERS {
            return None;
        }
        let usual = Sizes {
            arguments: (0..).zip(&parts).map(some_length).collect(),
            places: Places {
                gaps: vec![0; count_places(speller.params)],
                are_reversed: false,
            },
            tail: SOME_TAIL,
            answers: Vec::new(),
            are_given: false,
            are_optional,
        };
        let other_bits = have_unused_bits(speller.params).then(|| Sizes {
            are_given: true,
            ..usual.clone()
        });
        let later = self.budget.saturating_sub(self.first_budget);
        self.budget -= later;
        let (end, decided) = self
            .run(function, &usual, &[], (self.forks, false), &mut speller)
            .unzip();
        self.first_budget = self.budget;
        self.budget += later;
        if !parts.is_empty() && end.is_none() {
            return None;
        }
        if (end.as_ref()).is_some_and(|end| speller.goes_on_if_static(end, false)) {
            return None;
        }
        let given: Option<Vec<AbiType>> = returns.and_then(|types| types.iter().cloned().collect());
        let (results, found) = match given {
            Some(types) => (Results::Types(types), None),
            None => {
                let mut returned = Vec::new();
                returned_data(end.as_ref()?, &mut returned);
                match returned.is_empty() {
                    // The call always fails, which says nothing about the results.
                    true => (Results::Types(Vec::new()), None),
                    false => {
                        let results = speller.results(&returned, returns)?;
                        let found = match &results {
                            Results::Types(types) => Some(types.clone()),
                            Results::Words(_) => None,
                        };
                        (results, found)
                    }
                }
            }
        };
        let returns = match &results {
            Results::Types(types) => &types[..],
            Results::Words(_) => &[],
        };
        let is_text = matches!(returns, [ty] if ty.canonical() == "string") && parts.is_empty();
        speller.results = returns.len();
        let slots = speller.slots_from(0);
        let is_too_wide = slots > MAX_PARAMETERS
            || speller.results > MAX_RESULTS
            || slots + speller.results > MAX_REACH;
        if is_too_wide && !matches!(end, Some(End::Revert(_) | End::Invalid)) {
            return None;
        }
        // Finding out the types has read words as well.
        let state = (speller.uses_state, speller.uses_arguments);
        let ending = end.as_ref().and_then(|end| {
            // With checks that are left to solc, with none, and with quotients by anything as well.
            let ways = [(true, false), (false, false), (false, true)];
            ways.into_iter().find_map(|(is_checked, may_divide)| {
                loop {
                    speller.start_again(state, is_checked, may_divide);
                    let known = speller.outdated.len();
                    let ending = speller.ending(end, params.is_some(), &results);
                    // With a variable for each value that has turned out to be needed later.
                    if speller.outdated.len() == known || known >= MAX_KEPT {
                        return ending;
                    }
                }
            })
        });
        // It takes many calls to show this, so it comes last.
        let mut has_text = false;
        let text = match ending {
            Some(ending) => text_of(&ending.statements()),
            None if is_text => {
                has_text = true;
                let mut found = None;
                for sizes in std::iter::once(&usual).chain(&other_bits) {
                    speller.start_again(state, false, false);
                    let mut text = self.text_variable(function, sizes, &mut speller);
                    if text.is_none() {
                        speller.start_again(state, false, false);
                        text = self.plain_text(function, sizes, &mut speller);
                    }
                    if found.is_some() && found != text {
                        return None;
                    }
                    found = Some(text?);
                }
                format!("return {};", found?)
            }
            None => return None,
        };
        if speller.reach > MAX_REACH {
            return None;
        }
        if !has_text {
            let found = (end.as_ref()?, &decided.as_ref()?[..]);
            self.is_same_for_all_sizes(function, &parts, &usual, found, &mut speller)?;
            if let Some(sizes) = &other_bits {
                let (end, _) = self.run(function, sizes, &[], (self.forks, false), &mut speller)?;
                if end != *found.0 {
                    return None;
                }
            }
        }
        if speller.uses_state && function.mutability == Mutability::Pure {
            return None;
        }
        let writes = speller.uses_writer || speller.changes;
        if writes && matches!(function.mutability, Mutability::Pure | Mutability::View) {
            return None;
        }
        // Nothing comes behind the last statement.
        let text = match text.strip_suffix(" return;") {
            Some(text) if writes => text.to_string(),
            _ => text,
        };
        let text = match speller.can_wrap {
            true => format!("unchecked {{ {text} }}"),
            false => text,
        };
        Some(Body {
            text,
            names_arguments: speller.uses_arguments,
            names_results: returns.len() > MAX_RETURNED_AT_ONCE,
            loads: speller.uses_loader,
            stores: speller.uses_writer,
            logs: speller.logs,
            texts: speller.texts,
            panics: speller.uses_panic,
            divides: speller.divides,
            asks: speller.asks,
            returns: found,
        })
    }

    /// `Some` if a call ends with `end` whatever the sizes are that others choose. `decided` is what it decides for the
    /// `usual` ones.
    ///
    /// Each size is changed alone. That is enough because no comparison may turn with two of them, and because the
    /// result of one that turns only leads to a jump, which is seen. Without any data from another contract, the code
    /// may take another way to the same end, as solc does not copy it then.
    fn is_same_for_all_sizes(
        &mut self,
        function: &FunctionEntry,
        parts: &[bool],
        usual: &Sizes,
        (end, decided): (&End, &[(usize, Decision)]),
        speller: &mut Speller<'_>,
    ) -> Option<()> {
        let answers = speller.sources.answers();
        let is_optional = |call: usize| {
            let kind = speller.sources.called(call as u32).kind;
            usual.are_optional && answers[call] == 0 && kind == Kind::Call
        };
        let are_optional: Vec<bool> = (0..answers.len()).map(is_optional).collect();
        if answers.iter().any(|&words| words > 0) {
            let (found, _) = self.run(function, usual, &[], (self.forks, true), speller)?;
            if found != *end {
                return None;
            }
        }
        // Two places are equal for some call if they can come in either order, which no gap shows.
        let places = usual.places.gaps.len();
        if places > 1 {
            let mut reversed = usual.clone();
            reversed.places.are_reversed = true;
            let (found, log) = self.run(function, &reversed, &[], (self.forks, false), speller)?;
            if found != *end || swaps_numbers(decided, &log) {
                return None;
            }
        }
        let arguments = parts.iter().enumerate();
        let sizes = (arguments.map(|(number, are_bytes)| (Size::Argument(number), *are_bytes)))
            .chain((0..places).map(|number| (Size::Gap(number), true)))
            .chain([(Size::Tail, true)])
            .chain((0..answers.len()).map(|call| (Size::Answer(call), true)));
        let mut spreads = Vec::new();
        for (size, are_bytes) in sizes {
            if matches!(size, Size::Gap(_)) {
                // Calls of one size, so that only what asks for the place turns.
                let mut run = |gap: usize| {
                    let mut sizes = usual.with(size, gap);
                    sizes.tail += SIZES[0][2] - gap;
                    let (_, log) = self.run(function, &sizes, &[], (self.forks, false), speller)?;
                    Some(log)
                };
                let [a, b, c] = SIZES[0].map(&mut run);
                if turns_in_front(SIZES[0], [&a?, &b?, &c?]) {
                    return None;
                }
            }
            // What a call decides with this size, if it goes the same way to the same end.
            let mut run = |length: usize| -> Option<Option<Decided>> {
                let sizes = usual.with(size, length);
                let (found, log) = self.run(function, &sizes, &[], (self.forks, false), speller)?;
                if let Size::Answer(call) = size
                    && (answers[call], length) == (0, 0)
                {
                    return found.is_without_data(end, call as u32).then_some(None);
                }
                let places = decided.iter().map(|(place, _)| *place);
                let is_same = found == *end && log.iter().map(|(place, _)| *place).eq(places);
                is_same.then_some(Some(log))
            };
            // An answer that is shorter than a word leads to an end of its own, see [`Call::optional`]. The marks have
            // shown for each kind of answer that its size does not matter, and each call follows all kinds, so a few
            // sizes have to do.
            let is_optional = matches!(size, Size::Answer(call) if are_optional[call]);
            let least = if is_optional { SIZES[0][0] } else { 0 };
            let samples: &[[usize; 3]] = match are_bytes {
                true if is_optional => &SIZES[..1],
                true => &SIZES,
                false => &COUNTS,
            };
            // No length is shorter, and without any data solc does not copy an answer.
            let mut others = BTreeSet::from([0]);
            let mut lines: Vec<([usize; 3], [Decided; 3])> = Vec::new();
            for lengths in samples {
                let [a, b, c] = lengths.map(&mut run);
                let logs = [a??, b??, c??];
                let [a, b, c] = &logs;
                // If nothing uneven is done with a number that grows, all numbers grow evenly from one byte to the
                // next, and the rest cannot matter.
                let rounds = are_bytes && (!lines.is_empty() || depends_on_rest(a, b));
                others.extend(turning_points(*lengths, rounds, least, [a, b, c])?);
                if (lines.last()).is_some_and(|(_, before)| depends_on_rest(&before[0], a)) {
                    others.extend(32..64);
                }
                lines.push((*lengths, logs));
                if !rounds {
                    break;
                }
                others.insert(1);
            }
            if is_optional {
                others.extend([1, 16, 31]);
            }
            let mut tried = Vec::new();
            for length in others {
                tried.extend(run(length)?);
            }
            spreads.push(spread(decided, &lines, least, &tried)?);
        }
        (!turns_together(decided, &spreads)).then_some(())
    }

    /// How a call with these sizes ends, and what it decides. The last two are for [`Program::follow`] and
    /// [`Call::tries_short`].
    fn run(
        &mut self,
        function: &FunctionEntry,
        sizes: &Sizes,
        storage: &[(Bytes, Bytes)],
        (forks, tries_short): (usize, bool),
        speller: &mut Speller<'_>,
    ) -> Option<(End, Decided)> {
        let mut calldata = speller.calldata(&function.selector, sizes)?;
        let len = calldata.len().checked_add(sizes.tail)?;
        if len > MAX_CALLDATA {
            return None;
        }
        while calldata.len() < len {
            calldata.extend(speller.sources.unknown());
        }
        calldata.truncate(len);
        self.budget = self.budget.checked_sub(len / 8)?;
        let log = Log::default();
        let optional = sizes.are_optional.then(|| self.optional.clone());
        let call = Call {
            calldata: &calldata,
            may_have_value: !function.has_nonpayable_guard,
            storage,
            behind: &sizes.answers,
            tries_short,
            optional: optional.as_ref(),
            log: Some(&log),
        };
        let end = self.follow_call(&call, &mut speller.sources, forks);
        self.has_optional |= speller.sources.has_optional();
        self.optional.extend(&speller.sources.optional);
        Some((end?, log.into_inner()))
    }

    /// `Some` if `run` gives something for each length of a text in storage, and each size of the data behind the
    /// arguments. It gets both, and returns what the call decides, if that ends as it should.
    ///
    /// Texts of up to `most` bytes are looked at word by word. The words of longer ones are copied in loops, whose
    /// numbers have to grow evenly. If something is computed from the rest that a length leaves, the code may do
    /// something else for each rest, so each has three lengths of its own.
    fn is_same_for_all_texts(
        most: usize,
        run: &mut dyn FnMut(usize, usize) -> Option<Decided>,
    ) -> Option<()> {
        let least = most + 1;
        let long = least.next_multiple_of(32) + 64;
        let (mut longer, is_even) = Self::run_word(long, run)?;
        let mut others = BTreeSet::from([least]);
        for rest in (0..32).filter(|rest| !is_even || matches!(rest, 0 | 1 | 31)) {
            let lengths = [0, 32, 64].map(|more| long + more + rest);
            let [a, b, c] = lengths.map(|length| run(length, SOME_TAIL));
            let three = [a?, b?, c?];
            let [a, b, c] = &three;
            others.extend(turning_points_of_text(lengths, least, [a, b, c])?);
            longer.extend(three);
        }
        for length in others {
            longer.push(run(length, SOME_TAIL)?);
        }

        let mut shorter = vec![run(0, SOME_TAIL)?];
        for word in (0..most).step_by(32) {
            shorter.extend(Self::run_word(word, run)?.0);
            if word + 32 <= most {
                shorter.push(run(word + 32, SOME_TAIL)?);
            }
        }

        let moves = |logs: &[Decided]| {
            let logs: Vec<_> = logs.iter().map(|log| &log[..]).collect();
            moved_places(&logs)
        };
        let moved = &moves(&shorter) | &moves(&longer);
        for length in [0, long] {
            let [a, b, c] = SIZES[0].map(|tail| run(length, tail));
            let (a, b, c) = (a?, b?, c?);
            let turns = turning_points(SIZES[0], true, 0, [&a, &b, &c])?;
            // No comparison may turn with both sizes.
            let is_apart = moved_places(&[&a, &b, &c]).is_disjoint(&moved);
            if depends_on_rest(&a, &b) || !is_apart {
                return None;
            }
            for tail in BTreeSet::from([0, 1]).into_iter().chain(turns) {
                run(length, tail)?;
            }
        }
        Some(())
    }

    /// Runs texts with so many whole words and a part of another one. All of these lengths are tried only if something
    /// is computed from the rest, and `false` is returned as well then.
    fn run_word(
        word: usize,
        run: &mut dyn FnMut(usize, usize) -> Option<Decided>,
    ) -> Option<(Vec<Decided>, bool)> {
        let lengths = [word + 1, word + 16, word + 31];
        let [a, b, c] = lengths.map(|length| run(length, SOME_TAIL));
        let mut logs = vec![a?, b?, c?];
        let is_even = is_same_inside_a_word(lengths, [&logs[0], &logs[1], &logs[2]]);
        if !is_even {
            for length in (word + 2..word + 31).filter(|&length| length != word + 16) {
                logs.push(run(length, SOME_TAIL)?);
            }
        }
        Some((logs, is_even))
    }

    fn follow_call(&mut self, call: &Call<'_>, sources: &mut Sources, forks: usize) -> Option<End> {
        let program = Program {
            code: self.code,
            insns: &self.insns,
            jumpdests: &self.cfg.valid_jumpdests,
        };
        let limit = self.budget.min(MAX_CALL_WORK);
        let mut left = limit;
        let found = program.follow(call, sources, &mut left, forks);
        self.lacks_forks |= sources.lacks_forks;
        self.budget -= limit - left;
        found
    }

    /// The text in storage that the call returns, whatever its length is.
    fn text_variable(
        &mut self,
        function: &FunctionEntry,
        usual: &Sizes,
        speller: &mut Speller<'_>,
    ) -> Option<String> {
        // The slot with the length is loaded first.
        let slot = speller.sources.first_load()?;
        let (path, ty) = speller.variable(&slot, 0)?;
        if *ty != StorageType::Text {
            return None;
        }
        speller.uses_state = true;
        let mut run = |len: usize, tail: usize, last: Option<u8>| -> Option<Decided> {
            let mut content: Vec<Byte> = Vec::new();
            let word = if len < LONG_TEXT {
                let mut word = speller.sources.load(&slot);
                word[..32 - len].fill(ZERO);
                if let Some(last) = last {
                    word[1] = Byte::Literal(last);
                }
                content.extend(word.iter().rev().take(len));
                word[0] = Byte::Literal(2 * len as u8);
                word
            } else {
                if len > MAX_CALLDATA {
                    return None;
                }
                let start = speller.sources.data(&slot);
                for word in 0..len.div_ceil(32) {
                    let at = literal(Word::new(word as u128));
                    let at = speller.sources.binary(0x01, &start, &at);
                    let word = speller.sources.load(&at);
                    content.extend(word.iter().rev());
                }
                content.truncate(len);
                literal(Word::new(2 * len as u128 + 1))
            };
            let sizes = usual.with(Size::Tail, tail);
            let (end, log) = self.run(function, &sizes, &[(slot, word)], (0, false), speller)?;
            let End::Return(data) = end else {
                return None;
            };
            let mut expected = Vec::new();
            for word in [0x20, len] {
                expected.extend(literal(Word::new(word as u128)).iter().rev());
            }
            expected.extend(content);
            let is_text =
                data.starts_with(&expected) && data.len() >= 64 + len.next_multiple_of(32);
            is_text.then_some(log)
        };
        let mut run = |len: usize, tail: usize| {
            if len + 1 < LONG_TEXT || len >= LONG_TEXT {
                return run(len, tail, None);
            }
            // The last byte of the text is next to the length. A shift by one bit mixes them, which the bytes here
            // cannot describe unless both are known. These two values differ in each bit.
            let [a, b] = [0x55, 0xaa].map(|last| run(len, tail, Some(last)));
            let (a, b) = (a?, b?);
            (a == b).then_some(a)
        };
        Self::is_same_for_all_texts(LONG_TEXT - 1, &mut run)?;
        Some(path)
    }

    /// The text in storage that the call returns, if it is stored like Vyper does it: its length, and its
    /// content in the slots behind it.
    fn plain_text(
        &mut self,
        function: &FunctionEntry,
        usual: &Sizes,
        speller: &mut Speller<'_>,
    ) -> Option<String> {
        // The slot with the length is loaded first.
        let slot = speller.sources.first_load()?;
        let mut content: Vec<Byte> = Vec::new();
        for word in 1..=MAX_PLAIN_WORDS {
            let at = literal(Word::new(word as u128));
            let at = speller.sources.binary(0x01, &slot, &at);
            content.extend(speller.sources.load(&at).iter().rev());
        }
        // What the call returns if there is a text of this length, of which it reads up to `most` bytes.
        let returned = |len: usize, most: usize| -> Vec<Byte> {
            let mut data = Vec::new();
            for word in [0x20, len] {
                data.extend(literal(Word::new(word as u128)).iter().rev());
            }
            data.extend(&content[..len.min(most)]);
            data.resize(64 + len.next_multiple_of(32), ZERO);
            data
        };
        let mut ends = |len: usize, tail: usize| {
            let storage = [(slot, literal(Word::new(len as u128)))];
            let sizes = usual.with(Size::Tail, tail);
            self.run(function, &sizes, &storage, (0, false), speller)
        };
        let mut most = 0;
        while most < content.len() {
            let len = most + 32;
            match ends(len, SOME_TAIL)?.0 {
                End::Return(data) if data == returned(len, len) => most = len,
                _ => break,
            }
        }
        if most == 0 {
            return None;
        }
        // Longer texts are all refused, or all cut off.
        let is_refused = ends(most + 1, SOME_TAIL)?.0 == End::Revert(Vec::new());
        let mut run = |len: usize, tail: usize| {
            let (end, log) = ends(len, tail)?;
            let is_same = match is_refused && len > most {
                true => end == End::Revert(Vec::new()),
                false => end == End::Return(returned(len, most)),
            };
            is_same.then_some(log)
        };
        Self::is_same_for_all_texts(most, &mut run)?;
        let way = usize::from(!is_refused);
        let slot = speller.inside(RETURN, |speller| speller.slot(&slot))?;
        speller.uses_state = true;
        speller.texts[way] = true;
        Some(format!("string({}({slot}, {most}))", self.text_loader[way]))
    }
}

/// A length for the part of the arguments with this number, which is different for each, and whether it is in
/// bytes.
fn some_length((number, are_bytes): (usize, &bool)) -> usize {
    match are_bytes {
        true => 37 + 64 * number,
        false => 3 + number,
    }
}

fn elementary(ty: &AbiType) -> Option<&str> {
    match &ty.base {
        TypeBase::Elementary(name) if !ty.is_reference() => Some(name),
        _ => None,
    }
}

fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak(signature.as_bytes()).to_be_bytes();
    std::array::from_fn(|i| hash[i])
}

/// The data of each `RETURN` that a call may end with.
fn returned_data<'a>(end: &'a End, found: &mut Vec<&'a [Byte]>) {
    match end {
        End::Return(data) => found.push(data),
        End::Revert(_) | End::Forwarded(_) | End::Invalid | End::Again(..) => {}
        End::Called(_, _, end) | End::Sent(_, end) | End::Wrote(_, end) | End::Logged(_, end) => {
            returned_data(end, found);
        }
        End::Loop(repeated) => returned_data(&repeated.end, found),
        End::Either(either) => either.1.iter().for_each(|end| returned_data(end, found)),
    }
}

/// The type of a variable that needs so many bytes, or only one bit.
fn number_of(width: u8) -> String {
    match width {
        0 => "bool".to_string(),
        20 => "address".to_string(),
        _ => format!("uint{}", 8 * u32::from(width)),
    }
}

/// The word that starts at byte `at` of `data`.
fn word_at(data: &[Byte], at: usize) -> Option<Bytes> {
    let word = data.get(at..at + 32)?;
    Some(std::array::from_fn(|i| word[31 - i]))
}

/// The statement that reverts with `reason` unless `condition` holds.
fn required(condition: &str, reason: &str) -> Vec<Statement> {
    let comma = if reason.is_empty() { "" } else { ", " };
    let text = format!("require({condition}{comma}{reason});");
    vec![Statement::new(text)]
}

/// The text that `data` encodes as solc does, as a literal. Characters that need more than `\` to be written or read
/// safely are not supported.
fn literal_text(data: &[Byte]) -> Option<String> {
    let word = |at: usize| -> Option<usize> {
        let word = data.get(at..at + 32)?;
        known(&std::array::from_fn(|i| word[31 - i]))?.as_usize()
    };
    if word(0)? != 0x20 {
        return None;
    }
    let len = word(32).filter(|&len| len <= MAX_TEXT)?;
    let mut text = String::from('"');
    let (content, padding) = data.get(64..)?.split_at_checked(len)?;
    // Assembly can leave the zeros out that solc fills the last word with.
    if !data.len().is_multiple_of(32)
        || padding.len() >= 32
        || padding.iter().any(|byte| *byte != ZERO)
    {
        return None;
    }
    for byte in content {
        match byte {
            Byte::Literal(byte @ (b'"' | b'\\')) => {
                text.push('\\');
                text.push(char::from(*byte));
            }
            Byte::Literal(byte @ b' '..=b'~') => text.push(char::from(*byte)),
            _ => return None,
        }
    }
    text.push('"');
    Some(text)
}

/// The number behind `prefix` in the name of a type, such as 8 in `uint8`.
fn width(name: &str, prefix: &str) -> Option<usize> {
    name.strip_prefix(prefix)?.parse().ok()
}

/// `word` as a literal of type `ty`, if it is a value of that type.
fn literal_value(word: Word, ty: &str) -> Option<String> {
    let bytes = word.to_be_bytes();
    let is_below = |bits: usize| bytes[..32 - bits / 8].iter().all(|&byte| byte == 0);
    if ty == "bool" {
        return (word <= Word::ONE).then(|| (word == Word::ONE).to_string());
    }
    if ty == "address" {
        return is_below(160).then(|| match word {
            Word::ZERO => "address(0)".to_string(),
            _ => checksummed(&bytes[12..]),
        });
    }
    if let Some(bits) = width(ty, "uint") {
        return is_below(bits).then(|| match word.as_u128() {
            Some(number) => number.to_string(),
            None => format!("0x{}", hex::encode(bytes)),
        });
    }
    if let Some(bits) = width(ty, "int") {
        let limit = 1u128 << (bits - 1).min(127);
        let negative = Word::apply(0x03, Word::ZERO, word)?;
        return match (word.as_u128(), negative.as_u128()) {
            (Some(number), _) if number < limit => Some(number.to_string()),
            (_, Some(number)) if number < limit => Some(format!("-{number}")),
            _ => None,
        };
    }
    // solc takes 20 bytes for an address.
    let len = width(ty, "bytes").filter(|&len| len != 20)?;
    let is_value = bytes[len..].iter().all(|&byte| byte == 0);
    is_value.then(|| format!("0x{}", hex::encode(&bytes[..len])))
}

/// `word` as the hash of the slot that it is the hash of, which is where the elements of an array start.
/// Only the first slots are recognized.
fn hashed_slot(word: Word) -> Option<String> {
    static HASHES: LazyLock<HashMap<Word, u8>> = LazyLock::new(|| {
        let hash = |slot: u8| keccak(&Word::new(slot.into()).to_be_bytes());
        (0..=u8::MAX).map(|slot| (hash(slot), slot)).collect()
    });
    let slot = HASHES.get(&word)?;
    Some(format!("uint256(keccak256(abi.encode({slot})))"))
}

/// An address as solc wants it, with the check in the case of its letters (EIP-55).
fn checksummed(address: &[u8]) -> String {
    let digits = hex::encode(address);
    let hash = crate::keccak256_hex(digits.as_bytes());
    let mut out = String::from("0x");
    for (digit, check) in digits.chars().zip(hash.chars().skip(2)) {
        out.push(if check >= '8' {
            digit.to_ascii_uppercase()
        } else {
            digit
        });
    }
    out
}

/// Whether `expression` has an operator outside of all brackets.
fn has_operator(expression: &str) -> bool {
    let mut depth = 0usize;
    expression.bytes().any(|byte| {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0 && byte == b' '
    })
}

/// `expression` as an operand of any operator.
fn in_brackets(expression: String) -> String {
    match has_operator(&expression) {
        true => format!("({expression})"),
        false => expression,
    }
}

/// `expression` as an operand of `&&`.
fn operand_of_and(expression: String) -> String {
    match expression.contains(" || ") {
        true => format!("({expression})"),
        false => expression,
    }
}

/// `run` of `word`, which is an expression of type `uint256`, if it is at the low end.
fn part(run: Run, word: String) -> Option<Typed> {
    if run.at != 0 {
        return None;
    }
    let ty = format!("uint{}", 8 * u32::from(run.len));
    if run.len == 32 {
        return Some((word, ty));
    }
    let shift = match run.from {
        0 => word,
        from => format!("{} >> {}", in_brackets(word), 8 * u32::from(from)),
    };
    Some((format!("{ty}({shift})"), ty))
}

/// `expression` of type `from` as one of type `to` with the same word.
fn converted((expression, from): Typed, to: &str) -> Option<String> {
    if from == to {
        return Some(expression);
    }
    let (narrow, wide) = (width(&from, "uint"), width(to, "uint"));
    if let (Some(narrow), Some(wide)) = (narrow, wide) {
        return (narrow <= wide).then_some(expression);
    }
    if let (Some(narrow), Some(wide)) = (width(&from, "int"), width(to, "int")) {
        return (narrow <= wide).then_some(expression);
    }
    if width(&from, "int").is_some_and(|bits| bits < 256) {
        let word = format!("int256({expression})");
        return (to == "uint256").then(|| format!("uint256({word})"));
    }
    match (from.as_str(), to) {
        ("address", "uint160") => Some(format!("uint160({expression})")),
        ("address", _) if wide > Some(160) => Some(format!("uint160({expression})")),
        ("uint160", "address") => Some(format!("address({expression})")),
        (_, "address") if narrow.is_some_and(|bits| bits < 160) => {
            Some(format!("address(uint160({expression}))"))
        }
        ("bytes32" | "int256", "uint256") | ("uint256", "bytes32" | "int256") => {
            Some(format!("{to}({expression})"))
        }
        _ => None,
    }
}

/// The word of the argument with this number, if its type is a value.
fn argument(sources: &mut Sources, number: u32, ty: &str) -> Option<Bytes> {
    let source = Source::Argument(number, ty == "bool");
    if let Some((len, has_sign)) = width_of(ty) {
        return Some(match has_sign && len < 32 {
            true => sources.word(Source::Signed(number, len as u8), 32),
            false => sources.word(source, len),
        });
    }
    let len = width(ty, "bytes").filter(|len| (1..=32).contains(len))?;
    let mut word = sources.word(source, 32);
    word[..32 - len].fill(ZERO);
    Some(word)
}

impl<'a> Speller<'a> {
    /// The calldata of a well-formed call, whose arguments have these lengths.
    fn calldata(&mut self, selector: &str, sizes: &Sizes) -> Option<Vec<Byte>> {
        let selector = hex::decode(selector.strip_prefix("0x")?).ok()?;
        let mut calldata: Vec<Byte> = selector.into_iter().map(Byte::Literal).collect();
        if calldata.len() != 4 {
            return None;
        }
        let params = self.params;
        self.sources.layout = Some(Layout::of(params)?);
        self.sources.given = sizes.are_given.then(Vec::new);
        let mut named = |sources: &mut Sources, number: usize| {
            let ty = elementary(&params[number])?;
            let word = argument(sources, number as u32, ty)?;
            Some(sources.given(word, used_bytes(ty)?))
        };
        let mut lengths = sizes.arguments.iter().copied();
        let gaps = sizes.places.gaps.iter().copied();
        let mut places = (gaps, sizes.places.are_reversed);
        let encoded = encode(
            params,
            &mut lengths,
            &mut places,
            &mut self.sources,
            &mut named,
        )?;
        calldata.extend(encoded);
        Some(calldata)
    }

    /// Words on the stack that the parameters from this one on take. An argument without a fixed size is a
    /// place and a length.
    fn slots_from(&self, number: usize) -> usize {
        let slots = |ty: &AbiType| 1 + usize::from(ty.is_calldata_slice());
        self.params[number..].iter().map(slots).sum()
    }

    /// What a call does that ends with `end`. If the signature is not known, a call that fails may just
    /// lack arguments.
    fn ending(&mut self, end: &End, has_signature: bool, returns: &Results) -> Option<Ending> {
        match end {
            End::Return(data) => self.checked(|speller| speller.returned(data, returns)),
            End::Revert(data) if has_signature => self.checked(|speller| speller.reverted(data)),
            // With a wrong signature, it may be the arguments that the code refuses.
            End::Invalid if has_signature => self.checked(|_| {
                let failure = "assembly { invalid() }";
                Some(Ending::Failure(failure.to_string()))
            }),
            End::Revert(_) | End::Invalid => None,
            End::Forwarded(_) => self.checked(|_| Some(Ending::Failure(FORWARD.to_string()))),
            End::Sent(call, end) => self.sent(*call, end, has_signature, returns),
            End::Called(call, is_silent, end) => self.asked(*call, false, *is_silent, |speller| {
                speller.ending(end, has_signature, returns)
            }),
            End::Wrote(state, end) => self.wrote(*state, |speller| {
                speller.ending(end, has_signature, returns)
            }),
            End::Logged(event, end) => {
                let event = self.sources.logged(*event).clone();
                let statement = self.checked(|speller| speller.emitted(&event))?;
                self.changes = true;
                let rest = self.ending(end, has_signature, returns)?;
                Some(rest.behind(vec![Statement::new(statement)]))
            }
            End::Loop(repeated) => self.repeated(repeated, has_signature, returns),
            End::Again(number, words) => self.again(*number, words),
            End::Either(either) => {
                let (question, ends) = &**either;
                // The check that a contract is there belongs to the call that follows.
                if let [End::Revert(data), End::Sent(call, end)] = ends
                    && data.is_empty()
                    && self.asks_for_code(question, *call)
                    && let Some((end, is_silent)) = self.fails_with(*call, end)
                {
                    return self.asked(*call, true, is_silent, |speller| {
                        speller.ending(end, has_signature, returns)
                    });
                }
                if let [End::Revert(data), End::Called(call, is_silent, end)] = ends
                    && data.is_empty()
                    && self.asks_for_code(question, *call)
                {
                    return self.asked(*call, true, *is_silent, |speller| {
                        speller.ending(end, has_signature, returns)
                    });
                }
                if self.is_checked && has_signature {
                    for (answer, [fails, other]) in [(true, [0, 1]), (false, [1, 0])] {
                        let Some(check) = self.check(question, answer, &ends[fails]) else {
                            continue;
                        };
                        self.pending.push(check);
                        return self.given(question, !answer, |speller| {
                            speller.ending(&ends[other], has_signature, returns)
                        });
                    }
                }
                // Both ways may end in the same way, and then nobody has to say what the question is.
                let were_checked = !self.pending.is_empty();
                if were_checked {
                    self.checked(|speller| speller.answered(question, true))?;
                }
                let [yes, no] = [true, false].map(|answer| {
                    self.given(question, answer, |speller| {
                        speller.ending(&ends[usize::from(!answer)], has_signature, returns)
                    })
                });
                let (yes, no) = (yes?, no?);
                if yes == no {
                    return (!were_checked).then_some(yes);
                }
                let asked = self.sources.run(question).map(|run| run.source);
                let is_about_success = matches!(asked, Some(Source::Sent(_)));
                let mut is = |answer| self.answered(question, answer);
                let all = |condition: String, rest: String| {
                    format!("{} && {}", operand_of_and(condition), operand_of_and(rest))
                };
                Some(match (yes, no) {
                    (Ending::Flag(yes), Ending::Flag(no)) => {
                        let (is_so, is_not) = (is(true)?, is(false)?);
                        // A flag in storage is still returned as it is where the answer says what it is.
                        let shown = |value: String, answer: bool| match value == is_not {
                            true => (!answer).to_string(),
                            false => value,
                        };
                        let (yes, no) = (shown(yes, true), shown(no, false));
                        match (yes.as_str(), no.as_str()) {
                            // Nothing would compute what the checks before the question are about.
                            ("true", "true") | ("false", "false") if were_checked => return None,
                            ("true", "true") | ("false", "false") => Ending::Flag(yes),
                            ("true", "false") => Ending::Flag(is_so),
                            ("false", "true") => Ending::Flag(is_not),
                            ("true", _) => Ending::Flag(format!("{is_so} || {no}")),
                            (_, "true") => Ending::Flag(format!("{is_not} || {yes}")),
                            ("false", _) => Ending::Flag(all(is_not, no)),
                            (_, "false") => Ending::Flag(all(is_so, yes)),
                            _ => Ending::Other(vec![
                                Statement::new(format!("if ({is_so}) {{ return {yes}; }}")),
                                Statement::new(format!("return {no};")),
                            ]),
                        }
                    }
                    (Ending::Revert(reason), other) => other.behind(required(&is(false)?, &reason)),
                    (other, Ending::Revert(reason)) => other.behind(required(&is(true)?, &reason)),
                    (Ending::Failure(failure), other) => {
                        let fails = format!("if ({}) {{ {failure} }}", is(true)?);
                        other.behind(vec![Statement::new(fails)])
                    }
                    (other, Ending::Failure(failure)) => {
                        let fails = format!("if ({}) {{ {failure} }}", is(false)?);
                        other.behind(vec![Statement::new(fails)])
                    }
                    (yes, no) => {
                        let (mut yes, mut no) = (yes.statements(), no.statements());
                        let block =
                            |statements: &[Statement]| format!("{{ {} }}", text_of(statements));
                        // What happens if another contract has failed comes first, as in most sources.
                        if is_about_success && ends[1].is_refusal() && !ends[0].is_refusal() {
                            let first =
                                format!("if ({}) {}", self.answered(question, false)?, block(&no));
                            return Some(Ending::Other(yes).behind(vec![Statement::new(first)]));
                        }
                        let shared = shared_end(&yes, &no);
                        yes.truncate(yes.len() - shared);
                        let rest = no.split_off(no.len() - shared);
                        // Named results are assigned, and that does not leave the function.
                        let is_left = shared == 0 && !returns.are_named();
                        if yes.is_empty() {
                            let first = format!("if ({}) {}", is(false)?, block(&no));
                            return Some(Ending::Other(rest).behind(vec![Statement::new(first)]));
                        }
                        let first = format!("if ({}) {}", is(true)?, block(&yes));
                        if is_left {
                            return Some(Ending::Other(no).behind(vec![Statement::new(first)]));
                        }
                        let other = match no.is_empty() {
                            true => String::new(),
                            false => format!(" else {}", block(&no)),
                        };
                        Ending::Other(rest).behind(vec![Statement::new(first + &other)])
                    }
                })
            }
        }
    }

    /// A loop, with a variable for each word that its rounds change.
    fn repeated(
        &mut self,
        repeated: &Repeated,
        has_signature: bool,
        returns: &Results,
    ) -> Option<Ending> {
        let known = self.carried.len();
        let first = &repeated.first;
        if !first.iter().all(|variable| variable.is_settled) || known + first.len() > MAX_CARRIED {
            return None;
        }
        let types: Vec<String> = first
            .iter()
            .map(|variable| number_of(variable.width))
            .collect();
        let declared = self.checked(|speller| {
            let values = first
                .iter()
                .zip(&types)
                .enumerate()
                .map(|(i, (variable, ty))| {
                    let value = speller.inside(i, |speller| speller.spell(&variable.word, ty))?;
                    let name = format!("{LOOP}{}", known + i);
                    let text = format!("{ty} {name} = {value};");
                    Some(Statement::declaring(name, text))
                });
            values.collect::<Option<Vec<_>>>()
        })?;
        for (i, (variable, ty)) in first.iter().zip(types).enumerate() {
            let waiting = self.waiting + i;
            (self.carried).push((repeated.number, variable.place, ty, waiting));
        }
        let facts = (self.not_zero.len(), self.in_range.len());
        let [before, state] = repeated.states;
        let rest = |speller: &mut Self| speller.rounds(repeated, has_signature, returns);
        let written = self.inside(first.len(), |speller| match before == state {
            true => rest(speller),
            false => speller.changed(before, state, |_| Some(Vec::new()), rest),
        });
        self.not_zero.truncate(facts.0);
        self.in_range.truncate(facts.1);
        self.carried.truncate(known);
        Some(written?.behind(declared))
    }

    /// The loop itself, and what comes behind it. If each round begins with a question, and only one answer to it leads
    /// to another round, that is the condition of the loop.
    fn rounds(
        &mut self,
        repeated: &Repeated,
        has_signature: bool,
        returns: &Results,
    ) -> Option<Ending> {
        let number = repeated.number;
        let block = |speller: &mut Self, end: &End| {
            // Named results are assigned, and that does not leave the loop.
            if returns.are_named() && end.may_return() {
                return None;
            }
            speller.blocks.push(number);
            let block = speller.ending(end, has_signature, returns);
            speller.blocks.pop();
            let mut block = block?.statements();
            if block.last().is_some_and(|last| last.text == "continue;") {
                block.pop();
            }
            Some(text_of(&block))
        };
        if let End::Either(either) = &repeated.end {
            let (question, ends) = &**either;
            let go_on = [&ends[0], &ends[1]].map(|end| end.has_round(number));
            for (answer, inner, rest) in [(true, 0, 1), (false, 1, 0)] {
                let is_failure = matches!(ends[rest], End::Revert(_) | End::Invalid);
                if !go_on[inner] || go_on[rest] || is_failure {
                    continue;
                }
                let condition = self.checked(|speller| speller.answered(question, answer))?;
                let block = self.given(question, answer, |speller| block(speller, &ends[inner]))?;
                let rest = self.given(question, !answer, |speller| {
                    speller.ending(&ends[rest], has_signature, returns)
                })?;
                let rounds = format!("while ({condition}) {{ {block} }}");
                return Some(rest.behind(vec![Statement::new(rounds)]));
            }
        }
        let block = block(self, &repeated.end)?;
        Some(Ending::one(format!("while (true) {{ {block} }}")))
    }

    /// The statements that begin another round of the loop with this number, with these words.
    fn again(&mut self, number: u32, words: &[Carried]) -> Option<Ending> {
        // `continue` is about the innermost loop.
        if self.blocks.last() != Some(&number) {
            return None;
        }
        let mut left = self.checked(|speller| {
            let mut left = Vec::new();
            for variable in words {
                let place = variable.place;
                let known = (speller.carried.iter())
                    .rposition(|(of, at, ..)| (*of, *at) == (number, place))?;
                let ty = speller.carried[known].2.clone();
                let is_bool = variable.width == 0;
                let source = Source::Carried(number, place, is_bool);
                let len = usize::from(variable.width.max(1));
                if speller.sources.word(source, len) == variable.word {
                    continue;
                }
                if !variable.is_settled {
                    return None;
                }
                let value =
                    speller.inside(left.len(), |speller| speller.spell(&variable.word, &ty))?;
                left.push((format!("{LOOP}{known}"), value));
            }
            Some(left)
        })?;
        // All words are computed from those that this round has begun with.
        let mut statements = Vec::new();
        while !left.is_empty() {
            let is_needed = |name: &str, but: usize| {
                let mut others = left.iter().enumerate().filter(|(i, _)| *i != but);
                others.any(|(_, (_, value))| value.contains(name))
            };
            let Some(free) = (0..left.len()).find(|&i| !is_needed(&left[i].0, i)) else {
                let (names, values): (Vec<_>, Vec<_>) = left.into_iter().unzip();
                let all = format!("({}) = ({});", names.join(", "), values.join(", "));
                statements.push(Statement::new(all));
                break;
            };
            let (name, value) = left.remove(free);
            statements.push(Statement::new(format!("{name} = {value};")));
        }
        Some(Ending::one("continue;").behind(statements))
    }

    /// Whether the body gets to an end in a `STATICCALL` after a write that it leaves out, where the code has failed.
    /// `has_failed` says whether there was such a write on the way to `end`.
    fn goes_on_if_static(&mut self, end: &End, has_failed: bool) -> bool {
        match end {
            End::Wrote(state, end) => {
                let changes_nothing = self.sources.write(*state).is_some_and(|write| {
                    self.sources.stored(&write.slot, write.before) == write.word
                });
                changes_nothing && self.goes_on_if_static(end, true)
            }
            // The body fails here, too.
            End::Logged(..) => false,
            End::Either(either) => {
                (either.1.iter()).any(|end| self.goes_on_if_static(end, has_failed))
            }
            End::Sent(_, end) => self.goes_on_if_static(end, has_failed),
            // If this call fails, its data is passed on.
            End::Called(_, _, end) => has_failed || self.goes_on_if_static(end, false),
            End::Loop(repeated) => self.goes_on_if_static(&repeated.end, has_failed),
            End::Return(_) | End::Revert(_) | End::Forwarded(_) | End::Invalid | End::Again(..) => {
                has_failed
            }
        }
    }

    /// Whether the answer to `question` is yes exactly if there is no contract that `call` could ask.
    fn asks_for_code(&mut self, question: &Bytes, call: u32) -> bool {
        let Request { target, state, .. } = *self.sources.called(call);
        let target = self.sources.term(&target);
        let since = self.sources.last_call(state);
        let size = self.sources.word(Source::CodeSize(target, since), 32);
        let size = self.sources.term(&size);
        self.sources.word(Source::IsZero(size), 1) == *question
    }

    /// What `end` is if `call` succeeds, if it only fails otherwise, and whether it does so without the data of
    /// `call`.
    fn fails_with<'b>(&mut self, call: u32, end: &'b End) -> Option<(&'b End, bool)> {
        let End::Either(either) = end else {
            return None;
        };
        let (question, ends) = &**either;
        let flag = self.sources.word(Source::Sent(call), 1);
        match ends {
            // What it has returned needs a name then.
            [end, _] if self.asks_for_size(end, call) => None,
            [end, End::Forwarded(known)] if *question == flag && *known == call => {
                Some((end, false))
            }
            [end, End::Revert(data)] if *question == flag && data.is_empty() => Some((end, true)),
            _ => None,
        }
    }

    /// Whether something behind `call` depends on how many bytes it returns, see [`Call::optional`].
    fn asks_for_size(&self, end: &End, call: u32) -> bool {
        match end {
            End::Either(either) => {
                let asked = match self.sources.run(&either.0).map(|run| run.source) {
                    Some(Source::IsZero(word) | Source::Compared(0x10, word, _)) => {
                        self.sources.run(&self.sources.bytes(word))
                    }
                    _ => None,
                };
                asked.is_some_and(|run| run.source == Source::AnswerSize(call))
                    || either.1.iter().any(|end| self.asks_for_size(end, call))
            }
            End::Loop(repeated) => self.asks_for_size(&repeated.end, call),
            End::Sent(_, end)
            | End::Called(_, _, end)
            | End::Wrote(_, end)
            | End::Logged(_, end) => self.asks_for_size(end, call),
            End::Return(_) | End::Revert(_) | End::Forwarded(_) | End::Invalid | End::Again(..) => {
                false
            }
        }
    }

    /// The statement that makes `call`, which only gives a flag, and what happens then.
    fn sent(
        &mut self,
        call: u32,
        end: &End,
        has_signature: bool,
        returns: &Results,
    ) -> Option<Ending> {
        let Request {
            kind,
            state,
            target,
            value,
            data,
            ..
        } = self.sources.called(call).clone();
        // Without its data, the condition says it.
        let on_success =
            (self.fails_with(call, end)).and_then(|(end, is_silent)| (!is_silent).then_some(end));
        if let Some(end) = on_success.filter(|_| kind == Kind::Call) {
            return self.asked(call, false, false, |speller| {
                speller.ending(end, has_signature, returns)
            });
        }
        // `send` and `transfer` have no data.
        if kind == Kind::Send && !data.is_empty() {
            return None;
        }
        let number = self.answers.len();
        let has_data = self.asks_for_size(end, call);
        let declared = usize::from(on_success.is_none()) + usize::from(has_data);
        let call_it = |speller: &mut Self| {
            let mut to = speller.inside(declared, |speller| speller.spell(&target, "address"))?;
            if to.starts_with("0x") {
                to = format!("address({to})");
            }
            let amount = speller.inside(declared + CALLED, |speller| {
                speller.spell(&value, "uint256")
            })?;
            let name = format!("{SENT}{number}");
            if kind == Kind::Send {
                return Some(vec![match on_success {
                    Some(_) => Statement::new(format!("payable({to}).transfer({amount});")),
                    None => {
                        let text = format!("bool {name} = payable({to}).send({amount});");
                        Statement::declaring(name, text)
                    }
                }]);
            }
            let data = match data.is_empty() {
                true => String::from("\"\""),
                false => speller.inside(declared + CALLED + 1, |speller| speller.encoded(&data))?,
            };
            let value = match known(&value) {
                Some(Word::ZERO) => String::new(),
                _ => format!("{{value: {amount}}}"),
            };
            let returned = format!("{DATA}{number}");
            let (names, returned) = match has_data {
                true => (
                    vec![name.clone(), returned.clone()],
                    format!("bytes memory {returned}"),
                ),
                false => (vec![name.clone()], String::new()),
            };
            let text = format!("(bool {name}, {returned}) = {to}.call{value}({data});");
            Some(vec![Statement {
                text,
                declares: names,
            }])
        };
        let behind = self.sources.state_behind(call);
        self.changed(state, behind, call_it, |speller| {
            speller.uses_state = true;
            let Some(end) = on_success else {
                speller.answers.push((call, speller.waiting));
                speller.with_data.extend(has_data.then_some(call));
                let ending = speller.inside(declared, |speller| {
                    speller.ending(end, has_signature, returns)
                });
                if has_data {
                    speller.with_data.pop();
                }
                speller.answers.pop();
                return ending;
            };
            speller.ending(end, has_signature, returns)
        })
    }

    /// The statement that makes `call`, and the end that `rest` writes, which can use the result.
    fn asked(
        &mut self,
        call: u32,
        checks_code: bool,
        is_silent: bool,
        rest: impl FnOnce(&mut Self) -> Option<Ending>,
    ) -> Option<Ending> {
        let Request {
            kind,
            state,
            target,
            value,
            data,
            words,
            ..
        } = self.sources.called(call).clone();
        let is_static = kind == Kind::Static;
        if kind == Kind::Send {
            return None;
        }
        let function = 8 * usize::from(is_silent)
            + 4 * usize::from(!is_static)
            + 2 * usize::from(checks_code)
            + usize::from(words != 1);
        // The variable for the answer is on the stack before the call.
        let declared = usize::from(words > 0);
        let call_it = |speller: &mut Self| {
            let target = speller.inside(declared + RETURN, |speller| {
                speller.spell(&target, "address")
            })?;
            let amount = match is_static {
                true => String::new(),
                false => speller.inside(declared + RETURN + 1, |speller| {
                    Some(speller.spell(&value, "uint256")? + ", ")
                })?,
            };
            let below = declared + ASKED + usize::from(!is_static);
            let data = match data.is_empty() && !is_static {
                true => String::from("\"\""),
                false => speller.inside(below, |speller| speller.encoded(&data))?,
            };
            let answer = format!("{ANSWER}{}", speller.answers.len());
            let ask = &speller.ask[function];
            let text = match words {
                1 => format!("uint256 {answer} = {ask}({target}, {amount}{data});"),
                0 => format!("{ask}({target}, {amount}{data}, 0);"),
                _ => {
                    format!("uint256[] memory {answer} = {ask}({target}, {amount}{data}, {words});")
                }
            };
            Some(vec![match words {
                0 => Statement::new(text),
                _ => Statement::declaring(answer, text),
            }])
        };
        let rest = |speller: &mut Self| {
            speller.uses_state = true;
            speller.asks[function] = true;
            speller.answers.push((call, speller.waiting));
            let ending = speller.inside(declared, rest);
            speller.answers.pop();
            ending
        };
        if is_static {
            let statement = self.checked(call_it)?;
            let rest = rest(self)?;
            return Some(rest.behind(statement));
        }
        let behind = self.sources.state_behind(call);
        self.changed(state, behind, call_it, rest)
    }

    /// The statements that lead to `state`, and the end that `rest` writes.
    fn wrote(
        &mut self,
        state: State,
        rest: impl FnOnce(&mut Self) -> Option<Ending>,
    ) -> Option<Ending> {
        let write = self.sources.write(state)?;
        self.changed(
            write.before,
            state,
            |speller| {
                let text = speller.assigned(&write.slot, &write.word)?;
                let text = text.trim_end();
                Some(
                    (!text.is_empty())
                        .then(|| Statement::new(text))
                        .into_iter()
                        .collect(),
                )
            },
            rest,
        )
    }

    /// What `write` gives, which leads from the state `before` to `state`, and the end that `rest` writes.
    fn changed(
        &mut self,
        before: State,
        state: State,
        write: impl FnOnce(&mut Self) -> Option<Vec<Statement>>,
        rest: impl FnOnce(&mut Self) -> Option<Ending>,
    ) -> Option<Ending> {
        let kept = self.kept.len();
        // What is read from storage now, and cannot be read from there later.
        let mut declarations = Vec::new();
        for number in 0..self.outdated.len() {
            let word = self.outdated[number];
            let is_kept = self.kept.iter().any(|(kept, ..)| *kept == number);
            if is_kept || !self.is_current(&word, before) || self.is_current(&word, state) {
                continue;
            }
            let (value, ty) = self.inside(1, |speller| speller.typed(&word))?;
            let name = format!("{KEPT}{number}");
            let text = format!("{ty} {name} = {value};");
            declarations.push(Statement::declaring(name, text));
            self.kept.push((number, ty, self.waiting));
            self.waiting += 1;
        }
        let words = declarations.len();
        let written = self.checked(write);
        self.state = Some(state);
        self.changes = true;
        let rest = written.as_ref().and_then(|_| rest(self));
        self.state = Some(before);
        self.waiting -= words;
        self.kept.truncate(kept);
        let statements = rest?.behind(written?).statements();
        // Not every way through the code needs all of them.
        let is_used = |kept: &Statement| {
            let mut names = kept.declares.iter();
            names.any(|name| statements.iter().any(|one| one.has(name)))
        };
        declarations.retain(is_used);
        Some(Ending::Other(statements).behind(declarations))
    }

    /// Whether `word`, which is read from storage or is about an account, is what is there in `state`.
    fn is_current(&mut self, word: &Bytes, state: State) -> bool {
        let Some(run) = self.sources.run(word) else {
            return false;
        };
        let slot = match run.source {
            Source::Load(slot) | Source::Reload(slot, _) => slot,
            Source::About(0x40, ..) => return true,
            Source::About(_, _, since) | Source::CodeSize(_, since) => {
                return self.sources.last_call(state) == since;
            }
            _ => return false,
        };
        let slot = self.sources.bytes(slot);
        self.sources.stored(&slot, state) == self.sources.word(run.source, 32)
    }

    /// The statements that write `word` to `slot`, each with a space behind it. There is none if the slot has
    /// this word already.
    fn assigned(&mut self, slot: &Bytes, word: &Bytes) -> Option<String> {
        let current = self.sources.stored(slot, self.state?);
        if current == *word {
            return Some(String::new());
        }
        let before = self.reach;
        if let Some(statements) = self.assigned_variables(slot, word, &current) {
            return Some(statements);
        }
        self.reach = before;
        let place = self.inside(RETURN, |speller| speller.slot(slot))?;
        let word = self.inside(RETURN + 1, |speller| speller.spell(word, "uint256"))?;
        self.uses_writer = true;
        self.uses_state = true;
        Some(format!("{}({place}, {word}); ", self.writer))
    }

    /// Assignments to the declared variables in `slot`, whose word is `current`, that are different in `word`.
    fn assigned_variables(
        &mut self,
        slot: &Bytes,
        word: &Bytes,
        current: &Bytes,
    ) -> Option<String> {
        let mut statements = String::new();
        let mut assigned = 0;
        let mut at = 0;
        while let Some(changed) = (at..32).find(|&i| word[i] != current[i]) {
            // The variable that this byte is a part of.
            let (start, path, ty) = (at..=changed).rev().find_map(|start| {
                let before = self.reach;
                let found = self.inside(RIGHT_SIDE, |speller| speller.variable(slot, start as u8));
                match found {
                    Some((path, StorageType::Value(name, size))) => (start + usize::from(*size)
                        > changed)
                        .then(|| (start, path, (name.clone(), usize::from(*size)))),
                    _ => {
                        self.reach = before;
                        None
                    }
                }
            })?;
            let (name, size) = ty;
            let mut value = [ZERO; 32];
            let is_left = name.starts_with("bytes");
            let to = if is_left { 32 - size } else { 0 };
            value[to..to + size].copy_from_slice(&word[start..start + size]);
            if width(&name, "int").is_some() && size < 32 {
                value = self.sources.with_sign(&value, size);
            }
            // The value of the next variable must not depend on this one.
            assigned += 1;
            let is_simple = known(&value).is_some()
                || (self.sources.run(&value)).is_some_and(|run| {
                    matches!(
                        run.source,
                        Source::Argument(..) | Source::Signed(..) | Source::Environment(_)
                    )
                });
            at = start + size;
            let is_last = (at..32).all(|i| word[i] == current[i]);
            if assigned > MAX_ASSIGNED || !(is_simple || is_last && assigned == 1) {
                return None;
            }
            let value = self.spell(&value, &name)?;
            statements.push_str(&format!("{path} = {value}; "));
        }
        self.uses_state = true;
        Some(statements)
    }

    /// The statement that emits `event`.
    fn emitted(&mut self, event: &Event) -> Option<String> {
        let before = self.reach;
        if let Some(statement) = self.emitted_as_declared(event) {
            return Some(statement);
        }
        self.reach = before;
        let count = event.topics.len();
        if !event.data.len().is_multiple_of(32) || event.data.len() / 32 > MAX_ASKED {
            return None;
        }
        let mut arguments = vec![match event.data.is_empty() {
            true => "\"\"".to_string(),
            false => {
                let words = (0..event.data.len() / 32).map(|number| {
                    let word = word_at(&event.data, 32 * number)?;
                    self.inside(RETURN + number, |speller| speller.word(&word))
                });
                let words: Option<Vec<String>> = words.collect();
                format!("abi.encode({})", words?.join(", "))
            }
        }];
        for (number, topic) in event.topics.iter().enumerate() {
            let waiting = RETURN + 1 + number;
            arguments.push(self.inside(waiting, |speller| speller.spell(topic, "uint256"))?);
        }
        self.logs[count] = true;
        Some(format!("{}({});", self.logger[count], arguments.join(", ")))
    }

    /// The statement that emits `event` if its declaration is known and all its values are words.
    fn emitted_as_declared(&mut self, event: &Event) -> Option<String> {
        let (name, topics) = event.topics.split_first()?;
        let (sig, indexed) = *self.events.get(&known(name)?)?;
        let count = indexed.iter().filter(|&&flag| flag).count();
        if topics.len() != count || event.data.len() != 32 * (sig.params.len() - count) {
            return None;
        }
        let mut topics = topics.iter();
        let mut data = 0;
        let mut values = Vec::new();
        for (number, (ty, &is_indexed)) in sig.params.iter().zip(indexed).enumerate() {
            let word = match is_indexed {
                true => *topics.next()?,
                false => {
                    data += 32;
                    word_at(&event.data, data - 32)?
                }
            };
            // Those with an index are computed first, the last one of them before the others.
            let behind = |flag: bool| indexed.iter().filter(move |&&other| other == flag).count();
            let earlier = |flag: bool| {
                indexed[..number]
                    .iter()
                    .filter(move |&&other| other == flag)
                    .count()
            };
            let waiting = match is_indexed {
                true => behind(true) - earlier(true) - 1,
                false => behind(true) + 1 + earlier(false),
            };
            let ty = elementary(ty)?;
            values.push(self.inside(waiting, |speller| speller.spell(&word, ty))?);
        }
        Some(format!("emit {}({});", sig.name, values.join(", ")))
    }

    /// An expression for the data of a call or an error: a selector, and words.
    fn encoded(&mut self, data: &[Byte]) -> Option<String> {
        let (start, values) = data.split_at_checked(4)?;
        if !values.len().is_multiple_of(32) || values.len() / 32 > MAX_ASKED {
            return None;
        }
        let mut selector = String::from("0x");
        for byte in start {
            let Byte::Literal(byte) = byte else {
                return None;
            };
            selector.push_str(&hex::encode([*byte]));
        }
        let signature = (self.signatures.get(&selector).into_iter().flatten())
            .find_map(|name| super::parse_signature(name, super::SigKind::Function))
            .filter(|sig| {
                self::selector(&sig.canonical)[..]
                    == hex::decode(&selector[2..]).unwrap_or_default()
            });
        let mut parts = vec![match signature {
            Some(sig) => format!("abi.encodeWithSignature(\"{}\"", sig.canonical),
            None => format!("abi.encodeWithSelector({selector}"),
        }];
        for number in 0..values.len() / 32 {
            let word = word_at(values, 32 * number)?;
            parts.push(self.inside(number, |speller| speller.word(&word))?);
        }
        Some(parts.join(", ") + ")")
    }

    /// What `write` gives, if it always computes everything that the code has checked right before. So solc
    /// makes the same checks there.
    fn checked<T>(&mut self, write: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let pending = std::mem::take(&mut self.pending);
        self.computed.clear();
        self.divisions.clear();
        for check in &pending {
            if let Check::InRange(result) = check {
                self.in_range.push(*result);
            }
        }
        let written = write(self)?;
        let are_made = pending.iter().all(|check| self.computed.contains(check));
        (are_made && self.are_in_order(&pending)).then_some(written)
    }

    /// The check that solc makes for an expression, if this is one: the call ends with `end`, which is a
    /// failure of solc's, if the answer to `question` is `answer`.
    fn check(&mut self, question: &Bytes, answer: bool, end: &End) -> Option<Check> {
        let End::Revert(data) = end else {
            return None;
        };
        let panic = |code: u128| {
            let code = literal(Word::new(code));
            let start = [0x4e, 0x48, 0x7b, 0x71].map(Byte::Literal);
            data.iter().eq(start.iter().chain(code.iter().rev()))
        };
        let source = self.sources.run(question)?.source;
        let check = match source {
            Source::IsZero(word) if answer && panic(0x12) => Check::NotZero(word),
            _ if panic(0x11) => Check::InRange(self.overflow(source, answer)?),
            _ => return None,
        };
        Some(check)
    }

    /// Whether solc makes the `pending` checks in this order. If two of them fail in different ways, the
    /// second has to need the result that the first is about. The order is up to the compiler otherwise.
    fn are_in_order(&self, pending: &[Check]) -> bool {
        (pending.iter().enumerate()).all(|(number, &second)| {
            pending[..number]
                .iter()
                .all(|&first| match (first, second) {
                    (Check::InRange(result), Check::NotZero(divisor)) => (self.divisions.iter())
                        .filter(|division| division[1] == divisor)
                        .all(|division| division.iter().any(|&word| self.needs(word, result))),
                    (Check::NotZero(divisor), Check::InRange(result)) => (self.divisions.iter())
                        .any(|division| division[1] == divisor && self.needs(result, division[2])),
                    _ => true,
                })
        })
    }

    /// Whether `word` is computed from `part`, or is it.
    fn needs(&self, word: u32, part: u32) -> bool {
        let (mut seen, mut left) = (BTreeSet::from([word]), vec![word]);
        while let Some(word) = left.pop() {
            if word == part {
                return true;
            }
            if let Some(Source::Computed(_, a, b) | Source::Difference(_, a, b)) = self.whole(word)
            {
                left.extend([a, b].into_iter().filter(|&word| seen.insert(word)));
            }
        }
        false
    }

    /// The sum, difference, or product that overflows exactly if the answer to the question `source` is
    /// `answer`.
    fn overflow(&mut self, source: Source, answer: bool) -> Option<u32> {
        let max = [Byte::Literal(0xff); 32];
        let one = literal(Word::ONE);
        let (op, x, y) = match source {
            // `x + 1` is zero.
            Source::IsZero(sum)
                if answer
                    && matches!(self.whole(sum), Some(Source::Computed(0x01, a, b))
                        if self.sources.bytes(a) == one || self.sources.bytes(b) == one) =>
            {
                return Some(sum);
            }
            Source::IsZero(x) if answer => (0x03, self.sources.bytes(x), one),
            Source::Compared(0x14, a, b) if answer => {
                let (a, b) = (self.sources.bytes(a), self.sources.bytes(b));
                match (a == max, b == max) {
                    (true, _) => (0x01, b, one),
                    (_, true) => (0x01, a, one),
                    _ => return None,
                }
            }
            Source::Compared(0x10, a, b) if answer => {
                match (self.whole(a), self.whole(b)) {
                    // A sum that is less than a part of it, and a difference that is more than what it was.
                    (Some(Source::Computed(0x01, x, y)), _) if b == x || b == y => return Some(a),
                    (_, Some(Source::Difference(0x03, x, _))) if a == x => return Some(b),
                    // `~x < y`, or `max - x < y`
                    (
                        Some(
                            Source::Difference(0x18, x, ones)
                            | Source::Difference(0x18 | 0x03, ones, x),
                        ),
                        _,
                    ) if self.sources.bytes(ones) == max => {
                        (0x01, self.sources.bytes(x), self.sources.bytes(b))
                    }
                    // `max / x < y`
                    (Some(Source::Computed(0x04, ones, x)), _)
                        if self.sources.bytes(ones) == max && !self.can_be_zero(x) =>
                    {
                        (0x02, self.sources.bytes(x), self.sources.bytes(b))
                    }
                    _ => match known(&self.sources.bytes(a)) {
                        // `max - 5 < y` is about `y + 5`, although `max - 5 - y` overflows just as well.
                        Some(limit) if limit.to_be_bytes()[0] >= 0x80 => {
                            let room = Word::apply(0x18, limit, known(&max)?)?;
                            (0x01, self.sources.bytes(b), literal(room))
                        }
                        _ => (0x03, self.sources.bytes(a), self.sources.bytes(b)),
                    },
                }
            }
            Source::Compared(0x14, a, b) => {
                let (product, x) = self.divided_product(a, b)?;
                return (!self.can_be_zero(x)).then_some(product);
            }
            // `x == 0 || y == x * y / x`
            Source::Computed(0x17, a, b) if !answer => {
                return [(a, b), (b, a)].into_iter().find_map(|(zero, equal)| {
                    let Source::IsZero(factor) = self.flag(zero)? else {
                        return None;
                    };
                    let Source::Compared(0x14, a, b) = self.flag(equal)? else {
                        return None;
                    };
                    let (product, x) = self.divided_product(a, b)?;
                    (x == factor).then_some(product)
                });
            }
            // `x != 0 && max / x < y`
            Source::Computed(0x16, a, b) if answer => {
                let (x, y) = [(a, b), (b, a)]
                    .into_iter()
                    .find_map(|(is_not_zero, more)| {
                        let Source::IsNotZero(factor) = self.flag(is_not_zero)? else {
                            return None;
                        };
                        let Source::Compared(0x10, a, y) = self.flag(more)? else {
                            return None;
                        };
                        let Source::Computed(0x04, ones, x) = self.whole(a)? else {
                            return None;
                        };
                        (x == factor && self.sources.bytes(ones) == max).then_some((x, y))
                    })?;
                (0x02, self.sources.bytes(x), self.sources.bytes(y))
            }
            _ => return None,
        };
        let result = self.sources.binary(op, &x, &y);
        Some(self.sources.term(&result))
    }

    /// `x * y` and `x` if `a` and `b` are `y` and `x * y / x`.
    fn divided_product(&self, a: u32, b: u32) -> Option<(u32, u32)> {
        [(a, b), (b, a)].into_iter().find_map(|(quotient, y)| {
            let Source::Computed(0x04, product, x) = self.whole(quotient)? else {
                return None;
            };
            let Source::Computed(0x02, c, d) = self.whole(product)? else {
                return None;
            };
            ((x, y) == (c, d) || (x, y) == (d, c)).then_some((product, x))
        })
    }

    /// The source that a word is all of.
    fn whole(&self, term: u32) -> Option<Source> {
        let run = self.sources.run(&self.sources.bytes(term))?;
        (run.len == 32).then_some(run.source)
    }

    /// The source of a word that is zero or one.
    fn flag(&self, term: u32) -> Option<Source> {
        let word = self.sources.bytes(term);
        let run = self.sources.run(&word)?;
        self.sources.is_bool(&word).then_some(run.source)
    }

    fn can_be_zero(&self, term: u32) -> bool {
        self.sources.smallest(&self.sources.bytes(term)) == Word::ZERO
    }

    /// `revert` with an error that is encoded as `data`.
    fn reverted(&mut self, data: &[Byte]) -> Option<Ending> {
        if data.is_empty() {
            return Some(Ending::Revert(String::new()));
        }
        let (start, values) = data.split_at_checked(4)?;
        let mut selector = [0; 4];
        for (byte, out) in start.iter().zip(&mut selector) {
            let Byte::Literal(byte) = byte else {
                return None;
            };
            *out = *byte;
        }
        if selector == [0x08, 0xc3, 0x79, 0xa0] {
            return Some(Ending::Revert(literal_text(values)?));
        }
        if selector == [0x4e, 0x48, 0x7b, 0x71] {
            let code = known(&word_at(values, 0).filter(|_| values.len() == 32)?)?;
            self.uses_panic = true;
            return Some(Ending::Failure(format!(
                "{}({code:#x});",
                self.panic,
                code = code.as_u128()?
            )));
        }
        let Some(error) = self.errors.get(&selector).copied() else {
            return self.failed_with(data, selector);
        };
        let values = self.values(values, &error.params, false)?;
        Some(Ending::Failure(format!(
            "revert {}({});",
            error.name,
            values.join(", ")
        )))
    }

    /// Fails with an error that has no declaration, because nothing knows its name.
    fn failed_with(&mut self, data: &[Byte], selector: [u8; 4]) -> Option<Ending> {
        if data.len() == 4 {
            let selector = hex::encode(selector);
            return Some(Ending::Failure(format!(
                "assembly {{ mstore(0, shl(224, 0x{selector})) revert(0, 4) }}"
            )));
        }
        // The variable for the data is on the stack already.
        let encoded = self.inside(1 + SELECTOR, |speller| speller.encoded(data))?;
        Some(Ending::Failure(format!(
            "bytes memory data = {encoded}; assembly {{ revert(add(data, 32), mload(data)) }}"
        )))
    }

    /// The results of a function that may return each of `returned`, if only `known_types` is known about
    /// them. A word that is some variable, argument, or condition as a whole has its type.
    fn results(
        &mut self,
        returned: &[&[Byte]],
        known_types: Option<&[Option<AbiType>]>,
    ) -> Option<Results> {
        let len = returned.first()?.len();
        let one = [None];
        let known_types = match (known_types, len) {
            (Some(types), _) => types,
            (None, 0) => &[],
            // More words than one may be the encoding of something that has no fixed size.
            (None, _) => &one,
        };
        if len != 32 * known_types.len() || returned.iter().any(|data| data.len() != len) {
            return None;
        }
        let types = (known_types.iter().enumerate()).map(|(number, ty)| match ty {
            Some(ty) => Some(ty.clone()),
            None => {
                let words = (returned.iter()).filter_map(|data| word_at(data, 32 * number));
                self.type_of(&words.collect::<Vec<_>>())
            }
        });
        match types.collect() {
            Some(types) => Some(Results::Types(types)),
            None => (len <= 32 * MAX_RESULTS).then_some(Results::Words(len / 32)),
        }
    }

    /// The type that `words` have as expressions, if it is one and not all of them are constants. Numbers do
    /// not count: a `uint64` becomes a `uint256` without a trace, and nothing but its size shows that a slot
    /// is a `uint256`. solc cleans a flag from storage before it returns it, so without that it is none.
    fn type_of(&mut self, words: &[Bytes]) -> Option<AbiType> {
        let mut found: Option<String> = None;
        for word in words.iter().filter(|word| known(word).is_none()) {
            let (_, ty) = self.typed(word)?;
            let source = self.sources.run(word)?.source;
            if ty == "bool" && matches!(source, Source::Load(_) | Source::Reload(..)) {
                return None;
            }
            if found.as_ref().is_some_and(|found| *found != ty) {
                return None;
            }
            found = Some(ty);
        }
        let found = found.filter(|ty| !ty.starts_with("uint") && !ty.starts_with("int"))?;
        (words.iter().filter_map(known))
            .all(|word| literal_value(word, &found).is_some())
            .then(|| AbiType::from_return(&found))
    }

    /// `return` with values of the types `returns` that are encoded as `data`.
    fn returned(&mut self, data: &[Byte], returns: &Results) -> Option<Ending> {
        let returns = match returns {
            Results::Types(types) => &types[..],
            Results::Words(count) => return self.returned_words(data, *count),
        };
        if returns.is_empty() && data.is_empty() {
            return Some(Ending::one("return;"));
        }
        if let [ty] = returns
            && ty.canonical() == "string"
        {
            return Some(Ending::one(format!("return {};", literal_text(data)?)));
        }
        if returns.is_empty() {
            return None;
        }
        let before = self.reach;
        let Some(mut values) = self.values(data, returns, returns.len() > MAX_RETURNED_AT_ONCE)
        else {
            self.reach = before;
            return self.returned_as_is(data, returns);
        };
        Some(if values.len() > MAX_RETURNED_AT_ONCE {
            let assigned = (values.iter().enumerate())
                .map(|(number, value)| Statement::new(format!("{RESULT}{number} = {value};")));
            Ending::Other(assigned.collect())
        } else if values.len() > 1 {
            Ending::one(format!("return ({});", values.join(", ")))
        } else if returns[0].canonical() == "bool" {
            Ending::Flag(values.remove(0))
        } else {
            Ending::one(format!("return {};", values.remove(0)))
        })
    }

    /// Returns the word `data` without a type.
    fn returned_word(&mut self, data: &[Byte]) -> Option<Ending> {
        let word = word_at(data, 0)?;
        // The variable for the word is on the stack already.
        let value = self.inside(1, |speller| speller.spell(&word, "uint256"))?;
        Some(Ending::one(match known(&word) {
            Some(_) => format!("assembly {{ mstore(0, {value}) return(0, 32) }}"),
            None => {
                format!("uint256 word = {value}; assembly {{ mstore(0, word) return(0, 32) }}")
            }
        }))
    }

    /// Returns `count` words without their types.
    fn returned_words(&mut self, data: &[Byte], count: usize) -> Option<Ending> {
        if data.len() != 32 * count {
            return None;
        }
        if count == 1 {
            return self.returned_word(data);
        }
        let words: Option<Vec<String>> = (0..count)
            .map(|number| {
                let word = word_at(data, 32 * number)?;
                self.inside(1 + number, |speller| speller.word(&word))
            })
            .collect();
        Some(Ending::one(format!(
            "bytes memory words = abi.encode({}); \
             assembly {{ return(add(words, 32), mload(words)) }}",
            words?.join(", ")
        )))
    }

    /// Returns words that are not known to be values of the types `returns`. Vyper returns what is in a slot,
    /// and solc would clean it first.
    fn returned_as_is(&mut self, data: &[Byte], returns: &[AbiType]) -> Option<Ending> {
        let are_words = returns.iter().all(|ty| elementary(ty).is_some());
        (are_words && (1..=MAX_RETURNED_AT_ONCE).contains(&returns.len()))
            .then(|| self.returned_words(data, returns.len()))?
    }

    /// Expressions of the types `types` that are encoded as `data`. Each of them waits on the stack for the
    /// next ones unless they `are_assigned` one by one.
    fn values(
        &mut self,
        data: &[Byte],
        types: &[AbiType],
        are_assigned: bool,
    ) -> Option<Vec<String>> {
        if data.len() != 32 * types.len() {
            return None;
        }
        (types.iter().enumerate())
            .map(|(number, ty)| {
                let word = word_at(data, 32 * number)?;
                let before = if are_assigned { 0 } else { number };
                self.inside(before, |speller| speller.spell(&word, elementary(ty)?))
            })
            .collect()
    }

    /// What `write` gives while `words` more are on the stack.
    fn inside<T>(&mut self, words: usize, write: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        self.waiting += words;
        let written = write(self);
        self.waiting -= words;
        written
    }

    /// An expression of type `ty` that is encoded as `word`.
    fn spell(&mut self, word: &Bytes, ty: &str) -> Option<String> {
        match known(word) {
            Some(word) => literal_value(word, ty),
            None => {
                let typed = self.typed(word)?;
                self.converted(word, typed, ty)
            }
        }
    }

    /// `typed`, an expression for `word`, as one of type `to` with the same word. A flag is a number only if it is
    /// certainly zero or one: a variable may hold another byte, which is `true` for Solidity.
    fn converted(&self, word: &Bytes, typed: Typed, to: &str) -> Option<String> {
        if typed.1 != "bool" || width(to, "uint").is_none() {
            return converted(typed, to);
        }
        // `1 : 0` is a `uint8`, and nothing would be left of that behind a shift.
        let number = format!("{to}({} ? 1 : 0)", typed.0);
        self.sources.is_bool(word).then_some(number)
    }

    /// An expression that `abi.encode` turns into `word`.
    fn word(&mut self, word: &Bytes) -> Option<String> {
        match known(word) {
            Some(word) => literal_value(word, "uint256"),
            None => Some(self.typed(word)?.0),
        }
    }

    /// An expression that is encoded as `word`, of whatever type it has.
    fn typed(&mut self, word: &Bytes) -> Option<Typed> {
        self.pay()?;
        let run = self.sources.run(word);
        let before = self.reach;
        // What was just written is still there, and may have been computed from what is not.
        if let Some(found) = self.just_written(word) {
            return Some(found);
        }
        self.reach = before;
        if let Some(found) = run.and_then(|run| self.typed_run(word, run)) {
            return Some(found);
        }
        // One piece at the low end is no easier to write alone.
        if run.is_some_and(|run| run.at == 0) {
            return None;
        }
        self.reach = before;
        Some((self.composed(word)?, "uint256".to_string()))
    }

    /// `word` as what a variable has now, if a write put it there and it is not simpler itself.
    fn just_written(&mut self, word: &Bytes) -> Option<Typed> {
        let now = self.state?;
        let is_simple = match self.sources.run(word).map(|run| run.source) {
            Some(
                Source::Argument(..)
                | Source::Signed(..)
                | Source::Environment(_)
                | Source::Carried(..)
                | Source::Returned(..)
                | Source::AnswerSize(_),
            ) => true,
            Some(Source::Load(_) | Source::Reload(..)) => self.is_current(word, now),
            _ => known(word).is_some(),
        };
        // The key of a mapping may be such a word itself, and is written as what it is.
        if is_simple || std::mem::replace(&mut self.is_searching, true) {
            return None;
        }
        let found = self.written_before(word, now);
        self.is_searching = false;
        found
    }

    /// The variable that has `word` in the state `now` because of a write.
    fn written_before(&mut self, word: &Bytes, now: State) -> Option<Typed> {
        let mut state = now;
        let len = 32 - word.iter().rev().take_while(|byte| **byte == ZERO).count();
        while let Some(write) = self.sources.write(state) {
            let found = (0..=32 - len).find(|&at| write.word[at..at + len] == word[..len]);
            if let Some(from) = found
                && self.sources.stored(&write.slot, now) == write.word
            {
                let run = Run {
                    at: 0,
                    from: from as u8,
                    len: len as u8,
                    source: Source::Other(0, false),
                };
                let before = self.reach;
                if let Some(found) = self.declared(&write.slot, run) {
                    self.uses_state = true;
                    return Some(found);
                }
                self.reach = before;
            }
            state = write.before;
        }
        None
    }

    /// `word` as a number that is put together from its pieces.
    fn composed(&mut self, word: &Bytes) -> Option<String> {
        let mut literals = [ZERO; 32];
        let mut pieces = Vec::new();
        let mut at = 0;
        while at < 32 {
            let Byte::Of(source, from) = word[at] else {
                literals[at] = word[at];
                at += 1;
                continue;
            };
            let is_next = |(i, byte): (usize, &Byte)| {
                usize::from(from) + i < 32 && *byte == Byte::Of(source, from + i as u8)
            };
            let len = (word[at..].iter().enumerate())
                .take_while(|&(i, byte)| is_next((i, byte)))
                .count();
            let mut piece = [ZERO; 32];
            piece[..len].copy_from_slice(&word[at..at + len]);
            pieces.push((at, piece));
            at += len;
        }
        if pieces.len() > MAX_PIECES {
            return None;
        }
        let constant = known(&literals).filter(|&constant| constant != Word::ZERO);
        let is_alone = pieces.len() == 1 && constant.is_none();
        // The last one is computed first, and waits for the others.
        let mut waiting = pieces.len() + usize::from(constant.is_some());
        let mut parts = Vec::new();
        for (at, piece) in pieces.into_iter().rev() {
            waiting -= 1;
            let shift = CONSTANT * usize::from(at > 0);
            let (expression, is_wide) = self.inside(RIGHT_SIDE * waiting + shift, |speller| {
                speller.number(&piece)
            })?;
            let expression = match is_wide {
                true => expression,
                false => format!("uint256({expression})"),
            };
            parts.push(match at {
                0 => expression,
                _ if is_alone => format!("{expression} << {}", 8 * at),
                _ => format!("({expression} << {})", 8 * at),
            });
        }
        if let Some(constant) = constant {
            parts.push(literal_value(constant, "uint256")?);
        }
        let expression = parts.join(" | ");
        (expression.len() <= MAX_EXPRESSION).then_some(expression)
    }

    /// `keccak256` of the data `data`, which is a `bytes32`.
    fn hash(&mut self, data: &[Byte]) -> Option<String> {
        let before = self.reach;
        let are_words = data.len().is_multiple_of(32);
        let encoded = are_words.then(|| self.encoded_words(data)).flatten();
        let encoded = encoded.or_else(|| {
            self.reach = before;
            self.encoded_pieces(data)
        })?;
        Some(format!("keccak256({encoded})"))
    }

    /// An expression for the words `data`.
    fn encoded_words(&mut self, data: &[Byte]) -> Option<String> {
        let chunks = data.chunks(32 * MAX_HASHED_AT_ONCE).enumerate();
        let chunks = chunks.map(|(chunk, data)| {
            let words = (0..data.len() / 32).map(|number| {
                let word = word_at(data, 32 * number)?;
                self.inside(chunk + number, |speller| speller.word(&word))
            });
            let words: Option<Vec<String>> = words.collect();
            Some(format!("abi.encode({})", words?.join(", ")))
        });
        let mut chunks = chunks.collect::<Option<Vec<String>>>()?;
        Some(match chunks.len() {
            1 => chunks.remove(0),
            _ => format!("abi.encodePacked({})", chunks.join(", ")),
        })
    }

    /// An expression for `data`, which is taken apart where one source ends and the next one starts.
    fn encoded_pieces(&mut self, data: &[Byte]) -> Option<String> {
        let mut parts = Vec::new();
        let (mut at, mut values) = (0, 0);
        while at < data.len() {
            let Byte::Of(source, last) = data[at] else {
                let literals = data[at..].iter().map_while(|byte| match byte {
                    Byte::Literal(byte) => Some(*byte),
                    Byte::Of(..) => None,
                });
                let literals: Vec<u8> = literals.collect();
                at += literals.len();
                parts.push(format!("hex\"{}\"", hex::encode(literals)));
                continue;
            };
            let len = (0..=last)
                .zip(&data[at..])
                .take_while(|&(i, byte)| *byte == Byte::Of(source, last - i))
                .count();
            let expression = self.inside(values, |speller| speller.packed(&data[at..at + len]))?;
            parts.push(expression);
            at += len;
            values += 1;
        }
        let encoded = format!("abi.encodePacked({})", parts.join(", "));
        (parts.len() <= MAX_HASHED_AT_ONCE).then_some(encoded)
    }

    /// An expression whose type has as many bytes as `piece`, and which is encoded as it without padding.
    fn packed(&mut self, piece: &[Byte]) -> Option<String> {
        let len = piece.len();
        // All bytes of a number with a sign, without the copies of the sign.
        let mut low = [ZERO; 32];
        for (out, byte) in low.iter_mut().zip(piece.iter().rev()) {
            *out = *byte;
        }
        if let Some(run) = self.sources.run(&low).filter(|run| run.from == 0)
            && let Source::Signed(_, size) | Source::Extended(_, size) = run.source
            && usize::from(size) == len
        {
            let word = self.sources.word(run.source, 32);
            return Some(self.typed(&word)?.0);
        }
        // A number is at the low end of its word, and `bytes4` at the high end.
        [0, 32 - len].into_iter().find_map(|at| {
            let mut word = [ZERO; 32];
            for (out, byte) in word[at..].iter_mut().zip(piece.iter().rev()) {
                *out = *byte;
            }
            let before = self.reach;
            let (expression, ty) = self.typed(&word)?;
            let size = match ty.as_str() {
                "bool" => 1,
                "address" => 20,
                _ => width(&ty, "bytes").or_else(|| Some(width_of(&ty)?.0))?,
            };
            if size == len {
                return Some(expression);
            }
            // The copies of a sign are hashed as well.
            if len == 32 {
                return converted((expression, ty), "uint256");
            }
            self.reach = before;
            None
        })
    }

    /// An expression that is encoded as `word`, which is `run`.
    fn typed_run(&mut self, word: &Bytes, run: Run) -> Option<Typed> {
        match run.source {
            Source::Argument(number, _) | Source::Signed(number, _) => {
                let ty = elementary(self.params.get(number as usize)?)?.to_string();
                let is_whole = argument(&mut self.sources, number, &ty)? == *word;
                self.uses_arguments = true;
                let behind = self.slots_from(number as usize);
                let shift = CONSTANT * usize::from(!is_whole && run.from > 0);
                self.reach = (self.reach).max(behind + self.results + self.waiting + shift);
                let name = format!("{ARGUMENT}{number}");
                match (is_whole, ty.as_str()) {
                    (true, _) => Some((name, ty)),
                    (false, "uint256") => part(run, name),
                    _ => None,
                }
            }
            Source::Load(slot) | Source::Reload(slot, _) => {
                let slot = self.sources.bytes(slot);
                self.uses_state = true;
                if let Some(state) = self.state
                    && !self.is_current(word, state)
                {
                    return self.kept(word);
                }
                let before = self.reach;
                self.declared(&slot, run).or_else(|| {
                    self.reach = before;
                    self.loaded(&slot, run)
                })
            }
            Source::IsZero(_) | Source::IsNotZero(_) | Source::Compared(..) if run.at != 0 => None,
            Source::IsZero(inner) => {
                let inner = self.sources.bytes(inner);
                Some((self.is_zero(&inner, true)?, "bool".to_string()))
            }
            Source::IsNotZero(inner) => {
                let inner = self.sources.bytes(inner);
                Some((self.is_zero(&inner, false)?, "bool".to_string()))
            }
            Source::Compared(op, a, b) => {
                Some((self.compared(op, [a, b], true)?, "bool".to_string()))
            }
            Source::Environment(op) => {
                let (expression, ty) = match op {
                    0x34 if self.is_payable => ("msg.value", "uint256"),
                    0x30 => ("address(this)", "address"),
                    0x32 => ("tx.origin", "address"),
                    0x33 => ("msg.sender", "address"),
                    0x3a => ("tx.gasprice", "uint256"),
                    // It is an `address payable`, which does not convert to a number.
                    0x41 => ("address(block.coinbase)", "address"),
                    0x42 => ("block.timestamp", "uint256"),
                    0x43 => ("block.number", "uint256"),
                    0x45 => ("block.gaslimit", "uint256"),
                    0x46 => ("block.chainid", "uint256"),
                    _ => return None,
                };
                self.uses_state = true;
                if ty == "uint256" {
                    return part(run, expression.to_string());
                }
                (run.at == 0 && run.from == 0 && run.len == 20)
                    .then(|| (expression.to_string(), ty.to_string()))
            }
            Source::About(_, about, _) | Source::CodeSize(about, _)
                if run.at == 0 && run.len == 32 =>
            {
                self.uses_state = true;
                if let Some(state) = self.state
                    && !self.is_current(word, state)
                {
                    return self.kept(word);
                }
                let word = self.sources.bytes(about);
                Some(match run.source {
                    Source::About(0x40, ..) => {
                        let number = self.spell(&word, "uint256")?;
                        (format!("blockhash({number})"), "bytes32".to_string())
                    }
                    _ => {
                        let mut target = self.spell(&word, "address")?;
                        if target.starts_with("0x") {
                            target = format!("address({target})");
                        }
                        match run.source {
                            Source::About(0x31, ..) => {
                                (format!("{target}.balance"), "uint256".to_string())
                            }
                            Source::CodeSize(..) => {
                                (format!("{target}.code.length"), "uint256".to_string())
                            }
                            _ => (format!("{target}.codehash"), "bytes32".to_string()),
                        }
                    }
                })
            }
            Source::Sent(call) if run.at == 0 => {
                let number = (self.answers.iter()).position(|(known, _)| *known == call)?;
                self.reach = self.reach.max(self.waiting - self.answers[number].1);
                Some((format!("{SENT}{number}"), "bool".to_string()))
            }
            Source::Sent(_) => None,
            // The first word of what is returned with a flag. It is only known where there is a whole one.
            Source::Returned(call, 0) if self.with_data.contains(&call) => {
                let number = (self.answers.iter()).position(|(known, _)| *known == call)?;
                let depth = self.waiting - self.answers[number].1;
                self.reach =
                    (self.reach).max(depth + DECODED + CONSTANT * usize::from(run.from > 0));
                part(run, format!("abi.decode({DATA}{number}, (uint256))"))
            }
            Source::AnswerSize(call) if self.with_data.contains(&call) && run.len == 32 => {
                let number = (self.answers.iter()).position(|(known, _)| *known == call)?;
                self.reach = self.reach.max(self.waiting - self.answers[number].1);
                Some((format!("{DATA}{number}.length"), "uint256".to_string()))
            }
            Source::AnswerSize(_) | Source::Cut(_) => None,
            Source::Returned(call, word) if word as usize >= self.sources.called(call).words => {
                None
            }
            Source::Returned(call, word) => {
                let number = (self.answers.iter()).position(|(known, _)| *known == call)?;
                self.reach = self.reach.max(self.waiting - self.answers[number].1);
                let waiting = CONSTANT * usize::from(run.from > 0);
                self.reach += waiting;
                part(
                    run,
                    match self.sources.called(call).words {
                        1 => format!("{ANSWER}{number}"),
                        _ => format!("{ANSWER}{number}[{word}]"),
                    },
                )
            }
            Source::Gas(_) | Source::FailureSize(_) => None,
            Source::Signer(number) if (run.at, run.from, run.len) == (0, 0, 20) => {
                let data = self.sources.hashed(number).to_vec();
                // The address of the contract that says it waits below them.
                let words = ["bytes32", "uint8", "bytes32", "bytes32"]
                    .into_iter()
                    .enumerate();
                let words = words.map(|(number, ty)| {
                    let word = word_at(&data, 32 * number)?;
                    self.inside(RETURN + number, |speller| speller.spell(&word, ty))
                });
                let words: Option<Vec<String>> = words.collect();
                let signer = format!("ecrecover({})", words?.join(", "));
                (signer.len() <= MAX_EXPRESSION).then(|| (signer, "address".to_string()))
            }
            Source::Signer(_) => None,
            Source::About(..) | Source::CodeSize(..) => None,
            Source::Extended(low, len) => {
                let low = self.sources.bytes(low);
                let (value, ty) = self.with_sign(&low, len)?;
                match run.len {
                    32 => Some((value, ty)),
                    _ => part(run, converted((value, ty), "uint256")?),
                }
            }
            Source::Hash(..) | Source::Data(_) | Source::Behind(..) | Source::Packed(_) => {
                let whole = self.sources.word(run.source, 32);
                let word = self.inside(CONSTANT * usize::from(run.from > 0), |speller| {
                    speller.slot(&whole)
                })?;
                part(run, word)
            }
            Source::Computed(op @ (0x16 | 0x17), a, b) => (run.at == 0)
                .then(|| self.both(op, [a, b], true))?
                .map(|expression| (expression, "bool".to_string())),
            Source::Difference(op, a, b) | Source::Computed(op, a, b) => {
                let result = self.sources.word(run.source, 32);
                let result = self.sources.term(&result);
                let word = self.inside(CONSTANT * usize::from(run.from > 0), |speller| {
                    speller.computed(op, [a, b], result)
                })?;
                part(run, word)
            }
            Source::Carried(number, place, _) => {
                let known = (self.carried.iter())
                    .rposition(|(of, at, ..)| (*of, *at) == (number, place))?;
                let (.., ty, waiting) = &self.carried[known];
                let (ty, depth) = (ty.clone(), self.waiting - waiting);
                let name = format!("{LOOP}{known}");
                let is_whole = (run.at, run.from) == (0, 0) && number_of(run.len) == ty;
                if is_whole || ty == "bool" {
                    self.reach = self.reach.max(depth);
                    return (run.at == 0).then_some((name, ty));
                }
                self.reach = self.reach.max(depth + CONSTANT * usize::from(run.from > 0));
                part(run, converted((name, ty), "uint256")?)
            }
            Source::Given(_) | Source::Other(..) => None,
        }
    }

    /// The variable that keeps `word`, which storage does not have any more. Without one, it gets one in the
    /// next attempt.
    fn kept(&mut self, word: &Bytes) -> Option<Typed> {
        let Some(number) = self.outdated.iter().position(|known| known == word) else {
            if self.outdated.len() < MAX_KEPT {
                self.outdated.push(*word);
            }
            return None;
        };
        let (_, ty, waiting) = self.kept.iter().find(|(kept, ..)| *kept == number)?;
        self.reach = self.reach.max(self.waiting - waiting);
        Some((format!("{KEPT}{number}"), ty.clone()))
    }

    /// `op` of two words, as a `uint256`. solc checks some of these, and the code may not.
    fn computed(&mut self, op: u8, words: [u32; 2], result: u32) -> Option<String> {
        let [a, b] = words.map(|word| self.sources.bytes(word));
        let operator = match op {
            0x01 => "+",
            0x02 => "*",
            0x03 => "-",
            0x04 => "/",
            0x06 => "%",
            0x0a => "**",
            0x18 => "^",
            _ => return None,
        };
        // solc fails here also in `unchecked`, and the code gets zero.
        let is_division = matches!(op, 0x04 | 0x06);
        if is_division && self.can_be_zero(words[1]) && !self.not_zero.contains(&words[1]) {
            return self.may_divide.then(|| self.divided(op, [a, b]))?;
        }
        if matches!(op, 0x01..=0x03 | 0x0a) {
            if self.is_checked && !self.in_range.contains(&result) {
                return None;
            }
            self.can_wrap |= !self.is_checked;
        }
        if is_division {
            self.divisions.push([words[0], words[1], result]);
        }
        if !self.is_optional {
            self.computed.push(match is_division {
                true => Check::NotZero(words[1]),
                false => Check::InRange(result),
            });
        }
        // solc often subtracts the negative of a place. That is the same if nothing checks it.
        let negative = known(&b).and_then(|word| Word::apply(0x03, Word::ZERO, word));
        let place = negative.filter(|&word| op == 0x03 && hashed_slot(word).is_some());
        let (operator, a, b) = match place {
            Some(place) if !self.is_checked => ("+", literal(place), a),
            _ if matches!(op, 0x01 | 0x02 | 0x18)
                && known(&a).is_some_and(|word| hashed_slot(word).is_none()) =>
            {
                (operator, b, a)
            }
            _ => (operator, a, b),
        };
        let (left, is_wide) = self.inside(RIGHT_SIDE, |speller| speller.number(&a))?;
        if op == 0x18 && b == [Byte::Literal(0xff); 32] {
            return Some(match is_wide {
                true => format!("~{left}"),
                false => format!("~uint256({left})"),
            });
        }
        let (right, is_right_wide) = self.number(&b)?;
        // The type of a power is the one of its base, and otherwise the wider one.
        let is_wide = is_wide || is_right_wide && op != 0x0a;
        let expression = match is_wide {
            true => format!("{left} {operator} {right}"),
            false => format!("uint256({left}) {operator} {right}"),
        };
        (expression.len() <= MAX_EXPRESSION).then_some(expression)
    }

    /// The quotient or the remainder of two words, whatever the second one is.
    fn divided(&mut self, op: u8, words: [Bytes; 2]) -> Option<String> {
        let function = usize::from(op == 0x06);
        // The second one is computed while the first one waits.
        let [a, b] = [0, 1].map(|number| {
            self.inside(RETURN + number, |speller| {
                speller.spell(&words[number], "uint256")
            })
        });
        let expression = format!("{}({}, {})", self.divide[function], a?, b?);
        self.divides[function] = true;
        (expression.len() <= MAX_EXPRESSION).then_some(expression)
    }

    /// `word` as an operand, and whether its type is `uint256`. It is a number of a smaller type otherwise.
    fn number(&mut self, word: &Bytes) -> Option<(String, bool)> {
        if let Some(word) = known(word) {
            return match hashed_slot(word) {
                Some(place) => Some((place, true)),
                None => Some((literal_value(word, "uint256")?, false)),
            };
        }
        let (expression, ty) = self.typed(word)?;
        let is_wide = matches!(ty.as_str(), "uint256" | "int256" | "bytes32" | "bool");
        let number = self.converted(word, (expression, ty), "uint256")?;
        Some((in_brackets(number), is_wide))
    }

    /// Whether both of two flags are one, or one of them for `OR`, if `holds`. The code computes both, but
    /// here the second may only have a value because of what the first is.
    fn both(&mut self, op: u8, words: [u32; 2], holds: bool) -> Option<String> {
        let [a, b] = words.map(|word| self.sources.bytes(word));
        let is_and = op == 0x16;
        let mut in_order = |first: &Bytes, second: &Bytes| {
            let before = self.computed.len();
            let left = self.answered(first, holds);
            let was_optional = std::mem::replace(&mut self.is_optional, true);
            let right = self.given(first, is_and, |speller| speller.answered(second, holds));
            self.is_optional = was_optional;
            let (Some(left), Some(right)) = (left, right) else {
                self.computed.truncate(before);
                return None;
            };
            Some(match is_and == holds {
                true => format!("{} && {}", operand_of_and(left), operand_of_and(right)),
                false => format!("{left} || {right}"),
            })
        };
        let expression = in_order(&a, &b).or_else(|| in_order(&b, &a))?;
        (expression.len() <= MAX_EXPRESSION).then_some(expression)
    }

    /// What `write` gives where the word `flag`, which is zero or one, is one if `answer`.
    fn given<T>(
        &mut self,
        flag: &Bytes,
        answer: bool,
        write: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let (not_zero, in_range) = (self.not_zero.len(), self.in_range.len());
        self.learn(flag, answer);
        let written = write(self);
        self.not_zero.truncate(not_zero);
        self.in_range.truncate(in_range);
        written
    }

    /// Remembers which words are not zero if `flag` is one or not.
    fn learn(&mut self, flag: &Bytes, answer: bool) {
        let Some(run) = self.sources.run(flag) else {
            return;
        };
        match run.source {
            Source::IsZero(inner) | Source::IsNotZero(inner) => {
                let is_zero = matches!(run.source, Source::IsZero(_)) == answer;
                if !is_zero {
                    self.not_zero.push(inner);
                }
                let inner = self.sources.bytes(inner);
                if self.sources.is_bool(&inner) {
                    self.learn(&inner, !is_zero);
                }
            }
            // Nothing is less than zero.
            Source::Compared(0x10, _, b) if answer => self.not_zero.push(b),
            Source::Computed(op @ (0x16 | 0x17), a, b) if (op == 0x16) == answer => {
                for word in [a, b].map(|word| self.sources.bytes(word)) {
                    self.learn(&word, answer);
                }
            }
            _ => {}
        }
    }

    /// The variable that is `run` of the word in `slot`, or the lowest bytes of it.
    fn declared(&mut self, slot: &Bytes, run: Run) -> Option<Typed> {
        let (path, ty) = self.variable(slot, run.from)?;
        let StorageType::Value(name, size) = ty else {
            return None;
        };
        let (name, size) = (name.clone(), *size);
        let is_left = name.starts_with("bytes") && size < 32;
        let at = if is_left { 32 - size } else { 0 };
        // A narrow number with a sign is not followed by zeros.
        if run.at != at || (width(&name, "int").is_some() && size < 32) {
            return None;
        }
        if run.len == size {
            return Some((path, name));
        }
        // The lowest bytes of a larger number.
        let is_number = width(&name, "uint").is_some() && run.len < size;
        let narrow = format!("uint{}", 8 * u32::from(run.len));
        is_number.then(|| (format!("{narrow}({path})"), narrow))
    }

    /// The number with a sign that has the `len` bytes `low`, and its type.
    fn with_sign(&mut self, low: &Bytes, len: u8) -> Option<Typed> {
        let ty = format!("int{}", 8 * u32::from(len));
        let before = self.reach;
        if let Some(run) = self.sources.run(low)
            && let Source::Load(slot) | Source::Reload(slot, _) = run.source
            && (run.at, run.len) == (0, len)
            && self.state.is_none_or(|state| self.is_current(low, state))
        {
            let slot = self.sources.bytes(slot);
            let variable = self.variable(&slot, run.from);
            if let Some((path, StorageType::Value(name, _))) = variable
                && *name == ty
            {
                self.uses_state = true;
                return Some((path, ty));
            }
        }
        self.reach = before;
        let number = self.typed(low)?;
        Some(match number.1 == format!("u{ty}") {
            true => (format!("{ty}({})", number.0), ty),
            false => (
                format!("{ty}(u{ty}({}))", converted(number, "uint256")?),
                ty,
            ),
        })
    }

    /// `run` of the word in `slot`, read by the number of the slot.
    fn loaded(&mut self, slot: &Bytes, run: Run) -> Option<Typed> {
        if run.at != 0 {
            return None;
        }
        let waiting = if run.from == 0 {
            RETURN
        } else {
            CONSTANT + RETURN
        };
        let slot = self.inside(waiting, |speller| speller.slot(slot))?;
        self.uses_loader = true;
        part(run, format!("{}({slot})", self.loader))
    }

    /// The number `slot`, of type `uint256`.
    fn slot(&mut self, slot: &Bytes) -> Option<String> {
        if let Some(slot) = known(slot) {
            return hashed_slot(slot).or_else(|| literal_value(slot, "uint256"));
        }
        let Some(run) = self.sources.run(slot) else {
            return self.composed(slot);
        };
        let hashed = match run.source {
            Source::Hash(..) | Source::Data(_) | Source::Behind(..) | Source::Packed(_)
                if run.len < 32 =>
            {
                return None;
            }
            Source::Packed(number) => {
                let data = self.sources.hashed(number).to_vec();
                format!("uint256({})", self.hash(&data)?)
            }
            Source::Behind(start, by) => {
                let start = self.sources.bytes(start);
                let start = self.inside(CONSTANT, |speller| speller.slot(&start))?;
                format!("{start} + {by}")
            }
            Source::Data(slot) => {
                let words = self.preimage(slot)?;
                format!("uint256(keccak256(abi.encode({words})))")
            }
            Source::Hash(first, second) => {
                let first = self.preimage(first)?;
                let second = self.inside(HASHED, |speller| speller.preimage(second))?;
                format!("uint256(keccak256(abi.encode({first}, {second})))")
            }
            // An element of an array, or a place that the caller or another variable names.
            _ => self.spell(slot, "uint256")?,
        };
        (hashed.len() <= MAX_SLOT).then_some(hashed)
    }

    /// A word that is hashed: the place of a variable, or a key.
    fn preimage(&mut self, term: u32) -> Option<String> {
        let word = self.sources.bytes(term);
        let is_place = matches!(
            self.sources.run(&word).map(|run| run.source),
            Some(Source::Hash(..) | Source::Data(_) | Source::Behind(..) | Source::Packed(_))
        );
        if is_place {
            self.slot(&word)
        } else {
            self.word(&word)
        }
    }

    /// Whether the word `flag`, which is zero or one, is one if `answer`, and zero otherwise.
    fn answered(&mut self, flag: &Bytes, answer: bool) -> Option<String> {
        self.pay()?;
        match self.sources.run(flag)?.source {
            Source::IsZero(inner) => {
                let inner = self.sources.bytes(inner);
                self.is_zero(&inner, answer)
            }
            _ => self.is_zero(flag, !answer),
        }
    }

    /// Whether `word` is zero if `is_zero`, and whether it is not otherwise.
    fn is_zero(&mut self, word: &Bytes, is_zero: bool) -> Option<String> {
        match self.sources.run(word)?.source {
            Source::Compared(op, a, b) => return self.compared(op, [a, b], !is_zero),
            Source::Computed(op @ (0x16 | 0x17), a, b) => return self.both(op, [a, b], !is_zero),
            Source::IsZero(inner) | Source::IsNotZero(inner) if self.sources.is_bool(word) => {
                let is_flipped = matches!(self.sources.run(word)?.source, Source::IsZero(_));
                let inner = self.sources.bytes(inner);
                return self.is_zero(&inner, is_zero != is_flipped);
            }
            _ => {}
        }
        let before = std::mem::take(&mut self.reach);
        let (expression, ty) = self.typed(word)?;
        // Only what is no flag is compared with zero, which waits on the stack.
        if self.reach > 0 && ty != "bool" {
            self.reach += RIGHT_SIDE;
        }
        self.reach = self.reach.max(before);
        let operator = if is_zero { "==" } else { "!=" };
        Some(match ty.as_str() {
            "bool" if is_zero => format!("!{}", in_brackets(expression)),
            "bool" => expression,
            "address" => format!("{expression} {operator} address(0)"),
            _ => format!("{expression} {operator} 0"),
        })
    }

    /// Whether two words are in the relation `op` if `holds`, and whether they are not otherwise.
    fn compared(&mut self, op: u8, words: [u32; 2], holds: bool) -> Option<String> {
        let [a, b] = words.map(|word| self.sources.bytes(word));
        // A literal comes second, and has the type of the other side.
        // A word that is the same as a flag for whether it is zero is less than two.
        if op == 0x14 {
            for (word, flag) in [(a, words[1]), (b, words[0])] {
                if let Some(Source::IsNotZero(inner)) = self.flag(flag)
                    && self.sources.bytes(inner) == word
                {
                    let word =
                        self.inside(RIGHT_SIDE, |speller| speller.spell(&word, "uint256"))?;
                    let operator = if holds { "<" } else { ">=" };
                    return Some(format!("{} {operator} 2", in_brackets(word)));
                }
            }
        }
        let is_turned = known(&a).is_some();
        let (a, b) = if is_turned { (b, a) } else { (a, b) };
        let left = self.inside(RIGHT_SIDE, |speller| speller.typed(&a))?;
        let (left, right) = match (op, known(&b)) {
            (0x14, Some(word)) => {
                let right = literal_value(word, &left.1)?;
                (left.0, right)
            }
            (0x14, None) => {
                let right = self.typed(&b)?;
                let (left_type, right_type) = (left.1.clone(), right.1.clone());
                (converted(left.clone(), &right_type).map(|left| (left, right.0.clone())))
                    .or_else(|| Some((left.0.clone(), converted(right.clone(), &left_type)?)))
                    .or_else(|| Some((converted(left, "uint256")?, converted(right, "uint256")?)))?
            }
            _ => {
                let ty = if op == 0x10 { "uint256" } else { "int256" };
                let right = self.spell(&b, ty)?;
                // solc gives a literal the smallest type that has it. That is unsigned for a positive one, so it has no
                // common type with a narrow signed value whose own type does not have it.
                let is_beyond =
                    known(&b).is_some_and(|word| literal_value(word, &left.1).is_none());
                let left = match width(&left.1, "int") {
                    Some(..256) if ty == "int256" && is_beyond => format!("int256({})", left.0),
                    _ => self.converted(&a, left, ty)?,
                };
                (left, right)
            }
        };
        let operator = match (op, is_turned, holds) {
            (0x14, _, true) => "==",
            (0x14, _, false) => "!=",
            (_, false, true) => "<",
            (_, false, false) => ">=",
            (_, true, true) => ">",
            (_, true, false) => "<=",
        };
        Some(format!(
            "{} {operator} {}",
            in_brackets(left),
            in_brackets(right)
        ))
    }

    /// The variable that starts at `byte` of `slot`.
    fn variable(&mut self, slot: &Bytes, byte: u8) -> Option<(String, &'a StorageType)> {
        if let Some(slot) = known(slot) {
            let slot = u64::try_from(slot.as_u128()?).ok()?;
            let variable = (self.variables.iter())
                .find(|variable| variable.slot == slot && variable.byte == byte)?;
            return Some((variable.name.clone(), &variable.ty));
        }
        let run = self.sources.run(slot).filter(|run| run.len == 32)?;
        let (start, word) = match run.source {
            Source::Behind(start, word) => (self.sources.bytes(start), word),
            _ => (*slot, 0),
        };
        let Source::Hash(key, outer) = self.sources.run(&start)?.source else {
            return None;
        };
        let (key, outer) = (self.sources.bytes(key), self.sources.bytes(outer));
        if !self.is_solc {
            return None;
        }
        let (path, mapping) = self.variable(&outer, 0)?;
        let StorageType::Mapping(key_type, value) = mapping else {
            return None;
        };
        let key = self.inside(KEY, |speller| speller.spell(&key, key_type))?;
        let path = format!("{path}[{key}]");
        match &**value {
            StorageType::Struct(fields) => {
                let field =
                    (fields.iter()).find(|field| (field.word, field.byte) == (word, byte))?;
                let name = place_name(&format!("word_{word:x}"), byte);
                Some((format!("{path}.{name}"), &field.ty))
            }
            ty => (word == 0 && byte == 0).then_some((path, ty)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::storage_types::Field;
    use super::*;

    static NO_LOGGERS: [String; 5] = [const { String::new() }; 5];
    static NO_ASKERS: [String; 16] = [const { String::new() }; 16];
    static NO_DIVIDERS: [String; 2] = [const { String::new() }; 2];
    static NO_SIGNATURES: BTreeMap<String, Vec<String>> = BTreeMap::new();
    use crate::analyze_bytecode;

    fn value(name: &str, size: u8) -> StorageType {
        StorageType::Value(name.to_string(), size)
    }

    fn mapping(key: &str, to: StorageType) -> StorageType {
        StorageType::Mapping(key.to_string(), Box::new(to))
    }

    /// One variable per slot, named after its number.
    fn variables(types: Vec<StorageType>) -> Vec<Variable> {
        (0..)
            .zip(types)
            .map(|(slot, ty)| Variable {
                slot,
                byte: 0,
                name: format!("v{slot}"),
                ty,
            })
            .collect()
    }

    fn types(names: &[&str]) -> Vec<AbiType> {
        names
            .iter()
            .map(|name| AbiType::from_return(name))
            .collect()
    }

    fn speller<'a>(variables: &'a [Variable], params: &'a [AbiType]) -> Speller<'a> {
        static NO_EVENTS: Events = BTreeMap::new();
        static NO_ERRORS: BTreeMap<[u8; 4], &ParsedSig> = BTreeMap::new();
        Speller {
            variables,
            errors: &NO_ERRORS,
            params,
            is_solc: true,
            events: &NO_EVENTS,
            loader: "_load",
            writer: "_store",
            logger: &NO_LOGGERS,
            panic: "_panic",
            divide: &NO_DIVIDERS,
            sources: Sources::default(),
            uses_state: false,
            uses_arguments: false,
            uses_loader: false,
            uses_writer: false,
            changes: false,
            logs: [false; 5],
            state: None,
            is_searching: false,
            outdated: Vec::new(),
            kept: Vec::new(),
            texts: [false; 2],
            uses_panic: false,
            divides: [false; 2],
            ask: &NO_ASKERS,
            asks: [false; 16],
            answers: Vec::new(),
            with_data: Vec::new(),
            carried: Vec::new(),
            blocks: Vec::new(),
            signatures: &NO_SIGNATURES,
            is_payable: false,
            can_wrap: false,
            is_checked: false,
            may_divide: false,
            pending: Vec::new(),
            in_range: Vec::new(),
            computed: Vec::new(),
            divisions: Vec::new(),
            is_optional: false,
            not_zero: Vec::new(),
            results: 0,
            waiting: 0,
            reach: 0,
            words: (Rc::new(Cell::new(MAX_CONTRACT_WORDS)), MAX_WORDS),
        }
    }

    fn number(n: u128) -> Bytes {
        literal(Word::new(n))
    }

    /// `len` bytes of `word` from `from`, put at `at`.
    fn piece(word: &Bytes, from: usize, len: usize, at: usize) -> Bytes {
        let mut out = [ZERO; 32];
        out[at..at + len].copy_from_slice(&word[from..from + len]);
        out
    }

    #[test]
    fn a_word_is_only_a_variable_if_place_and_size_agree() {
        let variables = variables(vec![
            value("uint8", 1),
            value("uint256", 32),
            value("bytes4", 4),
            value("int24", 3),
        ]);
        let mut speller = speller(&variables, &[]);
        let slots: Vec<Bytes> = (0..4).map(|n| speller.sources.load(&number(n))).collect();
        let mut spell =
            |slot: usize, from, len, at, ty| speller.spell(&piece(&slots[slot], from, len, at), ty);
        let some = |text: &str| Some(text.to_string());
        assert_eq!(spell(0, 0, 1, 0, "uint8"), some("v0"));
        assert_eq!(spell(0, 0, 1, 0, "uint256"), some("v0"));
        // Moved to another place, it is another number.
        assert_eq!(spell(0, 0, 1, 1, "uint8"), None);
        assert_eq!(spell(0, 0, 1, 1, "uint256"), some("uint256(v0) << 8"));
        // More than the variable, and what is next to it, are read by the number of the slot.
        assert_eq!(spell(0, 0, 2, 0, "uint256"), some("uint16(_load(0))"));
        assert_eq!(spell(0, 1, 1, 0, "uint8"), some("uint8(_load(0) >> 8)"));
        assert_eq!(spell(0, 1, 2, 0, "uint8"), None);
        assert_eq!(
            spell(0, 1, 1, 1, "uint256"),
            some("uint256(uint8(_load(0) >> 8)) << 8")
        );
        // The number is not a flag, and a flag is not a number.
        assert_eq!(spell(0, 0, 1, 0, "bool"), None);
        assert_eq!(spell(1, 0, 32, 0, "uint256"), some("v1"));
        assert_eq!(spell(1, 0, 32, 0, "bytes32"), some("bytes32(v1)"));
        assert_eq!(spell(1, 0, 32, 0, "uint8"), None);
        assert_eq!(spell(1, 0, 32, 0, "address"), None);
        assert_eq!(spell(1, 0, 20, 0, "address"), some("address(uint160(v1))"));
        assert_eq!(spell(1, 0, 8, 0, "uint64"), some("uint64(v1)"));
        assert_eq!(spell(1, 0, 8, 1, "uint64"), None);
        assert_eq!(
            spell(1, 0, 8, 1, "uint256"),
            some("uint256(uint64(v1)) << 8")
        );
        // `bytes4` is at the low end in storage, and at the high end otherwise.
        assert_eq!(spell(2, 0, 4, 28, "bytes4"), some("v2"));
        assert_eq!(spell(2, 0, 4, 0, "bytes4"), None);
        assert_eq!(spell(2, 0, 4, 0, "uint256"), some("uint32(_load(2))"));
        // Without the copies of the sign, this is another number.
        assert_eq!(spell(3, 0, 3, 0, "int24"), None);
        assert_eq!(spell(3, 0, 3, 0, "uint256"), some("uint24(_load(3))"));
    }

    #[test]
    fn an_argument_is_named_as_a_whole_or_as_a_part_of_a_number() {
        let params = types(&["uint64", "bytes4", "bool", "uint256"]);
        let mut speller = speller(&[], &params);
        let whole = argument(&mut speller.sources, 0, "uint64").unwrap();
        assert_eq!(speller.spell(&whole, "uint256").as_deref(), Some("arg0"));
        assert_eq!(speller.spell(&piece(&whole, 0, 1, 0), "uint256"), None);
        let bytes = argument(&mut speller.sources, 1, "bytes4").unwrap();
        assert_eq!(speller.spell(&bytes, "bytes4").as_deref(), Some("arg1"));
        assert_eq!(speller.spell(&piece(&bytes, 28, 4, 0), "uint32"), None);
        let flag = argument(&mut speller.sources, 2, "bool").unwrap();
        assert_eq!(speller.spell(&flag, "bool").as_deref(), Some("arg2"));
        let number_of = speller.spell(&flag, "uint256");
        assert_eq!(number_of.as_deref(), Some("uint256(arg2 ? 1 : 0)"));
        // A part of a number is a number.
        let word = argument(&mut speller.sources, 3, "uint256").unwrap();
        let some = |text: &str| Some(text.to_string());
        let mut spell = |part: Bytes, ty: &str| speller.spell(&part, ty);
        assert_eq!(spell(word, "uint256"), some("arg3"));
        assert_eq!(spell(piece(&word, 0, 1, 0), "uint8"), some("uint8(arg3)"));
        assert_eq!(
            spell(piece(&word, 0, 20, 0), "address"),
            some("address(uint160(arg3))")
        );
        assert_eq!(
            spell(piece(&word, 4, 2, 0), "uint256"),
            some("uint16(arg3 >> 32)")
        );
        assert_eq!(spell(piece(&word, 0, 1, 1), "uint16"), None);
        assert_eq!(
            spell(piece(&word, 0, 1, 1), "uint256"),
            some("uint256(uint8(arg3)) << 8")
        );
    }

    /// Two variables in one slot are only assigned one after the other if neither value needs the slot.
    #[test]
    fn variables_in_one_slot_do_not_change_each_other() {
        let mut variables = variables(vec![value("uint128", 16), value("uint128", 16)]);
        (variables[1].slot, variables[1].byte) = (variables[0].slot, 16);
        let params = types(&["uint128"]);
        let slot = number(0);
        let assigned = |write: &dyn Fn(&Bytes, &Bytes) -> Bytes| {
            let mut speller = speller(&variables, &params);
            speller.state = Some(0);
            let old = speller.sources.load(&slot);
            let new = argument(&mut speller.sources, 0, "uint128").unwrap();
            speller.assigned(&slot, &write(&old, &new)).unwrap()
        };
        let both = |low: &Bytes, high: &Bytes| -> Bytes {
            std::array::from_fn(|i| if i < 16 { low[i] } else { high[i - 16] })
        };
        let high = |old: &Bytes| piece(old, 16, 16, 0);
        assert_eq!(assigned(&|old, _| *old), "");
        assert_eq!(assigned(&|old, new| both(new, &high(old))), "v0 = arg0; ");
        assert_eq!(assigned(&|old, new| both(old, new)), "v1 = arg0; ");
        assert_eq!(assigned(&|_, new| both(new, new)), "v0 = arg0; v1 = arg0; ");
        assert_eq!(
            assigned(&|old, _| both(&high(old), &high(old))),
            "v0 = v1; "
        );
        let exchanged = assigned(&|old, _| both(&high(old), old));
        assert!(exchanged.starts_with("_store(0, "), "{exchanged}");
    }

    /// Vyper writes a flag to a slot as a whole word, and hand-written code counts with flags.
    #[test]
    fn a_flag_can_be_a_number() {
        let variables = variables(vec![value("bool", 1)]);
        let params = types(&["bool", "uint256", "address", "int256"]);
        let mut speller = speller(&variables, &params);
        let [flag, n, who, signed] = [(0, "bool"), (1, "uint256"), (2, "address"), (3, "int256")]
            .map(|(number, ty)| argument(&mut speller.sources, number, ty).unwrap());
        let mut spelled = |word: &Bytes, ty: &str| speller.spell(word, ty);
        assert_eq!(
            spelled(&flag, "uint256").as_deref(),
            Some("uint256(arg0 ? 1 : 0)")
        );
        assert_eq!(
            spelled(&flag, "uint8").as_deref(),
            Some("uint8(arg0 ? 1 : 0)")
        );
        for ty in ["address", "bytes32", "bytes1", "int256"] {
            assert_eq!(spelled(&flag, ty), None, "{ty}");
        }
        for (op, a, b, expected) in [
            (0x10, n, number(7), "uint256(arg1 < 7 ? 1 : 0)"),
            (0x02, n, flag, "arg1 * uint256(arg0 ? 1 : 0)"),
            (0x01, flag, n, "arg1 + uint256(arg0 ? 1 : 0)"),
            (
                0x10,
                flag,
                n,
                "uint256(uint256(arg0 ? 1 : 0) < arg1 ? 1 : 0)",
            ),
            (
                0x10,
                n,
                flag,
                "uint256(arg1 < uint256(arg0 ? 1 : 0) ? 1 : 0)",
            ),
        ] {
            let word = speller.sources.binary(op, &a, &b);
            assert_eq!(speller.spell(&word, "uint256").as_deref(), Some(expected));
        }
        // Next to an address in one word. Without the type, the shift would leave nothing of it.
        let shifted = speller.sources.binary(0x1b, &number(160), &flag);
        let word = speller.sources.binary(0x17, &shifted, &who);
        let text = speller.spell(&word, "uint256").unwrap();
        assert!(text.contains("uint256(arg0 ? 1 : 0) << 160"), "{text}");
        // A comparison of numbers with a sign has no common type with it.
        let word = speller.sources.binary(0x12, &flag, &signed);
        assert_eq!(speller.spell(&word, "bool"), None);
        // A byte of a variable that is called `bool` can be 2, which Solidity takes for one.
        let slot = speller.sources.load(&number(0));
        let stored = piece(&slot, 0, 1, 0);
        assert_eq!(speller.spell(&stored, "bool").as_deref(), Some("v0"));
        assert_eq!(speller.spell(&stored, "uint256"), None);
        let sum = speller.sources.binary(0x01, &stored, &n);
        assert_eq!(speller.spell(&sum, "uint256"), None);
    }

    #[test]
    fn a_condition_says_what_was_compared() {
        let variables = variables(vec![
            value("uint256", 32),
            value("int256", 32),
            value("bool", 1),
            value("address", 20),
        ]);
        let params = types(&["uint256", "bool", "int256", "int8", "uint8"]);
        let mut speller = speller(&variables, &params);
        let slots: Vec<Bytes> = (0..4).map(|n| speller.sources.load(&number(n))).collect();
        let [count, delta] = [slots[0], slots[1]];
        let (flag, owner) = (piece(&slots[2], 0, 1, 0), piece(&slots[3], 0, 20, 0));
        let n = argument(&mut speller.sources, 0, "uint256").unwrap();
        let is = argument(&mut speller.sources, 1, "bool").unwrap();
        let signed = argument(&mut speller.sources, 2, "int256").unwrap();
        let narrow = argument(&mut speller.sources, 3, "int8").unwrap();
        let small = argument(&mut speller.sources, 4, "uint8").unwrap();
        let below = |n| literal(Word::apply(0x03, Word::ZERO, Word::new(n)).unwrap());
        const LT: u8 = 0x10;
        const GT: u8 = 0x11;
        const SLT: u8 = 0x12;
        const SGT: u8 = 0x13;
        const EQ: u8 = 0x14;
        // The words that are compared, and the expressions for the result and its opposite.
        let is_zero = {
            let zero = number(0);
            speller.sources.binary(EQ, &count, &zero)
        };
        let cases = [
            (LT, count, n, "v0 < arg0", "v0 >= arg0"),
            // Both words were seen before, in the other order.
            (LT, n, count, "arg0 < v0", "arg0 >= v0"),
            (GT, n, count, "v0 < arg0", "v0 >= arg0"),
            (LT, number(5), n, "arg0 > 5", "arg0 <= 5"),
            (LT, n, number(5), "arg0 < 5", "arg0 >= 5"),
            (LT, number(0), n, "arg0 != 0", "arg0 == 0"),
            (LT, n, number(1), "arg0 == 0", "arg0 != 0"),
            (SLT, delta, signed, "v1 < arg2", "v1 >= arg2"),
            (SGT, delta, signed, "arg2 < v1", "arg2 >= v1"),
            (SLT, number(0), signed, "arg2 > 0", "arg2 <= 0"),
            (SLT, signed, number(1), "arg2 < 1", "arg2 >= 1"),
            // The literal is a `uint16`, which has no common type with an `int8`.
            (
                SLT,
                narrow,
                number(1000),
                "int256(arg3) < 1000",
                "int256(arg3) >= 1000",
            ),
            (
                SGT,
                narrow,
                number(1000),
                "int256(arg3) > 1000",
                "int256(arg3) <= 1000",
            ),
            (
                SLT,
                narrow,
                number(128),
                "int256(arg3) < 128",
                "int256(arg3) >= 128",
            ),
            (SLT, narrow, number(127), "arg3 < 127", "arg3 >= 127"),
            (SLT, narrow, below(127), "arg3 < -127", "arg3 >= -127"),
            (
                SLT,
                narrow,
                below(129),
                "int256(arg3) < -129",
                "int256(arg3) >= -129",
            ),
            (
                LT,
                narrow,
                number(1000),
                "uint256(int256(arg3)) < 1000",
                "uint256(int256(arg3)) >= 1000",
            ),
            (LT, small, number(200), "arg4 < 200", "arg4 >= 200"),
            (EQ, n, count, "v0 == arg0", "v0 != arg0"),
            (EQ, number(5), n, "arg0 == 5", "arg0 != 5"),
            (EQ, number(0), owner, "v3 == address(0)", "v3 != address(0)"),
            (EQ, is_zero, is, "(v0 == 0) == arg1", "(v0 == 0) != arg1"),
        ];
        for (op, a, b, expected, opposite) in cases {
            let word = speller.sources.binary(op, &a, &b);
            assert_eq!(speller.spell(&word, "bool").as_deref(), Some(expected));
            let zero = number(0);
            let word = speller.sources.binary(EQ, &word, &zero);
            assert_eq!(speller.spell(&word, "bool").as_deref(), Some(opposite));
            // At another place it is 256, which is no flag.
            assert_eq!(speller.spell(&piece(&word, 0, 1, 1), "bool"), None);
        }
        // Bytes of a flag and an address are not in one order, and a flag is not a number.
        let word = speller.sources.binary(LT, &flag, &n);
        assert_eq!(speller.spell(&word, "bool"), None);
        let word = speller.sources.binary(EQ, &flag, &owner);
        assert_eq!(speller.spell(&word, "bool"), None);
    }

    #[test]
    fn two_ways_become_one_body() {
        let params = types(&["uint256", "uint256", "bool", "bool"]);
        let mut speller = speller(&[], &params);
        let [n, m] =
            [0, 1].map(|number| argument(&mut speller.sources, number, "uint256").unwrap());
        let [p, q] = [2, 3].map(|number| argument(&mut speller.sources, number, "bool").unwrap());
        let equal = speller.sources.binary(0x14, &n, &m);
        let data = |word: &Bytes| End::Return(word.iter().rev().copied().collect());
        let either = |flag: &Bytes, yes: End, no: End| End::Either(Box::new((*flag, [yes, no])));
        let (yes, no) = (data(&number(1)), data(&number(0)));
        let p_or_q = either(&p, yes.clone(), data(&q));
        let p_and_q = either(&p, data(&q), no.clone());
        let nothing = End::Revert(Vec::new());
        let cases = [
            (either(&p, yes.clone(), no.clone()), "return arg2;"),
            (either(&p, no.clone(), yes.clone()), "return !arg2;"),
            (either(&p, yes.clone(), yes.clone()), "return true;"),
            (either(&p, data(&q), yes.clone()), "return !arg2 || arg3;"),
            (either(&p, no.clone(), data(&q)), "return !arg2 && arg3;"),
            (p_or_q.clone(), "return arg2 || arg3;"),
            (p_and_q.clone(), "return arg2 && arg3;"),
            (
                either(&equal, p_or_q.clone(), no.clone()),
                "return arg0 == arg1 && (arg2 || arg3);",
            ),
            (
                either(&equal, no.clone(), p_or_q),
                "return arg0 != arg1 && (arg2 || arg3);",
            ),
            (
                either(&equal, yes.clone(), p_and_q),
                "return arg0 == arg1 || arg2 && arg3;",
            ),
            (
                either(&equal, data(&p), data(&q)),
                "if (arg0 == arg1) { return arg2; } return arg3;",
            ),
            (
                either(&equal, nothing.clone(), data(&p)),
                "require(arg0 != arg1); return arg2;",
            ),
            (
                either(&equal, data(&p), nothing.clone()),
                "require(arg0 == arg1); return arg2;",
            ),
        ];
        let flag = Results::Types(types(&["bool"]));
        for (end, expected) in cases {
            let ending = speller.ending(&end, true, &flag).unwrap();
            assert_eq!(text_of(&ending.statements()), expected);
        }
        // Without the signature, the call that fails may lack arguments.
        assert_eq!(
            speller.ending(&either(&p, nothing, yes), false, &flag),
            None
        );
    }

    /// What both ways do in the end is written once if it means the same behind the two.
    #[test]
    fn an_end_that_needs_a_variable_of_one_way_is_not_shared() {
        let plain = |text: &str| Statement::new(text);
        let asks = |name: &str, from: u8| {
            Statement::declaring(name.into(), format!("uint256 {name} = _ask({from});"))
        };
        let (keep, leave) = (plain("slot_0 = answer1;"), plain("return true;"));
        let shared = |yes: &[&Statement], no: &[&Statement]| {
            let [yes, no] = [yes, no].map(|way| way.iter().copied().cloned().collect::<Vec<_>>());
            assert_eq!(shared_end(&yes, &no), shared_end(&no, &yes));
            shared_end(&yes, &no)
        };
        let (first, second, other) = (asks("answer1", 1), asks("answer1", 2), asks("answer10", 1));
        let write = plain("slot_1 = 1;");
        assert_eq!(shared(&[&write, &leave], &[&leave]), 1);
        assert_eq!(shared(&[&write, &keep, &leave], &[&keep, &leave]), 2);
        assert_eq!(shared(&[&write, &keep], &[&keep, &leave]), 0);
        // Each way has asked for its own answer, or only one has.
        assert_eq!(
            shared(&[&first, &keep, &leave], &[&second, &keep, &leave]),
            1
        );
        assert_eq!(shared(&[&first, &keep, &leave], &[&keep, &leave]), 1);
        assert_eq!(shared(&[&first, &keep], &[&second, &keep]), 0);
        // What is in front of such a statement stays there, too: nothing changes its place in a way.
        assert_eq!(
            shared(
                &[&first, &write, &keep, &leave],
                &[&second, &write, &keep, &leave]
            ),
            1
        );
        // The question belongs to what is shared, or the variable is another one.
        assert_eq!(
            shared(&[&write, &first, &keep, &leave], &[&first, &keep, &leave]),
            3
        );
        assert_eq!(shared(&[&other, &keep, &leave], &[&keep, &leave]), 2);
    }

    #[test]
    fn results_only_have_a_type_that_the_words_show() {
        let variables = variables(vec![
            value("address", 20),
            value("bool", 1),
            value("uint64", 8),
            value("bytes4", 4),
        ]);
        let params = types(&["address", "bool", "uint256"]);
        let mut speller = speller(&variables, &params);
        let slots: Vec<Bytes> = (0..4).map(|n| speller.sources.load(&number(n))).collect();
        let owner = piece(&slots[0], 0, 20, 0);
        let (stored, count) = (piece(&slots[1], 0, 1, 0), piece(&slots[2], 0, 8, 0));
        let tag = piece(&slots[3], 0, 4, 28);
        let [who, flag, n] = [(0, "address"), (1, "bool"), (2, "uint256")]
            .map(|(number, ty)| argument(&mut speller.sources, number, ty).unwrap());
        let question = speller.sources.binary(0x14, &owner, &who);
        let sum = speller.sources.unknown();
        let word = |bytes: &Bytes| bytes.iter().rev().copied().collect::<Vec<Byte>>();
        let mut found = |ways: &[&[Bytes]], known: Option<&[Option<&str>]>| {
            let data: Vec<Vec<Byte>> = (ways.iter())
                .map(|words| words.iter().flat_map(word).collect())
                .collect();
            let data: Vec<&[Byte]> = data.iter().map(Vec::as_slice).collect();
            let known: Option<Vec<Option<AbiType>>> = known.map(|known| {
                (known.iter())
                    .map(|name| name.map(AbiType::from_return))
                    .collect()
            });
            Some(match speller.results(&data, known.as_deref())? {
                Results::Words(1) => "a word".to_string(),
                Results::Words(count) => format!("{count} words"),
                Results::Types(types) => super::super::types::canonical_list(&types),
            })
        };
        let (zero, large) = (number(0), literal(Word::from_be_bytes([0xff; 32])));
        let some = |text: &str| Some(text.to_string());
        for (word, expected) in [
            (owner, "address"),
            (who, "address"),
            (flag, "bool"),
            (question, "bool"),
            (tag, "bytes4"),
            // A number may have been a narrower one, and a flag from storage would have been cleaned.
            (count, "a word"),
            (n, "a word"),
            (stored, "a word"),
            (zero, "a word"),
            (sum, "a word"),
        ] {
            assert_eq!(found(&[&[word]], None), some(expected));
            assert_eq!(found(&[&[word]], Some(&[None])), some(expected));
        }
        // All ways have to agree, and a constant has to be a value of the type.
        assert_eq!(found(&[&[owner], &[zero]], None), some("address"));
        assert_eq!(found(&[&[owner], &[who]], None), some("address"));
        assert_eq!(found(&[&[owner], &[large]], None), some("a word"));
        assert_eq!(found(&[&[owner], &[flag]], None), some("a word"));
        assert_eq!(found(&[&[owner], &[]], None), None);
        assert_eq!(found(&[&[], &[]], None), some(""));
        // Several words may be the encoding of one array, unless their number is known.
        assert_eq!(found(&[&[owner, flag]], None), None);
        let two = |first, second| Some([first, second]);
        let mut both = |known: Option<[Option<&str>; 2]>, words: [Bytes; 2]| {
            found(&[&words], known.as_ref().map(|known| &known[..]))
        };
        assert_eq!(both(two(None, None), [owner, flag]), some("address,bool"));
        let given = two(Some("uint8"), None);
        assert_eq!(both(given, [zero, owner]), some("uint8,address"));
        // An address is no `uint8`, so nothing but the words is certain.
        assert_eq!(both(given, [owner, zero]), some("2 words"));
        assert_eq!(both(two(None, None), [owner, sum]), some("2 words"));
        let one: &[Option<&str>] = &[None];
        assert_eq!(found(&[&[owner, flag]], Some(one)), None);
    }

    #[test]
    fn an_element_has_the_place_of_a_declared_one() {
        let field = |word, byte, ty| Field { word, byte, ty };
        let variables = variables(vec![
            mapping("address", value("uint256", 32)),
            mapping(
                "uint256",
                StorageType::Struct(vec![
                    field(0, 0, value("address", 20)),
                    field(0, 20, value("uint96", 12)),
                    field(2, 0, mapping("bool", value("uint256", 32))),
                ]),
            ),
        ]);
        let params = types(&["address", "bool"]);
        let mut speller = speller(&variables, &params);
        let account = argument(&mut speller.sources, 0, "address").unwrap();
        let flag = argument(&mut speller.sources, 1, "bool").unwrap();
        let mut hash = |key: &Bytes, slot: &Bytes| {
            let (key, slot) = (speller.sources.term(key), speller.sources.term(slot));
            speller.sources.word(Source::Hash(key, slot), 32)
        };
        let balance = hash(&account, &number(0));
        let entry = hash(&number(7), &number(1));
        // The key is not a number, there is no variable in slot 9, and slot 0 is hashed as the key.
        let others = [
            hash(&account, &number(1)),
            hash(&account, &number(9)),
            hash(&number(0), &account),
        ];
        let behind = |speller: &mut Speller, start: &Bytes, by| {
            speller.sources.binary(0x01, start, &number(by))
        };
        let next = behind(&mut speller, &balance, 1);
        let member = behind(&mut speller, &entry, 2);
        let gap = behind(&mut speller, &entry, 1);
        let (key, slot) = (speller.sources.term(&flag), speller.sources.term(&member));
        let nested = speller.sources.word(Source::Hash(key, slot), 32);

        let mut spell = |slot: &Bytes, from, len, ty| {
            let word = speller.sources.load(slot);
            speller.spell(&piece(&word, from, len, 0), ty)
        };
        let some = |text: &str| Some(text.to_string());
        assert_eq!(spell(&balance, 0, 32, "uint256"), some("v0[arg0]"));
        assert_eq!(spell(&entry, 0, 20, "address"), some("v1[7].word_0"));
        assert_eq!(
            spell(&entry, 20, 12, "uint96"),
            some("v1[7].word_0_byte_20")
        );
        assert_eq!(spell(&nested, 0, 32, "uint256"), some("v1[7].word_2[arg1]"));
        // What is not an element of a declared mapping is read by the number of its slot.
        let load = |slot: &str| Some(format!("_load({slot})"));
        let hash = |words: &str| format!("uint256(keccak256(abi.encode({words})))");
        let (first, second) = (hash("arg0, 0"), hash("7, 1"));
        assert_eq!(
            spell(&next, 0, 32, "uint256"),
            load(&format!("{first} + 1"))
        );
        assert_eq!(
            spell(&gap, 0, 32, "uint256"),
            load(&format!("{second} + 1"))
        );
        assert_eq!(
            spell(&member, 0, 32, "uint256"),
            load(&format!("{second} + 2"))
        );
        assert_eq!(
            spell(&entry, 16, 4, "uint32"),
            some(&format!("uint32(_load({second}) >> 128)"))
        );
        for (other, words) in others.iter().zip(["arg0, 1", "arg0, 9", "0, arg0"]) {
            assert_eq!(spell(other, 0, 32, "uint256"), load(&hash(words)));
        }
        // Another compiler may hash the slot first, and then a literal key looks like a slot.
        speller.is_solc = false;
        let word = speller.sources.load(&entry);
        assert_eq!(
            speller.spell(&piece(&word, 0, 20, 0), "address"),
            some(&format!("address(uint160(_load({second})))"))
        );
    }

    /// A slot that is computed in another way has no number that a body can say.
    #[test]
    fn only_slots_that_are_known_are_read_by_their_number() {
        let params = types(&["uint256", "bytes4"]);
        let mut speller = speller(&[], &params);
        let n = argument(&mut speller.sources, 0, "uint256").unwrap();
        let tag = argument(&mut speller.sources, 1, "bytes4").unwrap();
        let load = |speller: &mut Speller, slot: &Bytes| {
            speller.uses_loader = false;
            let word = speller.sources.load(slot);
            let spelled = speller.spell(&word, "uint256");
            assert_eq!(speller.uses_loader, spelled.is_some());
            spelled
        };
        let some = |text: &str| Some(text.to_string());
        assert_eq!(load(&mut speller, &number(3)), some("_load(3)"));
        let area = speller.sources.data(&n);
        let area = speller.sources.binary(0x01, &area, &number(2));
        assert_eq!(
            load(&mut speller, &area),
            some("_load(uint256(keccak256(abi.encode(arg0))) + 2)")
        );
        let place = |speller: &mut Speller, first: &Bytes, second: &Bytes| {
            let (first, second) = (speller.sources.term(first), speller.sources.term(second));
            speller.sources.word(Source::Hash(first, second), 32)
        };
        let of_tag = place(&mut speller, &number(3), &tag);
        assert_eq!(
            load(&mut speller, &of_tag),
            some("_load(uint256(keccak256(abi.encode(3, arg1))))")
        );
        let unknown = speller.sources.unknown();
        let of_unknown = place(&mut speller, &number(3), &unknown);
        let part = piece(&of_tag, 0, 31, 0);
        for slot in [unknown, of_unknown, part] {
            assert_eq!(load(&mut speller, &slot), None);
        }
        // Whatever else can be written is a place as well.
        assert_eq!(load(&mut speller, &n), some("_load(arg0)"));
        let people = literal(keccak(&Word::new(5).to_be_bytes()));
        assert_eq!(
            load(&mut speller, &people),
            some("_load(uint256(keccak256(abi.encode(5))))")
        );
        // Nothing checks the sum, which is only the same in `unchecked`.
        let element = speller.sources.binary(0x01, &people, &n);
        speller.is_checked = true;
        assert_eq!(load(&mut speller, &element), None);
        speller.is_checked = false;
        assert_eq!(
            load(&mut speller, &element),
            some("_load(arg0 + uint256(keccak256(abi.encode(5))))")
        );
        assert!(speller.can_wrap);
        // Subtracting the negative of a place is only the same sum if nothing checks it.
        let negative = known(&people).and_then(|word| Word::apply(0x03, Word::ZERO, word));
        let negative = literal(negative.unwrap());
        let element = speller.sources.binary(0x03, &n, &negative);
        assert_eq!(
            load(&mut speller, &element),
            some("_load(uint256(keccak256(abi.encode(5))) + arg0)")
        );
        speller.is_checked = true;
        let sum = speller.sources.term(&element);
        speller.in_range.push(sum);
        let checked = load(&mut speller, &element).unwrap();
        assert!(checked.starts_with("_load(arg0 - 0x"), "{checked}");
        // Each hash contains the last one twice, so its text would double.
        let mut slot = of_tag;
        let mut lengths = Vec::new();
        for _ in 0..6 {
            slot = place(&mut speller, &slot, &slot);
            lengths.push(load(&mut speller, &slot).map(|text| text.len()));
        }
        assert!(lengths[0].is_some() && lengths[5].is_none(), "{lengths:?}");
        assert!(lengths.iter().flatten().all(|&len| len < MAX_SLOT + 32));
    }

    #[test]
    fn brackets_are_only_put_around_operators() {
        assert!(has_operator("a == b"));
        assert!(has_operator("(a) + f(b)"));
        assert!(!has_operator("uint8(_load(0) >> 8)"));
        assert!(!has_operator("v[a + (b)]"));
        assert!(!has_operator("arg0"));
    }

    /// The name of a declared function, event, or variable is not used again.
    #[test]
    fn the_function_that_reads_slots_has_a_name_of_its_own() {
        let analysis = analyze_bytecode(&[0]).0;
        let loader = |taken: &[&str], variables: &[Variable]| {
            let taken = taken.iter().map(ToString::to_string).collect();
            let bodies = Bodies::new(
                &[0],
                &analysis,
                variables,
                std::iter::empty(),
                Events::new(),
                &taken,
                &NO_SIGNATURES,
            );
            bodies.loader
        };
        assert_eq!(loader(&["load"], &[]), "_load");
        assert_eq!(loader(&["_load", "__load"], &[]), "___load");
        let mut variables = variables(vec![value("uint256", 32)]);
        variables[0].name = "__load".to_string();
        assert_eq!(loader(&["_load"], &variables), "___load");
    }

    #[test]
    fn literals_are_values_of_their_type() {
        let max = Word::apply(0x03, Word::ZERO, Word::ONE).unwrap();
        let left = |n: u128, bits| Word::apply(0x1b, Word::new(bits), Word::new(n)).unwrap();
        let some = |text: &str| Some(text.to_string());
        assert_eq!(literal_value(Word::new(255), "uint8"), some("255"));
        assert_eq!(literal_value(Word::new(256), "uint8"), None);
        assert_eq!(literal_value(Word::ONE, "bool"), some("true"));
        assert_eq!(literal_value(Word::new(2), "bool"), None);
        assert_eq!(literal_value(max, "int8"), some("-1"));
        assert_eq!(literal_value(max, "uint8"), None);
        assert_eq!(literal_value(Word::new(127), "int8"), some("127"));
        assert_eq!(literal_value(Word::new(128), "int8"), None);
        assert_eq!(literal_value(left(1, 255), "int256"), None);
        assert_eq!(literal_value(Word::ZERO, "address"), some("address(0)"));
        assert_eq!(literal_value(left(1, 160), "address"), None);
        // An example of EIP-55.
        let address = u128::from_str_radix("5aaeb6053f3e94c9b9a09f3366943", 16).unwrap();
        let address = Word::apply(0x17, left(address, 44), Word::new(0x5e7ef1beaed)).unwrap();
        let expected = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(literal_value(address, "address"), some(expected));
        assert_eq!(literal_value(left(0xabcd, 240), "bytes2"), some("0xabcd"));
        assert_eq!(literal_value(left(0xabcd, 232), "bytes2"), None);
        assert_eq!(literal_value(Word::new(0xabcd), "bytes2"), None);
        // solc would take this for an address.
        assert_eq!(literal_value(left(1, 96), "bytes20"), None);
        assert_eq!(literal_value(Word::ONE, "string"), None);
    }

    /// The body of a function that runs `code`, which all calls do.
    fn body(
        code: &str,
        mutability: Mutability,
        params: Option<&[&str]>,
        returns: &[&str],
    ) -> Option<String> {
        body_with(code, mutability, params, returns, &[])
    }

    fn entry(mutability: Mutability) -> FunctionEntry {
        FunctionEntry {
            selector: "0x12345678".to_string(),
            entry_pc: 0,
            mutability,
            reachable_blocks: 1,
            has_dynamic_jumps: false,
            has_nonpayable_guard: mutability != Mutability::Payable,
        }
    }

    fn body_with(
        code: &str,
        mutability: Mutability,
        params: Option<&[&str]>,
        returns: &[&str],
        variables: &[Variable],
    ) -> Option<String> {
        let code = hex::decode(code.replace(' ', "")).unwrap();
        let analysis = analyze_bytecode(&code).0;
        let function = entry(mutability);
        let params = params.map(types);
        let mut bodies = Bodies::new(
            &code,
            &analysis,
            variables,
            std::iter::empty(),
            Events::new(),
            &BTreeSet::new(),
            &NO_SIGNATURES,
        );
        let returns: Vec<_> = types(returns).into_iter().map(Some).collect();
        let body = bodies.body(&function, params.as_deref(), Some(&returns))?;
        Some(body.text)
    }

    /// A function that returns the text in slot 5 like Vyper does, with room for so many words.
    struct TextCode {
        words: usize,
        /// The largest length that it accepts, and the instruction that compares with it.
        most: usize,
        compare: &'static str,
        /// The slot of the word with this number.
        slot_of: fn(usize) -> usize,
        /// Where the text starts in what it returns.
        start: usize,
        /// Clears what is behind the text.
        clear: &'static str,
        fail: &'static str,
    }

    impl TextCode {
        const fn of(words: usize) -> Self {
            Self {
                words,
                most: 32 * words,
                compare: "10",
                slot_of: |word| 6 + word,
                start: 0x20,
                clear: "37",
                fail: "5f 5f fd",
            }
        }

        fn body(&self) -> Option<String> {
            let load = |word| {
                let (slot, at) = ((self.slot_of)(word), 0x40 + 32 * word);
                format!("61{slot:04x} 54 61{at:04x} 52")
            };
            let loads: String = (0..self.words).map(load).collect();
            // The jump goes behind the last instruction of this.
            let rest = format!(
                "60{:02x} 5f 52 80 6020 52 {loads} 80 5f 03 601f 16 36 82 6040 01 {}
                 601f 01 601f 19 16 6040 01 5f f3",
                self.start, self.clear
            );
            let rest: String = rest.split_whitespace().collect();
            let compare = format!("6005 54 80 61{:04x} {}", self.most, self.compare);
            let compare: String = compare.split_whitespace().collect();
            let target = (compare.len() + rest.len()) / 2 + 4;
            let code = format!("{compare} 61{target:04x} 57 {rest} 5b {}", self.fail);
            body(&code, Mutability::View, Some(&[]), &["string"])
        }
    }

    #[test]
    fn a_text_of_vyper_is_read_up_to_its_limit() {
        let read = |code: TextCode| code.body();
        let expected = |name: &str, most: usize| Some(format!("return string({name}(5, {most}));"));
        for words in [1, 2, 3, 32] {
            let found = read(TextCode::of(words));
            assert_eq!(found, expected("_loadText", 32 * words));
        }
        // Nothing limits the length.
        let compare = "50 50 5f";
        for words in [1, 2, 31] {
            let code = TextCode {
                compare,
                ..TextCode::of(words)
            };
            assert_eq!(read(code), expected("_loadTextUpTo", 32 * words));
        }
    }

    #[test]
    fn what_differs_from_a_text_of_vyper_has_no_body() {
        let two = || TextCode::of(2);
        let codes = [
            ("more words than are looked at", TextCode::of(33)),
            (
                "the length again",
                TextCode {
                    slot_of: |word| 5 + word,
                    ..two()
                },
            ),
            (
                "every second slot",
                TextCode {
                    slot_of: |word| 6 + 2 * word,
                    ..two()
                },
            ),
            (
                "another start",
                TextCode {
                    start: 0x40,
                    ..two()
                },
            ),
            (
                "what is behind the text",
                TextCode {
                    clear: "50 50 50",
                    ..two()
                },
            ),
            // Clears it only if the text has less than 33 bytes.
            (
                "what is behind a longer text",
                TextCode {
                    clear: "91 83 6021 11 02 91 37",
                    ..two()
                },
            ),
            (
                "no content at all",
                TextCode {
                    compare: "50 50 5f",
                    ..TextCode::of(0)
                },
            ),
            // `BYTE` of a number that is too large is zero, but it is not known to be the same for all lengths.
            (
                "a length that is used for something else",
                TextCode {
                    compare: "1a",
                    ..two()
                },
            ),
            ("one byte less", TextCode { most: 63, ..two() }),
            ("one byte more", TextCode { most: 65, ..two() }),
            (
                "a failure with data",
                TextCode {
                    fail: "6020 5f fd",
                    ..two()
                },
            ),
            (
                "a failure that costs all gas",
                TextCode {
                    fail: "fe",
                    ..two()
                },
            ),
            (
                "no failure",
                TextCode {
                    fail: "00",
                    ..two()
                },
            ),
        ];
        for (what, code) in codes {
            assert_eq!(code.body(), None, "{what}");
        }
    }

    #[test]
    fn a_payable_call_may_have_a_value() {
        let returned = "34 5f 52 6020 5f f3";
        let body = |mutability| body(returned, mutability, Some(&[]), &["uint256"]);
        assert_eq!(body(Mutability::View).as_deref(), Some("return 0;"));
        assert_eq!(
            body(Mutability::Payable).as_deref(),
            Some("return msg.value;")
        );
    }

    #[test]
    fn results_that_are_not_declared_are_not_dropped() {
        let body = |code, returns: &[&str]| body(code, Mutability::View, Some(&[]), returns);
        assert_eq!(body("602a 5f 52 6020 5f f3", &[]), None);
        assert_eq!(body("5f 5f f3", &[]).as_deref(), Some("return;"));
        assert_eq!(body("5f 5f f3", &["uint256"]), None);
    }

    #[test]
    fn functions_that_solc_has_no_stack_for_keep_an_empty_body() {
        // Returns as many words as there are arguments, all of them 1.
        let returned = |count: usize| {
            let store: String = (0..count)
                .map(|i| format!("6001 61{:04x} 52", 32 * i))
                .collect();
            format!("{store} 61{:04x} 5f f3", 32 * count)
        };
        let spelled = |params: usize, returns: usize| {
            let (params, results) = (vec!["address"; params], vec!["uint256"; returns]);
            body(
                &returned(returns),
                Mutability::View,
                Some(&params),
                &results,
            )
        };
        assert_eq!(spelled(10, 1).as_deref(), Some("return 1;"));
        assert_eq!(spelled(11, 1), None);
        assert_eq!(spelled(1, 5).as_deref(), Some("return (1, 1, 1, 1, 1);"));
        assert!(
            spelled(8, 6)
                .unwrap()
                .starts_with("result0 = 1; result1 = 1;")
        );
        assert!(spelled(10, 6).is_some() && spelled(10, 7).is_none());
        assert!(spelled(1, 12).is_some() && spelled(1, 13).is_none());
        // That does not matter if nothing is returned.
        let params = vec!["address"; 14];
        let reverted = body("5f 5f fd", Mutability::View, Some(&params), &["uint256"]);
        assert_eq!(reverted.as_deref(), Some("revert();"));
    }

    /// The number of the results is known, and the types of some are not.
    #[test]
    fn words_without_types_are_returned_together() {
        // Returns the first argument, `count` times.
        let returned = |params: usize, count: usize, len: usize| {
            let store = (0..count).map(|i| format!("6004 35 61{:04x} 52", 32 * i));
            let code = format!("{} 61{len:04x} 5f f3", store.collect::<String>());
            let code = hex::decode(code.replace(' ', "")).unwrap();
            let analysis = analyze_bytecode(&code).0;
            let function = entry(Mutability::View);
            let mut bodies = Bodies::new(
                &code,
                &analysis,
                &[],
                std::iter::empty(),
                Events::new(),
                &BTreeSet::new(),
                &NO_SIGNATURES,
            );
            let params = types(&vec!["uint256"; params]);
            let body = bodies.body(&function, Some(&params), Some(&vec![None; count]))?;
            assert!(body.returns.is_none() && !body.names_results);
            Some(body.text)
        };
        assert_eq!(
            returned(1, 2, 64).as_deref(),
            Some(
                "bytes memory words = abi.encode(arg0, arg0); \
                 assembly { return(add(words, 32), mload(words)) }"
            )
        );
        // At the limits of solc 0.8.4 and 0.8.28.
        assert!(returned(1, 12, 384).is_some() && returned(1, 13, 416).is_none());
        assert!(returned(8, 8, 256).is_some() && returned(8, 9, 288).is_none());
        assert!(returned(10, 6, 192).is_some() && returned(10, 7, 224).is_none());
        // More or less than that number of words.
        for len in [0, 32, 63, 65, 96] {
            assert_eq!(returned(1, 2, len), None, "{len}");
        }
    }

    /// As in Vyper, where a slot is returned without a mask.
    #[test]
    fn words_that_are_not_cleaned_are_returned_as_they_are() {
        // Returns the words of the first slots, `len` bytes, as addresses.
        let returned = |results: usize, len: usize| {
            let store = (0..results).map(|i| format!("60{i:02x} 54 61{:04x} 52", 32 * i));
            let code = format!("{} 61{len:04x} 5f f3", store.collect::<String>());
            body(
                &code,
                Mutability::View,
                Some(&[]),
                &vec!["address"; results],
            )
        };
        assert_eq!(
            returned(1, 32).as_deref(),
            Some("uint256 word = _load(0); assembly { mstore(0, word) return(0, 32) }")
        );
        assert_eq!(
            returned(2, 64).as_deref(),
            Some(
                "bytes memory words = abi.encode(_load(0), _load(1)); \
                 assembly { return(add(words, 32), mload(words)) }"
            )
        );
        assert!(returned(5, 160).is_some() && returned(6, 192).is_none());
        // Less or more than what is declared.
        for (results, len) in [(1, 64), (1, 31), (1, 0), (2, 32), (2, 96)] {
            assert_eq!(returned(results, len), None, "{results} {len}");
        }
    }

    /// Hashes need the stack, too. solc compiles the longest that is accepted here, but not much more.
    #[test]
    fn hashes_leave_less_stack_for_parameters_and_results() {
        // Returns `results` times the element at the first argument in a mapping that is nested `depth` times.
        let spelled = |params: usize, results: usize, depth: usize| {
            let hashes = "602052 6004355f52 60405f20 ".repeat(depth);
            let store = (0..results).map(|i| format!("80 61{:04x} 52", 32 * i));
            let store = store.collect::<String>();
            let code = format!("6003 {hashes} 54 {store} 61{:04x} 5f f3", 32 * results);
            let (params, results) = (vec!["uint256"; params], vec!["uint256"; results]);
            let body = body(&code, Mutability::View, Some(&params), &results)?;
            assert_eq!(body.matches("keccak256").count(), depth * results.len());
            Some(())
        };
        assert!(spelled(10, 1, 5).is_some() && spelled(10, 1, 6).is_none());
        assert!(spelled(6, 5, 1).is_some() && spelled(7, 5, 1).is_none());
        assert!(spelled(1, 5, 6).is_some() && spelled(2, 5, 6).is_none());
        // The key is an element of another mapping, and its load waits, too.
        let looked_up = |params: usize| {
            let element = "602052 6004355f52 60405f20 54";
            let code = format!(
                "6003 {element} {} 5f52 60205ff3",
                element.replace("600435", "6004")
            );
            let code = code.replacen("602052 60045f52", "5f52 6004602052", 1);
            body(
                &code,
                Mutability::View,
                Some(&vec!["uint256"; params]),
                &["uint256"],
            )
        };
        let expected = "return _load(uint256(keccak256(abi.encode(\
                        _load(uint256(keccak256(abi.encode(arg0, 3)))), 4))));";
        assert_eq!(looked_up(10).as_deref(), Some(expected));
        // Results that are assigned do not wait for each other.
        assert!(spelled(8, 6, 2).is_some() && spelled(9, 6, 2).is_none());
        assert!(spelled(4, 6, 6).is_some() && spelled(4, 6, 7).is_none());
    }

    /// Each row is at the limit: with one more result, key, or parameter, solc 0.8.28 says "stack too deep".
    #[test]
    fn a_parameter_is_read_from_no_deeper_than_solc_can_reach() {
        let variables = variables(vec![mapping("uint256", value("uint256", 32))]);
        // Returns `results` times what is found with parameter `number` after `keys` lookups.
        let spelled = |params: usize, number: usize, keys: usize, results: usize, check: &str| {
            let lookup = "5f 52 5f 6020 52 6040 5f 20 54 ".repeat(keys);
            let store: String = (0..results)
                .map(|i| {
                    let argument = 4 + 32 * number;
                    format!("61{argument:04x} 35 {lookup} 61{:04x} 52 ", 0x80 + 32 * i)
                })
                .collect();
            let code = format!(
                "6080 6040 52 {check} {store} 61{:04x} 6080 f3",
                32 * results
            );
            let (params, results) = (vec!["uint256"; params], vec!["uint256"; results]);
            let body = body_with(&code, Mutability::View, Some(&params), &results, &variables)?;
            assert!(body.contains(&format!(
                "{}arg{number}{}",
                "v0[".repeat(keys),
                "]".repeat(keys)
            )));
            Some(body)
        };
        for (params, number, keys, results) in [
            // Returned at once: each value waits for the next ones.
            (9, 0, 3, 1),
            (10, 1, 3, 1),
            (7, 0, 0, 5),
            (3, 0, 2, 5),
            // Assigned one by one.
            (6, 0, 2, 6),
            (2, 0, 1, 12),
            (6, 2, 1, 10),
        ] {
            let spelled = |params, keys, results| spelled(params, number, keys, results, "");
            let row = (params, number, keys, results);
            assert!(spelled(params, keys, results).is_some(), "{row:?}");
            assert_eq!(spelled(params + 1, keys, results), None, "{row:?}");
            assert_eq!(spelled(params, keys + 1, results), None, "{row:?}");
            if results != 5 {
                assert_eq!(spelled(params, keys, results + 1), None, "{row:?}");
            }
        }
        // `require(arg0 < arg1)`: the right side waits for the left one. Without results in the way, that is
        // deeper than the values that are assigned.
        let check = "6024 35 6004 35 10 6012 57 5f 5f fd 5b";
        assert!(spelled(5, 4, 0, 10, check).is_some());
        assert!(spelled(6, 5, 0, 10, check).is_none() && spelled(6, 5, 0, 10, "").is_some());
        // `require(arg0 != 0)` has a zero there, and `require(arg0)` nothing.
        let check = "6004 35 600e 57 5f 5f fd 5b";
        assert!(spelled(6, 5, 0, 9, check).is_some() && spelled(6, 5, 0, 10, check).is_none());
        let flag = |results: usize| {
            let store: String = (0..results)
                .map(|i| format!("6001 61{:04x} 52 ", 0x80 + 32 * i))
                .collect();
            let code = format!(
                "6080 6040 52 {check} {store} 61{:04x} 6080 f3",
                32 * results
            );
            let results = vec!["uint256"; results];
            body(&code, Mutability::View, Some(&["bool"; 6]), &results)
        };
        assert!(flag(10).is_some_and(|body| body.starts_with("require(arg0); ")));
    }

    /// Asks the contract at address 1 with four times `1` and then `argument`, and returns the answer. A call that
    /// fails goes on with `failed`, and one that returns less than 32 bytes with `short`. This is no `ecrecover(..)`,
    /// so the contract is asked like any other.
    fn asking(argument: &str, failed: &str, short: &str) -> String {
        let mut code = "63 11223344 60e0 1b 5f 52 ".replace(' ', "");
        for at in [0x04, 0x24, 0x44, 0x64] {
            code += &format!("600160{at:02x}52");
        }
        code += &format!("{argument} 6084 52 6020 5f 60a4 5f 6001 5a fa").replace(' ', "");
        for (condition, other) in [("", failed), ("601f3d11", short)] {
            let other = other.replace(' ', "");
            let after = (code.len() + condition.len() + other.len()) / 2 + 3;
            code += &format!("{condition}60{after:02x}57{other}5b");
        }
        code + "60205ff3"
    }

    #[test]
    fn a_call_is_as_deep_in_the_stack_as_solc_makes_it() {
        let spelled = |params: usize, results: &[&str]| {
            let code = asking("6004 35", "3d 5f 5f 3e 3d 5f fd", "5f 5f fd");
            let params = vec!["uint256"; params];
            body(&code, Mutability::View, Some(&params), results)
        };
        let expected = "uint256 answer0 = _ask(address(1), \
            abi.encodeWithSelector(0x11223344, 1, 1, 1, 1, arg0)); return answer0;";
        // Eight words wait: the answer, the way back, the target, the selector, and four arguments.
        assert_eq!(
            spelled(7, &["uint256"]).map(
                |body| body.replace("0x0000000000000000000000000000000000000001", "address(1)")
            ),
            Some(expected.to_string())
        );
        assert_eq!(spelled(8, &["uint256"]), None);
    }

    /// Measured with solc 0.8.4 and 0.8.28.
    #[test]
    fn an_error_without_a_name_is_as_deep_in_the_stack_as_solc_makes_it() {
        let spelled = |others: usize, params: usize, results: usize| {
            // The first word has the selector, and the last argument is one of the function.
            let mut code = String::from("6311223344 60e0 1b 5f 52");
            for number in 0..others {
                code += &format!("6007 60{:02x} 52", 4 + 32 * number);
            }
            let last = 4 + 32 * others;
            code += &format!("6004 35 60{last:02x} 52 60{:02x} 5f fd", last + 32);
            let (params, results) = (vec!["uint256"; params], vec!["uint256"; results]);
            body(&code, Mutability::View, Some(&params), &results)
        };
        let expected = "bytes memory data = abi.encodeWithSelector(0x11223344, 7, arg0); \
            assembly { revert(add(data, 32), mload(data)) }";
        assert_eq!(spelled(1, 9, 4).as_deref(), Some(expected));
        assert_eq!(spelled(1, 9, 5), None);
        assert!(spelled(0, 10, 4).is_some());
        assert_eq!(spelled(0, 10, 5), None);
        assert!(spelled(4, 6, 4).is_some());
        assert_eq!(spelled(4, 6, 5), None);
    }

    /// Measured with solc 0.8.4 and 0.8.28: with one more parameter, both say "stack too deep".
    #[test]
    fn hashes_pieces_and_quotients_are_as_deep_in_the_stack_as_solc_makes_them() {
        // The hash of `count` words, of which only the last one is the argument.
        let hashed = |count: usize| {
            let ones = (0..count - 1).map(|word| format!("6001 61{:04x} 52", 0x200 + 32 * word));
            let last = 0x200 + 32 * (count - 1);
            let len = 32 * count;
            ones.collect::<String>() + &format!("6004 35 61{last:04x} 52 61{len:04x} 610200 20")
        };
        let rows = [
            (hashed(2), "abi.encode(1, arg0)", 1),
            (hashed(5), "abi.encode(1, 1, 1, 1, arg0)", 4),
            (hashed(6), "abi.encode(1, 1, 1, 1, 1), abi.encode(arg0)", 1),
            (hashed(8), "abi.encode(1, 1, arg0)", 3),
            (hashed(11), "1), abi.encode(arg0)", 2),
            (
                "611901 6101e0 52 43 610200 52 42 610220 52 6004 35 610240 52 6062 6101fe 20"
                    .to_string(),
                "abi.encodePacked(hex\"1901\", block.number, block.timestamp, arg0)",
                2,
            ),
            (
                "6004 35 6060 1b 611234 17".to_string(),
                "(uint256(uint160(arg0)) << 96) | 4660",
                2,
            ),
            (
                "6004 35 60c0 1b 43 61ffff 16 17 62120000 17".to_string(),
                "(uint256(uint64(arg0)) << 192) | uint256(uint16(block.number)) | 1179648",
                3,
            ),
            ("43 6004 35 04".to_string(), "(arg0, block.number)", 1),
            ("6004 35 43 04".to_string(), "(block.number, arg0)", 2),
        ];
        for (code, expected, waiting) in rows {
            // Four constants are returned behind it.
            let constants = (1..5).map(|word| format!("6007 60{:02x} 52", 32 * word));
            let code = format!("{code} 5f 52 {} 60a0 5f f3", constants.collect::<String>());
            let spelled = |params: usize| {
                let params = vec!["uint256"; params];
                body(&code, Mutability::View, Some(&params), &["uint256"; 5])
            };
            let found = spelled(11 - waiting).unwrap_or_default();
            assert!(found.contains(expected), "{expected}: {found}");
            assert_eq!(spelled(12 - waiting), None, "{expected}");
        }
    }

    /// Hostile code can put any number of pieces together. Nobody could read that, and solc has no room for it.
    #[test]
    fn a_word_of_many_pieces_is_not_written() {
        let pieces = |count: usize| {
            // Every second byte is the lowest one of the block's number.
            let each = (0..count).map(|piece| format!("43 60ff 16 60{:02x} 1b 17", 16 * piece));
            let code = format!("5f {} 5f 52 6020 5f f3", each.collect::<String>());
            body(&code, Mutability::View, Some(&[]), &["uint256"])
        };
        let written = pieces(MAX_PIECES).unwrap();
        assert_eq!(written.matches("block.number").count(), MAX_PIECES);
        assert_eq!(pieces(MAX_PIECES + 1), None);
    }

    #[test]
    fn a_failed_call_passes_all_its_data_on() {
        let spelled = |failed: &str, short: &str| {
            let code = asking("6001", failed, short);
            body(&code, Mutability::View, Some(&[]), &["uint256"])
        };
        let (bubble, empty) = ("3d 5f 5f 3e 3d 5f fd", "5f 5f fd");
        for passes_on in [bubble, "3d 5f 6080 3e 3d 6080 fd"] {
            assert!(spelled(passes_on, empty).unwrap().contains("= _ask("));
        }
        assert!(spelled(empty, empty).unwrap().contains("= _askSilently("));
        for failed in [
            "3d 5f 5f 3e 6004 5f fd",        // some of it
            "3d 5f 5f 3e 3d 6001 fd",        // from another place
            "3d 6001 5f 3e 3d 5f fd",        // without the first byte
            "3d 5f 5f 3e 5f 51 50 3d 5f fd", // reads what is there now
            "3d 5f fd",                      // what was in memory before
            "3d 5f 5f 3e 3d 5f f3",          // as a result
            "",                              // goes on
        ] {
            assert_eq!(spelled(failed, empty), None, "{failed}");
        }
        for short in ["6001 5f fd", "6020 5f f3", ""] {
            assert_eq!(spelled(bubble, short), None, "{short}");
        }
    }

    #[test]
    fn only_the_error_of_a_text_is_a_text() {
        // Copies the data behind the code to memory and reverts with it.
        let reverted = |selector: &str, len: u8, text: &str| {
            let word = |n: u8| format!("{n:064x}");
            let data = format!("{selector}{}{}{text:0<64}", word(0x20), word(len));
            let code = format!("6064 600b 5f 39 6064 5f fd 00 {data}");
            body(&code, Mutability::View, Some(&[]), &[])
        };
        let hello = "68656c6c6f";
        assert_eq!(
            reverted("08c379a0", 5, hello).as_deref(),
            Some("revert(\"hello\");")
        );
        // Another error with the same data is passed on as it is.
        let other = reverted("08c379a1", 5, hello).unwrap();
        assert!(other.contains("abi.encodeWithSelector(0x08c379a1, 32, 5, 0x68656c6c6f00"));
        assert_eq!(reverted("08c379a0", 33, hello), None);
        assert_eq!(reverted("08c379a0", 5, "68656c6c0a"), None);
        assert_eq!(
            body("60ff 5f 53 6001 5f fd", Mutability::View, Some(&[]), &[]),
            None
        );
    }
}
