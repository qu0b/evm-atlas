//! Parameter types: what a decoder shows must be reported, and what it does not show must not be guessed.
//!
//! The compiled programs cover both ABI coders of solc and the three ways in which Vyper has checked its
//! parameters. Hand-assembled programs isolate one rule each, next to a similar program where it does not
//! apply.

use evm_re::cfa::CfaResult;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::parameter_types;
use evm_re::selector::{FunctionEntry, Mutability};
use evm_re::{ContractAnalysis, analyze_bytecode, keccak256_hex};
use std::cell::Cell;
use std::time::{Duration, Instant};

const MATRIX: [&str; 2] = [
    include_str!("fixtures/parameters/matrix.txt"),
    include_str!("fixtures/parameters/matrix_checks.txt"),
];

/// Contract, compiler, mode, and runtime bytecode.
fn matrix() -> impl Iterator<Item = &'static str> {
    let lines = MATRIX.iter().flat_map(|rows| rows.lines());
    lines.filter(|line| !line.starts_with('#'))
}

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const MUL: u8 = 0x02;
const DIV: u8 = 0x04;
const MOD: u8 = 0x06;
const EXP: u8 = 0x0a;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const SLT: u8 = 0x12;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const XOR: u8 = 0x18;
const NOT: u8 = 0x19;
const BYTE: u8 = 0x1a;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const SHA3: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const RETURNDATACOPY: u8 = 0x3e;
const EXTCODESIZE: u8 = 0x3b;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const PC: u8 = 0x58;
const JUMPDEST: u8 = 0x5b;
const GAS: u8 = 0x5a;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH4: u8 = 0x63;
const PUSH8: u8 = 0x67;
const PUSH20: u8 = 0x73;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const LOG1: u8 = 0xa1;
const LOG4: u8 = 0xa4;
const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const RETURN: u8 = 0xf3;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;
const INVALID: u8 = 0xfe;

/// Lengths, limits, and members of an enum are all compared with small numbers, or with 2^64.
const SOLC_LIMITS: &[(&str, &str)] = &[
    ("filled(uint256)", "uint256"),
    ("atLeast(uint256)", "uint256"),
    ("above(uint256,address)", "uint256 address"),
    ("narrow(uint256)", "uint256"),
    ("choose(uint8)", "uint8"),
    ("chooseFor(uint8,address)", "uint8 address"),
];

/// The functions of the probes and what is known about them. `bytes32` cannot be told from `uint256`,
/// nor `string` from `bytes`, and a struct without offsets is a list of words.
const SOLC_VALUES: &[(&str, &str)] = &[
    ("nothing()", ""),
    ("numbers(uint8,uint64,uint256)", "uint8 uint64 uint256"),
    ("signed(int8,int24,int128)", "int8 int24 int128"),
    ("words(bytes4,bytes32)", "bytes4 uint256"),
    ("flags(address,bool)", "address bool"),
    ("texts(string,uint256,bytes)", "bytes uint256 bytes"),
    ("numberList(uint256[],address)", "uint256[] address"),
    ("index(uint256)", "uint256"),
];
const SOLC_STRUCTS: &[(&str, &str)] = &[
    ("inPlace((uint128,address),bool)", "uint128 address bool"),
    (
        "order((address,uint64,bytes),int24)",
        "(address,uint64,bytes) int24",
    ),
    ("pairs((uint128,address)[])", "(uint128,address)[]"),
    ("accounts(address[],bytes[])", "address[] bytes[]"),
    ("converted(uint256,uint256)", "uint256 uint256"),
    ("unread(uint256,address)", "uint256 address"),
];
const SOLC_ARRAYS: &[(&str, &str)] = &[
    ("pay(address[],uint256[])", "address[] uint256[]"),
    ("mixed(bytes,uint16[])", "bytes uint16[]"),
    ("flags(bool[],bytes4[])", "bool[] bytes4[]"),
    ("chosen(uint256,uint64[])", "uint256 uint64[]"),
    ("since(uint32[])", "uint32[]"),
    ("sizes(address[])", "address[]"),
    ("passedOn(address[])", "address[]"),
    ("counted(address[])", "address[]"),
];
const SOLC_MEMBERS: &[(&str, &str)] = &[
    ("choose(uint8,address)", "uint8 address"),
    ("chooseAll(uint8[])", "uint8[]"),
    ("convert(uint256,address)", "uint256 address"),
    ("below(uint256,address)", "uint256 address"),
    ("order((uint8,bytes))", "(uint8,bytes)"),
    ("limit((uint256,address[]))", "(uint256,address[])"),
    (
        "loops(uint256[],bytes16[2],bytes)",
        "uint256[] bytes16 bytes16 bytes",
    ),
    ("narrow(uint256,address)", "uint256 address"),
];
const SOLC_FIXED: &[(&str, &str)] = &[
    (
        "behind((bytes,uint256[2],address))",
        "(bytes,uint256,uint256,address)",
    ),
    (
        "inside(((bytes,uint256[4]),uint256))",
        "((bytes,uint256,uint256,uint256,uint256),uint256)",
    ),
    (
        "listed(((bytes,uint256[4]),uint256)[])",
        "((bytes,uint256,uint256,uint256,uint256),uint256)[]",
    ),
    (
        "named((string,uint256[4]))",
        "(bytes,uint256,uint256,uint256,uint256)",
    ),
    ("ends(string)", "bytes"),
];
const SOLC_EARLY: &[(&str, &str)] = &[
    ("declared(uint64,address)", "uint64 address"),
    ("converted(uint256,uint256)", "uint256 uint256"),
    ("tagged(bytes4,uint8)", "bytes4 uint8"),
    ("cut(bytes32,uint256)", "uint256 uint256"),
    ("twice(uint256)", "uint256"),
    ("flagged(uint256,bool)", "uint256 bool"),
    ("counted(uint256,uint256)", "uint256 uint256"),
    ("paid(address[],uint256)", "address[] uint256"),
];
const VYPER_INNER: &[(&str, &str)] = &[
    ("withdraw(uint256)", "uint256"),
    ("approve(address,uint256)", "address uint256"),
    ("split(uint256,address,uint256)", "uint256 address uint256"),
];
const SOLC_PASSED: &[(&str, &str)] = &[
    ("payAll(address[],uint256)", "address[] uint256"),
    ("markAll(uint256[],address)", "uint256[] address"),
    ("report(uint16[],bytes4[])", "uint16[] bytes4[]"),
    ("chooseAll(uint8[],address)", "uint8[] address"),
    ("readHere(address[],uint256)", "address[] uint256"),
    ("count(address[])", "?[]"),
];
const SOLC_STORED: &[(&str, &str)] = &[
    ("setRoute(address[],uint256)", "address[] uint256"),
    ("setWords(uint256[])", "uint256[]"),
    ("setAges(uint16[],bytes4[])", "uint16[] bytes4[]"),
    ("setChoices(uint8[])", "uint8[]"),
    ("setFlags(bool[])", "bool[]"),
    (
        "setTrio(address[3],uint256)",
        "address address address uint256",
    ),
    (
        "setHeads((address[2],uint256[]))",
        "(address,address,uint256[])",
    ),
    ("setPairs(address[2][])", "(address,address)[]"),
    ("convertAll(uint256[])", "uint256[]"),
    ("convertThree(uint256[3])", "uint256 uint256 uint256"),
];
const SOLC_UNREAD: &[(&str, &str)] = &[
    (
        "received(address,address,uint256,uint256,bytes)",
        "address address uint256 uint256 bytes",
    ),
    (
        "swap(address,(address,uint24,address),uint256,uint256)",
        "address address ? address uint256 uint256",
    ),
    (
        "mint(address,uint16[3],uint256,uint256,address)",
        "address uint16 ? uint16 uint256 uint256 address",
    ),
    ("lock((address,uint24,address))", "address ? address"),
    (
        "numbers(uint256,uint256,address)",
        "uint256 uint256 address",
    ),
];
const SOLC_NOTES: &[(&str, &str)] = &[
    ("rely(address)", "address"),
    ("hope(address,uint8)", "address uint8"),
    ("deny(address)", "address"),
    ("mask(uint256,uint256)", "uint256 uint256"),
    ("move(uint256,uint256)", "uint256 uint256"),
];
const SOLC_CASTS: &[(&str, &str)] = &[
    ("toUint160(uint256)", "uint256"),
    ("toUint128(uint256)", "uint256"),
    ("toInt128(int256)", "uint256"),
    ("setOwner(address)", "address"),
    ("setFee(uint24)", "uint24"),
];
const SOLC_ENUMS: &[(&str, &str)] = &[
    ("convert(uint256)", "uint256"),
    ("store(uint8)", "uint8"),
    ("compare(uint256)", "uint256"),
    ("same(uint8)", "uint8"),
    ("convertAt(uint256,uint256)", "uint256 uint256"),
    ("storeAt(uint256,uint8)", "uint256 uint8"),
    ("convertByte(uint8)", "uint8"),
    ("convertFirst(uint256[])", "uint256[]"),
    ("storeFirst(uint8[])", "uint8[]"),
];
/// The source compares the size of the calldata with a number of words that is not always that of the parameters.
const SOLC_SIZES: &[(&str, &str)] = &[
    ("moves(address,address,uint256)", "address address uint256"),
    ("pays(address,uint256)", "address uint256"),
    ("claims(address,uint256)", "address uint256"),
    ("plain(address,uint256)", "address uint256"),
    ("noted(bytes,uint256,address)", "bytes uint256 address"),
    ("pairs(uint256,uint256[2])", "uint256 uint256 uint256"),
    (
        "ignores(address,uint256,uint256)",
        "address uint256 uint256",
    ),
];
/// The first member of a struct, or the length of a list, is multiplied by 32 or more.
const SOLC_SCALED: &[(&str, &str)] = &[
    (
        "scaled((uint64,address,uint128,bytes))",
        "(uint64,address,uint128,bytes)",
    ),
    (
        "shifted((uint64,address,uint128,bytes))",
        "(uint64,address,uint128,bytes)",
    ),
    ("wide((uint256,address,bytes))", "(uint256,address,bytes)"),
    (
        "plain((uint64,address,uint128,bytes))",
        "(uint64,address,uint128,bytes)",
    ),
    ("rows((address,uint256)[])", "(address,uint256)[]"),
    ("words(uint256[],uint256)", "uint256[] uint256"),
    (
        "book((uint64,(address,uint256)[],bytes))",
        "(uint64,(address,uint256)[],bytes)",
    ),
];
/// A `fallback` finds the function and reads the arguments, each time with a load of its own.
const SOLC_MIXED: &[(&str, &str)] = &[
    ("plain(uint256,uint8)", "uint256 uint8"),
    ("owned(address)", "address"),
    ("masked(uint24)", "uint24"),
    ("rejects(address)", "address"),
    ("sized(uint256)", "?"),
    ("sizedWhole(uint256)", "uint256"),
    ("second(address,uint256)", "? uint256"),
    ("outer(uint256,address,uint256)", "uint256 ? uint256"),
];
/// The source uses a value together with a part of it, as the decoder does to reject what does not fit.
const SOLC_COMBINED: &[(&str, &str)] = &[
    ("unversioned(uint256)", "uint256"),
    ("versioned(uint256,uint32)", "uint256 uint32"),
    ("rounded(uint256)", "uint256"),
    ("above(uint256)", "uint256"),
    ("rest(bytes32)", "uint256"),
    ("fits(uint256)", "uint256"),
    ("fitsSigned(int256)", "uint256"),
    ("mark(uint32)", "uint32"),
    ("keep(address)", "address"),
    ("pair(uint64,uint32)", "uint64 uint32"),
    ("signed(int64)", "int64"),
    ("selector(bytes4)", "bytes4"),
];
/// An array that the source hashes as a whole, and of which it uses one element.
const SOLC_BLOCKS: &[(&str, &str)] = &[
    ("converted(bytes32[3],uint256)", "? uint256 ? uint256"),
    ("convertedLater(bytes32[3],uint256)", "? uint256 ? uint256"),
    (
        "convertedEncoded(uint256[3],uint256)",
        "? uint256 ? uint256",
    ),
    ("narrow(uint40[3],uint256)", "uint40 uint40 uint40 uint256"),
    (
        "narrowEncoded(uint40[3],uint256)",
        "uint40 uint40 uint40 uint256",
    ),
    ("kept(uint40[3],uint256)", "uint40 uint40 uint40 uint256"),
    ("moved(uint40[3],uint256)", "? uint40 ? uint256"),
    (
        "keptWide(uint256[3],uint256)",
        "uint256 uint256 uint256 uint256",
    ),
    ("movedWide(bytes32[3],uint256)", "? uint256 ? uint256"),
];
const SOLC_BY_HAND: &[(&str, &str)] = &[
    ("packed(uint256)", "uint256"),
    ("flagged(uint256)", "uint256"),
    ("leading(uint256)", "uint256"),
    ("negative(uint256)", "uint256"),
    ("fields(uint256)", "uint256"),
    ("whole(uint256)", "uint256"),
    ("masked(uint24)", "uint24"),
    ("owned(address)", "address"),
];
const SOLC_CALLS: &[(&str, &str)] = &[
    ("multicall((address,bytes)[])", "(address,bytes)[]"),
    (
        "steps((address,uint256,bytes)[],uint256)",
        "(address,uint256,bytes)[] uint256",
    ),
    (
        "batch((uint256,(address,bytes)[]))",
        "(uint256,(address,bytes)[])",
    ),
    ("texts(bytes[][])", "bytes[][]"),
];
const SOLC_OLD: &[(&str, &str)] = &[
    ("balanceOf(address)", "address"),
    ("count(uint64)", "uint64"),
    ("next(uint8)", "uint8"),
    ("isLast(bytes4)", "bytes4"),
    ("report(bytes15)", "bytes15"),
    ("step(uint8)", "uint8"),
    ("pay(address,uint256)", "address uint256"),
    ("add(uint256)", "uint256"),
    ("keep(uint256)", "uint256"),
];
const SOLC_SHARED: &[(&str, &str)] = &[
    ("setOwner(address)", "address"),
    (
        "setAll(address,bool,uint64,uint64,uint128)",
        "address bool uint64 uint64 uint128",
    ),
    ("setWords(bytes4,bytes20)", "bytes4 bytes20"),
    ("setBalance(int64)", "int64"),
    ("setKind(uint8)", "uint8"),
    ("reset(address)", "address"),
    ("restart(uint64)", "uint64"),
    ("convert(uint256)", "uint256"),
    ("convertAndKeep(uint256)", "uint256"),
    ("convertAndCount(uint256)", "uint256"),
    ("convertAndAdd(uint256)", "uint256"),
    ("keepAndCount(uint64)", "uint64"),
    ("add(uint256)", "uint256"),
    ("take(uint256)", "uint256"),
    ("scale(uint256,uint256)", "uint256 uint256"),
    ("limit(uint256,uint256)", "uint256 uint256"),
    ("next(uint256)", "uint256"),
    ("twice(uint256)", "uint256"),
    ("between(uint256,uint256)", "uint256 uint256"),
    ("price(uint256)", "uint256"),
    ("log(uint256)", "uint256"),
    ("sumOf(uint256[])", "uint256[]"),
    ("valueAt(uint256,uint256)", "uint256 uint256"),
    (
        "elementAt(uint256[],uint256,uint256)",
        "uint256[] uint256 uint256",
    ),
    (
        "copyOf(uint256[],uint256,uint256)",
        "uint256[] uint256 uint256",
    ),
    ("weigh(uint8)", "uint8"),
    ("addPart(uint64)", "uint64"),
    ("addParts(uint64,uint64)", "uint64 uint64"),
    ("addToPart(uint64)", "uint64"),
    ("limitPart(uint64)", "uint64"),
    ("twiceOfPart(uint64)", "uint64"),
    ("logPart(uint64)", "uint64"),
    ("sumOfParts(uint64[])", "uint64[]"),
    ("firstByte(int8[])", "int8[]"),
    ("partAt(uint64,uint64)", "uint64 uint64"),
    ("hashOfPart(uint64)", "uint64"),
];
const SOLC_PACKED: &[(&str, &str)] = &[
    ("setRest(uint96)", "uint96"),
    ("setHalves(uint128,uint128)", "uint128 uint128"),
    ("setOwnerAndRest(address,uint96)", "address uint96"),
    ("setRestAndOwner(address,uint96)", "address uint96"),
    ("setMiddle(uint64,address,bool)", "uint64 address bool"),
    ("restartWith(uint128,uint32)", "uint128 uint32"),
    ("clearAndSet(uint128)", "uint128"),
];
const SOLC_SUMS: &[(&str, &str)] = &[
    ("sum(uint256[])", "uint256[]"),
    ("sumOfParts(uint64[])", "uint64[]"),
    ("sumInPart(uint64[])", "uint64[]"),
    ("least(uint256[])", "uint256[]"),
    ("leastPart(uint64[])", "uint64[]"),
    ("twice(uint256[])", "uint256[]"),
    ("twiceOfPart(uint64[])", "uint64[]"),
    ("log(uint256[],uint256)", "uint256[] uint256"),
    ("count(uint256[],uint256)", "uint256[] uint256"),
    ("weigh(uint8[])", "uint8[]"),
];
const SOLAR_VALUES: &[(&str, &str)] = &[
    ("credit(address,uint64)", "address uint64"),
    ("mark(bytes32,bool)", "uint256 bool"),
    ("small(uint8,uint16,bytes4)", "uint8 uint16 bytes4"),
    ("signed(int8,bool)", "int8 bool"),
    ("act(uint8,uint256)", "uint8 uint256"),
    ("enter(uint8,address)", "uint8 address"),
    ("low(uint256)", "uint256"),
    ("either(uint256,uint256)", "uint256 uint256"),
];
/// Three of 26 functions. No jump leads to the first 256 bytes of this contract, so its labels do not tell who has built it.
const SOLAR_MANY: &[(&str, &str)] = &[
    (
        "f0(uint8,address,bool,uint256)",
        "uint8 address bool uint256",
    ),
    (
        "f12(uint8,address,bool,uint256)",
        "uint8 address bool uint256",
    ),
    (
        "f25(uint8,address,bool,uint256)",
        "uint8 address bool uint256",
    ),
];
/// A struct that assembly copies as it is. Solar and solc show the same about its members.
const COPIED_BLOCKS: &[(&str, &str)] = &[
    ("copied((address,address,uint256,uint32))", "? ? ? ?"),
    (
        "lookedAt((address,address,uint256,uint32))",
        "address ? ? uint32",
    ),
    ("counted((address,address,uint256,uint32))", "? ? uint256 ?"),
    (
        "decoded((address,address,uint256,uint32))",
        "address address uint256 uint32",
    ),
    (
        "values(address,address,uint256,uint32)",
        "address address uint256 uint32",
    ),
];
/// Solar asks how many elements fit into the calldata, and checks each on its own.
const SOLAR_ELEMENTS: &[(&str, &str)] = &[
    (
        "records((uint256,address,bool)[])",
        "(uint256,address,bool)[]",
    ),
    (
        "pairs((address,uint256)[],uint256)",
        "(address,uint256)[] uint256",
    ),
    ("owners(address[])", "address[]"),
    ("flags(bool[],uint256)", "bool[] uint256"),
    ("table(uint8[][],uint256)", "uint8[][] uint256"),
    ("below(uint256[],uint256)", "uint256[] uint256"),
    // A limit of 100 could be the number of members of an enum.
    ("small(uint256[],uint256)", "?[] uint256"),
];
/// The source compares a value with a part of it as the decoder does, but the decoder answers nothing.
const SOLC_REFUSED: &[(&str, &str)] = &[
    ("either(bytes32,bytes32)", "uint256 uint256"),
    ("both(uint256,uint256)", "uint256 uint256"),
    ("told(uint256)", "uint256"),
    ("asserted(uint256)", "uint256"),
    ("skipped(uint256)", "uint256"),
    ("answered(uint256)", "uint256"),
    ("silent(uint256)", "uint256"),
    ("decoded(uint32,bytes16,address)", "uint32 bytes16 address"),
    ("list(uint64[],address[])", "uint64[] address[]"),
];
const SOLC_EMPTY: &[(&str, &str)] = &[
    ("sumsOf(address[],uint256)", "address[] uint256"),
    ("sumsAt(uint256[],uint256)", "uint256[] uint256"),
    ("maybe(address[],uint256)", "address[] uint256"),
];
const VYPER_VALUES: &[(&str, &str)] = &[
    ("nothing()", ""),
    ("numbers(uint256,int128)", "uint256 int128"),
    ("flags(address,bool,bytes32)", "address bool uint256"),
    ("texts(string,bytes,uint256)", "bytes bytes uint256"),
    ("index(uint256)", "uint256"),
    ("converted(uint256)", "uint256"),
    ("unread(uint256,address)", "uint256 address"),
];

const VYPER_LISTS: &[(&str, &str)] = &[
    (
        "lists(address[],uint256[],bool)",
        "address[] uint256[] bool",
    ),
    ("pairs(bool[2][],uint256)", "(bool,bool)[] uint256"),
    (
        "item((uint256,address,bytes),uint256,address)",
        "(uint256,address,bytes) uint256 address",
    ),
    ("tagged((bytes16,address,bytes))", "(bytes16,address,bytes)"),
    ("texts(bytes,uint256)", "bytes uint256"),
    ("text(bytes)", "bytes"),
    ("limit(uint256,address)", "uint256 address"),
    (
        "narrow(uint8,bool,bytes4,uint96)",
        "uint8 bool bytes4 uint96",
    ),
    ("nested(address[][],bool)", "address[][] bool"),
];
/// Solidity has no `decimal`. A value of 168 bits with a sign is encoded like one.
const VYPER_DECIMALS: &[(&str, &str)] = &[
    (
        "ratio(fixed168x10,uint256,fixed168x10[2])",
        "int168 uint256 int168 int168",
    ),
    ("amount(uint256,int128)", "uint256 int128"),
];

/// The source converts a value of the full width to a narrower type, which Vyper checks like a parameter of that type.
const VYPER_CONVERTED: &[(&str, &str)] = &[
    ("behind(uint256,address)", "uint256 address"),
    ("stored(uint256,address)", "uint256 address"),
    ("twice(uint256)", "uint256"),
    ("passed(uint256)", "uint256"),
    ("marked(uint256)", "uint256"),
    ("sent(bytes32)", "uint256"),
    ("plain(uint256)", "uint256"),
    (
        "narrow(address,bool,int128,bytes32)",
        "address bool int128 uint256",
    ),
    ("filled(address)", "address"),
    ("filled(address,bool)", "address bool"),
    ("noted(address)", "address"),
    ("noted(address,bytes)", "address bytes"),
];
const VYPER_BEHIND: &[(&str, &str)] = &[
    ("one(uint256[],uint256)", "uint256[] uint256"),
    (
        "two(uint256[],address[],bytes)",
        "uint256[] address[] bytes",
    ),
    ("other(address)", "address"),
];
const VYPER_AGAIN: &[(&str, &str)] = &[
    (
        "again(address,bool,int128,uint256)",
        "address bool int128 uint256",
    ),
    ("locked(address,bool,int128)", "address bool int128"),
];
const VYPER_LATE: &[(&str, &str)] = &[
    ("last(uint256,address,uint256)", "uint256 address uint256"),
    (
        "middle(address,uint256,uint256,uint256)",
        "address uint256 uint256 uint256",
    ),
    ("preset(uint256,address,uint256)", "uint256 address uint256"),
    (
        "preset(uint256,address,uint256,uint256)",
        "uint256 address uint256 uint256",
    ),
    ("nothing()", ""),
    ("plain(address,uint256)", "address uint256"),
];
/// The source loads each element of an array of constant size where it uses it.
const SOLC_ACCESS: &[(&str, &str)] = &[
    ("converted(uint256[3])", "? ? uint256"),
    ("convertedInLoop(uint256[2])", "uint256 uint256"),
    ("convertedLast(uint256[3])", "? ? uint256"),
    ("stored(uint256[3])", "? ? uint256"),
    ("taken(uint256[3])", "? ? uint256"),
    ("numbers(uint8[3])", "? ? uint8"),
    ("addresses(address[3])", "? ? address"),
    ("numbersInLoop(uint8[2])", "uint8 uint8"),
    ("readAgain(address,uint8)", "address uint8"),
    ("noted(address,uint256)", "address uint256"),
];
const VYPER_EXACT: &[(&str, &str)] = &[
    ("unread(address,uint256,uint256)", "address uint256 uint256"),
    ("ignored(uint256)", "uint256"),
    ("text(uint256,bytes,uint256)", "uint256 bytes uint256"),
    ("sized()", ""),
    ("plain(address)", "address"),
];

/// The types of one function each. The selectors are given, because not every dispatcher is recognized.
fn types_of(code: &[u8], selectors: &[String]) -> Vec<String> {
    types_with(analyze_bytecode(code).0, code, selectors)
}

fn types_with(mut analysis: ContractAnalysis, code: &[u8], selectors: &[String]) -> Vec<String> {
    let found = std::mem::take(&mut analysis.dispatch.functions);
    let entry_of = |name: &String| found.iter().find(|f| f.selector == *name);
    analysis.dispatch.functions = (selectors.iter())
        .map(|selector| FunctionEntry {
            selector: selector.clone(),
            entry_pc: entry_of(selector).map_or(0, |function| function.entry_pc),
            mutability: Mutability::Nonpayable,
            has_nonpayable_guard: false,
            reachable_blocks: 1,
            has_dynamic_jumps: false,
        })
        .collect();
    let types = parameter_types(code, &analysis);
    selectors.iter().map(|s| types[s].join(" ")).collect()
}

/// What the code does not show in some builds, where the test expects `?` and not another type.
fn known_gap(signature: &str, contract: &str, compiler: &str, mode: &str) -> Option<&'static str> {
    let minor: u32 = compiler.split('.').nth(1)?.parse().ok()?;
    let patch: u32 = compiler.split('.').nth(2)?.parse().unwrap_or(0);
    let is_uncleaned = (minor, patch) < (4, 7);
    match (signature, contract) {
        // ABI coder v1 copies the elements to memory without a look at them, and so does the function.
        ("passedOn(address[])" | "counted(address[])", _) if minor < 8 => Some("?[]"),
        // `require` without a text: once it is optimized, the decoder's check of a `uint32` has the same code.
        ("silent(uint256)", _) if mode.ends_with("optimized") => Some("uint32"),
        // Only the difference is cleaned, which can also be a conversion.
        ("since(uint32[])", _) if minor < 8 => Some("?[]"),
        // The optimizer drops the load of a value that nobody uses, so all of them can be the members of one struct.
        ("numbers(uint256,uint256,address)", "UnreadProbe") if mode == "via-ir-optimized" => {
            Some("? ? address")
        }
        ("unread(uint256,address)", _) if mode == "via-ir-optimized" => Some("? address"),
        ("plain(uint256,uint8)", "MixedProbe") if mode == "via-ir-optimized" => Some("? uint8"),
        // The decoder has rejected other numbers, so the optimizer removes the check that only an enum has.
        ("choose(uint8,address)", _) if mode == "via-ir-optimized" => Some("? address"),
        // The decoder rejects them while it copies the list, and the run does not see what is loaded from it.
        ("chooseAll(uint8[],address)", _) if mode.starts_with("via-ir") => Some("?[] address"),
        // The inner lists are read through a different offset each, and none is read far enough.
        ("nested(address[][],bool)", _) if mode != "venom" => Some("?[] bool"),
        // The source asks for a third word before solc 0.5, whose decoder asks for none, and nothing uses it.
        ("claims(address,uint256)", "SizeProbe") if minor < 5 => Some("address uint256 ?"),
        // ABI coder v1 cleans no element of an array in memory, and the source only calculates with them.
        ("pairs(uint256,uint256[2])", "SizeProbe") if minor < 8 => Some("uint256 ? ?"),
        ("ignores(address,uint256,uint256)", _) if mode == "via-ir-optimized" => {
            Some("address uint256 ?")
        }
        // A shift to the right can also look at the first bytes of a `bytes4`, so it does not show that all bits are used.
        ("packed(uint256)" | "flagged(uint256)" | "fields(uint256)", "HandProbe") => Some("?"),
        // Only the length of the data is read.
        ("steps((address,uint256,bytes)[],uint256)", _) => Some("(address,uint256,?)[] uint256"),
        // WRONG: with an `address`, the code would be the same. The experimental pipeline of 0.5 writes a comparison.
        ("plain(uint256)", "ConvertProbe") if mode != "venom" || minor == 4 => Some("address"),
        // WRONG: the experimental pipeline of 0.4 moves checks, and can load a value once for all of its uses.
        ("behind(uint256,address)" | "stored(uint256,address)", "ConvertProbe")
            if mode.starts_with("venom") && minor == 4 =>
        {
            Some("address address")
        }
        ("passed(uint256)" | "marked(uint256)" | "sent(bytes32)", "ConvertProbe")
            if mode.starts_with("venom") && minor == 4 =>
        {
            Some("address")
        }
        ("twice(uint256)", "ConvertProbe") if mode == "venom" && (minor, patch) == (4, 3) => {
            Some("address")
        }
        // The code leaves the unused bits in the argument, and only the result is cleaned, or nothing.
        ("balanceOf(address)" | "count(uint64)" | "next(uint8)", "OldProbe") if is_uncleaned => {
            Some("?")
        }
        // WRONG: neither conversion leaves a trace, from a number to an address and from an enum to a number.
        ("convert(uint256)", "SharedProbe") if is_uncleaned => Some("address"),
        ("weigh(uint8)", "SharedProbe") if is_uncleaned => Some("uint256"),
        // The bits that the code clears can be those of several variables, and a number can have a sign.
        ("setAll(address,bool,uint64,uint64,uint128)", _) if is_uncleaned => {
            Some("address ? ? ? ?")
        }
        ("reset(address)", _) if (minor, patch) < (4, 4) && mode == "optimized" => Some("?"),
        (
            "restart(uint64)" | "setBalance(int64)" | "setKind(uint8)" | "convertAndCount(uint256)",
            "SharedProbe",
        ) if is_uncleaned => Some("?"),
        ("setWords(bytes4,bytes20)", "SharedProbe") if is_uncleaned => Some("? ?"),
        ("setRest(uint96)", _) if is_uncleaned => Some("?"),
        ("setHalves(uint128,uint128)" | "restartWith(uint128,uint32)", _) if is_uncleaned => {
            Some("? ?")
        }
        ("setOwnerAndRest(address,uint96)" | "setRestAndOwner(address,uint96)", _)
            if is_uncleaned =>
        {
            Some("address ?")
        }
        ("setMiddle(uint64,address,bool)", _) if is_uncleaned => Some("? address ?"),
        // WRONG: if two variables with 160 bits are cleared at once and only one is set, an address has the same code.
        ("clearAndSet(uint128)", _) if (minor, patch) < (4, 4) && mode == "optimized" => {
            Some("address")
        }
        ("clearAndSet(uint128)", _) if is_uncleaned => Some("?"),
        // Only the sum is cleaned, which can also be a conversion, or its upper bits are shifted out.
        (
            "addToPart(uint64)"
            | "limitPart(uint64)"
            | "twiceOfPart(uint64)"
            | "logPart(uint64)"
            | "hashOfPart(uint64)",
            "SharedProbe",
        ) if is_uncleaned => Some("?"),
        ("addParts(uint64,uint64)" | "partAt(uint64,uint64)", "SharedProbe") if is_uncleaned => {
            Some("? ?")
        }
        ("firstByte(int8[])", _) => Some("?[]"),
        ("sumInPart(uint64[])" | "leastPart(uint64[])" | "twiceOfPart(uint64[])", _)
            if minor < 8 =>
        {
            Some("?[]")
        }
        // Behind a list of unknown size, the walk does not know where in memory the result is encoded.
        ("twice(uint256[])", _) if minor < 8 => Some("?[]"),
        ("log(uint256[],uint256)", _) if minor < 8 => Some("?[] uint256"),
        ("isLast(bytes4)" | "report(bytes15)", "OldProbe") if minor < 3 => Some("?"),
        // WRONG: without a check of the size, a word that only assembly reads looks like a parameter.
        ("rely(address)", "NoteProbe") if minor < 5 => Some("address uint256"),
        // The decoder checks neither the offset nor the length, and the source reads a single element.
        ("elementAt(uint256[],uint256,uint256)", _) => Some("? uint256 uint256"),
        ("convertFirst(uint256[])" | "storeFirst(uint8[])", "EnumProbe") if minor < 5 => Some("?"),
        // The loop rejects other numbers as a decoder does, and nothing else shows that it is an enum.
        ("setChoices(uint8[])", _) if mode.starts_with("via-ir") || (minor, patch) >= (8, 32) => {
            Some("?[]")
        }
        // Via-IR code checks each element while it copies the list to memory.
        ("count(address[])", "PassedProbe") if mode.starts_with("via-ir") => Some("address[]"),
        // Without the optimizer, the check of an enum looks like this too.
        ("low(uint256)", "SolarProbe") if mode == "default" => Some("?"),
        ("either(uint256,uint256)", "SolarProbe") if mode == "default" => Some("uint256 ?"),
        // Via-IR code checks each element while it copies the array to memory.
        ("moved(uint40[3],uint256)", _) if mode.starts_with("via-ir") => {
            Some("uint40 uint40 uint40 uint256")
        }
        ("movedWide(bytes32[3],uint256)", _) if mode.starts_with("via-ir") => {
            Some("uint256 uint256 uint256 uint256")
        }
        // WRONG: the source converts what it has copied to memory, where the code for a `uint40[3]` is the same.
        ("movedWide(bytes32[3],uint256)", _) if mode == "optimized" => Some("? uint40 ? uint256"),
        // WRONG: Solar joins its checks before it jumps, and what the source compares looks the same.
        ("unversioned(uint256)" | "rounded(uint256)" | "fits(uint256)", "CombinedProbe")
            if compiler.starts_with("solar") =>
        {
            Some("uint32")
        }
        ("versioned(uint256,uint32)", _) if compiler.starts_with("solar") => Some("uint32 uint32"),
        ("above(uint256)", _) if compiler.starts_with("solar") => Some("address"),
        ("rest(bytes32)", _) if compiler.starts_with("solar") => Some("bytes4"),
        ("fitsSigned(int256)", _) if compiler.starts_with("solar") => Some("int64"),
        // Nothing asks for the size of the calldata, and nothing reads the last ones.
        ("unread(address,uint256,uint256)", "ExactProbe") if (minor, patch) < (3, 4) => {
            Some("address")
        }
        ("ignored(uint256)", "ExactProbe") if (minor, patch) < (3, 4) => Some(""),
        // WRONG: since 0.4.0 the code asks for the three words of the parameters. Before, the same size stood for two and the
        // length of the bytes, and only a function that reads all of its parameters shows which one it is.
        ("text(uint256,bytes,uint256)", _) if (minor, patch) < (3, 4) || minor == 4 => {
            Some("uint256 bytes")
        }
        // No type fits both conversions, and only a decoder that checks would have shown that it is narrow.
        ("taken(uint256[3])", _) if minor < 8 || !mode.ends_with("-v2") => Some("? ? ?"),
        // WRONG: a limit of 255 at the start of a function is joined with the check of the size.
        ("low(uint256)", "SolarProbe") => Some("uint8"),
        _ => None,
    }
}

#[test]
fn compiled_functions_have_the_types_of_their_source() {
    let mut wrong = Vec::new();
    let mut rows = 0;
    for row in matrix() {
        let [contract, compiler, mode, runtime] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("four columns");
        };
        rows += 1;
        let functions = match contract {
            "ValueProbe" => SOLC_VALUES,
            "StructProbe" => SOLC_STRUCTS,
            "ArrayProbe" => SOLC_ARRAYS,
            "MemberProbe" => SOLC_MEMBERS,
            "NoteProbe" => SOLC_NOTES,
            "CastProbe" => SOLC_CASTS,
            "EnumProbe" => SOLC_ENUMS,
            "FixedProbe" => SOLC_FIXED,
            "InnerProbe" => VYPER_INNER,
            "EarlyProbe" => SOLC_EARLY,
            "PassedProbe" => SOLC_PASSED,
            "StoredProbe" => SOLC_STORED,
            "UnreadProbe" => SOLC_UNREAD,
            "OldProbe" => SOLC_OLD,
            "SharedProbe" => SOLC_SHARED,
            "PackedProbe" => SOLC_PACKED,
            "SumProbe" => SOLC_SUMS,
            "LimitProbe" => SOLC_LIMITS,
            "SolarProbe" => SOLAR_VALUES,
            "ManyProbe" => SOLAR_MANY,
            "VyperListProbe" => VYPER_LISTS,
            "DecimalProbe" => VYPER_DECIMALS,
            "ConvertProbe" => VYPER_CONVERTED,
            "AgainProbe" => VYPER_AGAIN,
            "BehindProbe" => VYPER_BEHIND,
            "CallProbe" => SOLC_CALLS,
            "SizeProbe" => SOLC_SIZES,
            "ScaledProbe" => SOLC_SCALED,
            "HandProbe" => SOLC_BY_HAND,
            "MixedProbe" => SOLC_MIXED,
            "CombinedProbe" => SOLC_COMBINED,
            "BlockProbe" => SOLC_BLOCKS,
            "CopiedProbe" => COPIED_BLOCKS,
            "ElementProbe" => SOLAR_ELEMENTS,
            "RefusedProbe" => SOLC_REFUSED,
            "EmptyProbe" => SOLC_EMPTY,
            "LateProbe" => VYPER_LATE,
            "ExactProbe" => VYPER_EXACT,
            "AccessProbe" => SOLC_ACCESS,
            _ => VYPER_VALUES,
        };
        let selectors: Vec<_> = (functions.iter())
            .map(|(signature, _)| keccak256_hex(signature.as_bytes())[..10].to_string())
            .collect();
        let found = types_of(&hex::decode(runtime).expect("hex"), &selectors);
        for ((signature, expected), found) in functions.iter().zip(found) {
            let expected = known_gap(signature, contract, compiler, mode).unwrap_or(expected);
            if found != expected {
                wrong.push(format!(
                    "{contract} {compiler} {mode} {signature}: {found}, not {expected}"
                ));
            }
        }
    }
    assert_eq!(rows, 326);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const SELECTOR: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

/// A contract with one function. As solc does, it stores the free memory pointer first.
fn solc(body: &[u8]) -> Vec<u8> {
    [&[PUSH1, 0x80, PUSH1, 0x40, MSTORE][..], &dispatch(5, body)].concat()
}

/// `if (calldata[0] >> 224 == SELECTOR) body`, at `start`.
fn dispatch(start: u8, body: &[u8]) -> Vec<u8> {
    let [a, b, c, d] = SELECTOR;
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d, EQ];
    code.extend([PUSH1, start + 15, JUMPI, STOP, JUMPDEST]);
    code.extend(body);
    code.push(STOP);
    code
}

fn types(code: &[u8]) -> String {
    types_of(code, &["0xaabbccdd".to_string()]).remove(0)
}

fn first_parameter() -> Vec<u8> {
    vec![PUSH1, 4, CALLDATALOAD]
}

/// `storage[0] = top of the stack`
const KEEP: [u8; 2] = [PUSH0, SSTORE];

fn address_mask() -> Vec<u8> {
    [vec![PUSH20], vec![0xff; 20]].concat()
}

#[test]
fn a_value_that_is_cleaned_has_the_type_of_the_mask() {
    let cleaned = [&first_parameter()[..], &address_mask(), &[AND], &KEEP].concat();
    assert_eq!(types(&solc(&cleaned)), "address");
    // No compiler cleans a value with a mask that has a gap.
    let mut mask = address_mask();
    mask[10] = 0;
    let masked = [&first_parameter()[..], &mask, &[AND], &KEEP].concat();
    assert_eq!(types(&solc(&masked)), "uint256");
}

#[test]
fn dropping_a_value_does_not_use_it() {
    let load = first_parameter();
    let mask = address_mask();
    // The first versions of ABI coder v2 clean a copy, and drop the original.
    let dropped = [&load[..], &[DUP1], &mask, &[AND], &KEEP, &[POP]].concat();
    assert_eq!(types(&solc(&dropped)), "address");
    let kept = [&load[..], &[DUP1], &mask, &[AND], &KEEP, &KEEP].concat();
    assert_eq!(types(&solc(&kept)), "uint256");
    // ABI coder v1 without the cleanup, which the optimizer removes if nothing needs the value.
    assert_eq!(types(&solc(&[&load[..], &[POP]].concat())), "?");
}

#[test]
fn the_size_of_the_calldata_counts_parameters_that_are_not_read() {
    // if (calldatasize < 0x44) revert
    let check = |start: u8, size: u8| {
        let end = start + 9;
        vec![
            PUSH1,
            size,
            CALLDATASIZE,
            LT,
            ISZERO,
            PUSH1,
            end,
            JUMPI,
            STOP,
            JUMPDEST,
        ]
    };
    let read = [&first_parameter()[..], &KEEP].concat();
    let start = 21;
    assert_eq!(
        types(&solc(&[check(start, 0x44), read.clone()].concat())),
        "uint256 ?"
    );
    assert_eq!(
        types(&solc(&[check(start, 0x24), read.clone()].concat())),
        "uint256"
    );
    // This size leaves half a word.
    assert_eq!(
        types(&solc(&[check(start, 0x34), read].concat())),
        "uint256"
    );
}

/// `if (calldatasize < size) stop`, as the source writes it, compared by `op`: `LT` or `SLT`.
fn least_size(start: u8, op: u8, size: u8) -> Vec<u8> {
    let check = [PUSH1, size, CALLDATASIZE, op, ISZERO, PUSH1, start + 9];
    [&check[..], &[JUMPI, STOP, JUMPDEST]].concat()
}

/// `if (calldatasize - 4 < size) stop`, as all decoders of solc write it: with `LT`, or `SLT` in ABI coder v2.
fn decoded_size(start: u8, op: u8, size: u8) -> Vec<u8> {
    let check = [PUSH1, size, PUSH1, 4, CALLDATASIZE, SUB, op, ISZERO];
    [&check[..], &[PUSH1, start + 12, JUMPI, STOP, JUMPDEST]].concat()
}

/// Two parameters are loaded, and then the size is compared with each of these.
fn sized_after_loading(sizes: &[u8]) -> String {
    let mut body = vec![PUSH1, 4, CALLDATALOAD, PUSH1, 0x24, CALLDATALOAD];
    for &size in sizes {
        body.extend(least_size(21 + body.len() as u8, LT, size));
    }
    body.extend([PUSH0, SSTORE, PUSH1, 1, SSTORE]);
    types(&solc(&body))
}

#[test]
fn a_size_that_is_compared_behind_a_parameter_is_a_least_one() {
    // A decoder compares it first. That of solc before 0.5 never does, so this is a check in the source.
    assert_eq!(sized_after_loading(&[0x24]), "uint256 uint256");
    assert_eq!(sized_after_loading(&[0x44]), "uint256 uint256");
    // It also shows words that the code does not load, and the largest size counts.
    assert_eq!(sized_after_loading(&[0x64]), "uint256 uint256 ?");
    assert_eq!(sized_after_loading(&[0x24, 0x64]), "uint256 uint256 ?");
    assert_eq!(sized_after_loading(&[0x64, 0x24]), "uint256 uint256 ?");
    // What lies behind the size that a decoder asks for is no parameter, whatever the source does with it.
    let load_two = [
        [PUSH1, 4, CALLDATALOAD, PUSH0, SSTORE, STOP],
        [PUSH1, 0x24, CALLDATALOAD, PUSH1, 1, SSTORE],
    ];
    let decoder = [&decoded_size(21, LT, 32)[..], &load_two[1], &load_two[0]].concat();
    assert_eq!(types(&solc(&decoder)), "uint256");
    // Behind them, the source can leave out the selector as well.
    let load_first = [PUSH1, 4, CALLDATALOAD, PUSH1, 0x24, CALLDATALOAD];
    let keep_both = [PUSH0, SSTORE, PUSH1, 1, SSTORE];
    let source = [&load_first[..], &decoded_size(27, LT, 32), &keep_both].concat();
    assert_eq!(types(&solc(&source)), "uint256 uint256");
    // It can also compare the size in front of all parameters.
    let source = [&least_size(21, LT, 0x24)[..], &load_two[1], &load_two[0]].concat();
    assert_eq!(types(&solc(&source)), "uint256 uint256");
    // The decoder of Solar loads a parameter first, and compares the size in one condition with it.
    let load_second = |start: &[u8]| {
        let mut code = limited(start, false, &[PUSH1, 0x24, CALLDATASIZE, LT, OR]);
        assert_eq!(code.pop(), Some(STOP));
        types(&[&code[..], &load_two[1], &[STOP]].concat())
    };
    assert_eq!(load_second(&[]), "uint8");
    let pointer = [PUSH1, 0x80, PUSH1, 0x40, MSTORE];
    assert_eq!(load_second(&pointer), "uint256 uint256");
}

#[test]
fn a_parameter_that_another_path_loads_does_not_make_a_size_the_sources() {
    // if (caller) { storage[1] = calldata[36]; stop } and then a decoder that asks for one word.
    let other = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 1, SSTORE, STOP];
    let front = [&[CALLER, PUSH1, 32, JUMPI][..], &other, &[JUMPDEST]].concat();
    let decoder = decoded_size(21 + front.len() as u8, LT, 32);
    let body = [front, decoder, first_parameter(), KEEP.to_vec()].concat();
    assert_eq!(types(&solc(&body)), "uint256");
}

#[test]
fn only_the_decoder_shows_abi_coder_v2_by_a_signed_size() {
    // Coder v2 rejects an address with more bits, so one that is only cleaned is converted in the source.
    let clean = [&address_mask()[..], &[AND], &KEEP].concat();
    let decoder = [&decoded_size(21, SLT, 32)[..], &first_parameter(), &clean].concat();
    assert_eq!(types(&solc(&decoder)), "uint256");
    let source = [&first_parameter()[..], &least_size(24, SLT, 0x24), &clean].concat();
    assert_eq!(types(&solc(&source)), "address");
    let source = [&least_size(21, SLT, 0x24)[..], &first_parameter(), &clean].concat();
    assert_eq!(types(&solc(&source)), "address");
}

/// `if (value >> 127 != 0) revert`, with or without `if (value < 0) value = ~value` in front.
fn high_bit_check(inverts: bool) -> Vec<u8> {
    let mut body = first_parameter();
    body.push(DUP1);
    let at = |body: &[u8]| 16 + body.len() as u8;
    if inverts {
        // The jump lands behind the `NOT`.
        let end = at(&body) + 8;
        body.extend([PUSH0, 0x81, SLT, ISZERO, PUSH1, end, JUMPI, NOT, JUMPDEST]);
    }
    let end = at(&body) + 9;
    body.extend([
        PUSH1, 0x7f, SHR, ISZERO, PUSH1, end, JUMPI, PUSH0, REVERT, JUMPDEST,
    ]);
    body.extend(KEEP);
    dispatch(0, &body)
}

#[test]
fn a_signed_check_looks_at_negative_values_too() {
    assert_eq!(types(&high_bit_check(true)), "int128");
    // From a conversion of a `uint256` to an `int128`, or from `require(value < 2**127)`.
    assert_eq!(types(&high_bit_check(false)), "uint256");
}

/// `if (value >> bits != 0) revert; storage[0] = value`, from byte `start` of the program.
fn shift_check(start: u8, bits: u8) -> Vec<u8> {
    let mut body = first_parameter();
    let end = start + 16 + body.len() as u8 + 10;
    body.extend([DUP1, PUSH1, bits, SHR, ISZERO, PUSH1, end, JUMPI]);
    body.extend([PUSH0, REVERT, JUMPDEST]);
    body.extend(KEEP);
    body
}

#[test]
fn a_part_of_a_packed_word_is_not_its_type() {
    // Vyper checks an `address` this way. solc compares it with its masked self, so there this is
    // `require(value >> 160 == 0)` about a `uint256` or `bytes32`.
    assert_eq!(types(&dispatch(0, &shift_check(0, 160))), "address");
    assert_eq!(types(&solc(&shift_check(5, 160))), "uint256");
}

/// Pushes the address `to`, in one byte or in two as solc and Vyper do in all but small contracts.
fn label(to: usize, is_wide: bool) -> Vec<u8> {
    match is_wide {
        true => vec![PUSH2, (to >> 8) as u8, to as u8],
        false => vec![PUSH1, to as u8],
    }
}

/// `if (x > 255) revert; storage[0] = x`, where `joined` is added to the condition.
fn limited(start: &[u8], is_wide: bool, joined: &[u8]) -> Vec<u8> {
    let [a, b, c, d] = SELECTOR;
    let mut code = start.to_vec();
    code.extend([PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d, EQ]);
    let label_len = label(0, is_wide).len();
    let body = code.len() + label_len + 2;
    code.extend(label(body, is_wide));
    code.extend([
        JUMPI,
        STOP,
        JUMPDEST,
        PUSH1,
        255,
        PUSH1,
        4,
        CALLDATALOAD,
        GT,
    ]);
    code.extend(joined);
    code.push(ISZERO);
    let end = code.len() + label_len + 4;
    code.extend(label(end, is_wide));
    code.extend([JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
    code.extend([&first_parameter()[..], &KEEP, &[STOP]].concat());
    code
}

#[test]
fn a_limit_is_a_check_only_where_solar_puts_it() {
    let is_short = [PUSH1, 0x24, CALLDATASIZE, LT, OR];
    assert_eq!(types(&limited(&[], false, &is_short)), "uint8");
    // Together with a check that no ether was sent, before or after that of the size.
    let is_paid = [PUSH1, 0x24, CALLDATASIZE, LT, CALLVALUE, OR, OR];
    assert_eq!(types(&limited(&[], false, &is_paid)), "uint8");
    let is_paid = [CALLVALUE, OR, PUSH1, 0x24, CALLDATASIZE, LT, OR];
    assert_eq!(types(&limited(&[], false, &is_paid)), "uint8");
    // `require(x <= 255)` in the source.
    assert_eq!(types(&limited(&[], false, &[])), "uint256");
    // `y >> 112 > 0` is another way to write a limit.
    let shifted = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 112, SHR, PUSH0, LT, OR];
    let both = [&shifted[..], &[PUSH1, 0x44, CALLDATASIZE, LT, OR]].concat();
    assert_eq!(types(&limited(&[], false, &both)), "uint8 uint112");
    assert_eq!(types(&limited(&[], false, &shifted)), "uint256 ?");
    // `require(msg.value == 0 && x <= 255)`: the decoder always looks at the size as well.
    let is_paid = [CALLVALUE, OR];
    assert_eq!(types(&limited(&[], false, &is_paid)), "uint256");
    // `require(x <= 255 && y <= 1)`: two limits do not make each other a check.
    let other = [PUSH1, 1, PUSH1, 0x24, CALLDATALOAD, GT, OR];
    assert_eq!(types(&limited(&[], false, &other)), "uint256 uint256");
    // `require(y > 1)`, joined with the check of the size: the call fails for the first numbers, and any other is fine.
    let least = |compare: &[u8]| {
        let least = [&[PUSH1, 1, PUSH1, 0x24, CALLDATALOAD][..], compare, &[OR]].concat();
        let joined = [&least[..], &[PUSH1, 0x44, CALLDATASIZE, LT, OR]].concat();
        types(&limited(&[], false, &joined))
    };
    assert_eq!(least(&[GT, ISZERO]), "uint8 uint256");
    assert_eq!(least(&[GT]), "uint8 bool");
    // Vyper joins assertions of the source with its own checks. It has a shift for the small types.
    assert_eq!(types(&limited(&[], true, &is_short)), "uint256");
    let pointer = [PUSH1, 0x80, PUSH1, 0x40, MSTORE];
    assert_eq!(types(&limited(&pointer, false, &is_short)), "uint256");
}

/// Contracts of Solar with one function, so that no other one shows what the compiler does. The rows are of
/// `solar_alone.txt`: the source, the build, the selector, the types, and the code.
#[test]
fn one_function_of_solar_shows_its_types_alone() {
    let rows = include_str!("fixtures/parameters/solar_alone.txt").lines();
    let rows: Vec<Vec<&str>> = (rows.filter(|row| !row.starts_with('#')))
        .map(|row| row.split(' ').collect())
        .collect();
    assert_eq!(rows.len(), 45);
    let wrong = rows.iter().filter_map(|row| {
        let code = hex::decode(row[4]).unwrap();
        let types = types_of(&code, &[row[2].to_string()]);
        (types != [row[3].replace(',', " ")]).then(|| format!("{} {} {types:?}", row[0], row[1]))
    });
    assert_eq!(wrong.collect::<Vec<_>>(), [] as [String; 0]);
}

#[test]
fn solar_finds_a_function_in_a_table_of_bytes() {
    // jump(byte(selector & 1 | index, table)), with the code of the function at 48.
    let at = |entry: u8, index: u8| {
        let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH1, 1, AND];
        code.extend([PUSH1, index, OR, PUSH4, entry, entry, entry, entry]);
        code.extend([SWAP1, BYTE, JUMP]);
        code.resize(48, INVALID);
        code.push(JUMPDEST);
        code.extend(first_parameter());
        code.extend(address_mask());
        code.push(AND);
        code.extend(KEEP);
        code.push(STOP);
        code
    };
    assert_eq!(types(&at(48, 28)), "address");
    // Another byte of the word leads nowhere, and so does one behind its end: the call fails before it reads anything.
    assert_eq!(types(&at(48, 24)), "");
    assert_eq!(types(&at(48, 32)), "");
    assert_eq!(types(&at(49, 28)), "");
}

#[test]
fn a_dispatcher_that_jumps_to_an_unknown_place_hides_the_function() {
    let jump = [PUSH0, SLOAD, JUMP];
    let hidden = [&jump[..], &dispatch(0, &KEEP)].concat();
    assert_eq!(types(&hidden), "?");
    // The same jump in the function itself, behind the place where its parameters are read.
    assert_eq!(types(&dispatch(0, &jump)), "");
}

#[test]
fn an_unread_word_in_code_of_solar_can_be_in_a_struct() {
    // The code asks for three words. It checks the second one, `y >> 160`, and does not read the last.
    let check = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 160, SHR, OR];
    let is_short = [PUSH1, 0x64, CALLDATASIZE, LT, OR];
    let joined = [&check[..], &is_short].concat();
    assert_eq!(types(&limited(&[], false, &joined)), "uint8 address ?");
    // Vyper would have checked the last one as well.
    assert_eq!(
        types(&limited(&[], true, &joined)),
        "uint256 address uint256"
    );
}

#[test]
fn the_first_load_of_a_parameter_is_the_decoders() {
    let cleaned = [&first_parameter()[..], &address_mask(), &[AND], &KEEP].concat();
    let raw = [&first_parameter()[..], &KEEP].concat();
    // Assembly that reads the calldata itself gets all bits.
    assert_eq!(types(&solc(&[&cleaned[..], &raw].concat())), "address");
    // A `uint256` that something converts later.
    assert_eq!(types(&solc(&[&raw[..], &cleaned].concat())), "uint256");
    // Vyper loads a parameter wherever the source uses it, so the first use can be the conversion.
    assert_eq!(
        types(&dispatch(0, &[&cleaned[..], &raw].concat())),
        "uint256"
    );
}

/// A decoder loads each value once, and all bits that are used later are those of the type. The source loads an element of an
/// array of constant size wherever it uses it, so the first load can belong to a conversion.
#[test]
fn an_element_that_no_decoder_has_loaded_is_judged_by_all_of_its_loads() {
    // The jump to the function, behind which ABI coder v1 loads nothing.
    let jump = |start: usize, before: &[u8]| {
        let to = start as u8 + before.len() as u8 + 3;
        [before, &[PUSH1, to, JUMP, JUMPDEST]].concat()
    };
    let element = [PUSH1, 4, PUSH0, ADD, CALLDATALOAD];
    let convert = [&address_mask()[..], &[AND], &KEEP].concat();
    let converted = [&element[..], &convert].concat();
    let whole = [&element[..], &KEEP].concat();
    let behind = |loads: [&[u8]; 2]| types(&solc(&[jump(21, &[]), loads.concat()].concat()));
    assert_eq!(behind([&converted, &whole]), "uint256");
    assert_eq!(behind([&whole, &converted]), "uint256");
    // An `address[1]`.
    assert_eq!(behind([&converted, &converted]), "address");
    // No type fits two conversions.
    let low = [&element[..], &[PUSH1, 0xff, AND], &KEEP].concat();
    assert_eq!(behind([&converted, &low]), "?");
    // Assembly that reads a parameter again pushes its address. In its first releases, ABI coder v2 clears values as v1 does,
    // but in a function that the code jumps to.
    let by_hand = [&first_parameter()[..], &KEEP].concat();
    assert_eq!(behind([&converted, &by_hand]), "address");
    // In front of the jump is the decoder, and not behind a jump that leads to the dispatcher.
    let body = [jump(21, &converted), whole.clone()].concat();
    assert_eq!(types(&solc(&body)), "address");
    let start = jump(0, &[PUSH1, 0x80, PUSH1, 0x40, MSTORE]);
    let code = dispatch(start.len() as u8, &[&converted[..], &whole].concat());
    assert_eq!(types(&[start, code].concat()), "address");
}

#[test]
fn a_check_can_load_the_value_twice() {
    // if (x != address(x)) revert
    let mut body = [&first_parameter()[..], &address_mask(), &[AND]].concat();
    body.extend(first_parameter());
    body.push(EQ);
    let end = 16 + body.len() as u8 + 6;
    body.extend([PUSH1, end, JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
    body.extend([&first_parameter()[..], &KEEP].concat());
    assert_eq!(types(&dispatch(0, &body)), "address");
}

/// ABI coder v1 cleans a value where it loads it, and then jumps to the function. What is cleaned behind that jump was
/// converted in the source, as in `uint64(x)`.
#[test]
fn what_is_cleaned_behind_a_jump_is_converted_in_the_source() {
    let jump = |before: &[u8]| {
        // `solc` puts 21 bytes in front of this.
        let to = 21 + before.len() as u8 + 3;
        [before, &[PUSH1, to, JUMP, JUMPDEST]].concat()
    };
    let load = first_parameter();
    let mask = [&address_mask()[..], &[AND]].concat();
    let decoded = [jump(&[&load[..], &mask].concat()), KEEP.to_vec()].concat();
    assert_eq!(types(&solc(&decoded)), "address");
    let converted = [&jump(&load)[..], &mask, &KEEP].concat();
    assert_eq!(types(&solc(&converted)), "uint256");
    // The EVM takes the low bytes of a word for an address, so this needs no mask.
    let balance = [&jump(&load)[..], &[0x31], &KEEP].concat();
    assert_eq!(types(&solc(&balance)), "uint256");
    // A condition ends no decoder, and neither does a value that is loaded behind the jump.
    let end = 21 + load.len() as u8 + 4;
    let asked = [&load[..], &[GAS, PUSH1, end, JUMPI, JUMPDEST], &mask, &KEEP].concat();
    assert_eq!(types(&solc(&asked)), "address");
    let later = [&jump(&[])[..], &load, &mask, &KEEP].concat();
    assert_eq!(types(&solc(&later)), "address");
    // Other compilers can do as they like.
    let to = 16 + load.len() as u8 + 3;
    let other = [&load[..], &[PUSH1, to, JUMP, JUMPDEST], &mask, &KEEP].concat();
    assert_eq!(types(&dispatch(0, &other)), "address");
    // What is loaded from a list in memory is only cleaned where it matters, as in `transfer(to[i], amount)`.
    let before = [&copy_list()[..], &FIRST_ELEMENT].concat();
    let element = [&jump(&before)[..], &mask, &KEEP].concat();
    assert_eq!(types(&solc(&element)), "address[]");
    // solc before 0.4.7 cleans a value only where that matters.
    let to = old_solc(&[]).len() as u8 - 1 + load.len() as u8 + 3;
    let old = [
        &load[..],
        &[PUSH1, to, JUMP, JUMPDEST],
        &mask,
        &[PUSH1, 0, SSTORE],
    ]
    .concat();
    assert_eq!(types(&old_solc(&old)), "address");
}

/// Two places in the same data are compared by their distance, so a loop over an array of constant size ends. Nothing is
/// known about places in different data.
#[test]
fn places_in_the_same_data_are_in_order() {
    let third = [
        &[PUSH1, 68, CALLDATALOAD][..],
        &address_mask(),
        &[AND],
        &KEEP,
    ]
    .concat();
    // `if (offset(first) + 68 < offset(second) + 36) third`
    let read = |first: u8, second: u8| {
        let ask = [
            &[PUSH1, second, CALLDATALOAD, PUSH1, 36, ADD][..],
            &[PUSH1, first, CALLDATALOAD, PUSH1, 68, ADD, LT],
        ]
        .concat();
        let to = 21 + ask.len() as u8 + 4;
        types(&solc(
            &[&ask[..], &[PUSH1, to, JUMPI, STOP, JUMPDEST], &third].concat(),
        ))
    };
    assert_eq!(read(4, 36), "uint256 uint256 address");
    assert_eq!(read(4, 4), "uint256");
}

/// Vyper before 0.3.0 computes where an internal function returns to from the place of the call.
#[test]
fn the_place_of_an_instruction_is_known() {
    let load = first_parameter();
    let account = [&load[..], &address_mask(), &[AND], &KEEP, &[STOP]].concat();
    let small = [&load[..], &[PUSH1, 0xff, AND], &KEEP, &[STOP]].concat();
    let behind = 6 + account.len() as u8;
    for (to, expected) in [(5, "address"), (behind, "uint8")] {
        let jump = [PC, PUSH1, to, ADD, JUMP, JUMPDEST];
        let body = [&jump[..], &account, &[JUMPDEST], &small].concat();
        assert_eq!(types(&solc(&body)), expected);
    }
}

/// The same as [`solc`], without an instruction that solc before 0.4.7 did not know.
fn old_solc(body: &[u8]) -> Vec<u8> {
    let [a, b, c, d] = SELECTOR;
    let mut code = vec![PUSH1, 0x60, PUSH1, 0x40, MSTORE, PUSH1, 0xe0, PUSH1, 2, EXP];
    code.extend([PUSH1, 0, CALLDATALOAD, DIV, PUSH4, a, b, c, d, EQ]);
    let end = code.len() as u8 + 4;
    code.extend([PUSH1, end, JUMPI, STOP, JUMPDEST]);
    code.extend(body);
    code.push(STOP);
    code
}

#[test]
fn old_solc_cleans_an_argument_only_where_it_matters() {
    let load = first_parameter();
    let keep = [PUSH1, 0, SSTORE];
    let used = |rest: &[u8]| types(&old_solc(&[&load[..], rest].concat()));
    // The sum is cleaned, the key of a getter and the topic of an event are not.
    let sum = [&[PUSH1, 1, ADD, PUSH1, 0xff, AND][..], &keep].concat();
    let topic = [PUSH1, 0, PUSH1, 0, LOG1];
    for unclear in [&sum[..], &[PUSH1, 0, MSTORE], &topic] {
        assert_eq!(used(unclear), "?");
        // A newer compiler has cleaned the argument before all of these. `REVERT` shows that it is newer.
        let newer = [unclear, &[PUSH1, 0, PUSH1, 0, REVERT]].concat();
        assert_eq!(used(&newer), "uint256");
    }
    // A variable that has a slot of its own.
    assert_eq!(used(&keep), "uint256");
    let cut = [&[DUP1, PUSH1, 0xff, AND][..], &keep].concat();
    assert_eq!(used(&[&cut[..], &sum].concat()), "uint8");
    // Moved to its place in a slot that it shares.
    let moved = [&[PUSH1, 128, PUSH1, 2, EXP, MUL][..], &keep].concat();
    assert_eq!(used(&[&cut[..], &moved].concat()), "uint8");
}

/// `~(2^bits - 1 << shift)`
fn hole(bits: usize, shift: usize) -> Vec<u8> {
    let mask = (0..32).rev().map(|byte| {
        let is_cleared = (shift / 8..(shift + bits) / 8).contains(&byte);
        if is_cleared { 0 } else { 0xff }
    });
    [vec![PUSH32], mask.collect()].concat()
}

/// `2^bits`
fn power(bits: u8) -> Vec<u8> {
    vec![PUSH1, bits, PUSH1, 2, EXP]
}

/// `x * 2^bits`
fn moved(bits: u8) -> Vec<u8> {
    [&power(bits)[..], &[MUL]].concat()
}

/// `x * 2^bits / 2^by`
fn cut(bits: u8, by: u8) -> Vec<u8> {
    [&moved(bits)[..], &power(by), &[SWAP1, DIV]].concat()
}

/// `storage[0] = storage[0] & mask | top of the stack`
fn keep_next_to_others(mask: &[u8]) -> Vec<u8> {
    [&[PUSH1, 0, SLOAD][..], mask, &[AND, OR, PUSH1, 0, SSTORE]].concat()
}

/// Up to 0.4.3, solc stores the unused bits of a value over those next to it, but it has cleared just the bits of the type.
#[test]
fn old_solc_shows_an_address_by_the_bits_that_it_clears_in_a_slot() {
    let load = first_parameter();
    let types = |rest: &[u8]| types(&old_solc(&[&load[..], rest].concat()));
    let stored = |mask: &[u8]| keep_next_to_others(mask);
    let owner = stored(&hole(160, 0));
    assert_eq!(types(&owner), "address");
    assert_eq!(
        types(&[moved(8), stored(&hole(160, 8))].concat()),
        "address"
    );
    // Since 0.4.4, the value is cleaned.
    assert_eq!(types(&[cut(96, 96), owner.clone()].concat()), "address");

    // The value goes to another place than the cleared bits.
    assert_eq!(types(&[moved(16), stored(&hole(160, 8))].concat()), "?");
    assert_eq!(types(&[moved(8), owner.clone()].concat()), "?");
    assert_eq!(types(&stored(&hole(160, 8))), "?");
    // The bits of several variables that are cleared at once can add up to those of any number. An address and a flag:
    for bits in [152, 168, 128, 64, 8] {
        assert_eq!(types(&stored(&hole(bits, 0))), "?", "{bits}");
    }
    // A variable that fills the slot up to its end is shorter.
    for at in [104, 128, 160, 248] {
        let rest = stored(&hole(256 - usize::from(at), at.into()));
        assert_eq!(types(&[moved(at), rest].concat()), "?", "{at}");
    }
    // Another value goes to the slot behind the first one.
    let then = |mask: &[u8], at: u8| {
        let clear = if mask.is_empty() { &[][..] } else { &[AND] };
        let first = [&[PUSH1, 0, SLOAD][..], &hole(160, 0), &[AND, OR]].concat();
        let second = [&[PUSH1, 36, CALLDATALOAD][..], &moved(at), &[OR]].concat();
        types(&[&first[..], mask, clear, &second, &[PUSH1, 0, SSTORE]].concat())
    };
    assert_eq!(then(&hole(64, 160), 160), "address ?");
    assert_eq!(then(&hole(96, 160), 160), "address ?");
    // The first one had not all of the cleared bits, so the two are smaller.
    assert_eq!(then(&[], 128), "? ?");
    assert_eq!(then(&hole(32, 128), 128), "? ?");
    // Of an address behind a flag, the code keeps all bits when it clears those on either side of it.
    let behind_a_flag = |mask: &[u8]| {
        let first = [&[PUSH1, 0, SLOAD][..], &hole(160, 8), &[AND, OR]].concat();
        types(&[&moved(8)[..], &first, mask, &[AND, PUSH1, 0, SSTORE]].concat())
    };
    assert_eq!(behind_a_flag(&hole(8, 0)), "address");
    assert_eq!(behind_a_flag(&hole(88, 168)), "address");
    assert_eq!(behind_a_flag(&hole(8, 160)), "?");
    // It is the other one that is an address, whatever was stored before.
    let before = [
        &[PUSH1, 0, SLOAD][..],
        &hole(8, 224),
        &[AND, PUSH1, 36, CALLDATALOAD],
    ]
    .concat();
    let owner_behind = [
        &moved(224)[..],
        &[OR],
        &hole(160, 0),
        &[AND, OR, PUSH1, 0, SSTORE],
    ]
    .concat();
    assert_eq!(types(&[before, owner_behind].concat()), "address ?");
    let mut gap = hole(160, 0);
    gap[20] = 1;
    assert_eq!(types(&stored(&gap)), "?");
    // A number can have a sign, and is moved without being cleaned if the powers are not the same.
    assert_eq!(types(&[cut(192, 192), stored(&hole(64, 0))].concat()), "?");
    assert_eq!(types(&[cut(96, 95), owner.clone()].concat()), "?");

    // The source converts a number, which has all bits where it is stored as a whole or is the key of a mapping.
    let keep = [DUP1, PUSH1, 1, SSTORE];
    let as_key = [
        PUSH1, 0, MSTORE, PUSH1, 1, PUSH1, 32, MSTORE, PUSH1, 64, PUSH1, 0, SHA3, POP,
    ];
    let hashed = [&[DUP1][..], &as_key].concat();
    let cleaned = [&[DUP1][..], &address_mask(), &[AND], &as_key].concat();
    for (first, expected) in [
        (&keep[..], "uint256"),
        (&hashed, "uint256"),
        (&cleaned, "address"),
    ] {
        assert_eq!(types(&[first, &owner].concat()), expected);
        assert_eq!(types(&[first, &cut(96, 96), &owner].concat()), expected);
    }
    // A getter does not clean the key, so that alone shows nothing.
    assert_eq!(types(&as_key), "?");
    // A newer compiler has cleaned the value before.
    let newer = [&owner[..], &[PUSH1, 0, PUSH1, 0, REVERT]].concat();
    assert_eq!(types(&newer), "uint256");
}

/// solc cleans no operand of a sum before 0.4.7. It cleans the sum of narrower numbers, but only where it needs that.
#[test]
fn a_sum_that_old_solc_does_not_clean_has_all_bits() {
    let both = [PUSH1, 4, CALLDATALOAD, PUSH1, 36, CALLDATALOAD];
    let types = |rest: &[&[u8]]| types(&old_solc(&[&both[..], &rest.concat()].concat()));
    let to_memory = [PUSH1, 0, MSTORE];
    let store = [PUSH1, 0, SSTORE];
    // A log and a call with the first word in memory, and what is returned.
    let hashed = [&to_memory[..], &[PUSH1, 32, PUSH1, 0, SHA3, POP]].concat();
    let logged = [&to_memory[..], &[PUSH1, 1, PUSH1, 32, PUSH1, 0, LOG1]].concat();
    let topic = [PUSH1, 0, PUSH1, 0, LOG1];
    let returned = [&to_memory[..], &[PUSH1, 32, PUSH1, 0, RETURN]].concat();
    let call = |to: u8| {
        let arguments = [
            PUSH1, 0, PUSH1, 0, PUSH1, 32, PUSH1, 0, PUSH1, 0, PUSH1, to, GAS, CALL, POP,
        ];
        [&to_memory[..], &arguments].concat()
    };
    let library = [
        &to_memory[..],
        &[
            PUSH1,
            0,
            PUSH1,
            0,
            PUSH1,
            32,
            PUSH1,
            0,
            PUSH1,
            9,
            GAS,
            DELEGATECALL,
            POP,
        ],
    ]
    .concat();
    let (compared, divided) = ([PUSH1, 9, LT, POP], [PUSH1, 3, SWAP1, DIV, POP]);
    let uses: [&[u8]; 10] = [
        &store,
        &hashed,
        &logged,
        &topic,
        &returned,
        &call(9),
        &library,
        &compared,
        &divided,
        &[ISZERO, POP],
    ];
    let sums: [&[u8]; 6] = [
        &[ADD],
        &[SUB],
        &[MUL],
        // With a number from somewhere else, and with constants.
        &[ADD, PUSH1, 0, SLOAD, ADD],
        &[ADD, PUSH1, 10, MUL, PUSH1, 1, ADD],
        &[MUL, PUSH8, 1, 0, 0, 0, 0, 0, 0, 0, PUSH1, 3, ADD, MUL],
    ];
    for used in uses {
        for sum in sums {
            assert_eq!(types(&[sum, used]), "uint256 uint256", "{sum:x?} {used:x?}");
            let part = [&[PUSH8][..], &[0xff; 8], &[AND]].concat();
            assert_eq!(types(&[sum, &part, used]), "? ?", "{sum:x?} {used:x?}");
        }
    }
    // Upper bits are shifted out, or come from another number next to it.
    assert_eq!(types(&[&[ADD], &moved(192), &hashed]), "? ?");
    assert_eq!(types(&[&[ADD], &keep_next_to_others(&hole(64, 0))]), "? ?");
    // A list in memory keeps the bits of its elements, and a call of the identity precompile copies it.
    assert_eq!(types(&[&[ADD], &to_memory]), "? ?");
    assert_eq!(types(&[&[ADD], &call(4)]), "? ?");
    // What is next to it is encoded.
    let behind = [
        &[ADD, PUSH1, 32, MSTORE][..],
        &[PUSH1, 32, PUSH1, 0, RETURN],
    ]
    .concat();
    assert_eq!(types(&[&behind]), "? ?");
}

#[test]
fn what_a_call_returns_is_not_what_was_stored_there() {
    // mstore(0, x), call(gas, 1, 0, 0, 32, out, 32), storage[0] = address(mload(0))
    let program = |out: u8| {
        let call = [
            PUSH1, 32, PUSH1, out, PUSH1, 32, PUSH1, 0, PUSH1, 0, PUSH1, 1,
        ];
        let read = [PUSH1, 0, MLOAD];
        let mut body = first_parameter();
        body.extend([PUSH1, 0, MSTORE]);
        body.extend(call);
        body.extend([GAS, CALL, POP]);
        body.extend([&read[..], &address_mask(), &[AND, PUSH1, 0, SSTORE]].concat());
        old_solc(&body)
    };
    // As with `ecrecover(hash, ..)`, whose result is written over the hash.
    assert_eq!(types(&program(0)), "?");
    assert_eq!(types(&program(32)), "address");
}

#[test]
fn what_a_call_returns_is_no_element_of_a_list() {
    // The list is copied to LIST, and the call returns a word at `out`, behind it in the same memory.
    let program = |out: u8| {
        let mut body = copy_list();
        body.extend([&FIRST_ELEMENT[..], &address_mask(), &[AND], &KEEP].concat());
        body.extend([
            PUSH1, 32, PUSH1, out, PUSH1, 0, PUSH1, 0, PUSH1, 0, PUSH1, 1,
        ]);
        body.extend([GAS, CALL, POP, PUSH1, LIST + 32, MLOAD]);
        body.extend(KEEP);
        types(&solc(&body))
    };
    assert_eq!(program(LIST + 32), "address[]");
    // Another place, so this is the second element, with all of its bits.
    assert_eq!(program(LIST + 64), "uint256[]");
}

/// What is not known and stored over a list leaves no element of the list there.
#[test]
fn an_unknown_word_over_a_list_is_no_element() {
    let cleaned = [&FIRST_ELEMENT[..], &address_mask(), &[AND], &KEEP].concat();
    let with = |write: &[u8]| list_type(&[write, &cleaned].concat());
    assert_eq!(with(&[]), "address[]");
    let unread = list_type(&[]);
    assert_ne!(unread, "address[]");
    let store = |to: u8| [GAS, PUSH1, to, MSTORE];
    let copy = |to: u8| {
        let copy = [RETURNDATASIZE, PUSH0, PUSH1, to, RETURNDATACOPY];
        [&CALL_WITHOUT_OUTPUT[..], &copy].concat()
    };
    for to in [LIST, LIST - 31, LIST + 31] {
        assert_eq!(with(&store(to)), unread, "{to}");
    }
    // Next to the element.
    for to in [LIST - 32, LIST + 32] {
        assert_eq!(with(&store(to)), "address[]", "{to}");
    }
    // As many bytes as a call returned.
    for to in [LIST, LIST - 32] {
        assert_eq!(with(&copy(to)), unread, "{to}");
    }
    // Bytes from a place that is not known.
    let from_calldata = |to: u8, from: u8, len: u16| {
        let [high, low] = len.to_be_bytes();
        [PUSH2, high, low, from, PUSH1, to, CALLDATACOPY]
    };
    for (to, len) in [(LIST, 32), (LIST, 4), (LIST - 32, 64), (0, 0x2000)] {
        let write = from_calldata(to, GAS, len);
        assert_eq!(with(&write), unread, "{len} at {to}");
    }
    assert_eq!(with(&from_calldata(LIST - 32, GAS, 32)), "address[]");
    // The selector and more, of which the last four bytes are no whole word.
    let write = from_calldata(LIST - 32, PUSH0, 36);
    assert_eq!(with(&write), unread);
    // An unknown word that lies over two elements. Something else is written over one end of it, and the other element is read.
    let cut = |byte: u8, element: u8| {
        let write = [&store(LIST + 16)[..], &[PUSH0, PUSH1, byte, MSTORE8]].concat();
        let load = [&[PUSH1, element, MLOAD][..], &address_mask(), &[AND], &KEEP].concat();
        assert_eq!(list_type(&load), "address[]");
        list_type(&[write, load].concat())
    };
    assert_eq!(cut(LIST + 16, LIST + 32), unread);
    assert_eq!(cut(LIST + 47, LIST), unread);
    // In front of the list this makes no difference.
    let below = [
        &store(0)[..],
        &store(12),
        &store(32),
        &[PUSH0, PUSH0, MSTORE8],
    ];
    assert_eq!(with(&below.concat()), "address[]");
    // More words than are kept track of, and the last one is the element. It makes no difference if they are known.
    for value in [GAS, PUSH0] {
        let mut many = Vec::new();
        for n in (0..200u16).rev() {
            let [high, low] = (u16::from(LIST) + 32 * n).to_be_bytes();
            many.extend([value, PUSH2, high, low, MSTORE]);
        }
        assert_eq!(with(&many), unread, "{value:#x}");
    }
    // A copy that is longer than what is kept track of, over an element behind that.
    let far = [
        &[PUSH2, 0x10, LIST, MLOAD][..],
        &address_mask(),
        &[AND],
        &KEEP,
    ]
    .concat();
    assert_eq!(list_type(&far), "address[]");
    let copy = from_calldata(0, PUSH0, 0x2000);
    assert_eq!(list_type(&[&copy, &far[..]].concat()), unread);
}

/// The same in memory that is allocated while the code runs, whose address nobody knows.
#[test]
fn a_list_that_something_is_written_over_shows_nothing_more() {
    const MCOPY: u8 = 0x5e;
    const STATICCALL: u8 = 0xfa;
    // p = allocate(), and then the pointer is moved once more, as solc does before it fills a list.
    let allocate = [CALLDATASIZE, PUSH1, 0x40, MSTORE];
    let list = [&allocate[..], &[PUSH1, 0x40, MLOAD], &allocate].concat();
    // calldatacopy(p, start + 32, 32 * calldata[start]) with start = 4 + calldata[4]
    let mut list = [&list[..], &first_parameter(), &[PUSH1, 4, ADD, DUP1]].concat();
    list.extend([CALLDATALOAD, PUSH1, 32, MUL, SWAP1, PUSH1, 32, ADD]);
    list.extend([DUP1 + 2, CALLDATACOPY]);
    let cleaned = [&address_mask()[..], &[AND], &KEEP].concat();
    // `write`, and mload(p) is cut down to an address.
    let program = |write: &[u8]| {
        let body = [&list[..], write, &[MLOAD], &cleaned].concat();
        types(&solc(&body))
    };
    assert_eq!(program(&[]), "address[]");
    let unread = types(&solc(&[&list[..], &KEEP].concat()));
    assert_ne!(unread, "address[]");
    // Each writes 32 bytes, or as many as a call returned, to the address on top of the stack, and keeps it there.
    let call = |len: u8| {
        vec![
            PUSH1,
            len,
            DUP1 + 1,
            PUSH0,
            PUSH0,
            CALLER,
            GAS,
            STATICCALL,
            POP,
        ]
    };
    let writes = [
        ("MSTORE", vec![GAS, DUP1 + 1, MSTORE]),
        ("MSTORE8", vec![PUSH0, DUP1 + 1, MSTORE8]),
        (
            "RETURNDATACOPY",
            [
                &call(0)[..],
                &[RETURNDATASIZE, PUSH0, DUP1 + 2, RETURNDATACOPY],
            ]
            .concat(),
        ),
        ("MCOPY", vec![PUSH1, 32, PUSH0, DUP1 + 2, MCOPY]),
        ("STATICCALL", call(32)),
    ];
    for (name, write) in writes {
        assert_eq!(program(&write), unread, "{name}");
        // To memory that was allocated later.
        let elsewhere = [&[PUSH1, 0x40, MLOAD][..], &write, &[POP]].concat();
        assert_eq!(program(&elsewhere), "address[]", "{name}");
    }
    assert_eq!(program(&call(0)), "address[]");
    // memory[p + a + b] = gas()
    let sum = [PUSH1, 36, CALLDATALOAD, PUSH1, 68, CALLDATALOAD, ADD];
    let at_a_sum = [&[DUP1][..], &sum, &[ADD, GAS, SWAP1, MSTORE]].concat();
    let found = program(&at_a_sum);
    assert_eq!(found.split(' ').next(), Some(&unread[..]), "{found}");
}

#[test]
fn a_shift_shows_that_more_bits_are_used_than_a_mask_keeps() {
    let load = first_parameter();
    let mask = [PUSH1, 0xff, AND];
    let cut = [&load[..], &mask, &KEEP].concat();
    assert_eq!(types(&solc(&cut)), "uint8");
    // `n & 0xff` and `n / 2`, as in exponentiation by squaring.
    let halved = [&load[..], &[DUP1], &mask, &KEEP, &[PUSH1, 1, SHR], &KEEP].concat();
    assert_eq!(types(&solc(&halved)), "uint256");
    // The upper bits alone can be a `bytes16`, and the lowest ones a `uint8`. It is one or neither.
    let split = [&load[..], &[DUP1], &mask, &KEEP, &[PUSH1, 0x80, SHR], &KEEP].concat();
    assert_eq!(types(&solc(&split)), "?");
}

#[test]
fn a_store_only_overwrites_the_bytes_that_it_covers() {
    // Vyper before 0.3.4: mstore(28, calldataload(0)), mstore(second, 1), if (mload(0) == SELECTOR) stop.
    // The code behind it reads a parameter, and belongs to other functions.
    let program = |second: u8| {
        let [a, b, c, d] = SELECTOR;
        let mut code = vec![
            PUSH0,
            CALLDATALOAD,
            PUSH1,
            28,
            MSTORE,
            PUSH1,
            1,
            PUSH1,
            second,
            MSTORE,
        ];
        code.extend([PUSH4, a, b, c, d, PUSH0, MLOAD, EQ, PUSH1, 27, JUMPI]);
        code.extend([&first_parameter()[..], &KEEP, &[STOP]].concat());
        assert_eq!(code.len(), 27);
        code.extend([JUMPDEST, STOP]);
        code
    };
    assert_eq!(types(&program(32)), "");
    // One byte of the selector is gone, so the comparison can go either way.
    assert_eq!(types(&program(31)), "uint256");
}

#[test]
fn a_copied_selector_is_known() {
    // Vyper 0.3.0 and 0.3.1: calldatacopy(28, 0, 4), if (mload(0) == SELECTOR) stop.
    // The code behind it reads a parameter, and belongs to other functions.
    let program = |from: u8, len: u8, then: &[u8]| {
        let [a, b, c, d] = SELECTOR;
        let mut code = vec![PUSH1, len, PUSH1, from, PUSH1, 28, CALLDATACOPY];
        code.extend(then);
        code.extend([PUSH4, a, b, c, d, PUSH0, MLOAD, EQ, PUSH1]);
        let rest = [&first_parameter()[..], &KEEP, &[STOP]].concat();
        code.push((code.len() + 2 + rest.len()) as u8);
        code.push(JUMPI);
        code.extend(rest);
        code.extend([JUMPDEST, STOP]);
        types(&code)
    };
    assert_eq!(program(0, 4, &[]), "");
    // Something is written next to it.
    assert_eq!(program(0, 4, &[GAS, PUSH1, 32, MSTORE]), "");
    // Not all bytes are from the selector, or something is written over one of them.
    assert_eq!(program(1, 4, &[]), "uint256");
    assert_eq!(program(0, 4, &[GAS, PUSH1, 31, MSTORE8]), "uint256");
}

#[test]
fn functions_that_were_not_run_have_unknown_parameters() {
    // Each function uses up its share, so nothing is left for the last ones.
    let rest = [PUSH0, POP].repeat(12_000);
    let selectors: Vec<_> = (0..200).map(|i| format!("0x{i:08x}")).collect();
    let first_and_last = |start: &[u8]| {
        let found = types_of(&[start, &rest].concat(), &selectors);
        (found[0].clone(), found[199].clone())
    };
    // The decoder of solc would have loaded a parameter within the share of the first one.
    let of_solc = first_and_last(&[PUSH1, 0x80, PUSH1, 0x40, MSTORE]);
    assert_eq!(of_solc, (String::new(), "?".to_string()));
    // Another compiler can load it where the source uses it.
    assert_eq!(first_and_last(&[]), ("?".to_string(), "?".to_string()));
}

/// Where [`copy_list`] puts the first element.
const LIST: u8 = 0xa0;

/// `calldatacopy(LIST, start + 32, 32 * calldata[start])` with `start = 4 + calldata[4]`.
fn copy_list() -> Vec<u8> {
    let mut code = first_parameter();
    code.extend([PUSH1, 4, ADD, DUP1, CALLDATALOAD, PUSH1, 32, MUL, SWAP1]);
    code.extend([PUSH1, 32, ADD, PUSH1, LIST, CALLDATACOPY]);
    code
}

fn list_type(body: &[u8]) -> String {
    types(&solc(&[&copy_list(), body].concat()))
}

const FIRST_ELEMENT: [u8; 3] = [PUSH1, LIST, MLOAD];

#[test]
fn an_element_in_memory_has_not_been_cleaned() {
    let with = |rest: &[u8]| list_type(&[&FIRST_ELEMENT, rest].concat());
    assert_eq!(
        with(&[&address_mask()[..], &[AND], &KEEP].concat()),
        "address[]"
    );
    assert_eq!(with(&KEEP), "uint256[]");
    // A sum is cleaned after it is calculated, a quotient cannot be. This one needed no cleaning, and the others are
    // cleaned, or go where that does not matter.
    let sum = [PUSH1, 3, ADD];
    assert_eq!(with(&[&sum[..], &KEEP].concat()), "uint256[]");
    let cleaned = [&sum[..], &address_mask(), &[AND], &KEEP].concat();
    let shifted = [&sum[..], &moved(248), &KEEP].concat();
    let moved_back = [&cut(248, 248)[..], &KEEP].concat();
    let in_a_list = [&sum[..], &[PUSH1, 0, MSTORE]].concat();
    for unclear in [
        cleaned,
        shifted,
        moved_back,
        in_a_list,
        [&sum[..], &[POP]].concat(),
    ] {
        assert_eq!(with(&unclear), "?[]", "{unclear:x?}");
    }
    assert_eq!(
        with(&[&[PUSH1, 3, SWAP1, DIV][..], &KEEP].concat()),
        "uint256[]"
    );
    // A parameter would have been cleaned before the sum.
    let sum = [&first_parameter()[..], &[PUSH1, 3, ADD], &KEEP].concat();
    assert_eq!(types(&solc(&sum)), "uint256");
}

/// solc keeps a zero at 0x60. A list that nothing was assigned to begins there, so it has no elements, and what lies
/// behind belongs to the first list in memory.
#[test]
fn a_list_that_nothing_was_assigned_to_has_no_elements() {
    // The free memory starts at `free`. The source converts the first element of a list to an address, and uses all its
    // bits if the word at 0x60 is not zero.
    let program = |free: &[u8], write: &[u8]| {
        let head = [free, &[PUSH1, 0x40, MSTORE]].concat();
        let start = head.len() as u8;
        let mut body = [write, &copy_list(), &FIRST_ELEMENT, &address_mask()].concat();
        body.extend([&[AND][..], &KEEP, &[PUSH1, 0x60, MLOAD]].concat());
        let end = start + 16 + body.len() as u8 + 4;
        body.extend([PUSH1, end, JUMPI, STOP, JUMPDEST]);
        body.extend([&FIRST_ELEMENT[..], &KEEP].concat());
        types(&[head, dispatch(start, &body)].concat())
    };
    let free = [PUSH1, 0x80];
    assert_eq!(program(&free, &[]), "address[]");
    // Behind variables that via-IR code or immutables keep in memory.
    assert_eq!(program(&[PUSH2, 0x01, 0x20], &[]), "address[]");
    // solc before 0.4.22 has no such word, and allocates what is there. The start can also be calculated.
    assert_eq!(program(&[PUSH1, 0x60], &[]), "uint256[]");
    assert_eq!(program(&[PUSH1, 0x80, NOT, NOT], &[]), "uint256[]");
    // Assembly can use the word, and what was written there counts.
    let size = [CALLDATASIZE, PUSH1, 0x60, MSTORE];
    let part = [CALLDATASIZE, PUSH1, 0x7f, MSTORE8];
    let over = [CALLDATASIZE, PUSH0, PUSH0, CALLDATACOPY];
    let returned = [PUSH1, 32, PUSH0, PUSH1, 0x60, RETURNDATACOPY];
    let called = [
        &[PUSH1, 32, PUSH1, 0x60, PUSH0, PUSH0, CALLER, GAS][..],
        &[STATICCALL, POP],
    ]
    .concat();
    for write in [&size[..], &part, &over, &returned, &called] {
        assert_eq!(program(&free, write), "uint256[]", "{write:x?}");
    }
    // A zero again, a word next to it, and one at a place that is not known, as compilers allocate it.
    let zero = [&size[..], &[PUSH0, PUSH1, 0x60, MSTORE]].concat();
    let before = [CALLDATASIZE, PUSH0, MSTORE];
    let elsewhere = [PUSH1, 1, CALLDATASIZE, MSTORE];
    for write in [&zero[..], &before, &elsewhere] {
        assert_eq!(program(&free, write), "address[]", "{write:x?}");
    }
}

/// solc cleans what it encodes for a call. The identity precompile only copies it.
#[test]
fn a_sum_that_a_call_gets_has_all_bits() {
    let sum = [&FIRST_ELEMENT[..], &[PUSH1, 3, ADD, PUSH1, 0, MSTORE]].concat();
    let part = [&FIRST_ELEMENT[..], &address_mask(), &[AND], &KEEP].concat();
    // From the last operand to the first one: the output, and `len` bytes of input, with or without an amount.
    let call = |op: u8, to: u8, len: u8| {
        let mut body = vec![PUSH1, 0, PUSH1, 0, PUSH1, len, PUSH1, 0];
        if matches!(op, CALL | CALLCODE) {
            body.extend([PUSH1, 0]);
        }
        body.extend([PUSH1, to, GAS, op, POP]);
        body
    };
    for op in [CALL, CALLCODE, DELEGATECALL, STATICCALL] {
        let with = |to: u8, len: u8| list_type(&[&sum[..], &call(op, to, len), &part].concat());
        // The source also converts the element to an address, which would be its type otherwise.
        assert_eq!(with(9, 32), "uint256[]", "{op:#x}");
        assert_eq!(with(4, 32), "address[]", "{op:#x}");
        assert_eq!(with(9, 0), "address[]", "{op:#x}");
    }
}

#[test]
fn a_decoder_that_checks_does_not_look_at_a_list_in_memory() {
    // ABI coder v2, which asks for the size with a sign, checks what it loads.
    let mut checked = size_check(5, 3);
    for at in [36, 68] {
        checked.extend(checked_address_at(5 + checked.len() as u8, at));
    }
    let with = |rest: &[&[u8]]| {
        let types = types(&solc(
            &[&checked[..], &copy_list(), &rest.concat(), &KEEP].concat(),
        ));
        let list = types.strip_suffix(" address address").map(str::to_string);
        list.unwrap_or_else(|| panic!("{types}"))
    };
    let cleaned = [&address_mask()[..], &[AND]].concat();
    // `address[] calldata` that is passed on as `address[] memory`, and the same with other types.
    assert_eq!(with(&[&FIRST_ELEMENT, &cleaned]), "address[]");
    assert_eq!(with(&[&FIRST_ELEMENT]), "uint256[]");
    let sum = [&FIRST_ELEMENT[..], &[PUSH1, 3, ADD]].concat();
    assert_eq!(with(&[&sum]), "uint256[]");
    assert_eq!(with(&[&sum, &cleaned]), "?[]");
    // The decoder would have checked an `address` that is read from the calldata, so this is a conversion.
    let from_calldata = [&first_parameter()[..], &[PUSH1, 36, ADD, CALLDATALOAD]].concat();
    assert_eq!(with(&[&from_calldata, &cleaned]), "uint256[]");
}

/// The address of the first element of the list that the parameter at `head` is the offset to.
fn first_address(head: u8) -> Vec<u8> {
    vec![PUSH1, head, CALLDATALOAD, PUSH1, 4, ADD, PUSH1, 32, ADD]
}

/// The address behind its last element: `32 * length` more.
fn last_address(head: u8) -> Vec<u8> {
    let length = [PUSH1, head, CALLDATALOAD, PUSH1, 4, ADD, CALLDATALOAD];
    [&length[..], &[PUSH1, 32, MUL], &first_address(head), &[ADD]].concat()
}

/// `for (; end > at; at += 32) storage[0] = clean(calldata[at])`, as solc copies a list to storage. `at` and `end` are on
/// the stack.
fn copy_loop(start: u8, clean: &[u8]) -> Vec<u8> {
    let begin = start + 16;
    let condition = [DUP1 + 1, DUP1 + 1, GT, ISZERO, PUSH1, 0, JUMPI];
    let mut body = [&[JUMPDEST][..], &condition, &[DUP1 + 1, CALLDATALOAD]].concat();
    body.extend([clean, &KEEP].concat());
    body.extend([SWAP1, PUSH1, 32, ADD, SWAP1, PUSH1, begin, JUMP, JUMPDEST]);
    body[6] = begin + body.len() as u8 - 1;
    body
}

#[test]
fn a_loop_that_copies_a_list_to_storage_checks_none_of_the_elements() {
    // The last of the parameters is an `address` that the decoder checks, so it is ABI coder v2.
    let with = |words: u8, addresses: &[&[u8]], clean: &[u8]| {
        let mut body = size_check(5, words);
        let last = checked_address_at(5 + body.len() as u8, 32 * words - 28);
        body.extend([&last[..], &addresses.concat()].concat());
        body.extend(copy_loop(5 + body.len() as u8, clean));
        types(&solc(&body))
    };
    let cleaned = [&address_mask()[..], &[AND]].concat();
    let (first, last) = (first_address(4), last_address(4));
    assert_eq!(with(2, &[&first, &last], &cleaned), "address[] address");
    assert_eq!(with(2, &[&first, &last], &[]), "uint256[] address");
    // An element that the code rejects was not copied as it is: 3 > x, or revert. This can be an enum.
    let before =
        size_check(5, 2).len() + checked_address_at(0, 36).len() + first.len() + last.len();
    let at = (21 + before + 10) as u8;
    let rejects = [DUP1, PUSH1, 3, GT, PUSH1, at + 10, JUMPI];
    let rejects = [&rejects[..], &[PUSH0, DUP1, REVERT, JUMPDEST]].concat();
    assert_eq!(with(2, &[&first, &last], &rejects), "?[] address");
    // The end of another list is no end of this one, so the source converts what it reads.
    let other = [&last_address(4)[..], &[POP], &last_address(36)].concat();
    let addresses: [&[u8]; 2] = [&first, &other];
    assert_eq!(with(3, &addresses, &cleaned), "uint256[] ?[] address");

    // Three elements among the parameters.
    let ends = |end: u8| with(4, &[&[PUSH1, 4, PUSH1, end]], &cleaned);
    assert_eq!(ends(100), "address address address address");
    // No list ends there.
    assert_eq!(ends(99), "uint256 uint256 uint256 address");
    // The word behind them, which the source converts, is compared with the end as well.
    let mut body = size_check(5, 5);
    body.extend(checked_address_at(5 + body.len() as u8, 132));
    body.extend([PUSH1, 4, PUSH1, 100]);
    body.extend(copy_loop(5 + body.len() as u8, &cleaned));
    body.extend([&[PUSH1, 100, CALLDATALOAD][..], &cleaned, &KEEP].concat());
    let expected = "address address address uint256 address";
    assert_eq!(types(&solc(&body)), expected);
}

/// `for (i = first; limit > i; i += step) storage[0] = address(calldata[4])`, next to an `address` that the decoder checks.
fn count_from(first: u8, limit: u8, step: u8) -> String {
    let mut body = size_check(5, 2);
    body.extend(checked_address_at(5 + body.len() as u8, 36));
    body.extend([PUSH1, first, PUSH1, limit]);
    let begin = 5 + 16 + body.len() as u8;
    let mut rounds = vec![JUMPDEST, DUP1 + 1, DUP1 + 1, GT, ISZERO, PUSH1, 0, JUMPI];
    rounds.extend([&first_parameter()[..], &address_mask(), &[AND], &KEEP].concat());
    rounds.extend([SWAP1, PUSH1, step, ADD, SWAP1, PUSH1, begin, JUMP, JUMPDEST]);
    rounds[6] = begin + rounds.len() as u8 - 1;
    body.extend(rounds);
    types(&solc(&body))
}

#[test]
fn an_operand_of_a_stack_instruction_is_no_instruction() {
    // `f(uint256, address)`. Behind the load of the first, two zeros are pushed, moved, and dropped.
    let with = |moves: &[u8]| {
        let mut body = size_check(5, 2);
        body.extend(
            [
                &[PUSH0][..],
                &first_parameter(),
                &[PUSH0, PUSH0],
                moves,
                &[POP, POP],
            ]
            .concat(),
        );
        body.extend(checked_address_at(5 + body.len() as u8, 36));
        body.extend(KEEP);
        types(&solc(&body))
    };
    assert_eq!(with(&[]), "uint256 address");
    // `EXCHANGE 1 2` and `EXCHANGE 2 3`. The operands are `DUP15` and `SWAP14`, for which the stack is too short.
    assert_eq!(with(&[0xe8, 0x8e]), "uint256 address");
    assert_eq!(with(&[0xe8, 0x9d, 0xe8, 0x9d]), "uint256 address");
    // With 0x5b as the operand, `EXCHANGE` fails, and nothing behind it runs.
    assert_ne!(with(&[0xe8, 0x5b]), "uint256 address");
}

/// Twenty parameters are loaded, `moves` moves them, and the value at `depth` is cleaned like an address. Which parameter is
/// that, counted from the top of the stack?
fn cleaned_behind(moves: &[u8], depth: usize) -> Option<usize> {
    let loads = (0..20).flat_map(|n| {
        let [high, low] = (4 + 32 * n as u16).to_be_bytes();
        [PUSH2, high, low, CALLDATALOAD]
    });
    let mut body: Vec<u8> = loads.collect();
    body.extend([moves, &vec![POP; depth], &address_mask(), &[AND], &KEEP].concat());
    let types = types(&solc(&body));
    let types: Vec<&str> = types.split(' ').collect();
    assert_eq!(types.len(), 20, "{types:?}");
    assert!(types.iter().filter(|&&t| t == "address").count() < 2);
    types.iter().rev().position(|&t| t == "address")
}

/// `DUPN`, `SWAPN`, and `EXCHANGE` of EIP-8024.
#[test]
fn deep_instructions_move_the_right_values() {
    for depth in 0..20 {
        assert_eq!(cleaned_behind(&[], depth), Some(depth));
    }
    for n in 17..=20 {
        // The operand is 128 for 17. The item is the n-th one, counted from 1.
        let copied = cleaned_behind(&[0xe6, 111 + n as u8], 0);
        assert_eq!(copied, Some(n - 1), "DUPN {n}");
    }
    for n in 17..=19 {
        let swapped = [0xe7, 111 + n as u8];
        assert_eq!(cleaned_behind(&swapped, 0), Some(n), "SWAPN {n}");
        assert_eq!(cleaned_behind(&swapped, n), Some(0), "SWAPN {n}");
        assert_eq!(cleaned_behind(&swapped, n - 1), Some(n - 1), "SWAPN {n}");
    }
    // The operands for both items at most 16 deep, and for one that is deeper.
    for (operand, n, m) in [(0x8e, 1, 2), (0xa4, 3, 12), (0x2f, 1, 19)] {
        let exchanged = [0xe8, operand];
        assert_eq!(cleaned_behind(&exchanged, 0), Some(0), "EXCHANGE {n} {m}");
        assert_eq!(cleaned_behind(&exchanged, n), Some(m), "EXCHANGE {n} {m}");
        assert_eq!(cleaned_behind(&exchanged, m), Some(n), "EXCHANGE {n} {m}");
    }
}

#[test]
fn a_counter_is_no_address() {
    // The first parameter lies at 4, and 100 is as far behind it as three words. The source converts a number.
    for (first, limit) in [(0, 99), (0, 100), (0, 36), (1, 100), (4, 100)] {
        assert_eq!(
            count_from(first, limit, 1),
            "uint256 address",
            "{first} {limit}"
        );
    }
    // Nothing tells this from a loop over addresses.
    assert_eq!(count_from(4, 100, 32), "address address");
}

#[test]
fn the_evm_ignores_the_upper_bits_of_an_address() {
    let with = |op: u8| list_type(&[&FIRST_ELEMENT[..], &[op], &KEEP].concat());
    assert_eq!(with(EXTCODESIZE), "address[]");
    assert_eq!(with(SLOAD), "uint256[]");
    // Next to a use of all bits, it is only a conversion.
    let both = [
        &FIRST_ELEMENT[..],
        &KEEP,
        &FIRST_ELEMENT,
        &[EXTCODESIZE],
        &KEEP,
    ]
    .concat();
    assert_eq!(list_type(&both), "uint256[]");
}

#[test]
fn a_copy_of_the_whole_list_is_no_use_of_its_elements() {
    // for (i = 0; ; i += 32) memory[target] = list[i], where the target can move as well.
    let program = |target: &[u8]| {
        let start = 21 + copy_list().len() as u8 + 1;
        let load = [PUSH0, JUMPDEST, DUP1, PUSH1, LIST, ADD, MLOAD];
        let next = [MSTORE, PUSH1, 32, ADD, CALLER, PUSH1, start, JUMPI];
        list_type(&[&load[..], target, &next].concat())
    };
    assert_eq!(program(&[DUP1 + 1, PUSH2, 0x10, 0, ADD]), "?[]");
    assert_eq!(program(&[PUSH0]), "uint256[]");
}

#[test]
fn what_is_stored_in_a_list_is_not_its_type() {
    // list[caller] = 1
    let index = [CALLER, PUSH1, 32, MUL, PUSH1, LIST, ADD];
    let store = [&[PUSH1, 1][..], &index, &[MSTORE]].concat();
    let load = [&index[..], &[MLOAD], &KEEP].concat();
    assert_eq!(list_type(&load), "uint256[]");
    assert_eq!(list_type(&[&store[..], &load].concat()), "?[]");
    // Memory in front of the list is something else.
    assert_eq!(
        list_type(&[&[PUSH1, LIST - 32, MLOAD][..], &KEEP].concat()),
        "?[]"
    );
}

/// `length = calldata[4 + calldata[4]]; storage[0] = length * factor`, and for a list, `storage[0]` is the
/// first element too.
fn scaled_length(factor: u8, reads_element: bool) -> Vec<u8> {
    let start = [&first_parameter()[..], &[PUSH1, 4, ADD]].concat();
    let mut body = [&start[..], &[CALLDATALOAD, PUSH1, factor, MUL], &KEEP].concat();
    if reads_element {
        body.extend([&start[..], &[PUSH1, 32, ADD, CALLDATALOAD], &KEEP].concat());
    }
    body
}

#[test]
fn a_length_times_zero_is_no_size_of_an_element() {
    assert_eq!(types(&solc(&scaled_length(32, true))), "uint256[]");
    // This divided by the size of the element.
    assert_eq!(types(&solc(&scaled_length(0, true))), "?");
    assert_eq!(types(&solc(&scaled_length(0, false))), "?");
}

/// The first element, and `(calldatasize() - elements) / size < length`, as the decoder of Solar asks.
fn room_for_elements(size: &[u8], divide: &[u8]) -> String {
    let start = [&first_parameter()[..], &[PUSH1, 4, ADD]].concat();
    let elements = [&start[..], &[PUSH1, 32, ADD]].concat();
    let room = [&elements[..], &[CALLDATASIZE, SUB]].concat();
    let check = [
        &start[..],
        &[CALLDATALOAD],
        size,
        &room,
        divide,
        &[LT],
        &KEEP,
    ]
    .concat();
    types(&dispatch(
        0,
        &[&check[..], &elements, &[CALLDATALOAD], &KEEP].concat(),
    ))
}

#[test]
fn a_decoder_shows_the_size_of_an_element_by_how_many_fit() {
    assert_eq!(room_for_elements(&[PUSH1, 32], &[DIV]), "uint256[]");
    assert_eq!(room_for_elements(&[PUSH1, 96], &[DIV]), "(uint256,?,?)[]");
    assert_eq!(room_for_elements(&[], &[PUSH1, 5, SHR]), "uint256[]");
    assert_eq!(room_for_elements(&[], &[PUSH1, 6, SHR]), "(uint256,?)[]");
    // No element has these sizes: 0, 33, 2, and 2^32 + 32 bytes, and 2^255.
    assert_eq!(room_for_elements(&[PUSH1, 0], &[DIV]), "?");
    assert_eq!(room_for_elements(&[PUSH1, 33], &[DIV]), "?");
    assert_eq!(room_for_elements(&[], &[PUSH1, 1, SHR]), "?");
    assert_eq!(room_for_elements(&[PUSH4 + 1, 1, 0, 0, 0, 32], &[DIV]), "?");
    assert_eq!(room_for_elements(&[], &[PUSH1, 255, SHR]), "?");
}

#[test]
fn the_length_of_another_list_is_no_index() {
    let behind = |head: u8| [PUSH1, head, CALLDATALOAD, PUSH1, 4, ADD];
    let first = [&behind(36)[..], &[PUSH1, 32, ADD]].concat();
    let size = |value: &[u8]| [value, &[PUSH1, 5, SHL]].concat();
    let own_length = [&behind(36)[..], &[CALLDATALOAD]].concat();
    // The first element of the second list is cleaned like an address. What is loaded behind it uses all bits.
    let with = |index: &[u8]| {
        let mut body = [&size(&own_length)[..], &first, &[ADD, POP]].concat();
        body.extend([&first[..], &[CALLDATALOAD], &address_mask(), &[AND], &KEEP].concat());
        body.extend([&size(index)[..], &first, &[ADD, CALLDATALOAD], &KEEP].concat());
        types(&solc(&body))
    };
    let length_of_the_first = [&behind(4)[..], &[CALLDATALOAD]].concat();
    assert_eq!(with(&length_of_the_first), "?[] address[]");
    // A parameter can be an index.
    assert_eq!(with(&[PUSH1, 68, CALLDATALOAD]), "? uint256[] uint256");
}

#[test]
fn a_length_limit_near_the_end_of_the_number_range_is_no_error() {
    // Vyper copies the length and `capacity` bytes: calldatacopy(0, 4 + calldata[4], 32 + capacity),
    // and rejects larger lengths: if (calldata[4 + calldata[4]] > limit) stop.
    let program = |capacity: u32, limit: u32| {
        let start = [&first_parameter()[..], &[PUSH1, 4, ADD]].concat();
        let number = |n: u32| [&[PUSH4][..], &n.to_be_bytes()].concat();
        let copy = [&number(capacity + 32)[..], &start, &[PUSH0, CALLDATACOPY]].concat();
        let check = [&number(limit)[..], &start, &[CALLDATALOAD, GT], &KEEP].concat();
        types(&dispatch(0, &[copy, check].concat()))
    };
    assert_eq!(program(100, 100), "bytes");
    assert_eq!(program(u32::MAX - 32, u32::MAX - 32), "bytes");
    // One word more than is copied. Rounding this limit up to whole words left the number range.
    assert_eq!(program(u32::MAX - 32, u32::MAX), "?");
}

#[test]
fn distances_that_leave_the_number_range_are_unknown() {
    let push = |n: u32| [&[PUSH4][..], &n.to_be_bytes()].concat();
    let grow = [
        &push(u32::MAX)[..],
        &[ADD],
        &push(1 << 31),
        &[MUL],
        &push(u32::MAX),
        &[ADD],
    ]
    .concat();
    let element = [CALLER, PUSH1, 32, MUL];
    // Of a parameter, an index, a place in the calldata, and a place in memory.
    assert_eq!(
        types(&solc(&[&first_parameter()[..], &grow, &KEEP].concat())),
        "uint256"
    );
    for start in [&first_parameter()[..], &[PUSH1, LIST]] {
        for uses in [CALLDATALOAD, MLOAD] {
            let body = [
                &element[..],
                &grow,
                &grow,
                start,
                &[ADD],
                &grow,
                &[uses],
                &KEEP,
            ]
            .concat();
            types(&solc(&[&copy_list()[..], &body].concat()));
        }
    }
}

/// `uint8(parameter)`, as ABI coder v1 loads an enum. It leaves a `uint256` as it is.
fn cleared_parameter() -> Vec<u8> {
    [&first_parameter()[..], &[PUSH1, 0xff, AND]].concat()
}

/// `if (value > last) fail`, or `if (!(value < count)) fail`, then `storage[0] = value`. `load` puts the value on the stack.
fn member_check(start: u8, load: &[u8], limit: u8, is_last: bool, fail: &[u8]) -> Vec<u8> {
    limit_check(start, load, (limit, is_last), false, fail)
}

/// The same with `is_minimum`, or else it fails for the numbers that pass there.
fn limit_check(
    start: u8,
    load: &[u8],
    (limit, is_last): (u8, bool),
    is_minimum: bool,
    fail: &[u8],
) -> Vec<u8> {
    let op = if is_last { GT } else { LT };
    let mut body = [load, &[PUSH1, limit, DUP1 + 1, op]].concat();
    if is_last != is_minimum {
        body.push(ISZERO);
    }
    let end = start + 16 + body.len() as u8 + 3 + fail.len() as u8;
    body.extend([PUSH1, end, JUMPI]);
    body.extend(fail);
    body.push(JUMPDEST);
    body.extend(KEEP);
    body
}

/// `mstore(0, selector << 224); mstore(4, code); revert(0, 36)`
fn panic_with(selector: [u8; 4], code: u8) -> Vec<u8> {
    let [a, b, c, d] = selector;
    let mut out = vec![PUSH4, a, b, c, d, PUSH1, 0xe0, SHL, PUSH0, MSTORE];
    out.extend([PUSH1, code, PUSH1, 4, MSTORE, PUSH1, 36, PUSH0, REVERT]);
    out
}

const PANIC: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

/// `x = list[0]` in front of a check of `x`. No decoder clears the elements of a list that is copied, so an enum among them
/// only shows by that check.
fn checked_element(check: impl Fn(u8, &[u8]) -> Vec<u8>) -> String {
    list_type(&check(5 + copy_list().len() as u8, &FIRST_ELEMENT))
}

#[test]
fn an_enum_is_told_by_what_happens_to_other_numbers() {
    let with = |limit, is_last, fail: &[u8]| {
        checked_element(|start, load| member_check(start, load, limit, is_last, fail))
    };
    // solc 0.8, and before.
    assert_eq!(with(2, true, &panic_with(PANIC, 0x21)), "uint8[]");
    assert_eq!(with(3, false, &panic_with(PANIC, 0x21)), "uint8[]");
    assert_eq!(with(2, true, &[INVALID]), "uint8[]");
    // An index into three elements fails in another way, and is compared with their count.
    assert_eq!(with(3, false, &panic_with(PANIC, 0x32)), "uint256[]");
    assert_eq!(with(3, false, &[INVALID]), "uint256[]");
    // `require(x <= 2)`, with and without an error of the source.
    assert_eq!(with(2, true, &[PUSH0, DUP1, REVERT]), "uint256[]");
    assert_eq!(with(2, true, &panic_with([0xaa; 4], 0x21)), "uint256[]");
    // One member is no choice, and none has more than 256.
    assert_eq!(with(0, true, &panic_with(PANIC, 0x21)), "uint256[]");
}

/// `f(Kind x)`, and `Kind(x)` in `f(uint256 x)`, check the number in the same way.
#[test]
fn with_coder_v1_a_number_that_is_loaded_whole_is_no_enum() {
    for fail in [&panic_with(PANIC, 0x21)[..], &[INVALID]] {
        let with = |load: &[u8]| types(&solc(&member_check(5, load, 2, true, fail)));
        assert_eq!(with(&cleared_parameter()), "uint8");
        assert_eq!(with(&first_parameter()), "uint256");
    }
    // Coder v2 checks an enum itself. What only fails later is a conversion there as well.
    let mut body = decoder(5);
    let start = 5 + body.len() as u8;
    body.extend(member_check(start, &first_parameter(), 2, true, &[INVALID]));
    assert_eq!(types(&solc(&body)), "uint256 address");
}

#[test]
fn an_enum_rejects_all_other_numbers_and_a_length_the_first_few() {
    // `x[1]` before solc 0.8, where `x` has as many elements as the word says: 1 < length, or INVALID.
    let with = |is_minimum, fail: &[u8]| {
        checked_element(|start, load| limit_check(start, load, (1, true), is_minimum, fail))
    };
    assert_eq!(with(true, &[INVALID]), "uint256[]");
    assert_eq!(with(false, &[INVALID]), "uint8[]");
    assert_eq!(with(true, &panic_with(PANIC, 0x21)), "uint256[]");
    assert_eq!(with(false, &panic_with(PANIC, 0x21)), "uint8[]");
    // `require(x > 2)` behind a decoder, and `require(x <= 2)`, which can be an enum that is never used.
    let behind_decoder = |is_last, is_minimum, fail: &[u8]| {
        let mut body = decoder(5);
        let start = 5 + body.len() as u8;
        let load = first_parameter();
        body.extend(limit_check(start, &load, (2, is_last), is_minimum, fail));
        types(&solc(&body))
    };
    let reject = [PUSH0, DUP1, REVERT];
    for is_last in [true, false] {
        assert_eq!(behind_decoder(is_last, true, &reject), "uint256 address");
        assert_eq!(behind_decoder(is_last, false, &reject), "? address");
    }
    // No decoder reverts with data, and neither does it with an unknown amount of it.
    assert_eq!(
        behind_decoder(true, false, &[GAS, PUSH0, REVERT]),
        "uint256 address"
    );
}

/// `if (x > 2**64 - 1) revert`, as solc does with each offset and with the length of a new array. Leaves `x`.
fn below_2_to_the_64(start: u8) -> Vec<u8> {
    let mut body = [
        &first_parameter()[..],
        &[PUSH8],
        &[0xff; 8],
        &[DUP1 + 1, GT, ISZERO],
    ]
    .concat();
    let end = start + 16 + body.len() as u8 + 6;
    body.extend([PUSH1, end, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST]);
    body
}

#[test]
fn a_number_with_the_limit_of_offsets_is_one_only_if_it_leads_to_calldata() {
    // A decoder goes on with the room for what is there: if (calldatasize - (x + 4) < 64) stop.
    let room = [PUSH1, 64, PUSH1, 4, DUP1 + 2, ADD, CALLDATASIZE, SUB, SLT];
    let program = |has_decoder, has_room, end: &[u8]| {
        let mut body = if has_decoder { decoder(5) } else { Vec::new() };
        body.extend(below_2_to_the_64(5 + body.len() as u8));
        if has_room {
            body.extend(stop_if(5 + body.len() as u8, &room));
        }
        body.extend(end);
        types(&solc(&body))
    };
    // storage[0] = x, or storage[0] = 32 * x, as the size of an array.
    for end in [&KEEP[..], &[PUSH1, 5, SHL, PUSH0, SSTORE]] {
        assert_eq!(program(true, false, end), "uint256 address");
        assert_eq!(program(true, true, end), "? address");
        assert_eq!(program(false, false, end), "uint256");
        assert_eq!(program(false, true, end), "?");
    }
    // Nothing uses it, but the run has seen that no data follows.
    assert_eq!(program(true, false, &[POP]), "uint256 address");
    assert_eq!(program(true, true, &[POP]), "? address");
    // The run ends before it could see that, because each step has to look at a deep stack. What the source calculates with
    // is a number all the same.
    let long = |use_it: &[u8], stack: usize| {
        let steps = [vec![PUSH0; stack], vec![JUMPDEST; 21_000]].concat();
        program(true, false, &[use_it, &steps].concat())
    };
    assert_eq!(long(&[], 0), "uint256 address");
    assert_eq!(long(&[], 60), "? address");
    let add_to_a_variable = [DUP1, PUSH0, SLOAD, ADD, PUSH0, SSTORE];
    assert_eq!(long(&add_to_a_variable, 60), "uint256 address");
    // The code can load the offset again before it asks for the room.
    let again = [&[POP][..], &first_parameter()].concat();
    let mut body = decoder(5);
    body.extend(below_2_to_the_64(5 + body.len() as u8));
    body.extend(again);
    body.extend(stop_if(5 + body.len() as u8, &room));
    assert_eq!(types(&solc(&body)), "? address");
}

#[test]
fn a_loop_that_ends_early_only_hides_what_happens_to_other_numbers() {
    // for (i = 1; i != 20; i++) if (x > 2) stop, or the other way around: if (x <= 2) stop.
    let program = |goes_on_with_others: bool| {
        let mut body = decoder(5);
        body.push(PUSH0);
        let begin = 21 + body.len() as u8;
        let end = begin + if goes_on_with_others { 24 } else { 23 };
        body.extend([
            JUMPDEST, PUSH1, 1, ADD, DUP1, PUSH1, 20, EQ, PUSH1, end, JUMPI,
        ]);
        body.extend([&[PUSH1, 2][..], &first_parameter(), &[GT]].concat());
        if goes_on_with_others {
            body.push(ISZERO);
        }
        body.extend([PUSH1, end, JUMPI, PUSH1, begin, JUMP, JUMPDEST]);
        assert_eq!(21 + body.len() as u8, end + 1);
        types(&solc(&body))
    };
    // The walk leaves the loop after some rounds. All of them were for x <= 2, and others have stopped at once.
    assert_eq!(program(false), "uint256 address");
    // Nobody knows what would have happened to them behind the loop.
    assert_eq!(program(true), "? address");
}

/// `if (calldatasize - 4 < 32 * words) stop`, with the signed comparison of ABI coder v2, which rejects values.
fn size_check(start: u8, words: u8) -> Vec<u8> {
    let end = start + 16 + 13;
    let [high, low] = (32 * u16::from(words)).to_be_bytes();
    let mut body = vec![PUSH2, high, low, PUSH1, 4, CALLDATASIZE, SUB, SLT, ISZERO];
    body.extend([PUSH1, end, JUMPI, STOP, JUMPDEST]);
    body
}

/// The same for two parameters, and then [`checked_address`].
fn decoder(start: u8) -> Vec<u8> {
    let mut body = size_check(start, 2);
    body.extend(checked_address(start + body.len() as u8));
    body
}

/// A second parameter of type `address`, which the decoder checks: `if (y != address(y)) revert`.
fn checked_address(start: u8) -> Vec<u8> {
    checked_address_at(start, 36)
}

fn checked_address_at(start: u8, at: u8) -> Vec<u8> {
    let mut body = [&[PUSH1, at, CALLDATALOAD, DUP1][..], &address_mask()].concat();
    body.extend([DUP1 + 1, AND, EQ]);
    let end = start + 16 + body.len() as u8 + 6;
    body.extend([PUSH1, end, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST, POP]);
    body
}

/// `if (condition) stop`, where `condition` leaves its value on the stack.
fn stop_if(start: u8, condition: &[u8]) -> Vec<u8> {
    let end = start + 16 + condition.len() as u8 + 5;
    [condition, &[ISZERO, PUSH1, end, JUMPI, STOP, JUMPDEST]].concat()
}

#[test]
fn a_word_that_is_never_read_has_all_bits_unless_it_is_in_a_struct() {
    // The decoder checks the first and the last parameter, and `rooms` is what else the code asks for.
    let all = |count: u8, rooms: &[&[u8]]| {
        let mut body = size_check(5, count);
        for room in rooms {
            body.extend(stop_if(5 + body.len() as u8, room));
        }
        for at in [4, 4 + 32 * (count - 1)] {
            body.extend(checked_address_at(5 + body.len() as u8, at));
        }
        types(&solc(&body))
    };
    let some = |count: u8, room: &[u8]| {
        let rooms = [room];
        all(count, if room.is_empty() { &[] } else { &rooms })
    };
    let with = |room: &[u8]| some(5, room);
    // calldatasize - first < 64, for a struct with two members.
    let pair = |first: u8| [PUSH1, 64, PUSH1, first, CALLDATASIZE, SUB, SLT];
    assert_eq!(with(&pair(36)), "address ? ? uint256 address");
    assert_eq!(with(&pair(68)), "address uint256 ? ? address");
    // The struct is the last parameter, so that its room ends where the parameters do.
    assert_eq!(with(&pair(100)), "address uint256 uint256 ? address");
    // 100 > calldatasize, for an array of constant size, which only shows where it ends.
    let array = [CALLDATASIZE, PUSH1, 100, GT];
    assert_eq!(with(&array), "address ? ? uint256 address");
    // Two structs, with a number between them.
    let one = [PUSH1, 32, PUSH1, 132, CALLDATASIZE, SUB, SLT];
    assert_eq!(all(6, &[&pair(36), &one]), "address ? ? uint256 ? address");
    // All of them can be one struct, whose size is only looked at once. solc writes the same code for
    // `f(P calldata s) { z = s.b; }` with `struct P { address a; uint256 b; uint256 c; }` as for
    // `f(uint256, uint256 b, uint256) { z = b; }`, so what is read next to the word does not matter.
    assert_eq!(with(&[]), "address ? ? ? address");
    assert_eq!(some(3, &[]), "address ? address");
    assert_eq!(some(3, &pair(36)), "address ? address");
    assert_eq!(some(3, &pair(4)), "address ? address");
    assert_eq!(some(4, &pair(4)), "address ? uint256 address");
}

#[test]
fn where_the_decoder_checks_only_what_it_rejects_is_an_enum() {
    let program = |fails: &[&[u8]]| {
        let mut body = decoder(5);
        for fail in fails {
            let start = 5 + body.len() as u8;
            body.extend(member_check(start, &first_parameter(), 2, true, fail));
        }
        types(&solc(&body))
    };
    let (panic, reject) = (panic_with(PANIC, 0x21), [PUSH0, DUP1, REVERT]);
    assert_eq!(program(&[&reject, &panic]), "uint8 address");
    // `Choice(x)` with a `uint256`.
    assert_eq!(program(&[&panic]), "uint256 address");
    // An enum that is never used, or `require(x <= 2)`.
    assert_eq!(program(&[&reject]), "? address");
    // The decoder rejects every enum.
    assert_eq!(program(&[&panic_with([0xaa; 4], 1)]), "uint256 address");
}

#[test]
fn a_number_that_is_checked_like_an_enum_and_calculated_with_has_the_bits_that_were_loaded() {
    let program = |load: &[u8]| {
        let check = member_check(5, load, 2, true, &[INVALID]);
        types(&solc(&[&check[..], load, &[PUSH1, 1, ADD], &KEEP].concat()))
    };
    assert_eq!(program(&first_parameter()), "uint256");
    assert_eq!(program(&cleared_parameter()), "uint8");
}

#[test]
fn what_a_run_did_not_reach_is_not_known() {
    // if (calldatasize - 4 < 96) stop; if (x > 2) jump to an error of the source at the end; storage[0] = x
    let program = |filler: usize, stack: usize| {
        let mut body = decoded_size(21, SLT, 96);
        // calldatasize - 4 < 64, for a struct that the last parameter is not in.
        let pair = [PUSH1, 64, PUSH1, 4, CALLDATASIZE, SUB, SLT];
        body.extend(stop_if(5 + body.len() as u8, &pair));
        body.extend(checked_address(5 + body.len() as u8));
        let end = 5 + 15 + 1 + body.len() + 12 + stack + filler;
        body.extend([PUSH1, 4, CALLDATALOAD, PUSH1, 2, DUP1 + 1, GT]);
        body.extend([PUSH2, (end >> 8) as u8, end as u8, JUMPI]);
        body.extend([vec![PUSH0; stack], vec![JUMPDEST; filler]].concat());
        body.extend([STOP, JUMPDEST]);
        body.extend(panic_with([0xaa; 4], 1));
        types(&solc(&body))
    };
    // No decoder rejects the first value, and the last one is not read.
    assert_eq!(program(10, 0), "uint256 address uint256");
    // More steps than each function gets at first, and the contract has no other function. A step that has to look at a
    // deeper stack counts as several.
    assert_eq!(program(21_000, 0), "uint256 address uint256");
    assert_eq!(program(21_000, 20), "uint256 address uint256");
    // A second try has an end as well, before either is known.
    assert_eq!(program(21_000, 60), "? address ?");
}

/// The steps that a contract does not need go to the functions that were not done.
#[test]
fn a_long_function_gets_the_steps_that_others_did_not_need() {
    // All ask for two parameters, but only the function with [`SELECTOR`] loads them, 15,000 steps apart. The `count` others
    // take `other` steps each, and run first.
    let program = |other: usize, count: u32| {
        let [a, b, c, d] = SELECTOR;
        let mut code = vec![PUSH1, 0x80, PUSH1, 0x40, MSTORE];
        code.extend(decoded_size(5, LT, 64));
        code.extend([PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d, EQ]);
        let start = code.len() + 5 + other;
        code.extend(label(start, true));
        code.push(JUMPI);
        code.extend([PUSH0, POP].repeat(other / 2));
        code.extend([STOP, JUMPDEST]);
        assert_eq!(code[start], JUMPDEST);
        for at in [4, 36] {
            code.extend([PUSH0, POP].repeat(7_500));
            code.extend([PUSH1, at, CALLDATALOAD]);
            code.extend([&address_mask()[..], &[AND], &KEEP].concat());
        }
        code.push(STOP);
        let others = (0..count).map(|i| format!("0x{i:08x}"));
        let selectors: Vec<_> = others.chain(["0xaabbccdd".to_string()]).collect();
        types_of(&code, &selectors).pop().expect("a function")
    };
    assert_eq!(program(10, 0), "address address");
    assert_eq!(program(10, 100), "address address");
    assert_eq!(program(18_000, 40), "address address");
    // If less is left than the first try had, a second one would only forget what that has found.
    assert_eq!(program(19_800, 49), "address ?");
    // Nothing is left for a first try.
    assert_eq!(program(19_800, 60), "?");
}

#[test]
fn elements_that_a_long_loop_did_not_get_to_are_not_known() {
    // solc: for (i = 0; i != count; i++) if (calldata[4 + 32 * i] is no address) revert, for an `address[count]`.
    let program = |count: u8| {
        let mut body = size_check(5, count);
        body.push(PUSH0);
        let begin = 21 + body.len() as u8;
        body.extend([JUMPDEST, DUP1, PUSH1, 5, SHL, PUSH1, 4, ADD, CALLDATALOAD]);
        body.extend([&[DUP1][..], &address_mask(), &[DUP1 + 1, AND, EQ]].concat());
        let end = 21 + body.len() as u8 + 6;
        body.extend([PUSH1, end, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST]);
        body.extend([POP, PUSH1, 1, ADD, DUP1, PUSH1, count, EQ, ISZERO]);
        body.extend([PUSH1, begin, JUMPI]);
        types(&solc(&body))
    };
    assert_eq!(program(5), ["address"; 5].join(" "));
    // The walk leaves the loop before its end. The rest are no numbers only because nothing has read them.
    let found = program(20);
    let seen = found
        .split(' ')
        .take_while(|name| *name == "address")
        .count();
    assert!((5..20).contains(&seen), "{found}");
    let expected = [vec!["address"; seen], vec!["?"; 20 - seen]].concat();
    assert_eq!(found, expected.join(" "));
}

#[test]
fn a_block_that_ran_too_often_shows_nothing_new() {
    // Each parameter is compared, and all of them share one place that reverts, as a decoder can.
    const COUNT: u8 = 14;
    let mut body = size_check(5, COUNT + 1);
    let len = body.len() as u8 + COUNT * 12 + 32;
    let reject = 5 + 16 + len;
    for i in 0..COUNT {
        let [high, low] = (4 + 32 * u16::from(i)).to_be_bytes();
        body.extend([PUSH2, high, low, CALLDATALOAD, PUSH1, 2, DUP1 + 1, GT]);
        body.extend([PUSH1, reject, JUMPI, POP]);
    }
    let [push, mask @ ..] = &address_mask()[..] else {
        panic!("a push");
    };
    // The parameter behind them is an address.
    let [high, low] = (4 + 32 * u16::from(COUNT)).to_be_bytes();
    body.extend([PUSH2, high, low, CALLDATALOAD, DUP1]);
    body.push(*push);
    body.extend(mask);
    body.extend([AND, SUB, PUSH1, reject, JUMPI, STOP]);
    assert_eq!(body.len(), usize::from(len));
    body.extend([JUMPDEST, PUSH0, DUP1, REVERT]);
    let expected = ["?"; COUNT as usize].join(" ") + " address";
    assert_eq!(types(&solc(&body)), expected);
}

#[test]
fn a_check_after_the_value_was_used_is_not_the_decoders() {
    // storage[0] = x and `if (x != address(x)) revert`, in both orders.
    let check = |start: u8| {
        let mut body = [&first_parameter()[..], &[DUP1], &address_mask()].concat();
        body.extend([DUP1 + 1, AND, EQ]);
        let end = start + 16 + body.len() as u8 + 6;
        body.extend([PUSH1, end, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST, POP]);
        body
    };
    let second = decoder(5);
    let store = [&first_parameter()[..], &KEEP].concat();
    let at = 5 + second.len() as u8;
    let first = [&second[..], &check(at), &store].concat();
    assert_eq!(types(&solc(&first)), "address address");
    let late = [&second[..], &store, &check(at + store.len() as u8)].concat();
    assert_eq!(types(&solc(&late)), "uint256 address");
    // One such check does not show that the decoder checks parameters. Else, the second one, which is not read,
    // would use all bits. if (calldatasize < 68) revert
    let size = [
        PUSH1,
        68,
        CALLDATASIZE,
        LT,
        ISZERO,
        PUSH1,
        30,
        JUMPI,
        STOP,
        JUMPDEST,
    ];
    let head = [&size[..], &store].concat();
    let source = [&head[..], &check(5 + head.len() as u8)].concat();
    assert_eq!(types(&solc(&source)), "uint256 ?");
    // An element that is used first, next to one that is only used.
    let element = [PUSH1, 4, CALLDATALOAD, PUSH1, 68, ADD, CALLDATALOAD, DUP1];
    let mut list = [
        &second[..],
        &scaled_length(32, true),
        &element,
        &KEEP,
        &[DUP1],
    ]
    .concat();
    list.extend([&address_mask()[..], &[AND, SUB]].concat());
    let end = 5 + 16 + list.len() as u8 + 6;
    list.extend([PUSH1, end, JUMPI, STOP, JUMPDEST, STOP]);
    assert_eq!(types(&solc(&list)), "uint256[] address");
}

#[test]
fn a_check_that_a_loop_repeats_leaves_room_for_others() {
    // 520 times `if (x != uint32(x)) revert`, and then the same once for an address.
    let mut body = size_check(5, 2);
    body.extend(first_parameter());
    for _ in 0..520 {
        body.extend([DUP1, DUP1, PUSH4, 0xff, 0xff, 0xff, 0xff, AND, EQ]);
        let [high, low] = (5 + 16 + body.len() as u16 + 7).to_be_bytes();
        body.extend([PUSH2, high, low, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST]);
    }
    body.extend([PUSH1, 36, CALLDATALOAD, DUP1]);
    body.extend(address_mask());
    body.extend([DUP1 + 1, AND, EQ]);
    let [high, low] = (5 + 16 + body.len() as u16 + 7).to_be_bytes();
    body.extend([PUSH2, high, low, JUMPI, PUSH0, DUP1, REVERT, JUMPDEST, STOP]);
    assert_eq!(types(&solc(&body)), "uint32 address");
}

/// `if (x != address(x)) { fail }`, with `setup` in front. The code jumps there, or over it.
fn compared_with_its_part(setup: &[u8], fail: &[u8], jumps_to_it: bool) -> String {
    let mut body = [&size_check(5, 1)[..], setup, &first_parameter(), &[DUP1]].concat();
    body.extend([&address_mask()[..], &[DUP2, AND]].concat());
    body.push(if jumps_to_it { SUB } else { EQ });
    let store = [&KEEP[..], &[STOP]].concat();
    let (next, target) = match jumps_to_it {
        true => (&store[..], fail),
        false => (fail, &store[..]),
    };
    let [high, low] = (5 + 16 + (body.len() + 4 + next.len()) as u16).to_be_bytes();
    body.extend([PUSH2, high, low, JUMPI]);
    body.extend([next, &[JUMPDEST], target].concat());
    types(&solc(&body))
}

#[test]
fn a_decoder_reverts_without_data_and_the_source_can_do_anything_else() {
    let start = 5 + 16 + size_check(5, 1).len() as u8;
    // Jumps over a block that others share, and that ends in this way.
    let shared = |end: [u8; 3]| {
        let [a, b, c] = end;
        [PUSH1, start + 7, JUMP, JUMPDEST, a, b, c, JUMPDEST]
    };
    let to_shared = [PUSH1, start + 3, JUMP];
    let load = [PUSH1, 0xc0, MLOAD, DUP1, REVERT];
    for jumps_to_it in [false, true] {
        let with = |setup: &[u8], fail: &[u8]| compared_with_its_part(setup, fail, jumps_to_it);
        // The zero is a constant, or on the stack below the value, or in memory. Or nothing shows what the length is.
        assert_eq!(with(&[], &[PUSH0, DUP1, REVERT]), "address");
        assert_eq!(with(&[], &[PUSH0, PUSH0, REVERT]), "address");
        assert_eq!(with(&[PUSH0], &[POP, DUP1, REVERT]), "address");
        assert_eq!(with(&[PUSH0], &[SWAP1, DUP1, REVERT]), "address");
        assert_eq!(with(&[], &[RETURNDATASIZE, DUP1, REVERT]), "address");
        assert_eq!(with(&[PUSH0, PUSH1, 0xc0, MSTORE], &load), "address");
        assert_eq!(with(&shared([PUSH0, DUP1, REVERT]), &to_shared), "address");
        assert_eq!(with(&[], &[PUSH0, MLOAD, JUMP]), "address");

        // An error, a panic, data that is there already, and everything that is no `REVERT`.
        assert_eq!(with(&[], &panic_with([0xaa; 4], 1)), "uint256");
        assert_eq!(with(&[], &panic_with(PANIC, 1)), "uint256");
        assert_eq!(with(&[], &[PUSH1, 4, PUSH0, REVERT]), "uint256");
        assert_eq!(with(&[], &[INVALID]), "uint256");
        assert_eq!(with(&[], &[STOP]), "uint256");
        assert_eq!(
            with(&[], &[PUSH0, DUP1, SSTORE, PUSH0, DUP1, REVERT]),
            "uint256"
        );
        assert_eq!(with(&shared([PUSH0, POP, STOP]), &to_shared), "uint256");
        // The place to go on at is known, although it was not pushed last, and so is a length from below the value.
        let deeper = [PUSH1, start + 3, PUSH0, SWAP1, JUMP];
        assert_eq!(with(&shared([PUSH0, POP, STOP]), &deeper), "uint256");
        assert_eq!(with(&shared([PUSH0, DUP1, REVERT]), &deeper), "address");
        assert_eq!(with(&[PUSH1, 4], &[POP, DUP1, REVERT]), "uint256");
        // The next condition of `a || b`, although it leads to a `REVERT` without data itself.
        let other = [CALLVALUE, PUSH0, JUMPI, PUSH0, DUP1, REVERT];
        assert_eq!(with(&[], &other), "uint256");
    }
}

#[test]
fn a_difference_that_decides_a_jump_is_a_comparison() {
    // `if (x == 1)` becomes `if (x - 1)`. An enum is compared, but nobody calculates with it.
    let program = |uses: &[u8]| {
        let mut body = decoder(5);
        let start = 5 + body.len() as u8;
        let reject = [PUSH0, DUP1, REVERT];
        body.extend(member_check(start, &first_parameter(), 2, true, &reject));
        body.extend([PUSH1, 1, PUSH1, 4, CALLDATALOAD, SUB]);
        let end = 5 + 16 + body.len() as u8 + uses.len() as u8;
        body.extend(uses.iter().map(|&b| if b == 0xee { end } else { b }));
        body.push(JUMPDEST);
        types(&solc(&body))
    };
    assert_eq!(program(&[PUSH1, 0xee, JUMPI, STOP]), "? address");
    assert_eq!(program(&[PUSH0, SSTORE, STOP]), "uint256 address");
}

#[test]
fn the_free_memory_pointer_can_be_stored_in_any_order() {
    // Whether solc compiled it decides what a check with a shift means.
    let program = |head: &[u8]| {
        let check = shift_check(head.len() as u8, 160);
        types(&[head, &dispatch(head.len() as u8, &check)].concat())
    };
    for head in [
        &[PUSH1, 0x80, PUSH1, 0x40, MSTORE][..],
        &[PUSH1, 0x80, DUP1, PUSH1, 0x40, MSTORE, POP],
        // solc with --via-ir.
        &[PUSH1, 0x40, PUSH1, 0x80, DUP1 + 1, MSTORE, POP],
        &[PUSH1, 0x40, PUSH1, 0x80, SWAP1, MSTORE],
        // A constant in front that marks a version.
        &[PUSH1, 7, POP, PUSH1, 0x80, PUSH1, 0x40, MSTORE],
    ] {
        assert_eq!(program(head), "uint256", "{head:x?}");
    }
    for head in [
        &[PUSH1, 0x40, PUSH1, 0x80, MSTORE][..],
        &[PUSH1, 0x80, PUSH1, 0x20, MSTORE],
        &[PUSH1, 0x40, PUSH1, 0x80, DUP1, MSTORE, POP],
    ] {
        assert_eq!(program(head), "address", "{head:x?}");
    }
    for head in [&[MSTORE][..], &[DUP1], &[SWAP1], &[PUSH1, 0x40, ADD]] {
        types(head);
    }
}

#[test]
fn a_copied_array_of_constant_size_is_not_cleaned() {
    // calldatacopy(target, 4, 64), storage[0] = memory[target] + memory[target + 32]
    let program = |target: &[u8], op: u8| {
        let copy = [&[PUSH1, 64, PUSH1, 4][..], target, &[CALLDATACOPY]].concat();
        let sum = [PUSH1, LIST, MLOAD, PUSH1, LIST + 32, MLOAD, op];
        let with = |rest: &[u8]| types(&solc(&[&copy[..], &sum, rest, &KEEP].concat()));
        [with(&[]), with(&[&address_mask()[..], &[AND]].concat())]
    };
    // solc cleans the sum of narrower numbers. A quotient needs clean operands.
    let all_bits = "uint256 uint256";
    assert_eq!(program(&[PUSH1, LIST], ADD), [all_bits, "? ?"]);
    assert_eq!(program(&[PUSH1, LIST], DIV), [all_bits, all_bits]);
    // It is a parameter wherever it is copied to, but the walk only finds it again at a known place.
    assert_eq!(program(&[CALLER], ADD), ["? ?", "? ?"]);
}

/// Runs `body` as a function of a compiler that is not solc, from byte 16 of the program.
fn vyper(body: &[u8]) -> String {
    types(&dispatch(0, body))
}

/// `if (condition on the stack) revert`, where `body` begins at byte 16 of the program.
fn reject_if_set(body: &mut Vec<u8>) {
    let end = 16 + body.len() as u8 + 6;
    body.extend([ISZERO, PUSH1, end, JUMPI, PUSH0, REVERT, JUMPDEST]);
    assert_eq!(16 + body.len(), usize::from(end) + 1);
}

#[test]
fn several_checks_can_decide_one_jump() {
    // if ((a >> 160 | b >> 8) != 0) revert
    let checks = |start: u8| {
        let mut body = vec![PUSH1, 4, CALLDATALOAD, PUSH1, 160, SHR];
        body.extend([PUSH1, 36, CALLDATALOAD, PUSH1, 8, SHR, OR]);
        let end = start + 16 + body.len() as u8 + 6;
        body.extend([ISZERO, PUSH1, end, JUMPI, PUSH0, REVERT, JUMPDEST]);
        body
    };
    assert_eq!(vyper(&checks(0)), "address uint8");
    // The same condition in the source of a contract from solc.
    assert_eq!(types(&solc(&checks(5))), "? ?");
    // Packed into one word instead.
    let packed = [&checks(0)[..13], &KEEP].concat();
    assert_eq!(vyper(&packed), "? ?");
}

/// Where the code of [`vyper_function`] fails.
const FAIL: [u8; 2] = [1, 0];
/// Whether the experimental pipeline of Vyper has built the code. It compares `36 > calldatasize`, and the other one
/// `calldatasize < 36`.
const EXPERIMENTAL: bool = true;
const LEGACY: bool = false;

/// A function as Vyper writes it: labels have two bytes, and all checks jump to one place that fails.
fn vyper_function(pipeline: bool, parameters: u8, body: &[&[u8]]) -> String {
    let [a, b, c, d] = SELECTOR;
    let size = 4 + 32 * parameters;
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d];
    code.extend([EQ, ISZERO, PUSH2, FAIL[0], FAIL[1], JUMPI]);
    code.extend(match pipeline {
        EXPERIMENTAL => [CALLDATASIZE, PUSH1, size, GT],
        LEGACY => [PUSH1, size, CALLDATASIZE, LT],
    });
    code.extend([PUSH2, FAIL[0], FAIL[1], JUMPI]);
    code.extend(body.concat());
    code.push(STOP);
    code.resize(256, INVALID);
    code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
    types(&code)
}

/// `if (parameter >> bits) revert`, which leaves the parameter on the stack.
fn checked(at: u8, bits: u8) -> Vec<u8> {
    let load = [PUSH1, at, CALLDATALOAD, DUP1, PUSH1, bits, SHR];
    [&load[..], &[PUSH2, FAIL[0], FAIL[1], JUMPI]].concat()
}

/// Store the top of the stack in memory at `to`.
fn keep(to: u8) -> [u8; 3] {
    [PUSH1, to, MSTORE]
}

/// Store the values that are kept in memory at 64 and 96.
const USE_BOTH: [u8; 11] = [
    PUSH1, 0x40, MLOAD, PUSH0, SSTORE, PUSH1, 0x60, MLOAD, PUSH1, 1, SSTORE,
];

#[test]
fn a_conversion_in_the_source_is_not_the_decoders_check() {
    let (first, second) = (checked(4, 160), checked(36, 8));
    // The decoder keeps each value that it has checked, and the function loads it from there.
    let decoder = [&first[..], &keep(0x40), &second, &keep(0x60)].concat();
    let types = |body: &[&[u8]]| vyper_function(LEGACY, 2, &[&body.concat(), &USE_BOTH]);
    assert_eq!(types(&[&decoder]), "address uint8");
    // It goes over the parameters in order, so here the check of the first one is in the source.
    let source = [&first[..], &keep(0x60)].concat();
    let other_order = [&second[..], &keep(0x40), &source].concat();
    assert_eq!(types(&[&other_order]), "uint256 uint8");
    // A parameter with a default value is decoded first. Then functions with fewer arguments go on at the same place.
    let label = [JUMPDEST];
    let default_value = [&second[..], &keep(0x40), &label, &source].concat();
    assert_eq!(types(&[&default_value]), "address uint8");
    // What is not kept is only checked for the source.
    let used = [&checked(4, 64)[..], &KEEP].concat();
    assert_eq!(vyper_function(LEGACY, 1, &[&used]), "uint256");
    // The other pipeline keeps nothing, and moves instructions.
    assert_eq!(vyper_function(EXPERIMENTAL, 1, &[&used]), "uint64");
    let moved = vyper_function(EXPERIMENTAL, 2, &[&other_order, &USE_BOTH]);
    assert_eq!(moved, "address uint8");
    // Its first release compares the size like the other one, but does not push the 64 right before the shift.
    let load = [PUSH1, 4, CALLDATALOAD, PUSH1, 64, DUP2, SWAP1, SHR];
    let swapped = [&load[..], &[PUSH2, FAIL[0], FAIL[1], JUMPI], &KEEP].concat();
    assert_eq!(vyper_function(LEGACY, 1, &[&swapped]), "uint64");
}

#[test]
fn only_the_body_of_a_function_uses_the_storage_and_its_parameters() {
    let (first, second) = (checked(4, 160), checked(36, 8));
    let with = |parameters: u8, between: &[u8]| {
        let decoder = [&first[..], &keep(0x40), between, &second, &keep(0x60)].concat();
        vyper_function(LEGACY, parameters, &[&decoder, &USE_BOTH])
    };
    let call = |to: u8| [PUSH0, PUSH0, PUSH0, PUSH0, PUSH1, to, GAS, STATICCALL, POP];
    // The decoder can write a default value first: from the transaction, or with a call that only copies memory.
    assert_eq!(with(2, &[CALLER, PUSH1, 0x80, MSTORE]), "address uint8");
    assert_eq!(with(2, &call(4)), "address uint8");
    assert_eq!(with(2, &call(5)), "address uint256");
    assert_eq!(with(2, &[PUSH0, SLOAD, POP]), "address uint256");
    // The first parameter is used, and the third one.
    assert_eq!(with(2, &[PUSH1, 0x40, MLOAD, POP]), "address uint256");
    let remainder = [PUSH1, 10, PUSH1, 68, CALLDATALOAD, MOD, POP];
    assert_eq!(with(3, &remainder), "address uint256 uint256");
    // A value that goes to memory before the check, as an argument of a function in the source does.
    let passed = [
        PUSH1,
        4,
        CALLDATALOAD,
        PUSH1,
        0x80,
        MSTORE,
        PUSH1,
        0x80,
        MLOAD,
    ];
    let check = &checked(4, 64)[3..];
    let found = vyper_function(LEGACY, 1, &[&passed, check, &keep(0xa0)]);
    assert_eq!(found, "uint256");
}

#[test]
fn a_parameter_that_is_loaded_again_is_left_in_the_calldata() {
    let again = [PUSH1, 4, CALLDATALOAD, PUSH0, SSTORE];
    let twice = [&checked(4, 160)[..], &keep(0x40), &again].concat();
    assert_eq!(vyper_function(LEGACY, 1, &[&twice]), "uint256");
    assert_eq!(vyper_function(EXPERIMENTAL, 1, &[&twice]), "uint256");
    // Before 0.3.0, the decoder uses the value up, and each use loads it again.
    let load = [PUSH1, 4, CALLDATALOAD, PUSH1, 160, SHR];
    let in_place = [&load[..], &[PUSH2, FAIL[0], FAIL[1], JUMPI]].concat();
    assert_eq!(vyper_function(LEGACY, 1, &[&in_place, &again]), "address");
    // A copy of several parameters can contain some that were checked and are on the stack.
    let copy = [PUSH1, 64, PUSH1, 4, PUSH1, 0x40, CALLDATACOPY];
    let copied = [&checked(4, 160)[..], &KEEP, &copy, &USE_BOTH].concat();
    assert_eq!(
        vyper_function(EXPERIMENTAL, 2, &[&copied]),
        "address uint256"
    );
}

#[test]
fn a_condition_that_is_joined_with_itself_is_looked_at_once() {
    let mut body = vec![PUSH1, 4, CALLDATALOAD, PUSH1, 160, SHR];
    for _ in 0..90 {
        body.extend([DUP1, OR]);
    }
    reject_if_set(&mut body);
    let start = Instant::now();
    assert_eq!(vyper(&body), "address");
    assert!(cpu_time(start) < Duration::from_secs(1));
}

/// `if (value < limit) revert` with a sign, for the first parameter, which is then stored. For a body that
/// begins at byte `start + 16`.
fn signed_limit(start: u8, limit: [u8; 32]) -> Vec<u8> {
    let mut body = vec![PUSH32];
    body.extend(limit);
    body.extend([PUSH1, 4, CALLDATALOAD, SLT]);
    let end = start + 16 + body.len() as u8 + 6;
    body.extend([ISZERO, PUSH1, end, JUMPI, PUSH0, REVERT, JUMPDEST]);
    body.extend([&first_parameter()[..], &KEEP].concat());
    body
}

#[test]
fn only_the_limits_of_a_decimal_show_one() {
    // -(2**127) * 10**10
    let mut limit = [0xff; 32];
    limit[11..16].copy_from_slice(&[0xfe, 0xd5, 0xfa, 0x0e, 0]);
    limit[16..].fill(0);
    assert_eq!(vyper(&signed_limit(0, limit)), "int168");
    // solc has no `decimal`.
    assert_eq!(types(&solc(&signed_limit(5, limit))), "uint256");
    limit[31] = 1;
    assert_eq!(vyper(&signed_limit(0, limit)), "uint256");
}

#[test]
fn what_was_not_written_is_zero_until_something_else_is() {
    // mstore(0, 0), `write`, if (mload(16) == 0) stop, and a parameter is read. Half of the word was stored.
    let program = |write: &[u8]| {
        let mut body = vec![PUSH0, PUSH0, MSTORE];
        body.extend(write);
        body.extend([PUSH1, 16, MLOAD]);
        let end = 16 + body.len() as u8 + 4;
        body.extend([PUSH1, end, JUMPI, STOP, JUMPDEST]);
        body.extend([&first_parameter()[..], &KEEP].concat());
        vyper(&body)
    };
    assert_eq!(program(&[]), "");
    assert_eq!(program(&[PUSH1, 1, CALLDATASIZE, MSTORE]), "uint256");
    assert_eq!(program(&[PUSH1, 1, PUSH1, 32, MSTORE8]), "uint256");
    let copy = [PUSH1, 32, PUSH0, CALLDATASIZE, CALLDATACOPY];
    assert_eq!(program(&copy), "uint256");
    let returned = [PUSH1, 32, PUSH0, PUSH1, 32, RETURNDATACOPY];
    assert_eq!(program(&returned), "uint256");
    // mstore(16, 1), mstore(0, 0) leaves the last bytes of the first word.
    let read = [PUSH1, 1, PUSH1, 16, MSTORE, PUSH0, PUSH0, MSTORE];
    assert_eq!(program(&read), "uint256");
}

/// All instructions that can leave return data.
const CALLS: [u8; 6] = [0xf0, CALL, 0xf2, 0xf4, 0xf5, 0xfa];

/// `staticcall(gas(), caller(), 0, 0, 0, 0)`, which leaves return data and writes nothing.
const CALL_WITHOUT_OUTPUT: [u8; 8] = [PUSH0, PUSH0, PUSH0, PUSH0, CALLER, GAS, 0xfa, POP];

/// `RETURNDATASIZE` is as short as `PUSH0` and costs the same, so hand-optimized code writes its zeros like that.
#[test]
fn the_size_of_the_return_data_is_zero_until_something_is_called() {
    // storage[0] = address(calldata[4 + returndatasize()])
    let read = [RETURNDATASIZE, PUSH1, 4, ADD, CALLDATALOAD];
    let read = [&read[..], &address_mask(), &[AND], &KEEP].concat();
    let program = |before: &[u8]| types(&solc(&[before, &read].concat()));
    assert_eq!(program(&[]), "address");
    // Every one of them takes at most seven operands.
    let zeros = [PUSH0; 7];
    for op in CALLS {
        assert_eq!(program(&[&zeros[..], &[op]].concat()), "", "{op:#x}");
    }
    // These read other things and return no data.
    for op in [CALLER, EXTCODESIZE, SLOAD, MLOAD, LOG1] {
        assert_eq!(program(&[&zeros[..], &[op]].concat()), "address", "{op:#x}");
    }
    // if (calldata[36]) call(..): the way around the call still shows the first parameter. A condition shows no type.
    let call = [&zeros[..], &[CALL], &[POP; 1]].concat();
    let end = 21 + 7 + call.len() as u8;
    let maybe = [
        &[PUSH1, 36, CALLDATALOAD, ISZERO, PUSH1, end, JUMPI][..],
        &call,
    ]
    .concat();
    assert_eq!(program(&[&maybe[..], &[JUMPDEST]].concat()), "address ?");
}

/// Compiled contracts that call nothing have the same types with every `PUSH0` written as `RETURNDATASIZE`.
#[test]
fn zeros_that_are_written_in_another_way_change_no_type() {
    let (mut contracts, mut places, mut parameters) = (0, 0, 0);
    for row in matrix() {
        let (name, runtime) = row.rsplit_once(' ').expect("columns");
        let code = hex::decode(runtime).expect("hex");
        let analysis = analyze_bytecode(&code).0;
        let insns = disassemble(&code[..analysis.exec_len]);
        if insns.iter().any(|insn| CALLS.contains(&insn.opcode.byte)) {
            continue;
        }
        // Only what can run: a table of addresses that Vyper jumps to can contain this byte as well.
        let cfg = ControlFlowGraph::build(&insns);
        let (reached, _) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 100_000);
        let blocks = cfg.blocks.values();
        let mut same = code.clone();
        for block in blocks.filter(|block| reached.contains(&block.start_pc)) {
            for insn in &insns[block.insn_start..block.insn_end] {
                if insn.opcode.byte == PUSH0 {
                    same[insn.pc] = RETURNDATASIZE;
                    places += 1;
                }
            }
        }
        if same == code {
            continue;
        }
        contracts += 1;
        let expected = parameter_types(&code, &analysis);
        parameters += expected.values().map(Vec::len).sum::<usize>();
        let found = parameter_types(&same, &analyze_bytecode(&same).0);
        assert_eq!(found, expected, "{name}");
    }
    println!("{contracts} contracts, {places} zeros, {parameters} parameters");
    assert!(contracts > 10 && places > 1_000 && parameters > 100);
}

#[test]
fn a_word_that_abi_coder_v1_does_not_read_can_have_any_type() {
    // An address, a word that nothing reads, and an offset. Only the comparison of the size tells the two coders apart:
    // v2 would have rejected a value of a narrow type, and v1 clears bits only in what the function uses.
    let program = |less: u8| {
        let mut body = stop_if(5, &[PUSH1, 96, PUSH1, 4, CALLDATASIZE, SUB, less]);
        body.extend(checked_address_at(5 + body.len() as u8, 4));
        body.extend([PUSH1, 68, CALLDATALOAD, PUSH1, 4, ADD, CALLDATALOAD]);
        body.extend(KEEP);
        types(&solc(&body))
    };
    assert_eq!(program(SLT).split(' ').nth(1), Some("uint256"));
    assert_eq!(program(LT).split(' ').nth(1), Some("?"));
}

#[test]
fn what_was_written_over_is_not_known_any_more() {
    const CODECOPY: u8 = 0x39;
    const EXTCODECOPY: u8 = 0x3c;
    const MCOPY: u8 = 0x5e;
    const STATICCALL: u8 = 0xfa;
    // mstore(32, 1), `write`, if (mload(32) != 0) stop, and a parameter is read.
    let program = |write: &[u8]| {
        let mut body = vec![PUSH1, 1, PUSH1, 32, MSTORE];
        body.extend(write);
        body.extend([PUSH1, 32, MLOAD, ISZERO]);
        let end = 16 + body.len() as u8 + 4;
        body.extend([PUSH1, end, JUMPI, STOP, JUMPDEST]);
        body.extend([&first_parameter()[..], &KEEP].concat());
        vyper(&body)
    };
    assert_eq!(program(&[]), "");
    let call = |to: u8, len: u8| [len, PUSH1, to, PUSH0, PUSH0, CALLER, GAS, STATICCALL, POP];
    // Each writes from byte `to` on. All but `MSTORE8` write a number of bytes that is not known.
    type Write<'a> = &'a dyn Fn(u8) -> Vec<u8>;
    let writes: [(&str, Write); 7] = [
        ("MSTORE8", &|to| vec![PUSH0, PUSH1, to, MSTORE8]),
        ("CALLDATACOPY", &|to| {
            vec![GAS, CALLDATASIZE, PUSH1, to, CALLDATACOPY]
        }),
        ("CODECOPY", &|to| vec![GAS, PUSH0, PUSH1, to, CODECOPY]),
        ("EXTCODECOPY", &|to| {
            vec![GAS, PUSH0, PUSH1, to, CALLER, EXTCODECOPY]
        }),
        ("RETURNDATACOPY", &|to| {
            let copy = [RETURNDATASIZE, PUSH0, PUSH1, to, RETURNDATACOPY];
            [&CALL_WITHOUT_OUTPUT[..], &copy].concat()
        }),
        ("MCOPY", &|to| vec![GAS, PUSH1, 96, PUSH1, to, MCOPY]),
        ("STATICCALL", &|to| call(to, GAS).to_vec()),
    ];
    for (name, write) in writes {
        for (to, is_over) in [(31, name != "MSTORE8"), (32, true), (63, true), (64, false)] {
            let expected = if is_over { "uint256" } else { "" };
            assert_eq!(program(&write(to)), expected, "{name} {to}");
        }
    }
    // There is nothing to copy before the first call.
    let nothing = [RETURNDATASIZE, PUSH0, PUSH1, 32, RETURNDATACOPY];
    assert_eq!(program(&nothing), "");
    // A call without a result.
    assert_eq!(program(&call(32, PUSH0)), "");
}

/// Compares the length of the list that the first parameter points to with a number, and reads the word at a
/// distance from the length if it is not equal, after the length itself.
fn read_after(length: u8, distance: u8, body: &mut Vec<u8>) {
    let again = [PUSH1, 4, CALLDATALOAD, PUSH1, 4, ADD, CALLDATALOAD, POP];
    body.extend(&again[..7]);
    let end = 16 + body.len() as u8 + 6 + 2 * again.len() as u8;
    body.extend([PUSH1, length, EQ, PUSH1, end, JUMPI]);
    // The length again, as a loop over a list in memory does, and the element.
    body.extend(again);
    body.extend(again);
    let at = body.len() - 4;
    body[at] = 4 + distance;
    body.push(JUMPDEST);
}

#[test]
fn an_element_is_as_large_as_the_step_of_each_round() {
    let list_behind = |start: &[u8], rounds: &[(u8, u8)]| {
        let mut body = start.to_vec();
        for &(length, distance) in rounds {
            read_after(length, distance, &mut body);
        }
        vyper(&body)
    };
    let list = |rounds: &[(u8, u8)]| list_behind(&[], rounds);
    assert_eq!(list(&[(0, 32), (1, 64), (2, 96)]), "?[]");
    assert_eq!(list(&[(0, 32), (1, 96), (2, 160)]), "(?,?)[]");
    // Constant indexes: two are no loop, and neither is what skips a number or moves by different steps.
    assert_eq!(list(&[(0, 32), (1, 96)]), "?");
    assert_eq!(list(&[(0, 32), (2, 96), (4, 160)]), "?");
    assert_eq!(list(&[(0, 32), (1, 64), (2, 160)]), "?");
    // The source makes a list of pairs in memory that is as long. That says something about the elements only if nothing else
    // does.
    let length = [PUSH1, 4, CALLDATALOAD, PUSH1, 4, ADD, CALLDATALOAD];
    let pairs = [&length[..], &[PUSH1, 64, MUL, POP]].concat();
    let rounds = [(0, 32), (1, 64), (2, 96)];
    assert_eq!(list_behind(&pairs, &rounds), "?[]");
    assert_eq!(list_behind(&pairs, &rounds[..2]), "(?,?)[]");
}

#[test]
fn a_list_with_a_limit_is_no_struct() {
    // Checks an address, asks for room or not, and follows an offset behind the offset at 36.
    let program = |has_limit: bool| {
        let mut body = vec![PUSH1, 4, CALLDATALOAD, PUSH1, 160, SHR];
        reject_if_set(&mut body);
        let data = [PUSH1, 36, CALLDATALOAD, PUSH1, 4, ADD];
        if has_limit {
            body.extend([&data[..], &[CALLDATALOAD, PUSH1, 5, LT]].concat());
            reject_if_set(&mut body);
        }
        body.extend(data);
        body.extend([DUP1, PUSH1, 32, ADD, CALLDATALOAD, ADD, CALLDATALOAD, POP]);
        vyper(&body)
    };
    assert_eq!(program(true), "address ?");
    assert_eq!(program(false), "address (?,?)");
}

#[test]
fn a_loop_that_was_left_early_hides_parameters() {
    // for (at = 4; at != end; at += 32) if (calldataload(at) >> 160 != 0) revert
    let program = |count: usize, asks: bool| {
        let [high, low] = (4 + 32 * count as u16).to_be_bytes();
        let mut body = vec![];
        if asks {
            body.extend([PUSH2, high, low, CALLDATASIZE, LT]);
            reject_if_set(&mut body);
        }
        let start = 16 + body.len() as u8 + 2;
        body.extend([PUSH1, 4, JUMPDEST, DUP1, CALLDATALOAD, PUSH1, 160, SHR]);
        reject_if_set(&mut body);
        body.extend([
            PUSH1, 32, ADD, DUP1, PUSH2, high, low, EQ, ISZERO, PUSH1, start, JUMPI,
        ]);
        vyper(&body)
    };
    let addresses = |count| program(count, false);
    assert_eq!(addresses(3), ["address"; 3].join(" "));
    assert_eq!(addresses(11), ["address"; 11].join(" "));
    assert_eq!(addresses(20), "?");
    // The size of the calldata shows how many there are, but not what they are.
    let types = [["address"; 12].join(" "), ["?"; 8].join(" ")].join(" ");
    assert_eq!(program(20, true), types);
    // The same with labels of two bytes. With shorter ones it can be code from Solar, whose unread words are always open.
    let [a, b, c, d] = SELECTOR;
    let [high, low] = (4 + 32 * 20_u16).to_be_bytes();
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d, EQ];
    code.extend(label(code.len() + 5, true));
    code.extend([JUMPI, STOP, JUMPDEST]);
    let reject = |code: &mut Vec<u8>, condition: &[u8]| {
        code.extend(condition);
        code.push(ISZERO);
        code.extend(label(code.len() + 7, true));
        code.extend([JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
    };
    reject(&mut code, &[PUSH2, high, low, CALLDATASIZE, LT]);
    code.extend([PUSH1, 4]);
    let start = code.len();
    reject(&mut code, &[JUMPDEST, DUP1, CALLDATALOAD, PUSH1, 160, SHR]);
    code.extend([PUSH1, 32, ADD, DUP1, PUSH2, high, low, EQ, ISZERO]);
    code.extend(label(start, true));
    code.extend([JUMPI, STOP]);
    assert_eq!(self::types(&code), types);
}

/// Like [`vyper_function`], but without a question for the size of the calldata, as before 0.3.4. `body` begins at byte 16.
fn old_vyper_function(body: &[&[u8]]) -> String {
    let [a, b, c, d] = SELECTOR;
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d];
    code.extend([EQ, ISZERO, PUSH2, FAIL[0], FAIL[1], JUMPI]);
    code.extend(body.concat());
    code.push(STOP);
    code.resize(256, INVALID);
    code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
    types(&code)
}

/// for (i = 0; i != rounds; i++) { if (gasleft() != 0) { `then` } if (gasleft() == 0) revert }, with `i` on the stack.
/// Each round doubles the number of paths, and the path that is followed first ends in it. `start` is the first byte.
fn rounds_with_a_choice(start: usize, rounds: u16, then: &[u8]) -> Vec<u8> {
    let [high, low] = rounds.to_be_bytes();
    let next = start + 8 + then.len();
    let mut code = vec![PUSH0, JUMPDEST, GAS, ISZERO];
    code.extend(label(next, true));
    code.push(JUMPI);
    code.extend(then);
    code.extend([JUMPDEST, GAS]);
    code.extend(label(next + 9, true));
    code.extend([JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
    code.extend([PUSH1, 1, ADD, DUP1, PUSH2, high, low, EQ, ISZERO]);
    code.extend(label(start + 1, true));
    code.extend([JUMPI, POP]);
    for at in [1, next - start, next + 9 - start] {
        assert_eq!(code[at], JUMPDEST);
    }
    code
}

#[test]
fn paths_that_meet_in_the_same_state_go_on_as_one() {
    // The choice in each round changes nothing. Behind the loop, an address is checked, as only the experimental pipeline
    // does. The code asks for the size of the calldata, so that no path is followed again.
    for rounds in [1, 3, 6, 11] {
        let body = [&rounds_with_a_choice(24, rounds, &[])[..], &checked(4, 160)];
        let types = vyper_function(EXPERIMENTAL, 1, &body);
        assert_eq!(types, "address", "{rounds} rounds");
    }
}

#[test]
fn parameters_behind_many_paths_through_a_loop_are_found() {
    // Each round may store its number, so that all paths differ: `memory[32 * i] = i`.
    let store = [DUP1, DUP1, PUSH1, 5, SHL, MSTORE];
    let first = checked(4, 160);
    // With 20 rounds, the first steps of the function end in the loop. Nothing asks for the size of the calldata, so the
    // list would look complete without the parameter behind it.
    for rounds in [1, 3, 5, 6, 20] {
        let only = [&rounds_with_a_choice(16, rounds, &store)[..], &first];
        assert_eq!(old_vyper_function(&only), "address", "{rounds} rounds");
        let last = [
            &first[..],
            &rounds_with_a_choice(16 + first.len(), rounds, &store),
            &checked(36, 160),
        ];
        let types = old_vyper_function(&last);
        assert_eq!(types, "address address", "{rounds} rounds");
    }
}

#[test]
fn a_loop_without_end_takes_nothing_back() {
    // A checked address, a word that is loaded later, and one in between that is not. Vyper checks each value that is
    // narrower than a word, so the one in between uses all bits, however much of the loop was run.
    let head = [
        &checked(4, 160)[..],
        &[PUSH1, 68, CALLDATALOAD, PUSH0, SSTORE],
    ]
    .concat();
    for rounds in [1, 20, 60_000] {
        for then in [&[][..], &[DUP1, DUP1, PUSH1, 5, SHL, MSTORE]] {
            let body = [
                &head[..],
                &rounds_with_a_choice(16 + head.len(), rounds, then),
            ];
            let types = old_vyper_function(&body);
            assert_eq!(types, "address uint256 uint256", "{rounds} rounds");
        }
    }
}

/// for (i = 0; i != 60_000; i++), more than a function has steps for. `start` is the first byte.
fn long_loop(start: usize) -> Vec<u8> {
    let mut code = vec![
        PUSH0, JUMPDEST, PUSH1, 1, ADD, DUP1, PUSH2, 0xea, 0x60, EQ, ISZERO,
    ];
    code.extend(label(start + 1, true));
    code.extend([JUMPI, POP]);
    code
}

/// Several functions as old Vyper compiles them, each the body of `if (selector == x)`, and their types. A body is made for the
/// place where it begins. The checks of all of them fail at byte 256.
fn old_vyper_contract(bodies: &[&dyn Fn(usize) -> Vec<u8>]) -> Vec<String> {
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR];
    let mut selectors = Vec::new();
    for (i, body) in (1..).zip(bodies) {
        code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, i, EQ, ISZERO]);
        let start = code.len() + 4;
        let body = body(start);
        code.extend(label(start + body.len(), true));
        code.push(JUMPI);
        code.extend(body);
        code.push(JUMPDEST);
        selectors.push(format!("0xaabbcc{i:02x}"));
    }
    assert!(code.len() <= 256);
    code.resize(256, INVALID);
    code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
    types_of(&code, &selectors)
}

/// A checked address, the loop, and what comes behind it.
fn behind_a_loop(start: usize, then: &[u8]) -> Vec<u8> {
    let first = checked(4, 160);
    let rounds = long_loop(start + first.len());
    [&first[..], &rounds, then, &[STOP]].concat()
}

#[test]
fn a_parameter_behind_a_long_loop_is_read_off_the_code() {
    let program = |load: &[u8]| {
        let then = [load, &[PUSH0, SSTORE]].concat();
        old_vyper_contract(&[&|start| behind_a_loop(start, &then)]).concat()
    };
    // Vyper checks a value that is narrower than a word first, so the one that nothing reads uses all bits.
    let third = [PUSH1, 68, CALLDATALOAD];
    assert_eq!(program(&third), "address uint256 uint256");
    let last = program(&[PUSH2, 0x07, 0xe4, CALLDATALOAD]);
    assert_eq!(last, format!("address{}", " uint256".repeat(63)));
    // No parameter begins at these places.
    assert_eq!(program(&[PUSH0, CALLDATALOAD]), "address");
    for at in [0, 3, 5, 67, 4 + 32 * 64, 1 << 62, (1 << 63) - 28, 1 << 63] {
        let load = [&[0x67][..], &u64::to_be_bytes(at), &[CALLDATALOAD]].concat();
        assert_eq!(program(&load), "address", "{at:#x}");
    }
    let load = [&[0x7f][..], &[0xff; 32], &[CALLDATALOAD]].concat();
    assert_eq!(program(&load), "address");
    // The place is calculated, another word is on top, or it is the operand of an instruction.
    assert_eq!(
        program(&[PUSH1, 5, PUSH1, 68, POP, CALLDATALOAD]),
        "address"
    );
    assert_eq!(
        program(&[PUSH1, 36, PUSH1, 32, ADD, CALLDATALOAD]),
        "address"
    );
    assert_eq!(program(&[PUSH4, PUSH1, 68, CALLDATALOAD, 0]), "address");
}

#[test]
fn the_code_of_a_function_ends_where_other_selectors_go_on() {
    let then = [PUSH1, 68, CALLDATALOAD, PUSH0, SSTORE];
    let both = |other: &[u8]| {
        let first: &dyn Fn(usize) -> Vec<u8> = &|start| behind_a_loop(start, &[]);
        old_vyper_contract(&[first, &|start| behind_a_loop(start, other)])
    };
    assert_eq!(both(&then), ["address", "address uint256 uint256"]);
    // Since 0.3.10 the jump can lead behind other functions, to the place where all of them fail.
    let grouped = |ends_at_the_next: bool| {
        let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR];
        // if (selector == 0xaabbcc02) goto second
        code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, 2, EQ]);
        let first = behind_a_loop(code.len() + 4 + 11, &[]);
        let second = code.len() + 4 + 11 + first.len();
        code.extend(label(second, true));
        code.push(JUMPI);
        for (i, body) in [(1, &first[..]), (2, &then)] {
            code.extend(vec![JUMPDEST; usize::from(i == 2)]);
            code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, i, SUB]);
            let to = if ends_at_the_next && i == 1 {
                second
            } else {
                256
            };
            code.extend(label(to, true));
            code.push(JUMPI);
            code.extend(body);
        }
        code.push(STOP);
        code.resize(256, INVALID);
        code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
        types_of(&code, &["0xaabbcc01".into(), "0xaabbcc02".into()])
    };
    for ends_at_the_next in [true, false] {
        // Another function begins before the code of this one ends, so nothing shows that it loads no more.
        let expected = if ends_at_the_next { "address" } else { "?" };
        let types = grouped(ends_at_the_next);
        assert_eq!(types[0], expected, "{ends_at_the_next}");
    }
}

/// How the code of a function with an optional argument goes on, once the argument is in memory.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Shared {
    /// In the body of `if (0)`, as before 0.3.0, and the same once the optimizer has seen that the condition is constant.
    Unmet,
    JumpedOver,
    /// In the function with all arguments, as since 0.3.0.
    InTheLast,
}

/// `def f(a: address, b: uint256, c: uint256 = 5)`, which loads `b` behind the loop: the function without `c`, and with it.
fn with_an_optional_argument(shape: Shared) -> Vec<String> {
    let default = [PUSH1, 5, PUSH1, 0x80, MSTORE];
    let given = [PUSH1, 68, CALLDATALOAD, PUSH1, 0x80, MSTORE];
    let then = [
        PUSH1,
        36,
        CALLDATALOAD,
        PUSH1,
        0x80,
        MLOAD,
        ADD,
        PUSH0,
        SSTORE,
    ];
    let goto = |to: usize| [label(to, true), vec![JUMP]].concat();
    // Where the body is that both share: first for its size, then with the right places.
    let build = |shared: usize| {
        let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR];
        for (i, argument) in [(1, &default[..]), (2, &given)] {
            code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, i, EQ, ISZERO]);
            let is_whole = shape == Shared::InTheLast && i == 2;
            let start = code.len() + 4 + argument.len();
            let rest = match is_whole {
                true => [vec![JUMPDEST], behind_a_loop(start + 1, &then)].concat(),
                false => goto(shared),
            };
            code.extend(label(start + rest.len(), true));
            code.push(JUMPI);
            code.extend(argument);
            code.extend(rest);
            code.push(JUMPDEST);
            if is_whole {
                return (code, start);
            }
        }
        let mut before = match shape {
            Shared::Unmet => vec![PUSH0, ISZERO, PUSH2, 0, 0, JUMPI],
            _ => vec![PUSH2, 0, 0, JUMP],
        };
        let start = code.len() + before.len();
        let body = [vec![JUMPDEST], behind_a_loop(start + 1, &then)].concat();
        let end = label(start + body.len(), true);
        let at = before.len() - 4;
        before[at..at + 3].copy_from_slice(&end);
        code.extend([before, body, vec![JUMPDEST]].concat());
        (code, start)
    };
    let (mut code, shared) = build(build(0).1);
    assert_eq!(code[shared], JUMPDEST);
    assert!(code.len() <= 256);
    code.resize(256, INVALID);
    code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
    types_of(&code, &["0xaabbcc01".into(), "0xaabbcc02".into()])
}

#[test]
fn a_function_without_its_optional_argument_goes_on_in_the_body_that_it_shares() {
    for shape in [Shared::Unmet, Shared::JumpedOver, Shared::InTheLast] {
        let types = with_an_optional_argument(shape);
        assert_eq!(
            types,
            ["address uint256", "address uint256 uint256"],
            "{shape:?}"
        );
    }
}

#[test]
fn a_compiler_that_asks_for_the_size_hides_no_parameter_behind_a_loop() {
    // The second function ends with a jump into the first one, whose code goes on behind that place with its own parameter. In
    // Vyper 0.3.10 this is a part that they share. Only before 0.3.4 it is the body behind an optional argument.
    let contract = |asks: bool| {
        let shared = Cell::new(0);
        let first = |start: usize| {
            let mut code = vec![PUSH1, 36, CALLDATASIZE, LT, PUSH2, FAIL[0], FAIL[1], JUMPI];
            code.truncate(if asks { code.len() } else { 0 });
            code.extend([checked(4, 160), keep(0x80).to_vec()].concat());
            shared.set(start + code.len());
            code.extend([
                JUMPDEST, CALLER, ISZERO, PUSH2, FAIL[0], FAIL[1], JUMPI, STOP,
            ]);
            code.extend([JUMPDEST, PUSH1, 4, CALLDATALOAD, PUSH0, SSTORE, STOP]);
            code
        };
        let second =
            |start: usize| [long_loop(start), label(shared.get(), true), vec![JUMP]].concat();
        old_vyper_contract(&[&first, &second])
    };
    assert_eq!(contract(true), ["address", ""]);
    assert_eq!(contract(false), ["address", "uint256"]);
}

#[test]
fn a_parameter_behind_more_paths_than_there_is_room_for_is_found() {
    // number = 0; ten times: number = 2 * number + (gasleft() == 0); if (number != combination) revert. The run cannot decide
    // the choices, and only one of the 1,024 paths gets to the last parameter.
    let program = |combination: u16| {
        let body = |start: usize| {
            let mut code = checked(4, 160);
            code.push(PUSH0);
            for _ in 0..10 {
                let next = start + code.len() + 10;
                code.extend([DUP1, ADD, GAS]);
                code.extend(label(next, true));
                code.extend([JUMPI, PUSH1, 1, ADD, JUMPDEST]);
            }
            let [high, low] = combination.to_be_bytes();
            code.extend([PUSH2, high, low, SUB, PUSH2, FAIL[0], FAIL[1], JUMPI]);
            code.extend([PUSH1, 36, CALLDATALOAD, PUSH0, SSTORE, STOP]);
            code
        };
        old_vyper_contract(&[&body]).concat()
    };
    for combination in (0..1_024).step_by(93) {
        assert_eq!(program(combination), "address uint256", "{combination}");
    }
}

#[test]
fn a_jump_back_is_not_the_end_of_a_function() {
    // while (selector != 0xaabbccdd) {}
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, JUMPDEST];
    code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, 0xdd, SUB, PUSH2, 0, 5, JUMPI]);
    code.extend(behind_a_loop(
        code.len(),
        &[PUSH1, 36, CALLDATALOAD, PUSH0, SSTORE],
    ));
    code.resize(256, INVALID);
    code.extend([JUMPDEST, PUSH0, PUSH0, REVERT]);
    // The run did not get to the second parameter, and the code does not show where the function ends.
    assert_eq!(types(&code), "?");
}

#[test]
fn a_jump_out_of_all_functions_leads_to_no_shared_body() {
    // The second function ends in the place where all of them fail, behind the last one.
    let first = |start: usize| behind_a_loop(start, &[PUSH1, 36, CALLDATALOAD, PUSH0, SSTORE]);
    let second = |start: usize| {
        let mut code = behind_a_loop(start, &[]);
        code.extend([PUSH2, FAIL[0], FAIL[1], JUMP]);
        code
    };
    let types = old_vyper_contract(&[&first, &second]);
    assert_eq!(types, ["address uint256", "address"]);
}

#[test]
fn a_function_with_more_loads_than_any_real_one_has_an_unknown_number_of_parameters() {
    // Many functions can lead to the same loads, so there is a limit.
    let program = |count: usize| {
        let loads = [PUSH1, 36, CALLDATALOAD, POP].repeat(count);
        let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR];
        code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, 0xdd, EQ, ISZERO]);
        let start = code.len() + 4;
        let body = [long_loop(start), loads, vec![STOP]].concat();
        code.extend([label(start + body.len(), true), vec![JUMPI]].concat());
        code.extend([body, vec![JUMPDEST, PUSH0, PUSH0, REVERT]].concat());
        types(&code)
    };
    assert_eq!(program(200), "? ?");
    assert_eq!(program(2_000), "?");
}

#[test]
fn a_parameter_behind_one_of_many_branches_is_found() {
    // storage[0] = x; if (gasleft() == 0) goto a place of its own, 300 times. The last place loads the second parameter.
    let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR];
    code.extend([DUP1, PUSH4, 0xaa, 0xbb, 0xcc, 0xdd, EQ, ISZERO]);
    let start = code.len() + 4;
    let mut body = vec![PUSH1, 4, CALLDATALOAD, PUSH0, SSTORE];
    let places = start + body.len() + 300 * 5 + 1;
    for i in 0..300 {
        body.push(GAS);
        body.extend([label(places + 2 * i, true), vec![JUMPI]].concat());
    }
    body.push(STOP);
    body.extend([JUMPDEST, STOP].repeat(299));
    body.extend([JUMPDEST, PUSH1, 36, CALLDATALOAD, PUSH0, SSTORE, STOP]);
    code.extend([label(start + body.len(), true), vec![JUMPI]].concat());
    code.extend([body, vec![JUMPDEST, PUSH0, PUSH0, REVERT]].concat());
    // Nothing shows that the compiler checks parameters, so the word that the run did not see stays open.
    assert_eq!(types(&code), "uint256 ?");
}

#[test]
fn only_the_decoder_of_vyper_accepts_a_single_size() {
    // storage[0] = x; if (calldatasize ^ 68) revert
    let source = [PUSH1, 4, CALLDATALOAD, PUSH0, SSTORE];
    let mut exact = vec![PUSH1, 68, CALLDATASIZE, XOR];
    let of_solc = [&source[..], &exact, &[PUSH1, 0, JUMPI]].concat();
    assert_eq!(types(&solc(&of_solc)), "uint256");
    exact.extend([PUSH2, FAIL[0], FAIL[1], JUMPI]);
    assert_eq!(
        old_vyper_function(&[&exact, &checked(4, 160)]),
        "address uint256"
    );
    assert_eq!(
        old_vyper_function(&[&[PUSH0, SLOAD, POP], &exact, &checked(4, 160)]),
        "address"
    );
}

/// `pragma abicoder v1; function f(T x) external pure returns (bool)`, solc 0.8.28 with the optimizer: `return x != 0`
/// with a `uint256`, and `return x` with a `bool`. The code is the same, except for the selector and the metadata.
#[test]
fn a_function_in_front_of_its_jump_does_not_show_a_flag() {
    let number = "6080604052348015600e575f5ffd5b50600436106026575f3560e01c8063b3de648b14602a575b5f5ffd5b604460048036036020811015603d575f5ffd5b5035151590565b604080519115158252519081900360200190f3fea26469706673582212200507e0f5fb9fb19783336cd73adeddd2f3e6a991592b2f49a1104362e7d0894764736f6c634300081c0033";
    let flag = "6080604052348015600e575f5ffd5b50600436106026575f3560e01c806398c3a6c114602a575b5f5ffd5b604460048036036020811015603d575f5ffd5b5035151590565b604080519115158252519081900360200190f3fea26469706673582212208d16b46050fdd93c146f3dcc3377267aa5ba16460f6af6f3978fe3a2315c8be064736f6c634300081c0033";
    for (code, selector) in [(number, "0xb3de648b"), (flag, "0x98c3a6c1")] {
        let code = hex::decode(code).expect("hex");
        assert_eq!(
            types_of(&code, &[selector.to_string()]),
            ["?"],
            "{selector}"
        );
    }
    // Up to 0.8.1 the function stays behind its jump, and the code shows which one it is.
    let number = "6080604052348015600f57600080fd5b506004361060285760003560e01c8063b3de648b14602d575b600080fd5b604760048036036020811015604157600080fd5b5035605b565b604080519115158252519081900360200190f35b15159056fea264697066735822122070c9856cb754ab51f2ee3fd239ffa1a4432d36fad454af2f166c0a8c1620b1eb64736f6c63430008010033";
    let flag = "6080604052348015600f57600080fd5b506004361060285760003560e01c806398c3a6c114602d575b600080fd5b604960048036036020811015604157600080fd5b50351515605d565b604080519115158252519081900360200190f35b9056fea2646970667358221220847e8ffc2482ce6f68fac20ecc9626e420b532046420626309028afe47dd792d64736f6c63430008010033";
    for (code, selector, expected) in [
        (number, "0xb3de648b", "uint256"),
        (flag, "0x98c3a6c1", "bool"),
    ] {
        let code = hex::decode(code).expect("hex");
        assert_eq!(
            types_of(&code, &[selector.to_string()]),
            [expected],
            "{selector}"
        );
    }
}

#[test]
fn many_offsets_inside_of_offsets_are_counted_once() {
    // if (calldatasize < 0xff04) revert, then each parameter is an offset to offsets that are followed.
    let mut body = vec![PUSH2, 0xff, 4, CALLDATASIZE, LT];
    reject_if_set(&mut body);
    for parameter in 0..40 {
        let [high, low] = (4 + 32 * parameter as u16).to_be_bytes();
        body.extend([PUSH2, high, low, CALLDATALOAD, PUSH1, 4, ADD]);
        for member in 0..10 {
            body.extend([DUP1, DUP1, PUSH1, 32 * (member % 7), ADD, CALLDATALOAD]);
            body.extend([ADD, CALLDATALOAD, POP]);
        }
        body.push(POP);
    }
    let start = Instant::now();
    let code = dispatch(0, &body);
    for _ in 0..20 {
        types(&code);
    }
    assert!(
        cpu_time(start) < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_number_below_a_limit_is_no_enum_of_vyper() {
    // if (value >= 100) revert, and a checked address, so that parameters are known to be checked
    let program = |is_wide: bool| {
        let [a, b, c, d] = SELECTOR;
        let label_len = label(0, is_wide).len();
        let mut code = vec![PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH4, a, b, c, d, EQ];
        code.extend(label(code.len() + label_len + 2, is_wide));
        code.extend([JUMPI, STOP, JUMPDEST]);
        for condition in [
            &[PUSH1, 100, PUSH1, 4, CALLDATALOAD, LT, ISZERO][..],
            &[PUSH1, 36, CALLDATALOAD, PUSH1, 160, SHR],
        ] {
            code.extend(condition);
            code.push(ISZERO);
            code.extend(label(code.len() + label_len + 4, is_wide));
            code.extend([JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
        }
        code.push(STOP);
        code
    };
    // Vyper pushes two bytes for each label.
    assert_eq!(types(&program(true)), "uint256 address");
    // Solar shortens them. Without its optimizer, this is how it checks an enum.
    assert_eq!(types(&program(false)), "? address");
}

#[test]
fn truncated_programs_do_not_panic() {
    let rows = matrix();
    for row in rows.step_by(8) {
        let code = hex::decode(row.rsplit(' ').next().expect("columns")).expect("hex");
        for len in (0..code.len()).step_by(197) {
            types_of(
                &code[..len],
                &["0xaabbccdd".to_string(), "0x".to_string()][..1],
            );
        }
    }
}

/// CPU time of this thread, which other processes do not change. Elsewhere than on Linux, wall time.
fn cpu_time(start: Instant) -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let nanos = stat.split(' ').next().and_then(|n| n.parse().ok());
    nanos.map_or_else(|| start.elapsed(), Duration::from_nanos)
}

/// Every program makes single steps expensive, in a loop, for as many functions as fit.
#[test]
fn expensive_steps_are_bounded() {
    let fill = |head: &[u8], piece: &[u8]| {
        let mut code = [head, &piece.repeat((24_000 - head.len()) / piece.len())].concat();
        code.extend([PUSH1, 0, JUMP]);
        code
    };
    let wide = [&[JUMPDEST, PUSH0][..], &[DUP1; 1000]].concat();
    let free_pointer = [PUSH1, 0x80, PUSH1, 0x40, MSTORE];
    let elements = [&free_pointer[..], &[JUMPDEST], &copy_list(), &[PUSH1, LIST]].concat();
    let programs = [
        // States with a full stack that split at every branch.
        (
            "branches",
            fill(&wide, &[PUSH0, CALLDATALOAD, PUSH1, 0, JUMPI]),
        ),
        ("jump targets", fill(&wide, &[JUMPDEST])),
        ("powers", fill(&[JUMPDEST], &[PUSH0, NOT, DUP1, EXP, POP])),
        (
            "copies",
            fill(
                &[JUMPDEST],
                &[PUSH2, 0xff, 0xff, PUSH1, 4, PUSH0, CALLDATACOPY],
            ),
        ),
        // New words of the calldata, each compared with all known ones.
        (
            "words",
            fill(
                &[JUMPDEST, PUSH1, 4],
                &[PUSH1, 32, 0x01, DUP1, CALLDATALOAD, POP],
            ),
        ),
        // Each looks for sums in the memory.
        (
            "logs",
            fill(
                &[JUMPDEST, PUSH1, 4, CALLDATALOAD, PUSH0, SLOAD, ADD],
                &[
                    &[DUP1; 8][..],
                    &[PUSH2, 0xff, 0xff, PUSH0, LOG4],
                    &[DUP1, PUSH0, MSTORE],
                ]
                .concat(),
            ),
        ),
        // The same for elements in memory, whose stores are compared with each other too.
        (
            "elements",
            fill(&elements, &[PUSH1, 32, ADD, DUP1, MLOAD, PUSH0, MSTORE]),
        ),
    ];
    let selectors: Vec<_> = (0..400).map(|i| format!("0x{i:08x}")).collect();
    for (name, code) in programs {
        let analysis = analyze_bytecode(&[STOP]).0;
        let start = Instant::now();
        let before = cpu_time(start);
        types_with(analysis, &code, &selectors);
        let taken = cpu_time(start).saturating_sub(before);
        println!("{name}: {taken:?}");
        assert!(taken < Duration::from_secs(10), "{name} took {taken:?}");
    }
}
