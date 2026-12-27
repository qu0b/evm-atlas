//! A declared storage layout is a claim about every state that the contract can reach. Random contracts are run
//! here from empty storage on, and whatever they store has to be a value of the variable that was declared there,
//! whatever they hash to find an element has to be a key of the mapping.
//!
//! Each slot has one role, as with compilers: variables, a mapping, or an array. What is stored in it, and which
//! keys are used, is computed in any way.

#[expect(
    dead_code,
    reason = "only its numbers are needed, `execution` runs whole contracts"
)]
#[path = "common/evm.rs"]
mod evm;

use evm::{Rng, Word, compute};
use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::opcode::decode_opcode;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tiny_keccak::{Hasher, Keccak};

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const SIGNEXTEND: u8 = 0x0b;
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
const SAR: u8 = 0x1d;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const TIMESTAMP: u8 = 0x42;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

const SELECTOR: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
const SLOTS: usize = 4;
const PROGRAMS: u64 = 2_000;
const THREADS: u64 = 4;
const HISTORIES: usize = 4;
const CALLS: usize = 8;

fn pow2(bits: usize) -> Word {
    compute(SHL, &[Word::from(bits as u64), Word::from(1)]).unwrap()
}

/// The lowest `bytes` bytes.
fn mask(bytes: usize) -> Word {
    compute(SUB, &[pow2(8 * bytes), Word::from(1)]).unwrap()
}

fn not(word: Word) -> Word {
    compute(NOT, &[word]).unwrap()
}

/// Numbers around the limits of types.
fn interesting(rng: &mut Rng) -> Word {
    let bytes = rng.below(32);
    match rng.below(7) {
        0 => pow2(8 * bytes),
        1 => mask(bytes),
        2 => not(mask(bytes)),
        3 => Word::from(rng.pick(&[0, 1, 2, 3, 5, 31, 32, 64])),
        4 => Word::from(rng.below(256) as u64),
        5 => Word::MAX,
        _ => Word::from_bytes(&(0..32).map(|_| rng.next() as u8).collect::<Vec<_>>()),
    }
}

#[derive(Clone, Copy)]
enum Role {
    Variables,
    /// Only literals are stored in it.
    Literals,
    Mapping,
    /// A mapping of mappings.
    Nested,
    Array,
}

/// Writes one function. `height` words are on the stack, the lowest `locals` of them are kept.
struct Writer {
    code: Vec<u8>,
    /// Where two paths meet that leave a value each.
    merges: BTreeSet<usize>,
    height: usize,
    locals: usize,
    roles: [Role; SLOTS],
    rng: Rng,
}

impl Writer {
    /// Instructions without an immediate.
    fn op(&mut self, ops: &[u8]) {
        for &byte in ops {
            let op = decode_opcode(byte);
            self.height = self.height + usize::from(op.outputs) - usize::from(op.inputs);
            self.code.push(byte);
        }
    }

    fn push(&mut self, word: Word) {
        let bytes = word.bytes();
        let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        self.op(&[0x5f + (32 - zeros) as u8]);
        self.code.extend(&bytes[zeros..]);
    }

    fn number(&mut self, n: usize) {
        self.push(Word::from(n as u64));
    }

    /// Room for the address of a jump, to be passed to `land`.
    fn jump(&mut self, op: u8) -> usize {
        self.op(&[0x61]);
        self.code.extend([0, 0]);
        self.op(&[op]);
        self.code.len() - 3
    }

    fn land(&mut self, from: usize) {
        let here = (self.code.len() as u16).to_be_bytes();
        self.code[from..from + 2].copy_from_slice(&here);
        self.op(&[JUMPDEST]);
    }

    fn source(&mut self) {
        match self.rng.below(12) {
            0 => {
                let word = interesting(&mut self.rng);
                self.push(word);
            }
            1..=3 => {
                let at = 4 + 32 * self.rng.below(4);
                self.number(at);
                self.op(&[CALLDATALOAD]);
            }
            4 | 5 => {
                self.location();
                self.op(&[SLOAD]);
            }
            6 => {
                let op = self.rng.pick(&[CALLER, TIMESTAMP]);
                self.op(&[op]);
            }
            // What another contract returns.
            7 => {
                self.number(32);
                self.number(0);
                self.op(&[DUP1, DUP1, CALLER, GAS, STATICCALL, POP]);
                self.number(0);
                self.op(&[MLOAD]);
                let bytes = self.size();
                self.clean(bytes);
            }
            _ => {
                let local = self.rng.below(self.locals.max(1));
                if local < self.locals && self.height - local <= 16 {
                    self.op(&[DUP1 + (self.height - local - 1) as u8]);
                } else {
                    self.op(&[CALLER]);
                }
            }
        }
    }

    /// Clears all but some bytes of the word on top, in one of the ways that compilers use.
    fn clean(&mut self, bytes: usize) {
        match self.rng.below(6) {
            0..=2 => {
                self.push(mask(bytes));
                self.op(&[AND]);
            }
            3 => {
                self.number(256 - 8 * bytes);
                self.op(&[SHL]);
                self.number(256 - 8 * bytes);
                let op = self.rng.pick(&[SHR, SHR, SAR]);
                self.op(&[op]);
            }
            4 => self.op(&[ISZERO, ISZERO]),
            _ => {
                self.number(bytes - 1);
                self.op(&[SIGNEXTEND]);
            }
        }
    }

    /// Moves the word on top to the higher or the lower end.
    fn shift(&mut self, bytes: usize, is_up: bool) {
        if self.rng.below(2) == 0 {
            self.number(8 * bytes);
            self.op(&[if is_up { SHL } else { SHR }]);
        } else {
            // Before Constantinople, a division was the shift.
            self.push(pow2(8 * bytes));
            self.op(if is_up { &[MUL] } else { &[SWAP1, DIV] });
        }
    }

    fn size(&mut self) -> usize {
        self.rng.pick(&[1, 1, 2, 4, 8, 12, 16, 20, 20, 31])
    }

    fn value(&mut self, depth: usize) {
        if depth > 3 || self.code.len() > 3_000 {
            return self.source();
        }
        match self.rng.below(14) {
            0..=3 => self.source(),
            4..=6 => {
                self.value(depth + 1);
                let bytes = self.size();
                self.clean(bytes);
            }
            7 => {
                self.value(depth + 1);
                let (bytes, is_up) = (self.size(), self.rng.below(2) == 0);
                self.shift(bytes, is_up);
            }
            8 => {
                self.value(depth + 1);
                let at = self.rng.below(33);
                self.number(at);
                self.op(&[BYTE]);
            }
            9 => {
                self.value(depth + 1);
                self.op(&[ISZERO]);
            }
            10 => {
                self.value(depth + 1);
                self.value(depth + 1);
                let ops = [ADD, SUB, MUL, AND, OR, XOR, LT, GT, SLT, EQ];
                let op = self.rng.pick(&ops);
                self.op(&[op]);
            }
            // condition ? a : b
            11 | 12 => {
                self.condition();
                let other = self.jump(JUMPI);
                self.value(depth + 1);
                let end = self.jump(JUMP);
                self.height -= 1;
                self.land(other);
                self.value(depth + 1);
                self.merges.insert(self.code.len());
                self.land(end);
                let bytes = self.size();
                self.clean(bytes);
            }
            // Through memory, as if there was no room on the stack.
            _ => {
                self.value(depth + 1);
                let at = 0x80 + 32 * self.rng.below(3);
                self.number(at);
                self.op(&[MSTORE]);
                self.number(at);
                self.op(&[MLOAD]);
            }
        }
    }

    fn condition(&mut self) {
        match self.rng.below(3) {
            0 => self.op(&[TIMESTAMP]),
            1 => {
                self.number(4 + 32 * 5);
                self.op(&[CALLDATALOAD]);
            }
            _ => {
                self.source();
                let limit = interesting(&mut self.rng);
                self.push(limit);
                let op = self.rng.pick(&[LT, GT, EQ]);
                self.op(&[op]);
            }
        }
    }

    /// `keccak256(word on top . slot)`
    fn element(&mut self) {
        // slot, key
        self.number(0);
        self.op(&[MSTORE]);
        self.number(32);
        self.op(&[MSTORE]);
        self.number(64);
        self.number(0);
        self.op(&[KECCAK256]);
    }

    /// Leaves the address of a word in storage on the stack.
    fn location(&mut self) {
        let slot = self.rng.below(SLOTS);
        self.location_in(slot);
    }

    /// The address of a word that anything may be stored in.
    fn target(&mut self) -> bool {
        let slot = self.rng.below(SLOTS);
        self.location_in(slot);
        matches!(self.roles[slot], Role::Literals)
    }

    fn location_in(&mut self, slot: usize) {
        self.number(slot);
        let role = self.roles[slot];
        match role {
            Role::Variables | Role::Literals => return,
            Role::Mapping | Role::Nested => {
                for _ in 0..1 + usize::from(matches!(role, Role::Nested)) {
                    self.value(3);
                    if self.rng.below(2) == 0 {
                        let bytes = self.size();
                        self.clean(bytes);
                    }
                    self.element();
                }
            }
            Role::Array => {
                self.number(0);
                self.op(&[MSTORE]);
                self.number(32);
                self.number(0);
                self.op(&[KECCAK256]);
                self.number(4 + 32 * 4);
                self.op(&[CALLDATALOAD]);
                self.number(7);
                self.op(&[AND, ADD]);
            }
        }
        // A member of a struct.
        if self.rng.below(4) == 0 {
            self.number(1);
            self.op(&[ADD]);
        }
    }

    /// Writes some bytes of a word and keeps the others: `s = s & ~(mask << at) | (value & mask) << at`
    fn packed_store(&mut self) {
        let bytes = self.size();
        let at = self.rng.pick(&[0, 0, 1, 8, 16, 20]).min(32 - bytes);
        if self.target() {
            return self.op(&[POP]);
        }
        self.op(&[DUP1, SLOAD]);
        let kept = not(compute(SHL, &[Word::from(8 * at as u64), mask(bytes)]).unwrap());
        self.push(kept);
        self.op(&[AND]);
        self.value(1);
        self.push(mask(bytes));
        self.op(&[AND]);
        if at > 0 {
            self.shift(at, true);
        }
        self.op(&[OR, SWAP1, SSTORE]);
    }

    /// Writes several values at once, as solc does with a struct: `s = a & 0xffff | 2 << 16 | (b & 0xff) << 32`
    fn struct_store(&mut self) {
        if self.target() {
            return self.op(&[POP]);
        }
        self.number(0);
        let mut at = 0;
        while at < 32 {
            let bytes = self.size().min(32 - at);
            match self.rng.below(5) {
                // This member is zero.
                0 => {}
                1 | 2 => {
                    let member = [interesting(&mut self.rng), mask(bytes)];
                    let member = compute(AND, &member).unwrap();
                    let shifted = compute(SHL, &[Word::from(8 * at as u64), member]);
                    self.push(shifted.unwrap());
                    self.op(&[OR]);
                }
                _ => {
                    self.value(2);
                    self.push(mask(bytes));
                    self.op(&[AND]);
                    if at > 0 {
                        self.shift(at, true);
                    }
                    self.op(&[OR]);
                }
            }
            at += bytes;
        }
        self.op(&[SWAP1, SSTORE]);
    }

    /// Reads some bytes of a word, and does something with them that does not matter.
    fn use_part(&mut self) {
        self.location();
        self.op(&[SLOAD]);
        let bytes = self.size();
        let at = self.rng.pick(&[0, 0, 1, 8, 16, 20]).min(32 - bytes);
        if at > 0 {
            self.shift(at, false);
        }
        self.clean(bytes);
        match self.rng.below(3) {
            0 => {
                let skip = self.jump(JUMPI);
                self.op(&[JUMPDEST]);
                self.land(skip);
            }
            1 => {
                self.number(5);
                self.op(&[LT, POP]);
            }
            _ => {
                self.number(0x80);
                self.op(&[MSTORE]);
            }
        }
    }

    /// What tells texts from other variables: `length = s & 1 ? s >> 1 : s >> 1 & 0x7f`
    fn use_length(&mut self) {
        let Some(slot) = (self.roles.iter()).position(|role| matches!(role, Role::Literals)) else {
            return;
        };
        self.location_in(slot);
        self.op(&[SLOAD, DUP1]);
        self.number(1);
        self.op(&[SHR, DUP2]);
        self.number(1);
        self.op(&[AND]);
        let long = self.jump(JUMPI);
        self.number(0x7f);
        self.op(&[AND]);
        self.land(long);
        self.number(0x80);
        self.op(&[MSTORE, POP]);
    }

    /// require(local == clean(local))
    fn check(&mut self) {
        if self.locals == 0 {
            return;
        }
        let local = self.rng.below(self.locals);
        let dup = |writer: &Self| DUP1 + (writer.height - local - 1) as u8;
        self.op(&[dup(self)]);
        let bytes = self.size();
        self.clean(bytes);
        self.op(&[dup(self), EQ]);
        let pass = self.jump(JUMPI);
        if self.rng.below(4) > 0 {
            self.number(0);
            self.op(&[DUP1, REVERT]);
        }
        self.land(pass);
    }

    fn statement(&mut self) {
        match self.rng.below(14) {
            0..=3 => {
                if self.target() {
                    let word = match self.rng.below(3) {
                        // A text of three bytes, or the length of a long one.
                        0 => compute(OR, &[pow2(8 * 29), Word::from(6)]).unwrap(),
                        1 => Word::from(0x81),
                        _ => interesting(&mut self.rng),
                    };
                    self.push(word);
                } else {
                    self.value(0);
                }
                self.op(&[SWAP1, SSTORE]);
            }
            4..=6 => self.packed_store(),
            7..=9 => self.use_part(),
            10 => self.use_length(),
            11 | 12 => self.struct_store(),
            _ => self.check(),
        }
    }
}

/// What names the compiler, since the engine asks for it: none, solc 0.8.28, and Solar 0.3.1.
const COMPILERS: [&str; 3] = ["", "64736f6c634300081c0033", "65736f6c6172430003010034"];

struct Program {
    code: Vec<u8>,
    merges: BTreeSet<usize>,
}

/// A contract with one function, in the manner of solc.
fn program(seed: u64) -> Program {
    let mut rng = Rng::new(seed);
    let roles = std::array::from_fn(|_| {
        rng.pick(&[
            Role::Variables,
            Role::Variables,
            Role::Literals,
            Role::Mapping,
            Role::Nested,
            Role::Array,
        ])
    });
    let mut writer = Writer {
        code: Vec::new(),
        merges: BTreeSet::new(),
        height: 0,
        locals: 0,
        roles,
        rng,
    };
    writer.number(0x80);
    writer.number(0x40);
    writer.op(&[MSTORE]);
    writer.number(0);
    writer.op(&[CALLDATALOAD]);
    writer.number(224);
    writer.op(&[SHR]);
    writer.push(Word::from_bytes(&SELECTOR));
    writer.op(&[EQ]);
    let body = writer.jump(JUMPI);
    writer.number(0);
    writer.op(&[DUP1, REVERT]);
    writer.land(body);
    for _ in 0..writer.rng.below(3) {
        writer.value(1);
        writer.locals += 1;
    }
    for _ in 0..2 + writer.rng.below(5) {
        writer.statement();
    }
    writer.code.push(0x00);
    let (mut code, merges) = (writer.code, writer.merges);
    let compiler = writer.rng.pick(&COMPILERS);
    if !compiler.is_empty() {
        let hash = "11".repeat(32);
        let metadata = format!("fea2646970667358221220{hash}{compiler}");
        code.extend(hex::decode(metadata).unwrap());
    }
    Program { code, merges }
}

/// What the code shows about how many variables are in a word.
#[derive(Clone, Copy, Default)]
struct Origin {
    /// It was put together from literals and from words in storage only. solc writes `S(1, 2)` and copies a
    /// whole slot like this, so there can be more in it than what is declared.
    is_open: bool,
    /// A part of it came from another contract, or from one of two paths. The engine cannot tell where, and
    /// takes its bytes for any number of variables.
    is_unknown: bool,
}

/// The storage of a contract, and what was hashed to find places in it.
#[derive(Clone, Default)]
struct State {
    storage: BTreeMap<[u8; 32], (Word, Origin)>,
    hashed: HashMap<Word, Vec<u8>>,
}

fn small(word: Word) -> Option<usize> {
    let bytes = word.bytes();
    let is_small = bytes[..29].iter().all(|&byte| byte == 0);
    is_small.then(|| (bytes[29..].iter()).fold(0, |n, &byte| n << 8 | usize::from(byte)))
}

fn keccak(data: &[u8]) -> Word {
    let mut hash = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut hash);
    Word::from_bytes(&hash)
}

/// The state after a call, or `None` if it fails.
fn run(program: &Program, input: &[u8], mut state: State, rng: &mut Rng) -> Option<State> {
    let Program { code, merges } = program;
    let (mut pc, mut stack, mut memory) = (0, Vec::<(Word, Origin)>::new(), vec![0; 0x200]);
    let mut spilled = BTreeMap::new();
    let now = interesting(rng);
    let caller = compute(AND, &[interesting(rng), mask(20)]).unwrap();
    loop {
        let op = decode_opcode(code[pc]);
        let next = pc + 1 + usize::from(op.immediate_len);
        let base = stack.len().checked_sub(op.inputs.into()).expect("operands");
        if op.is_dup() {
            stack.push(stack[base]);
        } else if op.is_swap() {
            let top = stack.len() - 1;
            stack.swap(base, top);
        } else {
            let (x, known): (Vec<_>, Vec<_>) = stack.split_off(base).into_iter().rev().unzip();
            let all = Origin {
                is_open: known.iter().all(|origin| origin.is_open),
                is_unknown: known.iter().any(|origin| origin.is_unknown),
            };
            let stored = || state.storage.get(&x[0].bytes()).copied();
            let origin = match op.byte {
                CALLER | TIMESTAMP | GAS | CALLDATALOAD => Origin::default(),
                MLOAD => spilled.get(&x[0]).copied().unwrap_or(all),
                SLOAD => Origin {
                    is_open: true,
                    is_unknown: stored().is_some_and(|(_, o)| o.is_open || o.is_unknown),
                },
                _ => all,
            };
            let at = |word: Word| small(word).expect("a small number");
            let result = match op.byte {
                0x00 => return Some(state),
                REVERT => return None,
                0x5f..=0x7f => Word::from_bytes(&code[pc + 1..next]),
                JUMP | JUMPI => {
                    if op.byte == JUMP || x[1] != Word::default() {
                        pc = at(x[0]);
                        assert_eq!(code[pc], JUMPDEST);
                        continue;
                    }
                    Word::default()
                }
                CALLER => caller,
                TIMESTAMP => now,
                GAS => Word::from(1 << 30),
                CALLDATALOAD => Word::from_bytes(&input[at(x[0])..at(x[0]) + 32]),
                SLOAD => stored().map_or_else(Word::default, |(word, _)| word),
                SSTORE => {
                    state.storage.insert(x[0].bytes(), (x[1], known[1]));
                    Word::default()
                }
                KECCAK256 => {
                    let data = memory[at(x[0])..at(x[0]) + at(x[1])].to_vec();
                    let hash = keccak(&data);
                    state.hashed.insert(hash, data);
                    hash
                }
                MLOAD => Word::from_bytes(&memory[at(x[0])..at(x[0]) + 32]),
                MSTORE => {
                    spilled.insert(x[0], known[1]);
                    memory[at(x[0])..at(x[0]) + 32].copy_from_slice(&x[1].bytes());
                    Word::default()
                }
                STATICCALL => {
                    let unknown = Origin {
                        is_open: false,
                        is_unknown: true,
                    };
                    spilled.insert(x[4], unknown);
                    memory[at(x[4])..at(x[4]) + 32].copy_from_slice(&interesting(rng).bytes());
                    Word::from(1)
                }
                POP | JUMPDEST => Word::default(),
                byte => compute(byte, &x).expect("an opcode of this test"),
            };
            // Zero adds nothing to a word. If a part is zero in every run, such as `(caller & 0xff) >> 160`, then
            // the engine knows that too, and the word is one literal.
            let origin = Origin {
                is_open: origin.is_open || result == Word::default(),
                ..origin
            };
            stack.extend((op.outputs > 0).then_some((result, origin)));
        }
        if merges.contains(&pc)
            && let Some((_, origin)) = stack.last_mut()
        {
            origin.is_unknown = true;
        }
        pc = next;
    }
}

#[derive(Debug, Clone)]
enum Type {
    Value(String),
    Text,
    Mapping(String, Box<Type>),
    Array(Box<Type>),
    Struct(Vec<Variable>),
}

#[derive(Debug, Clone)]
struct Variable {
    slot: usize,
    byte: usize,
    ty: Type,
}

fn size(name: &str) -> usize {
    let digits = name.trim_start_matches(|c: char| c.is_ascii_lowercase());
    match name {
        "bool" => 1,
        "address" => 20,
        _ if name.starts_with("bytes") => digits.parse().unwrap(),
        _ => digits.parse::<usize>().unwrap() / 8,
    }
}

fn parse_type(text: &str, structs: &HashMap<String, Vec<Variable>>) -> Type {
    if let Some(element) = text.strip_suffix("[]") {
        Type::Array(Box::new(parse_type(element, structs)))
    } else if let Some(inner) = text.strip_prefix("mapping(") {
        let (key, value) = inner.strip_suffix(')').unwrap().split_once(" => ").unwrap();
        Type::Mapping(key.to_string(), Box::new(parse_type(value, structs)))
    } else if text == "string" {
        Type::Text
    } else if let Some(members) = structs.get(text) {
        Type::Struct(members.clone())
    } else {
        Type::Value(text.to_string())
    }
}

/// The variables of the skeleton. Their names say where they are.
fn declared(code: &[u8]) -> Vec<Variable> {
    let none = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(code, &analyze_bytecode(code).0, &none, &none);
    let mut structs = HashMap::new();
    let (mut variables, mut members) = (Vec::new(), Vec::new());
    let mut open = None;
    let lines = (skeleton.lines().map(str::trim))
        .skip_while(|line| *line != "// --- Recovered Storage Slots ---")
        .take_while(|line| !line.is_empty());
    for line in lines {
        let line = line.split("//").next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("struct ") {
            open = name.strip_suffix(" {").map(str::to_string);
        } else if line == "}" {
            structs.insert(open.take().unwrap(), std::mem::take(&mut members));
        } else {
            let line = line.split(" = ").next().unwrap();
            let (rest, name) = line.trim_end_matches(';').rsplit_once(' ').unwrap();
            let ty = (rest.trim_end_matches(" internal")).trim_end_matches(" private");
            if ty.ends_with("constant") {
                continue; // a hashed slot
            }
            let place = name.trim_start_matches("mapping_");
            let place = (place.trim_start_matches("slot_")).trim_start_matches("word_");
            let (slot, byte) = if let Some(gap) = name.strip_prefix("__gap_") {
                let Some(place) = gap.split_once('_') else {
                    continue; // whole slots
                };
                place
            } else {
                place.split_once("_byte_").unwrap_or((place, "0"))
            };
            let variable = Variable {
                slot: usize::from_str_radix(slot, 16).unwrap(),
                byte: byte.parse().unwrap(),
                ty: parse_type(ty, &structs),
            };
            if open.is_some() {
                members.push(variable);
            } else {
                variables.push(variable);
            }
        }
    }
    variables
}

/// Whether `word` is a value of the type, as it is on the stack.
fn fits(name: &str, word: Word) -> bool {
    let bytes = size(name);
    if name == "bool" {
        word < Word::from(2)
    } else if name.starts_with("int") {
        compute(SIGNEXTEND, &[Word::from(bytes as u64 - 1), word]) == Some(word)
    } else if name.starts_with("bytes") {
        compute(AND, &[word, mask(32 - bytes)]) == Some(Word::default())
    } else {
        bytes == 32 || word < pow2(8 * bytes)
    }
}

/// Why `word` is not what these variables leave in the slot number `slot` of theirs.
fn refute(variables: &[Variable], slot: usize, word: Word, origin: Origin) -> Option<String> {
    let bytes = word.bytes();
    let mut free = [true; 32];
    let mut is_declared = false;
    for variable in variables.iter().filter(|variable| variable.slot == slot) {
        is_declared = true;
        match &variable.ty {
            Type::Value(name) => {
                let place = variable.byte..variable.byte + size(name);
                free[place.clone()].fill(false);
                if name == "bool" && bytes[31 - place.start] > 1 && !origin.is_unknown {
                    return Some("no bool".to_string());
                }
            }
            Type::Text => {
                let len = usize::from(bytes[31]);
                let is_short = len % 2 == 0 && len < 64;
                let is_text = len % 2 == 1 || is_short && bytes[len / 2..31] == [0; 31][len / 2..];
                return (!is_text).then(|| "no text".to_string());
            }
            Type::Struct(members) => return refute(members, 0, word, origin),
            Type::Mapping(..) | Type::Array(_) => return None,
        }
    }
    let is_more = (free.iter().zip(bytes.iter().rev())).any(|(&free, &byte)| free && byte > 0);
    let is_clear = !origin.is_open && !origin.is_unknown;
    (is_declared && is_more && is_clear).then(|| "more than was declared".to_string())
}

/// What is at `address`: some variables, and the number of the slot from the first one of them.
/// `None` if nothing is claimed about it, and why a key is none if one is not.
fn find(
    address: Word,
    variables: &[Variable],
    state: &State,
) -> Result<Option<(Vec<Variable>, usize)>, String> {
    if let Some(slot) = small(address) {
        return Ok(Some((variables.to_vec(), slot)));
    }
    let found = (0..9).find_map(|offset| {
        let start = compute(SUB, &[address, Word::from(offset)])?;
        Some((state.hashed.get(&start)?, offset as usize))
    });
    let Some((data, offset)) = found else {
        return Ok(None);
    };
    let (key, slot) = data.split_at(data.len() - 32);
    let Some((outer, at)) = find(Word::from_bytes(slot), variables, state)? else {
        return Ok(None);
    };
    let ty = outer.iter().find_map(|variable| match &variable.ty {
        Type::Struct(members) if variable.slot == at => {
            (members.first().filter(|member| member.slot == 0)).map(|member| &member.ty)
        }
        ty => (variable.slot == at).then_some(ty),
    });
    let element = match ty {
        Some(Type::Mapping(name, value)) if key.len() == 32 => {
            if name != "string" && !fits(name, Word::from_bytes(key)) {
                return Err(format!("no key: {}", hex::encode(key)));
            }
            value
        }
        Some(Type::Array(element)) if key.is_empty() => element,
        _ => return Ok(None),
    };
    // Where an element of an array starts is not known, unless each one takes a slot.
    Ok(match &**element {
        Type::Struct(_) if key.is_empty() => None,
        Type::Value(name) if key.is_empty() && size(name) <= 16 => None,
        Type::Struct(members) => Some((members.clone(), offset)),
        ty => {
            let variable = Variable {
                slot: 0,
                byte: 0,
                ty: ty.clone(),
            };
            let index = if key.is_empty() { 0 } else { offset };
            Some((vec![variable], index))
        }
    })
}

/// The number of claims that a run could refute, and why one of them is wrong.
fn judge(variables: &[Variable], state: &State) -> (usize, Option<String>) {
    let mut judged = 0;
    for data in state.hashed.values() {
        // Finds the element, to look at the key.
        if let Err(why) = find(keccak(data), variables, state) {
            return (judged, Some(why));
        }
    }
    for (address, &(word, origin)) in &state.storage {
        let address = Word::from_bytes(address);
        if let Ok(Some((variables, slot))) = find(address, variables, state) {
            let is_whole =
                |variable: &Variable| matches!(&variable.ty, Type::Value(name) if size(name) == 32);
            let is_claim = |variable: &Variable| variable.slot == slot && !is_whole(variable);
            judged += usize::from(variables.iter().any(is_claim));
            if let Some(why) = refute(&variables, slot, word, origin) {
                let place = hex::encode(address.bytes());
                let word = hex::encode(word.bytes());
                return (judged, Some(format!("{why}: {word} at {place}")));
            }
        }
    }
    (judged, None)
}

/// Whether anything narrower than a word was declared and seen in a run, and what refutes it.
fn claim(seed: u64) -> (bool, Option<String>) {
    let program = program(seed);
    let variables = declared(&program.code);
    let mut rng = Rng::new(!seed);
    let mut is_judged = false;
    for _ in 0..HISTORIES {
        let mut state = State::default();
        for _ in 0..CALLS {
            let mut input = SELECTOR.to_vec();
            input.extend((0..12).flat_map(|_| interesting(&mut rng).bytes()));
            let Some(next) = run(&program, &input, state.clone(), &mut rng) else {
                continue;
            };
            state = next;
            let (judged, refuted) = judge(&variables, &state);
            is_judged |= judged > 0;
            if refuted.is_some() {
                return (is_judged, refuted);
            }
        }
    }
    (is_judged, None)
}

#[test]
fn every_state_has_the_declared_types() {
    let programs = std::env::var("PROGRAMS").map_or(PROGRAMS, |n| n.parse().unwrap());
    let run = |thread: u64| {
        let seeds = (thread..programs).step_by(THREADS as usize);
        seeds.map(|seed| (seed, claim(seed))).collect::<Vec<_>>()
    };
    let claims: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS).map(|n| scope.spawn(move || run(n))).collect();
        (threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap()))
        .collect()
    });
    let judged = claims
        .iter()
        .filter(|(_, (is_judged, _))| *is_judged)
        .count();
    let mut wrong: Vec<_> = (claims.into_iter())
        .filter_map(|(seed, (_, why))| Some((seed, why?)))
        .collect();
    wrong.sort_by_key(|(seed, _)| program(*seed).code.len());
    if let Some((seed, why)) = wrong.first() {
        let code = hex::encode(program(*seed).code);
        panic!(
            "{} of {programs} are wrong, such as {seed}, {why}: {code}",
            wrong.len()
        );
    }
    assert!(judged > programs as usize / 3, "only {judged}");
}

/// The declarations for a contract that runs `body`, without gaps and comments.
fn lines(body: &str) -> Vec<String> {
    // Free memory pointer, dispatcher, and the metadata of solc 0.8.28.
    let code =
        format!("60806040525f3560e01c6312345678146016575f80fd5b{body}00fea2646970667358221220");
    let mut code = hex::decode(code).unwrap();
    code.extend([0x11; 32]);
    code.extend([0x64, b's', b'o', b'l', b'c', 0x43, 0, 8, 28, 0, 0x33]);
    let (analysis, none) = (analyze_bytecode(&code).0, BTreeMap::new());
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    let lines = skeleton.lines().filter(|line| line.contains(" internal "));
    lines
        .map(|line| line.split(';').next().unwrap().trim().to_string())
        .collect()
}

#[test]
fn contradictions_are_not_declared() {
    let key = "5f52600160205260405f205450";
    let argument = |at: u8| format!("60{at:02x}35");
    let m = |key: &str| format!("mapping({key} => uint256) internal mapping_slot_1");
    // Keys: uint8, int16, and bytes4 arguments, and literals.
    let uint8 = format!("{}60ff16{key}", argument(4));
    let int16 = format!("{}60010b{key}", argument(36));
    let bytes4 = format!("{}60e01c60e01b{key}", argument(68));
    let literal = |word: &str| format!("{word}{key}");
    for (body, expected) in [
        (uint8.clone(), "uint8"),
        (uint8.clone() + &int16, "int16"),
        (uint8.clone() + &literal("60ff"), "uint8"),
        (uint8.clone() + &literal("610100"), "uint256"),
        (uint8.clone() + &literal("5f19"), "uint256"),
        (int16.clone() + &literal("5f19"), "int16"),
        // `int8(x) | 0xff..ff00..00`: only the lower bytes are those of the number.
        (
            format!("{}5f0b6bffffffffffffffffffffffff1917{key}", argument(4)),
            "uint256",
        ),
        (int16.clone() + &literal("618000"), "uint256"),
        (bytes4.clone(), "bytes4"),
        (bytes4.clone() + &literal("5f"), "bytes4"),
        (bytes4.clone() + &literal("6001"), "uint256"),
        (bytes4 + &uint8, "uint256"),
        // `uint16(x) << 8`
        (
            uint8 + &format!("{}61ffff1660081b{key}", argument(4)),
            "uint24",
        ),
    ] {
        assert_eq!(lines(&body), [m(expected)], "{body}");
    }

    // A read of the lowest byte, and what else is stored.
    let read = "5f5460ff16608052";
    let truth = "5f5460ff16601f575b";
    for (body, expected) in [
        (read.to_string(), "uint8"),
        (truth.to_string(), "bool"),
        (format!("{truth}60015f55"), "bool"),
        (format!("{truth}60025f55"), "uint8"),
    ] {
        let expected = format!("{expected} internal slot_0");
        assert_eq!(lines(&body), [expected], "{body}");
    }

    // `if (uint8(s >> 32) != 0) {}`, and `s = uint16(argument) | literal << 32`. If other bytes of `s` are kept,
    // the zeros in between can also be the high bytes of a `uint32`.
    let truth = "5f5460201c60ff166022575b";
    let kept = "5f546bffffffffffffffffffffffff1960401b1617";
    for (literal, flag) in [("01", "bool"), ("02", "uint8")] {
        for (others, number) in [("", "uint16"), (kept, "uint32")] {
            let body = format!("{truth}60043561ffff1664{literal}0000000017{others}5f55");
            let expected = [
                format!("{number} internal slot_0"),
                format!("{flag} internal slot_0_byte_4"),
            ];
            assert_eq!(lines(&body), expected, "{body}");
        }
    }
    // The literal right behind it is another variable, also if nothing reads the two: `s = s & ~0xffffff |
    // uint16(argument) | 2 << 16`. A word that nothing else is known of stays one.
    let stored = "60043561ffff166202000017";
    assert_eq!(
        lines(&format!("{stored}62ffffff195f5416175f55")),
        ["uint16 internal slot_0", "uint8 internal slot_0_byte_2",]
    );
    assert_eq!(lines(&format!("{stored}5f55")), ["uint256 internal slot_0"]);

    // A read of byte 16, and `caller`, which reaches into it, or `uint16(timestamp)`, which does not.
    let read = "5f5460801c60ff16608052";
    assert_eq!(lines(&format!("{read}335f55")), ["uint256 internal slot_0"]);
    assert_eq!(
        lines(&format!("{read}4261ffff165f55")),
        ["uint16 internal slot_0", "uint8 internal slot_0_byte_16"]
    );

    // A `bool` that is written next to other bytes, and then alone: `!!timestamp`, or `uint8(timestamp)`.
    let packed = "5f805460ff1916421515179055";
    for (stored, expected) in [("421515", "bool"), ("4260ff16", "uint8")] {
        let expected = format!("{expected} internal slot_0");
        assert_eq!(lines(&format!("{packed}{stored}5f55")), [expected]);
    }
    let packed = "5f5460ff60a01b191642151560a01b175f55";
    for (stored, expected) in [("421515", "bool"), ("4260ff16", "uint8")] {
        let expected = format!("{expected} internal slot_0_byte_20");
        assert_eq!(lines(&format!("{packed}{stored}60a01b5f55")), [expected]);
    }
}

/// A byte that is only tested for zero is a `bool`, unless it leaves the contract, or is hashed, as it was loaded.
#[test]
fn a_bool_is_cleaned_before_it_is_passed_on() {
    let truth = "5f5460ff16601f575b";
    for (used, name) in [
        ("6001602052 60405f20 50", "KECCAK256"),
        ("6001 60205f a1", "LOG1"),
        ("5f5f 60205f 5f335a f1 50", "CALL"),
        ("5f5f 60205f 335a f4 50", "DELEGATECALL"),
        ("5f5f 60205f 335a fa 50", "STATICCALL"),
        ("60205f 5f f0 50", "CREATE"),
        ("5f60205f 5f f5 50", "CREATE2"),
        ("60205f f3", "RETURN"),
        ("60205f fd", "REVERT"),
    ] {
        for (cleaned, expected) in [("", "uint8"), ("1515", "bool")] {
            let body = format!("{truth} 5f5460ff16{cleaned}5f52 {used}").replace(' ', "");
            let expected = format!("{expected} internal slot_0");
            assert_eq!(lines(&body)[0], expected, "{name}");
        }
    }
    // Kept in memory, and cleaned when it is read again: only the word at 0x80 is returned, or both of them.
    let spilled = format!("{truth}5f5460ff165f525f511515608052");
    for (returned, expected) in [("60206080f3", "bool"), ("60a05ff3", "uint8")] {
        let expected = format!("{expected} internal slot_0");
        assert_eq!(lines(&format!("{spilled}{returned}")), [expected]);
    }
    // The whole slot shows nothing about the variables in it.
    let whole = format!("{truth}5f545f5260205ff3");
    assert_eq!(lines(&whole), ["bool internal slot_0"]);
}

#[test]
fn a_check_holds_on_one_of_its_ways() {
    // x = argument; if (x == uint8(x)) { a[x] } else { b[x] }, with the condition spelled in three ways.
    let hash = |slot: u8| format!("805f5260{slot:02x}60205260405f205450");
    for (condition, is_equal) in [("14", true), ("1415", false), ("03", false), ("18", false)] {
        let start = 0x17 + 9 + condition.len() / 2 + 4;
        let first = hash(2);
        let taken = start + first.len() / 2 + 1;
        let body = format!(
            "6004358060ff168190{condition}61{taken:04x}57{first}005b{}",
            hash(1)
        );
        let (narrow, wide) = if is_equal { (1, 2) } else { (2, 1) };
        let mut expected = [
            format!("mapping(uint8 => uint256) internal mapping_slot_{narrow}"),
            format!("mapping(uint256 => uint256) internal mapping_slot_{wide}"),
        ];
        expected.sort_by_key(|line| line.chars().last());
        assert_eq!(lines(&body), expected, "{condition}");
    }
}
