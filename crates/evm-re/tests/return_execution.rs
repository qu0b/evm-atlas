//! A declared return type is a claim about every result. Random functions are run here on many inputs, and whatever
//! they return has to be a value of the type that was read from their code.
//!
//! Each function encodes its result in one place, as compilers do. What it returns there is computed in any way.

#[expect(
    dead_code,
    reason = "only its numbers are needed, `execution` runs whole contracts"
)]
#[path = "common/evm.rs"]
mod evm;

use evm::{Rng, Word, compute};
use evm_re::analyze_bytecode;
use evm_re::emit::return_types;
use evm_re::opcode::decode_opcode;
use std::collections::BTreeMap;

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const EXP: u8 = 0x0a;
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
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const TIMESTAMP: u8 = 0x42;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SLOAD: u8 = 0x54;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const SWAP1: u8 = 0x90;
const RETURN: u8 = 0xf3;
const STATICCALL: u8 = 0xfa;

const SELECTOR: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
const PROGRAMS: u64 = 2_000;
const INPUTS: usize = 24;

/// Writes one function. The stack holds only words that can be results, but for a pointer on top now and then.
struct Writer<'a> {
    code: Vec<u8>,
    words: usize,
    rng: &'a mut Rng,
}

fn pow2(bits: usize) -> Word {
    compute(SHL, &[Word::from(bits as u64), Word::from(1)]).unwrap()
}

/// Numbers around the limits of types, and those that look like offsets and lengths.
fn interesting(rng: &mut Rng) -> Word {
    let bits = 8 * rng.below(32);
    let below = |word: Word| compute(SUB, &[word, Word::from(1)]).unwrap();
    match rng.below(8) {
        0 => pow2(bits),
        1 => below(pow2(bits)),
        2 => compute(NOT, &[below(pow2(bits))]).unwrap(),
        3 => Word::from(rng.pick(&[0, 1, 2, 3, 5, 31])),
        4 => Word::from(rng.pick(&[32, 64, 96, 128, 160])),
        5 => Word::from(rng.below(256) as u64),
        6 => Word::MAX,
        _ => Word::from_bytes(&(0..32).map(|_| rng.next() as u8).collect::<Vec<_>>()),
    }
}

impl Writer<'_> {
    fn op(&mut self, ops: &[u8]) {
        self.code.extend(ops);
    }

    fn push(&mut self, word: Word) {
        let bytes = word.bytes();
        let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        self.code.push(0x5f + (32 - zeros) as u8);
        self.code.extend(&bytes[zeros..]);
    }

    fn number(&mut self, n: usize) {
        self.push(Word::from(n as u64));
    }

    /// Room for the address of a jump, to be passed to `land`.
    fn jump(&mut self, op: u8) -> usize {
        self.op(&[0x61, 0, 0, op]);
        self.code.len() - 3
    }

    fn land(&mut self, from: usize) {
        let here = (self.code.len() as u16).to_be_bytes();
        self.code[from..from + 2].copy_from_slice(&here);
        self.op(&[JUMPDEST]);
    }

    fn source(&mut self) {
        match self.rng.below(8) {
            0 | 1 => {
                let word = interesting(self.rng);
                self.push(word);
            }
            2 | 3 => {
                let at = 4 + 32 * self.rng.below(4);
                self.number(at);
                self.op(&[CALLDATALOAD]);
            }
            4 | 5 => {
                let slot = self.rng.below(4);
                self.number(slot);
                self.op(&[SLOAD]);
            }
            6 => {
                let op = self
                    .rng
                    .pick(&[CALLER, TIMESTAMP, CALLDATASIZE, RETURNDATASIZE]);
                self.op(&[op]);
            }
            // What another contract returns, or what was there before.
            _ => {
                self.number(32);
                self.number(0);
                self.op(&[DUP1, DUP1, CALLER, 0x5a, STATICCALL, POP]);
                if self.rng.below(2) == 0 {
                    self.op(&[RETURNDATASIZE]);
                } else {
                    self.number(0);
                    self.op(&[MLOAD]);
                }
            }
        }
        self.words += 1;
    }

    /// Something that changes the word on top.
    fn change(&mut self) {
        let small = self
            .rng
            .pick(&[0, 1, 3, 8, 16, 96, 128, 160, 224, 248, 255]);
        match self.rng.below(12) {
            0 | 1 => {
                let mask = interesting(self.rng);
                self.push(mask);
                self.op(&[AND]);
            }
            2 => self.op(&[ISZERO]),
            3 => self.op(&[ISZERO, ISZERO]),
            4 | 5 => {
                self.number(small);
                let op = self.rng.pick(&[SHL, SHR, SAR]);
                self.op(&[op]);
            }
            6 => {
                let last = self.rng.below(33);
                self.number(last);
                self.op(&[SIGNEXTEND]);
            }
            7 => {
                let at = self.rng.below(33);
                self.number(at);
                self.op(&[BYTE]);
            }
            8 => {
                // Before Constantinople, a division was the shift.
                self.push(pow2(small));
                self.op(&[SWAP1, DIV]);
            }
            9 => {
                self.push(pow2(small));
                self.op(&[MUL]);
            }
            10 => {
                self.number(small);
                self.op(&[SHL]);
                self.number(small);
                let op = self.rng.pick(&[SHR, SAR]);
                self.op(&[op]);
            }
            _ => {
                let word = interesting(self.rng);
                self.push(word);
                let ops = [ADD, SUB, MUL, OR, XOR, EXP, LT, GT, SLT, EQ];
                let op = self.rng.pick(&ops);
                self.op(&[op]);
            }
        }
    }

    /// Changes the stack without taking words from it that others wait for.
    fn piece(&mut self, depth: usize) {
        match self.rng.below(if depth > 1 { 8 } else { 13 }) {
            0 | 1 if self.words < 8 => self.source(),
            0..=4 => self.change(),
            5 if self.words < 8 => {
                let copied = self.rng.below(self.words) as u8;
                self.op(&[DUP1 + copied]);
                self.words += 1;
            }
            6 if self.words > 1 => {
                let with = self.rng.below(self.words - 1) as u8;
                self.op(&[SWAP1 + with]);
            }
            7 if self.words > 1 => {
                let ops = [AND, OR, XOR, ADD, SUB, MUL, LT, GT, EQ];
                let op = self.rng.pick(&ops);
                self.op(&[op]);
                self.words -= 1;
            }
            // if (condition) { top = .. }, or with an `else`
            8 | 9 => {
                self.condition();
                let skip = self.jump(JUMPI);
                self.replace_top(depth + 1);
                if self.rng.below(2) == 0 {
                    return self.land(skip);
                }
                let end = self.jump(JUMP);
                self.land(skip);
                self.replace_top(depth + 1);
                self.land(end);
            }
            // Through memory: a new allocation, or the scratch space.
            10 => {
                let at = self.rng.pick(&[0, 32]);
                self.number(at);
                self.op(&[MSTORE]);
                self.number(at);
                self.op(&[MLOAD]);
            }
            11 => {
                let size = 32 * (1 + self.rng.below(3));
                self.op(&[0x60, 0x40, MLOAD, DUP1]);
                self.number(size);
                self.op(&[ADD, 0x60, 0x40, MSTORE]);
                // pointer, word: store the word there, and take it from there
                self.op(&[SWAP1, DUP2, MSTORE, MLOAD]);
            }
            // require(condition)
            _ => {
                self.condition();
                let pass = self.jump(JUMPI);
                self.op(&[0x5f, 0x5f, 0xfd]);
                self.land(pass);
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
                let limit = interesting(self.rng);
                let op = self.rng.pick(&[LT, GT, EQ]);
                self.op(&[DUP1]);
                self.push(limit);
                self.op(&[op]);
            }
        }
    }

    fn replace_top(&mut self, depth: usize) {
        let before = self.words;
        if self.rng.below(2) == 0 {
            self.op(&[POP]);
            self.words -= 1;
            self.source();
        }
        for _ in 0..self.rng.below(3) {
            self.piece(depth);
        }
        while self.words > before {
            self.op(&[SWAP1, POP]);
            self.words -= 1;
        }
        while self.words < before {
            self.source();
        }
    }

    /// Makes the word on top a value of some type on one path, and one that can only use some of its bits on the other.
    fn two_kinds(&mut self) {
        self.condition();
        let other = self.jump(JUMPI);
        match self.rng.below(4) {
            0 => self.op(&[ISZERO, ISZERO]),
            1 => {
                let last = self.rng.below(31);
                self.number(last);
                self.op(&[SIGNEXTEND]);
            }
            _ => {
                let bits = 8 * (1 + self.rng.below(31));
                let mask = compute(SUB, &[pow2(bits), Word::from(1)]).unwrap();
                let is_low = self.rng.below(2) == 0;
                self.push(if is_low {
                    mask
                } else {
                    compute(NOT, &[mask]).unwrap()
                });
                self.op(&[AND]);
            }
        }
        let end = self.jump(JUMP);
        self.land(other);
        let bits = 8 * (1 + self.rng.below(31));
        match self.rng.below(5) {
            op @ (0 | 1) => {
                self.number(bits);
                self.op(&[[SHL, SHR][op]]);
            }
            op @ (2 | 3) => {
                self.push(pow2(bits));
                self.op([&[MUL][..], &[SWAP1, DIV]][op - 2]);
            }
            _ => {
                self.number(bits / 8);
                self.op(&[BYTE]);
            }
        }
        self.land(end);
    }

    /// Writes to the memory of the results once more, in a way that is hard to follow. The pointer is on top.
    fn disturb(&mut self, oddity: usize, results: usize) {
        let at = 32 * self.rng.below(results);
        let within = self.rng.below(32);
        match oddity {
            // On one path only.
            0 => {
                self.op(&[TIMESTAMP]);
                let skip = self.jump(JUMPI);
                self.op(&[CALLDATASIZE, DUP2]);
                self.number(at);
                self.op(&[ADD, MSTORE]);
                self.land(skip);
            }
            // Across two words, or a single byte.
            1 | 2 => {
                self.number(4);
                self.op(&[CALLDATALOAD, DUP2]);
                self.number(at + within);
                self.op(&[ADD, [MSTORE, MSTORE8][oddity - 1]]);
            }
            // What another contract returns.
            3 => {
                self.number(32);
                self.op(&[DUP2]);
                self.number(at);
                self.op(&[ADD, 0x5f, 0x5f, CALLER, 0x5a, STATICCALL, POP]);
            }
            4 => {
                self.number(1 + within);
                self.number(4);
                self.op(&[DUP3]);
                self.number(at + within);
                self.op(&[ADD, CALLDATACOPY]);
            }
            // At a distance that is not known: `x & 63`, less `y & 31` now and then.
            _ => {
                self.number(4);
                self.op(&[CALLDATALOAD, DUP2]);
                self.number(at);
                self.op(&[ADD]);
                self.number(4 + 32 * 2);
                self.op(&[CALLDATALOAD, 0x60, 63, AND, ADD]);
                if oddity == 6 {
                    self.number(4 + 32 * 3);
                    self.op(&[CALLDATALOAD, 0x60, 31, AND, SWAP1, SUB]);
                }
                self.op(&[MSTORE]);
            }
        }
    }

    /// return (a, b, ..)
    fn return_words(&mut self) {
        let results = 1 + self.rng.below(4);
        let oddity = self.rng.below(16);
        self.op(&[0x60, 0x40, MLOAD]);
        if oddity == 7 {
            // Every word is a result on one path only, and something else on the other one.
            self.number(32 * results);
            self.number(4);
            self.op(&[DUP3, CALLDATACOPY, TIMESTAMP]);
            let skip = self.jump(JUMPI);
            for i in 0..results {
                self.op(&[CALLER, DUP2]);
                self.number(32 * i);
                self.op(&[ADD, MSTORE]);
            }
            self.land(skip);
            self.number(32 * results);
            return self.op(&[SWAP1, RETURN]);
        }
        for i in 0..results {
            // The next word, below the pointer.
            if self.words == 0 {
                self.source();
                self.op(&[SWAP1]);
            }
            self.op(&[SWAP1]);
            if self.rng.below(4) == 0 {
                self.two_kinds();
            }
            while self.rng.below(3) == 0 {
                self.change();
            }
            self.op(&[DUP2]);
            self.number(32 * i);
            self.op(&[ADD, MSTORE]);
            self.words -= 1;
        }
        if oddity < 7 {
            self.disturb(oddity, results);
        }
        self.number(32 * results);
        self.op(&[SWAP1, RETURN]);
    }

    /// return x[..], where the calldata holds `x`, as words or as bytes
    fn return_dynamic(&mut self) {
        let is_text = self.rng.below(2) == 0;
        // The length: less than 8 words, or 256 bytes.
        self.number(4 + 32 * 4);
        self.op(&[CALLDATALOAD]);
        self.number(if is_text { 255 } else { 7 });
        self.op(&[AND, 0x60, 0x40, MLOAD]);
        // length, pointer
        self.number(32);
        self.op(&[DUP2, MSTORE, DUP2, DUP2]);
        self.number(32);
        self.op(&[ADD, MSTORE]);
        if is_text {
            self.op(&[DUP2]);
            self.number(4);
            self.op(&[DUP3]);
            self.number(64);
            self.op(&[ADD, CALLDATACOPY, SWAP1]);
            self.number(31);
            self.op(&[ADD]);
            self.number(31);
            self.op(&[NOT, AND]);
        } else {
            // for (i = 0; i < length; i++) out[i] = change(x[i]);
            self.number(0);
            let start = self.code.len();
            self.op(&[JUMPDEST, DUP3, DUP2, LT, ISZERO]);
            let end = self.jump(JUMPI);
            // length, pointer, i
            self.op(&[DUP1, 0x60, 5, SHL]);
            self.op(&[DUP1]);
            self.number(4);
            self.op(&[ADD, CALLDATALOAD]);
            for _ in 0..self.rng.below(3) {
                self.change();
            }
            // length, pointer, i, offset, word
            self.op(&[SWAP1, DUP1 + 3, ADD]);
            self.number(64);
            self.op(&[ADD, MSTORE]);
            self.number(1);
            self.op(&[ADD, 0x61]);
            self.op(&(start as u16).to_be_bytes());
            self.op(&[JUMP]);
            self.land(end);
            self.op(&[POP, SWAP1, 0x60, 5, SHL]);
        }
        // pointer, size of the data
        self.number(64);
        self.op(&[ADD, SWAP1, RETURN]);
    }
}

/// What names the compiler, since the engine asks for it: none, solc 0.8.28, and Solar 0.3.1.
const COMPILERS: [&str; 3] = ["", "64736f6c634300081c0033", "65736f6c6172430003010034"];

/// A contract with one function, in the manner of solc.
fn program(seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut writer = Writer {
        code: vec![
            0x60,
            0x80,
            0x60,
            0x40,
            MSTORE,
            0x5f,
            CALLDATALOAD,
            0x60,
            0xe0,
            SHR,
        ],
        words: 0,
        rng: &mut rng,
    };
    writer.op(&[DUP1, 0x63]);
    writer.op(&SELECTOR);
    writer.op(&[EQ]);
    let body = writer.jump(JUMPI);
    writer.op(&[0x5f, 0x5f, 0xfd]);
    writer.land(body);
    writer.op(&[POP]);
    writer.source();
    for _ in 0..writer.rng.below(10) {
        writer.piece(0);
    }
    if writer.rng.below(4) == 0 {
        writer.return_dynamic();
    } else {
        writer.return_words();
    }
    let mut code = writer.code;
    let compiler = rng.pick(&COMPILERS);
    if !compiler.is_empty() {
        let hash = "11".repeat(32);
        let metadata = format!("fea2646970667358221220{hash}{compiler}");
        code.extend(hex::decode(metadata).unwrap());
    }
    code
}

fn small(word: Word) -> Option<usize> {
    let bytes = word.bytes();
    let is_small = bytes[..29].iter().all(|&byte| byte == 0);
    is_small.then(|| (bytes[29..].iter()).fold(0, |n, &byte| n << 8 | usize::from(byte)))
}

/// What a call returns, or `None` if it fails.
fn run(code: &[u8], input: &[u8], storage: &[Word], rng: &mut Rng) -> Option<Vec<u8>> {
    let (mut pc, mut stack, mut memory) = (0, Vec::<Word>::new(), vec![0; 1 << 16]);
    let mut returned = 0;
    let slice = |data: &[u8], at: usize, len: usize| -> Vec<u8> {
        (at..at + len)
            .map(|i| data.get(i).copied().unwrap_or(0))
            .collect()
    };
    for _ in 0..5_000 {
        let op = decode_opcode(code[pc]);
        let next = pc + 1 + usize::from(op.immediate_len);
        let base = stack.len().checked_sub(op.inputs.into()).expect("operands");
        if op.is_dup() {
            stack.push(stack[base]);
        } else if op.is_swap() {
            let top = stack.len() - 1;
            stack.swap(base, top);
        } else {
            let mut x = stack.split_off(base);
            x.reverse();
            let result = match op.byte {
                0x5f..=0x7f => Word::from_bytes(&code[pc + 1..next]),
                JUMP | JUMPI => {
                    if op.byte == JUMP || x[1] != Word::default() {
                        pc = small(x[0]).expect("a target");
                        assert_eq!(code[pc], JUMPDEST);
                        continue;
                    }
                    Word::default()
                }
                CALLER => Word::from_bytes(&[0xca; 20]),
                TIMESTAMP => storage[4],
                0x5a => Word::from(1 << 30),
                CALLDATASIZE => Word::from(input.len() as u64),
                CALLDATALOAD => {
                    Word::from_bytes(&slice(input, small(x[0]).unwrap_or(input.len()), 32))
                }
                CALLDATACOPY => {
                    let (to, from, len) = (small(x[0])?, small(x[1])?, small(x[2])?);
                    memory[to..to + len].copy_from_slice(&slice(input, from, len));
                    Word::default()
                }
                RETURNDATASIZE => Word::from(returned),
                SLOAD => storage[small(x[0])?],
                MLOAD => {
                    let at = small(x[0])?;
                    Word::from_bytes(&memory[at..at + 32])
                }
                MSTORE => {
                    let at = small(x[0])?;
                    memory[at..at + 32].copy_from_slice(&x[1].bytes());
                    Word::default()
                }
                MSTORE8 => {
                    memory[small(x[0])?] = x[1].bytes()[31];
                    Word::default()
                }
                STATICCALL => {
                    let (at, words) = (small(x[4])?, rng.below(3));
                    returned = 32 * words as u64;
                    if words > 0 {
                        memory[at..at + 32].copy_from_slice(&interesting(rng).bytes());
                    }
                    Word::from(1)
                }
                RETURN => {
                    let (at, len) = (small(x[0])?, small(x[1])?);
                    return Some(memory[at..at + len].to_vec());
                }
                0xfd => return None,
                POP | JUMPDEST => Word::default(),
                byte => compute(byte, &x)?,
            };
            stack.extend((op.outputs > 0).then_some(result));
        }
        pc = next;
    }
    None
}

/// Whether `word` is a value of the type.
fn fits(name: &str, word: &[u8]) -> bool {
    let word = Word::from_bytes(word);
    let bits = |prefix: &str| Some(name.strip_prefix(prefix)?.parse::<u64>().unwrap());
    let same_after = |op, by: u64| compute(op, &[Word::from(by), word]) == Some(word);
    match name {
        "?" => true,
        "bool" => word < Word::from(2),
        "address" => word < pow2(160),
        _ => {
            if let Some(bits) = bits("uint") {
                bits == 256 || word < pow2(bits as usize)
            } else if let Some(bits) = bits("int") {
                same_after(SIGNEXTEND, bits / 8 - 1)
            } else {
                let len = bits("bytes").expect("a type of this list");
                let rest = compute(SHL, &[Word::from(8 * len), word]);
                rest == Some(Word::default())
            }
        }
    }
}

/// Whether `data` encodes values of `types`.
fn is_encoding(types: &[String], data: &[u8]) -> bool {
    let number = |at: usize| small(Word::from_bytes(data.get(at..at + 32)?));
    let mut end = 32 * types.len();
    for (i, name) in types.iter().enumerate() {
        let element = name.strip_suffix("[]");
        if element.is_none() && name != "string" {
            let word = data.get(32 * i..32 * i + 32);
            if !word.is_some_and(|word| fits(name, word)) {
                return false;
            }
            continue;
        }
        let Some(len) = (number(32 * i).filter(|&at| at == end)).and_then(number) else {
            return false;
        };
        let start = end + 32;
        end = start
            + if element.is_some() {
                32 * len
            } else {
                len.next_multiple_of(32)
            };
        let Some(elements) = data.get(start..end) else {
            return false;
        };
        if element.is_some_and(|name| !elements.chunks(32).all(|word| fits(name, word))) {
            return false;
        }
    }
    data.len() == end
}

/// The declared types of the only function, and a result that does not have them.
fn claim(seed: u64) -> (Option<Vec<String>>, usize, Option<Vec<u8>>) {
    let code = program(seed);
    let types = return_types(&code, &analyze_bytecode(&code).0);
    let Some(types) = types.into_values().next() else {
        return (None, 0, None);
    };
    let mut rng = Rng::new(!seed);
    let mut results = 0;
    for _ in 0..INPUTS {
        let mut input = SELECTOR.to_vec();
        input.extend((0..12).flat_map(|_| interesting(&mut rng).bytes()));
        let storage: Vec<Word> = (0..5).map(|_| interesting(&mut rng)).collect();
        let Some(data) = run(&code, &input, &storage, &mut rng) else {
            continue;
        };
        results += 1;
        if !is_encoding(&types, &data) {
            return (Some(types), results, Some(data));
        }
    }
    (Some(types), results, None)
}

#[test]
fn every_result_has_the_declared_type() {
    let mut wrong = Vec::new();
    // Claims that a result could refute: not those of whole words.
    let mut judged: BTreeMap<String, usize> = BTreeMap::new();
    for seed in 0..PROGRAMS {
        let (types, results, refuted) = claim(seed);
        if results > 0 {
            for name in types.iter().flatten() {
                *judged.entry(name.replace("256", "?")).or_default() += 1;
            }
        }
        if let Some(data) = refuted {
            wrong.push((seed, types.unwrap().join(","), hex::encode(data)));
        }
    }
    for (seed, types, data) in wrong.iter().take(12) {
        eprintln!("{seed}: {types} {data}\n  {}", hex::encode(program(*seed)));
    }
    assert!(wrong.is_empty(), "{} of {PROGRAMS}", wrong.len());
    judged.retain(|name, _| !name.contains('?'));
    let judged: usize = judged.values().sum();
    assert!(judged > PROGRAMS as usize / 4, "only {judged}");
}
