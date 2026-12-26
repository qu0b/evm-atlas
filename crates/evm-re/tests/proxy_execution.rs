//! What `detect_proxy` says about small random programs, checked by running them.
//!
//! Each program fills memory in a random way and then delegates part of it to an address from some
//! source. An interpreter that shares no code with the detector decides which calls forward the
//! caller's calldata, and to whom.
//!
//! `N=100000` runs more programs than the default. Then a few in 100,000 are judged differently, all by
//! the approximations that `proxy/forward.rs` documents: the calldata is put together from pieces, or
//! something is copied to an address that depends on the size of an answer.

use evm_re::disasm::disassemble;
use evm_re::proxy::{ProxyInfo, ProxyKind, detect_proxy};
use std::collections::{BTreeMap, HashMap};
use tiny_keccak::{Hasher, Keccak};

type Word = [u8; 32];

fn word(n: u128) -> Word {
    let mut out = [0; 32];
    out[16..].copy_from_slice(&n.to_be_bytes());
    out
}

/// A word as an offset or a length. Programs only compute small ones, except below zero.
fn small(w: Word) -> Option<usize> {
    let high = w[..28].iter().all(|&b| b == 0);
    high.then(|| u32::from_be_bytes([w[28], w[29], w[30], w[31]]) as usize)
}

/// `a + b`, or `a - b` as `a + !b + 1`.
fn add(a: Word, b: Word, subtract: bool) -> Word {
    let mut out = [0; 32];
    let mut carry = u16::from(subtract);
    for i in (0..32).rev() {
        let digit = if subtract { !b[i] } else { b[i] };
        carry += u16::from(a[i]) + u16::from(digit);
        out[i] = carry as u8;
        carry >>= 8;
    }
    out
}

fn keccak(bytes: &[u8]) -> Word {
    let mut out = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

/// xorshift64*
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// One call and the chain it runs on.
struct Call {
    calldata: Vec<u8>,
    value: u128,
    /// Whether storage slot 3 is set.
    flag: bool,
    seed: u8,
}

impl Call {
    /// Every length, with and without ether, on both sides of the flag. No two bytes of a call are
    /// equal, and none occurs in the code or on the chain, so nothing is right by chance.
    fn all(random: &mut Random) -> Vec<Self> {
        let mut calls = Vec::new();
        for len in [4, 36, 68, LONGEST_CALL] {
            for (value, flag) in [(0, false), (0, true), (1, false), (1, true)] {
                let (first, step) = (random.below(120), random.pick(&[1, 7, 11, 13]));
                calls.push(Self {
                    calldata: (0..len)
                        .map(|i| ((first + i * step) % 120) as u8 + 8)
                        .collect(),
                    value,
                    flag,
                    seed: random.below(256) as u8,
                });
            }
        }
        calls
    }

    fn with_another_head(&self) -> Self {
        let head = self.calldata.iter().take(32).map(|b| b | 0x80);
        Self {
            calldata: head.chain(self.calldata.iter().skip(32).copied()).collect(),
            ..*self
        }
    }

    /// Unwritten storage, and answers of other contracts.
    fn chain_word(&self, what: u8, key: Word) -> Word {
        if what == b's' && key == word(3) {
            return word(u128::from(self.flag));
        }
        keccak(&[&[self.seed, what][..], &key].concat()).map(|b| b | 0x80)
    }

    fn data(&self, from: usize, len: usize) -> Vec<u8> {
        slice(&self.calldata, from, len)
    }

    /// The first `DELEGATECALL`, if the call gets there.
    fn run(&self, code: &[u8]) -> Option<Delegation> {
        let mut stack: Vec<Word> = Vec::new();
        let mut memory: Vec<u8> = Vec::new();
        let mut storage: HashMap<Word, Word> = HashMap::new();
        let mut answer: Vec<u8> = Vec::new();
        let mut calls = 0;
        let mut pc = 0;
        for _ in 0..10_000 {
            let op = *code.get(pc)?;
            pc += 1;
            let mut pop = || stack.pop();
            let store = |memory: &mut Vec<u8>, at: usize, bytes: &[u8]| {
                if !bytes.is_empty() {
                    memory.resize(memory.len().max(at + bytes.len()), 0);
                    memory[at..at + bytes.len()].copy_from_slice(bytes);
                }
            };
            let result = match op {
                0x5f..=0x7f => {
                    let len = usize::from(op - 0x5f);
                    let mut out = [0; 32];
                    out[32 - len..].copy_from_slice(&code[pc..pc + len]);
                    pc += len;
                    out
                }
                0x01 | 0x03 => add(pop()?, pop()?, op == 0x03),
                0x14 => word(u128::from(pop()? == pop()?)),
                0x15 => word(u128::from(pop()? == [0; 32])),
                0x16 => {
                    let (a, b) = (pop()?, pop()?);
                    std::array::from_fn(|i| a[i] & b[i])
                }
                0x1c => {
                    let (by, w) = (small(pop()?)?, pop()?);
                    assert_eq!(by % 8, 0);
                    std::array::from_fn(|i| i.checked_sub(by / 8).map_or(0, |i| w[i]))
                }
                0x20 => {
                    let (at, len) = (small(pop()?)?, small(pop()?)?);
                    keccak(&slice(&memory, at, len))
                }
                0x34 => word(self.value),
                0x35 => {
                    let from = small(pop()?)?;
                    self.data(from, 32).try_into().ok()?
                }
                0x36 => word(self.calldata.len() as u128),
                0x38 => word(code.len() as u128),
                0x3d => word(answer.len() as u128),
                0x37 | 0x39 | 0x3e | 0x5e => {
                    let (to, from, len) = (small(pop()?)?, small(pop()?)?, small(pop()?)?);
                    if op == 0x3e && from + len > answer.len() {
                        return None;
                    }
                    let source = match op {
                        0x37 => &self.calldata,
                        0x39 => code,
                        0x3e => &answer,
                        _ => &memory,
                    };
                    let bytes = slice(source, from, len);
                    store(&mut memory, to, &bytes);
                    continue;
                }
                0x3c => {
                    pop()?;
                    let (to, from, len) = (small(pop()?)?, pop()?, small(pop()?)?);
                    let bytes = slice(&self.chain_word(b'c', from), 0, len);
                    store(&mut memory, to, &bytes);
                    continue;
                }
                0x51 => slice(&memory, small(pop()?)?, 32).try_into().ok()?,
                0x52 => {
                    let (at, w) = (small(pop()?)?, pop()?);
                    store(&mut memory, at, &w);
                    continue;
                }
                0x53 => {
                    let (at, w) = (small(pop()?)?, pop()?);
                    store(&mut memory, at, &w[31..]);
                    continue;
                }
                0x54 => {
                    let slot = pop()?;
                    let unwritten = || self.chain_word(b's', slot);
                    storage.get(&slot).copied().unwrap_or_else(unwritten)
                }
                0x55 => {
                    let (slot, w) = (pop()?, pop()?);
                    storage.insert(slot, w);
                    continue;
                }
                0x56 | 0x57 => {
                    let to = small(pop()?)?;
                    if op == 0x56 || pop()? != [0; 32] {
                        assert_eq!(code[to], 0x5b);
                        pc = to;
                    }
                    continue;
                }
                0x50 => {
                    pop()?;
                    continue;
                }
                0x90 => {
                    let (a, b) = (pop()?, pop()?);
                    stack.push(a);
                    b
                }
                0x5a => word(1_000_000),
                0x5b => continue,
                0xfa => {
                    let args: Vec<Word> = (0..6).map_while(|_| pop()).collect();
                    let (to, room) = (small(args[4])?, small(args[5])?);
                    calls += 1;
                    answer = self.chain_word(b'a', word(calls)).to_vec();
                    let bytes = slice(&answer, 0, room.min(32));
                    store(&mut memory, to, &bytes);
                    word(1)
                }
                0xf4 => {
                    pop()?;
                    let target = pop()?;
                    let input = slice(&memory, small(pop()?)?, small(pop()?)?);
                    return Some(Delegation {
                        target: low(target),
                        input,
                        storage,
                    });
                }
                0x00 => return None,
                _ => panic!("the programs do not use {op:#x}"),
            };
            stack.push(result);
        }
        panic!("the programs end");
    }

    /// The delegation if it passes on the calldata. The detector follows the first word of it.
    fn forwards(&self, code: &[u8]) -> Option<Delegation> {
        let head = self.calldata.len().min(32);
        self.run(code).filter(|made| {
            made.input.len() >= self.calldata.len() && made.input[..head] == self.calldata[..head]
        })
    }

    fn stored(&self, made: &Delegation, slot: Word) -> Word {
        let written = made.storage.get(&slot).copied();
        written.unwrap_or_else(|| self.chain_word(b's', slot))
    }
}

struct Delegation {
    target: [u8; 20],
    input: Vec<u8>,
    /// Slots written before.
    storage: HashMap<Word, Word>,
}

/// `len` bytes from `from`, with zeros behind the end.
fn slice(bytes: &[u8], from: usize, len: usize) -> Vec<u8> {
    let mut out: Vec<u8> = bytes.iter().skip(from).take(len).copied().collect();
    out.resize(len, 0);
    out
}

fn low(w: Word) -> [u8; 20] {
    std::array::from_fn(|i| w[12 + i])
}

/// Constant data behind the code: `DATA` stands for its offset until the program is complete.
const DATA: u16 = 0xdada;
const HELPER: u16 = 0xdadb;
const SIZE: &[u8] = &[0x36];
/// More than any fixed input size in the programs.
const LONGEST_CALL: usize = 100;

/// Assembles a program. Operands are given as code that pushes them.
struct Program<'a> {
    code: Vec<u8>,
    /// Each is used once: the detector follows both ways of every branch, also if an earlier branch
    /// on the same value rules one of them out.
    conditions: Vec<Vec<u8>>,
    compared: bool,
    random: &'a mut Random,
}

impl Program<'_> {
    fn op(&mut self, op: u8, operands: &[&[u8]]) {
        for operand in operands.iter().rev() {
            self.code.extend(*operand);
        }
        self.code.push(op);
    }

    fn new(random: &mut Random) -> Program<'_> {
        let mut unmatched = vec![0x63, 0xab, 0xcd, 0xef, 0x01];
        unmatched.extend([0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x14]);
        if random.below(2) == 0 {
            unmatched.push(0x15);
        }
        let value = [vec![0x34], vec![0x34, 0x15]][random.below(2)].clone();
        // Slot 3 is never written.
        let stored = vec![0x60, 0x03, 0x54, 0x15];
        Program {
            code: Vec::new(),
            conditions: vec![unmatched, value, stored],
            compared: false,
            random,
        }
    }

    fn offset(&mut self) -> Vec<u8> {
        let n = self.random.pick(&[0, 0, 0, 1, 4, 28, 31, 32, 33, 64]);
        vec![0x60, n]
    }

    fn length(&mut self) -> Vec<u8> {
        match self.random.below(4) {
            0 => SIZE.to_vec(),
            _ => vec![0x60, self.random.pick(&[0, 1, 4, 31, 32, 33, 64])],
        }
    }

    /// Code that pushes a word.
    fn word(&mut self) -> Vec<u8> {
        match self.random.below(8) {
            0 => [&[0x73][..], &[0xd1; 20]].concat(),
            1 => [&[0x73][..], &[0xd2; 20]].concat(),
            2 => vec![0x60, self.random.below(3) as u8],
            3 | 4 => vec![0x5f, 0x35],
            5 => [self.offset(), vec![0x35]].concat(),
            6 => vec![0x60, self.random.below(3) as u8, 0x54],
            _ => [self.offset(), vec![0x51]].concat(),
        }
    }

    fn statement(&mut self) {
        let (to, mut from, len) = (self.offset(), self.offset(), self.length());
        // Writing what is there already keeps the word, which the detector does not see.
        if from == to {
            from = vec![0x60, 5];
        }
        match self.random.below(12) {
            0..=2 => {
                let value = self.word();
                if !value.starts_with(&to) {
                    self.op(0x52, &[&to, &value]);
                }
            }
            3 => {
                self.op(0x53, &[&to, &[0x5f]]);
            }
            4..=6 => self.op(0x37, &[&to, &from, &len]),
            7 => {
                let data = [&[0x61][..], &DATA.to_be_bytes()].concat();
                self.op(0x39, &[&to, &data, &len]);
            }
            8 => self.op(0x5e, &[&to, &from, &len]),
            9 => {
                // The length must not depend on the call: too much is an exceptional halt.
                let room = self.random.pick(&[0, 4, 32, 64]);
                let callee = self.word();
                self.op(0xfa, &[&[0x5a], &callee, &from, &len, &to, &[0x60, room]]);
                let kept = self.random.pick(&[4, 32]);
                let to = self.offset();
                self.op(0x3e, &[&to, &[0x5f], &[0x60, kept]]);
            }
            10 => {
                let slot = self.random.below(3) as u8;
                let value = [&[0x73][..], &[0xd5; 20]].concat();
                self.op(0x55, &[&[0x60, slot], &value]);
            }
            _ => self.op(0x3c, &[&[0x5f], &to, &from, &len]),
        }
    }

    /// Code that loads from a slot which is the hash of constants. They are written here, out of the
    /// reach of everything else.
    fn hashed_constants(&mut self) -> Vec<u8> {
        for _ in 0..=self.random.below(3) {
            let to = [0x61, 0x01, self.random.pick(&[0, 0, 4, 20, 32, 40])];
            if self.random.below(2) == 0 {
                self.op(0x52, &[&to, &[0x60, 7]]);
            } else {
                // DATA, or 72 bytes before the end of the code.
                let data = match self.random.below(2) {
                    0 => [&[0x61][..], &DATA.to_be_bytes()].concat(),
                    _ => vec![0x60, 72, 0x38, 0x03],
                };
                let len = self.random.pick(&[4, 20, 32, 40, 64]);
                self.op(0x39, &[&to, &data, &[0x60, len]]);
            }
        }
        let len = self.random.pick(&[4, 20, 32, 33, 40, 64]);
        vec![0x60, len, 0x61, 0x01, 0x00, 0x20, 0x54]
    }

    /// Runs `body` unless `condition` holds.
    fn unless(&mut self, condition: &[u8], body: impl FnOnce(&mut Self)) {
        self.code.extend(condition);
        self.code.push(0x61);
        let at = self.code.len();
        self.code.extend([0, 0, 0x57]);
        body(self);
        let end = (self.code.len() as u16).to_be_bytes();
        self.code[at..at + 2].copy_from_slice(&end);
        self.code.push(0x5b);
    }

    /// The word that a helper reads from storage slot 1, or as the answer to a new call.
    fn read_with_helper(&mut self) {
        let back = (self.code.len() as u16 + 7).to_be_bytes();
        self.code.extend([0x61, back[0], back[1], 0x61]);
        self.code.extend(HELPER.to_be_bytes());
        self.code.extend([0x56, 0x5b]);
    }

    fn write(mut self) -> Vec<u8> {
        // Mostly a program that forwards, with something in front of or behind the copy.
        for _ in 0..self.random.below(3) {
            self.statement();
        }
        if self.random.below(4) != 0 {
            // RETURNDATASIZE is a one-byte zero until something is called.
            let zero = self.random.pick(&[[0x5f], [0x3d]]);
            self.op(0x37, &[&zero, &zero, SIZE]);
        }
        for _ in 0..self.random.below(3) {
            match self.random.below(5) {
                0 => {
                    if !self.conditions.is_empty() {
                        let next = self.random.below(self.conditions.len());
                        let condition = self.conditions.swap_remove(next);
                        self.unless(&condition, Self::statement);
                    }
                }
                1 if !self.compared => {
                    self.compared = true;
                    // stop unless the second reading differs from the first
                    self.read_with_helper();
                    self.op(0x55, &[&[0x60, 0x01], &[0x60, 5]]);
                    self.read_with_helper();
                    self.code.push(0x03);
                    self.unless(&[], |p| p.code.push(0x00));
                }
                _ => self.statement(),
            }
        }
        let mut target = match self.random.below(8) {
            0 | 1 => [&[0x60, self.random.below(3) as u8][..], &[0x54]].concat(),
            2 => {
                let (at, len) = (self.offset(), self.random.pick(&[4, 32, 33, 64]));
                vec![0x60, len, at[0], at[1], 0x20, 0x54]
            }
            3 => self.hashed_constants(),
            4 => {
                // sload(selector + 5)
                let selector = [0x5f, 0x35, 0x60, 0xe0, 0x1c];
                match self.random.below(2) {
                    0 => [&selector[..], &[0x60, 5, 0x01, 0x54]].concat(),
                    _ => [&[0x60, 5], &selector[..], &[0x01, 0x54]].concat(),
                }
            }
            _ => self.word(),
        };
        if self.random.below(4) == 0 {
            // 96 bits still keep a whole address, more do not.
            let by = self.random.pick(&[8, 96, 104]);
            target.extend([0x60, by, 0x1c]);
        }
        if self.random.below(4) == 0 {
            let bytes = self.random.pick(&[19, 20, 21]);
            let mut mask = vec![0x5f + bytes];
            mask.extend(vec![0xff; usize::from(bytes)]);
            target = match self.random.below(2) {
                0 => [target, mask].concat(),
                _ => [mask, target].concat(),
            };
            target.push(0x16);
        }
        let from = match self.random.below(4) {
            0 => self.offset(),
            _ => vec![0x5f],
        };
        let len = match self.random.below(10) {
            0 => self.length(),
            3 => vec![0x36, 0x60, 0x40, 0x03],
            4 => vec![0x60, 0x04, 0x35],
            1 => vec![0x60, 0x20, 0x36, 0x01],
            2 => vec![0x60, 0x04, 0x36, 0x03],
            _ => SIZE.to_vec(),
        };
        self.op(0xf4, &[&[0x5a], &target, &from, &len, &[0x5f], &[0x5f]]);
        self.code.push(0x00);

        let helper = self.code.len() as u16;
        if self.random.below(2) == 0 {
            let read: &[u8] = match self.random.below(3) {
                0 => &[0x60, 0x01, 0x54],
                1 => &[0x60, 0x01, 0x54, 0x60, 0xff, 0x16],
                _ => &[0x60, 0xff, 0x60, 0x01, 0x54, 0x16],
            };
            self.code.push(0x5b);
            self.code.extend(read);
        } else {
            // staticcall(gas, 0, 0, 0, 0x60, 0x20); mload(0x60)
            self.code.push(0x5b);
            let args: &[&[u8]] = &[
                &[0x5a],
                &[0x5f],
                &[0x5f],
                &[0x5f],
                &[0x60, 0x60],
                &[0x60, 32],
            ];
            self.op(0xfa, args);
            self.code.extend([0x50, 0x60, 0x60, 0x51]);
        }
        self.code.extend([0x90, 0x56]);
        let data = self.code.len() as u16;
        self.code.extend([0; 12]);
        self.code.extend([0xd3; 20]);
        self.code.extend([0xd4; 40]);
        for (name, value) in [(DATA, data), (HELPER, helper)] {
            let name = [&[0x61][..], &name.to_be_bytes()].concat();
            while let Some(at) = self.code.windows(3).position(|w| w == name) {
                self.code[at + 1..at + 3].copy_from_slice(&value.to_be_bytes());
            }
        }
        self.code
    }
}

fn detect(code: &[u8]) -> ProxyInfo {
    detect_proxy(code, &disassemble(code))
}

#[test]
fn random_programs_forward_as_reported() {
    let programs: u64 = std::env::var("N").map_or(2_000, |n| n.parse().expect("a number"));
    let mut seen: BTreeMap<&str, u32> = BTreeMap::new();
    let mut wrong: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for seed in 1..=programs {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let code = Program::new(&mut random).write();
        let calls = Call::all(&mut random);
        let forwarded: Vec<_> = calls
            .iter()
            .filter_map(|c| Some((c, c.forwards(&code)?)))
            .collect();
        let info = detect(&code);

        let mut check = |what, ok: bool| {
            *seen.entry(what).or_default() += 1;
            if !ok {
                wrong
                    .entry(what)
                    .or_default()
                    .push(format!("{} {info:?}", hex::encode(&code)));
            }
        };
        // A short call may fit into an input that does not hold every call.
        let whole = |(call, _): &(&Call, Delegation)| call.calldata.len() == LONGEST_CALL;
        if info.kind == ProxyKind::None {
            check("no proxy", !forwarded.iter().any(whole));
        } else {
            check("proxy", forwarded.iter().any(whole));
        }
        if info.kind == ProxyKind::Eip2535Diamond {
            // Another function goes to another address.
            check(
                "diamond",
                forwarded.iter().any(|(call, made)| {
                    let other = call.with_another_head().forwards(&code);
                    other.is_some_and(|other| other.target != made.target)
                }),
            );
        }
        if let Some(target) = &info.static_target {
            let same = |to: &[u8; 20]| *target == format!("0x{}", hex::encode(to));
            check(
                "fixed target",
                forwarded.iter().all(|(_, made)| same(&made.target)),
            );
        }
        for slot in &info.slots_to_probe {
            let slot: Word = hex::decode(&slot[2..]).unwrap().try_into().unwrap();
            let used =
                |(call, made): &(&Call, Delegation)| low(call.stored(made, slot)) == made.target;
            let what = if small(slot).is_some() {
                "slot"
            } else {
                "hashed slot"
            };
            check(what, forwarded.iter().any(used));
        }
    }
    println!("{seen:?}");
    for (what, programs) in &wrong {
        println!("{what}: {} wrong", programs.len());
        let mut shortest: Vec<_> = programs.iter().collect();
        shortest.sort_by_key(|p| p.len());
        shortest.iter().take(4).for_each(|p| println!("  {p}"));
    }
    assert!(wrong.is_empty());
}

/// `keccak256` of a text that was copied from the code over something older.
#[test]
fn what_is_left_behind_a_text_is_not_taken_for_zeros() {
    // The text ends in the first or in the second word.
    for (len, last_word) in [(8u8, 0u8), (40, 32)] {
        let text = vec![0xd3; usize::from(len)];
        let program = |hashed: u8| {
            // mstore(0x100 + last_word, 7); codecopy(0x100, text, len); sload(keccak256(0x100, hashed))
            let mut code = vec![0x60, 7, 0x61, 0x01, last_word, 0x52];
            code.extend([0x60, len, 0x60, 35, 0x61, 0x01, 0x00, 0x39]);
            code.extend([0x60, hashed, 0x61, 0x01, 0x00, 0x20, 0x54]);
            // calldatacopy(0, 0, calldatasize); delegatecall(gas, target, 0, calldatasize, 0, 0)
            code.extend([0x36, 0x5f, 0x5f, 0x37]);
            code.extend([0x5f, 0x5f, 0x36, 0x5f, 0x84, 0x5a, 0xf4, 0x00, 0x00, 0x00]);
            assert_eq!(code.len(), 35);
            code.extend(&text);
            code
        };
        let slot = format!("0x{}", hex::encode(keccak(&text)));
        assert_eq!(detect(&program(len)).slots_to_probe, [slot]);
        // The last byte that is hashed is the 7.
        let with_rest = detect(&program(last_word + 32));
        assert_eq!(with_rest.kind, ProxyKind::CustomDelegatecallProxy);
        assert!(with_rest.slots_to_probe.is_empty(), "{len}");
    }
}
