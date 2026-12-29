//! What the report says about functions, checked by calling them.
//!
//! Random dispatchers read the selector, compare it, and split the calls in the ways that compilers and assembly
//! do, next to comparisons that only look like that. An interpreter that shares no code with the walk of the
//! dispatcher calls every constant of the code, its neighbors, and selectors that match nothing.

#[path = "common/evm.rs"]
#[expect(dead_code, reason = "the parts that `execution` uses")]
mod evm;

use evm::{Call, Rng, Word, run};
use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;
use std::collections::{BTreeMap, BTreeSet};

/// Calls per selector, every second one with a value.
const RUNS: usize = 32;
const MAX_STEPS: usize = 12_000;

const ADD: u8 = 0x01;
const DIV: u8 = 0x04;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const XOR: u8 = 0x18;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const SUB: u8 = 0x03;
const CALLER: u8 = 0x33;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const PC: u8 = 0x58;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const LOG0: u8 = 0xa0;
const RETURN: u8 = 0xf3;
const REVERT: u8 = 0xfd;

/// `selector == a || selector == b`
const EITHER: usize = 1;
/// `selector == a && ..`
const BOTH: usize = 2;
/// Something else is compared with a constant that looks like a selector.
const LOOKALIKES: usize = 4;
/// The fallback and the functions test the selector again.
const SOURCE_TESTS: usize = 8;
/// Code in front of the dispatcher, some of it too long to be followed to its end, with return addresses
/// that may be relative to `PC`.
const DETOURS: usize = 16;
/// The fallback takes calls of one size.
const SIZES: usize = 32;

/// More blocks than are followed.
const LONG: usize = 4_200;

type Label = usize;

/// How the selector is kept on the stack.
#[derive(Clone, Copy, PartialEq)]
enum Kept {
    /// `selector`
    Low,
    /// `selector << 224`
    High,
}

struct Program<'a> {
    rng: &'a mut Rng,
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    /// Where the address of a label is missing, less this number.
    fixups: Vec<(usize, Label, usize)>,
    /// Bodies that are still to be written, and whether the selector is on the stack.
    bodies: Vec<Label>,
    helpers: Vec<Label>,
    /// The same for those in front of the dispatcher, with the number of blocks in the middle.
    detours: Vec<(Label, usize)>,
    fallback: Label,
    kept: Kept,
    constants: Vec<u32>,
    /// Which of `EITHER` to `DETOURS` it may have.
    parts: usize,
}

impl Program<'_> {
    fn new(rng: &mut Rng, parts: usize) -> Program<'_> {
        Program {
            rng,
            code: Vec::new(),
            labels: vec![None],
            fixups: Vec::new(),
            bodies: Vec::new(),
            helpers: Vec::new(),
            detours: Vec::new(),
            fallback: 0,
            kept: Kept::Low,
            constants: Vec::new(),
            parts,
        }
    }

    fn ops(&mut self, ops: &[u8]) {
        self.code.extend(ops);
    }

    fn push(&mut self, bytes: &[u8]) {
        let zeros = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[zeros.min(bytes.len() - 1)..];
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend(bytes);
    }

    fn number(&mut self, n: u32) {
        self.push(&n.to_be_bytes());
    }

    fn new_label(&mut self) -> Label {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn push_label(&mut self, label: Label) {
        self.code.push(0x61);
        self.fixups.push((self.code.len(), label, 0));
        self.code.extend([0, 0]);
    }

    /// The address of a label further on.
    fn push_return_address(&mut self, label: Label) {
        if self.parts & DETOURS == 0 || self.one_in(2) {
            return self.push_label(label);
        }
        // PUSH2 n; PC; ADD
        let at = self.code.len() + 1;
        self.ops(&[0x61, 0, 0, PC, ADD]);
        self.fixups.push((at, label, at + 2));
    }

    /// Something that a call may do on its way to the dispatcher.
    fn detour(&mut self) {
        let back = self.new_label();
        self.number(1);
        self.ops(&[SLOAD]);
        self.jump_if(back);
        let helper = self.new_label();
        self.push_return_address(back);
        let length = self.rng.pick(&[0, 0, 0, LONG]);
        self.detours.push((helper, length));
        self.jump(helper);
        self.place(back);
    }

    fn jump_if(&mut self, label: Label) {
        self.push_label(label);
        self.ops(&[JUMPI]);
    }

    fn jump(&mut self, label: Label) {
        self.push_label(label);
        self.ops(&[JUMP]);
    }

    fn place(&mut self, label: Label) {
        self.labels[label] = Some(self.code.len());
        self.ops(&[JUMPDEST]);
    }

    fn revert(&mut self) {
        self.ops(&[0x5f, 0x5f, REVERT]);
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.rng.below(n) == 0
    }

    /// The constant that a kept selector is compared with.
    fn selector(&mut self, selector: u32) {
        self.constants.push(selector);
        // As solc pushes it: always four bytes.
        let is_padded = self.one_in(8);
        match self.kept {
            Kept::Low if is_padded => {
                self.code.push(0x63);
                self.code.extend(selector.to_be_bytes());
            }
            Kept::Low => self.number(selector),
            Kept::High => {
                let mut word = [0; 32];
                word[..4].copy_from_slice(&selector.to_be_bytes());
                if selector != 0 && self.one_in(2) {
                    self.number(selector);
                    self.push(&[224]);
                    self.ops(&[SHL]);
                } else {
                    self.push(&word);
                }
            }
        }
    }

    fn load_selector(&mut self) {
        self.kept = Kept::Low;
        match self.rng.below(7) {
            0..=2 => {
                self.ops(&[0x5f, CALLDATALOAD]);
                self.push(&[224]);
                self.ops(&[SHR]);
            }
            3 => {
                let mut divisor = [0; 29];
                divisor[0] = 1;
                self.push(&divisor);
                self.ops(&[0x5f, CALLDATALOAD, DIV]);
                if self.one_in(2) {
                    self.number(u32::MAX);
                    self.ops(&[AND]);
                }
            }
            4 => {
                self.kept = Kept::High;
                let mut mask = [0; 32];
                mask[..4].fill(0xff);
                self.push(&mask);
                self.ops(&[0x5f, CALLDATALOAD, AND]);
            }
            5 => {
                // mstore(0, 0); calldatacopy(28, 0, 4)
                self.ops(&[0x5f, 0x5f, MSTORE]);
                self.push(&[4]);
                self.ops(&[0x5f]);
                self.push(&[28]);
                self.ops(&[CALLDATACOPY, 0x5f, MLOAD]);
            }
            _ => {
                // mstore(0, calldataload(0)); mload(0) >> 224
                self.ops(&[0x5f, CALLDATALOAD, 0x5f, MSTORE, 0x5f, MLOAD]);
                self.push(&[224]);
                self.ops(&[SHR]);
            }
        }
    }

    /// Something other than the selector, in the same form.
    fn decoy(&mut self) {
        match self.rng.below(4) {
            0 => self.ops(&[CALLER]),
            1 => {
                self.number(4);
                self.ops(&[CALLDATALOAD]);
                self.push(&[224]);
                self.ops(&[SHR]);
            }
            2 => {
                let slot = self.rng.below(4) as u32;
                self.number(slot);
                self.ops(&[SLOAD]);
            }
            _ => self.ops(&[CALLVALUE]),
        }
    }

    /// Leaves whether the selector on top of the stack, with `extra` items above it, is this one.
    fn is_selector(&mut self, selector: u32, extra: u8) {
        if self.one_in(2) {
            self.ops(&[DUP1 + extra]);
            self.selector(selector);
        } else {
            self.selector(selector);
            self.ops(&[DUP2 + extra]);
        }
        match self.rng.below(4) {
            0..=1 => self.ops(&[EQ]),
            2 => self.ops(&[XOR, ISZERO]),
            _ => self.ops(&[SUB, ISZERO]),
        }
    }

    fn body(&mut self) -> Label {
        // Two selectors may have the same body.
        if !self.bodies.is_empty() && self.one_in(8) {
            return self.bodies[self.rng.below(self.bodies.len())];
        }
        let label = self.new_label();
        self.bodies.push(label);
        label
    }

    /// Compare the selector with one constant, or with something that looks like it.
    fn test(&mut self, selector: u32) {
        let body = self.body();
        match self.rng.below(12) {
            // Vyper: the next test is where the jump goes.
            0..=1 => {
                let next = self.new_label();
                self.ops(&[DUP1]);
                self.selector(selector);
                let op = self.rng.pick(&[XOR, SUB]);
                self.ops(&[op]);
                self.jump_if(next);
                self.jump(body);
                self.place(next);
            }
            // a || b
            2 if self.parts & EITHER > 0 => {
                let other = self.any_selector();
                self.is_selector(selector, 0);
                self.is_selector(other, 1);
                self.ops(&[OR]);
                self.jump_if(body);
            }
            // a && b
            3 if self.parts & BOTH > 0 => {
                self.is_selector(selector, 0);
                match self.rng.below(3) {
                    0 => self.ops(&[CALLVALUE, ISZERO]),
                    1 => {
                        self.ops(&[CALLER]);
                        self.number(selector);
                        self.ops(&[EQ]);
                    }
                    _ => {
                        self.number(35);
                        self.ops(&[CALLDATASIZE, GT]);
                    }
                }
                self.ops(&[AND]);
                self.jump_if(body);
            }
            // Something else is compared with a constant like this.
            4 if self.parts & LOOKALIKES > 0 => {
                self.decoy();
                self.constants.push(selector);
                self.number(selector);
                self.ops(&[EQ]);
                self.jump_if(body);
            }
            _ => {
                self.is_selector(selector, 0);
                self.jump_if(body);
            }
        }
    }

    fn any_selector(&mut self) -> u32 {
        match self.rng.below(12) {
            0 => self
                .rng
                .pick(&[0, 1, 0xff, 0x1_0000, u32::MAX, u32::MAX - 1, 1 << 31]),
            1 if !self.constants.is_empty() => {
                let at = self.rng.below(self.constants.len());
                self.constants[at]
            }
            _ => self.rng.next() as u32,
        }
    }

    /// Tell these selectors apart, with a binary search if there are many.
    fn dispatch(&mut self, selectors: &[u32]) {
        if selectors.len() > 2 && self.one_in(2) {
            let (lower, upper) = selectors.split_at(selectors.len() / 2);
            let side = self.new_label();
            let pivot = upper[0];
            let (at_side, here) = match self.rng.below(4) {
                0 => {
                    // pivot > selector
                    self.ops(&[DUP1]);
                    self.selector(pivot);
                    self.ops(&[GT]);
                    (lower, upper)
                }
                1 => {
                    // selector < pivot
                    self.selector(pivot);
                    self.ops(&[DUP2, LT]);
                    (lower, upper)
                }
                2 => {
                    // !(pivot > selector)
                    self.ops(&[DUP1]);
                    self.selector(pivot);
                    self.ops(&[GT, ISZERO]);
                    (upper, lower)
                }
                _ => {
                    // the last one below < selector
                    self.ops(&[DUP1]);
                    self.selector(lower[lower.len() - 1]);
                    self.ops(&[LT]);
                    (upper, lower)
                }
            };
            self.jump_if(side);
            self.dispatch(here);
            self.place(side);
            self.dispatch(at_side);
            return;
        }
        for &selector in selectors {
            self.test(selector);
        }
        let fallback = self.fallback;
        self.jump(fallback);
    }

    fn reject_value(&mut self) {
        let ok = self.new_label();
        match self.rng.below(3) {
            0 => {
                self.ops(&[CALLVALUE, DUP1, ISZERO]);
                self.jump_if(ok);
                self.revert();
                self.place(ok);
                self.ops(&[POP]);
            }
            1 => {
                self.ops(&[CALLVALUE, ISZERO]);
                self.jump_if(ok);
                self.revert();
                self.place(ok);
            }
            _ => {
                let bad = self.new_label();
                self.ops(&[CALLVALUE]);
                self.jump_if(bad);
                self.jump(ok);
                self.place(bad);
                self.revert();
                self.place(ok);
            }
        }
    }

    fn effect(&mut self) {
        let slot = self.rng.below(4) as u32;
        match self.rng.below(8) {
            0 => {
                self.number(4);
                self.ops(&[CALLDATALOAD]);
                self.number(slot);
                self.ops(&[SSTORE]);
            }
            1 => {
                self.number(slot);
                self.ops(&[SLOAD, POP]);
            }
            2 => self.ops(&[CALLER, POP]),
            3 => self.ops(&[0x5f, 0x5f, LOG0]),
            4 => {
                self.number(4);
                self.ops(&[CALLDATALOAD, 0x5f, MSTORE]);
            }
            _ => {}
        }
    }

    fn write_body(&mut self, may_test: bool) {
        if self.one_in(2) {
            self.reject_value();
        }
        for _ in 0..self.rng.below(3) {
            match self.rng.below(6) {
                0 => {
                    // if (calldataload(4) == 1) effect
                    let skip = self.new_label();
                    self.number(4);
                    self.ops(&[CALLDATALOAD]);
                    self.number(1);
                    self.ops(&[SUB]);
                    self.jump_if(skip);
                    self.effect();
                    self.place(skip);
                }
                1 => {
                    // A function that returns here.
                    let back = self.new_label();
                    let helper = self.new_label();
                    self.helpers.push(helper);
                    self.push_return_address(back);
                    self.jump(helper);
                    self.place(back);
                }
                2 if may_test && self.parts & SOURCE_TESTS > 0 => {
                    // Source code tests the selector, which is loaded again.
                    let kept = self.kept;
                    let body = self.new_label();
                    let selector = self.any_selector();
                    self.load_selector();
                    self.is_selector(selector, 0);
                    self.jump_if(body);
                    self.ops(&[POP]);
                    self.kept = kept;
                    self.bodies.push(body);
                }
                _ => self.effect(),
            }
        }
        match self.rng.below(6) {
            0 => self.revert(),
            1 => {
                self.number(32);
                self.ops(&[0x5f, RETURN]);
            }
            2 => self.ops(&[0xfe]),
            _ => self.ops(&[0x00]),
        }
    }

    fn write(mut self) -> (Vec<u8>, Vec<u32>) {
        if self.one_in(2) {
            self.push(&[0x80]);
            self.push(&[0x40]);
            self.ops(&[MSTORE]);
        }
        if self.one_in(10) {
            self.reject_value();
        }
        let fallback = self.fallback;
        match self.rng.below(4) {
            0..=1 => {
                self.push(&[4]);
                self.ops(&[CALLDATASIZE, LT]);
                self.jump_if(fallback);
            }
            2 => {
                let ok = self.new_label();
                self.push(&[3]);
                self.ops(&[CALLDATASIZE, GT]);
                self.jump_if(ok);
                self.revert();
                self.place(ok);
            }
            _ => {}
        }
        if self.parts & DETOURS > 0 {
            for _ in 0..1 + self.rng.below(2) {
                self.detour();
            }
        }
        self.load_selector();
        let count = 1 + self.rng.below(7);
        let mut selectors: Vec<u32> = (0..count).map(|_| self.any_selector()).collect();
        selectors.sort_unstable();
        selectors.dedup();
        self.dispatch(&selectors);

        self.place(fallback);
        if self.one_in(2) {
            self.revert();
        } else {
            if self.parts & SIZES > 0 {
                let taken = self.new_label();
                let size = self.rng.below(5) as u32;
                self.number(size);
                self.ops(&[CALLDATASIZE, EQ]);
                self.jump_if(taken);
                self.revert();
                self.place(taken);
            }
            self.write_body(true);
        }
        let mut written = 0;
        while let Some(&body) = self.bodies.get(written) {
            self.place(body);
            let may_test = written < 4;
            self.write_body(may_test);
            written += 1;
        }
        for helper in std::mem::take(&mut self.helpers) {
            self.place(helper);
            self.effect();
            self.ops(&[JUMP]);
        }
        for (helper, length) in std::mem::take(&mut self.detours) {
            self.place(helper);
            self.effect();
            self.code.extend(std::iter::repeat_n(JUMPDEST, length));
            self.effect();
            if self.one_in(4) {
                // It may also end the call.
                let end = self.new_label();
                self.ops(&[CALLVALUE]);
                self.jump_if(end);
                self.ops(&[JUMP]);
                self.place(end);
                self.ops(&[0x00]);
            } else {
                self.ops(&[JUMP]);
            }
        }
        for (at, label, base) in self.fixups {
            let pc = (self.labels[label].unwrap() - base) as u16;
            self.code[at..at + 2].copy_from_slice(&pc.to_be_bytes());
        }
        (self.code, self.constants)
    }
}

/// One call: what ran, and whether it succeeded.
struct Trace {
    ran: BTreeSet<usize>,
    success: bool,
    has_value: bool,
}

/// Calls whose input starts with these bytes, and ends there if they are no selector. The calls at the same index see
/// the same state for any selector.
fn calls(code: &[u8], start: &[u8], pool: &[Word], runs: usize, seed: u64) -> Vec<Trace> {
    let one = |i: usize| {
        let mut rng = Rng::new((seed << 16) + i as u64 / 2 + 1);
        let mut input = start.to_vec();
        if start.len() == 4 {
            for _ in 0..rng.pick(&[0, 1, 2, 2]) {
                input.extend(rng.pick(pool).bytes());
            }
        }
        let sent = rng.pick(pool);
        let has_value = i % 2 == 1 && sent != Word::default();
        let call = Call {
            code,
            input: &input,
            value: if has_value { sent } else { Word::default() },
            caller: rng.pick(pool),
            pool,
        };
        let trace = run(&call, &mut rng, MAX_STEPS);
        assert!(trace.len() < MAX_STEPS);
        let last = trace.last().map(|&pc| code[pc]);
        Trace {
            ran: trace.into_iter().collect(),
            success: matches!(last, Some(0x00 | RETURN)),
            has_value,
        }
    };
    (0..runs).map(one).collect()
}

/// What the report says that no call confirms, and what it does not say, by kind. Also counts its functions.
fn check(
    code: &[u8],
    constants: &[u32],
    runs: usize,
    seed: u64,
) -> (BTreeMap<&'static str, String>, usize) {
    let report = analyze_bytecode(code).0.dispatch;
    let mut pool: Vec<Word> = [0, 1, 1, 2, 1 << 40].map(Word::from).to_vec();
    for &c in constants {
        let mut left = [0; 32];
        left[..4].copy_from_slice(&c.to_be_bytes());
        pool.extend([Word::from(u64::from(c)), Word::from_bytes(&left)]);
    }
    let near = |c: &u32| [*c, c.wrapping_add(1), c.wrapping_sub(1)];
    let named: BTreeSet<u32> = constants.iter().flat_map(near).collect();
    let mut found = BTreeMap::new();

    // Selectors that nothing in the code compares with, one for each range of a binary search.
    let sorted: BTreeSet<u32> = constants.iter().copied().collect();
    let sorted: Vec<u32> = sorted.into_iter().collect();
    let between = sorted.windows(2).map(|w| w[0] / 2 + w[1] / 2);
    let ends = sorted
        .first()
        .zip(sorted.last())
        .map(|(a, b)| [a / 2, b / 2 + (1 << 31)]);
    let others = between
        .chain(ends.into_iter().flatten())
        .chain([0x1234_5678]);
    let others: BTreeSet<u32> = others.filter(|s| !named.contains(s)).collect();
    let unmatched: Vec<Vec<Trace>> = (others.iter())
        .map(|selector| calls(code, &selector.to_be_bytes(), &pool, runs, seed))
        .collect();
    // Calls that are too short for a selector: zeros, which read as no calldata does, and the first bytes of what the
    // code compares with. Without a question for the size, some of those read as the selector of a function, and call it.
    let is_function = |start: &[u8]| {
        let mut selector = [0; 4];
        selector[..start.len()].copy_from_slice(start);
        let selector = format!("0x{}", hex::encode(selector));
        report.functions.iter().any(|f| f.selector == selector)
    };
    let starts = constants.iter().chain([&0]).map(|c| c.to_be_bytes());
    let starts = starts.flat_map(|c| (0..4).map(move |len| c[..len].to_vec()));
    let starts: BTreeSet<Vec<u8>> = starts
        .filter(|start| start.iter().all(|&byte| byte == 0) || !is_function(start))
        .collect();
    let short = (starts.iter()).flat_map(|start| calls(code, start, &pool, runs, seed));
    let accepts = (unmatched.iter().flatten()).any(|call| call.success)
        || short.into_iter().any(|call| call.success);
    if accepts && !report.has_fallback_or_receive {
        found.insert("fallback missed", String::new());
    }
    if !accepts && report.has_fallback_or_receive {
        found.insert("fallback without need", String::new());
    }
    // Whether some call with a selector that matches nothing runs all of what this one does.
    let is_unmatched =
        |i: usize, call: &Trace| (unmatched.iter()).any(|calls| call.ran.is_subset(&calls[i].ran));

    let claims: BTreeMap<u32, _> = (report.functions.iter())
        .map(|f| (u32::from_str_radix(&f.selector[2..], 16).unwrap(), f))
        .collect();
    for (selector, claim) in &claims {
        let seen = calls(code, &selector.to_be_bytes(), &pool, runs, seed);
        let name = format!("{selector:#010x} {claim:?}");
        let mut says = |kind| {
            found.insert(kind, name.clone());
        };
        if !named.contains(selector) {
            says("no constant");
        }
        if seen
            .iter()
            .enumerate()
            .all(|(i, call)| is_unmatched(i, call))
        {
            says("like any other call");
        }
        let in_body = || {
            seen.iter()
                .filter(|call| call.ran.contains(&claim.entry_pc))
        };
        if in_body().next().is_none() {
            says("never runs");
        }
        let is = |kinds: &[Mutability]| kinds.contains(&claim.mutability);
        // The label is about all calls with this selector, also those that end before they get there.
        let does = |ops: &[u8]| {
            let mut ran = (seen.iter())
                .filter(|call| call.success)
                .flat_map(|call| &call.ran);
            ran.any(|&pc| ops.contains(&code[pc]))
        };
        let succeeds =
            |with: bool| (seen.iter()).any(|call| call.success && call.has_value == with);
        if succeeds(true) && !is(&[Mutability::Payable]) {
            says("takes value");
        }
        if succeeds(false) && !succeeds(true) && is(&[Mutability::Payable]) {
            // A way that takes a value may ask for one certain word, so look for longer.
            let runs = 64 * runs;
            let mut more = calls(code, &selector.to_be_bytes(), &pool, runs, seed).into_iter();
            if !more.any(|call| call.success && call.has_value) {
                says("payable without need");
            }
        }
        if does(&[SSTORE, LOG0]) && is(&[Mutability::View, Mutability::Pure]) {
            says("writes");
        }
        if does(&[SLOAD, CALLER]) && is(&[Mutability::Pure]) {
            says("reads");
        }
    }
    for selector in named.iter().filter(|s| !claims.contains_key(s)) {
        let seen = calls(code, &selector.to_be_bytes(), &pool, runs, seed);
        let mut seen = seen.iter().enumerate().filter(|(_, call)| call.success);
        if seen.any(|(i, call)| !is_unmatched(i, call)) {
            found.insert("missed", format!("{selector:#010x}"));
        }
    }
    (found, claims.len())
}

/// Checks many programs. Returns the number of functions that they report.
fn check_all(seeds: std::ops::Range<u64>, parts: usize, allowed: &[&str]) -> usize {
    const THREADS: usize = 4;
    let count = &|shard: usize| {
        let seeds = seeds.clone().skip(shard).step_by(THREADS);
        let one = |seed| {
            let mut rng = Rng::new(seed);
            let (code, constants) = Program::new(&mut rng, parts).write();
            let (mut found, functions) = check(&code, &constants, RUNS, seed);
            found.retain(|kind, _| !allowed.contains(kind));
            assert!(
                found.is_empty(),
                "seed {seed}: {found:?}\n{}",
                hex::encode(&code)
            );
            functions
        };
        seeds.map(one).sum::<usize>()
    };
    std::thread::scope(|scope| {
        let shards = (0..THREADS).map(|shard| scope.spawn(move || count(shard)));
        let shards: Vec<_> = shards.collect();
        shards.into_iter().map(|shard| shard.join().unwrap()).sum()
    })
}

#[test]
fn functions_do_what_the_report_says() {
    for parts in [0, EITHER, SOURCE_TESTS, SIZES] {
        let functions = check_all(0..120, parts, &[]);
        assert!(functions > 400, "{functions}");
    }
}

/// What a call does before it gets to a function counts for the label of the function. Behind a detour that is
/// too long, functions can be left out, and other calls may succeed for all that is known.
#[test]
fn detours_on_the_way_to_a_function_count() {
    let allowed = ["missed", "fallback without need"];
    let functions = check_all(0..60, DETOURS, &allowed);
    assert!(functions > 200, "{functions}");
}

/// `selector == a && value == 0` is followed without its second half, so the function counts as payable.
/// Whether an argument or the caller is right is not known either.
#[test]
fn a_second_condition_hides_only_that_the_value_is_rejected() {
    let allowed = ["payable without need", "never runs", "like any other call"];
    let functions = check_all(0..120, BOTH, &allowed);
    assert!(functions > 400, "{functions}");
}

/// A body that some other value leads to as well is not told from what an unmatched call does.
#[test]
fn constants_that_other_values_are_compared_with_are_no_selectors() {
    let allowed = ["fallback without need", "fallback missed", "missed"];
    let functions = check_all(0..120, LOOKALIKES, &allowed);
    assert!(functions > 360, "{functions}");
}

/// Real compilers, with selectors that the source tests.
#[test]
fn compiled_functions_do_what_the_report_says() {
    let rows = include_str!("fixtures/source_selectors/matrix.txt").lines();
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (label, code) = row.rsplit_once('|').unwrap();
        let code = hex::decode(code).unwrap();
        let constants: Vec<u32> = (label.split("0x").skip(1))
            .map(|rest| u32::from_str_radix(&rest[..8], 16).unwrap())
            .collect();
        let (mut found, functions) = check(&code, &constants, RUNS, 1);
        // Few of these calls get past the conditions on storage and arguments.
        for kind in [
            "payable without need",
            "never runs",
            "like any other call",
            "fallback without need",
        ] {
            found.remove(kind);
        }
        assert!(found.is_empty(), "{label:.90}: {found:?}");
        assert_eq!(functions, constants.len(), "{label:.90}");
    }
}

/// `SEED=1000 N=100000 PARTS=0 cargo test --release -p evm-re --test dispatcher_execution -- --ignored
/// --nocapture` counts what is wrong in more programs, by kind.
#[test]
#[ignore = "takes as long as it is asked to"]
fn more_programs() {
    let number = |name: &str, or: u64| std::env::var(name).map_or(or, |n| n.parse().unwrap());
    let (from, n, parts) = (number("SEED", 1000), number("N", 2_000), number("PARTS", 0));
    // The long ones take many steps.
    let runs = if parts & DETOURS as u64 > 0 {
        RUNS
    } else {
        4 * RUNS
    };
    let mut counts: BTreeMap<&str, (usize, String)> = BTreeMap::new();
    let mut functions = 0;
    for seed in from..from + n {
        let mut rng = Rng::new(seed);
        let (code, constants) = Program::new(&mut rng, parts as usize).write();
        let (found, reported) = check(&code, &constants, runs, seed);
        functions += reported;
        for (kind, what) in found {
            let (count, shortest) = counts.entry(kind).or_default();
            *count += 1;
            let line = format!("seed {seed} {what}\n    {}", hex::encode(&code));
            if shortest.is_empty() || line.len() < shortest.len() {
                *shortest = line;
            }
        }
    }
    println!("{n} programs, {functions} functions");
    for (kind, (count, example)) in counts {
        println!("{kind}: {count}\n  {example}");
    }
}
