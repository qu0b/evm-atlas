//! Recovers `selector -> entry` by evaluating the dispatcher instead of matching its shape.
//!
//! The runtime is interpreted from PC 0 with everything concrete except the call environment. The
//! one symbolic input that matters is the selector `calldataload(0) >> 224`. A branch yields a
//! function only if taking it proves `selector == c`, so constants compared with anything else
//! (call value, code size, a return flag) never become selectors, however similar the code looks.
//!
//! Jump tables need no compiler-specific layout. Vyper >=0.3.10 hashes the selector into a small
//! index (`selector % n`, or `& (2^k - 1)`) and reads the jump target from a record in the code.
//! Evaluation forks over the possible indices, after which every offset, `CODECOPY`, and target is
//! concrete. Each fork keeps the assumption it made, so a constant that could not have reached
//! that table entry is rejected.

use super::word::Word;
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

/// Total instructions evaluated and table indices enumerated per contract. A dispatcher costs
/// about ten per selector, or a few dozen when it hashes.
const MAX_INSTRUCTIONS: usize = 50_000;
/// Total basic-block visits per contract.
const MAX_BLOCK_VISITS: usize = 4_096;
/// Largest selector-derived table index that is enumerated.
const MAX_FANOUT: u128 = 1_024;
/// Operand stack entries kept per path; deeper entries read as unknown.
const MAX_STACK: usize = 64;
/// Operations tracked on top of the raw selector (Vyper's densest hash uses three).
const MAX_HASH_STEPS: usize = 8;
/// Bytes of scratch memory modeled; everything above reads as unknown.
const MEMORY_WINDOW: usize = 64;

const SELECTOR_SHIFT: Word = Word::new(224);

/// A function found by the dispatcher walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) pc: usize,
    /// Every path to `pc` has already reverted on `CALLVALUE != 0`.
    pub(super) value_rejected: bool,
    /// `pc` came from a jump-table record. The value check then sits in the shared table code,
    /// driven by a bit of the record, so `value_rejected` is exact in both directions.
    pub(super) from_table: bool,
}

#[derive(Debug, Default)]
pub(super) struct Dispatcher {
    pub(super) entries: BTreeMap<[u8; 4], Entry>,
    /// Blocks whose outgoing edge depends on the selector.
    pub(super) blocks: BTreeSet<usize>,
    /// A call that matches no selector can do something other than revert.
    pub(super) accepts_unmatched_calls: bool,
}

/// One operation applied to the selector: `op(constant, x)` or `op(x, constant)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HashStep {
    op: u8,
    constant: Word,
    constant_on_top: bool,
}

/// A value computed from the selector and constants only. No steps means the selector itself.
type SelectorHash = Rc<[HashStep]>;

fn eval_hash(hash: &[HashStep], selector: u32) -> Option<Word> {
    hash.iter().try_fold(Word::new(selector.into()), |x, step| {
        if step.constant_on_top {
            Word::apply(step.op, step.constant, x)
        } else {
            Word::apply(step.op, x, step.constant)
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Predicate {
    /// `op(hash(selector), constant)` for `op` in `EQ`, `LT`, `GT`.
    Selector {
        hash: SelectorHash,
        op: u8,
        constant: Word,
        /// The constant was read from the contract's own code (a table record).
        from_code: bool,
    },
    ValueIsZero,
}

/// A stack value whose truthiness decides `predicate`, at least in one direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Condition {
    predicate: Predicate,
    if_nonzero: Option<bool>,
    if_zero: Option<bool>,
}

impl Condition {
    fn proves_match_if_nonzero(&self) -> bool {
        self.if_nonzero == Some(true)
            && matches!(self.predicate, Predicate::Selector { op: 0x14, .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Value {
    Const {
        word: Word,
        from_code: bool,
    },
    /// A word whose top four bytes are `calldata[0..4]`.
    CalldataHead,
    Selector(SelectorHash),
    Condition(Rc<Condition>),
    Unknown,
}

impl Value {
    const ZERO: Self = Self::constant(Word::ZERO);

    const fn constant(word: Word) -> Self {
        Self::Const {
            word,
            from_code: false,
        }
    }

    fn as_word(&self) -> Option<Word> {
        match self {
            Self::Const { word, .. } => Some(*word),
            _ => None,
        }
    }

    fn is_from_code(&self) -> bool {
        matches!(
            self,
            Self::Const {
                from_code: true,
                ..
            }
        )
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_word().and_then(Word::as_usize)
    }

    fn call_value() -> Self {
        Self::Condition(Rc::new(Condition {
            predicate: Predicate::ValueIsZero,
            if_nonzero: Some(false),
            if_zero: Some(true),
        }))
    }

    /// What learning whether this value is zero says about the selector or the call value.
    fn as_condition(&self) -> Option<Condition> {
        match self {
            Self::Condition(condition) => Some(condition.as_ref().clone()),
            Self::Selector(hash) => Some(Condition {
                predicate: Predicate::Selector {
                    hash: hash.clone(),
                    op: 0x14,
                    constant: Word::ZERO,
                    from_code: false,
                },
                if_nonzero: Some(false),
                if_zero: Some(true),
            }),
            _ => None,
        }
    }
}

/// `op(a, b)` with `a` on top of the stack.
fn binary(op: u8, a: Value, b: Value) -> Value {
    if let (Some(x), Some(y)) = (a.as_word(), b.as_word()) {
        return Word::apply(op, x, y).map_or(Value::Unknown, |word| Value::Const {
            word,
            from_code: a.is_from_code() || b.is_from_code(),
        });
    }
    if let (0x16 | 0x17, Some(x), Some(y)) = (op, a.as_condition(), b.as_condition()) {
        // Only one operand can be tracked; keep the one that can prove a selector match.
        let keep = if y.proves_match_if_nonzero() { y } else { x };
        return weaken(op, keep);
    }
    let (constant, other, constant_on_top) = match (&a, &b) {
        (Value::Const { word, .. }, _) => (Some(*word), &b, true),
        (_, Value::Const { word, .. }) => (Some(*word), &a, false),
        (Value::Condition(_), _) => (None, &a, false),
        _ => (None, &b, true),
    };
    if let Some(word) = constant {
        match (op, word) {
            // Absorbing and identity elements hold for any operand, known or not.
            (0x02 | 0x16, Word::ZERO) => return Value::ZERO,
            (0x01 | 0x17 | 0x18, Word::ZERO) | (0x02, Word::ONE) => return other.clone(),
            (0x03, Word::ZERO) if !constant_on_top => return other.clone(),
            (0x14, Word::ZERO) => return is_zero(other),
            _ => {}
        }
        match other {
            Value::CalldataHead => {
                let shifted = (op == 0x1c && constant_on_top && word == SELECTOR_SHIFT)
                    || (op == 0x04
                        && !constant_on_top
                        && Word::apply(0x1b, SELECTOR_SHIFT, Word::ONE) == Some(word));
                if shifted {
                    return Value::Selector(Rc::from([]));
                }
            }
            Value::Selector(hash) => {
                // `XOR`/`SUB` are zero exactly when both sides are equal.
                let comparison = match (op, constant_on_top) {
                    (0x14 | 0x03 | 0x18, _) => Some(0x14),
                    (0x10, false) | (0x11, true) => Some(0x10),
                    (0x11, false) | (0x10, true) => Some(0x11),
                    _ => None,
                };
                if let Some(comparison) = comparison {
                    let equal_is_nonzero = !matches!(op, 0x03 | 0x18);
                    return Value::Condition(Rc::new(Condition {
                        predicate: Predicate::Selector {
                            hash: hash.clone(),
                            op: comparison,
                            constant: word,
                            from_code: a.is_from_code() || b.is_from_code(),
                        },
                        if_nonzero: Some(equal_is_nonzero),
                        if_zero: Some(!equal_is_nonzero),
                    }));
                }
                // The selector is already 32 bits wide, so solc's cleanup mask changes nothing.
                let low_32 = Word::new(u32::MAX.into());
                if op == 0x16 && hash.is_empty() && Word::apply(0x16, word, low_32) == Some(low_32)
                {
                    return other.clone();
                }
                if hash.len() < MAX_HASH_STEPS {
                    let step = HashStep {
                        op,
                        constant: word,
                        constant_on_top,
                    };
                    return Value::Selector(hash.iter().copied().chain([step]).collect());
                }
            }
            _ => {}
        }
    }
    match (op, other) {
        (0x16 | 0x17, Value::Condition(condition)) => weaken(op, condition.as_ref().clone()),
        _ => Value::Unknown,
    }
}

/// `AND`/`OR` of a condition with an unrelated value keeps one direction only: a nonzero `AND`
/// needs both operands nonzero, a zero `OR` needs both operands zero.
fn weaken(op: u8, mut condition: Condition) -> Value {
    if op == 0x16 {
        condition.if_zero = None;
    } else {
        condition.if_nonzero = None;
    }
    Value::Condition(Rc::new(condition))
}

fn is_zero(value: &Value) -> Value {
    if let Some(word) = value.as_word() {
        return Value::constant(Word::from_bool(word == Word::ZERO));
    }
    value.as_condition().map_or(Value::Unknown, |c| {
        Value::Condition(Rc::new(Condition {
            if_nonzero: c.if_zero,
            if_zero: c.if_nonzero,
            predicate: c.predicate,
        }))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Byte {
    Const {
        byte: u8,
        from_code: bool,
    },
    /// Byte `index` of `calldata[0..4]`.
    Calldata(u8),
    /// Byte `index` of a stored value that is not a constant.
    Of(Value, u8),
    Unknown,
}

const ZERO_BYTE: Byte = Byte::Const {
    byte: 0,
    from_code: false,
};

/// Copy-on-write scratch memory, so forking a path is cheap.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Memory(Rc<Vec<Byte>>);

impl Memory {
    fn new() -> Self {
        Self(Rc::new(vec![ZERO_BYTE; MEMORY_WINDOW]))
    }

    fn clobber(&mut self) {
        self.0 = Rc::new(vec![Byte::Unknown; MEMORY_WINDOW]);
    }

    /// Write `len` bytes at `offset`; an unknown destination or length may touch anything.
    fn write(&mut self, offset: &Value, len: &Value, byte_at: impl Fn(usize) -> Byte) {
        let (Some(offset), Some(len)) = (offset.as_word(), len.as_usize()) else {
            return self.clobber();
        };
        let Some(offset) = offset.as_usize().filter(|&o| o < MEMORY_WINDOW) else {
            return;
        };
        let end = offset.saturating_add(len).min(MEMORY_WINDOW);
        for (i, slot) in Rc::make_mut(&mut self.0)[offset..end]
            .iter_mut()
            .enumerate()
        {
            *slot = byte_at(i);
        }
    }

    fn store_word(&mut self, offset: &Value, value: &Value) {
        let len = Value::constant(Word::new(32));
        match value {
            Value::Const { word, from_code } => {
                let bytes = word.to_be_bytes();
                self.write(offset, &len, |i| Byte::Const {
                    byte: bytes[i],
                    from_code: *from_code,
                });
            }
            Value::CalldataHead => self.write(offset, &len, calldata_byte),
            Value::Unknown => self.write(offset, &len, |_| Byte::Unknown),
            _ => self.write(offset, &len, |i| Byte::Of(value.clone(), i as u8)),
        }
    }

    fn load_word(&self, offset: &Value) -> Value {
        let Some(bytes) = offset
            .as_usize()
            .and_then(|start| self.0.get(start..start.checked_add(32)?))
        else {
            return Value::Unknown;
        };
        let mut word = [0u8; 32];
        let mut any_from_code = false;
        let mut constant_len = 0;
        for (slot, byte) in word.iter_mut().zip(bytes) {
            let Byte::Const { byte, from_code } = byte else {
                break;
            };
            *slot = *byte;
            any_from_code |= from_code;
            constant_len += 1;
        }
        let holds_selector_at =
            |at: usize| (0..4).all(|i| bytes[at + i] == Byte::Calldata(i as u8));
        match &bytes[0] {
            _ if constant_len == 32 => Value::Const {
                word: Word::from_be_bytes(word),
                from_code: any_from_code,
            },
            // `calldata[0..4]` right-aligned after 28 zero bytes is the shifted selector.
            _ if constant_len == 28 && word == [0; 32] && holds_selector_at(28) => {
                Value::Selector(Rc::from([]))
            }
            Byte::Calldata(0) if holds_selector_at(0) => Value::CalldataHead,
            Byte::Of(value, 0)
                if bytes
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == Byte::Of(value.clone(), i as u8)) =>
            {
                value.clone()
            }
            _ => Value::Unknown,
        }
    }
}

fn calldata_byte(index: usize) -> Byte {
    if index < 4 {
        Byte::Calldata(index as u8)
    } else {
        Byte::Unknown
    }
}

/// Assumptions made along a path, newest first.
#[derive(Debug, Clone, Default)]
struct Facts(Option<Rc<Fact>>);

#[derive(Debug)]
struct Fact {
    predicate: Predicate,
    holds: bool,
    rest: Facts,
}

/// Unlinks iteratively: a long dispatcher chain must not recurse once per comparison.
impl Drop for Facts {
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut fact) = next.and_then(|rc| Rc::try_unwrap(rc).ok()) {
            next = fact.rest.0.take();
        }
    }
}

impl Facts {
    fn with(&self, predicate: Predicate, holds: bool) -> Self {
        Self(Some(Rc::new(Fact {
            predicate,
            holds,
            rest: self.clone(),
        })))
    }

    /// Whether `selector` can take this path, judged by its equality facts: comparisons already
    /// failed and table indices assumed. Binary-search pivots are followed but not enforced, so a
    /// dispatcher that sends selectors to the wrong half still lists its (unreachable) functions.
    fn admit(&self, selector: u32) -> bool {
        let mut next = &self.0;
        while let Some(fact) = next {
            if let Predicate::Selector {
                hash,
                op: 0x14,
                constant,
                ..
            } = &fact.predicate
                && let Some(value) = eval_hash(hash, selector)
                && (value == *constant) != fact.holds
            {
                return false;
            }
            next = &fact.rest.0;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Machine {
    stack: Vec<Value>,
    memory: Memory,
    /// The path has reverted on `CALLVALUE != 0`.
    value_rejected: bool,
    /// Selector already proven on this path, while its table record is still being read.
    matched: Option<[u8; 4]>,
}

impl Machine {
    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or(Value::Unknown)
    }

    fn push(&mut self, value: Value) {
        self.stack.push(value);
        if self.stack.len() > MAX_STACK {
            self.stack.remove(0);
        }
    }

    fn dup(&mut self, n: usize) {
        let value = self
            .stack
            .len()
            .checked_sub(n)
            .map_or(Value::Unknown, |i| self.stack[i].clone());
        self.push(value);
    }

    fn swap(&mut self, n: usize) {
        while self.stack.len() <= n {
            self.stack.insert(0, Value::Unknown);
        }
        let top = self.stack.len() - 1;
        self.stack.swap(top, top - n);
    }
}

struct Path {
    block_pc: usize,
    insn: usize,
    machine: Machine,
    facts: Facts,
}

enum Step {
    Next,
    Jump(Value),
    Branch(Value, Value),
    /// The top of the stack is selector-derived and below this bound: enumerate it.
    Fork(HashStep, SelectorHash, u128),
    /// Reverts, or otherwise cannot continue.
    Abort,
    /// Succeeds or touches state: a dispatcher is over by now.
    Accept,
}

struct Walker<'a> {
    cfg: &'a ControlFlowGraph,
    insns: &'a [Instruction],
    code: Vec<u8>,
    queue: VecDeque<Path>,
    found: Dispatcher,
}

/// Whether the `JUMPI` ending `block` tests the call value itself, as opposed to some result the
/// call value merely contributed to (an overflow check on `x + msg.value`, a minimum price).
pub(super) fn branches_on_call_value(block: &[Instruction]) -> bool {
    let mut machine = Machine {
        stack: Vec::new(),
        memory: Memory::new(),
        value_rejected: false,
        matched: None,
    };
    machine.memory.clobber();
    for insn in block {
        match execute(&[], &mut machine, insn) {
            // Vyper takes its `@nonreentrant` lock before checking the call value.
            Step::Next | Step::Accept => {}
            Step::Branch(_, condition) => {
                return condition
                    .as_condition()
                    .is_some_and(|c| c.predicate == Predicate::ValueIsZero);
            }
            _ => return false,
        }
    }
    false
}

/// Evaluate the dispatcher of a runtime from PC 0.
pub(super) fn walk(insns: &[Instruction], cfg: &ControlFlowGraph) -> Dispatcher {
    let mut code = Vec::new();
    for insn in insns {
        code.push(insn.opcode.byte);
        code.extend_from_slice(&insn.immediate);
    }
    let mut walker = Walker {
        cfg,
        insns,
        code,
        queue: VecDeque::new(),
        found: Dispatcher::default(),
    };
    let start = Machine {
        stack: Vec::new(),
        memory: Memory::new(),
        value_rejected: false,
        matched: None,
    };
    walker.enter(0, start, Facts::default());
    walker.run();
    walker.found
}

impl Walker<'_> {
    fn enter(&mut self, pc: usize, machine: Machine, facts: Facts) {
        if let Some(block) = self.cfg.blocks.get(&pc) {
            self.queue.push_back(Path {
                block_pc: pc,
                insn: block.insn_start,
                machine,
                facts,
            });
        }
    }

    fn run(&mut self) {
        let mut visits: HashMap<(usize, Machine), u8> = HashMap::new();
        let mut instructions = 0usize;
        let mut blocks = 0usize;
        while let Some(mut path) = self.queue.pop_front() {
            let block = &self.cfg.blocks[&path.block_pc];
            if path.insn == block.insn_start {
                blocks += 1;
                // Identical states only differ in their assumptions. Explore the first as is and
                // the second without any, which covers every later one.
                let seen = visits
                    .entry((path.block_pc, path.machine.clone()))
                    .or_insert(0);
                *seen = seen.saturating_add(1);
                match *seen {
                    1 => {}
                    2 => path.facts = Facts::default(),
                    _ => continue,
                }
            }
            if blocks > MAX_BLOCK_VISITS {
                return;
            }
            let mut step = Step::Next;
            while matches!(step, Step::Next) && path.insn < block.insn_end {
                instructions += 1;
                if instructions > MAX_INSTRUCTIONS {
                    return;
                }
                step = execute(&self.code, &mut path.machine, &self.insns[path.insn]);
                path.insn += 1;
            }
            if let Step::Fork(_, _, bound) = &step {
                // Each fork is a path to store and resume, so it spends the same budget.
                instructions = instructions.saturating_add(*bound as usize);
            }
            self.follow(path, step, block.end_pc);
        }
    }

    fn follow(&mut self, path: Path, step: Step, next_pc: usize) {
        let Path {
            block_pc,
            insn,
            machine,
            facts,
        } = path;
        match step {
            Step::Next if self.cfg.blocks.contains_key(&next_pc) => {
                self.enter(next_pc, machine, facts);
            }
            // Running off the end of the code is an implicit `STOP`.
            Step::Next | Step::Accept => {
                self.found.accepts_unmatched_calls |= machine.matched.is_none();
            }
            Step::Abort => {}
            Step::Jump(target) => self.jump(block_pc, &target, machine, facts),
            Step::Branch(target, condition) => {
                self.branch(block_pc, next_pc, target, &condition, machine, facts);
            }
            Step::Fork(step, hash, bound) => {
                self.found.blocks.insert(block_pc);
                let index: SelectorHash = hash.iter().copied().chain([step]).collect();
                for i in 0..bound {
                    let constant = Word::new(i);
                    let mut fork = machine.clone();
                    fork.push(Value::constant(constant));
                    let predicate = Predicate::Selector {
                        hash: index.clone(),
                        op: 0x14,
                        constant,
                        from_code: false,
                    };
                    self.queue.push_back(Path {
                        block_pc,
                        insn,
                        machine: fork,
                        facts: facts.with(predicate, true),
                    });
                }
            }
        }
    }

    fn jump(&mut self, block_pc: usize, target: &Value, machine: Machine, facts: Facts) {
        let Value::Const { word, from_code } = target else {
            // Real code follows, it just cannot be named. A failed dispatch would be static.
            self.found.accepts_unmatched_calls |= machine.matched.is_none();
            return;
        };
        let Some(pc) = word
            .as_usize()
            .filter(|pc| self.cfg.valid_jumpdests.contains(pc))
        else {
            return;
        };
        if *from_code {
            self.found.blocks.insert(block_pc);
            if let Some(selector) = machine.matched {
                self.record(selector, pc, machine.value_rejected, true);
                return;
            }
        }
        self.enter(pc, machine, facts);
    }

    fn branch(
        &mut self,
        block_pc: usize,
        next_pc: usize,
        target: Value,
        condition: &Value,
        machine: Machine,
        facts: Facts,
    ) {
        let constant = condition.as_word().map(|word| word != Word::ZERO);
        let condition = condition.as_condition();
        if let Some(Condition {
            predicate: Predicate::Selector { .. },
            ..
        }) = condition
        {
            self.found.blocks.insert(block_pc);
        }
        for taken in [true, false] {
            if constant.is_some_and(|c| c != taken) {
                continue;
            }
            let to = if taken {
                target.clone()
            } else {
                Value::constant(Word::new(next_pc as u128))
            };
            let mut machine = machine.clone();
            let mut facts = facts.clone();
            let mut proven = None;
            if let Some(c) = &condition
                && let Some(holds) = if taken { c.if_nonzero } else { c.if_zero }
            {
                match &c.predicate {
                    Predicate::ValueIsZero => machine.value_rejected |= holds,
                    Predicate::Selector {
                        hash,
                        op,
                        constant,
                        from_code,
                    } => {
                        facts = facts.with(c.predicate.clone(), holds);
                        if hash.is_empty() && *op == 0x14 && holds {
                            proven = Some((*constant, *from_code));
                        }
                    }
                }
            }
            if let Some((constant, from_code)) = proven {
                let selector = constant.as_u128().and_then(|v| u32::try_from(v).ok());
                let Some(selector) = selector.filter(|&s| facts.admit(s)) else {
                    continue;
                };
                let selector = selector.to_be_bytes();
                let Some(pc) = to.as_usize().filter(|pc| self.is_entry(*pc, taken)) else {
                    continue;
                };
                if machine.matched.is_none() {
                    self.record(selector, pc, machine.value_rejected, false);
                }
                if !from_code {
                    continue;
                }
                machine.matched = Some(selector);
            }
            if taken {
                self.jump(block_pc, &to, machine, facts);
            } else if self.cfg.blocks.contains_key(&next_pc) {
                self.enter(next_pc, machine, facts);
            } else {
                self.found.accepts_unmatched_calls |= machine.matched.is_none();
            }
        }
    }

    fn is_entry(&self, pc: usize, jumped: bool) -> bool {
        if jumped {
            self.cfg.valid_jumpdests.contains(&pc)
        } else {
            self.cfg.blocks.contains_key(&pc)
        }
    }

    fn record(&mut self, selector: [u8; 4], pc: usize, value_rejected: bool, from_table: bool) {
        let found = Entry {
            pc,
            value_rejected,
            from_table,
        };
        self.found
            .entries
            .entry(selector)
            .and_modify(|entry| {
                if from_table && !entry.from_table {
                    *entry = found;
                } else if entry.from_table == from_table {
                    entry.value_rejected &= value_rejected;
                }
            })
            .or_insert(found);
    }
}

/// Execute one instruction. `code` backs `CODECOPY`.
fn execute(code: &[u8], m: &mut Machine, insn: &Instruction) -> Step {
    let op = insn.opcode.byte;
    match op {
        0x5f..=0x7f => m.push(
            insn.imm_as_word32()
                .map_or(Value::Unknown, |w| Value::constant(Word::from_be_bytes(w))),
        ),
        0x80..=0x8f => m.dup(usize::from(op - 0x7f)),
        0x90..=0x9f => m.swap(usize::from(op - 0x8f)),
        0x50 => drop(m.pop()),
        0x5b => {}
        0x01..=0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x14 | 0x16..=0x18 | 0x1b | 0x1c => {
            let (a, b) = (m.pop(), m.pop());
            if let Some(fork) = table_index(op, &a, &b) {
                return fork;
            }
            m.push(binary(op, a, b));
        }
        0x15 => {
            let value = m.pop();
            m.push(is_zero(&value));
        }
        0x19 => {
            let word = m.pop().as_word().and_then(|w| Word::apply_unary(op, w));
            m.push(word.map_or(Value::Unknown, Value::constant));
        }
        0x34 => m.push(Value::call_value()),
        0x35 => {
            let offset = m.pop();
            m.push(if offset.as_word() == Some(Word::ZERO) {
                Value::CalldataHead
            } else {
                Value::Unknown
            });
        }
        0x51 => {
            let offset = m.pop();
            m.push(m.memory.load_word(&offset));
        }
        0x52 => {
            let (offset, value) = (m.pop(), m.pop());
            m.memory.store_word(&offset, &value);
        }
        0x53 => {
            let (offset, _) = (m.pop(), m.pop());
            let len = Value::constant(Word::ONE);
            m.memory.write(&offset, &len, |_| Byte::Unknown);
        }
        0x37 | 0x39 | 0x3e | 0x5e => {
            let (dst, src, len) = (m.pop(), m.pop(), m.pop());
            let from = src.as_word().map(|w| w.as_usize().unwrap_or(usize::MAX));
            m.memory.write(&dst, &len, |i| match (op, from) {
                (0x39, Some(from)) => Byte::Const {
                    // Reads past the end of the code are zero.
                    byte: from
                        .checked_add(i)
                        .and_then(|at| code.get(at))
                        .copied()
                        .unwrap_or(0),
                    from_code: true,
                },
                (0x37, Some(from)) => calldata_byte(from.saturating_add(i)),
                _ => Byte::Unknown,
            });
        }
        0x3c => {
            for _ in 0..4 {
                m.pop();
            }
            m.memory.clobber();
        }
        0x56 => return Step::Jump(m.pop()),
        0x57 => {
            let (target, condition) = (m.pop(), m.pop());
            return Step::Branch(target, condition);
        }
        0xfd | 0xfe => return Step::Abort,
        0x00 | 0xf3 | 0xff => return Step::Accept,
        _ if insn.opcode.is_terminator => return Step::Abort,
        _ => {
            for _ in 0..insn.opcode.inputs {
                m.pop();
            }
            for _ in 0..insn.opcode.outputs {
                m.push(Value::Unknown);
            }
            // Storage writes, logs, creates, and calls (which also write their output).
            if matches!(op, 0x55 | 0x5d | 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa) {
                m.memory.clobber();
                return Step::Accept;
            }
        }
    }
    Step::Next
}

/// `hash(selector) % n` and `hash(selector) & (2^k - 1)` select one of a few table entries.
fn table_index(op: u8, a: &Value, b: &Value) -> Option<Step> {
    let (hash, constant, bound) = match (op, a, b) {
        (0x06, Value::Selector(hash), Value::Const { word, .. }) => (hash, *word, word.as_u128()?),
        (0x16, Value::Selector(hash), Value::Const { word, .. })
        | (0x16, Value::Const { word, .. }, Value::Selector(hash)) => {
            let bound = word.as_u128()?.checked_add(1)?;
            (hash, *word, Some(bound).filter(|n| n.is_power_of_two())?)
        }
        _ => return None,
    };
    let step = HashStep {
        op,
        constant,
        constant_on_top: false,
    };
    (1..=MAX_FANOUT)
        .contains(&bound)
        .then(|| Step::Fork(step, hash.clone(), bound))
}
