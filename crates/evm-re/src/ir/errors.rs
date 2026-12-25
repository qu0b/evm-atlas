//! Revert and Solidity custom-error selector recovery.
//!
//! Compilers rarely build and revert an error in one basic block: arguments go through shared ABI
//! encoders, the final `mload(0x40); SUB; REVERT` tail is deduplicated across errors, and via-IR
//! hoists constants such as `0x40` out of the block. So from every block, a bounded forward trace
//! follows each selector-shaped constant until it is dropped or a `REVERT` returns it.
//!
//! The trace knows exact constants and pointers of the form `symbol + constant`, plus a log of
//! memory accesses. A selector is reported only when the four bytes at the revert offset were last
//! written by one word, and the length is provably at least four. That word is a constant with nothing
//! but zeros after them, or it is unknown except for its first four bytes: `abi.encodeWithSelector`
//! of legacy solc writes the arguments first, and then puts the selector into the word before them.
//!
//! Unknown addresses may alias, so an unresolved write in between drops the candidate. Two facts
//! about compiler output are assumed instead of proven: `mload(0x40)` is a heap pointer at or above
//! `0x80`, and advancing a pointer by an unknown length does not wrap around.

use crate::cfa::{ContractFacts, EntryState, Word, fold_binary, fold_unary, is_likely_bitmask};
use crate::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use tiny_keccak::{Hasher, Keccak};

/// Blocks followed from one starting block.
const MAX_TRACE_BLOCKS: usize = 64;
/// Instructions stepped per contract over all traces.
const MAX_TRACE_INSNS: usize = 500_000;
/// Remembered memory accesses per path; forgetting the oldest only loses recall.
const MAX_LOG: usize = 48;
const MAX_STACK: usize = 128;
/// Pointer offsets beyond this are not address arithmetic.
const MAX_OFFSET: i64 = 1 << 32;
/// Callers followed from a function that the path did not enter through a call.
const MAX_CALLERS: usize = 4;
/// Longest signature that is hashed.
const MAX_HASHED: u64 = 128;
const FREE_POINTER_SLOT: u64 = 0x40;
/// solc reserves `[0, 0x80)` for scratch space, the free pointer, and the zero slot.
const HEAP_START: u64 = 0x80;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Val {
    Const(Word),
    /// `symbol + off`.
    Sym {
        id: usize,
        off: i64,
    },
}

/// An unknown word, bounded from below by `symbol >= root + floor` and `symbol >= min`.
#[derive(Clone, Copy)]
struct Symbol {
    root: usize,
    floor: i64,
    min: u64,
    kind: Kind,
    /// The first four bytes of the word, if they are known.
    head: Option<[u8; 4]>,
}

/// What an unknown word is used for, by increasing knowledge.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Word,
    /// Something was stored through it.
    Address,
    /// Derived from `mload(0x40)`, so at least `HEAP_START`.
    Heap,
}

#[derive(Clone, Copy)]
enum Access {
    /// `None` is an unknown value.
    Write(Option<Val>),
    /// A remembered `MLOAD` result, so loading the same address again yields the same symbol.
    Read(Val),
}

#[derive(Clone, Copy)]
struct LogEntry {
    at: Val,
    /// `None` is an unknown length.
    len: Option<u64>,
    access: Access,
}

enum Overlap {
    Disjoint,
    /// The entry contains the whole queried range, starting this many bytes into the entry.
    Covers(u64),
    Unknown,
}

#[derive(Clone)]
struct Path {
    /// Bottom to top. Items below it are unknown and materialize on demand.
    stack: Vec<Val>,
    log: Vec<LogEntry>,
    /// Whether the oldest accesses were forgotten, so that memory known at the start may be stale.
    truncated: bool,
}

/// Recover the selectors of all errors whose encoding can be followed to a `REVERT`.
pub(super) fn recover_revert_selectors(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    facts: &ContractFacts,
) -> Vec<String> {
    let mut tracer = Tracer {
        insns,
        cfg,
        symbols: Vec::new(),
        budget: MAX_TRACE_INSNS,
        selectors: BTreeSet::new(),
        returns: &facts.returns,
        entry_memory: &BTreeMap::new(),
    };
    let unknown = EntryState::default();
    for &pc in cfg.blocks.keys() {
        tracer.trace(pc, facts.entry_constants.get(&pc).unwrap_or(&unknown));
    }
    let hex_selector = |s: &[u8; 4]| format!("0x{}", hex::encode(s));
    tracer.selectors.iter().map(hex_selector).collect()
}

struct Tracer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    symbols: Vec<Symbol>,
    budget: usize,
    selectors: BTreeSet<[u8; 4]>,
    /// Where a block returns to if its caller is not on the path.
    returns: &'a BTreeMap<usize, BTreeSet<usize>>,
    /// Memory at the start of the current trace, for example variables that via-IR moved there.
    entry_memory: &'a BTreeMap<u64, Word>,
}

impl<'a> Tracer<'a> {
    fn trace(&mut self, start: usize, entry: &'a EntryState) {
        self.symbols.clear();
        self.entry_memory = &entry.memory;
        let mut seeded = Vec::with_capacity(entry.stack.len() + 16);
        for word in &entry.stack {
            seeded.push(word.map_or_else(|| self.fresh(), Val::Const));
        }
        let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
        let mut work = vec![(
            start,
            Path {
                stack: seeded,
                log: Vec::new(),
                truncated: false,
            },
        )];
        for _ in 0..MAX_TRACE_BLOCKS {
            let Some((pc, mut path)) = work.pop() else {
                return;
            };
            let Some(blk) = self.cfg.blocks.get(&pc) else {
                continue;
            };
            let body = &self.insns[blk.insn_start..blk.insn_end];
            let Some(left) = self.budget.checked_sub(body.len()) else {
                return;
            };
            self.budget = left;
            *visits.entry(pc).or_default() += 1;
            let branch = body.iter().fold(None, |_, insn| self.step(&mut path, insn));
            if self.carries_selector(&path) {
                let mut next = self.successors(blk, branch, path);
                // Least visited first, so that copy loops are left after one round and an encoder
                // shared by several arguments of one error can be entered again.
                next.sort_by_key(|(pc, _)| Reverse(visits.get(pc).copied()));
                work.extend(next);
            }
        }
    }

    /// `branch` is the `(target, condition)` consumed by the block's final jump.
    fn successors(
        &self,
        blk: &BasicBlock,
        branch: Option<(Val, Val)>,
        path: Path,
    ) -> Vec<(usize, Path)> {
        let Some((target, condition)) = branch else {
            // Only a fallthrough block has edges here.
            let edges = blk.edges.iter();
            return edges.map(|e| (e.target_pc, path.clone())).collect();
        };
        let taken = match condition {
            Val::Const(w) => Some(w != [0; 32]),
            Val::Sym { .. } => None,
        };
        let mut next = Vec::with_capacity(2);
        if taken != Some(true) {
            let mut edges = blk.edges.iter();
            let fallthrough = edges.find(|e| e.kind == EdgeKind::ConditionalJumpFalse);
            next.extend(fallthrough.map(|e| (e.target_pc, path.clone())));
        }
        if let (Val::Sym { .. }, Some(true)) = (target, taken) {
            let callers = self.returns.get(&blk.start_pc).into_iter().flatten();
            next.extend(callers.take(MAX_CALLERS).map(|&pc| (pc, path.clone())));
        } else if taken != Some(false) {
            let target = as_u64(&target).and_then(|pc| usize::try_from(pc).ok());
            let target = target.filter(|pc| self.cfg.valid_jumpdests.contains(pc));
            next.extend(target.map(|pc| (pc, path)));
        }
        next
    }

    /// Execute one instruction; jumps return their `(target, condition)`.
    fn step(&mut self, path: &mut Path, insn: &Instruction) -> Option<(Val, Val)> {
        let op = insn.opcode.byte;
        match op {
            0x5f..=0x7f => {
                let word = insn
                    .imm_as_word32()
                    .map_or_else(|| self.fresh(), Val::Const);
                path.push(word);
            }
            0x80..=0x8f => {
                let top = self.require(path, usize::from(op - 0x80) + 1);
                path.push(path.stack[top - usize::from(op - 0x80)]);
            }
            0x90..=0x9f => {
                let top = self.require(path, usize::from(op - 0x90) + 2);
                path.stack.swap(top, top - usize::from(op - 0x90) - 1);
            }
            0x01 | 0x03 => {
                let (a, b) = (self.pop(path), self.pop(path));
                let value = if op == 0x01 {
                    self.add(a, b)
                } else {
                    self.sub(a, b)
                };
                path.push(value);
            }
            0x20 => {
                let (at, len) = (self.pop(path), self.pop(path));
                let hash = self.hash(path, at, len).map(Val::Const);
                path.push(hash.unwrap_or_else(|| self.fresh()));
            }
            0x51 => {
                let at = self.pop(path);
                let value = self.load(path, at);
                path.push(value);
            }
            0x52 => {
                let (at, value) = (self.pop(path), self.pop(path));
                if let Val::Sym { id, .. } = at {
                    self.symbols[id].kind = self.symbols[id].kind.max(Kind::Address);
                }
                path.record(at, Some(32), Access::Write(Some(value)));
            }
            0x56 => return Some((self.pop(path), constant(1))),
            0x57 => return Some((self.pop(path), self.pop(path))),
            0xfd => {
                let (at, len) = (self.pop(path), self.pop(path));
                self.record_revert(path, at, len);
            }
            _ => {
                let mut args = [constant(0); 7];
                let inputs = usize::from(insn.opcode.inputs);
                for i in 0..inputs {
                    let arg = self.pop(path);
                    if let Some(slot) = args.get_mut(i) {
                        *slot = arg;
                    }
                }
                let written = match op {
                    0x53 => Some((args[0], constant(1))),
                    0x37 | 0x39 | 0x3e | 0x5e => Some((args[0], args[2])),
                    0x3c => Some((args[1], args[3])),
                    0xf1 | 0xf2 => Some((args[5], args[6])),
                    0xf4 | 0xfa => Some((args[4], args[5])),
                    _ => None,
                };
                if let Some((at, len)) = written {
                    path.record(at, as_u64(&len), Access::Write(None));
                }
                let result = match (inputs, args[0], args[1]) {
                    (1, Val::Const(a), _) => fold_unary(op, &a).map(Val::Const),
                    (2, Val::Const(a), Val::Const(b)) => fold_binary(op, &a, &b).map(Val::Const),
                    (2, a, b) => self.combine_heads(op, a, b),
                    _ => None,
                };
                for _ in 0..insn.opcode.outputs {
                    let value = result.unwrap_or_else(|| self.fresh());
                    path.push(value);
                }
            }
        }
        None
    }

    fn record_revert(&mut self, path: &Path, at: Val, len: Val) {
        if self.min(len) < 4 {
            return;
        }
        let (word, offset) = match self.lookup(path, at, 4) {
            Some((Val::Const(word), offset)) => (word, offset),
            Some((value @ Val::Sym { .. }, 0)) => {
                self.selectors
                    .extend(self.head(value).filter(|h| *h != [0; 4]));
                return;
            }
            _ => return,
        };
        // The rest of the word must be empty, or it is some other left-aligned data. What precedes
        // the offset is not returned: hand-written code packs two selectors into one word.
        let returned = &word[offset as usize..];
        if let Some((selector, after)) = returned.split_first_chunk::<4>()
            && *selector != [0; 4]
            && after.iter().all(|&b| b == 0)
        {
            self.selectors.insert(*selector);
        }
    }

    fn fresh(&mut self) -> Val {
        self.root(Kind::Word, 0)
    }

    fn root(&mut self, kind: Kind, min: u64) -> Val {
        self.symbol(self.symbols.len(), 0, min, kind)
    }

    fn symbol(&mut self, root: usize, floor: i64, min: u64, kind: Kind) -> Val {
        self.symbols.push(Symbol {
            root,
            floor,
            min,
            kind,
            head: None,
        });
        Val::Sym {
            id: self.symbols.len() - 1,
            off: 0,
        }
    }

    /// The first four bytes of a word, if they are known and not the start of longer constant data.
    fn head(&self, v: Val) -> Option<[u8; 4]> {
        match v {
            Val::Const(w) => {
                let (head, after) = w.split_first_chunk::<4>()?;
                (*head == [0; 4] || after.iter().all(|&b| b == 0)).then_some(*head)
            }
            Val::Sym { id, off: 0 } => self.symbols[id].head,
            Val::Sym { .. } => None,
        }
    }

    /// The result of `AND` or `OR` on a word that is not known, if its first four bytes are.
    fn combine_heads(&mut self, op: u8, a: Val, b: Val) -> Option<Val> {
        let (x, y) = (self.head(a), self.head(b));
        let head = match (op, x, y) {
            (0x16, Some([0, 0, 0, 0]), _) | (0x16, _, Some([0, 0, 0, 0])) => [0; 4],
            (0x16, Some(x), Some(y)) => std::array::from_fn(|i| x[i] & y[i]),
            (0x17, Some(x), Some(y)) => std::array::from_fn(|i| x[i] | y[i]),
            _ => return None,
        };
        let value = self.fresh();
        if let Some(symbol) = self.symbols.last_mut() {
            symbol.head = Some(head);
        }
        Some(value)
    }

    /// Whether any value that could still become an error selector is alive on this path.
    fn carries_selector(&self, path: &Path) -> bool {
        let selector = |v: Val| match v {
            // One left-aligned selector, or up to two right-aligned ones. Values up to 16 bits are
            // offsets, lengths, and code addresses.
            Val::Const(w) => {
                (w[..4] != [0; 4] && w[4..] == [0; 28])
                    || (w[24..30] != [0; 6] && w[..24] == [0; 24])
            }
            Val::Sym { .. } => self.head(v).is_some_and(|head| head != [0; 4]),
        };
        // solc before 0.5 keeps all of `bytes4(keccak256(..))` and only masks it where it is stored.
        let hash = |v: Val| matches!(v, Val::Const(w) if w[0] != 0 && !is_likely_bitmask(&w));
        let mut stored = path.log.iter().filter_map(|e| match e.access {
            Access::Write(value) => value,
            Access::Read(_) => None,
        });
        // The selector may also come after its arguments, which start four bytes into a word.
        let arguments = |v: Val| match v {
            Val::Sym { id, off } if self.symbols[id].kind == Kind::Heap => {
                self.floor(id, off).1.rem_euclid(32) == 4
            }
            _ => false,
        };
        let mut stack = path.stack.iter().copied();
        stack.any(|v| selector(v) || hash(v) || arguments(v)) || stored.any(selector)
    }

    /// Materialize missing stack items as unknowns; returns the index of the top.
    fn require(&mut self, path: &mut Path, depth: usize) -> usize {
        while path.stack.len() < depth {
            let unknown = self.fresh();
            path.stack.insert(0, unknown);
        }
        path.stack.len() - 1
    }

    fn pop(&mut self, path: &mut Path) -> Val {
        path.stack.pop().unwrap_or_else(|| self.fresh())
    }

    /// Lower bound of an unsigned word.
    fn min(&self, v: Val) -> u64 {
        match v {
            Val::Const(_) => as_u64(&v).unwrap_or(u64::MAX),
            Val::Sym { id, off } => self.symbols[id].min.saturating_add_signed(off),
        }
    }

    /// `(root, floor)` with `v >= root + floor`.
    fn floor(&self, id: usize, off: i64) -> (usize, i64) {
        let s = &self.symbols[id];
        (s.root, s.floor.saturating_add(off))
    }

    fn add(&mut self, a: Val, b: Val) -> Val {
        match (a, b) {
            (Val::Const(x), Val::Const(y)) => {
                fold_binary(0x01, &x, &y).map_or_else(|| self.fresh(), Val::Const)
            }
            (Val::Sym { id, off }, Val::Const(c)) | (Val::Const(c), Val::Sym { id, off }) => {
                self.shift(id, off, as_offset(&c))
            }
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let min = self.min(a).saturating_add(self.min(b));
                // The operand known to be a pointer is the base, the other one an index.
                let (kind_x, kind_y) = (self.symbols[x].kind, self.symbols[y].kind);
                let (id, off, index) = match kind_x.cmp(&kind_y) {
                    Ordering::Greater => (x, dx, b),
                    Ordering::Less => (y, dy, a),
                    Ordering::Equal => return self.root(Kind::Word, min),
                };
                let (root, floor) = self.floor(id, off);
                let advance = i64::try_from(self.min(index)).unwrap_or(MAX_OFFSET);
                self.symbol(root, floor.saturating_add(advance), min, kind_x.max(kind_y))
            }
        }
    }

    fn sub(&mut self, a: Val, b: Val) -> Val {
        match (a, b) {
            (Val::Const(x), Val::Const(y)) => {
                fold_binary(0x03, &x, &y).map_or_else(|| self.fresh(), Val::Const)
            }
            (Val::Sym { id, off }, Val::Const(c)) => self.shift(id, off, as_offset(&c).map(|c| -c)),
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let (root, floor) = self.floor(x, dx);
                let least = |len: i64| u64::try_from(len).unwrap_or(0);
                if x == y && dx >= dy {
                    constant(least(dx - dy))
                } else if root == y {
                    self.root(Kind::Word, least(floor.saturating_sub(dy)))
                } else {
                    self.fresh()
                }
            }
            (Val::Const(_), Val::Sym { .. }) => self.fresh(),
        }
    }

    fn shift(&mut self, id: usize, off: i64, by: Option<i64>) -> Val {
        by.and_then(|by| off.checked_add(by))
            .filter(|off| (-MAX_OFFSET..=MAX_OFFSET).contains(off))
            .map_or_else(|| self.fresh(), |off| Val::Sym { id, off })
    }

    fn load(&mut self, path: &mut Path, at: Val) -> Val {
        let free_pointer = as_u64(&at) == Some(FREE_POINTER_SLOT);
        let known = self.lookup(path, at, 32).map(|(value, _)| value);
        let known = known.filter(|value| match *value {
            // A new allocation is measured from its own start, not from the one before.
            Val::Sym { id, .. } if free_pointer => {
                self.symbols[id].kind == Kind::Heap && self.symbols[id].root == id
            }
            _ => true,
        });
        known.unwrap_or_else(|| {
            let kind = if free_pointer { Kind::Heap } else { Kind::Word };
            let value = self.root(kind, 0);
            path.record(at, Some(32), Access::Read(value));
            value
        })
    }

    /// The hash of memory that is known, such as a signature: solc only computes
    /// `keccak256("Name(..)")` itself when it optimizes.
    fn hash(&mut self, path: &Path, at: Val, len: Val) -> Option<Word> {
        let len = as_u64(&len).filter(|len| *len <= MAX_HASHED)?;
        let mut bytes = Vec::with_capacity(MAX_HASHED as usize);
        for start in (0..len).step_by(32) {
            let at = self.add(at, constant(start));
            let part = 32.min(len - start);
            let (Val::Const(word), offset) = self.lookup(path, at, part)? else {
                return None;
            };
            bytes.extend_from_slice(&word[offset as usize..(offset + part) as usize]);
        }
        let (mut hasher, mut hash) = (Keccak::v256(), [0; 32]);
        hasher.update(&bytes);
        hasher.finalize(&mut hash);
        Some(hash)
    }

    /// The value last stored over all of `[at, at + len)` and the range's offset in it.
    fn lookup(&self, path: &Path, at: Val, len: u64) -> Option<(Val, u64)> {
        for entry in path.log.iter().rev() {
            match (self.overlap(entry, at, len), entry.access) {
                (Overlap::Covers(offset), Access::Write(value)) => {
                    return value.map(|value| (value, offset));
                }
                (Overlap::Covers(offset), Access::Read(value)) => return Some((value, offset)),
                (Overlap::Unknown, Access::Write(_)) => return None,
                (Overlap::Disjoint, _) | (Overlap::Unknown, Access::Read(_)) => {}
            }
        }
        let at = as_u64(&at).filter(|_| !path.truncated)?;
        // The free pointer has to stay a symbol: writes at an unknown distance above a symbol are
        // known to be above it, and nothing is known about them if it is a number.
        let known = self.entry_memory.range(..=at).next_back();
        let (&start, word) = known.filter(|(at, _)| **at != FREE_POINTER_SLOT)?;
        let covered = at.checked_add(len)? <= start.checked_add(32)?;
        covered.then_some((Val::Const(*word), at - start))
    }

    fn overlap(&self, entry: &LogEntry, at: Val, len: u64) -> Overlap {
        let end = |start: i128, len: Option<u64>| len.map(|l| start + i128::from(l));
        let exact = |start: i128, query: i128| {
            let query_end = query + i128::from(len);
            let entry_end = end(start, entry.len);
            if entry_end.is_some_and(|e| e <= query) || query_end <= start {
                Overlap::Disjoint
            } else if start <= query && entry_end.is_some_and(|e| query_end <= e) {
                Overlap::Covers((query - start) as u64)
            } else {
                Overlap::Unknown
            }
        };
        let disjoint_if = |c: bool| {
            if c {
                Overlap::Disjoint
            } else {
                Overlap::Unknown
            }
        };
        match (entry.at, at) {
            (Val::Const(_), Val::Const(_)) => match (as_u64(&entry.at), as_u64(&at)) {
                (Some(start), Some(query)) => exact(start.into(), query.into()),
                // Memory never grows that far: one of the two accesses cannot happen.
                _ => Overlap::Disjoint,
            },
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) if x == y => {
                exact(dx.into(), dy.into())
            }
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let (entry_root, entry_floor) = self.floor(x, dx);
                let (query_root, query_floor) = self.floor(y, dy);
                disjoint_if(
                    (entry_root == y && entry_floor >= dy.saturating_add_unsigned(len))
                        || (query_root == x
                            && end(dx.into(), entry.len).is_some_and(|e| e <= query_floor.into())),
                )
            }
            (Val::Const(_), Val::Sym { id, off }) => {
                disjoint_if(self.is_heap(id, off) && is_reserved(&entry.at, entry.len))
            }
            (Val::Sym { id, off }, Val::Const(_)) => {
                disjoint_if(self.is_heap(id, off) && is_reserved(&at, Some(len)))
            }
        }
    }

    fn is_heap(&self, id: usize, off: i64) -> bool {
        self.symbols[id].kind == Kind::Heap && self.floor(id, off).1 >= 0
    }
}

impl Path {
    fn push(&mut self, v: Val) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(v);
    }

    fn record(&mut self, at: Val, len: Option<u64>, access: Access) {
        if len == Some(0) {
            return;
        }
        if self.log.len() >= MAX_LOG {
            self.log.remove(0);
            self.truncated = true;
        }
        self.log.push(LogEntry { at, len, access });
    }
}

fn constant(v: u64) -> Val {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&v.to_be_bytes());
    Val::Const(word)
}

/// Whether `[at, at + len)` lies in the memory solc never allocates from.
fn is_reserved(at: &Val, len: Option<u64>) -> bool {
    let end = as_u64(at)
        .zip(len)
        .and_then(|(at, len)| at.checked_add(len));
    end.is_some_and(|end| end <= HEAP_START)
}

fn as_u64(v: &Val) -> Option<u64> {
    let Val::Const(word) = v else { return None };
    let (high, low) = word.split_last_chunk::<8>()?;
    high.iter()
        .all(|&b| b == 0)
        .then(|| u64::from_be_bytes(*low))
}

/// A word as a small signed offset (`ADD` with a two's-complement constant moves a pointer back).
fn as_offset(word: &Word) -> Option<i64> {
    let (high, low) = word.split_last_chunk::<8>()?;
    let low = i64::from_be_bytes(*low);
    let sign = if low < 0 { 0xff } else { 0 };
    let small = (-MAX_OFFSET..=MAX_OFFSET).contains(&low);
    (small && high.iter().all(|&b| b == sign)).then_some(low)
}
