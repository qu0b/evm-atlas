//! Stage-3 research: standalone ERC-6909 Minimal Multi-Token Standard security analyzer.
//!
//! This integration test intentionally keeps the prototype self-contained (zero edits to
//! `crates/evm-re/src/`) while reusing `evm_re`'s metadata stripping, disassembler, CFG and
//! dispatcher recovery.  Every selector and the ERC-6909 ERC-165 interface id are verified
//! against a fresh Keccak-256 computation in the tests below.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Word = [u8; 32];

const ZERO_WORD: Word = [0u8; 32];
const MAX_WORD: Word = [0xffu8; 32];
const ONE_WORD: Word = {
    let mut w = [0u8; 32];
    w[31] = 1;
    w
};

const SEL_TRANSFER: [u8; 4] = [0x09, 0x5b, 0xcd, 0xb6];
const SEL_TRANSFER_FROM: [u8; 4] = [0xfe, 0x99, 0x04, 0x9a];
const SEL_APPROVE: [u8; 4] = [0x42, 0x6a, 0x84, 0x93];
const SEL_SET_OPERATOR: [u8; 4] = [0x55, 0x8a, 0x72, 0x97];
const SEL_BALANCE_OF: [u8; 4] = [0x00, 0xfd, 0xd5, 0x8e];
const SEL_ALLOWANCE: [u8; 4] = [0x59, 0x8a, 0xf9, 0xe7];
const SEL_IS_OPERATOR: [u8; 4] = [0xb6, 0x36, 0x3c, 0xf2];
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x01, 0xff, 0xc9, 0xa7];
const ERC165_INVALID_ID: [u8; 4] = [0xff, 0xff, 0xff, 0xff];
const ERC6909_INTERFACE_ID: [u8; 4] = [0x0f, 0x63, 0x2f, 0xb3];

const DETECTOR_TRANSFER_FROM_GUARD: &str = "Erc6909TransferFromMissingAllowanceOrOperatorGuard";
const DETECTOR_SELF_TRANSFER: &str = "Erc6909SelfTransferBalanceInflation";
const DETECTOR_MISSING_RETURN: &str = "Erc6909MissingReturnTrueBool";
const DETECTOR_UNPROTECTED_MINT_BURN: &str = "Erc6909UnprotectedMintOrBurn";
const DETECTOR_APPROVAL_CALLER_BINDING: &str = "Erc6909ApprovalCallerBinding";

// ---------------------------------------------------------------------------
// 256-bit word helpers (big-endian, wrapping arithmetic as on the EVM)
// ---------------------------------------------------------------------------

fn word_from_u64(v: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_to_usize(w: &Word) -> Option<usize> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&w[24..32]);
    usize::try_from(u64::from_be_bytes(tail)).ok()
}

fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_not(a: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn word_and(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_lt(a: &Word, b: &Word) -> bool {
    a < b
}

fn word_bit(w: &Word, from_lsb: usize) -> bool {
    if from_lsb >= 256 {
        return false;
    }
    let byte_idx = 31 - (from_lsb / 8);
    let bit_idx = from_lsb % 8;
    (w[byte_idx] >> bit_idx) & 1 == 1
}

fn word_set_bit(w: &mut Word, from_lsb: usize) {
    if from_lsb >= 256 {
        return;
    }
    let byte_idx = 31 - (from_lsb / 8);
    let bit_idx = from_lsb % 8;
    w[byte_idx] |= 1 << bit_idx;
}

fn word_shr(value: &Word, shift: usize) -> Word {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let mut out = ZERO_WORD;
    for i in 0..(256 - shift) {
        if word_bit(value, i + shift) {
            word_set_bit(&mut out, i);
        }
    }
    out
}

fn word_shl(value: &Word, shift: usize) -> Word {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let mut out = ZERO_WORD;
    for i in 0..(256 - shift) {
        if word_bit(value, i) {
            word_set_bit(&mut out, i + shift);
        }
    }
    out
}

fn is_address_mask(w: &Word) -> bool {
    w[..12].iter().all(|&b| b == 0) && w[12..].iter().all(|&b| b == 0xff)
}

// ---------------------------------------------------------------------------
// Symbolic values, predicates and lightweight storage-slot parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Lt,
    Gt,
    And,
    Or,
    Xor,
    Shr,
    Shl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UnOp {
    IsZero,
    Not,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Val {
    Const(Word),
    Caller,
    Origin,
    Address,
    CallData(u64),
    SLoad(Box<Val>),
    Keccak(Vec<Val>),
    Bin(BinOp, Box<Val>, Box<Val>),
    Unary(UnOp, Box<Val>),
    Unknown(u32),
}

impl Val {
    fn is_const(&self) -> Option<&Word> {
        match self {
            Val::Const(w) => Some(w),
            _ => None,
        }
    }

    fn s_load_slot(&self) -> Option<&Val> {
        match self {
            Val::SLoad(slot) => Some(slot),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Formula {
    Const(bool),
    Eq(Val, Val),
    Ne(Val, Val),
    Lt(Val, Val),
    Ge(Val, Val),
    NonZero(Val),
    Zero(Val),
    And(Vec<Formula>),
    Or(Vec<Formula>),
}

fn f_eq(a: Val, b: Val) -> Formula {
    if b < a {
        Formula::Eq(b, a)
    } else {
        Formula::Eq(a, b)
    }
}

fn f_ne(a: Val, b: Val) -> Formula {
    if b < a {
        Formula::Ne(b, a)
    } else {
        Formula::Ne(a, b)
    }
}

fn f_lt(a: Val, b: Val) -> Formula {
    if a == b {
        Formula::Const(false)
    } else {
        Formula::Lt(a, b)
    }
}

fn f_ge(a: Val, b: Val) -> Formula {
    if a == b {
        Formula::Const(true)
    } else {
        Formula::Ge(a, b)
    }
}

fn make_and(parts: Vec<Formula>) -> Formula {
    let mut flat = Vec::new();
    for p in parts {
        match p {
            Formula::Const(false) => return Formula::Const(false),
            Formula::Const(true) => {}
            Formula::And(inner) => flat.extend(inner),
            other => flat.push(other),
        }
    }
    flat.sort();
    flat.dedup();
    match flat.len() {
        0 => Formula::Const(true),
        1 => flat.pop().unwrap(),
        _ => Formula::And(flat),
    }
}

fn make_or(parts: Vec<Formula>) -> Formula {
    let mut flat = Vec::new();
    for p in parts {
        match p {
            Formula::Const(true) => return Formula::Const(true),
            Formula::Const(false) => {}
            Formula::Or(inner) => flat.extend(inner),
            other => flat.push(other),
        }
    }
    // If F and !F are both disjuncts, this is a tautology.
    for (i, a) in flat.iter().enumerate() {
        let na = negate_formula(a);
        if flat.iter().skip(i + 1).any(|b| *b == na) {
            return Formula::Const(true);
        }
    }
    flat.sort();
    flat.dedup();
    match flat.len() {
        0 => Formula::Const(false),
        1 => flat.pop().unwrap(),
        _ => Formula::Or(flat),
    }
}

fn negate_formula(f: &Formula) -> Formula {
    match f {
        Formula::Const(b) => Formula::Const(!*b),
        Formula::Eq(a, b) => f_ne(a.clone(), b.clone()),
        Formula::Ne(a, b) => f_eq(a.clone(), b.clone()),
        Formula::Lt(a, b) => f_ge(a.clone(), b.clone()),
        Formula::Ge(a, b) => f_lt(a.clone(), b.clone()),
        Formula::NonZero(v) => Formula::Zero(v.clone()),
        Formula::Zero(v) => Formula::NonZero(v.clone()),
        Formula::And(ps) => make_or(ps.iter().map(negate_formula).collect()),
        Formula::Or(ps) => make_and(ps.iter().map(negate_formula).collect()),
    }
}

fn to_condition(v: &Val) -> Formula {
    match v {
        Val::Const(w) => Formula::Const(!word_is_zero(w)),
        Val::Bin(op, a, b) => match op {
            BinOp::Eq => f_eq((**a).clone(), (**b).clone()),
            BinOp::Lt => f_lt((**a).clone(), (**b).clone()),
            BinOp::Gt => f_lt((**b).clone(), (**a).clone()),
            BinOp::And => make_and(vec![to_condition(a), to_condition(b)]),
            BinOp::Or => make_or(vec![to_condition(a), to_condition(b)]),
            _ => Formula::NonZero(v.clone()),
        },
        Val::Unary(UnOp::IsZero, inner) => {
            if let Val::Unary(UnOp::Not, x) = inner.as_ref() {
                // ISZERO(NOT(x)) <=> x == type(uint256).max
                return f_eq((**x).clone(), Val::Const(MAX_WORD));
            }
            negate_formula(&to_condition(inner))
        }
        _ => Formula::NonZero(v.clone()),
    }
}

fn has_contradiction(assumps: &[Formula]) -> bool {
    let mut atoms: Vec<&Formula> = Vec::new();
    fn collect<'a>(f: &'a Formula, out: &mut Vec<&'a Formula>) {
        match f {
            Formula::And(ps) => {
                for p in ps {
                    collect(p, out);
                }
            }
            Formula::Const(false) => out.push(f),
            _ => out.push(f),
        }
    }
    for a in assumps {
        collect(a, &mut atoms);
    }
    for (i, a) in atoms.iter().enumerate() {
        if matches!(a, Formula::Const(false)) {
            return true;
        }
        let na = negate_formula(a);
        if atoms.iter().skip(i + 1).any(|b| **b == na) {
            return true;
        }
        // Same symbolic value constrained to two distinct constants is unsatisfiable.
        if let Formula::Eq(x, y) = a {
            let pair = x
                .is_const()
                .map(|w| (*w, y))
                .or_else(|| y.is_const().map(|w| (*w, x)));
            if let Some((w, v)) = pair {
                for b in atoms.iter().skip(i + 1) {
                    if let Formula::Eq(c, d) = b {
                        let pair2 = c
                            .is_const()
                            .map(|w2| (*w2, d))
                            .or_else(|| d.is_const().map(|w2| (*w2, c)));
                        if let Some((w2, v2)) = pair2
                            && v2 == v
                            && w != w2
                        {
                            return true;
                        }
                    }
                }
                if word_is_zero(&w) && atoms.iter().any(|b| *b == &Formula::NonZero(v.clone())) {
                    return true;
                }
                if !word_is_zero(&w) && atoms.iter().any(|b| *b == &Formula::Zero(v.clone())) {
                    return true;
                }
            }
        }
    }
    false
}

fn add_assumption(assumps: &mut Vec<Formula>, f: Formula) -> bool {
    match f {
        Formula::Const(false) => false,
        Formula::Const(true) => true,
        Formula::And(parts) => {
            for p in parts {
                if !add_assumption(assumps, p) {
                    return false;
                }
            }
            true
        }
        other => {
            if assumps.contains(&other) {
                return true;
            }
            let neg = negate_formula(&other);
            if assumps
                .iter()
                .any(|a| *a == neg || negate_formula(a) == other)
            {
                return false;
            }
            assumps.push(other);
            if has_contradiction(assumps) {
                assumps.pop();
                return false;
            }
            true
        }
    }
}

fn flatten_atoms<'a>(f: &'a Formula, out: &mut Vec<&'a Formula>) {
    match f {
        Formula::And(ps) => {
            for p in ps {
                flatten_atoms(p, out);
            }
        }
        _ => out.push(f),
    }
}

fn atom_entails(atom: &Formula, goal: &Formula) -> bool {
    if atom == goal {
        return true;
    }
    match (atom, goal) {
        (Formula::Eq(a, b), Formula::NonZero(v)) if a == v || b == v => {
            let other = if a == v { b } else { a };
            other.is_const().map(|w| !word_is_zero(w)).unwrap_or(false)
        }
        (Formula::Eq(a, b), Formula::Zero(v)) if a == v || b == v => {
            let other = if a == v { b } else { a };
            other.is_const().map(word_is_zero).unwrap_or(false)
        }
        // x != 0 and 0 < x (or x >= nonzero constant) both imply x != 0.
        (Formula::Ne(a, b), Formula::NonZero(v)) if a == v || b == v => {
            let other = if a == v { b } else { a };
            other.is_const().map(word_is_zero).unwrap_or(false)
        }
        (Formula::Lt(a, b), Formula::NonZero(v)) if a.is_const() == Some(&ZERO_WORD) && b == v => {
            true
        }
        (Formula::Ge(a, b), Formula::NonZero(v)) if a == v => {
            b.is_const().map(|w| !word_is_zero(w)).unwrap_or(false)
        }
        (Formula::NonZero(v), Formula::Zero(gv)) if v == gv => false,
        (Formula::Eq(a, b), Formula::Eq(c, d)) => (a == c && b == d) || (a == d && b == c),
        (Formula::Lt(a, b), Formula::Lt(c, d)) => a == c && b == d,
        (Formula::Ge(a, b), Formula::Ge(c, d)) => a == c && b == d,
        _ => false,
    }
}

fn implies(assumps: &[Formula], goal: &Formula) -> bool {
    if *goal == Formula::Const(true) {
        return true;
    }
    if *goal == Formula::Const(false) {
        return has_contradiction(assumps);
    }
    if has_contradiction(assumps) {
        return true;
    }
    if assumps.contains(goal) {
        return true;
    }
    if let Formula::And(gs) = goal {
        return gs.iter().all(|g| implies(assumps, g));
    }
    let mut atoms: Vec<&Formula> = Vec::new();
    for a in assumps {
        flatten_atoms(a, &mut atoms);
    }
    if atoms.contains(&goal) {
        return true;
    }
    if let Formula::Or(gs) = goal {
        // A direct disjunct entailed by the assumptions is sufficient.  Use full
        // implication for Ge disjuncts so U256::MAX sentinel facts entail allowance>=amount.
        for g in gs {
            if matches!(g, Formula::Or(_)) {
                continue;
            }
            if atoms.iter().any(|a| atom_entails(a, g)) {
                return true;
            }
            if matches!(g, Formula::Ge(_, _)) && refine_ge_implication(assumps, g) {
                return true;
            }
        }
        // Or(disjuncts) in the assumptions entails goal if every disjunct entails
        // one of the goal's disjuncts.  Do NOT accept `goal => assumption` here.
        for a in assumps {
            if let Formula::Or(parts) = a {
                let all_covered = parts
                    .iter()
                    .all(|p| gs.iter().any(|g| p == g || atom_entails(p, g)));
                if all_covered {
                    return true;
                }
            }
        }
        return false;
    }
    atoms.iter().any(|a| atom_entails(a, goal))
}

fn implies_ge(atoms: &[&Formula], a: &Val, b: &Val) -> bool {
    if a == b {
        return true;
    }
    // MAX is >= every uint256.
    let max_a = atoms.iter().any(|f| match f {
        Formula::Eq(x, y) => {
            (x == a && matches!(y, Val::Const(w) if *w == MAX_WORD))
                || (y == a && matches!(x, Val::Const(w) if *w == MAX_WORD))
        }
        _ => false,
    });
    if max_a {
        return true;
    }
    if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const())
        && wa >= wb
    {
        return true;
    }
    // Strictly greater implies greater-or-equal: `b < a` => `a >= b`.
    if atoms
        .iter()
        .any(|f| matches!(f, Formula::Lt(x, y) if x == b && y == a))
    {
        return true;
    }
    // Every nonzero uint256 is >= 0.
    if b.is_const() == Some(&ZERO_WORD)
        && atoms
            .iter()
            .any(|f| atom_entails(f, &Formula::NonZero(a.clone())))
    {
        return true;
    }
    false
}

fn refine_ge_implication(assumps: &[Formula], goal: &Formula) -> bool {
    if let Formula::Ge(a, b) = goal {
        let mut atoms = Vec::new();
        for f in assumps {
            flatten_atoms(f, &mut atoms);
        }
        if implies_ge(&atoms, a, b) {
            return true;
        }
    }
    implies(assumps, goal)
}

// Parsed mapping slot: a base slot (when statically identifiable) and the mapping keys.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SlotInfo {
    base: Option<Word>,
    keys: Vec<Val>,
}

fn parse_slot(v: &Val) -> SlotInfo {
    match v {
        Val::Const(w) => SlotInfo {
            base: Some(*w),
            keys: Vec::new(),
        },
        Val::Keccak(words) if words.len() == 2 => {
            let slot_word = if matches!(words[0], Val::Keccak(_)) {
                &words[0]
            } else if matches!(words[1], Val::Keccak(_)) {
                &words[1]
            } else {
                match (&words[0], &words[1]) {
                    (Val::Const(c), _) if word_to_usize(c).is_some() => &words[0],
                    (_, Val::Const(c)) if word_to_usize(c).is_some() => &words[1],
                    (Val::Const(_), _) => &words[0],
                    (_, Val::Const(_)) => &words[1],
                    _ => {
                        return SlotInfo {
                            base: None,
                            keys: vec![v.clone()],
                        };
                    }
                }
            };
            let key_word = if std::ptr::eq(slot_word, &words[0]) {
                &words[1]
            } else {
                &words[0]
            };
            let inner = parse_slot(slot_word);
            let mut keys = inner.keys;
            keys.push(key_word.clone());
            SlotInfo {
                base: inner.base,
                keys,
            }
        }
        _ => SlotInfo {
            base: None,
            keys: vec![v.clone()],
        },
    }
}

fn slot_keys(slot: &Val) -> Vec<Val> {
    parse_slot(slot).keys
}

// ---------------------------------------------------------------------------
// EVM abstract interpreter (bounded, per-function, reachable-only)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum TraceOp {
    Read { slot: Val },
    Write { slot: Val, value: Val },
}

#[derive(Clone, Debug)]
struct WriteEvent {
    pc: usize,
    slot: Val,
    value: Val,
    assumptions: Vec<Formula>,
    history: Vec<TraceOp>,
}

#[derive(Clone, Debug)]
struct ReturnInfo {
    size: Option<usize>,
    word: Option<Val>,
}

#[derive(Clone, Debug)]
enum ExitKind {
    Stop,
    Return(ReturnInfo),
    Fallthrough,
}

#[derive(Clone, Debug)]
struct ExitEvent {
    pc: usize,
    kind: ExitKind,
    assumptions: Vec<Formula>,
}

#[derive(Clone, Debug)]
struct FunctionTrace {
    writes: Vec<WriteEvent>,
    exits: Vec<ExitEvent>,
    sloads: BTreeSet<Val>,
    hit_budget: bool,
    state_expansions: usize,
    instructions_executed: usize,
}

#[derive(Clone)]
struct ExecState {
    pc: usize,
    stack: Vec<Val>,
    mem: BTreeMap<Word, Val>,
    assumptions: Vec<Formula>,
    history: Vec<TraceOp>,
}

const MAX_STATES_PER_FUNCTION: usize = 1024;
const MAX_STEPS_PER_FUNCTION: usize = 200_000;
const MAX_BLOCK_VISITS: usize = 64;
const MAX_HISTORY: usize = 64;
const MAX_MEM_WORDS: usize = 128;
const MAX_STACK: usize = 1024;

fn pop_val(stack: &mut Vec<Val>) -> Option<Val> {
    stack.pop()
}

fn mk_bin(op: BinOp, a: Val, b: Val) -> Val {
    match op {
        BinOp::Add => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_add(wa, wb));
            }
            if matches!(&a, Val::Const(w) if word_is_zero(w)) {
                return b;
            }
            if matches!(&b, Val::Const(w) if word_is_zero(w)) {
                return a;
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::Add, Box::new(x), Box::new(y))
        }
        BinOp::Sub => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_sub(wa, wb));
            }
            if matches!(&b, Val::Const(w) if word_is_zero(w)) {
                return a;
            }
            if a == b {
                return Val::Const(ZERO_WORD);
            }
            Val::Bin(BinOp::Sub, Box::new(a), Box::new(b))
        }
        BinOp::Mul => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                // Only fast-path tiny constants; symbolic multiplication is not used by ERC-6909 guards.
                let mut acc = ZERO_WORD;
                if let Some(n) = word_to_usize(wa).filter(|n| *n <= 64) {
                    for _ in 0..n {
                        acc = word_add(&acc, wb);
                    }
                    return Val::Const(acc);
                }
                if let Some(n) = word_to_usize(wb).filter(|n| *n <= 64) {
                    for _ in 0..n {
                        acc = word_add(&acc, wa);
                    }
                    return Val::Const(acc);
                }
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::Mul, Box::new(x), Box::new(y))
        }
        BinOp::Div => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                if word_is_zero(wb) {
                    return Val::Const(ZERO_WORD);
                }
                if let (Some(na), Some(nb)) = (word_to_usize(wa), word_to_usize(wb))
                    && let Some(q) = na.checked_div(nb)
                {
                    return Val::Const(word_from_u64(q as u64));
                }
            }
            Val::Bin(BinOp::Div, Box::new(a), Box::new(b))
        }
        BinOp::Eq => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_from_u64(u64::from(wa == wb)));
            }
            if a == b {
                return Val::Const(ONE_WORD);
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::Eq, Box::new(x), Box::new(y))
        }
        BinOp::Lt => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_from_u64(u64::from(word_lt(wa, wb))));
            }
            if a == b {
                return Val::Const(ZERO_WORD);
            }
            Val::Bin(BinOp::Lt, Box::new(a), Box::new(b))
        }
        BinOp::Gt => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_from_u64(u64::from(word_lt(wb, wa))));
            }
            if a == b {
                return Val::Const(ZERO_WORD);
            }
            Val::Bin(BinOp::Gt, Box::new(a), Box::new(b))
        }
        BinOp::And => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_and(wa, wb));
            }
            if a == b {
                return a;
            }
            if matches!(&a, Val::Const(w) if word_is_zero(w))
                || matches!(&b, Val::Const(w) if word_is_zero(w))
            {
                return Val::Const(ZERO_WORD);
            }
            if matches!(&a, Val::Const(w) if is_address_mask(w))
                && matches!(b, Val::Caller | Val::Address | Val::CallData(_))
            {
                return b;
            }
            if matches!(&b, Val::Const(w) if is_address_mask(w))
                && matches!(a, Val::Caller | Val::Address | Val::CallData(_))
            {
                return a;
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::And, Box::new(x), Box::new(y))
        }
        BinOp::Or => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_or(wa, wb));
            }
            if a == b {
                return a;
            }
            if matches!(&a, Val::Const(w) if word_is_zero(w)) {
                return b;
            }
            if matches!(&b, Val::Const(w) if word_is_zero(w)) {
                return a;
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::Or, Box::new(x), Box::new(y))
        }
        BinOp::Xor => {
            if let (Some(wa), Some(wb)) = (a.is_const(), b.is_const()) {
                return Val::Const(word_xor(wa, wb));
            }
            if a == b {
                return Val::Const(ZERO_WORD);
            }
            let (x, y) = if b < a { (b, a) } else { (a, b) };
            Val::Bin(BinOp::Xor, Box::new(x), Box::new(y))
        }
        BinOp::Shr => {
            if let (Some(ws), Some(wv)) = (a.is_const(), b.is_const()) {
                let sh = word_to_usize(ws).unwrap_or(256);
                return Val::Const(word_shr(wv, sh));
            }
            if matches!(&a, Val::Const(w) if word_is_zero(w)) {
                return b;
            }
            Val::Bin(BinOp::Shr, Box::new(a), Box::new(b))
        }
        BinOp::Shl => {
            if let (Some(ws), Some(wv)) = (a.is_const(), b.is_const()) {
                let sh = word_to_usize(ws).unwrap_or(256);
                return Val::Const(word_shl(wv, sh));
            }
            if matches!(&a, Val::Const(w) if word_is_zero(w)) {
                return b;
            }
            Val::Bin(BinOp::Shl, Box::new(a), Box::new(b))
        }
    }
}

fn eval_not(a: Val) -> Val {
    match a {
        Val::Const(w) => Val::Const(word_not(&w)),
        Val::Unary(UnOp::Not, inner) => *inner,
        other => Val::Unary(UnOp::Not, Box::new(other)),
    }
}

fn eval_iszero(a: Val) -> Val {
    match a {
        Val::Const(w) => Val::Const(word_from_u64(u64::from(word_is_zero(&w)))),
        Val::Unary(UnOp::Not, inner) => {
            // ISZERO(NOT(x)) <=> x == U256::MAX
            mk_bin(BinOp::Eq, *inner, Val::Const(MAX_WORD))
        }
        Val::Unary(UnOp::IsZero, inner) => {
            // Truthiness of ISZERO(ISZERO(x)) matches truthiness of x.
            *inner
        }
        Val::Bin(BinOp::Xor, a, b) | Val::Bin(BinOp::Sub, a, b) => {
            // ISZERO(a ^ b) and ISZERO(a - b) (wrapping) are exactly a == b.
            mk_bin(BinOp::Eq, *a, *b)
        }
        other => Val::Unary(UnOp::IsZero, Box::new(other)),
    }
}

fn eval_bin(op: BinOp, a: Val, b: Val) -> Val {
    mk_bin(op, a, b)
}

fn resolve_jump_target(
    dest: &Val,
    fallback: Option<usize>,
    cfg: &ControlFlowGraph,
) -> Option<usize> {
    if let Val::Const(w) = dest
        && let Some(pc) = word_to_usize(w)
        && cfg.valid_jumpdests.contains(&pc)
        && cfg.blocks.contains_key(&pc)
    {
        return Some(pc);
    }
    fallback.filter(|pc| cfg.blocks.contains_key(pc))
}

fn mem_word_at(mem: &BTreeMap<Word, Val>, offset: &Val) -> Option<Val> {
    let w = offset.is_const()?;
    mem.get(w).cloned()
}

fn return_info(offset: &Val, size: &Val, mem: &BTreeMap<Word, Val>) -> ReturnInfo {
    let sz = size.is_const().and_then(word_to_usize);
    let word = if sz == Some(32) {
        mem_word_at(mem, offset)
    } else {
        None
    };
    ReturnInfo { size: sz, word }
}

struct RunCtx<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    entry_pc: usize,
    overrides: &'a BTreeMap<u64, Val>,
}

fn run_function(ctx: &RunCtx<'_>) -> FunctionTrace {
    let mut trace = FunctionTrace {
        writes: Vec::new(),
        exits: Vec::new(),
        sloads: BTreeSet::new(),
        hit_budget: false,
        state_expansions: 0,
        instructions_executed: 0,
    };
    if !ctx.cfg.blocks.contains_key(&ctx.entry_pc) {
        return trace;
    }

    let mut queue: VecDeque<ExecState> = VecDeque::new();
    queue.push_back(ExecState {
        pc: ctx.entry_pc,
        stack: Vec::new(),
        mem: BTreeMap::new(),
        assumptions: Vec::new(),
        history: Vec::new(),
    });
    let mut block_hits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut unknown_counter: u32 = 0;

    while let Some(mut st) = queue.pop_front() {
        if trace.state_expansions >= MAX_STATES_PER_FUNCTION {
            trace.hit_budget = true;
            break;
        }
        trace.state_expansions += 1;
        let Some(blk) = ctx.cfg.blocks.get(&st.pc).cloned() else {
            continue;
        };
        let hits = block_hits.entry(st.pc).or_insert(0);
        if *hits >= MAX_BLOCK_VISITS {
            trace.hit_budget = true;
            continue;
        }
        *hits += 1;

        let mut terminated = false;
        let mut aborted = false;
        let mut next_states: Vec<ExecState> = Vec::new();

        for idx in blk.insn_start..blk.insn_end {
            if trace.instructions_executed >= MAX_STEPS_PER_FUNCTION {
                trace.hit_budget = true;
                aborted = true;
                break;
            }
            trace.instructions_executed += 1;
            let insn = &ctx.insns[idx];
            let b = insn.opcode.byte;

            macro_rules! pop {
                () => {
                    match pop_val(&mut st.stack) {
                        Some(v) => v,
                        None => {
                            aborted = true;
                            break;
                        }
                    }
                };
            }
            macro_rules! push {
                ($v:expr) => {{
                    if st.stack.len() >= MAX_STACK {
                        aborted = true;
                        break;
                    }
                    st.stack.push($v);
                }};
            }

            match b {
                0x5f => push!(Val::Const(ZERO_WORD)),
                0x60..=0x7f => {
                    let w = insn.imm_as_word32().unwrap_or(ZERO_WORD);
                    push!(Val::Const(w));
                }
                0x50 => {
                    let _ = pop!();
                }
                0x01 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Add, a, c));
                }
                0x02 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Mul, a, c));
                }
                0x03 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Sub, a, c));
                }
                0x04 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Div, a, c));
                }
                0x10 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Lt, a, c));
                }
                0x11 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Gt, a, c));
                }
                0x14 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Eq, a, c));
                }
                0x15 => {
                    let a = pop!();
                    push!(eval_iszero(a));
                }
                0x16 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::And, a, c));
                }
                0x17 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Or, a, c));
                }
                0x18 => {
                    let a = pop!();
                    let c = pop!();
                    push!(eval_bin(BinOp::Xor, a, c));
                }
                0x19 => {
                    let a = pop!();
                    push!(eval_not(a));
                }
                0x1b => {
                    let shift = pop!();
                    let value = pop!();
                    push!(eval_bin(BinOp::Shl, shift, value));
                }
                0x1c => {
                    let shift = pop!();
                    let value = pop!();
                    push!(eval_bin(BinOp::Shr, shift, value));
                }
                0x20 => {
                    let offset = pop!();
                    let size = pop!();
                    let mut hashed = None;
                    if let (Some(w_off), Some(w_size)) = (offset.is_const(), size.is_const())
                        && let (Some(off), Some(sz)) = (word_to_usize(w_off), word_to_usize(w_size))
                        && sz > 0
                        && sz <= 1024
                        && sz % 32 == 0
                    {
                        let mut words = Vec::with_capacity(sz / 32);
                        let mut complete = true;
                        for i in 0..(sz / 32) {
                            let key = word_from_u64((off + i * 32) as u64);
                            if let Some(v) = st.mem.get(&key) {
                                words.push(v.clone());
                            } else {
                                complete = false;
                                break;
                            }
                        }
                        if complete {
                            hashed = Some(Val::Keccak(words));
                        }
                    }
                    if hashed.is_none() {
                        unknown_counter = unknown_counter.wrapping_add(1);
                        hashed = Some(Val::Unknown(unknown_counter));
                    }
                    push!(hashed.unwrap());
                }
                0x30 => push!(Val::Address),
                0x32 => push!(Val::Origin),
                0x33 => push!(Val::Caller),
                0x35 => {
                    let off_val = pop!();
                    let loaded = if let Some(w) = off_val.is_const() {
                        if let Some(off) = word_to_usize(w) {
                            if let Some(v) = ctx.overrides.get(&(off as u64)) {
                                v.clone()
                            } else {
                                Val::CallData(off as u64)
                            }
                        } else {
                            unknown_counter = unknown_counter.wrapping_add(1);
                            Val::Unknown(unknown_counter)
                        }
                    } else {
                        unknown_counter = unknown_counter.wrapping_add(1);
                        Val::Unknown(unknown_counter)
                    };
                    push!(loaded);
                }
                0x51 => {
                    let offset = pop!();
                    let loaded = if let Some(v) = mem_word_at(&st.mem, &offset) {
                        v
                    } else if matches!(&offset, Val::Const(w) if !word_is_zero(w)) {
                        Val::Const(ZERO_WORD)
                    } else {
                        unknown_counter = unknown_counter.wrapping_add(1);
                        Val::Unknown(unknown_counter)
                    };
                    push!(loaded);
                }
                0x52 => {
                    let offset = pop!();
                    let value = pop!();
                    if let Some(w) = offset.is_const() {
                        if st.mem.len() < MAX_MEM_WORDS || st.mem.contains_key(w) {
                            st.mem.insert(*w, value);
                        } else {
                            trace.hit_budget = true;
                        }
                    }
                }
                0x54 => {
                    let key = pop!();
                    let result = Val::SLoad(Box::new(key.clone()));
                    trace.sloads.insert(result.clone());
                    if st.history.len() >= MAX_HISTORY {
                        st.history.remove(0);
                    }
                    st.history.push(TraceOp::Read { slot: key });
                    push!(result);
                }
                0x55 => {
                    let key = pop!();
                    let value = pop!();
                    trace.writes.push(WriteEvent {
                        pc: insn.pc,
                        slot: key.clone(),
                        value: value.clone(),
                        assumptions: st.assumptions.clone(),
                        history: st.history.clone(),
                    });
                    if st.history.len() >= MAX_HISTORY {
                        st.history.remove(0);
                    }
                    st.history.push(TraceOp::Write { slot: key, value });
                }
                0x56 => {
                    let dest = pop!();
                    let fallback = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::Jump)
                        .map(|e| e.target_pc);
                    if let Some(target) = resolve_jump_target(&dest, fallback, ctx.cfg) {
                        st.pc = target;
                        next_states.push(st.clone());
                    }
                    terminated = true;
                    break;
                }
                0x57 => {
                    let dest = pop!();
                    let cond = pop!();
                    let true_fallback = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc);
                    let false_fallback = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);
                    let true_target = resolve_jump_target(&dest, true_fallback, ctx.cfg);
                    let false_target = false_fallback
                        .filter(|pc| ctx.cfg.blocks.contains_key(pc))
                        .or_else(|| {
                            if blk.insn_end < ctx.insns.len() {
                                Some(ctx.insns[blk.insn_end].pc)
                            } else {
                                None
                            }
                        });
                    match cond.is_const() {
                        Some(w) if !word_is_zero(w) => {
                            if let Some(t) = true_target {
                                st.pc = t;
                                next_states.push(st.clone());
                            }
                        }
                        Some(_) => {
                            if let Some(t) = false_target {
                                st.pc = t;
                                next_states.push(st.clone());
                            }
                        }
                        None => {
                            let f_true = to_condition(&cond);
                            let f_false = negate_formula(&f_true);
                            if let Some(t) = true_target {
                                let mut s = st.clone();
                                if add_assumption(&mut s.assumptions, f_true) {
                                    s.pc = t;
                                    next_states.push(s);
                                }
                            }
                            if let Some(t) = false_target {
                                let mut s = st.clone();
                                if add_assumption(&mut s.assumptions, f_false) {
                                    s.pc = t;
                                    next_states.push(s);
                                }
                            }
                        }
                    }
                    terminated = true;
                    break;
                }
                0x80..=0x8f => {
                    let n = usize::from(b - 0x80) + 1;
                    if st.stack.len() >= n {
                        let v = st.stack[st.stack.len() - n].clone();
                        push!(v);
                    } else {
                        aborted = true;
                        break;
                    }
                }
                0x90..=0x9f => {
                    let n = usize::from(b - 0x90) + 1;
                    if st.stack.len() > n {
                        let len = st.stack.len();
                        st.stack.swap(len - 1, len - 1 - n);
                    } else {
                        aborted = true;
                        break;
                    }
                }
                0x00 => {
                    trace.exits.push(ExitEvent {
                        pc: insn.pc,
                        kind: ExitKind::Stop,
                        assumptions: st.assumptions.clone(),
                    });
                    terminated = true;
                    break;
                }
                0xf3 => {
                    let offset = pop!();
                    let size = pop!();
                    let info = return_info(&offset, &size, &st.mem);
                    trace.exits.push(ExitEvent {
                        pc: insn.pc,
                        kind: ExitKind::Return(info),
                        assumptions: st.assumptions.clone(),
                    });
                    terminated = true;
                    break;
                }
                0xfd..=0xff => {
                    // REVERT / INVALID / SELFDESTRUCT: not a normal bool-returning success path.
                    terminated = true;
                    break;
                }
                _ => {
                    // Generic safe fallback for unmodelled opcodes: preserve stack arity.
                    let inputs = usize::from(insn.opcode.inputs);
                    let outputs = usize::from(insn.opcode.outputs);
                    for _ in 0..inputs {
                        if pop_val(&mut st.stack).is_none() {
                            aborted = true;
                            break;
                        }
                    }
                    if aborted {
                        break;
                    }
                    for _ in 0..outputs {
                        unknown_counter = unknown_counter.wrapping_add(1);
                        if st.stack.len() >= MAX_STACK {
                            aborted = true;
                            break;
                        }
                        st.stack.push(Val::Unknown(unknown_counter));
                    }
                }
            }
            if aborted {
                break;
            }
        }

        if terminated || aborted {
            for s in next_states {
                if queue.len() + trace.state_expansions >= MAX_STATES_PER_FUNCTION {
                    trace.hit_budget = true;
                    break;
                }
                queue.push_back(s);
            }
            continue;
        }

        // Non-terminator block: follow CFG fallthrough edge(s).
        for edge in &blk.edges {
            if ctx.cfg.blocks.contains_key(&edge.target_pc) {
                let mut s = st.clone();
                s.pc = edge.target_pc;
                if queue.len() + trace.state_expansions >= MAX_STATES_PER_FUNCTION {
                    trace.hit_budget = true;
                    break;
                }
                queue.push_back(s);
            }
        }
        if blk.edges.is_empty() {
            trace.exits.push(ExitEvent {
                pc: blk.end_pc,
                kind: ExitKind::Fallthrough,
                assumptions: st.assumptions.clone(),
            });
        }
    }

    trace
}

// ---------------------------------------------------------------------------
// ERC-6909 selectors, reports and detectors
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum FnKind {
    Transfer,
    TransferFrom,
    Approve,
    SetOperator,
    BalanceOf,
    Allowance,
    IsOperator,
    Mint,
    Burn,
    SupportsInterface,
}

impl FnKind {
    fn from_selector(sel: [u8; 4]) -> Option<Self> {
        if sel == SEL_TRANSFER {
            Some(Self::Transfer)
        } else if sel == SEL_TRANSFER_FROM {
            Some(Self::TransferFrom)
        } else if sel == SEL_APPROVE {
            Some(Self::Approve)
        } else if sel == SEL_SET_OPERATOR {
            Some(Self::SetOperator)
        } else if sel == SEL_BALANCE_OF {
            Some(Self::BalanceOf)
        } else if sel == SEL_ALLOWANCE {
            Some(Self::Allowance)
        } else if sel == SEL_IS_OPERATOR {
            Some(Self::IsOperator)
        } else if sel == sel_from_sig("mint(address,uint256,uint256)") {
            Some(Self::Mint)
        } else if sel == sel_from_sig("burn(address,uint256,uint256)") {
            Some(Self::Burn)
        } else if sel == SEL_SUPPORTS_INTERFACE {
            Some(Self::SupportsInterface)
        } else {
            None
        }
    }

    fn signature(self) -> &'static str {
        match self {
            FnKind::Transfer => "transfer(address,uint256,uint256)",
            FnKind::TransferFrom => "transferFrom(address,address,uint256,uint256)",
            FnKind::Approve => "approve(address,uint256,uint256)",
            FnKind::SetOperator => "setOperator(address,bool)",
            FnKind::BalanceOf => "balanceOf(address,uint256)",
            FnKind::Allowance => "allowance(address,address,uint256)",
            FnKind::IsOperator => "isOperator(address,address)",
            FnKind::Mint => "mint(address,uint256,uint256)",
            FnKind::Burn => "burn(address,uint256,uint256)",
            FnKind::SupportsInterface => "supportsInterface(bytes4)",
        }
    }

    fn is_erc6909_core(self) -> bool {
        matches!(
            self,
            FnKind::Transfer
                | FnKind::TransferFrom
                | FnKind::Approve
                | FnKind::SetOperator
                | FnKind::BalanceOf
                | FnKind::Allowance
                | FnKind::IsOperator
        )
    }

    fn returns_bool(self) -> bool {
        matches!(
            self,
            FnKind::Transfer | FnKind::TransferFrom | FnKind::Approve | FnKind::SetOperator
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Critical,
    Medium,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: Severity,
    selector: String,
    function: String,
    pc: usize,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Erc165Report {
    present: bool,
    declares_erc6909: bool,
    rejects_invalid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Erc6909Report {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    erc6909_core_selectors: Vec<String>,
    functions_present: Vec<String>,
    erc165: Erc165Report,
    findings: Vec<Finding>,
    hit_budget: bool,
    state_expansions: usize,
    instructions_executed: usize,
}

fn hex4(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

fn parse_hex4(s: &str) -> Option<[u8; 4]> {
    let raw = s.strip_prefix("0x").unwrap_or(s);
    let decoded = hex::decode(raw).ok()?;
    if decoded.len() != 4 {
        return None;
    }
    Some([decoded[0], decoded[1], decoded[2], decoded[3]])
}

fn args_transfer() -> (Val, Val, Val, Val) {
    // from, to, id, amount
    (
        Val::Caller,
        Val::CallData(4),
        Val::CallData(36),
        Val::CallData(68),
    )
}

fn args_transfer_from() -> (Val, Val, Val, Val) {
    (
        Val::CallData(4),
        Val::CallData(36),
        Val::CallData(68),
        Val::CallData(100),
    )
}

fn args_mint_or_burn() -> (Val, Val, Val, Val) {
    // from/to, unused-to-slot, id, amount
    (
        Val::CallData(4),
        Val::CallData(4),
        Val::CallData(36),
        Val::CallData(68),
    )
}

fn slot_matches_balance(slot: &Val, addr: &Val, id: &Val) -> bool {
    let keys = slot_keys(slot);
    let has_addr = keys.iter().any(|k| k == addr);
    let has_id = keys.iter().any(|k| k == id);
    if !(has_addr && has_id) {
        return false;
    }
    // Exclude ERC-6909 allowance[sender][caller][id] writes.
    let has_caller = keys.contains(&Val::Caller);
    let has_sender_arg = keys.contains(&Val::CallData(4));
    if has_caller && has_sender_arg && keys.iter().any(|k| k == id) {
        return false;
    }
    true
}

fn value_is_sub_balance_amount(value: &Val, addr: &Val, id: &Val, amount: &Val) -> bool {
    match value {
        Val::Bin(BinOp::Sub, a, b) => {
            b.as_ref() == amount
                && a.s_load_slot()
                    .map(|slot| slot_matches_balance(slot, addr, id))
                    .unwrap_or(false)
        }
        _ => false,
    }
}

fn value_is_add_balance_amount(value: &Val, addr: &Val, id: &Val, amount: &Val) -> bool {
    match value {
        Val::Bin(BinOp::Add, a, b) => {
            let a_bal = a
                .s_load_slot()
                .map(|slot| slot_matches_balance(slot, addr, id))
                .unwrap_or(false);
            let b_bal = b
                .s_load_slot()
                .map(|slot| slot_matches_balance(slot, addr, id))
                .unwrap_or(false);
            (a_bal && b.as_ref() == amount) || (b_bal && a.as_ref() == amount)
        }
        _ => false,
    }
}

fn is_allowance_slot(slot: &Val, sender: &Val, id: &Val) -> bool {
    // Canonical ERC-6909 allowance[owner][spender][id] layout: the owner key must be
    // the sender argument and the spender key must be CALLER (not another calldata key).
    let keys = slot_keys(slot);
    keys.len() == 3 && keys[0] == *sender && keys[1] == Val::Caller && keys[2] == *id
}

fn is_operator_slot(slot: &Val, sender: &Val) -> bool {
    // Canonical ERC-6909 isOperator[owner][operator] layout.
    let keys = slot_keys(slot);
    keys.len() == 2 && keys[0] == *sender && keys[1] == Val::Caller
}

fn value_is_allowance_decrement(value: &Val, allow_load: &Val, amount: &Val) -> bool {
    match value {
        Val::Bin(BinOp::Sub, a, b) => a.as_ref() == allow_load && b.as_ref() == amount,
        _ => false,
    }
}

fn same_assumptions(a: &[Formula], b: &[Formula]) -> bool {
    a.len() == b.len() && a.iter().all(|f| b.contains(f)) && b.iter().all(|f| a.contains(f))
}

fn auth_disjuncts_transfer_from(
    sloads: &BTreeSet<Val>,
    sender: &Val,
    id: &Val,
    amount: &Val,
) -> (Vec<Formula>, Vec<(Val, Val)>) {
    // Returns (all auth disjuncts, allowance (slot, load-value) candidates).
    let mut disjuncts = vec![f_eq(Val::Caller, sender.clone())];
    let mut allowances = Vec::new();
    for s in sloads {
        let Some(slot) = s.s_load_slot() else {
            continue;
        };
        if is_allowance_slot(slot, sender, id) {
            disjuncts.push(f_ge(s.clone(), amount.clone()));
            allowances.push((slot.clone(), s.clone()));
        } else if is_operator_slot(slot, sender) {
            disjuncts.push(Formula::NonZero(s.clone()));
        }
    }
    (disjuncts, allowances)
}

fn find_first_transfer_from_guard_issue(trace: &FunctionTrace) -> Option<(usize, String)> {
    let (sender, receiver, id, amount) = args_transfer_from();
    let (mut disjuncts, allowances) =
        auth_disjuncts_transfer_from(&trace.sloads, &sender, &id, &amount);
    disjuncts.dedup();
    let auth = make_or(disjuncts.clone());
    let mut non_allowance_disjuncts = vec![f_eq(Val::Caller, sender.clone())];
    for s in &trace.sloads {
        if let Some(slot) = s.s_load_slot()
            && is_operator_slot(slot, &sender)
        {
            non_allowance_disjuncts.push(Formula::NonZero(s.clone()));
        }
    }
    let non_allowance_auth = make_or(non_allowance_disjuncts);

    for ev in &trace.writes {
        if !slot_matches_balance(&ev.slot, &sender, &id)
            && !slot_matches_balance(&ev.slot, &receiver, &id)
        {
            continue;
        }
        // Only inspect balance writes (exclude allowance mapping writes).
        if is_allowance_slot(&ev.slot, &sender, &id) {
            continue;
        }
        if !refine_ge_implication(&ev.assumptions, &auth) {
            return Some((
                ev.pc,
                "transferFrom balance write is not dominated by CALLER==sender, isOperator, or allowance>=amount authorization".to_string(),
            ));
        }
        // If the path is already authorized by CALLER == sender or isOperator, no allowance
        // decrement is required.  Otherwise this is an allowance-authorized path and needs
        // either an infinite allowance sentinel (U256::MAX) or a finite decrement.
        if refine_ge_implication(&ev.assumptions, &non_allowance_auth) {
            continue;
        }
        let implied_allowance = allowances.iter().find(|(_, load)| {
            refine_ge_implication(&ev.assumptions, &f_ge(load.clone(), amount.clone()))
        });
        let Some((allow_slot, allow_load)) = implied_allowance else {
            return Some((
                ev.pc,
                "transferFrom allowance path lacks allowance>=amount authorization".to_string(),
            ));
        };
        let infinite = refine_ge_implication(
            &ev.assumptions,
            &f_eq(allow_load.clone(), Val::Const(MAX_WORD)),
        );
        if infinite {
            continue;
        }
        // A finite allowance decrement may appear before OR after the balance SSTOREs on the
        // same path (both are valid CEI/non-CEI orders).  Match path assumptions so a decrement
        // on the opposite (infinite/other-branch) path cannot hide a missing decrement.
        let has_finite_decrement = ev
            .history
            .iter()
            .any(|op| matches!(op, TraceOp::Write { slot, value } if slot == allow_slot && value_is_allowance_decrement(value, allow_load, &amount)))
            || trace.writes.iter().any(|w| {
                w.slot == *allow_slot
                    && value_is_allowance_decrement(&w.value, allow_load, &amount)
                    && same_assumptions(&w.assumptions, &ev.assumptions)
            });
        if !has_finite_decrement {
            return Some((
                ev.pc,
                "transferFrom finite-allowance path neither decrements allowance[sender][caller][id] nor uses the U256::MAX infinite sentinel".to_string(),
            ));
        }
    }
    None
}

fn find_self_transfer_inflation(trace: &FunctionTrace, kind: FnKind) -> Option<usize> {
    let (from_addr, to_addr, id, amount) = match kind {
        FnKind::Transfer => args_transfer(),
        FnKind::TransferFrom => args_transfer_from(),
        _ => return None,
    };
    for ev in &trace.writes {
        if !slot_matches_balance(&ev.slot, &to_addr, &id) {
            continue;
        }
        if !value_is_add_balance_amount(&ev.value, &to_addr, &id, &amount) {
            continue;
        }
        if implies(&ev.assumptions, &f_ne(from_addr.clone(), to_addr.clone())) {
            continue;
        }
        // Locate the latest from-balance write before this to-balance write.
        let from_write_pos = ev
            .history
            .iter()
            .enumerate()
            .rev()
            .find_map(|(idx, op)| match op {
                TraceOp::Write { slot, value }
                    if slot_matches_balance(slot, &from_addr, &id)
                        && value_is_sub_balance_amount(value, &from_addr, &id, &amount) =>
                {
                    Some(idx)
                }
                _ => None,
            });
        let Some(from_pos) = from_write_pos else {
            continue;
        };
        let latest_read_pos = |addr: &Val| {
            ev.history
                .iter()
                .enumerate()
                .rev()
                .filter(|(idx, _)| *idx < from_pos)
                .find_map(|(idx, op)| match op {
                    TraceOp::Read { slot, .. } if slot_matches_balance(slot, addr, &id) => {
                        Some(idx)
                    }
                    _ => None,
                })
        };
        let from_read = latest_read_pos(&from_addr);
        let to_read = latest_read_pos(&to_addr);
        // Also ensure there is no later read of the to-slot after the from write (sequential
        // write-from then read-to order is self-transfer safe).
        let later_to_read = (from_pos + 1..ev.history.len()).any(|idx| {
            matches!(
                &ev.history[idx],
                TraceOp::Read { slot, .. } if slot_matches_balance(slot, &to_addr, &id)
            )
        });
        if from_read.is_some() && to_read.is_some() && !later_to_read {
            return Some(ev.pc);
        }
    }
    None
}

fn exit_returns_true(kind: &ExitKind) -> bool {
    match kind {
        ExitKind::Return(info) => {
            info.size == Some(32)
                && info
                    .word
                    .as_ref()
                    .and_then(Val::is_const)
                    .map(|w| *w == ONE_WORD)
                    .unwrap_or(false)
        }
        ExitKind::Stop | ExitKind::Fallthrough => false,
    }
}

fn has_missing_return_true_true(trace: &FunctionTrace) -> Option<usize> {
    for exit in &trace.exits {
        if !exit_returns_true(&exit.kind) {
            return Some(exit.pc);
        }
    }
    None
}

fn return_is_true_value(trace: &FunctionTrace) -> bool {
    for exit in &trace.exits {
        if !has_contradiction(&exit.assumptions) && exit_returns_true(&exit.kind) {
            return true;
        }
    }
    false
}

fn find_approval_caller_binding_issue(
    trace: &FunctionTrace,
    kind: FnKind,
) -> Option<(usize, String)> {
    for ev in &trace.writes {
        let keys = slot_keys(&ev.slot);
        if keys.is_empty() {
            // Ignore scalar bookkeeping writes; approvals live in nested mappings.
            continue;
        }
        let shape_ok = match kind {
            FnKind::Approve => {
                keys.len() == 3
                    && keys[0] == Val::Caller
                    && keys[1..].contains(&Val::CallData(4))
                    && keys[1..].contains(&Val::CallData(36))
            }
            FnKind::SetOperator => {
                keys.len() == 2 && keys[0] == Val::Caller && keys[1] == Val::CallData(4)
            }
            _ => continue,
        };
        if !shape_ok {
            let detail = if keys.first() != Some(&Val::Caller) {
                "approve/setOperator write is not keyed by CALLER as the approval owner (calldata-controlled owner or swapped mapping order enables unauthorized approvals)".to_string()
            } else {
                "approve/setOperator write is missing the canonical spender/operator or token id key".to_string()
            };
            return Some((ev.pc, detail));
        }
    }
    None
}

fn assumption_restricts_caller_to_nonzero_constant(f: &Formula) -> bool {
    match f {
        Formula::Eq(a, b) => match (a, b) {
            (Val::Caller, Val::Const(w)) | (Val::Const(w), Val::Caller) => !word_is_zero(w),
            _ => false,
        },
        Formula::And(ps) => ps
            .iter()
            .any(assumption_restricts_caller_to_nonzero_constant),
        Formula::Or(ps) => {
            !ps.is_empty()
                && ps
                    .iter()
                    .all(assumption_restricts_caller_to_nonzero_constant)
        }
        _ => false,
    }
}

fn assumptions_have_constant_caller_auth(assumps: &[Formula]) -> bool {
    assumps
        .iter()
        .any(assumption_restricts_caller_to_nonzero_constant)
}

fn find_unprotected_mint_burn(trace: &FunctionTrace, kind: FnKind) -> Option<(usize, String)> {
    let (addr, _to_alias, id, amount) = args_mint_or_burn();
    let mut disjuncts: Vec<Formula> = Vec::new();
    if kind == FnKind::Burn {
        disjuncts.push(f_eq(Val::Caller, addr.clone()));
    }
    if kind == FnKind::Burn {
        let (mut auth_disj, _) = auth_disjuncts_transfer_from(&trace.sloads, &addr, &id, &amount);
        disjuncts.append(&mut auth_disj);
    }
    for s in &trace.sloads {
        let Some(slot) = s.s_load_slot() else {
            continue;
        };
        let info = parse_slot(slot);
        if info.keys.is_empty() {
            // onlyOwner scalar storage slot.
            disjuncts.push(f_eq(Val::Caller, s.clone()));
        } else {
            // minters[msg.sender] / roles[msg.sender] mapping: keyed only by caller/constants.
            let has_caller = info.keys.contains(&Val::Caller);
            let only_caller_or_const = info
                .keys
                .iter()
                .all(|k| *k == Val::Caller || matches!(k, Val::Const(_)));
            if has_caller && only_caller_or_const {
                disjuncts.push(Formula::NonZero(s.clone()));
            }
        }
    }
    let auth = make_or(disjuncts);

    for ev in &trace.writes {
        let keys = slot_keys(&ev.slot);
        let has_addr = keys.contains(&addr);
        let has_id = keys.contains(&id);
        if !(has_addr && has_id) {
            continue;
        }
        // Do not mistake allowance mapping writes for balance mutations.
        if kind == FnKind::Burn && is_allowance_slot(&ev.slot, &addr, &id) {
            continue;
        }
        let sload_authorized = refine_ge_implication(&ev.assumptions, &auth);
        // Hardcoded owner / PoolManager authority: CALLER == PUSH15..20 nonzero constant.
        let const_authorized = assumptions_have_constant_caller_auth(&ev.assumptions);
        if !sload_authorized && !const_authorized {
            return Some((
                ev.pc,
                if kind == FnKind::Mint {
                    "mint mutates balances without dominating onlyOwner/minters[msg.sender]/constant-authority authorization".to_string()
                } else {
                    "burn mutates balances without dominating CALLER==from/isOperator/allowance/onlyOwner authorization".to_string()
                },
            ));
        }
    }
    None
}

fn selector_keccak(sig: &str) -> [u8; 4] {
    use tiny_keccak::{Hasher, Keccak};
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(sig.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

fn sel_from_sig(sig: &str) -> [u8; 4] {
    selector_keccak(sig)
}

fn word_from_bytes4_left(b: [u8; 4]) -> Word {
    let mut w = [0u8; 32];
    w[0..4].copy_from_slice(&b);
    w
}

fn evaluate_erc165(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> Erc165Report {
    let run = |id: [u8; 4]| -> bool {
        let mut overrides = BTreeMap::new();
        overrides.insert(4u64, Val::Const(word_from_bytes4_left(id)));
        let ctx = RunCtx {
            insns,
            cfg,
            entry_pc,
            overrides: &overrides,
        };
        let trace = run_function(&ctx);
        return_is_true_value(&trace)
    };
    let declares = run(ERC6909_INTERFACE_ID);
    let invalid_true = run(ERC165_INVALID_ID);
    Erc165Report {
        present: true,
        declares_erc6909: declares,
        rejects_invalid: !invalid_true,
    }
}

fn analyze_erc6909(raw: &[u8]) -> Erc6909Report {
    let (analysis, insns, cfg) = analyze_bytecode(raw);
    let mut present_functions: Vec<(String, Option<FnKind>, usize)> = Vec::new();
    let mut core_selectors = BTreeSet::new();
    for f in &analysis.dispatch.functions {
        let Some(sel) = parse_hex4(&f.selector) else {
            continue;
        };
        let kind = FnKind::from_selector(sel);
        if let Some(k) = kind
            && k.is_erc6909_core()
        {
            core_selectors.insert(hex4(sel));
        }
        present_functions.push((f.selector.clone(), kind, f.entry_pc));
    }
    present_functions.sort_by(|a, b| a.0.cmp(&b.0));

    let mut findings: Vec<Finding> = Vec::new();
    let mut hit_budget = false;
    let mut total_states = 0usize;
    let mut total_steps = 0usize;
    let empty_overrides = BTreeMap::new();
    let mut erc165 = Erc165Report {
        present: false,
        declares_erc6909: false,
        rejects_invalid: false,
    };

    for (sel_str, kind_opt, entry_pc) in &present_functions {
        let Some(kind) = kind_opt else {
            continue;
        };
        if kind == &FnKind::SupportsInterface {
            erc165 = evaluate_erc165(&insns, &cfg, *entry_pc);
            continue;
        }
        let ctx = RunCtx {
            insns: &insns,
            cfg: &cfg,
            entry_pc: *entry_pc,
            overrides: &empty_overrides,
        };
        let trace = run_function(&ctx);
        hit_budget |= trace.hit_budget;
        total_states += trace.state_expansions;
        total_steps += trace.instructions_executed;

        let mut push_finding = |detector: &str, severity: Severity, pc: usize, detail: String| {
            findings.push(Finding {
                detector: detector.to_string(),
                severity,
                selector: sel_str.clone(),
                function: kind.signature().to_string(),
                pc,
                detail,
            });
        };

        match kind {
            FnKind::TransferFrom => {
                if let Some((pc, detail)) = find_first_transfer_from_guard_issue(&trace) {
                    push_finding(DETECTOR_TRANSFER_FROM_GUARD, Severity::Critical, pc, detail);
                }
                if let Some(pc) = find_self_transfer_inflation(&trace, *kind) {
                    push_finding(
                        DETECTOR_SELF_TRANSFER,
                        Severity::Critical,
                        pc,
                        "balance[from] and balance[to] are both loaded before SSTORE(balance[from], fromBal-amount), then SSTORE(balance[to], toBal+amount) overwrites the self-transfer slot and inflates supply".to_string(),
                    );
                }
            }
            FnKind::Transfer => {
                if let Some(pc) = find_self_transfer_inflation(&trace, *kind) {
                    push_finding(
                        DETECTOR_SELF_TRANSFER,
                        Severity::Critical,
                        pc,
                        "balance[from] and balance[to] are both loaded before SSTORE(balance[from], fromBal-amount), then SSTORE(balance[to], toBal+amount) overwrites the self-transfer slot and inflates supply".to_string(),
                    );
                }
            }
            FnKind::Mint | FnKind::Burn => {
                if let Some((pc, detail)) = find_unprotected_mint_burn(&trace, *kind) {
                    push_finding(
                        DETECTOR_UNPROTECTED_MINT_BURN,
                        Severity::Critical,
                        pc,
                        detail,
                    );
                }
            }
            FnKind::Approve | FnKind::SetOperator => {
                if let Some((pc, detail)) = find_approval_caller_binding_issue(&trace, *kind) {
                    push_finding(
                        DETECTOR_APPROVAL_CALLER_BINDING,
                        Severity::Critical,
                        pc,
                        detail,
                    );
                }
            }
            _ => {}
        }

        if kind.returns_bool()
            && let Some(pc) = has_missing_return_true_true(&trace)
        {
            push_finding(
                DETECTOR_MISSING_RETURN,
                Severity::Medium,
                pc,
                "mutating ERC-6909 function exits successfully without returning ABI-encoded 32-byte bool true (1)".to_string(),
            );
        }
    }

    findings.sort();
    findings.dedup();

    Erc6909Report {
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        erc6909_core_selectors: core_selectors.into_iter().collect(),
        functions_present: present_functions.into_iter().map(|f| f.0).collect(),
        erc165,
        findings,
        hit_budget,
        state_expansions: total_states,
        instructions_executed: total_steps,
    }
}

// ---------------------------------------------------------------------------
// Minimal EVM assembler used by the offline test corpus
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
    next_label: usize,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
            next_label: 0,
        }
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn fresh(&mut self, prefix: &str) -> String {
        let n = self.next_label;
        self.next_label += 1;
        format!("{prefix}_{n}")
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        self.op(0x5b);
        self.labels.insert(name.to_string(), pc);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.op(0x5f);
            return;
        }
        let len = bytes.len().min(32);
        let slice = &bytes[bytes.len() - len..];
        self.op(0x5f + len as u8);
        self.code.extend_from_slice(slice);
    }

    fn push_u64(&mut self, v: u64) {
        if v == 0 {
            self.op(0x5f);
            return;
        }
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes(&be[first..]);
    }

    fn push_word(&mut self, w: Word) {
        if word_is_zero(&w) {
            self.op(0x5f);
            return;
        }
        let first = w.iter().position(|&b| b != 0).unwrap_or(31);
        self.push_bytes(&w[first..]);
    }

    fn push_selector(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61);
        let idx = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((idx, name.to_string()));
    }

    fn finish(mut self) -> Vec<u8> {
        for (idx, name) in self.fixups {
            let pc = *self.labels.get(&name).unwrap_or_else(|| {
                panic!("undefined asm label: {name}");
            });
            let bytes = u16::try_from(pc)
                .unwrap_or_else(|_| panic!("label pc does not fit PUSH2: {pc}"))
                .to_be_bytes();
            self.code[idx] = bytes[0];
            self.code[idx + 1] = bytes[1];
        }
        self.code
    }
}

#[derive(Clone, Copy)]
enum Key {
    Caller,
    Arg(u64),
    ArgAddr(u64),
}

impl Key {
    fn emit(self, asm: &mut Asm, mask_addrs: bool) {
        match self {
            Key::Caller => asm.op(0x33),
            Key::Arg(off) => emit_cd(asm, off),
            Key::ArgAddr(off) => {
                emit_cd(asm, off);
                if mask_addrs {
                    let mut mask = [0u8; 20];
                    mask.fill(0xff);
                    asm.push_bytes(&mask);
                    asm.op(0x16);
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HashOrder {
    KeyThenSlot,
    SlotThenKey,
}

fn emit_cd(asm: &mut Asm, off: u64) {
    asm.push_u64(off);
    asm.op(0x35);
}

fn emit_caller(asm: &mut Asm) {
    asm.op(0x33);
}

fn emit_origin(asm: &mut Asm) {
    asm.op(0x32);
}

fn emit_slot(asm: &mut Asm, base: u64, keys: &[Key], order: HashOrder, mask_addrs: bool) {
    asm.push_u64(base);
    for key in keys {
        key.emit(asm, mask_addrs);
        // Stack: [current_slot, key]
        match order {
            HashOrder::KeyThenSlot => {
                asm.push_u64(0);
                asm.op(0x52); // MSTORE(0, key)
                asm.push_u64(0x20);
                asm.op(0x52); // MSTORE(0x20, current_slot)
            }
            HashOrder::SlotThenKey => {
                asm.op(0x90); // SWAP1 -> [key, current_slot]
                asm.push_u64(0);
                asm.op(0x52); // MSTORE(0, current_slot)
                asm.push_u64(0x20);
                asm.op(0x52); // MSTORE(0x20, key)
            }
        }
        asm.push_u64(0x40);
        asm.push_u64(0);
        asm.op(0x20); // KECCAK256(0, 0x40)
    }
}

fn emit_sload(asm: &mut Asm, base: u64, keys: &[Key], order: HashOrder, mask_addrs: bool) {
    emit_slot(asm, base, keys, order, mask_addrs);
    asm.op(0x54);
}

fn emit_sstore(asm: &mut Asm, base: u64, keys: &[Key], order: HashOrder, mask_addrs: bool) {
    // Caller leaves the value on the stack; emit_slot then pushes the key on top.
    emit_slot(asm, base, keys, order, mask_addrs);
    asm.op(0x55);
}

fn store_mem(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(0x52);
}

fn load_mem(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(0x51);
}

fn emit_return_bool_true(asm: &mut Asm) {
    asm.push_u64(1);
    store_mem(asm, 0);
    asm.push_u64(0x20);
    asm.push_u64(0);
    asm.op(0xf3);
}

fn emit_return_bool_false(asm: &mut Asm) {
    asm.push_u64(0);
    store_mem(asm, 0);
    asm.push_u64(0x20);
    asm.push_u64(0);
    asm.op(0xf3);
}

fn emit_return_empty(asm: &mut Asm) {
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xf3);
}

fn emit_revert(asm: &mut Asm) {
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
}

fn emit_stop(asm: &mut Asm) {
    asm.op(0x00);
}

fn emit_math_sub(asm: &mut Asm) {
    // Pops top=a, next=b, pushes a - b.
    asm.op(0x03);
}

fn emit_math_add(asm: &mut Asm) {
    asm.op(0x01);
}

fn emit_eq(asm: &mut Asm) {
    asm.op(0x14);
}

fn emit_lt(asm: &mut Asm) {
    asm.op(0x10);
}

fn emit_iszero(asm: &mut Asm) {
    asm.op(0x15);
}

fn emit_not(asm: &mut Asm) {
    asm.op(0x19);
}

fn emit_jumpi(asm: &mut Asm, label: &str) {
    asm.push_label(label);
    asm.op(0x57);
}

fn emit_jump(asm: &mut Asm, label: &str) {
    asm.push_label(label);
    asm.op(0x56);
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], String)]) {
    // selector = calldataload(0) >> 224
    asm.push_u64(0);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for (sel, label) in entries {
        asm.op(0x80); // DUP1
        asm.push_selector(*sel);
        emit_eq(asm);
        // Stack: [selector, cond]; push dest on top for JUMPI.
        asm.push_label(label);
        asm.op(0x57);
    }
    emit_revert(asm);
}

#[allow(clippy::too_many_arguments)]
fn emit_vulnerable_self_transfer(
    asm: &mut Asm,
    from_addr: Key,
    to_addr: Key,
    id_off: u64,
    amount_off: u64,
    balance_base: u64,
    mask_addrs: bool,
    order: HashOrder,
    include_ne_guard: bool,
) {
    if include_ne_guard {
        let revert_lbl = asm.fresh("revert_ne");
        from_addr.emit(asm, mask_addrs);
        to_addr.emit(asm, mask_addrs);
        emit_eq(asm);
        emit_jumpi(asm, &revert_lbl);
        let cont = asm.fresh("guard_cont");
        emit_jump(asm, &cont);
        asm.label(&revert_lbl);
        emit_revert(asm);
        asm.label(&cont);
    }
    emit_sload(
        asm,
        balance_base,
        &[from_addr, Key::Arg(id_off)],
        order,
        mask_addrs,
    );
    store_mem(asm, 0x80);
    emit_sload(
        asm,
        balance_base,
        &[to_addr, Key::Arg(id_off)],
        order,
        mask_addrs,
    );
    store_mem(asm, 0xa0);
    emit_cd(asm, amount_off);
    load_mem(asm, 0x80);
    emit_math_sub(asm);
    emit_sstore(
        asm,
        balance_base,
        &[from_addr, Key::Arg(id_off)],
        order,
        mask_addrs,
    );
    emit_cd(asm, amount_off);
    load_mem(asm, 0xa0);
    emit_math_add(asm);
    emit_sstore(
        asm,
        balance_base,
        &[to_addr, Key::Arg(id_off)],
        order,
        mask_addrs,
    );
    emit_return_bool_true(asm);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuardMode {
    CleanPush32Max,
    CleanNotPush0Max,
    CleanIsZeroNotMax,
    MissingGuard,
    OriginGuard,
    InvertedGuard,
    NoAllowanceDecrement,
    WrongBranchDecrement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReturnMode {
    TrueWord,
    FalseWord,
    EmptyReturn,
    Stop,
}

#[allow(clippy::too_many_arguments)]
fn emit_transfer_from_full(
    asm: &mut Asm,
    guard: GuardMode,
    sequential_balances: bool,
    return_mode: ReturnMode,
    balance_base: u64,
    allowance_base: u64,
    operator_base: u64,
    mask_addrs: bool,
    hash_order: HashOrder,
) {
    let balances_lbl = asm.fresh("balances");
    let (sender, receiver) = (Key::ArgAddr(4), Key::ArgAddr(36));
    let id_off = 68u64;
    let amount_off = 100u64;

    match guard {
        GuardMode::MissingGuard => {}
        GuardMode::OriginGuard => {
            // Decoy auth using ORIGIN instead of CALLER.
            emit_origin(asm);
            Key::ArgAddr(4).emit(asm, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &balances_lbl);
        }
        GuardMode::InvertedGuard => {
            // Inverted polarity: only Caller != sender is treated as authorized.
            let cont = asm.fresh("inverted_cont");
            emit_caller(asm);
            Key::ArgAddr(4).emit(asm, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &balances_lbl);
            emit_jump(asm, &cont);
            asm.label(&cont);
        }
        _ => {
            emit_caller(asm);
            Key::ArgAddr(4).emit(asm, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &balances_lbl);
            emit_sload(
                asm,
                operator_base,
                &[Key::ArgAddr(4), Key::Caller],
                hash_order,
                mask_addrs,
            );
            emit_jumpi(asm, &balances_lbl);
            emit_sload(
                asm,
                allowance_base,
                &[Key::ArgAddr(4), Key::Caller, Key::Arg(id_off)],
                hash_order,
                mask_addrs,
            );
            store_mem(asm, 0x80);
            let infinite_lbl = asm.fresh("infinite");
            let revert_lbl = asm.fresh("revert_allow");
            match guard {
                GuardMode::CleanPush32Max => {
                    load_mem(asm, 0x80);
                    asm.push_word(MAX_WORD);
                    emit_eq(asm);
                    emit_jumpi(asm, &infinite_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_lt(asm);
                    emit_jumpi(asm, &revert_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_math_sub(asm);
                    emit_sstore(
                        asm,
                        allowance_base,
                        &[Key::ArgAddr(4), Key::Caller, Key::Arg(id_off)],
                        hash_order,
                        mask_addrs,
                    );
                    emit_jump(asm, &balances_lbl);
                    asm.label(&revert_lbl);
                    emit_revert(asm);
                    asm.label(&infinite_lbl);
                    emit_jump(asm, &balances_lbl);
                }
                GuardMode::CleanNotPush0Max => {
                    load_mem(asm, 0x80);
                    asm.push_u64(0);
                    emit_not(asm);
                    emit_eq(asm);
                    emit_jumpi(asm, &infinite_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_lt(asm);
                    emit_jumpi(asm, &revert_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_math_sub(asm);
                    emit_sstore(
                        asm,
                        allowance_base,
                        &[Key::ArgAddr(4), Key::Caller, Key::Arg(id_off)],
                        hash_order,
                        mask_addrs,
                    );
                    emit_jump(asm, &balances_lbl);
                    asm.label(&revert_lbl);
                    emit_revert(asm);
                    asm.label(&infinite_lbl);
                    emit_jump(asm, &balances_lbl);
                }
                GuardMode::CleanIsZeroNotMax => {
                    load_mem(asm, 0x80);
                    emit_not(asm);
                    emit_iszero(asm);
                    emit_jumpi(asm, &infinite_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_lt(asm);
                    emit_jumpi(asm, &revert_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_math_sub(asm);
                    emit_sstore(
                        asm,
                        allowance_base,
                        &[Key::ArgAddr(4), Key::Caller, Key::Arg(id_off)],
                        hash_order,
                        mask_addrs,
                    );
                    emit_jump(asm, &balances_lbl);
                    asm.label(&revert_lbl);
                    emit_revert(asm);
                    asm.label(&infinite_lbl);
                    emit_jump(asm, &balances_lbl);
                }
                GuardMode::NoAllowanceDecrement => {
                    load_mem(asm, 0x80);
                    asm.push_word(MAX_WORD);
                    emit_eq(asm);
                    emit_jumpi(asm, &infinite_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_lt(asm);
                    emit_jumpi(asm, &revert_lbl);
                    // Missing SSTORE allowance decrement on finite branch.
                    emit_jump(asm, &balances_lbl);
                    asm.label(&revert_lbl);
                    emit_revert(asm);
                    asm.label(&infinite_lbl);
                    emit_jump(asm, &balances_lbl);
                }
                GuardMode::WrongBranchDecrement => {
                    load_mem(asm, 0x80);
                    asm.push_word(MAX_WORD);
                    emit_eq(asm);
                    emit_jumpi(asm, &infinite_lbl);
                    // Finite branch skips both approve check and decrement incorrectly.
                    emit_jump(asm, &balances_lbl);
                    asm.label(&infinite_lbl);
                    emit_cd(asm, amount_off);
                    load_mem(asm, 0x80);
                    emit_math_sub(asm);
                    emit_sstore(
                        asm,
                        allowance_base,
                        &[Key::ArgAddr(4), Key::Caller, Key::Arg(id_off)],
                        hash_order,
                        mask_addrs,
                    );
                    emit_jump(asm, &balances_lbl);
                }
                _ => {}
            }
        }
    }

    asm.label(&balances_lbl);
    if sequential_balances {
        // Sequential balance update but with configurable return mode.
        emit_sload(
            asm,
            balance_base,
            &[sender, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0x80);
        let revert_lbl = asm.fresh("revert_bal");
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_lt(asm);
        emit_jumpi(asm, &revert_lbl);
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_math_sub(asm);
        emit_sstore(
            asm,
            balance_base,
            &[sender, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        emit_sload(
            asm,
            balance_base,
            &[receiver, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0xa0);
        emit_cd(asm, amount_off);
        load_mem(asm, 0xa0);
        emit_math_add(asm);
        emit_sstore(
            asm,
            balance_base,
            &[receiver, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        match return_mode {
            ReturnMode::TrueWord => emit_return_bool_true(asm),
            ReturnMode::FalseWord => emit_return_bool_false(asm),
            ReturnMode::EmptyReturn => emit_return_empty(asm),
            ReturnMode::Stop => emit_stop(asm),
        }
        asm.label(&revert_lbl);
        emit_revert(asm);
    } else {
        emit_vulnerable_self_transfer(
            asm,
            sender,
            receiver,
            id_off,
            amount_off,
            balance_base,
            mask_addrs,
            hash_order,
            false,
        );
        // Post-return path unreachable; replace not needed because return already emitted.
        match return_mode {
            ReturnMode::TrueWord => {}
            ReturnMode::FalseWord => {}
            ReturnMode::EmptyReturn => {}
            ReturnMode::Stop => {}
        }
    }
}

fn emit_transfer_body(
    asm: &mut Asm,
    sequential: bool,
    return_mode: ReturnMode,
    ne_guard: bool,
    balance_base: u64,
    mask_addrs: bool,
    hash_order: HashOrder,
) {
    let from_addr = Key::Caller;
    let to_addr = Key::ArgAddr(4);
    let id_off = 36u64;
    let amount_off = 68u64;
    if ne_guard {
        let revert_lbl = asm.fresh("revert_ne");
        emit_caller(asm);
        Key::ArgAddr(4).emit(asm, mask_addrs);
        emit_eq(asm);
        emit_jumpi(asm, &revert_lbl);
        let cont = asm.fresh("ne_cont");
        emit_jump(asm, &cont);
        asm.label(&revert_lbl);
        emit_revert(asm);
        asm.label(&cont);
    }
    if sequential {
        emit_sload(
            asm,
            balance_base,
            &[from_addr, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0x80);
        let revert_lbl = asm.fresh("revert_bal");
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_lt(asm);
        emit_jumpi(asm, &revert_lbl);
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_math_sub(asm);
        emit_sstore(
            asm,
            balance_base,
            &[from_addr, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        emit_sload(
            asm,
            balance_base,
            &[to_addr, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0xa0);
        emit_cd(asm, amount_off);
        load_mem(asm, 0xa0);
        emit_math_add(asm);
        emit_sstore(
            asm,
            balance_base,
            &[to_addr, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        match return_mode {
            ReturnMode::TrueWord => emit_return_bool_true(asm),
            ReturnMode::FalseWord => emit_return_bool_false(asm),
            ReturnMode::EmptyReturn => emit_return_empty(asm),
            ReturnMode::Stop => emit_stop(asm),
        }
        asm.label(&revert_lbl);
        emit_revert(asm);
    } else {
        emit_vulnerable_self_transfer(
            asm,
            from_addr,
            to_addr,
            id_off,
            amount_off,
            balance_base,
            mask_addrs,
            hash_order,
            false,
        );
    }
}

fn emit_approve_body(
    asm: &mut Asm,
    return_mode: ReturnMode,
    allowance_base: u64,
    mask_addrs: bool,
    hash_order: HashOrder,
) {
    // allowance[caller][spender][id] = amount
    emit_cd(asm, 68); // amount
    emit_sstore(
        asm,
        allowance_base,
        &[Key::Caller, Key::ArgAddr(4), Key::Arg(36)],
        hash_order,
        mask_addrs,
    );
    match return_mode {
        ReturnMode::TrueWord => emit_return_bool_true(asm),
        ReturnMode::FalseWord => emit_return_bool_false(asm),
        ReturnMode::EmptyReturn => emit_return_empty(asm),
        ReturnMode::Stop => emit_stop(asm),
    }
}

fn emit_set_operator_body(
    asm: &mut Asm,
    return_mode: ReturnMode,
    operator_base: u64,
    mask_addrs: bool,
    hash_order: HashOrder,
) {
    // isOperator[caller][operator] = approved
    emit_cd(asm, 36);
    emit_sstore(
        asm,
        operator_base,
        &[Key::Caller, Key::ArgAddr(4)],
        hash_order,
        mask_addrs,
    );
    match return_mode {
        ReturnMode::TrueWord => emit_return_bool_true(asm),
        ReturnMode::FalseWord => emit_return_bool_false(asm),
        ReturnMode::EmptyReturn => emit_return_empty(asm),
        ReturnMode::Stop => emit_stop(asm),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MintBurnGuard {
    None,
    OwnerScalar,
    MinterMapping,
    MinterMappingNeZero,
    OriginOwner,
    InvertedOwner,
    NonDominatingAfter,
    ConstantPoolManager,
    ConstantPoolManagerInverted,
    ConstantPoolManagerNonDominatingAfter,
}

// Uniswap v4 PoolManager-like address: 5 leading zero bytes, encoded as PUSH15.
const POOL_MANAGER_ADDR: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44, 0x4c, 0x5d, 0xc7, 0x5c, 0xb3, 0x58, 0x38, 0x0d, 0x2e,
    0x3d, 0xe0, 0x8a, 0x90,
];

fn emit_pool_manager_constant(asm: &mut Asm) {
    asm.push_bytes(&POOL_MANAGER_ADDR[5..]);
}

#[allow(clippy::too_many_arguments)]
fn emit_mint_or_burn_body(
    asm: &mut Asm,
    is_mint: bool,
    guard: MintBurnGuard,
    balance_base: u64,
    owner_base: u64,
    minter_base: u64,
    mask_addrs: bool,
    hash_order: HashOrder,
) {
    let id_off = 36u64;
    let amount_off = 68u64;
    let allowed_lbl = asm.fresh("allowed");

    match guard {
        MintBurnGuard::None => {}
        MintBurnGuard::OwnerScalar => {
            // require(caller == owner)
            emit_caller(asm);
            emit_sload(asm, owner_base, &[], hash_order, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &allowed_lbl);
            emit_revert(asm);
        }
        MintBurnGuard::MinterMapping => {
            // require(minters[caller])
            emit_sload(asm, minter_base, &[Key::Caller], hash_order, mask_addrs);
            emit_jumpi(asm, &allowed_lbl);
            emit_revert(asm);
        }
        MintBurnGuard::MinterMappingNeZero => {
            // require(minters[caller] != 0): branch carries Ne(sload, 0), not NonZero(sload).
            let revert_lbl = asm.fresh("minter_zero");
            emit_sload(asm, minter_base, &[Key::Caller], hash_order, mask_addrs);
            asm.push_u64(0);
            emit_eq(asm);
            emit_jumpi(asm, &revert_lbl);
            emit_jump(asm, &allowed_lbl);
            asm.label(&revert_lbl);
            emit_revert(asm);
        }
        MintBurnGuard::ConstantPoolManager => {
            // require(caller == POOL_MANAGER) with a leading-zero PUSH15 constant.
            emit_caller(asm);
            emit_pool_manager_constant(asm);
            emit_eq(asm);
            emit_jumpi(asm, &allowed_lbl);
            emit_revert(asm);
        }
        MintBurnGuard::ConstantPoolManagerInverted => {
            // Inverted/degenerate polarity: both caller==poolManager and != reach the write.
            emit_caller(asm);
            emit_pool_manager_constant(asm);
            emit_eq(asm);
            emit_jumpi(asm, &allowed_lbl);
            emit_jump(asm, &allowed_lbl);
        }
        MintBurnGuard::OriginOwner => {
            emit_origin(asm);
            emit_sload(asm, owner_base, &[], hash_order, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &allowed_lbl);
            emit_revert(asm);
        }
        MintBurnGuard::InvertedOwner => {
            // Inverted: proceeds only when caller != owner.
            emit_caller(asm);
            emit_sload(asm, owner_base, &[], hash_order, mask_addrs);
            emit_eq(asm);
            emit_jumpi(asm, &allowed_lbl);
            emit_jump(asm, &allowed_lbl);
        }
        MintBurnGuard::NonDominatingAfter
        | MintBurnGuard::ConstantPoolManagerNonDominatingAfter => {
            // Guard is emitted AFTER the balance mutation below.
        }
    }
    asm.label(&allowed_lbl);

    let addr_key = Key::ArgAddr(4);
    if is_mint {
        // balance[to][id] += amount
        emit_sload(
            asm,
            balance_base,
            &[addr_key, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0x80);
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_math_add(asm);
        emit_sstore(
            asm,
            balance_base,
            &[addr_key, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
    } else {
        // balance[from][id] -= amount
        emit_sload(
            asm,
            balance_base,
            &[addr_key, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
        store_mem(asm, 0x80);
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_math_sub(asm);
        emit_sstore(
            asm,
            balance_base,
            &[addr_key, Key::Arg(id_off)],
            hash_order,
            mask_addrs,
        );
    }

    if guard == MintBurnGuard::NonDominatingAfter {
        let ok_lbl = asm.fresh("late_ok");
        emit_caller(asm);
        emit_sload(asm, owner_base, &[], hash_order, mask_addrs);
        emit_eq(asm);
        emit_jumpi(asm, &ok_lbl);
        emit_revert(asm);
        asm.label(&ok_lbl);
    } else if guard == MintBurnGuard::ConstantPoolManagerNonDominatingAfter {
        let ok_lbl = asm.fresh("late_const_ok");
        emit_caller(asm);
        emit_pool_manager_constant(asm);
        emit_eq(asm);
        emit_jumpi(asm, &ok_lbl);
        emit_revert(asm);
        asm.label(&ok_lbl);
    }
    emit_return_bool_true(asm);
}

fn emit_supports_interface_body(asm: &mut Asm) {
    // id = calldataload(4) >> 224
    emit_cd(asm, 4);
    asm.push_u64(0xe0);
    asm.op(0x1c); // SHR
    let false_lbl = asm.fresh("si_false");
    let true_lbl = asm.fresh("si_true");
    // if id == ERC6909_ID goto true
    asm.op(0x80);
    asm.push_selector(ERC6909_INTERFACE_ID);
    emit_eq(asm);
    emit_jumpi(asm, &true_lbl);
    // if id == 0x01ffc9a7 goto true
    asm.op(0x80);
    asm.push_selector(SEL_SUPPORTS_INTERFACE);
    emit_eq(asm);
    emit_jumpi(asm, &true_lbl);
    // else return false
    emit_jump(asm, &false_lbl);
    asm.label(&true_lbl);
    emit_return_bool_true(asm);
    asm.label(&false_lbl);
    emit_return_bool_false(asm);
}

type ContractEntry = ([u8; 4], Box<dyn FnOnce(&mut Asm)>);

/// Assemble a contract from selector -> body emitter closures.
fn build_contract(entries: Vec<ContractEntry>) -> Vec<u8> {
    let mut asm = Asm::new();
    let labels: Vec<(String, [u8; 4])> = entries
        .iter()
        .map(|(sel, _)| (asm.fresh("fn"), *sel))
        .collect();
    let dispatch_entries: Vec<([u8; 4], String)> =
        labels.iter().map(|(l, s)| (*s, l.clone())).collect();
    emit_dispatcher(&mut asm, &dispatch_entries);
    for ((_, body), (label, _)) in entries.into_iter().zip(labels) {
        asm.label(&label);
        body(&mut asm);
    }
    asm.finish()
}

fn clean_erc6909_contract(mask_addrs: bool, hash_order: HashOrder) -> Vec<u8> {
    let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
    let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
    build_contract(vec![
        (
            SEL_TRANSFER,
            Box::new(move |asm| {
                emit_transfer_body(
                    asm,
                    true,
                    ReturnMode::TrueWord,
                    false,
                    0,
                    mask_addrs,
                    hash_order,
                )
            }),
        ),
        (
            SEL_TRANSFER_FROM,
            Box::new(move |asm| {
                emit_transfer_from_full(
                    asm,
                    GuardMode::CleanPush32Max,
                    true,
                    ReturnMode::TrueWord,
                    0,
                    1,
                    2,
                    mask_addrs,
                    hash_order,
                )
            }),
        ),
        (
            SEL_APPROVE,
            Box::new(move |asm| {
                emit_approve_body(asm, ReturnMode::TrueWord, 1, mask_addrs, hash_order)
            }),
        ),
        (
            SEL_SET_OPERATOR,
            Box::new(move |asm| {
                emit_set_operator_body(asm, ReturnMode::TrueWord, 2, mask_addrs, hash_order)
            }),
        ),
        (
            SEL_BALANCE_OF,
            Box::new(move |asm| {
                emit_sload(
                    asm,
                    0,
                    &[Key::ArgAddr(4), Key::Arg(36)],
                    hash_order,
                    mask_addrs,
                );
                asm.push_u64(0);
                asm.op(0x52);
                asm.push_u64(0x20);
                asm.push_u64(0);
                asm.op(0xf3);
            }),
        ),
        (
            SEL_ALLOWANCE,
            Box::new(move |asm| {
                emit_sload(
                    asm,
                    1,
                    &[Key::ArgAddr(4), Key::ArgAddr(36), Key::Arg(68)],
                    hash_order,
                    mask_addrs,
                );
                asm.push_u64(0);
                asm.op(0x52);
                asm.push_u64(0x20);
                asm.push_u64(0);
                asm.op(0xf3);
            }),
        ),
        (
            SEL_IS_OPERATOR,
            Box::new(move |asm| {
                emit_sload(
                    asm,
                    2,
                    &[Key::ArgAddr(4), Key::ArgAddr(36)],
                    hash_order,
                    mask_addrs,
                );
                asm.push_u64(0);
                asm.op(0x52);
                asm.push_u64(0x20);
                asm.push_u64(0);
                asm.op(0xf3);
            }),
        ),
        (
            mint_sel,
            Box::new(move |asm| {
                emit_mint_or_burn_body(
                    asm,
                    true,
                    MintBurnGuard::OwnerScalar,
                    0,
                    3,
                    4,
                    mask_addrs,
                    hash_order,
                )
            }),
        ),
        (
            burn_sel,
            Box::new(move |asm| {
                emit_mint_or_burn_body(
                    asm,
                    false,
                    MintBurnGuard::OwnerScalar,
                    0,
                    3,
                    4,
                    mask_addrs,
                    hash_order,
                )
            }),
        ),
        (
            SEL_SUPPORTS_INTERFACE,
            Box::new(emit_supports_interface_body),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tiny_keccak::{Hasher, Keccak};

    fn keccak(sig: &str) -> [u8; 32] {
        let mut h = Keccak::v256();
        let mut out = [0u8; 32];
        h.update(sig.as_bytes());
        h.finalize(&mut out);
        out
    }

    fn assert_detector(report: &Erc6909Report, selector: [u8; 4], detector: &str) {
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.selector == hex4(selector) && f.detector == detector }),
            "expected detector {detector} for selector {}; findings={:#?}",
            hex4(selector),
            report.findings
        );
    }

    fn assert_no_detector(report: &Erc6909Report, selector: [u8; 4], detector: &str) {
        assert!(
            !report
                .findings
                .iter()
                .any(|f| { f.selector == hex4(selector) && f.detector == detector }),
            "unexpected detector {detector} for selector {}; findings={:#?}",
            hex4(selector),
            report.findings
        );
    }

    fn build_single(sel: [u8; 4], body: impl FnOnce(&mut Asm) + 'static) -> Vec<u8> {
        build_contract(vec![(sel, Box::new(body))])
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_sequential_balance_update(
        asm: &mut Asm,
        from: Key,
        to: Key,
        id_off: u64,
        amount_off: u64,
        balance_base: u64,
        mask_addrs: bool,
        order: HashOrder,
    ) {
        emit_sload(
            asm,
            balance_base,
            &[from, Key::Arg(id_off)],
            order,
            mask_addrs,
        );
        store_mem(asm, 0x80);
        emit_cd(asm, amount_off);
        load_mem(asm, 0x80);
        emit_math_sub(asm);
        emit_sstore(
            asm,
            balance_base,
            &[from, Key::Arg(id_off)],
            order,
            mask_addrs,
        );
        emit_sload(
            asm,
            balance_base,
            &[to, Key::Arg(id_off)],
            order,
            mask_addrs,
        );
        store_mem(asm, 0xa0);
        emit_cd(asm, amount_off);
        load_mem(asm, 0xa0);
        emit_math_add(asm);
        emit_sstore(
            asm,
            balance_base,
            &[to, Key::Arg(id_off)],
            order,
            mask_addrs,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_transfer_from_allowance_branch(
        asm: &mut Asm,
        balance_base: u64,
        allowance_base: u64,
        operator_base: u64,
        mask_addrs: bool,
        order: HashOrder,
        decrement_keys: &[Key],
        decrement_after_balances: bool,
    ) {
        let balances_lbl = asm.fresh("tf_balances");
        let infinite_lbl = asm.fresh("tf_infinite");
        let revert_lbl = asm.fresh("tf_revert");
        let (sender, receiver) = (Key::ArgAddr(4), Key::ArgAddr(36));
        let id_off = 68u64;
        let amount_off = 100u64;
        emit_caller(asm);
        sender.emit(asm, mask_addrs);
        emit_eq(asm);
        emit_jumpi(asm, &balances_lbl);
        emit_sload(
            asm,
            operator_base,
            &[sender, Key::Caller],
            order,
            mask_addrs,
        );
        emit_jumpi(asm, &balances_lbl);
        emit_sload(
            asm,
            allowance_base,
            &[sender, Key::Caller, Key::Arg(id_off)],
            order,
            mask_addrs,
        );
        store_mem(asm, 0xc0);
        load_mem(asm, 0xc0);
        asm.push_word(MAX_WORD);
        emit_eq(asm);
        emit_jumpi(asm, &infinite_lbl);
        emit_cd(asm, amount_off);
        load_mem(asm, 0xc0);
        emit_lt(asm);
        emit_jumpi(asm, &revert_lbl);
        if !decrement_after_balances {
            emit_cd(asm, amount_off);
            load_mem(asm, 0xc0);
            emit_math_sub(asm);
            emit_sstore(asm, allowance_base, decrement_keys, order, mask_addrs);
        }
        emit_sequential_balance_update(
            asm,
            sender,
            receiver,
            id_off,
            amount_off,
            balance_base,
            mask_addrs,
            order,
        );
        if decrement_after_balances {
            emit_cd(asm, amount_off);
            load_mem(asm, 0xc0);
            emit_math_sub(asm);
            emit_sstore(asm, allowance_base, decrement_keys, order, mask_addrs);
        }
        emit_return_bool_true(asm);
        asm.label(&balances_lbl);
        emit_sequential_balance_update(
            asm,
            sender,
            receiver,
            id_off,
            amount_off,
            balance_base,
            mask_addrs,
            order,
        );
        emit_return_bool_true(asm);
        asm.label(&infinite_lbl);
        emit_jump(asm, &balances_lbl);
        asm.label(&revert_lbl);
        emit_revert(asm);
    }

    // ---- Keccak-verified selectors and interface id ----

    #[test]
    fn keccak_verifies_all_erc6909_selectors() {
        let cases: &[(&str, [u8; 4])] = &[
            ("transfer(address,uint256,uint256)", SEL_TRANSFER),
            (
                "transferFrom(address,address,uint256,uint256)",
                SEL_TRANSFER_FROM,
            ),
            ("approve(address,uint256,uint256)", SEL_APPROVE),
            ("setOperator(address,bool)", SEL_SET_OPERATOR),
            ("balanceOf(address,uint256)", SEL_BALANCE_OF),
            ("allowance(address,address,uint256)", SEL_ALLOWANCE),
            ("isOperator(address,address)", SEL_IS_OPERATOR),
            ("supportsInterface(bytes4)", SEL_SUPPORTS_INTERFACE),
        ];
        for (sig, expected) in cases {
            let h = keccak(sig);
            assert_eq!(&h[0..4], expected, "selector mismatch for {sig}");
        }
        // Sanity check on the two non-standard selectors too (computed fresh).
        let mint = sel_from_sig("mint(address,uint256,uint256)");
        let burn = sel_from_sig("burn(address,uint256,uint256)");
        assert_eq!(mint, keccak("mint(address,uint256,uint256)")[0..4]);
        assert_eq!(burn, keccak("burn(address,uint256,uint256)")[0..4]);
    }

    #[test]
    fn erc6909_interface_id_is_exact_xor() {
        let sigs = [
            "balanceOf(address,uint256)",
            "allowance(address,address,uint256)",
            "isOperator(address,address)",
            "transfer(address,uint256,uint256)",
            "transferFrom(address,address,uint256,uint256)",
            "approve(address,uint256,uint256)",
            "setOperator(address,bool)",
        ];
        let mut x = [0u8; 4];
        for sig in sigs {
            let h = keccak(sig);
            for i in 0..4 {
                x[i] ^= h[i];
            }
        }
        assert_eq!(x, ERC6909_INTERFACE_ID);
        assert_eq!(x, [0x0f, 0x63, 0x2f, 0xb3]);
        assert_ne!(x, [0xff; 4]);
    }

    // ---- Clean controls / negative controls ----

    #[test]
    fn clean_full_erc6909_has_zero_findings() {
        let code = clean_erc6909_contract(false, HashOrder::KeyThenSlot);
        let report = analyze_erc6909(&code);
        assert!(
            report.findings.is_empty(),
            "clean ERC6909 produced findings: {:#?}",
            report.findings
        );
        assert!(!report.hit_budget);
        assert!(report.erc6909_core_selectors.contains(&hex4(SEL_TRANSFER)));
        assert!(
            report
                .erc6909_core_selectors
                .contains(&hex4(SEL_TRANSFER_FROM))
        );
        assert!(report.erc6909_core_selectors.contains(&hex4(SEL_APPROVE)));
        assert!(
            report
                .erc6909_core_selectors
                .contains(&hex4(SEL_SET_OPERATOR))
        );
    }

    #[test]
    fn clean_erc165_declares_erc6909_and_rejects_invalid() {
        let code = clean_erc6909_contract(false, HashOrder::KeyThenSlot);
        let report = analyze_erc6909(&code);
        assert!(report.erc165.present);
        assert!(report.erc165.declares_erc6909);
        assert!(report.erc165.rejects_invalid);
    }

    #[test]
    fn clean_erc6909_vyper_style_masks_and_reversed_hash_order() {
        let code = clean_erc6909_contract(true, HashOrder::SlotThenKey);
        let report = analyze_erc6909(&code);
        assert!(
            report.findings.is_empty(),
            "clean Vyper-style ERC6909 produced findings: {:#?}",
            report.findings
        );
        assert!(report.erc165.declares_erc6909);
        assert!(report.erc165.rejects_invalid);
    }

    #[test]
    fn clean_transfer_sequential_is_self_transfer_safe() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_transfer_body(
                asm,
                true,
                ReturnMode::TrueWord,
                false,
                0,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_no_detector(&report, SEL_TRANSFER, DETECTOR_SELF_TRANSFER);
        assert_no_detector(&report, SEL_TRANSFER, DETECTOR_MISSING_RETURN);
    }

    #[test]
    fn clean_transfer_from_push32_max_sentinel() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanPush32Max,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn clean_transfer_from_not_push0_max_sentinel() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanNotPush0Max,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn clean_transfer_from_iszero_not_max_sentinel() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanIsZeroNotMax,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn clean_transfer_from_operator_and_allowance_reads_before_sequential_no_fp() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanPush32Max,
                true,
                ReturnMode::TrueWord,
                10,
                11,
                12,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_no_detector(&report, SEL_TRANSFER_FROM, DETECTOR_SELF_TRANSFER);
        assert_no_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn clean_mint_owner_scalar_and_minter_mapping() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code_owner = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::OwnerScalar,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let r1 = analyze_erc6909(&code_owner);
        assert!(r1.findings.is_empty(), "{:#?}", r1.findings);

        let code_minter = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::MinterMapping,
                0,
                3,
                4,
                true,
                HashOrder::SlotThenKey,
            )
        });
        let r2 = analyze_erc6909(&code_minter);
        assert!(r2.findings.is_empty(), "{:#?}", r2.findings);
    }

    #[test]
    fn clean_burn_caller_is_from_and_owner_and_operator() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code_owner = build_single(burn_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                false,
                MintBurnGuard::OwnerScalar,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let r = analyze_erc6909(&code_owner);
        assert!(r.findings.is_empty(), "{:#?}", r.findings);

        // Caller == from guard.
        let code_self = build_single(burn_sel, |asm| {
            let ok = asm.fresh("ok");
            emit_caller(asm);
            emit_cd(asm, 4);
            emit_eq(asm);
            emit_jumpi(asm, &ok);
            emit_revert(asm);
            asm.label(&ok);
            emit_sload(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0x80);
            emit_cd(asm, 68);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let r2 = analyze_erc6909(&code_self);
        assert!(r2.findings.is_empty(), "{:#?}", r2.findings);
    }

    #[test]
    fn plain_erc20_contract_has_no_erc6909_findings() {
        // transfer(address,uint256) and transferFrom(address,address,uint256) are ERC-20, not ERC-6909.
        let erc20_transfer = sel_from_sig("transfer(address,uint256)");
        let erc20_transfer_from = sel_from_sig("transferFrom(address,address,uint256)");
        let code = build_contract(vec![
            (
                erc20_transfer,
                Box::new(|asm| {
                    emit_stop(asm);
                }),
            ),
            (
                erc20_transfer_from,
                Box::new(|asm| {
                    let ok = asm.fresh("ok");
                    // no auth, but it is ERC-20 not ERC-6909
                    emit_caller(asm);
                    emit_cd(asm, 4);
                    emit_eq(asm);
                    emit_jumpi(asm, &ok);
                    emit_revert(asm);
                    asm.label(&ok);
                    emit_stop(asm);
                }),
            ),
        ]);
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
        assert!(report.erc6909_core_selectors.is_empty());
    }

    #[test]
    fn clean_transfer_with_explicit_ne_guard_no_fp() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_transfer_body(
                asm,
                true,
                ReturnMode::TrueWord,
                true,
                0,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    // ---- Detector 1: transferFrom missing allowance/operator guard ----

    #[test]
    fn transfer_from_missing_guard_flags_critical() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::MissingGuard,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_TRANSFER_FROM_GUARD)
            .unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn transfer_from_origin_guard_rejected() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::OriginGuard,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_inverted_polarity_guard_rejected() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::InvertedGuard,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_finite_allowance_missing_decrement_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::NoAllowanceDecrement,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_decrement_on_wrong_infinite_branch_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::WrongBranchDecrement,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    // ---- Detector 2: self-transfer balance inflation ----

    #[test]
    fn transfer_reads_both_before_write_flags_inflation() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_transfer_body(
                asm,
                false,
                ReturnMode::TrueWord,
                false,
                0,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER, DETECTOR_SELF_TRANSFER);
    }

    #[test]
    fn transfer_from_reads_both_before_write_flags_inflation() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanPush32Max,
                false,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_SELF_TRANSFER);
    }

    #[test]
    fn self_transfer_with_ne_guard_no_fp() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_vulnerable_self_transfer(
                asm,
                Key::Caller,
                Key::ArgAddr(4),
                36,
                68,
                0,
                false,
                HashOrder::KeyThenSlot,
                true,
            )
        });
        let report = analyze_erc6909(&code);
        assert_no_detector(&report, SEL_TRANSFER, DETECTOR_SELF_TRANSFER);
    }

    #[test]
    fn self_transfer_decoy_guard_in_unrelated_function_still_flags() {
        let decoy_sel = sel_from_sig("decoy(bytes)");
        let code = build_contract(vec![
            (
                SEL_TRANSFER,
                Box::new(|asm| {
                    emit_vulnerable_self_transfer(
                        asm,
                        Key::Caller,
                        Key::ArgAddr(4),
                        36,
                        68,
                        0,
                        false,
                        HashOrder::KeyThenSlot,
                        false,
                    )
                }),
            ),
            (
                decoy_sel,
                Box::new(|asm| {
                    let ok = asm.fresh("ok");
                    emit_caller(asm);
                    emit_cd(asm, 4);
                    emit_eq(asm);
                    emit_jumpi(asm, &ok);
                    emit_revert(asm);
                    asm.label(&ok);
                    emit_return_bool_true(asm);
                }),
            ),
        ]);
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER, DETECTOR_SELF_TRANSFER);
    }

    // ---- Detector 3: missing bool true return ----

    #[test]
    fn transfer_exiting_with_stop_flags_missing_bool() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_transfer_body(
                asm,
                true,
                ReturnMode::Stop,
                false,
                0,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER, DETECTOR_MISSING_RETURN);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_MISSING_RETURN)
            .unwrap();
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn transfer_from_returning_empty_flags_missing_bool() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::CleanPush32Max,
                true,
                ReturnMode::EmptyReturn,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_MISSING_RETURN);
    }

    #[test]
    fn approve_returning_false_flags_missing_bool() {
        let code = build_single(SEL_APPROVE, |asm| {
            emit_approve_body(asm, ReturnMode::FalseWord, 1, false, HashOrder::KeyThenSlot)
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_APPROVE, DETECTOR_MISSING_RETURN);
    }

    #[test]
    fn set_operator_exiting_stop_flags_missing_bool() {
        let code = build_single(SEL_SET_OPERATOR, |asm| {
            emit_set_operator_body(asm, ReturnMode::Stop, 2, false, HashOrder::KeyThenSlot)
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_SET_OPERATOR, DETECTOR_MISSING_RETURN);
    }

    #[test]
    fn transfer_one_path_returns_true_other_stops_flags() {
        let code = build_single(SEL_TRANSFER, |asm| {
            let stop_lbl = asm.fresh("stop_path");
            emit_cd(asm, 68);
            emit_jumpi(asm, &stop_lbl);
            // "true" path
            emit_sload(
                asm,
                0,
                &[Key::Caller, Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            asm.op(0x50);
            emit_return_bool_true(asm);
            asm.label(&stop_lbl);
            emit_stop(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER, DETECTOR_MISSING_RETURN);
    }

    #[test]
    fn nonzero_32byte_return_word_is_not_true_false_positive() {
        let code = build_single(SEL_SET_OPERATOR, |asm| {
            emit_cd(asm, 36);
            emit_sstore(
                asm,
                2,
                &[Key::Caller, Key::ArgAddr(4)],
                HashOrder::KeyThenSlot,
                false,
            );
            asm.push_u64(1);
            store_mem(asm, 0);
            asm.push_u64(0x20);
            asm.push_u64(0);
            asm.op(0xf3);
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    // ---- Detector 4: unprotected mint / burn ----

    #[test]
    fn unprotected_mint_without_guard_flags_critical() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::None,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNPROTECTED_MINT_BURN)
            .unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn mint_origin_owner_guard_rejected() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::OriginOwner,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }
    #[test]
    fn mint_inverted_owner_guard_rejected() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::InvertedOwner,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn mint_non_dominating_late_guard_rejected() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::NonDominatingAfter,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn mint_decoy_guard_in_unrelated_function_still_flags() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let decoy_sel = sel_from_sig("setMinter(address)");
        let code = build_contract(vec![
            (
                mint_sel,
                Box::new(|asm| {
                    emit_mint_or_burn_body(
                        asm,
                        true,
                        MintBurnGuard::None,
                        0,
                        3,
                        4,
                        false,
                        HashOrder::KeyThenSlot,
                    )
                }),
            ),
            (
                decoy_sel,
                Box::new(|asm| {
                    let ok = asm.fresh("ok");
                    emit_caller(asm);
                    emit_sload(asm, 3, &[], HashOrder::KeyThenSlot, false);
                    emit_eq(asm);
                    emit_jumpi(asm, &ok);
                    emit_revert(asm);
                    asm.label(&ok);
                    emit_return_bool_true(asm);
                }),
            ),
        ]);
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn unprotected_burn_without_guard_flags() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code = build_single(burn_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                false,
                MintBurnGuard::None,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, burn_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn burn_origin_guard_rejected() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code = build_single(burn_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                false,
                MintBurnGuard::OriginOwner,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, burn_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn burn_non_dominating_late_guard_rejected() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code = build_single(burn_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                false,
                MintBurnGuard::NonDominatingAfter,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, burn_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn burn_operator_and_allowance_guard_clean() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code = build_single(burn_sel, |asm| {
            let ok = asm.fresh("ok");
            let revert_lbl = asm.fresh("revert_allow");
            emit_caller(asm);
            emit_cd(asm, 4);
            emit_eq(asm);
            emit_jumpi(asm, &ok);
            emit_sload(
                asm,
                2,
                &[Key::ArgAddr(4), Key::Caller],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_jumpi(asm, &ok);
            emit_sload(
                asm,
                1,
                &[Key::ArgAddr(4), Key::Caller, Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0x80);
            emit_cd(asm, 68);
            load_mem(asm, 0x80);
            emit_lt(asm);
            emit_jumpi(asm, &revert_lbl);
            asm.label(&ok);
            emit_sload(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0x80);
            emit_cd(asm, 68);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn erc165_accepting_invalid_id_is_reported() {
        let code = build_single(SEL_SUPPORTS_INTERFACE, |asm| {
            // Declares ERC-6909 but also accepts 0xffffffff (ERC-165 violation).
            emit_cd(asm, 4);
            asm.push_u64(0xe0);
            asm.op(0x1c);
            let true_lbl = asm.fresh("si_true");
            let false_lbl = asm.fresh("si_false");
            asm.op(0x80);
            asm.push_selector(ERC6909_INTERFACE_ID);
            emit_eq(asm);
            emit_jumpi(asm, &true_lbl);
            asm.op(0x80);
            asm.push_selector(ERC165_INVALID_ID);
            emit_eq(asm);
            emit_jumpi(asm, &true_lbl);
            emit_jump(asm, &false_lbl);
            asm.label(&true_lbl);
            emit_return_bool_true(asm);
            asm.label(&false_lbl);
            emit_return_bool_false(asm);
        });
        let report = analyze_erc6909(&code);
        assert!(report.erc165.present);
        assert!(report.erc165.declares_erc6909);
        assert!(!report.erc165.rejects_invalid);
    }

    #[test]
    fn cbor_metadata_anti_spoof_does_not_hide_vulnerability() {
        let base = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_full(
                asm,
                GuardMode::MissingGuard,
                true,
                ReturnMode::TrueWord,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let mut with_meta = base.clone();
        // CBOR map {"ipfs": bytes(32)} containing bytecode-like fake selector/JUMPDEST payload.
        let mut payload = vec![0u8; 32];
        payload[0..4].copy_from_slice(&SEL_TRANSFER_FROM);
        payload[4..12].copy_from_slice(&[0x33, 0x54, 0x15, 0x5b, 0x60, 0x01, 0x56, 0x00]);
        with_meta.extend_from_slice(&[0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x20]);
        with_meta.extend_from_slice(&payload);
        let cbor_len = (with_meta.len() - base.len()) as u16;
        with_meta.extend_from_slice(&cbor_len.to_be_bytes());
        let parsed = analyze_bytecode(&with_meta);
        assert!(parsed.0.metadata.is_some());
        let report = analyze_erc6909(&with_meta);
        assert_eq!(report.exec_len, base.len());
        assert!(report.raw_len > report.exec_len);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn unreachable_decoy_code_after_return_is_not_analyzed() {
        let decoy = sel_from_sig("decoy(bytes)");
        let code = build_contract(vec![
            (
                SEL_TRANSFER_FROM,
                Box::new(|asm| {
                    emit_transfer_from_full(
                        asm,
                        GuardMode::MissingGuard,
                        true,
                        ReturnMode::TrueWord,
                        0,
                        1,
                        2,
                        false,
                        HashOrder::KeyThenSlot,
                    );
                    // Unreachable after RETURN: fake clean auth guard + STOP.
                    let fake = asm.fresh("fake");
                    emit_caller(asm);
                    emit_cd(asm, 4);
                    emit_eq(asm);
                    emit_jumpi(asm, &fake);
                    emit_revert(asm);
                    asm.label(&fake);
                    emit_sload(
                        asm,
                        2,
                        &[Key::ArgAddr(4), Key::Caller],
                        HashOrder::KeyThenSlot,
                        false,
                    );
                    emit_jumpi(asm, &fake);
                    emit_stop(asm);
                }),
            ),
            (
                decoy,
                Box::new(|asm| {
                    emit_stop(asm);
                }),
            ),
        ]);
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn deterministic_json_report_and_findings_order() {
        let code = build_contract(vec![
            (
                SEL_TRANSFER,
                Box::new(|asm| {
                    emit_transfer_body(
                        asm,
                        false,
                        ReturnMode::Stop,
                        false,
                        0,
                        false,
                        HashOrder::KeyThenSlot,
                    )
                }),
            ),
            (
                SEL_TRANSFER_FROM,
                Box::new(|asm| {
                    emit_transfer_from_full(
                        asm,
                        GuardMode::MissingGuard,
                        false,
                        ReturnMode::EmptyReturn,
                        0,
                        1,
                        2,
                        false,
                        HashOrder::KeyThenSlot,
                    )
                }),
            ),
        ]);
        let r1 = analyze_erc6909(&code);
        let r2 = analyze_erc6909(&code);
        let j1 = serde_json::to_string(&r1).unwrap();
        let j2 = serde_json::to_string(&r2).unwrap();
        assert_eq!(j1, j2);
        let decoded: Erc6909Report = serde_json::from_str(&j1).unwrap();
        assert_eq!(decoded, r1);
        assert!(r1.findings.len() >= 3);
        assert!(
            r1.findings.windows(2).all(|w| w[0] <= w[1]),
            "findings must be deterministically sorted"
        );
    }

    #[test]
    fn adversarial_24k_bytecode_latency_bound() {
        let mut asm = Asm::new();
        let body = asm.fresh("body");
        emit_dispatcher(&mut asm, &[(SEL_TRANSFER_FROM, body.clone())]);
        asm.label(&body);
        for _ in 0..6000 {
            asm.op(0x5f); // PUSH0
            asm.op(0x50); // POP
        }
        emit_transfer_from_full(
            &mut asm,
            GuardMode::MissingGuard,
            true,
            ReturnMode::TrueWord,
            0,
            1,
            2,
            false,
            HashOrder::KeyThenSlot,
        );
        // Pad to >= 24 KiB with unreachable non-JUMPDEST data; trailing zero length avoids CBOR.
        let target = 24 * 1024;
        while asm.code.len() + 2 < target {
            asm.op(0x01); // ADD (unreachable)
        }
        asm.op(0x00);
        asm.op(0x00);
        let code = asm.finish();
        assert!(code.len() >= 24 * 1024);
        let start = Instant::now();
        let report = analyze_erc6909(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_secs_f64() < 1.0,
            "24 KiB adversarial analysis took {:?}",
            elapsed
        );
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    // ---- Red-team regressions: approval caller binding & mapping order ----

    #[test]
    fn approve_keyed_on_calldata_owner_flags_caller_binding() {
        let code = build_single(SEL_APPROVE, |asm| {
            // Bug: allowance[spender][spender][id] = amount, owner key from calldata.
            emit_cd(asm, 68);
            emit_sstore(
                asm,
                1,
                &[Key::ArgAddr(4), Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_APPROVE, DETECTOR_APPROVAL_CALLER_BINDING);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_APPROVAL_CALLER_BINDING)
            .unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn approve_swapped_owner_spender_order_flags() {
        let code = build_single(SEL_APPROVE, |asm| {
            // Owner/spender swapped: attacker can approve a victim's tokens to itself.
            emit_cd(asm, 68);
            emit_sstore(
                asm,
                1,
                &[Key::ArgAddr(4), Key::Caller, Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_APPROVE, DETECTOR_APPROVAL_CALLER_BINDING);
    }

    #[test]
    fn approve_missing_id_key_flags() {
        let code = build_single(SEL_APPROVE, |asm| {
            emit_cd(asm, 68);
            emit_sstore(
                asm,
                1,
                &[Key::Caller, Key::ArgAddr(4)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_APPROVE, DETECTOR_APPROVAL_CALLER_BINDING);
    }

    #[test]
    fn set_operator_keyed_on_calldata_owner_flags() {
        let code = build_single(SEL_SET_OPERATOR, |asm| {
            // Bug: isOperator[operator][operator] = approved (owner from calldata).
            emit_cd(asm, 36);
            emit_sstore(
                asm,
                2,
                &[Key::ArgAddr(4), Key::ArgAddr(4)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_SET_OPERATOR, DETECTOR_APPROVAL_CALLER_BINDING);
    }

    #[test]
    fn set_operator_swapped_owner_operator_order_flags() {
        let code = build_single(SEL_SET_OPERATOR, |asm| {
            // isOperator[operator][caller]: caller can make itself operator for arbitrary victims.
            emit_cd(asm, 36);
            emit_sstore(
                asm,
                2,
                &[Key::ArgAddr(4), Key::Caller],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_SET_OPERATOR, DETECTOR_APPROVAL_CALLER_BINDING);
    }

    // ---- Red-team regressions: transferFrom guards, mapping order, decrement timing ----

    #[test]
    fn transfer_from_swapped_allowance_owner_spender_order_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let revert_lbl = asm.fresh("revert");
            let swapped = [Key::Caller, Key::ArgAddr(4), Key::Arg(68)];
            emit_sload(asm, 1, &swapped, HashOrder::KeyThenSlot, false);
            store_mem(asm, 0x80);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_lt(asm);
            emit_jumpi(asm, &revert_lbl);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(asm, 1, &swapped, HashOrder::KeyThenSlot, false);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_receiver_keyed_operator_guard_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let revert_lbl = asm.fresh("revert");
            // Wrong key: isOperator[sender][receiver] instead of isOperator[sender][CALLER].
            emit_sload(
                asm,
                2,
                &[Key::ArgAddr(4), Key::ArgAddr(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_iszero(asm);
            emit_jumpi(asm, &revert_lbl);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_receiver_keyed_allowance_guard_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let revert_lbl = asm.fresh("revert");
            let wrong = [Key::ArgAddr(4), Key::ArgAddr(36), Key::Arg(68)];
            emit_sload(asm, 1, &wrong, HashOrder::KeyThenSlot, false);
            store_mem(asm, 0x80);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_lt(asm);
            emit_jumpi(asm, &revert_lbl);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(asm, 1, &wrong, HashOrder::KeyThenSlot, false);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_missing_allowance_id_key_with_amount_check_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let revert_lbl = asm.fresh("revert");
            // 2D slot [sender][CALLER] used with an amount comparison (missing token id).
            let missing_id = [Key::ArgAddr(4), Key::Caller];
            emit_sload(asm, 1, &missing_id, HashOrder::KeyThenSlot, false);
            store_mem(asm, 0x80);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_lt(asm);
            emit_jumpi(asm, &revert_lbl);
            emit_cd(asm, 100);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(asm, 1, &missing_id, HashOrder::KeyThenSlot, false);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_inverted_is_operator_polarity_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let revert_lbl = asm.fresh("revert");
            // Inverted: proceeds only when isOperator[sender][CALLER] == 0.
            emit_sload(
                asm,
                2,
                &[Key::ArgAddr(4), Key::Caller],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_jumpi(asm, &revert_lbl);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
            asm.label(&revert_lbl);
            emit_revert(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn transfer_from_inverted_caller_guard_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            let balances_lbl = asm.fresh("balances");
            // Proceeds only when CALLER != sender (true inverted polarity).
            emit_caller(asm);
            Key::ArgAddr(4).emit(asm, false);
            emit_eq(asm);
            emit_iszero(asm);
            emit_jumpi(asm, &balances_lbl);
            emit_revert(asm);
            asm.label(&balances_lbl);
            emit_sequential_balance_update(
                asm,
                Key::ArgAddr(4),
                Key::ArgAddr(36),
                68,
                100,
                0,
                false,
                HashOrder::KeyThenSlot,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    #[test]
    fn clean_allowance_decrement_after_balance_updates_no_fp() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_allowance_branch(
                asm,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
                &[Key::ArgAddr(4), Key::Caller, Key::Arg(68)],
                true,
            );
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn allowance_decrement_wrong_missing_id_slot_still_flags() {
        let code = build_single(SEL_TRANSFER_FROM, |asm| {
            emit_transfer_from_allowance_branch(
                asm,
                0,
                1,
                2,
                false,
                HashOrder::KeyThenSlot,
                &[Key::ArgAddr(4), Key::Caller],
                true,
            );
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER_FROM, DETECTOR_TRANSFER_FROM_GUARD);
    }

    // ---- Red-team regressions: mint/burn authority, constant PUSH15, role mappings ----

    #[test]
    fn mint_clean_leading_zero_push15_pool_manager_authority() {
        assert!(POOL_MANAGER_ADDR[..5].iter().all(|&b| b == 0));
        assert_ne!(POOL_MANAGER_ADDR[5], 0);
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::ConstantPoolManager,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn mint_inverted_constant_pool_manager_polarity_flags() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::ConstantPoolManagerInverted,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn mint_non_dominating_late_constant_guard_flags() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::ConstantPoolManagerNonDominatingAfter,
                0,
                3,
                4,
                false,
                HashOrder::KeyThenSlot,
            )
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    #[test]
    fn mint_role_mapping_ne_zero_vyper_hash_order_clean() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                true,
                MintBurnGuard::MinterMappingNeZero,
                0,
                3,
                4,
                true,
                HashOrder::SlotThenKey,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn burn_role_mapping_clean() {
        let burn_sel = sel_from_sig("burn(address,uint256,uint256)");
        let code = build_single(burn_sel, |asm| {
            emit_mint_or_burn_body(
                asm,
                false,
                MintBurnGuard::MinterMappingNeZero,
                0,
                3,
                4,
                true,
                HashOrder::SlotThenKey,
            )
        });
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn mint_minter_mapping_keyed_on_calldata_flags() {
        let mint_sel = sel_from_sig("mint(address,uint256,uint256)");
        let code = build_single(mint_sel, |asm| {
            let allowed_lbl = asm.fresh("allowed");
            // Wrong: minters[to] where `to` is attacker-controlled calldata.
            emit_sload(asm, 4, &[Key::ArgAddr(4)], HashOrder::KeyThenSlot, false);
            emit_jumpi(asm, &allowed_lbl);
            emit_revert(asm);
            asm.label(&allowed_lbl);
            emit_sload(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0x80);
            emit_cd(asm, 68);
            load_mem(asm, 0x80);
            emit_math_add(asm);
            emit_sstore(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, mint_sel, DETECTOR_UNPROTECTED_MINT_BURN);
    }

    // ---- Red-team regressions: self-transfer dominance, view functions, ERC-165/CBOR ----

    #[test]
    fn self_transfer_late_guard_after_writes_still_flags() {
        let code = build_single(SEL_TRANSFER, |asm| {
            emit_sload(
                asm,
                0,
                &[Key::Caller, Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0x80);
            emit_sload(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            store_mem(asm, 0xa0);
            emit_cd(asm, 68);
            load_mem(asm, 0x80);
            emit_math_sub(asm);
            emit_sstore(
                asm,
                0,
                &[Key::Caller, Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            emit_cd(asm, 68);
            load_mem(asm, 0xa0);
            emit_math_add(asm);
            emit_sstore(
                asm,
                0,
                &[Key::ArgAddr(4), Key::Arg(36)],
                HashOrder::KeyThenSlot,
                false,
            );
            // Non-dominating guard emitted only after the balance SSTOREs.
            let ok_lbl = asm.fresh("late_ok");
            emit_caller(asm);
            Key::ArgAddr(4).emit(asm, false);
            emit_eq(asm);
            emit_iszero(asm);
            emit_jumpi(asm, &ok_lbl);
            emit_revert(asm);
            asm.label(&ok_lbl);
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert_detector(&report, SEL_TRANSFER, DETECTOR_SELF_TRANSFER);
    }

    #[test]
    fn view_functions_with_unprotected_reads_have_no_findings() {
        let code = build_contract(vec![
            (
                SEL_BALANCE_OF,
                Box::new(|asm| {
                    emit_sload(
                        asm,
                        0,
                        &[Key::ArgAddr(4), Key::Arg(36)],
                        HashOrder::KeyThenSlot,
                        false,
                    );
                    store_mem(asm, 0);
                    asm.push_u64(0x20);
                    asm.push_u64(0);
                    asm.op(0xf3);
                    // Unreachable after RETURN must not become a finding.
                    emit_cd(asm, 68);
                    emit_sstore(
                        asm,
                        0,
                        &[Key::Caller, Key::Arg(36)],
                        HashOrder::KeyThenSlot,
                        false,
                    );
                }),
            ),
            (
                SEL_ALLOWANCE,
                Box::new(|asm| {
                    emit_sload(
                        asm,
                        1,
                        &[Key::ArgAddr(4), Key::ArgAddr(36), Key::Arg(68)],
                        HashOrder::SlotThenKey,
                        true,
                    );
                    store_mem(asm, 0);
                    asm.push_u64(0x20);
                    asm.push_u64(0);
                    asm.op(0xf3);
                }),
            ),
            (
                SEL_IS_OPERATOR,
                Box::new(|asm| {
                    emit_sload(
                        asm,
                        2,
                        &[Key::ArgAddr(4), Key::ArgAddr(36)],
                        HashOrder::KeyThenSlot,
                        false,
                    );
                    store_mem(asm, 0);
                    asm.push_u64(0x20);
                    asm.push_u64(0);
                    asm.op(0xf3);
                }),
            ),
        ]);
        let report = analyze_erc6909(&code);
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
        assert_eq!(report.functions_present.len(), 3);
    }

    #[test]
    fn erc165_wildcard_always_true_does_not_reject_invalid() {
        let code = build_single(SEL_SUPPORTS_INTERFACE, |asm| {
            emit_return_bool_true(asm);
        });
        let report = analyze_erc6909(&code);
        assert!(report.erc165.present);
        assert!(report.erc165.declares_erc6909);
        assert!(!report.erc165.rejects_invalid);
    }

    #[test]
    fn unreachable_dead_erc165_true_does_not_spoof_declaration() {
        let code = build_single(SEL_SUPPORTS_INTERFACE, |asm| {
            emit_return_bool_false(asm);
            let dead = asm.fresh("dead");
            let true_lbl = asm.fresh("dead_true");
            let false_lbl = asm.fresh("dead_false");
            asm.label(&dead);
            emit_cd(asm, 4);
            asm.push_u64(0xe0);
            asm.op(0x1c);
            asm.op(0x80);
            asm.push_selector(ERC6909_INTERFACE_ID);
            emit_eq(asm);
            emit_jumpi(asm, &true_lbl);
            emit_jump(asm, &false_lbl);
            asm.label(&true_lbl);
            emit_return_bool_true(asm);
            asm.label(&false_lbl);
            emit_return_bool_false(asm);
        });
        let report = analyze_erc6909(&code);
        assert!(report.erc165.present);
        assert!(!report.erc165.declares_erc6909);
        assert!(report.erc165.rejects_invalid);
    }

    #[test]
    fn cbor_metadata_fake_dispatcher_creates_no_functions_or_findings() {
        let mut code = vec![0x00]; // STOP-only contract
        let mut payload = vec![0u8; 32];
        payload[0..4].copy_from_slice(&SEL_TRANSFER_FROM);
        payload[4..12].copy_from_slice(&[0x33, 0x54, 0x15, 0x5b, 0x60, 0x01, 0x56, 0x00]);
        code.extend_from_slice(&[0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x20]);
        code.extend_from_slice(&payload);
        let cbor_len = (code.len() - 1) as u16;
        code.extend_from_slice(&cbor_len.to_be_bytes());
        let report = analyze_erc6909(&code);
        assert_eq!(report.exec_len, 1);
        assert!(report.functions_present.is_empty());
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }

    #[test]
    fn json_report_with_new_detectors_is_deterministic_and_clean() {
        let code = build_contract(vec![
            (
                SEL_APPROVE,
                Box::new(|asm| {
                    emit_cd(asm, 68);
                    emit_sstore(
                        asm,
                        1,
                        &[Key::ArgAddr(4), Key::ArgAddr(4), Key::Arg(36)],
                        HashOrder::KeyThenSlot,
                        false,
                    );
                    emit_return_bool_true(asm);
                }),
            ),
            (
                SEL_TRANSFER_FROM,
                Box::new(|asm| {
                    emit_transfer_from_full(
                        asm,
                        GuardMode::MissingGuard,
                        true,
                        ReturnMode::TrueWord,
                        0,
                        1,
                        2,
                        false,
                        HashOrder::KeyThenSlot,
                    )
                }),
            ),
        ]);
        let r1 = analyze_erc6909(&code);
        let r2 = analyze_erc6909(&code);
        let j1 = serde_json::to_string(&r1).unwrap();
        let j2 = serde_json::to_string(&r2).unwrap();
        assert_eq!(j1, j2);
        let decoded: Erc6909Report = serde_json::from_str(&j1).unwrap();
        assert_eq!(decoded, r1);
        assert!(r1.findings.len() >= 2);
        assert!(r1.findings.windows(2).all(|w| w[0] <= w[1]));
        for f in &r1.findings {
            assert!(!f.detail.contains('\n'));
            assert!(!f.detail.contains('\r'));
            assert!(!f.detail.contains('"'));
        }
    }

    #[test]
    fn malformed_and_truncated_bytecode_do_not_panic() {
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0x60],
            vec![0x7f, 0x01, 0x02, 0x03],
            vec![0x61, 0x01],
            (0u8..=255).collect(),
            vec![0xfe; 512],
        ];
        for code in inputs {
            let report = analyze_erc6909(&code);
            assert_eq!(report.raw_len, code.len());
        }
    }
}
