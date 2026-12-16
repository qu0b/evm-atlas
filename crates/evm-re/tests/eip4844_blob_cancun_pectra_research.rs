//! Stage-3 research prototype: Cancun/Pectra opcode security analyzer.
//!
//! Scope: standalone, bounded, reachable-only, polarity-aware static analysis for
//! EIP-4844 (`BLOBHASH`, `BLOBBASEFEE`, Point Evaluation precompile `0x0a`),
//! EIP-1153 (`TLOAD`/`TSTORE`) and EIP-5656 (`MCOPY`) hazards. This file is a
//! research prototype and intentionally does not touch the library crate.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// Cancun opcodes (verified against evm-re's opcode table).
const OP_BLOBHASH: u8 = 0x49;
const OP_BLOBBASEFEE: u8 = 0x4a;
const OP_TLOAD: u8 = 0x5c;
const OP_TSTORE: u8 = 0x5d;
const OP_MCOPY: u8 = 0x5e;
const OP_PUSH0: u8 = 0x5f;
const OP_DIV: u8 = 0x04;

/// EIP-4844 Point Evaluation precompile address.
const POINT_EVALUATION_PRECOMPILE: u64 = 0x0a;
/// `FIELD_ELEMENTS_PER_BLOB = 4096` (`0x1000`) as a 32-byte big-endian word.
const FIELD_ELEMENTS_PER_BLOB_WORD: [u8; 32] = {
    let mut w = [0u8; 32];
    w[31] = 0x00;
    w[30] = 0x10;
    w
};
/// BLS12-381 scalar field modulus as a 32-byte big-endian word.
const BLS_MODULUS_WORD: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];
/// Versioned hash version byte for KZG commitments (`SHR(248, hash) == 0x01`).
const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

const MAX_STEPS: usize = 120_000;
const MAX_STACK: usize = 128;
const MAX_MEM_WORDS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Detector {
    UncheckedBlobhashZero,
    IncompleteKzgPrecompileCheck,
    UncleanedTransientAuthOrCallbackSlot,
    UnboundedMcopyOrBlobFeeAssumptions,
}

impl Detector {
    fn id(self) -> &'static str {
        match self {
            Self::UncheckedBlobhashZero => "UncheckedBlobhashZero",
            Self::IncompleteKzgPrecompileCheck => "IncompleteKzgPrecompileCheck",
            Self::UncleanedTransientAuthOrCallbackSlot => "UncleanedTransientAuthOrCallbackSlot",
            Self::UnboundedMcopyOrBlobFeeAssumptions => "UnboundedMcopyOrBlobFeeAssumptions",
        }
    }

    fn severity(self) -> &'static str {
        match self {
            Self::UncheckedBlobhashZero => "High",
            Self::IncompleteKzgPrecompileCheck => "Critical",
            Self::UncleanedTransientAuthOrCallbackSlot => "High",
            Self::UnboundedMcopyOrBlobFeeAssumptions => "Medium",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    pub detector: String,
    pub severity: String,
    pub pc: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SecurityReport {
    pub codehash: String,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub findings: Vec<Finding>,
    pub counts_by_severity: BTreeMap<String, usize>,
}

impl SecurityReport {
    fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("security report is serializable")
    }

    fn has(&self, detector: Detector) -> bool {
        self.findings.iter().any(|f| f.detector == detector.id())
    }

    fn count(&self, detector: Detector) -> usize {
        self.findings
            .iter()
            .filter(|f| f.detector == detector.id())
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Slt,
    Sgt,
    Sle,
    Sge,
}

impl CmpOp {
    fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Ge => Self::Lt,
            Self::Gt => Self::Le,
            Self::Le => Self::Gt,
            Self::Slt => Self::Sge,
            Self::Sge => Self::Slt,
            Self::Sgt => Self::Sle,
            Self::Sle => Self::Sgt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Var {
    BlobHash(usize),
    BlobHashVersion(usize),
    CallStatus(usize),
    ReturnWord(usize, u8),
    BlobBaseFee,
    CalldataLoad(Option<u64>),
    CalldataSize,
    MemWord(u64),
    TLoad,
    Gas,
    Env(&'static str),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Val {
    Const([u8; 32]),
    Var(Var),
    Pred(CmpOp, Box<Val>, Box<Val>),
    Arith(ArithOp, Box<Val>, Box<Val>),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct KzgPending {
    ret_offset: Option<u64>,
    ret_size: Option<u64>,
    status_ok: bool,
    word0_ok: bool,
    word1_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
struct State {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    guarded_blobhashes: BTreeSet<usize>,
    unchecked_blobhashes: BTreeSet<usize>,
    bounded_vals: BTreeSet<Val>,
    proven_nonzero: BTreeSet<Val>,
    dirty_transient: BTreeMap<[u8; 32], usize>,
    pending_kzg: BTreeMap<usize, KzgPending>,
    last_call: Option<usize>,
}

type FindingKey = (Detector, usize);

struct Analyzer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    findings: BTreeMap<FindingKey, String>,
}

impl<'a> Analyzer<'a> {
    fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph) -> Self {
        Self {
            insns,
            cfg,
            findings: BTreeMap::new(),
        }
    }

    fn record(&mut self, detector: Detector, pc: usize, message: impl Into<String>) {
        let msg = message.into();
        self.findings
            .entry((detector, pc))
            .and_modify(|old| {
                if msg < *old {
                    *old = msg.clone();
                }
            })
            .or_insert(msg);
    }

    fn run(&mut self) {
        if !self.cfg.blocks.contains_key(&0) {
            return;
        }
        let mut work: Vec<(usize, State)> = vec![(0, State::default())];
        let mut visited: BTreeSet<(usize, State)> = BTreeSet::new();
        let mut steps = 0usize;

        while let Some((block_pc, mut state)) = work.pop() {
            if steps >= MAX_STEPS {
                break;
            }
            if !visited.insert((block_pc, state.clone())) {
                continue;
            }
            let Some(blk) = self.cfg.blocks.get(&block_pc) else {
                continue;
            };
            let mut terminated = false;
            for idx in blk.insn_start..blk.insn_end {
                steps += 1;
                if steps >= MAX_STEPS {
                    break;
                }
                let insn = &self.insns[idx];
                let b = insn.opcode.byte;
                match b {
                    0x56 => {
                        // JUMP
                        let _dest = pop_val(&mut state.stack);
                        for edge in &blk.edges {
                            if edge.kind == EdgeKind::Jump {
                                work.push((edge.target_pc, state.clone()));
                            }
                        }
                        terminated = true;
                        break;
                    }
                    0x57 => {
                        // JUMPI: top is destination, next is condition.
                        let _dest = pop_val(&mut state.stack);
                        let cond = pop_val(&mut state.stack);
                        let true_pc = blk
                            .edges
                            .iter()
                            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                            .map(|e| e.target_pc);
                        let false_pc = blk
                            .edges
                            .iter()
                            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                            .map(|e| e.target_pc);
                        let const_truth = match &cond {
                            Val::Const(w) => Some(!word_is_zero(w)),
                            _ => None,
                        };
                        if const_truth != Some(false)
                            && let Some(pc) = true_pc
                        {
                            let mut tstate = state.clone();
                            apply_condition_facts(&cond, true, &mut tstate);
                            work.push((pc, tstate));
                        }
                        if const_truth != Some(true)
                            && let Some(pc) = false_pc
                        {
                            let mut fstate = state.clone();
                            apply_condition_facts(&cond, false, &mut fstate);
                            work.push((pc, fstate));
                        }
                        terminated = true;
                        break;
                    }
                    0xfd | 0xfe => {
                        // REVERT / INVALID: transient and state changes roll back.
                        terminated = true;
                        break;
                    }
                    0x00 | 0xf3 | 0xff => {
                        // STOP / RETURN / SELFDESTRUCT are normal exits.
                        if b == 0xf3 {
                            let _off = pop_val(&mut state.stack);
                            let _size = pop_val(&mut state.stack);
                        }
                        self.finish_normal_exit(&state);
                        terminated = true;
                        break;
                    }
                    _ => self.exec_non_term(insn, &mut state),
                }
            }
            if !terminated {
                if blk.edges.is_empty() {
                    // Falling off the end of code is an implicit STOP.
                    self.finish_normal_exit(&state);
                } else {
                    for edge in &blk.edges {
                        work.push((edge.target_pc, state.clone()));
                    }
                }
            }
        }
    }

    fn exec_non_term(&mut self, insn: &Instruction, state: &mut State) {
        let pc = insn.pc;
        let b = insn.opcode.byte;
        match b {
            OP_PUSH0 => push_val(&mut state.stack, Val::Const([0u8; 32])),
            0x60..=0x7f => {
                let w = insn.imm_as_word32().unwrap_or([0u8; 32]);
                push_val(&mut state.stack, Val::Const(w));
            }
            0x80..=0x8f => {
                let depth = usize::from(b - 0x80);
                let v = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                push_val(&mut state.stack, v);
            }
            0x90..=0x9f => {
                let depth = usize::from(b - 0x90) + 1;
                let len = state.stack.len();
                if len > depth {
                    state.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut state.stack);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                // EVM binary ops pop `top` first, then `second`. For SUB/DIV/MOD
                // the result is `top op second`; for SHL/SHR the shift is `top`.
                let top = pop_val(&mut state.stack);
                let second = pop_val(&mut state.stack);
                // EIP-4844 versioned hash byte extraction via SHR(248, hash).
                if b == 0x1c
                    && const_u64(&top) == Some(248)
                    && let Some(hash_pc) = direct_blobhash_pc(&second)
                {
                    push_val(&mut state.stack, Val::Var(Var::BlobHashVersion(hash_pc)));
                    return;
                }
                let plumbing =
                    matches!(b, 0x03 | 0x18) && (val_is_zero(&top) || val_is_zero(&second));
                if plumbing {
                    self.note_hash_use_opt(&top, pc, state);
                    self.note_hash_use_opt(&second, pc, state);
                } else {
                    self.note_hash_use(&top, pc, state);
                    self.note_hash_use(&second, pc, state);
                }
                if b == OP_DIV && is_blobbasefee(&second) && !state.proven_nonzero.contains(&second)
                {
                    self.record(
                        Detector::UnboundedMcopyOrBlobFeeAssumptions,
                        pc,
                        "division by BLOBBASEFEE without a dominating non-zero/floor guard",
                    );
                }
                let folded = fold_arith(b, &top, &second);
                push_val(&mut state.stack, folded);
            }
            0x05 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0b => {
                let n = usize::from(insn.opcode.inputs);
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                    args.push(v);
                }
                push_val(&mut state.stack, Val::Unknown);
            }
            0x10..=0x13 => {
                let a = pop_val(&mut state.stack);
                let c = pop_val(&mut state.stack);
                self.note_hash_use(&a, pc, state);
                self.note_hash_use(&c, pc, state);
                let op = match b {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    0x12 => CmpOp::Slt,
                    0x13 => CmpOp::Sgt,
                    _ => CmpOp::Eq,
                };
                push_val(&mut state.stack, make_eq_like(op, a, c));
            }
            0x14 => {
                let a = pop_val(&mut state.stack);
                let c = pop_val(&mut state.stack);
                push_val(&mut state.stack, make_eq(a, c));
            }
            0x15 => {
                let a = pop_val(&mut state.stack);
                push_val(&mut state.stack, make_iszero(a));
            }
            0x1a => {
                // BYTE(index, word): index is on top.
                let index = pop_val(&mut state.stack);
                let word = pop_val(&mut state.stack);
                self.note_hash_use(&index, pc, state);
                if const_u64(&index) == Some(0)
                    && let Some(hash_pc) = direct_blobhash_pc(&word)
                {
                    // EIP-4844 versioned hash byte extraction via BYTE(0, hash).
                    push_val(&mut state.stack, Val::Var(Var::BlobHashVersion(hash_pc)));
                } else {
                    self.note_hash_use(&word, pc, state);
                    push_val(&mut state.stack, Val::Unknown);
                }
            }
            0x19 | 0x1d => {
                let n = usize::from(insn.opcode.inputs);
                for _ in 0..n {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
                push_val(&mut state.stack, Val::Unknown);
            }
            0x20 => {
                let off = pop_val(&mut state.stack);
                let size = pop_val(&mut state.stack);
                self.note_hash_use(&off, pc, state);
                self.note_hash_use(&size, pc, state);
                push_val(&mut state.stack, Val::Unknown);
            }
            0x30 => push_val(&mut state.stack, Val::Var(Var::Env("ADDRESS"))),
            0x31 => {
                let a = pop_val(&mut state.stack);
                self.note_hash_use(&a, pc, state);
                push_val(&mut state.stack, Val::Unknown);
            }
            0x32 => push_val(&mut state.stack, Val::Var(Var::Env("ORIGIN"))),
            0x33 => push_val(&mut state.stack, Val::Var(Var::Env("CALLER"))),
            0x34 => push_val(&mut state.stack, Val::Var(Var::Env("CALLVALUE"))),
            0x35 => {
                let off = pop_val(&mut state.stack);
                self.note_hash_use(&off, pc, state);
                let off_u64 = const_u64(&off);
                push_val(&mut state.stack, Val::Var(Var::CalldataLoad(off_u64)));
            }
            0x36 => push_val(&mut state.stack, Val::Var(Var::CalldataSize)),
            0x37 | 0x39 => {
                for _ in 0..3 {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
            }
            0x38 => push_val(&mut state.stack, Val::Var(Var::Env("CODESIZE"))),
            0x3a => push_val(&mut state.stack, Val::Var(Var::Env("GASPRICE"))),
            0x3b | 0x3f => {
                let a = pop_val(&mut state.stack);
                self.note_hash_use(&a, pc, state);
                push_val(&mut state.stack, Val::Unknown);
            }
            0x3c => {
                for _ in 0..4 {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
            }
            0x3d => push_val(&mut state.stack, Val::Var(Var::Other)),
            0x3e => {
                let dest = pop_val(&mut state.stack);
                let off = pop_val(&mut state.stack);
                let size = pop_val(&mut state.stack);
                self.note_hash_use(&dest, pc, state);
                self.note_hash_use(&off, pc, state);
                self.note_hash_use(&size, pc, state);
                if let Some(dest_u64) = const_u64(&dest) {
                    state.mem.insert(dest_u64, Val::Unknown);
                    state.mem.insert(dest_u64.saturating_add(32), Val::Unknown);
                    if let Some(call_pc) = state.last_call {
                        let off_zero = const_u64(&off) == Some(0);
                        let size_big = const_u64(&size).is_none_or(|s| s >= 64);
                        if off_zero && size_big {
                            state
                                .mem
                                .insert(dest_u64, Val::Var(Var::ReturnWord(call_pc, 0)));
                            state.mem.insert(
                                dest_u64.saturating_add(32),
                                Val::Var(Var::ReturnWord(call_pc, 1)),
                            );
                        }
                    }
                    trim_mem(&mut state.mem);
                }
            }
            0x40 => {
                let a = pop_val(&mut state.stack);
                self.note_hash_use(&a, pc, state);
                push_val(&mut state.stack, Val::Unknown);
            }
            0x41 => push_val(&mut state.stack, Val::Var(Var::Env("COINBASE"))),
            0x42 => push_val(&mut state.stack, Val::Var(Var::Env("TIMESTAMP"))),
            0x43 => push_val(&mut state.stack, Val::Var(Var::Env("NUMBER"))),
            0x44 => push_val(&mut state.stack, Val::Var(Var::Env("PREVRANDAO"))),
            0x45 => push_val(&mut state.stack, Val::Var(Var::Env("GASLIMIT"))),
            0x46 => push_val(&mut state.stack, Val::Var(Var::Env("CHAINID"))),
            0x47 => push_val(&mut state.stack, Val::Var(Var::Env("SELFBALANCE"))),
            0x48 => push_val(&mut state.stack, Val::Var(Var::Env("BASEFEE"))),
            OP_BLOBHASH => {
                let idx = pop_val(&mut state.stack);
                self.note_hash_use(&idx, pc, state);
                let id = pc;
                push_val(&mut state.stack, Val::Var(Var::BlobHash(id)));
                state.unchecked_blobhashes.insert(id);
            }
            OP_BLOBBASEFEE => {
                push_val(&mut state.stack, Val::Var(Var::BlobBaseFee));
            }
            0x51 => {
                let off = pop_val(&mut state.stack);
                self.note_hash_use(&off, pc, state);
                let v = const_u64(&off)
                    .and_then(|o| state.mem.get(&o).cloned())
                    .unwrap_or_else(|| match const_u64(&off) {
                        Some(o) => Val::Var(Var::MemWord(o)),
                        None => Val::Unknown,
                    });
                push_val(&mut state.stack, v);
            }
            0x52 => {
                let off = pop_val(&mut state.stack);
                let val = pop_val(&mut state.stack);
                self.note_hash_use(&off, pc, state);
                self.note_hash_use(&val, pc, state);
                if let Some(o) = const_u64(&off) {
                    state.mem.insert(o, val);
                    trim_mem(&mut state.mem);
                }
            }
            0x53 => {
                let off = pop_val(&mut state.stack);
                let val = pop_val(&mut state.stack);
                self.note_hash_use(&off, pc, state);
                self.note_hash_use(&val, pc, state);
            }
            0x54 => {
                let slot = pop_val(&mut state.stack);
                self.note_hash_use(&slot, pc, state);
                push_val(&mut state.stack, Val::Unknown);
            }
            0x55 => {
                let slot = pop_val(&mut state.stack);
                let val = pop_val(&mut state.stack);
                self.note_hash_use(&slot, pc, state);
                self.note_hash_use(&val, pc, state);
            }
            0x58 => push_val(&mut state.stack, Val::Const(u64_word(pc as u64))),
            0x59 => push_val(&mut state.stack, Val::Var(Var::Other)),
            0x5a => push_val(&mut state.stack, Val::Var(Var::Gas)),
            0x5b => {}
            OP_TLOAD => {
                let slot = pop_val(&mut state.stack);
                self.note_hash_use(&slot, pc, state);
                push_val(&mut state.stack, Val::Var(Var::TLoad));
            }
            OP_TSTORE => {
                let slot = pop_val(&mut state.stack);
                let val = pop_val(&mut state.stack);
                self.note_hash_use(&slot, pc, state);
                self.note_hash_use(&val, pc, state);
                if let Val::Const(slot_word) = slot {
                    if val_is_zero(&val) {
                        state.dirty_transient.remove(&slot_word);
                    } else {
                        state.dirty_transient.entry(slot_word).or_insert(pc);
                    }
                }
            }
            OP_MCOPY => {
                // EIP-5656 stack order (top first): destOffset, offset, size.
                let dest = pop_val(&mut state.stack);
                let off = pop_val(&mut state.stack);
                let size = pop_val(&mut state.stack);
                self.note_hash_use(&dest, pc, state);
                self.note_hash_use(&off, pc, state);
                self.note_hash_use(&size, pc, state);
                if is_calldata_tainted(&size)
                    && !state.bounded_vals.contains(&size)
                    && const_mask_upper_bound(&size).is_none()
                {
                    self.record(
                        Detector::UnboundedMcopyOrBlobFeeAssumptions,
                        pc,
                        "MCOPY size is calldata-tainted without a dominating upper-bound/CALLDATASIZE cap",
                    );
                }
            }
            0xa0..=0xa4 => {
                let n = usize::from(insn.opcode.inputs);
                for _ in 0..n {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
            }
            0xf1 => self.handle_call(insn, state, CallKind::Call),
            0xfa => self.handle_call(insn, state, CallKind::StaticCall),
            0xf0 | 0xf2 | 0xf4 | 0xf5 => {
                let n = usize::from(insn.opcode.inputs);
                for _ in 0..n {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
                if matches!(b, 0xf0 | 0xf5) {
                    push_val(&mut state.stack, Val::Unknown);
                } else {
                    state.last_call = Some(pc);
                    push_val(&mut state.stack, Val::Var(Var::CallStatus(pc)));
                }
            }
            _ => {
                let n = usize::from(insn.opcode.inputs);
                for _ in 0..n {
                    let v = pop_val(&mut state.stack);
                    self.note_hash_use(&v, pc, state);
                }
                let out = usize::from(insn.opcode.outputs);
                for _ in 0..out {
                    push_val(&mut state.stack, Val::Unknown);
                }
            }
        }
    }

    fn handle_call(&mut self, insn: &Instruction, state: &mut State, kind: CallKind) {
        let pc = insn.pc;
        // Call arguments, top of stack first: gas, address, [value], argsOffset,
        // argsSize, retOffset, retSize.
        let gas = pop_val(&mut state.stack);
        let addr = pop_val(&mut state.stack);
        let value = if kind == CallKind::Call {
            Some(pop_val(&mut state.stack))
        } else {
            None
        };
        let args_off = pop_val(&mut state.stack);
        let args_size = pop_val(&mut state.stack);
        let ret_off = pop_val(&mut state.stack);
        let ret_size = pop_val(&mut state.stack);

        for v in [
            Some(&gas),
            Some(&addr),
            value.as_ref(),
            Some(&args_off),
            Some(&args_size),
            Some(&ret_off),
            Some(&ret_size),
        ]
        .into_iter()
        .flatten()
        {
            self.note_hash_use(v, pc, state);
        }

        let addr_u64 = const_u64(&addr);
        let is_point_eval = addr_u64 == Some(POINT_EVALUATION_PRECOMPILE);
        let ret_off_u64 = const_u64(&ret_off);
        let ret_size_u64 = const_u64(&ret_size);
        state.last_call = Some(pc);

        if is_point_eval {
            let ret_size_ok = ret_size_u64.is_some_and(|rs| rs >= 64);
            if ret_size_u64.is_some_and(|rs| rs < 64) {
                self.record(
                    Detector::IncompleteKzgPrecompileCheck,
                    pc,
                    "Point Evaluation precompile call passes retSize < 64",
                );
            } else if ret_size_u64.is_none() {
                self.record(
                    Detector::IncompleteKzgPrecompileCheck,
                    pc,
                    "Point Evaluation precompile call passes retSize not proven >= 64",
                );
            }
            if ret_size_ok {
                state.pending_kzg.insert(
                    pc,
                    KzgPending {
                        ret_offset: ret_off_u64,
                        ret_size: ret_size_u64,
                        status_ok: false,
                        word0_ok: false,
                        word1_ok: false,
                    },
                );
            }
            if let Some(off) = ret_off_u64 {
                state.mem.insert(off, Val::Unknown);
                state.mem.insert(off.saturating_add(32), Val::Unknown);
                if ret_size_ok {
                    state.mem.insert(off, Val::Var(Var::ReturnWord(pc, 0)));
                    state
                        .mem
                        .insert(off.saturating_add(32), Val::Var(Var::ReturnWord(pc, 1)));
                }
                trim_mem(&mut state.mem);
            }
        } else if let Some(off) = ret_off_u64 {
            // A non-precompile call overwrites the destination words.
            state.mem.insert(off, Val::Unknown);
            state.mem.insert(off.saturating_add(32), Val::Unknown);
            trim_mem(&mut state.mem);
        }
        push_val(&mut state.stack, Val::Var(Var::CallStatus(pc)));
    }

    fn note_hash_use(&mut self, val: &Val, use_pc: usize, state: &mut State) {
        if let Some(hash_pc) = find_unchecked_blobhash(val, &state.guarded_blobhashes) {
            self.record(
                Detector::UncheckedBlobhashZero,
                hash_pc,
                format!("BLOBHASH result consumed at pc {use_pc} without a dominating zero check"),
            );
            state.unchecked_blobhashes.remove(&hash_pc);
        }
    }

    fn note_hash_use_opt(&mut self, val: &Val, use_pc: usize, state: &mut State) {
        // Comparison/bitwise plumbing may still be part of a zero check; the
        // resulting predicate is checked when it is consumed or branched on.
        let _ = (val, use_pc, state);
    }

    fn finish_normal_exit(&mut self, state: &State) {
        for &hash_pc in &state.unchecked_blobhashes {
            self.record(
                Detector::UncheckedBlobhashZero,
                hash_pc,
                "BLOBHASH result reaches a normal exit without a zero check",
            );
        }
        for (&call_pc, pending) in &state.pending_kzg {
            let mut missing = Vec::new();
            if !pending.status_ok {
                missing.push("call success status");
            }
            if !pending.word0_ok {
                missing.push("word0 == FIELD_ELEMENTS_PER_BLOB (4096)");
            }
            if !pending.word1_ok {
                missing.push("word1 == BLS_MODULUS");
            }
            if !missing.is_empty() {
                self.record(
                    Detector::IncompleteKzgPrecompileCheck,
                    call_pc,
                    format!(
                        "Point Evaluation precompile call missing checks: {}",
                        missing.join(", ")
                    ),
                );
            }
        }
        for (slot, origin_pc) in &state.dirty_transient {
            self.record(
                Detector::UncleanedTransientAuthOrCallbackSlot,
                *origin_pc,
                format!(
                    "transient slot 0x{} written non-zero and not cleared before normal exit",
                    hex::encode(slot)
                ),
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Call,
    StaticCall,
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn push_val(stack: &mut Vec<Val>, v: Val) {
    if stack.len() >= MAX_STACK {
        stack.remove(0);
    }
    stack.push(v);
}

fn trim_mem(mem: &mut BTreeMap<u64, Val>) {
    while mem.len() > MAX_MEM_WORDS {
        if let Some(k) = mem.keys().next().copied() {
            mem.remove(&k);
        } else {
            break;
        }
    }
}

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn const_u64(v: &Val) -> Option<u64> {
    match v {
        Val::Const(w) if w[..24].iter().all(|&b| b == 0) => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&w[24..]);
            Some(u64::from_be_bytes(buf))
        }
        _ => None,
    }
}

fn val_is_zero(v: &Val) -> bool {
    matches!(v, Val::Const(w) if word_is_zero(w))
}

fn is_positive_const(v: &Val) -> bool {
    matches!(v, Val::Const(w) if !word_is_zero(w))
}

fn make_iszero(v: Val) -> Val {
    match v {
        Val::Const(ref w) => {
            if word_is_zero(w) {
                Val::Const(u64_word(1))
            } else {
                Val::Const(u64_word(0))
            }
        }
        Val::Pred(op, a, b) => Val::Pred(op.negate(), a, b),
        Val::Arith(ArithOp::Sub, a, b) | Val::Arith(ArithOp::Xor, a, b) => make_eq(*a, *b),
        other => Val::Pred(CmpOp::Eq, Box::new(other), Box::new(Val::Const([0u8; 32]))),
    }
}

fn make_eq(a: Val, b: Val) -> Val {
    if let (Val::Const(wa), Val::Const(wb)) = (&a, &b) {
        let eq = wa == wb;
        return Val::Const(u64_word(u64::from(eq)));
    }
    if val_is_zero(&a) && matches!(b, Val::Pred(..)) {
        return make_iszero(b);
    }
    if val_is_zero(&b) && matches!(a, Val::Pred(..)) {
        return make_iszero(a);
    }
    // Canonicalize constant to the right-hand side for stable state ordering.
    let (a, b) = if matches!(a, Val::Const(_)) && !matches!(b, Val::Const(_)) {
        (b, a)
    } else {
        (a, b)
    };
    Val::Pred(CmpOp::Eq, Box::new(a), Box::new(b))
}

fn make_eq_like(op: CmpOp, a: Val, b: Val) -> Val {
    if let (Val::Const(wa), Val::Const(wb)) = (&a, &b) {
        let ord = match op {
            CmpOp::Slt | CmpOp::Sgt | CmpOp::Sle | CmpOp::Sge => compare_words_signed(wa, wb),
            _ => wa.cmp(wb),
        };
        let res = match op {
            CmpOp::Lt | CmpOp::Slt => ord.is_lt(),
            CmpOp::Gt | CmpOp::Sgt => ord.is_gt(),
            CmpOp::Le | CmpOp::Sle => ord.is_le(),
            CmpOp::Ge | CmpOp::Sge => ord.is_ge(),
            CmpOp::Eq => ord.is_eq(),
            CmpOp::Ne => ord.is_ne(),
        };
        return Val::Const(u64_word(u64::from(res)));
    }
    // Keep operand order for ordered comparisons (LT/GT/LE/GE/SLT/SGT).
    Val::Pred(op, Box::new(a), Box::new(b))
}

fn compare_words_signed(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    let neg_a = a[0] & 0x80 != 0;
    let neg_b = b[0] & 0x80 != 0;
    match (neg_a, neg_b) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.cmp(b),
    }
}

/// `top` is the first popped operand, `second` the second popped operand.
fn fold_arith(op_byte: u8, top: &Val, second: &Val) -> Val {
    if let (Some(x), Some(y)) = (const_u64(top), const_u64(second)) {
        let value = match op_byte {
            0x01 => Some(x.wrapping_add(y)),
            0x02 => Some(x.wrapping_mul(y)),
            0x03 => Some(x.wrapping_sub(y)),
            0x04 => Some(x.checked_div(y).unwrap_or(0)),
            0x06 => Some(x.checked_rem(y).unwrap_or(0)),
            0x16 => Some(x & y),
            0x17 => Some(x | y),
            0x18 => Some(x ^ y),
            // SHL/SHR: top is shift, second is value (result = second << top).
            0x1b => Some(if x >= 64 { 0 } else { y << x }),
            0x1c => Some(if x >= 64 { 0 } else { y >> x }),
            _ => None,
        };
        if let Some(v) = value {
            return Val::Const(u64_word(v));
        }
    }
    let op = match op_byte {
        0x01 => ArithOp::Add,
        0x02 => ArithOp::Mul,
        0x03 => ArithOp::Sub,
        0x04 => ArithOp::Div,
        0x06 => ArithOp::Mod,
        0x16 => ArithOp::And,
        0x17 => ArithOp::Or,
        0x18 => ArithOp::Xor,
        0x1b => ArithOp::Shl,
        0x1c => ArithOp::Shr,
        _ => return Val::Unknown,
    };
    if matches!(op, ArithOp::Shl | ArithOp::Shr) {
        Val::Arith(op, Box::new(second.clone()), Box::new(top.clone()))
    } else {
        Val::Arith(op, Box::new(top.clone()), Box::new(second.clone()))
    }
}

fn direct_blobhash_pc(v: &Val) -> Option<usize> {
    match v {
        Val::Var(Var::BlobHash(pc)) => Some(*pc),
        _ => None,
    }
}

fn is_blobbasefee(v: &Val) -> bool {
    matches!(v, Val::Var(Var::BlobBaseFee))
}

fn find_unchecked_blobhash(v: &Val, guarded: &BTreeSet<usize>) -> Option<usize> {
    match v {
        Val::Var(Var::BlobHash(pc)) | Val::Var(Var::BlobHashVersion(pc)) => {
            if guarded.contains(pc) {
                None
            } else {
                Some(*pc)
            }
        }
        Val::Pred(_, a, b) | Val::Arith(_, a, b) => {
            find_unchecked_blobhash(a, guarded).or_else(|| find_unchecked_blobhash(b, guarded))
        }
        _ => None,
    }
}

fn contains_calldataload(v: &Val) -> bool {
    match v {
        Val::Var(Var::CalldataLoad(_)) => true,
        Val::Pred(_, a, b) | Val::Arith(_, a, b) => {
            contains_calldataload(a) || contains_calldataload(b)
        }
        _ => false,
    }
}

fn is_calldata_tainted(v: &Val) -> bool {
    contains_calldataload(v)
}

fn const_mask_upper_bound(v: &Val) -> Option<[u8; 32]> {
    match v {
        Val::Arith(ArithOp::And, a, b) => match (a.as_ref(), b.as_ref()) {
            (tainted, Val::Const(mask)) if is_calldata_tainted(tainted) && *mask != [0xff; 32] => {
                Some(*mask)
            }
            (Val::Const(mask), tainted) if is_calldata_tainted(tainted) && *mask != [0xff; 32] => {
                Some(*mask)
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_bound_operand(v: &Val) -> bool {
    matches!(v, Val::Const(_) | Val::Var(Var::CalldataSize)) || const_mask_upper_bound(v).is_some()
}

fn apply_condition_facts(cond: &Val, truth: bool, state: &mut State) {
    match cond {
        Val::Pred(op, a, b) => {
            let effective = if truth { *op } else { op.negate() };
            apply_positive_relation(effective, a, b, state);
        }
        Val::Const(w) => {
            let actual = !word_is_zero(w);
            let _ = (actual, truth);
        }
        raw => {
            if truth {
                fact_nonzero(raw, state);
            } else if let Val::Arith(ArithOp::Sub | ArithOp::Xor, a, b) = raw {
                // A zero Sub/Xor result means the two operands are equal.
                apply_positive_relation(CmpOp::Eq, a, b, state);
            }
        }
    }
}

fn apply_positive_relation(op: CmpOp, a: &Val, b: &Val, state: &mut State) {
    // Facts proving a value is non-zero (hash/status/floor guards).
    match op {
        CmpOp::Ne => {
            if val_is_zero(a) {
                fact_nonzero(b, state);
            } else if val_is_zero(b) {
                fact_nonzero(a, state);
            }
        }
        CmpOp::Eq => {
            if is_positive_const(a) {
                fact_nonzero(b, state);
            }
            if is_positive_const(b) {
                fact_nonzero(a, state);
            }
            apply_eq_relation(a, b, state);
        }
        CmpOp::Gt => {
            if matches!(a, Val::Var(_)) && (is_positive_const(b) || val_is_zero(b)) {
                fact_nonzero(a, state);
            }
        }
        CmpOp::Ge => {
            if matches!(a, Val::Var(_)) && is_positive_const(b) {
                fact_nonzero(a, state);
            }
        }
        CmpOp::Lt => {
            if matches!(b, Val::Var(_)) && (is_positive_const(a) || val_is_zero(a)) {
                fact_nonzero(b, state);
            }
        }
        CmpOp::Le => {
            if matches!(b, Val::Var(_)) && is_positive_const(a) {
                fact_nonzero(b, state);
            }
        }
        CmpOp::Slt | CmpOp::Sgt | CmpOp::Sle | CmpOp::Sge => {}
    }

    // Upper-bound facts for MCOPY sizes. Signed comparisons never establish
    // unsigned upper bounds.
    let tainted_a = is_calldata_tainted(a);
    let tainted_b = is_calldata_tainted(b);
    if tainted_a && is_bound_operand(b) {
        let bounded = matches!(op, CmpOp::Lt | CmpOp::Le | CmpOp::Eq);
        if bounded {
            state.bounded_vals.insert(a.clone());
        }
    }
    if tainted_b && is_bound_operand(a) {
        let bounded = matches!(op, CmpOp::Gt | CmpOp::Ge | CmpOp::Eq);
        if bounded {
            state.bounded_vals.insert(b.clone());
        }
    }
}

fn apply_eq_relation(a: &Val, b: &Val, state: &mut State) {
    let Some((var, expected)) = const_comparison(a, b) else {
        return;
    };
    match var {
        // Equality checks against the EIP-4844 Point Evaluation return constants.
        Val::Var(Var::ReturnWord(call_pc, idx)) => {
            if let Some(pending) = state.pending_kzg.get_mut(call_pc) {
                if *idx == 0 && expected == FIELD_ELEMENTS_PER_BLOB_WORD {
                    pending.word0_ok = true;
                } else if *idx == 1 && expected == BLS_MODULUS_WORD {
                    pending.word1_ok = true;
                }
            }
        }
        // EIP-4844 version byte == 0x01 strictly rejects the all-zero hash as well.
        Val::Var(Var::BlobHashVersion(hash_pc))
            if expected == u64_word(u64::from(VERSIONED_HASH_VERSION_KZG)) =>
        {
            guard_blobhash(*hash_pc, state);
        }
        _ => {}
    }
}

fn const_comparison<'a>(a: &'a Val, b: &'a Val) -> Option<(&'a Val, [u8; 32])> {
    match (a, b) {
        (v, Val::Const(w)) => Some((v, *w)),
        (Val::Const(w), v) => Some((v, *w)),
        _ => None,
    }
}

fn guard_blobhash(pc: usize, state: &mut State) {
    state.guarded_blobhashes.insert(pc);
    state.unchecked_blobhashes.remove(&pc);
    state.proven_nonzero.insert(Val::Var(Var::BlobHash(pc)));
}

fn fact_nonzero(v: &Val, state: &mut State) {
    state.proven_nonzero.insert(v.clone());
    match v {
        Val::Var(Var::BlobHash(pc)) => guard_blobhash(*pc, state),
        Val::Var(Var::CallStatus(call_pc)) => {
            if let Some(pending) = state.pending_kzg.get_mut(call_pc) {
                pending.status_ok = true;
            }
        }
        _ => {}
    }
}

/// Analyze runtime bytecode for Cancun/Pectra hazards.
fn analyze_cancun_pectra(raw_bytecode: &[u8]) -> SecurityReport {
    let codehash = evm_re::keccak256_hex(raw_bytecode);
    let (exec, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let mut analyzer = Analyzer::new(&insns, &cfg);
    analyzer.run();

    let mut findings: Vec<Finding> = analyzer
        .findings
        .into_iter()
        .map(|((detector, pc), message)| Finding {
            detector: detector.id().to_string(),
            severity: detector.severity().to_string(),
            pc,
            message,
        })
        .collect();
    findings.sort_by(|a, b| (a.pc, &a.detector, &a.message).cmp(&(b.pc, &b.detector, &b.message)));

    let mut counts_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        *counts_by_severity.entry(f.severity.clone()).or_insert(0) += 1;
    }

    SecurityReport {
        codehash,
        exec_len: exec.len(),
        instruction_count: insns.len(),
        findings,
        counts_by_severity,
    }
}

// ---------------------------------------------------------------------------
// Bytecode builder helpers for tests
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, b: u8) -> &mut Self {
        self.bytes.push(b);
        self
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    fn push_u64(&mut self, v: u64) -> &mut Self {
        if v == 0 {
            return self.op(OP_PUSH0);
        }
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - first;
        self.op(0x5f + len as u8);
        self.bytes.extend_from_slice(&be[first..]);
        self
    }

    fn push_word(&mut self, w: [u8; 32]) -> &mut Self {
        let first = w.iter().position(|&b| b != 0).unwrap_or(31);
        let len = 32 - first;
        if len == 1 && w[31] == 0 {
            return self.op(OP_PUSH0);
        }
        self.op(0x5f + len as u8);
        self.bytes.extend_from_slice(&w[first..]);
        self
    }

    fn push_label(&mut self, label: &str) -> &mut Self {
        self.op(0x61); // PUSH2 placeholder
        let pos = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.bytes.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b) // JUMPDEST
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let be = (target as u16).to_be_bytes();
            self.bytes[*pos] = be[0];
            self.bytes[*pos + 1] = be[1];
        }
        self.bytes
    }
}

/// Emit `TSTORE(slot, value)` given the EVM stack order (slot on top).
fn emit_tstore(a: &mut Asm, slot: u64, value: u64) {
    a.push_u64(value).push_u64(slot).op(OP_TSTORE);
}

/// Emit `TLOAD(slot)`.
fn emit_tload(a: &mut Asm, slot: u64) {
    a.push_u64(slot).op(OP_TLOAD);
}

/// Emit `CALL`/`STATICCALL` to a target address with the given retOffset/retSize.
fn emit_call(
    a: &mut Asm,
    is_static: bool,
    target: u64,
    args_offset: u64,
    args_size: u64,
    ret_offset: u64,
    ret_size: u64,
) {
    a.push_u64(ret_size)
        .push_u64(ret_offset)
        .push_u64(args_size)
        .push_u64(args_offset);
    if !is_static {
        a.push_u64(0); // value
    }
    a.push_u64(target)
        .op(0x5a)
        .op(if is_static { 0xfa } else { 0xf1 });
}

/// Emit `MCOPY(destOffset, offset, size)` with top-first stack order.
fn emit_mcopy(a: &mut Asm, dest: u64, offset: u64, size: u64) {
    a.push_u64(size)
        .push_u64(offset)
        .push_u64(dest)
        .op(OP_MCOPY);
}

/// Emit a revert sink block named `revert` if requested by caller.
fn emit_revert(a: &mut Asm) {
    a.push_u64(0).push_u64(0).op(0xfd);
}

/// Build a full EIP-4844 KZG verifier control program:
/// BLOBHASH zero check + Point Evaluation 0x0a status + 4096 + BLS_MODULUS checks.
fn build_clean_kzg_verifier(ret_size: u64) -> Vec<u8> {
    let mut a = Asm::new();
    // blob index from calldata[0]
    a.push_u64(0).op(0x35).op(OP_BLOBHASH);
    a.op(0x80); // DUP1
    a.op(0x15); // ISZERO -> true if hash == 0
    a.push_label("revert");
    a.op(0x57);
    // Keep/compute on the non-zero hash path (drop the original hash copy).
    a.op(0x50);
    emit_call(
        &mut a,
        true,
        POINT_EVALUATION_PRECOMPILE,
        0,
        192,
        0,
        ret_size,
    );
    a.op(0x15); // ISZERO(status) -> true if failure
    a.push_label("revert");
    a.op(0x57);
    // word0 == FIELD_ELEMENTS_PER_BLOB
    a.push_u64(0).op(0x51); // MLOAD(0)
    a.push_word(FIELD_ELEMENTS_PER_BLOB_WORD);
    a.op(0x14).op(0x15); // EQ; ISZERO
    a.push_label("revert");
    a.op(0x57);
    // word1 == BLS_MODULUS
    a.push_u64(0x20).op(0x51);
    a.push_word(BLS_MODULUS_WORD);
    a.op(0x14).op(0x15);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x00); // STOP
    a.label("revert");
    emit_revert(&mut a);
    a.finish()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn analyze(code: &[u8]) -> SecurityReport {
    analyze_cancun_pectra(code)
}

fn assert_clean(code: &[u8]) {
    let report = analyze(code);
    assert!(
        report.findings.is_empty(),
        "expected no findings, got: {:#?}",
        report.findings
    );
}

fn assert_finding(code: &[u8], detector: Detector) -> SecurityReport {
    let report = analyze(code);
    assert!(
        report.has(detector),
        "expected {}, got: {:#?}",
        detector.id(),
        report.findings
    );
    report
}

fn append_solc_metadata(mut code: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 34);
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 34]);
    let mut ipfs = vec![0u8; 34];
    ipfs[..payload.len()].copy_from_slice(payload);
    cbor.extend_from_slice(&ipfs);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]); // solc 0.8.26
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

#[test]
fn cancun_opcode_constants_match_disassembler() {
    let bytes = [
        OP_BLOBHASH,
        OP_BLOBBASEFEE,
        OP_TLOAD,
        OP_TSTORE,
        OP_MCOPY,
        OP_PUSH0,
    ];
    let insns = disassemble(&bytes);
    let names: Vec<&str> = insns.iter().map(|i| i.opcode.name).collect();
    assert_eq!(
        names,
        vec![
            "BLOBHASH",
            "BLOBBASEFEE",
            "TLOAD",
            "TSTORE",
            "MCOPY",
            "PUSH0"
        ]
    );
    assert_eq!(OP_BLOBHASH, 0x49);
    assert_eq!(OP_BLOBBASEFEE, 0x4a);
    assert_eq!(OP_TLOAD, 0x5c);
    assert_eq!(OP_TSTORE, 0x5d);
    assert_eq!(OP_MCOPY, 0x5e);
    assert_eq!(OP_PUSH0, 0x5f);
    assert_eq!(
        hex::encode(FIELD_ELEMENTS_PER_BLOB_WORD),
        format!("{:064x}", 4096)
    );
    assert_eq!(
        hex::encode(BLS_MODULUS_WORD),
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
    );
    assert_eq!(VERSIONED_HASH_VERSION_KZG, 0x01);
}

#[test]
fn clean_kzg_verifier_is_clean() {
    assert_clean(&build_clean_kzg_verifier(64));
    assert_clean(&build_clean_kzg_verifier(128));
}

#[test]
fn unchecked_blobhash_is_high() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH).op(0x50).op(0x00);
    let report = assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
    assert_eq!(report.findings[0].severity, "High");
}

#[test]
fn blobhash_zero_check_with_iszero_and_revert_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x80)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x50)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_inverted_polarity_is_flagged() {
    let mut a = Asm::new();
    // ISZERO(hash) true (hash == 0) jumps to the success body; non-zero reverts.
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x80)
        .op(0x15)
        .push_label("body")
        .op(0x57);
    emit_revert(&mut a);
    a.label("body").op(0x50).op(0x00);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn blobhash_eq_zero_check_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x80)
        .push_u64(0)
        .op(0x14)
        .push_label("revert")
        .op(0x57)
        .op(0x50)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_jumpi_ok_then_revert_is_clean() {
    let mut a = Asm::new();
    // Raw non-zero jump to ok; fallthrough reverts: JUMPI(ok); REVERT.
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x80)
        .push_label("ok")
        .op(0x57);
    emit_revert(&mut a);
    a.label("ok").op(0x50).op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_non_dominating_check_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .push_u64(0)
        .op(0x35) // calldata condition
        .push_label("checked")
        .op(0x57)
        // unchecked fallthrough path
        .op(0x50)
        .op(0x00)
        .label("checked")
        .op(0x80)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x50)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn blobhash_check_after_use_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x80)
        .push_u64(0)
        .op(0x52) // MSTORE(0, hash): use before check
        .op(0x80)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x50)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn kzg_missing_status_check_is_critical() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x50); // discard status
    // word0 check
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    // word1 check
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert_eq!(report.findings[0].severity, "Critical");
    assert!(report.findings[0].message.contains("call success status"));
}

#[test]
fn kzg_missing_word0_check_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57);
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word0"));
}

#[test]
fn kzg_missing_word1_check_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57);
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word1"));
}

#[test]
fn kzg_ret_size_below_64_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 32);
    a.op(0x15).push_label("revert").op(0x57);
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("retSize < 64"));
}

#[test]
fn kzg_call_opcode_variant_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, false, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x50).op(0x00);
    assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
}

#[test]
fn kzg_wrong_magic_constant_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57);
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    // Wrong modulus constant (1 instead of BLS_MODULUS).
    a.push_u64(0x20)
        .op(0x51)
        .push_u64(1)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word1"));
}

#[test]
fn kzg_checks_only_on_one_branch_are_not_dominating() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.push_u64(0)
        .op(0x35)
        .push_label("checked")
        .op(0x57)
        // unchecked exit branch
        .op(0x50)
        .op(0x00)
        .label("checked");
    a.op(0x15).push_label("revert").op(0x57);
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00)
        .label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
}

#[test]
fn transient_uncleaned_slot_is_high() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 7, 1);
    a.op(0x00);
    let report = assert_finding(&a.finish(), Detector::UncleanedTransientAuthOrCallbackSlot);
    assert_eq!(report.findings[0].severity, "High");
}

#[test]
fn transient_balanced_reentrancy_lock_is_clean() {
    let mut a = Asm::new();
    // if TLOAD(lock) != 0 -> revert
    emit_tload(&mut a, 9);
    a.op(0x15) // ISZERO: 1 if unlocked
        .push_label("enter")
        .op(0x57);
    emit_revert(&mut a);
    a.label("enter");
    emit_tstore(&mut a, 9, 1);
    // body (external call-shaped operations / arithmetic)
    a.push_u64(1).push_u64(2).op(0x01).op(0x50);
    emit_tstore(&mut a, 9, 0);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn transient_partial_clear_is_flagged() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 5, 1);
    a.push_u64(0)
        .op(0x35) // calldata condition
        .push_label("cleared")
        .op(0x57);
    // branch B: forgot to clear
    a.op(0x00);
    a.label("cleared");
    emit_tstore(&mut a, 5, 0);
    a.op(0x00);
    assert_finding(&a.finish(), Detector::UncleanedTransientAuthOrCallbackSlot);
}

#[test]
fn transient_all_branches_clear_is_clean() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 5, 1);
    a.push_u64(0).op(0x35).push_label("cleared").op(0x57);
    emit_tstore(&mut a, 5, 0);
    a.op(0x00);
    a.label("cleared");
    emit_tstore(&mut a, 5, 0);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn transient_revert_path_rolls_back_without_clearing() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 5, 1);
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn transient_overwrite_then_clear_is_clean() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 5, 1);
    emit_tstore(&mut a, 5, 2);
    emit_tstore(&mut a, 5, 0);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn transient_callback_auth_slot_cleared_is_clean() {
    let mut a = Asm::new();
    // TSTORE(0xaa, CALLER) then clear before return.
    a.op(0x33).push_u64(0xaa).op(OP_TSTORE);
    emit_tstore(&mut a, 0xaa, 0);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn transient_uncleaned_callback_auth_slot_is_flagged() {
    let mut a = Asm::new();
    a.op(0x33).push_u64(0xaa).op(OP_TSTORE);
    a.op(0x00);
    assert_finding(&a.finish(), Detector::UncleanedTransientAuthOrCallbackSlot);
}

#[test]
fn mcopy_calldata_tainted_size_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // size from calldata
    a.push_u64(0) // memory offset
        .push_u64(0) // dest offset
        .op(OP_MCOPY);
    a.op(0x00);
    let report = assert_finding(&a.finish(), Detector::UnboundedMcopyOrBlobFeeAssumptions);
    assert_eq!(report.findings[0].severity, "Medium");
}

#[test]
fn mcopy_constant_size_is_clean() {
    let mut a = Asm::new();
    emit_mcopy(&mut a, 0, 0, 64);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn mcopy_calldatasize_size_is_clean() {
    let mut a = Asm::new();
    a.op(0x36) // CALLDATASIZE
        .push_u64(0)
        .push_u64(0)
        .op(OP_MCOPY)
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn mcopy_bounded_by_constant_cap_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // [size]
    a.push_u64(0x1000); // [size, max]
    a.op(0x81); // DUP2 -> [size, max, size]
    a.op(0x11); // GT -> size > max
    a.push_label("revert").op(0x57);
    a.push_u64(0).push_u64(0).op(OP_MCOPY);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn mcopy_bounded_by_calldatasize_cap_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // [size]
    a.op(0x36); // [size, calldatasize]
    a.op(0x81); // DUP2 -> [size, calldatasize, size]
    a.op(0x11); // GT -> size > calldatasize
    a.push_label("revert").op(0x57);
    a.push_u64(0).push_u64(0).op(OP_MCOPY);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn mcopy_guard_wrong_polarity_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // [size]
    a.push_u64(0x1000);
    a.op(0x81); // DUP2
    a.op(0x10); // LT -> size < max (wrong polarity guard)
    a.push_label("revert").op(0x57);
    a.push_u64(0).push_u64(0).op(OP_MCOPY);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UnboundedMcopyOrBlobFeeAssumptions);
}

#[test]
fn mcopy_masked_size_is_bounded() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // tainted size
    a.push_u64(0xff).op(0x16); // AND mask -> bounded
    a.push_u64(0).push_u64(0).op(OP_MCOPY);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn blobbasefee_division_unguarded_is_flagged() {
    let mut a = Asm::new();
    a.op(OP_BLOBBASEFEE)
        .push_u64(1)
        .op(OP_DIV)
        .op(0x50)
        .op(0x00);
    assert_finding(&a.finish(), Detector::UnboundedMcopyOrBlobFeeAssumptions);
}

#[test]
fn blobbasefee_division_guarded_nonzero_is_clean() {
    let mut a = Asm::new();
    a.op(OP_BLOBBASEFEE)
        .op(0x80)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    // Remaining stack has BLOBBASEFEE (non-zero on this path).
    a.push_u64(1).op(OP_DIV).op(0x50).op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn blobbasefee_division_floor_guard_is_clean() {
    let mut a = Asm::new();
    // fee < 1 -> revert, so fee >= 1 afterwards.
    a.push_u64(1).op(OP_BLOBBASEFEE).op(0x10); // LT(fee, 1) == fee < 1
    a.push_label("revert").op(0x57);
    a.op(OP_BLOBBASEFEE)
        .push_u64(1)
        .op(OP_DIV)
        .op(0x50)
        .op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn pre_cancun_contract_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0x80)
        .push_u64(0x40)
        .op(0x52) // MSTORE
        .push_u64(0)
        .op(0x35)
        .op(0x50)
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn cbor_metadata_tail_is_not_analyzed() {
    let mut a = Asm::new();
    a.push_u64(0x80).push_u64(0x40).op(0x52).op(0x00);
    let code = append_solc_metadata(
        a.finish(),
        &[OP_BLOBHASH, OP_TSTORE, OP_MCOPY, OP_BLOBBASEFEE, 0x49, 0x5d],
    );
    assert_clean(&code);
}

#[test]
fn push_immediate_opcode_bytes_are_not_spoofed() {
    let mut a = Asm::new();
    // PUSH32 immediate full of Cancun hazard opcodes.
    a.op(0x7f)
        .raw(&[
            OP_BLOBHASH,
            OP_BLOBBASEFEE,
            OP_TLOAD,
            OP_TSTORE,
            OP_MCOPY,
            OP_PUSH0,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
            0x49,
            0x5d,
        ])
        .op(0x50) // POP
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn unreachable_hazards_after_stop_are_ignored() {
    let mut a = Asm::new();
    a.op(0x00); // STOP
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .op(0x50)
        .push_u64(1)
        .push_u64(3)
        .op(OP_TSTORE)
        .push_u64(3)
        .push_u64(0)
        .push_u64(0)
        .op(OP_MCOPY);
    assert_clean(&a.finish());
}

#[test]
fn unreachable_hazards_after_revert_are_ignored() {
    let mut a = Asm::new();
    emit_revert(&mut a);
    a.push_u64(0)
        .op(OP_BLOBHASH)
        .push_u64(1)
        .push_u64(3)
        .op(OP_TSTORE)
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 3, 1);
    a.push_u64(0).op(OP_BLOBHASH).op(0x50);
    a.op(OP_BLOBBASEFEE).push_u64(1).op(OP_DIV).op(0x50);
    a.push_u64(0)
        .op(0x35)
        .push_u64(0)
        .push_u64(0)
        .op(OP_MCOPY)
        .op(0x00);
    let code = a.finish();
    let r1 = analyze(&code);
    let r2 = analyze(&code);
    assert_eq!(r1, r2);
    assert_eq!(r1.to_json(), r2.to_json());
    assert!(r1.findings.len() >= 4);
    let mut sorted = r1.findings.clone();
    sorted.sort_by(|x, y| (x.pc, &x.detector, &x.message).cmp(&(y.pc, &y.detector, &y.message)));
    assert_eq!(r1.findings, sorted);
    assert!(r1.to_json().contains("\"findings\""));
    assert!(r1.to_json().contains("\"counts_by_severity\""));
}

#[test]
fn all_four_detectors_in_one_bytecode() {
    let mut a = Asm::new();
    // 0: uncleaned transient slot
    emit_tstore(&mut a, 7, 1);
    // unchecked blobhash
    a.push_u64(0).op(OP_BLOBHASH).op(0x50);
    // unguarded blobbasefee division
    a.op(OP_BLOBBASEFEE).push_u64(1).op(OP_DIV).op(0x50);
    // unbounded mcopy
    a.push_u64(0).op(0x35).push_u64(0).push_u64(0).op(OP_MCOPY);
    // unchecked KZG precompile call
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x50).op(0x00);
    let report = analyze(&a.finish());
    assert!(report.has(Detector::UncheckedBlobhashZero));
    assert!(report.has(Detector::IncompleteKzgPrecompileCheck));
    assert!(report.has(Detector::UncleanedTransientAuthOrCallbackSlot));
    assert!(report.has(Detector::UnboundedMcopyOrBlobFeeAssumptions));
    assert_eq!(report.count(Detector::UncheckedBlobhashZero), 1);
    assert_eq!(report.count(Detector::IncompleteKzgPrecompileCheck), 1);
    assert_eq!(
        report.count(Detector::UncleanedTransientAuthOrCallbackSlot),
        1
    );
    assert_eq!(
        report.count(Detector::UnboundedMcopyOrBlobFeeAssumptions),
        2
    );
    assert_eq!(report.counts_by_severity.get("Critical"), Some(&1));
}

#[test]
fn malformed_truncated_push_bytecode_does_not_panic() {
    let code = [0x7f, 0x49, 0x5d, 0x5e]; // truncated PUSH32
    let report = analyze(&code);
    assert_eq!(report.instruction_count, 1);
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24kib_latency_bound() {
    let target_len = 24 * 1024;
    let mut code = Vec::with_capacity(target_len + 16);
    // Dense mix of basic blocks and hazard-adjacent opcodes.
    while code.len() + 16 < target_len {
        code.extend_from_slice(&[
            0x5b, // JUMPDEST
            0x60, 0x00, // PUSH1 0
            0x50, // POP
            0x36, // CALLDATASIZE
            0x50, // POP
        ]);
    }
    while code.len() < target_len {
        code.push(0x5b);
    }
    code.push(0x00);
    let started = std::time::Instant::now();
    let report = analyze(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB analysis took too long: {elapsed:?}"
    );
    assert!(report.exec_len >= target_len);
    assert_eq!(report, analyze(&code));
}

#[test]
fn transient_revert_branch_then_push0_clear_is_clean() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 0x21, 1);
    a.push_u64(0).op(0x35); // callback / error condition
    a.push_label("revert").op(0x57);
    // PUSH0; PUSH1 slot; TSTORE clears the slot (slot is on top).
    a.op(OP_PUSH0).push_u64(0x21).op(OP_TSTORE);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn transient_push0_clear_without_branch_is_clean() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 0x30, 1);
    a.op(OP_PUSH0).push_u64(0x30).op(OP_TSTORE);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn transient_wrong_slot_clear_still_flags() {
    let mut a = Asm::new();
    emit_tstore(&mut a, 0x11, 1);
    emit_tstore(&mut a, 0x22, 0);
    a.op(0x00);
    let report = assert_finding(&a.finish(), Detector::UncleanedTransientAuthOrCallbackSlot);
    assert!(
        report.findings[0]
            .message
            .contains(&hex::encode(u64_word(0x11)))
    );
}

#[test]
fn transient_zero_only_store_is_clean() {
    let mut a = Asm::new();
    a.op(OP_PUSH0).push_u64(0x33).op(OP_TSTORE);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_version_byte_via_byte_eq_one_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH);
    a.op(OP_PUSH0).op(0x1a); // BYTE(0, hash) -> version byte
    a.push_u64(1).op(0x14).op(0x15);
    a.push_label("revert").op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_version_byte_via_shr248_eq_one_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH);
    a.push_u64(248).op(0x1c); // SHR(248, hash) -> version byte
    a.push_u64(1).op(0x14).op(0x15);
    a.push_label("revert").op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}

#[test]
fn blobhash_version_byte_eq_zero_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH);
    a.op(OP_PUSH0).op(0x1a);
    a.push_u64(0).op(0x14).push_label("revert").op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn blobhash_version_byte_eq_one_inverted_polarity_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH);
    a.op(OP_PUSH0).op(0x1a);
    // Reverts when version == 1 (inverted): the continuing path is unchecked.
    a.push_u64(1).op(0x14).push_label("revert").op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn blobhash_version_byte_non_dominating_check_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(OP_BLOBHASH);
    a.op(OP_PUSH0).op(0x1a); // [version]
    a.push_u64(0).op(0x35); // calldata condition
    a.push_label("checked").op(0x57);
    a.op(0x50).op(0x00); // unchecked path
    a.label("checked");
    a.push_u64(1).op(0x14).op(0x15);
    a.push_label("revert").op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_finding(&a.finish(), Detector::UncheckedBlobhashZero);
}

#[test]
fn kzg_returndatasize_only_check_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57); // status ok guard
    a.op(0x3d) // RETURNDATASIZE
        .push_u64(64)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word0"));
    assert!(report.findings[0].message.contains("word1"));
}

#[test]
fn kzg_inverted_status_polarity_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("ok").op(0x57); // jumps to body when status == 0
    emit_revert(&mut a);
    a.label("ok");
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("call success status"));
}

#[test]
fn kzg_inverted_word0_polarity_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57); // status ok guard
    // Reverts when word0 == FIELD_ELEMENTS_PER_BLOB (inverted).
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .push_label("revert")
        .op(0x57);
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word0"));
}

#[test]
fn kzg_inverted_word1_polarity_is_flagged() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57); // status ok guard
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    // Reverts when word1 == BLS_MODULUS (inverted).
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x14)
        .push_label("revert")
        .op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("word1"));
}

#[test]
fn kzg_constant_0x0a_arithmetic_is_not_a_precompile_call() {
    let mut a = Asm::new();
    a.push_u64(0x0a).push_u64(3).op(0x01).op(0x50).op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn kzg_dynamic_ret_size_is_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35); // dynamic retSize from calldata
    a.push_u64(0) // retOffset
        .push_u64(192) // argsSize
        .push_u64(0) // argsOffset
        .push_u64(POINT_EVALUATION_PRECOMPILE)
        .op(0x5a)
        .op(0xfa);
    a.op(0x50).op(0x00);
    let report = assert_finding(&a.finish(), Detector::IncompleteKzgPrecompileCheck);
    assert!(report.findings[0].message.contains("retSize"));
}

#[test]
fn mcopy_constant_size_32_is_clean() {
    let mut a = Asm::new();
    emit_mcopy(&mut a, 0, 0, 32);
    a.op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn mcopy_full_ones_mask_is_not_bounded() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x35);
    a.push_word([0xff; 32]).op(0x16);
    a.push_u64(0).push_u64(0).op(OP_MCOPY);
    a.op(0x00);
    assert_finding(&a.finish(), Detector::UnboundedMcopyOrBlobFeeAssumptions);
}

#[test]
fn blobbasefee_as_dividend_is_clean() {
    let mut a = Asm::new();
    // DIV(BLOBBASEFEE, 1000): top=BLOBBASEFEE, second=1000 -> BLOBBASEFEE / 1000.
    a.push_u64(1000)
        .op(OP_BLOBBASEFEE)
        .op(OP_DIV)
        .op(0x50)
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn blobbasefee_as_divisor_with_calldata_dividend_is_flagged() {
    let mut a = Asm::new();
    // DIV(amount, BLOBBASEFEE): BLOBBASEFEE is the divisor.
    a.op(OP_BLOBBASEFEE)
        .push_u64(0)
        .op(0x35)
        .op(OP_DIV)
        .op(0x50)
        .op(0x00);
    assert_finding(&a.finish(), Detector::UnboundedMcopyOrBlobFeeAssumptions);
}

#[test]
fn blobbasefee_gt_zero_guard_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0)
        .op(OP_BLOBBASEFEE)
        .op(0x11) // GT(BLOBBASEFEE, 0) => BLOBBASEFEE > 0
        .push_label("ok")
        .op(0x57);
    emit_revert(&mut a);
    a.label("ok");
    a.op(OP_BLOBBASEFEE)
        .push_u64(1)
        .op(OP_DIV)
        .op(0x50)
        .op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn unreachable_data_section_hazard_bytes_are_clean() {
    let mut code = vec![0x00]; // STOP; everything below is dead data
    code.extend_from_slice(&[0x49, 0x4a, 0x5c, 0x5d, 0x5e, 0x49, 0x4a, 0x5d, 0x5e]);
    let report = analyze(&code);
    assert_eq!(report.exec_len, code.len());
    assert_clean(&code);
}

#[test]
fn constant_true_jumpi_dead_branch_is_clean() {
    let mut a = Asm::new();
    a.push_u64(1).push_label("live").op(0x57);
    // False branch is statically unreachable and must not be analyzed.
    a.push_u64(0).op(OP_BLOBHASH).op(0x50);
    emit_tstore(&mut a, 7, 1);
    a.op(OP_BLOBBASEFEE).push_u64(1).op(OP_DIV).op(0x50);
    a.op(0x00);
    a.label("live").op(0x00);
    assert_clean(&a.finish());
}

#[test]
fn kzg_xor_equality_verifier_is_clean() {
    let mut a = Asm::new();
    emit_call(&mut a, true, POINT_EVALUATION_PRECOMPILE, 0, 192, 0, 64);
    a.op(0x15).push_label("revert").op(0x57);
    // if (word0 ^ FIELD_ELEMENTS_PER_BLOB) != 0 -> revert
    a.push_u64(0)
        .op(0x51)
        .push_word(FIELD_ELEMENTS_PER_BLOB_WORD)
        .op(0x18)
        .push_label("revert")
        .op(0x57);
    // if (word1 ^ BLS_MODULUS) != 0 -> revert
    a.push_u64(0x20)
        .op(0x51)
        .push_word(BLS_MODULUS_WORD)
        .op(0x18)
        .push_label("revert")
        .op(0x57);
    a.op(0x00);
    a.label("revert");
    emit_revert(&mut a);
    assert_clean(&a.finish());
}
