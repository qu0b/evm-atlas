//! Standalone, deterministic, offline Stage-3 security research analyzer for custom multisig,
//! weighted-quorum signature aggregation, and threshold governance bytecode.
//!
//! This file intentionally does not modify or extend `evm-re`'s production pipeline. It contains a
//! compact self-contained disassembler, CFG/reachability builder, symbolic stack/memory/storage
//! abstract interpreter, guard-fact dominance dataflow, and the four research detectors requested
//! by issue #288.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use serde::Serialize;
use tiny_keccak::{Hasher, Keccak};

const DET_DUP: &str = "DuplicateSignerReplayMissingOrderCheck";
const DET_THRESHOLD: &str = "ThresholdZeroOrUnboundedBricking";
const DET_QUORUM: &str = "QuorumComparisonOffByOneOrUnchecked";
const DET_NONCE: &str = "MultisigTxReplayMissingNonceOrDomain";

const SIG_EXEC_TRANSACTION: &str =
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)";
const SIG_EXECUTE: &str = "execute(address,uint256,bytes)";
const SIG_SUBMIT_AND_EXECUTE: &str = "submitAndExecute(bytes)";
const SIG_CHANGE_THRESHOLD: &str = "changeThreshold(uint256)";
const SIG_SET_THRESHOLD: &str = "setThreshold(uint256)";
const SIG_ADD_OWNER_WITH_THRESHOLD: &str = "addOwnerWithThreshold(address,uint256)";
const SIG_REMOVE_OWNER: &str = "removeOwner(address,address,uint256)";
const SIG_SETUP: &str = "setup(uint256)";
const SIG_GET_THRESHOLD: &str = "getThreshold()";
const SIG_IS_OWNER: &str = "isOwner(address)";
const SIG_NONCE: &str = "nonce()";
const SIG_GET_OWNERS: &str = "getOwners()";
const SIG_GET_WEIGHT: &str = "getWeight(address)";
const SIG_GET_QUORUM: &str = "getQuorum()";

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn selector_u32(signature: &str) -> u32 {
    let h = keccak256(signature.as_bytes());
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FuncKind {
    Execution,
    Mutation,
    View,
}

struct SelectorTable {
    names: BTreeMap<u32, &'static str>,
    kinds: BTreeMap<u32, FuncKind>,
}

impl SelectorTable {
    fn new() -> Self {
        let mut table = Self {
            names: BTreeMap::new(),
            kinds: BTreeMap::new(),
        };
        for (sig, name, kind) in [
            (SIG_EXEC_TRANSACTION, "execTransaction", FuncKind::Execution),
            (SIG_EXECUTE, "execute", FuncKind::Execution),
            (
                SIG_SUBMIT_AND_EXECUTE,
                "submitAndExecute",
                FuncKind::Execution,
            ),
            (SIG_CHANGE_THRESHOLD, "changeThreshold", FuncKind::Mutation),
            (SIG_SET_THRESHOLD, "setThreshold", FuncKind::Mutation),
            (
                SIG_ADD_OWNER_WITH_THRESHOLD,
                "addOwnerWithThreshold",
                FuncKind::Mutation,
            ),
            (SIG_REMOVE_OWNER, "removeOwner", FuncKind::Mutation),
            (SIG_SETUP, "setup", FuncKind::Mutation),
            (SIG_GET_THRESHOLD, "getThreshold", FuncKind::View),
            (SIG_IS_OWNER, "isOwner", FuncKind::View),
            (SIG_NONCE, "nonce", FuncKind::View),
            (SIG_GET_OWNERS, "getOwners", FuncKind::View),
            (SIG_GET_WEIGHT, "getWeight", FuncKind::View),
            (SIG_GET_QUORUM, "getQuorum", FuncKind::View),
        ] {
            let sel = selector_u32(sig);
            table.names.insert(sel, name);
            table.kinds.insert(sel, kind);
        }
        table
    }

    fn kind(&self, sel: Option<u32>) -> Option<FuncKind> {
        sel.and_then(|s| self.kinds.get(&s).copied())
    }

    fn name(&self, sel: Option<u32>) -> String {
        match sel {
            Some(s) => self
                .names
                .get(&s)
                .map(|n| (*n).to_string())
                .unwrap_or_else(|| format!("selector_0x{s:08x}")),
            None => "unnamed".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Compact CBOR metadata stripping (anti-spoofing)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MetadataInfo {
    offset: usize,
    keys: Vec<String>,
}

struct CborReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek_major(&self) -> Option<u8> {
        self.bytes.get(self.pos).map(|b| b >> 5)
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_header(&mut self) -> Option<(u8, u64)> {
        let b = self.read_byte()?;
        let major = b >> 5;
        let ai = b & 0x1f;
        let value = match ai {
            0..=23 => ai as u64,
            24 => self.read_byte()? as u64,
            25 => {
                let a = self.read_byte()? as u64;
                let b = self.read_byte()? as u64;
                (a << 8) | b
            }
            26 => {
                let mut out = 0u64;
                for _ in 0..4 {
                    out = (out << 8) | self.read_byte()? as u64;
                }
                out
            }
            27 => {
                let mut out = 0u64;
                for _ in 0..8 {
                    out = (out << 8) | self.read_byte()? as u64;
                }
                out
            }
            _ => return None,
        };
        Some((major, value))
    }

    fn read_text(&mut self) -> Option<String> {
        let (major, len) = self.read_header()?;
        if major != 3 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        if len > 1024 || self.pos.checked_add(len)? > self.bytes.len() {
            return None;
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        std::str::from_utf8(slice).ok().map(|s| s.to_string())
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 12 {
            return None;
        }
        let (major, len) = self.read_header()?;
        let len = usize::try_from(len).ok()?;
        match major {
            0 | 1 | 7 => Some(()),
            2 | 3 => {
                if len > 4096 || self.pos.checked_add(len)? > self.bytes.len() {
                    return None;
                }
                self.pos += len;
                Some(())
            }
            4 => {
                if len > 64 {
                    return None;
                }
                for _ in 0..len {
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            5 => {
                if len > 64 {
                    return None;
                }
                for _ in 0..len {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Some(())
            }
            6 => self.skip_value(depth + 1),
            _ => None,
        }
    }
}

fn parse_metadata_slice(slice: &[u8]) -> Option<Vec<String>> {
    let mut reader = CborReader::new(slice);
    let (major, len) = reader.read_header()?;
    if major != 5 || len == 0 || len > 16 {
        return None;
    }
    let mut keys = Vec::new();
    for _ in 0..len {
        if reader.peek_major() == Some(3) {
            keys.push(reader.read_text()?);
        } else {
            reader.skip_value(0)?;
        }
        reader.skip_value(0)?;
    }
    if reader.pos != slice.len() {
        return None;
    }
    let has_known = keys.iter().any(|k| {
        matches!(
            k.as_str(),
            "solc" | "ipfs" | "bzzr0" | "bzzr1" | "vyper" | "experimental"
        )
    });
    if has_known { Some(keys) } else { None }
}

fn parse_metadata_tail(code: &[u8]) -> Option<MetadataInfo> {
    if code.len() < 6 {
        return None;
    }
    let len = code.len();
    let cbor_len = u16::from_be_bytes([code[len - 2], code[len - 1]]) as usize;
    if !(4..=1024).contains(&cbor_len) || cbor_len + 2 > len {
        return None;
    }
    let offset = len - 2 - cbor_len;
    let keys = parse_metadata_slice(&code[offset..len - 2])?;
    Some(MetadataInfo { offset, keys })
}

// ---------------------------------------------------------------------------
// Disassembler and CFG
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Instr {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

impl Instr {
    fn imm_u128(&self) -> Option<u128> {
        if self.imm.is_empty() || self.imm.len() > 16 {
            return None;
        }
        let mut out = 0u128;
        for b in &self.imm {
            out = (out << 8) | *b as u128;
        }
        Some(out)
    }

    fn is_terminator(&self) -> bool {
        matches!(self.op, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff)
    }
}

fn disassemble(code: &[u8]) -> Vec<Instr> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if op == 0x5f {
            0
        } else if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let start = pc + 1;
        let end = (start + imm_len).min(code.len());
        let mut imm = code[start..end].to_vec();
        if imm.len() < imm_len {
            imm.resize(imm_len, 0);
        }
        out.push(Instr { pc, op, imm });
        pc = start + imm_len;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeKind {
    Fallthrough,
    Jump,
    True,
    False,
}

#[derive(Clone, Debug)]
struct Edge {
    target: usize,
    kind: EdgeKind,
}

#[derive(Clone, Debug)]
struct Block {
    start_pc: usize,
    insn_start: usize,
    insn_end: usize,
    edges: Vec<Edge>,
    ends_revert: bool,
}

struct Cfg {
    blocks: BTreeMap<usize, Block>,
}

impl Cfg {
    fn build(insns: &[Instr]) -> Self {
        let mut valid_jumpdests = BTreeSet::new();
        let mut leaders = BTreeSet::new();
        if !insns.is_empty() {
            leaders.insert(0usize);
        }
        for (idx, insn) in insns.iter().enumerate() {
            if insn.op == 0x5b {
                valid_jumpdests.insert(insn.pc);
                leaders.insert(idx);
            }
            if insn.is_terminator() && idx + 1 < insns.len() {
                leaders.insert(idx + 1);
            }
        }
        let leaders: Vec<usize> = leaders.into_iter().collect();
        let mut blocks = BTreeMap::new();
        for (i, &start_idx) in leaders.iter().enumerate() {
            let end_idx = leaders
                .get(i + 1)
                .copied()
                .unwrap_or(insns.len())
                .min(insns.len());
            if start_idx >= end_idx {
                continue;
            }
            let start_pc = insns[start_idx].pc;
            let last_idx = end_idx - 1;
            let last = &insns[last_idx];
            let next_pc = insns.get(end_idx).map(|i| i.pc);
            let mut edges = Vec::new();
            match last.op {
                0x56 => {
                    if let Some(target) = resolve_static_target(insns, start_idx, last_idx)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push(Edge {
                            target,
                            kind: EdgeKind::Jump,
                        });
                    }
                }
                0x57 => {
                    if let Some(target) = resolve_static_target(insns, start_idx, last_idx)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push(Edge {
                            target,
                            kind: EdgeKind::True,
                        });
                    }
                    if let Some(fall) = next_pc {
                        edges.push(Edge {
                            target: fall,
                            kind: EdgeKind::False,
                        });
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    if let Some(fall) = next_pc {
                        edges.push(Edge {
                            target: fall,
                            kind: EdgeKind::Fallthrough,
                        });
                    }
                }
            }
            blocks.insert(
                start_pc,
                Block {
                    start_pc,
                    insn_start: start_idx,
                    insn_end: end_idx,
                    edges,
                    ends_revert: matches!(last.op, 0xfd | 0xfe),
                },
            );
        }
        Self { blocks }
    }

    fn reachable_from_zero(&self) -> BTreeSet<usize> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.blocks.contains_key(&0) {
            visited.insert(0usize);
            queue.push_back(0usize);
        }
        while let Some(pc) = queue.pop_front() {
            if let Some(block) = self.blocks.get(&pc) {
                for edge in &block.edges {
                    if self.blocks.contains_key(&edge.target) && visited.insert(edge.target) {
                        queue.push_back(edge.target);
                    }
                }
            }
        }
        visited
    }
}

fn resolve_static_target(insns: &[Instr], block_start: usize, jump_idx: usize) -> Option<usize> {
    if jump_idx <= block_start {
        return None;
    }
    let prev = &insns[jump_idx - 1];
    if prev.op == 0x5f {
        return Some(0);
    }
    if (0x60..=0x7f).contains(&prev.op) {
        return prev.imm_u128().and_then(|v| usize::try_from(v).ok());
    }
    None
}

// ---------------------------------------------------------------------------
// Symbolic abstract interpretation
// ---------------------------------------------------------------------------

const PROV_CHAINID: u32 = 1 << 0;
const PROV_ADDRESS: u32 = 1 << 1;
const PROV_SLOAD: u32 = 1 << 2;
const PROV_TLOAD: u32 = 1 << 3;
const PROV_SIGNER: u32 = 1 << 4;
const PROV_CALLDATA: u32 = 1 << 5;
const PROV_CALLER: u32 = 1 << 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CmpOp {
    Lt,
    Gt,
    Eq,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Val {
    Unknown,
    Const(u128),
    Selector,
    Calldata(u128),
    Caller,
    Origin,
    Address,
    ChainId,
    Signer,
    SLoad {
        slot: Box<Val>,
        transient: bool,
    },
    Keccak {
        prov: u32,
        id: usize,
        persistent_sload_slots: Vec<Val>,
    },
    Add(Box<Val>, Box<Val>),
    Sub(Box<Val>, Box<Val>),
    And(Box<Val>, Box<Val>),
    Shr(Box<Val>, Box<Val>),
    Cmp(CmpOp, Box<Val>, Box<Val>),
    Not(Box<Val>),
    IsZero(Box<Val>),
}

fn prov_of(val: &Val) -> u32 {
    match val {
        Val::Unknown | Val::Const(_) | Val::Selector => 0,
        Val::Calldata(_) => PROV_CALLDATA,
        Val::Caller => PROV_CALLER,
        Val::Origin => 0,
        Val::Address => PROV_ADDRESS,
        Val::ChainId => PROV_CHAINID,
        Val::Signer => PROV_SIGNER,
        Val::SLoad { slot, transient } => {
            prov_of(slot) | if *transient { PROV_TLOAD } else { PROV_SLOAD }
        }
        Val::Keccak { prov, .. } => *prov,
        Val::Add(a, b) | Val::Sub(a, b) | Val::And(a, b) | Val::Shr(a, b) | Val::Cmp(_, a, b) => {
            prov_of(a) | prov_of(b)
        }
        Val::Not(a) | Val::IsZero(a) => prov_of(a),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct State {
    stack: Vec<Val>,
    mem: BTreeMap<u128, Val>,
    selector: Option<u32>,
}

fn merge_val(a: &Val, b: &Val) -> Val {
    if a == b { a.clone() } else { Val::Unknown }
}

fn merge_state(a: &State, b: &State) -> State {
    let stack = if a.stack.len() == b.stack.len() {
        a.stack
            .iter()
            .zip(&b.stack)
            .map(|(x, y)| merge_val(x, y))
            .collect()
    } else {
        let n = a.stack.len().min(b.stack.len());
        vec![Val::Unknown; n]
    };
    let mut mem = BTreeMap::new();
    for (k, v) in &a.mem {
        if let Some(w) = b.mem.get(k)
            && v == w
        {
            mem.insert(*k, v.clone());
        }
    }
    let selector = if a.selector == b.selector {
        a.selector
    } else {
        None
    };
    State {
        stack,
        mem,
        selector,
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn fold_const_bin(op: u8, a: u128, b: u128) -> Option<u128> {
    match op {
        0x01 => Some(a.wrapping_add(b)),
        0x02 => Some(a.wrapping_mul(b)),
        0x03 => Some(a.wrapping_sub(b)),
        0x10 => Some(if a < b { 1 } else { 0 }),
        0x11 => Some(if a > b { 1 } else { 0 }),
        0x14 => Some(if a == b { 1 } else { 0 }),
        0x16 => Some(a & b),
        0x17 => Some(a | b),
        0x18 => Some(a ^ b),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EcrecoverEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    hash: Option<(u32, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Call,
    DelegateCall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CallEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    kind: CallKind,
    target: Val,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SStoreEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    slot: Val,
    value: Val,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TStoreEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    slot: Val,
    value: Val,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SLoadEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    slot: Val,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HashEvent {
    pc: usize,
    block_pc: usize,
    selector: Option<u32>,
    prov: u32,
    offset: Option<u128>,
    size: Option<u128>,
    persistent_sload_slots: Vec<Val>,
}

fn collect_persistent_sload_slots(val: &Val, out: &mut Vec<Val>) {
    match val {
        Val::SLoad {
            slot,
            transient: false,
        } => out.push((**slot).clone()),
        Val::Add(a, b) | Val::Sub(a, b) | Val::And(a, b) | Val::Shr(a, b) | Val::Cmp(_, a, b) => {
            collect_persistent_sload_slots(a, out);
            collect_persistent_sload_slots(b, out);
        }
        Val::Not(a) | Val::IsZero(a) => collect_persistent_sload_slots(a, out),
        Val::Keccak {
            persistent_sload_slots,
            ..
        } => out.extend(persistent_sload_slots.iter().cloned()),
        _ => {}
    }
}

#[derive(Default, Clone, Debug)]
struct EventSink {
    ecrecovers: Vec<EcrecoverEvent>,
    calls: Vec<CallEvent>,
    stores: Vec<SStoreEvent>,
    tstores: Vec<TStoreEvent>,
    loads: Vec<SLoadEvent>,
    hashes: Vec<HashEvent>,
}

fn run_block(
    insns: &[Instr],
    block: &Block,
    start: &State,
    mut sink: Option<&mut EventSink>,
) -> (State, Option<Val>) {
    let mut state = start.clone();
    let mut branch_cond = None;
    for insn in &insns[block.insn_start..block.insn_end] {
        let op = insn.op;
        match op {
            0x5f => state.stack.push(Val::Const(0)),
            0x60..=0x7f => {
                let val = insn.imm_u128().map(Val::Const).unwrap_or(Val::Unknown);
                state.stack.push(val);
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let val = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                state.stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = state.stack.pop();
            }
            0x01 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
                    state.stack.push(Val::Const(x.wrapping_add(*y)));
                } else {
                    state.stack.push(Val::Add(Box::new(a), Box::new(b)));
                }
            }
            0x03 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
                    state.stack.push(Val::Const(x.wrapping_sub(*y)));
                } else {
                    state.stack.push(Val::Sub(Box::new(a), Box::new(b)));
                }
            }
            0x16 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                match (&a, &b) {
                    (Val::Const(x), Val::Const(y)) => {
                        state.stack.push(Val::Const(x & y));
                    }
                    (Val::Const(0), _) | (_, Val::Const(0)) => {
                        state.stack.push(Val::Const(0));
                    }
                    _ => state.stack.push(Val::And(Box::new(a), Box::new(b))),
                }
            }
            0x10 | 0x11 | 0x14 => {
                let a = pop_val(&mut state.stack);
                let b = pop_val(&mut state.stack);
                let cmp = match op {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    _ => CmpOp::Eq,
                };
                if let (Val::Const(x), Val::Const(y)) = (&a, &b)
                    && let Some(v) = fold_const_bin(op, *x, *y)
                {
                    state.stack.push(Val::Const(v));
                } else {
                    state.stack.push(Val::Cmp(cmp, Box::new(a), Box::new(b)));
                }
            }
            0x15 => {
                let a = pop_val(&mut state.stack);
                let out = match a {
                    Val::Const(c) => Val::Const(if c == 0 { 1 } else { 0 }),
                    Val::Not(inner) => *inner,
                    Val::Cmp(..) => Val::Not(Box::new(a)),
                    Val::IsZero(inner) => Val::Not(Box::new(Val::IsZero(inner))),
                    _ => Val::IsZero(Box::new(a)),
                };
                state.stack.push(out);
            }
            0x1c => {
                let shift = pop_val(&mut state.stack);
                let value = pop_val(&mut state.stack);
                if let (Val::Const(s), Val::Const(v)) = (&shift, &value) {
                    let out = if *s < 128 { *v >> *s } else { 0 };
                    state.stack.push(Val::Const(out));
                } else if shift == Val::Const(224) && value == Val::Calldata(0) {
                    state.stack.push(Val::Selector);
                } else {
                    state.stack.push(Val::Shr(Box::new(value), Box::new(shift)));
                }
            }
            0x20 => {
                let off = pop_val(&mut state.stack);
                let size = pop_val(&mut state.stack);
                let mut prov = 0u32;
                let mut persistent_sload_slots = Vec::new();
                if let (Val::Const(o), Val::Const(s)) = (&off, &size) {
                    for (k, v) in &state.mem {
                        if *k >= *o && *k < o.saturating_add(*s) {
                            prov |= prov_of(v);
                            collect_persistent_sload_slots(v, &mut persistent_sload_slots);
                        }
                    }
                }
                if let Some(s) = sink.as_deref_mut() {
                    s.hashes.push(HashEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        prov,
                        offset: match off {
                            Val::Const(c) => Some(c),
                            _ => None,
                        },
                        size: match size {
                            Val::Const(c) => Some(c),
                            _ => None,
                        },
                        persistent_sload_slots: persistent_sload_slots.clone(),
                    });
                }
                state.stack.push(Val::Keccak {
                    prov,
                    id: insn.pc,
                    persistent_sload_slots,
                });
            }
            0x52 => {
                let off = pop_val(&mut state.stack);
                let val = pop_val(&mut state.stack);
                if let Val::Const(o) = off {
                    state.mem.insert(o, val);
                } else {
                    state.mem.clear();
                }
            }
            0x51 => {
                let off = pop_val(&mut state.stack);
                let val = match off {
                    Val::Const(o) => state.mem.get(&o).cloned().unwrap_or(Val::Unknown),
                    _ => Val::Unknown,
                };
                state.stack.push(val);
            }
            0x54 => {
                let slot = pop_val(&mut state.stack);
                if let Some(s) = sink.as_deref_mut() {
                    s.loads.push(SLoadEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        slot: slot.clone(),
                    });
                }
                state.stack.push(Val::SLoad {
                    slot: Box::new(slot),
                    transient: false,
                });
            }
            0x5c => {
                let slot = pop_val(&mut state.stack);
                state.stack.push(Val::SLoad {
                    slot: Box::new(slot),
                    transient: true,
                });
            }
            0x55 => {
                let slot = pop_val(&mut state.stack);
                let value = pop_val(&mut state.stack);
                if let Some(s) = sink.as_deref_mut() {
                    s.stores.push(SStoreEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        slot,
                        value,
                    });
                }
            }
            0x5d => {
                let slot = pop_val(&mut state.stack);
                let value = pop_val(&mut state.stack);
                if let Some(s) = sink.as_deref_mut() {
                    s.tstores.push(TStoreEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        slot,
                        value,
                    });
                }
            }
            0x30 => state.stack.push(Val::Address),
            0x32 => state.stack.push(Val::Origin),
            0x33 => state.stack.push(Val::Caller),
            0x46 => state.stack.push(Val::ChainId),
            0x35 => {
                let off = pop_val(&mut state.stack);
                let val = match off {
                    Val::Const(o) => Val::Calldata(o),
                    _ => Val::Unknown,
                };
                state.stack.push(val);
            }
            0xfa => {
                let _gas = pop_val(&mut state.stack);
                let addr = pop_val(&mut state.stack);
                let args_off = pop_val(&mut state.stack);
                let _args_size = pop_val(&mut state.stack);
                let ret_off = pop_val(&mut state.stack);
                let _ret_size = pop_val(&mut state.stack);
                if addr == Val::Const(1) {
                    let hash = match args_off {
                        Val::Const(o) => match state.mem.get(&o) {
                            Some(Val::Keccak { prov, id, .. }) => Some((*prov, *id)),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(s) = sink.as_deref_mut() {
                        s.ecrecovers.push(EcrecoverEvent {
                            pc: insn.pc,
                            block_pc: block.start_pc,
                            selector: state.selector,
                            hash,
                        });
                    }
                    if let Val::Const(o) = ret_off {
                        state.mem.insert(o, Val::Signer);
                    }
                }
                state.stack.push(Val::Unknown);
            }
            0xf1 => {
                let _gas = pop_val(&mut state.stack);
                let addr = pop_val(&mut state.stack);
                let _value = pop_val(&mut state.stack);
                let _in_off = pop_val(&mut state.stack);
                let _in_size = pop_val(&mut state.stack);
                let ret_off = pop_val(&mut state.stack);
                let _out_size = pop_val(&mut state.stack);
                if addr == Val::Const(1) {
                    if let Some(s) = sink.as_deref_mut() {
                        s.ecrecovers.push(EcrecoverEvent {
                            pc: insn.pc,
                            block_pc: block.start_pc,
                            selector: state.selector,
                            hash: None,
                        });
                    }
                    if let Val::Const(o) = ret_off {
                        state.mem.insert(o, Val::Signer);
                    }
                } else if let Some(s) = sink.as_deref_mut() {
                    s.calls.push(CallEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        kind: CallKind::Call,
                        target: addr,
                    });
                }
                state.stack.push(Val::Unknown);
            }
            0xf4 => {
                let _gas = pop_val(&mut state.stack);
                let addr = pop_val(&mut state.stack);
                let _in_off = pop_val(&mut state.stack);
                let _in_size = pop_val(&mut state.stack);
                let _ret_off = pop_val(&mut state.stack);
                let _out_size = pop_val(&mut state.stack);
                if let Some(s) = sink.as_deref_mut() {
                    s.calls.push(CallEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        selector: state.selector,
                        kind: CallKind::DelegateCall,
                        target: addr,
                    });
                }
                state.stack.push(Val::Unknown);
            }
            0x57 => {
                let _dest = pop_val(&mut state.stack);
                let cond = pop_val(&mut state.stack);
                branch_cond = Some(cond);
            }
            0x56 => {
                let _dest = pop_val(&mut state.stack);
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            op @ (0x31 | 0x34 | 0x36..=0x3f) => match op {
                0x31 | 0x3b | 0x3f => {
                    let _ = pop_val(&mut state.stack);
                    state.stack.push(Val::Unknown);
                }
                0x37 | 0x39 | 0x3e => {
                    let _ = pop_val(&mut state.stack);
                    let _ = pop_val(&mut state.stack);
                    let _ = pop_val(&mut state.stack);
                }
                0x3c => {
                    for _ in 0..4 {
                        let _ = pop_val(&mut state.stack);
                    }
                }
                _ => state.stack.push(Val::Unknown),
            },
            0x40..=0x4a => {
                if op == 0x40 || op == 0x49 {
                    let _ = pop_val(&mut state.stack);
                }
                state.stack.push(Val::Unknown);
            }
            0x58..=0x5a => state.stack.push(Val::Unknown),
            0xb0..=0xff => {
                let _ = (op, insn.pc);
                state.stack.push(Val::Unknown);
            }
            _ => {}
        }
        if state.stack.len() > 256 {
            let drop_n = state.stack.len() - 256;
            state.stack.drain(0..drop_n);
        }
    }
    (state, branch_cond)
}

fn selector_match(cond: &Val) -> Option<(u32, bool)> {
    match cond {
        Val::Cmp(CmpOp::Eq, a, b) => match (a.as_ref(), b.as_ref()) {
            (Val::Selector, Val::Const(c)) | (Val::Const(c), Val::Selector) => {
                u32::try_from(*c).ok().map(|s| (s, true))
            }
            _ => None,
        },
        Val::Not(inner) => selector_match(inner).map(|(s, polarity)| (s, !polarity)),
        _ => None,
    }
}

fn apply_edge_selector(state: &State, cond: Option<&Val>, edge_kind: EdgeKind) -> State {
    let mut next = state.clone();
    let Some(cond) = cond else {
        return next;
    };
    let Some((sel, true_means_match)) = selector_match(cond) else {
        return next;
    };
    match edge_kind {
        EdgeKind::True => {
            if true_means_match {
                next.selector = Some(sel);
            }
        }
        EdgeKind::False => {
            if !true_means_match {
                next.selector = Some(sel);
            }
        }
        EdgeKind::Fallthrough | EdgeKind::Jump => {}
    }
    next
}

// ---------------------------------------------------------------------------
// Guard facts, dominance, SCCs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    Lt(Val, Val),
    Le(Val, Val),
    Gt(Val, Val),
    Ge(Val, Val),
    Eq(Val, Val),
    Ne(Val, Val),
}

fn negate_fact(fact: Fact) -> Fact {
    match fact {
        Fact::Lt(a, b) => Fact::Ge(a, b),
        Fact::Le(a, b) => Fact::Gt(a, b),
        Fact::Gt(a, b) => Fact::Le(a, b),
        Fact::Ge(a, b) => Fact::Lt(a, b),
        Fact::Eq(a, b) => Fact::Ne(a, b),
        Fact::Ne(a, b) => Fact::Eq(a, b),
    }
}

fn facts_for_cond(cond: &Val, truth: bool) -> Vec<Fact> {
    match cond {
        Val::Not(inner) => facts_for_cond(inner, !truth),
        Val::Cmp(CmpOp::Lt, a, b) => {
            let f = Fact::Lt((**a).clone(), (**b).clone());
            vec![if truth { f } else { negate_fact(f) }]
        }
        Val::Cmp(CmpOp::Gt, a, b) => {
            let f = Fact::Gt((**a).clone(), (**b).clone());
            vec![if truth { f } else { negate_fact(f) }]
        }
        Val::Cmp(CmpOp::Eq, a, b) => {
            let f = Fact::Eq((**a).clone(), (**b).clone());
            vec![if truth { f } else { negate_fact(f) }]
        }
        Val::IsZero(inner) => {
            if matches!(
                inner.as_ref(),
                Val::Cmp(..) | Val::Not(..) | Val::IsZero(..)
            ) {
                facts_for_cond(inner, !truth)
            } else {
                let f = Fact::Eq((**inner).clone(), Val::Const(0));
                vec![if truth { f } else { negate_fact(f) }]
            }
        }
        Val::Unknown => Vec::new(),
        other => {
            let f = Fact::Ne(other.clone(), Val::Const(0));
            vec![if truth { f } else { negate_fact(f) }]
        }
    }
}

fn compute_dominators(cfg: &Cfg, reachable: &BTreeSet<usize>) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in reachable {
        preds.entry(pc).or_default();
    }
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target) {
                    preds.entry(edge.target).or_default().push(pc);
                }
            }
        }
    }
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &pc in reachable {
        if pc == 0 {
            dom.insert(pc, BTreeSet::from([0usize]));
        } else {
            dom.insert(pc, reachable.clone());
        }
    }
    loop {
        let mut changed = false;
        for &pc in reachable {
            if pc == 0 {
                continue;
            }
            let Some(incoming) = preds.get(&pc) else {
                continue;
            };
            if incoming.is_empty() {
                continue;
            }
            let mut new_set: Option<BTreeSet<usize>> = None;
            for pred in incoming {
                if let Some(pred_dom) = dom.get(pred) {
                    let candidate: BTreeSet<usize> = pred_dom
                        .iter()
                        .copied()
                        .chain(std::iter::once(pc))
                        .collect();
                    new_set = Some(match new_set {
                        None => candidate,
                        Some(current) => current.intersection(&candidate).copied().collect(),
                    });
                }
            }
            if let Some(new_set) = new_set
                && dom.get(&pc) != Some(&new_set)
            {
                dom.insert(pc, new_set);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}

fn happens_before(dom: &BTreeMap<usize, BTreeSet<usize>>, a_pc: usize, b_pc: usize) -> bool {
    if a_pc == b_pc {
        return false;
    }
    dom.get(&b_pc)
        .map(|set| set.contains(&a_pc))
        .unwrap_or(false)
}

fn compute_sccs(cfg: &Cfg, reachable: &BTreeSet<usize>) -> BTreeMap<usize, usize> {
    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut radj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in reachable {
        adj.entry(pc).or_default();
        radj.entry(pc).or_default();
    }
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target) {
                    adj.entry(pc).or_default().push(edge.target);
                    radj.entry(edge.target).or_default().push(pc);
                }
            }
        }
    }
    for list in adj.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    for list in radj.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    for &start in reachable {
        if !visited.insert(start) {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        while let Some((v, idx)) = stack.last_mut() {
            let v = *v;
            let neighbors = adj.get(&v).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < neighbors.len() {
                let w = neighbors[*idx];
                *idx += 1;
                if visited.insert(w) {
                    stack.push((w, 0));
                }
            } else {
                order.push(v);
                stack.pop();
            }
        }
    }
    let mut comp = BTreeMap::new();
    let mut comp_id = 0usize;
    for &start in order.iter().rev() {
        if comp.contains_key(&start) {
            continue;
        }
        let mut stack = vec![start];
        comp.insert(start, comp_id);
        while let Some(v) = stack.pop() {
            if let Some(list) = radj.get(&v) {
                for &w in list {
                    if let std::collections::btree_map::Entry::Vacant(e) = comp.entry(w) {
                        e.insert(comp_id);
                        stack.push(w);
                    }
                }
            }
        }
        comp_id += 1;
    }
    comp
}

fn compute_must_facts(
    cfg: &Cfg,
    reachable: &BTreeSet<usize>,
    block_cond: &BTreeMap<usize, Val>,
) -> BTreeMap<usize, BTreeSet<Fact>> {
    let mut pred_edges: BTreeMap<usize, Vec<(usize, BTreeSet<Fact>)>> = BTreeMap::new();
    let mut universe = BTreeSet::new();
    for &pc in reachable {
        pred_edges.entry(pc).or_default();
    }
    for &pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let cond = block_cond.get(&pc);
        for edge in &block.edges {
            let mut facts = BTreeSet::new();
            if let Some(c) = cond {
                let truth = match edge.kind {
                    EdgeKind::True => Some(true),
                    EdgeKind::False => Some(false),
                    EdgeKind::Fallthrough | EdgeKind::Jump => None,
                };
                if let Some(truth) = truth {
                    for fact in facts_for_cond(c, truth) {
                        facts.insert(fact.clone());
                        universe.insert(fact);
                    }
                }
            }
            if reachable.contains(&edge.target) {
                pred_edges.entry(edge.target).or_default().push((pc, facts));
            }
        }
    }
    let mut must: BTreeMap<usize, BTreeSet<Fact>> = BTreeMap::new();
    for &pc in reachable {
        if pc == 0 {
            must.insert(pc, BTreeSet::new());
        } else {
            must.insert(pc, universe.clone());
        }
    }
    loop {
        let mut changed = false;
        for &pc in reachable {
            if pc == 0 {
                continue;
            }
            let Some(incoming) = pred_edges.get(&pc) else {
                continue;
            };
            if incoming.is_empty() {
                continue;
            }
            let mut new_set: Option<BTreeSet<Fact>> = None;
            for (pred, edge_facts) in incoming {
                let Some(pred_must) = must.get(pred) else {
                    continue;
                };
                let candidate: BTreeSet<Fact> = pred_must
                    .iter()
                    .cloned()
                    .chain(edge_facts.iter().cloned())
                    .collect();
                new_set = Some(match new_set {
                    None => candidate,
                    Some(current) => current.intersection(&candidate).cloned().collect(),
                });
            }
            if let Some(new_set) = new_set
                && must.get(&pc) != Some(&new_set)
            {
                must.insert(pc, new_set);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    must
}

// ---------------------------------------------------------------------------
// Report and detector logic
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Finding {
    detector: String,
    severity: String,
    function: String,
    pc: usize,
    reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct SecurityReport {
    schema: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    reachable_blocks: usize,
    total_blocks: usize,
    dead_blocks: usize,
    metadata_keys: Vec<String>,
    findings: Vec<Finding>,
}

fn check_selector(sig: &str) -> u32 {
    selector_u32(sig)
}

fn same_storage_slot(a: &Val, b: &Val) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Val::Keccak { prov: pa, .. }, Val::Keccak { prov: pb, .. }) => pa == pb,
        _ => false,
    }
}

fn incremented_persistent_sload_slot(val: &Val) -> Option<&Val> {
    match val {
        Val::Add(a, b) => {
            if **b == Val::Const(1)
                && let Val::SLoad {
                    slot,
                    transient: false,
                } = a.as_ref()
            {
                return Some(slot.as_ref());
            }
            if **a == Val::Const(1)
                && let Val::SLoad {
                    slot,
                    transient: false,
                } = b.as_ref()
            {
                return Some(slot.as_ref());
            }
            None
        }
        _ => None,
    }
}

fn is_threshold_expr(val: &Val) -> bool {
    match val {
        Val::SLoad { .. } => true,
        Val::Sub(inner, c) | Val::Add(inner, c)
            if **c == Val::Const(1) && is_threshold_expr(inner) =>
        {
            true
        }
        _ => false,
    }
}

fn is_count_expr(val: &Val) -> bool {
    match val {
        Val::SLoad { .. } => true,
        Val::Add(a, b) | Val::Sub(a, b) => is_count_expr(a) || is_count_expr(b),
        _ => false,
    }
}

fn is_auth_fact(fact: &Fact) -> bool {
    match fact {
        Fact::Eq(a, b) => {
            (a == &Val::Caller && b == &Val::Address)
                || (a == &Val::Address && b == &Val::Caller)
                || (a == &Val::Caller && is_admin_operand(b))
                || (b == &Val::Caller && is_admin_operand(a))
        }
        _ => false,
    }
}

fn is_admin_operand(val: &Val) -> bool {
    match val {
        Val::SLoad { .. } | Val::Calldata(_) => true,
        Val::Const(c) => *c != 0,
        _ => false,
    }
}

fn value_is_nonzero_constant(val: &Val) -> bool {
    match val {
        Val::Const(c) => *c != 0,
        _ => false,
    }
}

fn fact_proves_lower(fact: &Fact, val: &Val) -> bool {
    match fact {
        Fact::Gt(a, b) => a == val && matches!(b, Val::Const(_)),
        Fact::Ge(a, b) => a == val && matches!(b, Val::Const(c) if *c >= 1),
        Fact::Ne(a, b) => (a == val && b == &Val::Const(0)) || (b == val && a == &Val::Const(0)),
        Fact::Lt(a, b) => a == &Val::Const(0) && b == val,
        Fact::Eq(a, b) => {
            (a == val && matches!(b, Val::Const(c) if *c > 0))
                || (b == val && matches!(a, Val::Const(c) if *c > 0))
        }
        Fact::Le(_, _) => false,
    }
}

fn fact_proves_upper(fact: &Fact, val: &Val) -> bool {
    match fact {
        Fact::Le(a, b) | Fact::Lt(a, b) => a == val && is_count_expr(b),
        Fact::Ge(a, b) | Fact::Gt(a, b) => b == val && is_count_expr(a),
        Fact::Eq(a, b) => (a == val && is_count_expr(b)) || (b == val && is_count_expr(a)),
        Fact::Ne(_, _) => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrderClass {
    StrictAsc,
    NonStrictAsc,
    Inverted,
}

fn is_order_counterpart(val: &Val) -> bool {
    !matches!(
        val,
        Val::Const(_)
            | Val::Caller
            | Val::Origin
            | Val::Address
            | Val::ChainId
            | Val::Selector
            | Val::Calldata(_)
    )
}

fn classify_order_fact(fact: &Fact) -> Option<OrderClass> {
    let signer_a =
        |a: &Val, b: &Val| prov_of(a) & PROV_SIGNER != 0 && prov_of(b) & PROV_SIGNER == 0;
    let signer_b =
        |a: &Val, b: &Val| prov_of(b) & PROV_SIGNER != 0 && prov_of(a) & PROV_SIGNER == 0;
    match fact {
        Fact::Gt(a, b) => {
            if signer_a(a, b) {
                if is_order_counterpart(b) {
                    Some(OrderClass::StrictAsc)
                } else {
                    None
                }
            } else if signer_b(a, b) {
                Some(OrderClass::Inverted)
            } else {
                None
            }
        }
        Fact::Lt(a, b) => {
            if signer_b(a, b) {
                if is_order_counterpart(a) {
                    Some(OrderClass::StrictAsc)
                } else {
                    None
                }
            } else if signer_a(a, b) {
                Some(OrderClass::Inverted)
            } else {
                None
            }
        }
        Fact::Ge(a, b) => {
            if signer_a(a, b) {
                if is_order_counterpart(b) {
                    Some(OrderClass::NonStrictAsc)
                } else {
                    None
                }
            } else if signer_b(a, b) {
                Some(OrderClass::Inverted)
            } else {
                None
            }
        }
        Fact::Le(a, b) => {
            if signer_b(a, b) {
                if is_order_counterpart(a) {
                    Some(OrderClass::NonStrictAsc)
                } else {
                    None
                }
            } else if signer_a(a, b) {
                Some(OrderClass::Inverted)
            } else {
                None
            }
        }
        Fact::Eq(_, _) | Fact::Ne(_, _) => None,
    }
}

fn analyze_security(code: &[u8]) -> SecurityReport {
    let table = SelectorTable::new();
    let metadata = parse_metadata_tail(code);
    let metadata_keys = {
        let mut keys = metadata
            .as_ref()
            .map(|m| m.keys.clone())
            .unwrap_or_default();
        keys.sort();
        keys.dedup();
        keys
    };
    let exec_slice = metadata.as_ref().map(|m| &code[..m.offset]).unwrap_or(code);
    let insns = disassemble(exec_slice);
    let cfg = Cfg::build(&insns);
    let reachable = cfg.reachable_from_zero();

    let mut entry_states: BTreeMap<usize, State> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut in_queue = BTreeSet::new();
    if cfg.blocks.contains_key(&0) {
        entry_states.insert(0, State::default());
        queue.push_back(0usize);
        in_queue.insert(0usize);
    }
    let max_steps = cfg
        .blocks
        .len()
        .saturating_mul(128)
        .saturating_add(8192)
        .min(500_000);
    let mut steps = 0usize;
    while let Some(pc) = queue.pop_front() {
        in_queue.remove(&pc);
        steps += 1;
        if steps > max_steps {
            break;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let state = entry_states.get(&pc).cloned().unwrap_or_default();
        let (out_state, cond) = run_block(&insns, block, &state, None);
        for edge in &block.edges {
            let next = apply_edge_selector(&out_state, cond.as_ref(), edge.kind);
            match entry_states.get(&edge.target) {
                None => {
                    entry_states.insert(edge.target, next);
                    if in_queue.insert(edge.target) {
                        queue.push_back(edge.target);
                    }
                }
                Some(existing) => {
                    let merged = merge_state(existing, &next);
                    if &merged != existing {
                        entry_states.insert(edge.target, merged);
                        if in_queue.insert(edge.target) {
                            queue.push_back(edge.target);
                        }
                    }
                }
            }
        }
    }

    let mut sink = EventSink::default();
    let mut block_cond: BTreeMap<usize, Val> = BTreeMap::new();
    for &pc in &reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let state = entry_states.get(&pc).cloned().unwrap_or_default();
        let (_, cond) = run_block(&insns, block, &state, Some(&mut sink));
        if let Some(c) = cond {
            block_cond.insert(pc, c);
        }
    }

    let dominators = compute_dominators(&cfg, &reachable);
    let sccs = compute_sccs(&cfg, &reachable);
    let must_facts = compute_must_facts(&cfg, &reachable, &block_cond);

    let mut scc_members: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (&pc, &comp) in &sccs {
        scc_members.entry(comp).or_default().insert(pc);
    }

    // Reverting-only fixpoint for identifying accepted vs reject branches.
    let mut exits_only_revert: BTreeSet<usize> = BTreeSet::new();
    for &pc in &reachable {
        if let Some(block) = cfg.blocks.get(&pc)
            && block.ends_revert
        {
            exits_only_revert.insert(pc);
        }
    }
    loop {
        let mut changed = false;
        for &pc in &reachable {
            let Some(block) = cfg.blocks.get(&pc) else {
                continue;
            };
            if block.edges.is_empty() || exits_only_revert.contains(&pc) {
                continue;
            }
            if block
                .edges
                .iter()
                .all(|e| exits_only_revert.contains(&e.target))
            {
                exits_only_revert.insert(pc);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Accepted guard classifications per block.
    let mut accepted_guards: BTreeMap<usize, Vec<(OrderClass, usize)>> = BTreeMap::new();
    for (&pc, block) in &cfg.blocks {
        if !reachable.contains(&pc) {
            continue;
        }
        let Some(cond) = block_cond.get(&pc) else {
            continue;
        };
        let has_true = block.edges.iter().find(|e| e.kind == EdgeKind::True);
        let has_false = block.edges.iter().find(|e| e.kind == EdgeKind::False);
        let accepted_truth = match (has_true, has_false) {
            (Some(t), Some(f)) => {
                let t_rev = exits_only_revert.contains(&t.target);
                let f_rev = exits_only_revert.contains(&f.target);
                if t_rev && !f_rev {
                    Some(false)
                } else if f_rev && !t_rev {
                    Some(true)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(truth) = accepted_truth {
            for fact in facts_for_cond(cond, truth) {
                if let Some(class) = classify_order_fact(&fact) {
                    accepted_guards
                        .entry(pc)
                        .or_default()
                        .push((class, block.start_pc));
                }
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();

    // ------------------------------------------------------------------
    // Detector 1: duplicate signer replay / missing strict ordering
    // ------------------------------------------------------------------
    for ev in &sink.ecrecovers {
        let kind = table.kind(ev.selector);
        if matches!(kind, Some(FuncKind::View | FuncKind::Mutation)) {
            continue;
        }
        let comp = match sccs.get(&ev.block_pc) {
            Some(c) => *c,
            None => continue,
        };
        let members = scc_members.get(&comp).cloned().unwrap_or_default();
        let self_loop = cfg
            .blocks
            .get(&ev.block_pc)
            .map(|b| b.edges.iter().any(|e| e.target == ev.block_pc))
            .unwrap_or(false);
        if members.len() <= 1 && !self_loop {
            continue;
        }

        let mut strict = false;
        let mut non_strict = false;
        let mut inverted = false;
        for &member in &members {
            if let Some(guards) = accepted_guards.get(&member) {
                for (class, _) in guards {
                    match class {
                        OrderClass::StrictAsc => strict = true,
                        OrderClass::NonStrictAsc => non_strict = true,
                        OrderClass::Inverted => inverted = true,
                    }
                }
            }
        }
        if strict {
            continue;
        }

        let mut dedupe_load = false;
        let mut dedupe_store = false;
        for load in &sink.loads {
            if members.contains(&load.block_pc) && prov_of(&load.slot) & PROV_SIGNER != 0 {
                dedupe_load = true;
            }
        }
        for store in &sink.stores {
            if members.contains(&store.block_pc)
                && prov_of(&store.slot) & PROV_SIGNER != 0
                && value_is_nonzero_constant(&store.value)
            {
                dedupe_store = true;
            }
        }
        for store in &sink.tstores {
            if members.contains(&store.block_pc)
                && prov_of(&store.slot) & PROV_SIGNER != 0
                && value_is_nonzero_constant(&store.value)
            {
                dedupe_store = true;
            }
        }
        if dedupe_load && dedupe_store {
            continue;
        }

        let reason = if non_strict {
            "non_strict_ge_allows_signature_duplication"
        } else if inverted {
            "inverted_order_polarity"
        } else {
            "missing_strict_order_or_seen_dedupe"
        };
        findings.push(Finding {
            detector: DET_DUP.to_string(),
            severity: "Critical".to_string(),
            function: table.name(ev.selector),
            pc: ev.pc,
            reason: reason.to_string(),
        });
    }

    // ------------------------------------------------------------------
    // Detector 2: threshold zero / unbounded bricking / missing auth
    // ------------------------------------------------------------------
    let mut unnamed_exec_activity = false;
    for ev in &sink.ecrecovers {
        if ev.selector.is_none() {
            unnamed_exec_activity = true;
        }
    }
    for ev in &sink.calls {
        if ev.selector.is_none() {
            unnamed_exec_activity = true;
        }
    }
    let mut mutation_groups: BTreeMap<Option<u32>, Vec<&SStoreEvent>> = BTreeMap::new();
    for store in &sink.stores {
        let kind = table.kind(store.selector);
        let candidate_group = match store.selector {
            Some(_) => matches!(kind, Some(FuncKind::Mutation)),
            None => !unnamed_exec_activity,
        };
        if candidate_group {
            mutation_groups
                .entry(store.selector)
                .or_default()
                .push(store);
        }
    }
    for (sel, all_stores) in &mutation_groups {
        let filtered: Vec<&SStoreEvent> = all_stores
            .iter()
            .copied()
            .filter(|s| !matches!(s.value, Val::Const(0) | Val::Const(1)))
            .collect();
        let candidates = if filtered.is_empty() {
            all_stores.clone()
        } else {
            filtered
        };
        for store in candidates {
            let facts = must_facts.get(&store.block_pc).cloned().unwrap_or_default();
            let auth_ok = facts.iter().any(is_auth_fact);
            let lower_ok = match &store.value {
                Val::Const(c) => *c > 0,
                _ => facts.iter().any(|f| fact_proves_lower(f, &store.value)),
            };
            let upper_ok = facts.iter().any(|f| fact_proves_upper(f, &store.value));
            let mut reasons = Vec::new();
            if !auth_ok {
                reasons.push("missing_self_or_admin_auth");
            }
            if !lower_ok {
                reasons.push("missing_positive_threshold_bound");
            }
            if !upper_ok {
                reasons.push("missing_threshold_upper_bound");
            }
            if !reasons.is_empty() {
                findings.push(Finding {
                    detector: DET_THRESHOLD.to_string(),
                    severity: "High".to_string(),
                    function: table.name(*sel),
                    pc: store.pc,
                    reason: reasons.join("+"),
                });
            }
        }
    }

    // ------------------------------------------------------------------
    // Detector 3: quorum comparison off-by-one / missing / inverted
    // ------------------------------------------------------------------
    for call in &sink.calls {
        let kind = table.kind(call.selector);
        if matches!(kind, Some(FuncKind::View | FuncKind::Mutation)) {
            continue;
        }
        let facts = must_facts.get(&call.block_pc).cloned().unwrap_or_default();
        let mut quorum_ok = false;
        let mut inverted = false;
        let mut only_nonzero = false;
        for fact in &facts {
            match fact {
                Fact::Ge(lhs, rhs) | Fact::Gt(lhs, rhs) if is_threshold_expr(rhs) => {
                    if lhs != rhs {
                        quorum_ok = true;
                    }
                }
                Fact::Lt(lhs, rhs) | Fact::Le(lhs, rhs) if is_threshold_expr(rhs) => {
                    if lhs != rhs {
                        inverted = true;
                    }
                }
                Fact::Ge(lhs, rhs) | Fact::Gt(lhs, rhs) if is_threshold_expr(lhs) => {
                    if lhs != rhs {
                        inverted = true;
                    }
                }
                Fact::Gt(lhs, rhs)
                    if (matches!(rhs, Val::Const(0)) || matches!(rhs, Val::Const(1)))
                        && !is_threshold_expr(rhs) =>
                {
                    if *lhs != Val::Const(0) && *lhs != Val::Const(1) {
                        only_nonzero = true;
                    }
                }
                Fact::Ge(lhs, rhs) if matches!(rhs, Val::Const(1)) && !is_threshold_expr(rhs) => {
                    if *lhs != Val::Const(0) && *lhs != Val::Const(1) {
                        only_nonzero = true;
                    }
                }
                Fact::Ne(lhs, rhs) if matches!(rhs, Val::Const(0)) && *lhs != Val::Const(0) => {
                    only_nonzero = true;
                }
                _ => {}
            }
        }
        if !quorum_ok {
            let reason = if inverted {
                "inverted_or_off_by_one_comparison"
            } else if only_nonzero {
                "only_nonzero_check"
            } else {
                "missing_quorum_check"
            };
            findings.push(Finding {
                detector: DET_QUORUM.to_string(),
                severity: "High".to_string(),
                function: table.name(call.selector),
                pc: call.pc,
                reason: reason.to_string(),
            });
        }
    }

    // ------------------------------------------------------------------
    // Detector 4: tx replay missing persistent nonce or domain separation
    // ------------------------------------------------------------------
    for ev in &sink.ecrecovers {
        let kind = table.kind(ev.selector);
        if matches!(kind, Some(FuncKind::View | FuncKind::Mutation)) {
            continue;
        }
        let calls: Vec<&CallEvent> = sink
            .calls
            .iter()
            .filter(|c| c.selector == ev.selector)
            .collect();
        if calls.is_empty() {
            continue;
        }
        let hash_prov = ev.hash.map(|(p, _)| p).unwrap_or(0);
        let hash_sload_slots: Vec<Val> = ev
            .hash
            .and_then(|(prov, id)| {
                sink.hashes
                    .iter()
                    .find(|h| h.pc == id && h.prov == prov)
                    .map(|h| h.persistent_sload_slots.clone())
            })
            .unwrap_or_default();
        let mut reasons = Vec::new();
        if hash_prov & PROV_CHAINID == 0 {
            reasons.push("missing_chainid_domain");
        }
        if hash_prov & PROV_ADDRESS == 0 {
            reasons.push("missing_address_domain");
        }
        if hash_prov & PROV_SLOAD == 0 {
            reasons.push("missing_persistent_nonce_in_signed_hash");
        }

        let mut consumed_for_all_calls = true;
        let mut transient_seen = false;
        for call in &calls {
            let mut consumed = false;
            for store in &sink.stores {
                if store.selector != ev.selector {
                    continue;
                }
                if !store_before_call(store, call, &dominators) {
                    continue;
                }
                let nonce_inc = incremented_persistent_sload_slot(&store.value)
                    .map(|load_slot| {
                        same_storage_slot(load_slot, &store.slot)
                            && hash_sload_slots
                                .iter()
                                .any(|s| same_storage_slot(s, load_slot))
                    })
                    .unwrap_or(false);
                let executed_mark = matches!(store.slot, Val::Keccak { .. })
                    && value_is_nonzero_constant(&store.value)
                    && sink.loads.iter().any(|l| {
                        l.selector == ev.selector
                            && matches!(l.slot, Val::Keccak { .. })
                            && prov_of(&l.slot) == prov_of(&store.slot)
                            && (l.block_pc == store.block_pc
                                || happens_before(&dominators, l.block_pc, store.block_pc))
                    });
                if nonce_inc || executed_mark {
                    consumed = true;
                    break;
                }
            }
            if !consumed {
                consumed_for_all_calls = false;
                for tstore in &sink.tstores {
                    if tstore.selector == ev.selector
                        && store_before_call_t(tstore, call, &dominators)
                    {
                        transient_seen = true;
                    }
                }
            }
        }
        if !consumed_for_all_calls {
            if transient_seen {
                reasons.push("transient_nonce_only");
            }
            reasons.push("missing_persistent_nonce_consumption");
        }
        if !reasons.is_empty() {
            reasons.sort();
            reasons.dedup();
            findings.push(Finding {
                detector: DET_NONCE.to_string(),
                severity: "Critical".to_string(),
                function: table.name(ev.selector),
                pc: ev.pc,
                reason: reasons.join("+"),
            });
        }
    }

    findings.sort();
    findings.dedup();

    SecurityReport {
        schema: "evm-atlas.multisig-governance-research.v1".to_string(),
        codehash: format!("0x{}", hex::encode(keccak256(code))),
        raw_len: code.len(),
        exec_len: exec_slice.len(),
        reachable_blocks: reachable.len(),
        total_blocks: cfg.blocks.len(),
        dead_blocks: cfg.blocks.len().saturating_sub(reachable.len()),
        metadata_keys,
        findings,
    }
}

fn store_before_call(
    store: &SStoreEvent,
    call: &CallEvent,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    if store.block_pc == call.block_pc {
        return store.pc < call.pc;
    }
    happens_before(dominators, store.block_pc, call.block_pc)
}

fn store_before_call_t(
    store: &TStoreEvent,
    call: &CallEvent,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    if store.block_pc == call.block_pc {
        return store.pc < call.pc;
    }
    happens_before(dominators, store.block_pc, call.block_pc)
}

// ---------------------------------------------------------------------------
// Test assembler & bytecode builders
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum AsmItem {
    Byte(u8),
    Bytes(Vec<u8>),
    PushLabel(String),
    Label(String),
}

struct Asm {
    items: Vec<AsmItem>,
}

impl Asm {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    fn op(&mut self, b: u8) {
        self.items.push(AsmItem::Byte(b));
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.items.push(AsmItem::Bytes(bytes.to_vec()));
    }

    fn mark(&mut self, label: &str) {
        self.items.push(AsmItem::Label(label.to_string()));
    }

    fn push_label(&mut self, label: &str) {
        self.items.push(AsmItem::PushLabel(label.to_string()));
    }

    fn push_const(&mut self, value: u16) {
        if value <= 0xff {
            self.op(0x60);
            self.op(value as u8);
        } else {
            self.op(0x61);
            self.op((value >> 8) as u8);
            self.op((value & 0xff) as u8);
        }
    }

    fn push_u32(&mut self, value: u32) {
        self.op(0x63);
        self.items
            .push(AsmItem::Bytes(value.to_be_bytes().to_vec()));
    }

    fn assemble(&self) -> Vec<u8> {
        let mut labels = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Byte(_) => pc += 1,
                AsmItem::Bytes(bytes) => pc += bytes.len(),
                AsmItem::PushLabel(_) => pc += 3,
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                    pc += 1;
                }
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                AsmItem::Byte(b) => out.push(*b),
                AsmItem::Bytes(bytes) => out.extend_from_slice(bytes),
                AsmItem::PushLabel(name) => {
                    let target = labels
                        .get(name)
                        .copied()
                        .expect("assembler label must exist");
                    assert!(target <= u16::MAX as usize, "label target too large");
                    out.push(0x61);
                    out.push((target >> 8) as u8);
                    out.push((target & 0xff) as u8);
                }
                AsmItem::Label(_) => out.push(0x5b),
            }
        }
        out
    }
}

fn snippet_const(value: u16) -> Vec<u8> {
    if value <= 0xff {
        vec![0x60, value as u8]
    } else {
        vec![0x61, (value >> 8) as u8, (value & 0xff) as u8]
    }
}

fn snippet_caller() -> Vec<u8> {
    vec![0x33]
}

fn snippet_origin() -> Vec<u8> {
    vec![0x32]
}

fn snippet_address() -> Vec<u8> {
    vec![0x30]
}

fn snippet_chainid() -> Vec<u8> {
    vec![0x46]
}

fn snippet_calldata(offset: u16) -> Vec<u8> {
    let mut out = snippet_const(offset);
    out.push(0x35);
    out
}

fn snippet_sload(slot: u16) -> Vec<u8> {
    let mut out = snippet_const(slot);
    out.push(0x54);
    out
}

fn snippet_tload(slot: u16) -> Vec<u8> {
    let mut out = snippet_const(slot);
    out.push(0x5c);
    out
}

fn snippet_mload(offset: u16) -> Vec<u8> {
    let mut out = snippet_const(offset);
    out.push(0x51);
    out
}

fn snippet_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b);
    out.extend_from_slice(a);
    out.push(0x01);
    out
}

fn snippet_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b);
    out.extend_from_slice(a);
    out.push(0x03);
    out
}

fn emit_mstore(asm: &mut Asm, offset: u16, value: &[u8]) {
    asm.raw(value);
    asm.push_const(offset);
    asm.op(0x52);
}

fn emit_sstore(asm: &mut Asm, slot: &[u8], value: &[u8]) {
    asm.raw(value);
    asm.raw(slot);
    asm.op(0x55);
}

fn emit_sstore_const_slot(asm: &mut Asm, slot: u16, value: &[u8]) {
    let slot_snippet = snippet_const(slot);
    emit_sstore(asm, &slot_snippet, value);
}

fn emit_tstore_const_slot(asm: &mut Asm, slot: u16, value: &[u8]) {
    let slot_snippet = snippet_const(slot);
    asm.raw(value);
    asm.raw(&slot_snippet);
    asm.op(0x5d);
}

fn emit_keccak(asm: &mut Asm, offset: u16, size: u16) {
    asm.push_const(size);
    asm.push_const(offset);
    asm.op(0x20);
}

fn emit_cmp(asm: &mut Asm, op: u8, lhs: &[u8], rhs: &[u8]) {
    asm.raw(rhs);
    asm.raw(lhs);
    asm.op(op);
}

fn emit_require(asm: &mut Asm, op: u8, lhs: &[u8], rhs: &[u8], revert_label: &str) {
    emit_cmp(asm, op, lhs, rhs);
    asm.op(0x15);
    asm.push_label(revert_label);
    asm.op(0x57);
}

fn emit_reject_if(asm: &mut Asm, op: u8, lhs: &[u8], rhs: &[u8], revert_label: &str) {
    emit_cmp(asm, op, lhs, rhs);
    asm.push_label(revert_label);
    asm.op(0x57);
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.mark(label);
    asm.push_const(0);
    asm.push_const(0);
    asm.op(0xfd);
}

fn emit_ecrecover(asm: &mut Asm) {
    asm.push_const(0x20); // retSize
    asm.push_const(0x80); // retOffset
    asm.push_const(0x80); // argsSize
    asm.push_const(0x00); // argsOffset (digest stored at mem[0])
    asm.push_const(0x01); // ecrecover precompile
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP success
}

fn emit_external_call(asm: &mut Asm, delegate: bool) {
    if delegate {
        asm.push_const(0x00); // outSize
        asm.push_const(0x00); // outOffset
        asm.push_const(0x00); // inSize
        asm.push_const(0x00); // inOffset
        asm.push_const(0x04); // external target
        asm.op(0x5a);
        asm.op(0xf4); // DELEGATECALL
        asm.op(0x50);
    } else {
        asm.push_const(0x00); // outSize
        asm.push_const(0x00); // outOffset
        asm.push_const(0x00); // inSize
        asm.push_const(0x00); // inOffset
        asm.push_const(0x00); // value
        asm.push_const(0x04); // external target
        asm.op(0x5a);
        asm.op(0xf1); // CALL
        asm.op(0x50);
    }
}

fn emit_dispatcher(asm: &mut Asm, routes: &[(u32, &'static str)]) {
    asm.push_const(0x00);
    asm.op(0x35);
    asm.push_const(0xe0);
    asm.op(0x1c);
    for (sel, label) in routes {
        asm.op(0x80);
        asm.push_u32(*sel);
        asm.op(0x14);
        asm.push_label(label);
        asm.op(0x57);
    }
    asm.push_const(0x00);
    asm.push_const(0x00);
    asm.op(0xfd);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrderMode {
    StrictGt,
    StrictLtSwapped,
    Missing,
    NonStrictGe,
    NonStrictGeSwapped,
    Inverted,
    InvertedSwapped,
    OnlyNonZeroGt,
    OnlyNonZeroIsZero,
    SeenDedupe,
    SeenDedupeVyper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuorumMode {
    Ge,
    GtSubOne,
    IsZeroLt,
    Missing,
    OnlyNonZero,
    NoopGeZero,
    Inverted,
    InvertedSwapped,
    AfterCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainMode {
    Both,
    MissingChainId,
    MissingAddress,
    Neither,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceHashMode {
    Persistent,
    Missing,
    Transient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceConsumeMode {
    PersistentBefore,
    PersistentAfterCall,
    ExecutedMappingBefore,
    UnrelatedIncrementBefore,
    TStoreBefore,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExecOpts {
    selector: u32,
    order: OrderMode,
    quorum: QuorumMode,
    domain: DomainMode,
    nonce_hash: NonceHashMode,
    nonce_consume: NonceConsumeMode,
    delegate_call: bool,
}

impl Default for ExecOpts {
    fn default() -> Self {
        Self {
            selector: selector_u32(SIG_EXEC_TRANSACTION),
            order: OrderMode::StrictGt,
            quorum: QuorumMode::Ge,
            domain: DomainMode::Both,
            nonce_hash: NonceHashMode::Persistent,
            nonce_consume: NonceConsumeMode::PersistentBefore,
            delegate_call: false,
        }
    }
}

fn emit_seen_key(asm: &mut Asm) {
    emit_mstore(asm, 0x200, &snippet_mload(0x80));
    emit_mstore(asm, 0x220, &snippet_const(0x07));
    emit_keccak(asm, 0x200, 0x40);
}

fn emit_seen_key_vyper(asm: &mut Asm) {
    emit_mstore(asm, 0x200, &snippet_const(0x07));
    emit_mstore(asm, 0x220, &snippet_mload(0x80));
    emit_keccak(asm, 0x200, 0x40);
}

fn emit_tx_hash(asm: &mut Asm, opts: &ExecOpts) {
    let base = 0x100u16;
    let chain = match opts.domain {
        DomainMode::Both | DomainMode::MissingAddress => snippet_chainid(),
        DomainMode::MissingChainId | DomainMode::Neither => snippet_const(0x1111),
    };
    let addr = match opts.domain {
        DomainMode::Both | DomainMode::MissingChainId => snippet_address(),
        DomainMode::MissingAddress | DomainMode::Neither => snippet_const(0x2222),
    };
    let nonce = match opts.nonce_hash {
        NonceHashMode::Persistent => snippet_sload(0x02),
        NonceHashMode::Transient => snippet_tload(0x02),
        NonceHashMode::Missing => snippet_const(0x3333),
    };
    let payload = snippet_calldata(4);
    emit_mstore(asm, base, &chain);
    emit_mstore(asm, base + 0x20, &addr);
    emit_mstore(asm, base + 0x40, &nonce);
    emit_mstore(asm, base + 0x60, &payload);
    emit_keccak(asm, base, 0x80);
    asm.push_const(0x00);
    asm.op(0x52);
}

fn emit_quorum_guard(asm: &mut Asm, mode: QuorumMode, revert_label: &str) {
    let count = snippet_mload(0x40);
    let threshold = snippet_sload(0x01);
    match mode {
        QuorumMode::Ge => {
            emit_reject_if(asm, 0x10, &count, &threshold, revert_label);
        }
        QuorumMode::GtSubOne => {
            let rhs = snippet_sub(&threshold, &snippet_const(1));
            emit_require(asm, 0x11, &count, &rhs, revert_label);
        }
        QuorumMode::OnlyNonZero => {
            emit_require(asm, 0x11, &count, &snippet_const(0), revert_label);
        }
        QuorumMode::NoopGeZero => {
            // Unsigned no-op guard: count >= 0 is always true.
            emit_reject_if(asm, 0x10, &count, &snippet_const(0), revert_label);
        }
        QuorumMode::Inverted => {
            emit_require(asm, 0x10, &count, &threshold, revert_label);
        }
        QuorumMode::InvertedSwapped => {
            emit_require(asm, 0x11, &threshold, &count, revert_label);
        }
        QuorumMode::IsZeroLt | QuorumMode::Missing | QuorumMode::AfterCall => {}
    }
}

fn emit_nonce_consume(asm: &mut Asm, mode: NonceConsumeMode) {
    match mode {
        NonceConsumeMode::PersistentBefore | NonceConsumeMode::PersistentAfterCall => {
            let inc = snippet_add(&snippet_sload(0x02), &snippet_const(1));
            emit_sstore_const_slot(asm, 0x02, &inc);
        }
        NonceConsumeMode::TStoreBefore => {
            let inc = snippet_add(&snippet_tload(0x02), &snippet_const(1));
            emit_tstore_const_slot(asm, 0x02, &inc);
        }
        NonceConsumeMode::UnrelatedIncrementBefore => {
            // Increments an unrelated storage counter; must not count as nonce consumption.
            let inc = snippet_add(&snippet_sload(0x09), &snippet_const(1));
            emit_sstore_const_slot(asm, 0x09, &inc);
        }
        NonceConsumeMode::ExecutedMappingBefore | NonceConsumeMode::Missing => {}
    }
}

fn emit_executed_mapping_key(asm: &mut Asm) {
    // executed[txHash] at mapping base slot 0x0b; txHash digest lives at mem[0x00].
    emit_mstore(asm, 0x280, &snippet_mload(0x00));
    emit_mstore(asm, 0x2a0, &snippet_const(0x0b));
    emit_keccak(asm, 0x280, 0x40);
}

fn emit_executed_mapping_check_and_mark(asm: &mut Asm, revert_label: &str) {
    emit_executed_mapping_key(asm);
    asm.op(0x54);
    asm.push_label(revert_label);
    asm.op(0x57);
    emit_executed_mapping_key(asm);
    asm.push_const(1);
    asm.op(0x90);
    asm.op(0x55);
}

fn emit_exec_function(asm: &mut Asm, opts: &ExecOpts, fn_label: &str, revert_label: &str) {
    asm.mark(fn_label);
    asm.op(0x50); // POP selector left by dispatcher
    emit_mstore(asm, 0x20, &snippet_const(0));
    emit_mstore(asm, 0x40, &snippet_const(0));
    emit_mstore(asm, 0x60, &snippet_const(0));
    emit_tx_hash(asm, opts);

    asm.mark("loop");
    emit_ecrecover(asm);
    let signer = snippet_mload(0x80);
    let last = snippet_mload(0x60);
    match opts.order {
        OrderMode::StrictGt => emit_require(asm, 0x11, &signer, &last, revert_label),
        OrderMode::StrictLtSwapped => emit_require(asm, 0x10, &last, &signer, revert_label),
        OrderMode::Missing => {}
        OrderMode::NonStrictGe => emit_reject_if(asm, 0x10, &signer, &last, revert_label),
        OrderMode::NonStrictGeSwapped => {
            // require(ISZERO(GT(lastSigner, signer))) == signer >= lastSigner
            emit_cmp(asm, 0x11, &last, &signer);
            asm.op(0x15);
            asm.op(0x15);
            asm.push_label(revert_label);
            asm.op(0x57);
        }
        OrderMode::Inverted => emit_require(asm, 0x10, &signer, &last, revert_label),
        OrderMode::InvertedSwapped => emit_require(asm, 0x11, &last, &signer, revert_label),
        OrderMode::OnlyNonZeroGt => {
            emit_require(asm, 0x11, &signer, &snippet_const(0), revert_label)
        }
        OrderMode::OnlyNonZeroIsZero => {
            // require(signer != 0): revert when signer == 0.
            asm.raw(&signer);
            asm.op(0x15);
            asm.push_label(revert_label);
            asm.op(0x57);
        }
        OrderMode::SeenDedupe => {
            emit_seen_key(asm);
            asm.op(0x54);
            asm.push_label(revert_label);
            asm.op(0x57);
            emit_seen_key(asm);
            asm.push_const(1);
            asm.op(0x90);
            asm.op(0x55);
        }
        OrderMode::SeenDedupeVyper => {
            emit_seen_key_vyper(asm);
            asm.op(0x54);
            asm.push_label(revert_label);
            asm.op(0x57);
            emit_seen_key_vyper(asm);
            asm.push_const(1);
            asm.op(0x90);
            asm.op(0x55);
        }
    }
    emit_mstore(asm, 0x60, &signer);
    let accum = if opts.selector == selector_u32(SIG_EXECUTE) {
        snippet_add(&snippet_mload(0x40), &snippet_const(2))
    } else {
        snippet_add(&snippet_mload(0x40), &snippet_const(1))
    };
    emit_mstore(asm, 0x40, &accum);
    let counter_inc = snippet_add(&snippet_mload(0x20), &snippet_const(1));
    emit_mstore(asm, 0x20, &counter_inc);
    emit_cmp(asm, 0x10, &snippet_mload(0x20), &snippet_const(3));
    asm.push_label("loop");
    asm.op(0x57);

    if opts.quorum == QuorumMode::IsZeroLt {
        let count = snippet_mload(0x40);
        let threshold = snippet_sload(0x01);
        emit_cmp(asm, 0x10, &count, &threshold);
        asm.op(0x15); // ISZERO(LT(count, threshold)) => count >= threshold
        asm.push_label("quorum_ok");
        asm.op(0x57); // jump to execution when quorum satisfied
        asm.push_label(revert_label);
        asm.op(0x56);
        asm.mark("quorum_ok");
    } else if opts.quorum != QuorumMode::AfterCall {
        emit_quorum_guard(asm, opts.quorum, revert_label);
    }
    if matches!(
        opts.nonce_consume,
        NonceConsumeMode::PersistentBefore
            | NonceConsumeMode::TStoreBefore
            | NonceConsumeMode::UnrelatedIncrementBefore
    ) {
        emit_nonce_consume(asm, opts.nonce_consume);
    }
    if opts.nonce_consume == NonceConsumeMode::ExecutedMappingBefore {
        emit_executed_mapping_check_and_mark(asm, revert_label);
    }
    emit_external_call(asm, opts.delegate_call);
    if opts.quorum == QuorumMode::AfterCall {
        emit_quorum_guard(asm, opts.quorum, revert_label);
    }
    if opts.nonce_consume == NonceConsumeMode::PersistentAfterCall {
        emit_nonce_consume(asm, opts.nonce_consume);
    }
    asm.op(0x00);
    emit_revert_block(asm, revert_label);
}

fn build_exec_contract(opts: &ExecOpts) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(opts.selector, "exec")]);
    emit_exec_function(&mut asm, opts, "exec", "revert");
    asm.assemble()
}

fn build_change_threshold(
    selector: u32,
    include_auth: bool,
    include_lower: bool,
    include_upper: bool,
    bounds_after_store: bool,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(selector, "entry")]);
    asm.mark("entry");
    asm.op(0x50);
    let arg = snippet_calldata(4);
    let owner_count = snippet_sload(0x03);
    let slot = snippet_const(0x01);

    if include_auth {
        emit_require(
            &mut asm,
            0x14,
            &snippet_caller(),
            &snippet_address(),
            "revert",
        );
    }
    if !bounds_after_store {
        if include_lower {
            emit_require(&mut asm, 0x11, &arg, &snippet_const(0), "revert");
        }
        if include_upper {
            emit_reject_if(&mut asm, 0x11, &arg, &owner_count, "revert");
        }
    }
    emit_sstore(&mut asm, &slot, &arg);
    if bounds_after_store {
        if include_lower {
            emit_require(&mut asm, 0x11, &arg, &snippet_const(0), "revert");
        }
        if include_upper {
            emit_reject_if(&mut asm, 0x11, &arg, &owner_count, "revert");
        }
    }
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

fn build_set_threshold_zero() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = selector_u32(SIG_SET_THRESHOLD);
    emit_dispatcher(&mut asm, &[(sel, "entry")]);
    asm.mark("entry");
    asm.op(0x50);
    emit_require(
        &mut asm,
        0x14,
        &snippet_caller(),
        &snippet_address(),
        "revert",
    );
    emit_sstore_const_slot(&mut asm, 0x01, &snippet_const(0));
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

fn build_remove_owner_missing_upper() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = selector_u32(SIG_REMOVE_OWNER);
    emit_dispatcher(&mut asm, &[(sel, "entry")]);
    asm.mark("entry");
    asm.op(0x50);
    emit_require(
        &mut asm,
        0x14,
        &snippet_caller(),
        &snippet_address(),
        "revert",
    );
    // Mapping deletion of removed owner at slot 0x05 (value 0).
    emit_sstore_const_slot(&mut asm, 0x05, &snippet_const(0));
    // newThreshold is the third ABI argument at calldata offset 0x44.
    let new_threshold = snippet_calldata(0x44);
    emit_require(&mut asm, 0x11, &new_threshold, &snippet_const(0), "revert");
    // Left out: newThreshold <= ownerCount
    emit_sstore_const_slot(&mut asm, 0x01, &new_threshold);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

fn build_clean_remove_owner() -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = selector_u32(SIG_REMOVE_OWNER);
    emit_dispatcher(&mut asm, &[(sel, "entry")]);
    asm.mark("entry");
    asm.op(0x50);
    emit_require(
        &mut asm,
        0x14,
        &snippet_caller(),
        &snippet_address(),
        "revert",
    );
    emit_sstore_const_slot(&mut asm, 0x05, &snippet_const(0));
    let new_threshold = snippet_calldata(0x44);
    emit_require(&mut asm, 0x11, &new_threshold, &snippet_const(0), "revert");
    emit_reject_if(
        &mut asm,
        0x11,
        &new_threshold,
        &snippet_sload(0x03),
        "revert",
    );
    emit_sstore_const_slot(&mut asm, 0x01, &new_threshold);
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThresholdAuthMode {
    CallerAddress,
    InvertedCallerNeAddress,
    OriginAddress,
    CallerZero,
    Missing,
    CallerAddressAfterStore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThresholdLowerMode {
    GtZero,
    NoopGeZero,
    DoubleIsZero,
    InvertedLtZero,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThresholdUpperMode {
    LeOwnerCount,
    IsZeroGtOwnerCount,
    InvertedGeOwnerCount,
    Missing,
}

fn emit_threshold_auth(asm: &mut Asm, auth: ThresholdAuthMode) {
    match auth {
        ThresholdAuthMode::CallerAddress => {
            emit_require(asm, 0x14, &snippet_caller(), &snippet_address(), "revert")
        }
        ThresholdAuthMode::InvertedCallerNeAddress => {
            emit_reject_if(asm, 0x14, &snippet_caller(), &snippet_address(), "revert")
        }
        ThresholdAuthMode::OriginAddress => {
            emit_require(asm, 0x14, &snippet_origin(), &snippet_address(), "revert")
        }
        ThresholdAuthMode::CallerZero => {
            emit_require(asm, 0x14, &snippet_caller(), &snippet_const(0), "revert")
        }
        ThresholdAuthMode::Missing | ThresholdAuthMode::CallerAddressAfterStore => {}
    }
}

fn build_threshold_case(
    auth: ThresholdAuthMode,
    lower: ThresholdLowerMode,
    upper: ThresholdUpperMode,
) -> Vec<u8> {
    let mut asm = Asm::new();
    let sel = selector_u32(SIG_CHANGE_THRESHOLD);
    emit_dispatcher(&mut asm, &[(sel, "entry")]);
    asm.mark("entry");
    asm.op(0x50);
    let arg = snippet_calldata(4);
    let owner_count = snippet_sload(0x03);
    let slot = snippet_const(0x01);

    emit_threshold_auth(&mut asm, auth);

    match lower {
        ThresholdLowerMode::GtZero => {
            emit_require(&mut asm, 0x11, &arg, &snippet_const(0), "revert")
        }
        ThresholdLowerMode::NoopGeZero => {
            emit_reject_if(&mut asm, 0x10, &arg, &snippet_const(0), "revert")
        }
        ThresholdLowerMode::DoubleIsZero => {
            asm.raw(&arg);
            asm.op(0x15);
            asm.op(0x15);
            asm.op(0x15);
            asm.push_label("revert");
            asm.op(0x57);
        }
        ThresholdLowerMode::InvertedLtZero => {
            emit_require(&mut asm, 0x10, &arg, &snippet_const(0), "revert")
        }
        ThresholdLowerMode::Missing => {}
    }

    match upper {
        ThresholdUpperMode::LeOwnerCount => {
            emit_reject_if(&mut asm, 0x11, &arg, &owner_count, "revert")
        }
        ThresholdUpperMode::IsZeroGtOwnerCount => {
            emit_cmp(&mut asm, 0x11, &arg, &owner_count);
            asm.op(0x15);
            asm.op(0x15);
            asm.push_label("revert");
            asm.op(0x57);
        }
        ThresholdUpperMode::InvertedGeOwnerCount => {
            emit_reject_if(&mut asm, 0x10, &arg, &owner_count, "revert")
        }
        ThresholdUpperMode::Missing => {}
    }

    emit_sstore(&mut asm, &slot, &arg);
    if auth == ThresholdAuthMode::CallerAddressAfterStore {
        emit_threshold_auth(&mut asm, ThresholdAuthMode::CallerAddress);
    }
    asm.op(0x00);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

fn build_exact_n_loop_contract() -> Vec<u8> {
    let sel = selector_u32(SIG_EXEC_TRANSACTION);
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(sel, "exec")]);
    asm.mark("exec");
    asm.op(0x50);
    emit_mstore(&mut asm, 0x20, &snippet_const(0));
    emit_mstore(&mut asm, 0x60, &snippet_const(0));
    emit_tx_hash(&mut asm, &ExecOpts::default());
    asm.mark("loop");
    let i = snippet_mload(0x20);
    let threshold = snippet_sload(0x01);
    emit_cmp(&mut asm, 0x10, &i, &threshold);
    asm.push_label("body");
    asm.op(0x57);
    emit_nonce_consume(&mut asm, NonceConsumeMode::PersistentBefore);
    emit_external_call(&mut asm, false);
    asm.op(0x00);
    asm.mark("body");
    emit_ecrecover(&mut asm);
    let signer = snippet_mload(0x80);
    let last = snippet_mload(0x60);
    emit_require(&mut asm, 0x11, &signer, &last, "revert");
    emit_mstore(&mut asm, 0x60, &signer);
    let next_i = snippet_add(&snippet_mload(0x20), &snippet_const(1));
    emit_mstore(&mut asm, 0x20, &next_i);
    asm.push_label("loop");
    asm.op(0x56);
    emit_revert_block(&mut asm, "revert");
    asm.assemble()
}

fn build_view_contract() -> Vec<u8> {
    let mut asm = Asm::new();
    let get_threshold = selector_u32(SIG_GET_THRESHOLD);
    let is_owner = selector_u32(SIG_IS_OWNER);
    let nonce = selector_u32(SIG_NONCE);
    emit_dispatcher(
        &mut asm,
        &[
            (get_threshold, "get_threshold"),
            (is_owner, "is_owner"),
            (nonce, "nonce"),
        ],
    );

    asm.mark("get_threshold");
    asm.op(0x50);
    let t = snippet_sload(0x01);
    emit_mstore(&mut asm, 0x00, &t);
    asm.push_const(0x20);
    asm.push_const(0x00);
    asm.op(0xf3);

    asm.mark("is_owner");
    asm.op(0x50);
    let key = snippet_calldata(4);
    emit_mstore(&mut asm, 0x00, &key);
    emit_mstore(&mut asm, 0x20, &snippet_const(0x05));
    emit_keccak(&mut asm, 0x00, 0x40);
    asm.op(0x54);
    emit_mstore(&mut asm, 0x00, &snippet_mload(0x40));
    asm.push_const(0x20);
    asm.push_const(0x00);
    asm.op(0xf3);

    asm.mark("nonce");
    asm.op(0x50);
    let n = snippet_sload(0x02);
    emit_mstore(&mut asm, 0x00, &n);
    asm.push_const(0x20);
    asm.push_const(0x00);
    asm.op(0xf3);
    asm.assemble()
}

fn detectors(report: &SecurityReport) -> BTreeSet<&str> {
    report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect()
}

fn reasons_for<'a>(report: &'a SecurityReport, detector: &str) -> Vec<&'a str> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .map(|f| f.reason.as_str())
        .collect()
}

fn cbor_encode_text(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    if len < 24 {
        out.push(0x60 | len as u8);
    } else if len <= 0xff {
        out.push(0x78);
        out.push(len as u8);
    } else {
        out.push(0x79);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(bytes);
    out
}

fn cbor_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    let len = bytes.len();
    let mut out = Vec::new();
    if len < 24 {
        out.push(0x40 | len as u8);
    } else if len <= 0xff {
        out.push(0x58);
        out.push(len as u8);
    } else {
        out.push(0x59);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(bytes);
    out
}

fn append_cbor_metadata(mut code: Vec<u8>, entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa0 | entries.len() as u8);
    for (key, encoded_value) in entries {
        cbor.extend_from_slice(&cbor_encode_text(key));
        cbor.extend_from_slice(encoded_value);
    }
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

fn solc_metadata_entry() -> (&'static str, Vec<u8>) {
    ("solc", cbor_encode_bytes(&[0, 8, 26]))
}

fn common_clean_exec() -> Vec<u8> {
    build_exec_contract(&ExecOpts::default())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak256_empty_and_known_vectors() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(
        hex::encode(keccak256(b"transfer(address,uint256)")),
        "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"
    );
}

#[test]
fn selectors_match_keccak_assertions() {
    assert_eq!(selector_u32(SIG_EXEC_TRANSACTION), 0x6a76_1202);
    assert_eq!(selector_u32(SIG_EXECUTE), 0xb61d_27f6);
    assert_eq!(selector_u32(SIG_SUBMIT_AND_EXECUTE), 0x7dcb_a44c);
    assert_eq!(selector_u32(SIG_CHANGE_THRESHOLD), 0x694e_80c3);
    assert_eq!(selector_u32(SIG_SET_THRESHOLD), 0x960b_fe04);
    assert_eq!(selector_u32(SIG_ADD_OWNER_WITH_THRESHOLD), 0x0d58_2f13);
    assert_eq!(selector_u32(SIG_REMOVE_OWNER), 0xf8dc_5dd9);
    assert_eq!(selector_u32(SIG_SETUP), 0x4313_b9e5);
    assert_eq!(selector_u32(SIG_GET_THRESHOLD), 0xe752_35b8);
    assert_eq!(selector_u32(SIG_IS_OWNER), 0x2f54_bf6e);
    assert_eq!(selector_u32(SIG_NONCE), 0xaffe_d0e0);
    assert_eq!(selector_u32(SIG_GET_OWNERS), 0xa0e6_7e2b);
    assert_eq!(selector_u32(SIG_GET_WEIGHT), 0xac6c_5251);
    assert_eq!(selector_u32(SIG_GET_QUORUM), 0xc26c_12eb);
}

#[test]
fn selector_table_classifies_all_known_signatures() {
    let table = SelectorTable::new();
    assert_eq!(
        table.kind(Some(check_selector(SIG_EXEC_TRANSACTION))),
        Some(FuncKind::Execution)
    );
    assert_eq!(
        table.kind(Some(check_selector(SIG_CHANGE_THRESHOLD))),
        Some(FuncKind::Mutation)
    );
    assert_eq!(
        table.kind(Some(check_selector(SIG_GET_THRESHOLD))),
        Some(FuncKind::View)
    );
    assert_eq!(table.name(Some(selector_u32(SIG_NONCE))), "nonce");
}

#[test]
fn clean_gnosis_style_multisig_has_no_findings() {
    let report = analyze_security(&common_clean_exec());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_delegatecall_multisig_has_no_findings() {
    let opts = ExecOpts {
        delegate_call: true,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_weighted_quorum_multisig_has_no_findings() {
    let opts = ExecOpts {
        selector: selector_u32(SIG_EXECUTE),
        quorum: QuorumMode::GtSubOne,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_view_getters_have_no_findings() {
    let report = analyze_security(&build_view_contract());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_change_threshold_has_no_findings() {
    let code = build_change_threshold(selector_u32(SIG_CHANGE_THRESHOLD), true, true, true, false);
    let report = analyze_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_remove_owner_with_threshold_has_no_findings() {
    let report = analyze_security(&build_clean_remove_owner());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn duplicate_missing_order_guard_is_detected() {
    let opts = ExecOpts {
        order: OrderMode::Missing,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.iter().any(|f| {
        f.detector == DET_DUP
            && f.severity == "Critical"
            && f.reason.contains("missing_strict_order")
    }));
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
}

#[test]
fn duplicate_non_strict_ge_is_detected() {
    let opts = ExecOpts {
        order: OrderMode::NonStrictGe,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_DUP && f.reason.contains("non_strict_ge") })
    );
}

#[test]
fn duplicate_inverted_polarity_is_detected() {
    let opts = ExecOpts {
        order: OrderMode::Inverted,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_DUP && f.reason.contains("inverted") })
    );
}

#[test]
fn duplicate_strict_swapped_lt_clean() {
    let opts = ExecOpts {
        order: OrderMode::StrictLtSwapped,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        !detectors(&report).contains(DET_DUP),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn duplicate_seen_mapping_dedupe_is_clean() {
    let opts = ExecOpts {
        order: OrderMode::SeenDedupe,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn threshold_missing_auth_is_detected() {
    let code = build_change_threshold(selector_u32(SIG_CHANGE_THRESHOLD), false, true, true, false);
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth"))
    );
    assert!(report.findings.iter().all(|f| f.severity == "High"));
}

#[test]
fn threshold_missing_lower_bound_is_detected() {
    let code = build_change_threshold(selector_u32(SIG_CHANGE_THRESHOLD), true, false, true, false);
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_positive_threshold_bound"))
    );
}

#[test]
fn threshold_missing_upper_bound_is_detected() {
    let code = build_change_threshold(selector_u32(SIG_CHANGE_THRESHOLD), true, true, false, false);
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_threshold_upper_bound"))
    );
}

#[test]
fn threshold_missing_both_bounds_is_detected() {
    let code = build_change_threshold(
        selector_u32(SIG_CHANGE_THRESHOLD),
        true,
        false,
        false,
        false,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(reasons.iter().any(|r| {
        r.contains("missing_positive_threshold_bound")
            && r.contains("missing_threshold_upper_bound")
    }));
}

#[test]
fn threshold_bounds_after_store_are_not_dominating() {
    let code = build_change_threshold(selector_u32(SIG_CHANGE_THRESHOLD), true, true, true, true);
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(reasons.iter().any(|r| {
        r.contains("missing_positive_threshold_bound")
            && r.contains("missing_threshold_upper_bound")
    }));
}

#[test]
fn threshold_set_threshold_zero_constant_is_detected() {
    let report = analyze_security(&build_set_threshold_zero());
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_positive_threshold_bound"))
    );
}

#[test]
fn threshold_remove_owner_missing_upper_is_detected() {
    let report = analyze_security(&build_remove_owner_missing_upper());
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_threshold_upper_bound"))
    );
}

#[test]
fn quorum_missing_check_is_detected() {
    let opts = ExecOpts {
        quorum: QuorumMode::Missing,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_QUORUM && f.reason == "missing_quorum_check" })
    );
}

#[test]
fn quorum_only_nonzero_check_is_detected() {
    let opts = ExecOpts {
        quorum: QuorumMode::OnlyNonZero,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_QUORUM && f.reason == "only_nonzero_check" })
    );
}

#[test]
fn quorum_inverted_comparison_is_detected() {
    let opts = ExecOpts {
        quorum: QuorumMode::Inverted,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_QUORUM && f.reason.contains("inverted") })
    );
}

#[test]
fn quorum_check_after_call_is_not_dominating() {
    let opts = ExecOpts {
        quorum: QuorumMode::AfterCall,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_QUORUM && f.reason == "missing_quorum_check" })
    );
}

#[test]
fn quorum_gt_threshold_minus_one_is_clean() {
    let opts = ExecOpts {
        quorum: QuorumMode::GtSubOne,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn quorum_weighted_missing_check_is_detected() {
    let opts = ExecOpts {
        selector: selector_u32(SIG_EXECUTE),
        quorum: QuorumMode::Missing,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(detectors(&report).contains(DET_QUORUM));
}

#[test]
fn nonce_missing_chainid_domain_is_detected() {
    let opts = ExecOpts {
        domain: DomainMode::MissingChainId,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(reasons.iter().any(|r| r.contains("missing_chainid_domain")));
    assert!(!reasons.iter().any(|r| r.contains("missing_address_domain")));
}

#[test]
fn nonce_missing_address_domain_is_detected() {
    let opts = ExecOpts {
        domain: DomainMode::MissingAddress,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(reasons.iter().any(|r| r.contains("missing_address_domain")));
    assert!(!reasons.iter().any(|r| r.contains("missing_chainid_domain")));
}

#[test]
fn nonce_missing_both_domain_fields_is_detected() {
    let opts = ExecOpts {
        domain: DomainMode::Neither,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(reasons.iter().any(|r| r.contains("missing_chainid_domain")));
    assert!(reasons.iter().any(|r| r.contains("missing_address_domain")));
}

#[test]
fn nonce_missing_from_signed_hash_is_detected() {
    let opts = ExecOpts {
        nonce_hash: NonceHashMode::Missing,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_in_signed_hash"))
    );
}

#[test]
fn nonce_tstore_only_consumption_is_rejected() {
    let opts = ExecOpts {
        nonce_consume: NonceConsumeMode::TStoreBefore,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_consumption"))
    );
    assert!(reasons.iter().any(|r| r.contains("transient_nonce_only")));
}

#[test]
fn nonce_tload_in_hash_is_rejected() {
    let opts = ExecOpts {
        nonce_hash: NonceHashMode::Transient,
        nonce_consume: NonceConsumeMode::TStoreBefore,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_in_signed_hash"))
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_consumption"))
    );
}

#[test]
fn nonce_missing_consumption_is_detected() {
    let opts = ExecOpts {
        nonce_consume: NonceConsumeMode::Missing,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_consumption"))
    );
}

#[test]
fn nonce_sstore_after_call_is_not_consumed_before_call() {
    let opts = ExecOpts {
        nonce_consume: NonceConsumeMode::PersistentAfterCall,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_consumption"))
    );
}

#[test]
fn nonce_clean_control_has_no_nonce_finding() {
    let report = analyze_security(&common_clean_exec());
    assert!(
        !detectors(&report).contains(DET_NONCE),
        "{:?}",
        report.findings
    );
}

#[test]
fn nonce_executed_mapping_check_and_mark_is_clean() {
    let opts = ExecOpts {
        nonce_consume: NonceConsumeMode::ExecutedMappingBefore,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn dead_block_after_stop_is_ignored() {
    let mut code = common_clean_exec();
    // The clean execution function already terminates with REVERT; bytes appended after that
    // terminator are unreachable and must not influence detector findings.
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x55, 0xfa, 0x00]);
    let report = analyze_security(&code);
    assert!(report.dead_blocks >= 1);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn dead_block_after_unconditional_jump_is_ignored() {
    let mut asm = Asm::new();
    asm.push_label("live");
    asm.op(0x56); // JUMP
    // Unreachable decoy that would look like an unguarded threshold SSTORE.
    asm.op(0x60);
    asm.op(0x00);
    asm.op(0x60);
    asm.op(0x01);
    asm.op(0x55);
    asm.op(0x00);
    asm.mark("live");
    asm.push_const(0);
    asm.op(0x00);
    let report = analyze_security(&asm.assemble());
    assert!(report.dead_blocks >= 1);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_metadata_spoof_payload_is_stripped() {
    let clean = common_clean_exec();
    let clean_report = analyze_security(&clean);
    // Metadata value bytes contain bytes that would decode as CALL/STATICCALL/ecrecover-like ops.
    let payload = vec![0x5b, 0xfa, 0x01, 0xf1, 0x55, 0x5d, 0x20, 0x00];
    let spoof = append_cbor_metadata(
        clean.clone(),
        &[solc_metadata_entry(), ("ipfs", cbor_encode_bytes(&payload))],
    );
    let report = analyze_security(&spoof);
    assert_eq!(report.raw_len, spoof.len());
    assert_eq!(report.exec_len, clean.len());
    assert_eq!(report.metadata_keys, vec!["ipfs", "solc"]);
    assert_eq!(report.findings, clean_report.findings);
}

#[test]
fn malformed_cbor_tail_is_not_stripped() {
    let mut code = vec![0x00, 0x00, 0x00, 0x00];
    code.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x05]);
    let report = analyze_security(&code);
    assert_eq!(report.exec_len, code.len());
    assert!(report.metadata_keys.is_empty());
}

#[test]
fn report_is_deterministic() {
    let code = build_exec_contract(&ExecOpts {
        order: OrderMode::Missing,
        quorum: QuorumMode::Missing,
        ..ExecOpts::default()
    });
    let a = analyze_security(&code);
    let b = analyze_security(&code);
    assert_eq!(a, b);
    let ja = serde_json::to_string(&a).expect("serialize report");
    let jb = serde_json::to_string(&b).expect("serialize report");
    assert_eq!(ja, jb);
    assert_eq!(a.findings, {
        let mut sorted = a.clone().findings;
        sorted.sort();
        sorted
    });
}

#[test]
fn report_json_escapes_untrusted_metadata_keys() {
    let weird = "evil\"quote\\slash\nline";
    let code = append_cbor_metadata(
        common_clean_exec(),
        &[solc_metadata_entry(), (weird, cbor_encode_text("x"))],
    );
    let report = analyze_security(&code);
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(json.contains("evil\\\"quote\\\\slash\\nline"));
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let keys = parsed["metadata_keys"]
        .as_array()
        .expect("metadata_keys array");
    assert!(keys.iter().any(|k| k.as_str() == Some(weird)));
}

#[test]
fn adversarial_24kib_bytecode_is_fast_and_bounded() {
    let mut code = Vec::with_capacity(24 * 1024);
    code.extend_from_slice(&common_clean_exec());
    code.push(0x00); // STOP so trailing generated bytes are dead/unreachable
    let filler = [0x60, 0x00, 0x50, 0x5b, 0x60, 0x01, 0x60, 0x02, 0x01, 0x50];
    while code.len() < 24 * 1024 - 16 {
        code.extend_from_slice(&filler);
    }
    while code.len() < 24 * 1024 {
        code.push(0x00);
    }
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert_eq!(report.raw_len, 24 * 1024);
    assert!(elapsed.as_secs_f64() < 1.0, "analysis took {elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_reachable_dead_jumps_are_fast() {
    let mut asm = Asm::new();
    asm.push_label("target");
    asm.op(0x56);
    for _ in 0..4000 {
        asm.push_const(0);
        asm.op(0x50);
    }
    asm.mark("target");
    asm.op(0x00);
    let code = asm.assemble();
    let start = Instant::now();
    let report = analyze_security(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs_f64() < 1.0, "analysis took {elapsed:?}");
    assert!(report.dead_blocks >= 1);
}

#[test]
fn truncated_push_and_empty_bytecode_do_not_panic() {
    let empty = analyze_security(&[]);
    assert!(empty.findings.is_empty());
    assert_eq!(empty.raw_len, 0);
    let truncated = analyze_security(&[0x7f, 0x01, 0x02, 0x03]);
    assert_eq!(truncated.raw_len, 4);
    let unknown = analyze_security(&[0x0c, 0x0d, 0x5b, 0x00]);
    assert!(unknown.findings.is_empty());
}

#[test]
fn unbounded_dup_add_sequence_does_not_use_evm_re_analyze() {
    // Regression guard for the known unmerged-main OOM on `DUP1 ADD` chains: this standalone
    // analyzer only walks its own bounded CFG/symbolic state.
    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x01]);
    for _ in 0..40 {
        code.extend_from_slice(&[0x80, 0x01]);
    }
    code.push(0x00);
    let start = Instant::now();
    let report = analyze_security(&code);
    assert!(start.elapsed().as_secs_f64() < 1.0);
    assert!(report.findings.is_empty());
}

#[test]
fn detector_severity_and_schema_shape() {
    let opts = ExecOpts {
        order: OrderMode::NonStrictGe,
        quorum: QuorumMode::OnlyNonZero,
        domain: DomainMode::MissingAddress,
        nonce_consume: NonceConsumeMode::TStoreBefore,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let json = serde_json::to_value(&report).expect("report JSON value");
    assert_eq!(
        json["schema"].as_str(),
        Some("evm-atlas.multisig-governance-research.v1")
    );
    assert!(json["codehash"].as_str().unwrap_or("").starts_with("0x"));
    let found = detectors(&report);
    assert!(found.contains(DET_DUP));
    assert!(found.contains(DET_QUORUM));
    assert!(found.contains(DET_NONCE));
    for finding in &report.findings {
        match finding.detector.as_str() {
            DET_DUP | DET_NONCE => assert_eq!(finding.severity, "Critical"),
            DET_QUORUM | DET_THRESHOLD => assert_eq!(finding.severity, "High"),
            other => panic!("unexpected detector {other}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Red-team adversarial regressions
// ---------------------------------------------------------------------------

#[test]
fn redteam_duplicate_only_nonzero_gt_signer_rejected() {
    let opts = ExecOpts {
        order: OrderMode::OnlyNonZeroGt,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == DET_DUP && f.reason == "missing_strict_order_or_seen_dedupe"),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_duplicate_only_nonzero_iszero_rejected() {
    let opts = ExecOpts {
        order: OrderMode::OnlyNonZeroIsZero,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == DET_DUP && f.reason == "missing_strict_order_or_seen_dedupe"),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_duplicate_non_strict_iszero_gt_swapped_rejected() {
    let opts = ExecOpts {
        order: OrderMode::NonStrictGeSwapped,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == DET_DUP
                && f.reason == "non_strict_ge_allows_signature_duplication"),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_duplicate_inverted_swapped_rejected() {
    let opts = ExecOpts {
        order: OrderMode::InvertedSwapped,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == DET_DUP && f.reason == "inverted_order_polarity"),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_duplicate_vyper_mapping_dedupe_clean() {
    let opts = ExecOpts {
        order: OrderMode::SeenDedupeVyper,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redteam_threshold_origin_phishing_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::OriginAddress,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth")),
        "{:?}",
        report.findings
    );
    assert!(
        reasons
            .iter()
            .all(|r| !r.contains("missing_positive_threshold_bound")
                && !r.contains("missing_threshold_upper_bound")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_inverted_auth_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::InvertedCallerNeAddress,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_caller_zero_is_not_auth() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerZero,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_auth_after_sstore_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddressAfterStore,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth")),
        "{:?}",
        report.findings
    );
    assert!(
        reasons
            .iter()
            .all(|r| !r.contains("missing_positive_threshold_bound")
                && !r.contains("missing_threshold_upper_bound")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_noop_unsigned_ge_zero_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddress,
        ThresholdLowerMode::NoopGeZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_positive_threshold_bound")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_inverted_lower_bound_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddress,
        ThresholdLowerMode::InvertedLtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_positive_threshold_bound")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_inverted_upper_bound_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddress,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::InvertedGeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_threshold_upper_bound")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_double_iszero_and_iszero_gt_clean() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddress,
        ThresholdLowerMode::DoubleIsZero,
        ThresholdUpperMode::IsZeroGtOwnerCount,
    );
    let report = analyze_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redteam_quorum_iszero_lt_clean() {
    let opts = ExecOpts {
        quorum: QuorumMode::IsZeroLt,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redteam_quorum_inverted_swapped_threshold_gt_count_rejected() {
    let opts = ExecOpts {
        quorum: QuorumMode::InvertedSwapped,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == DET_QUORUM && f.reason.contains("inverted")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_quorum_noop_unsigned_ge_zero_rejected() {
    let opts = ExecOpts {
        quorum: QuorumMode::NoopGeZero,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    assert!(
        report
            .findings
            .iter()
            .any(|f| { f.detector == DET_QUORUM && f.reason == "missing_quorum_check" }),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_quorum_exact_n_verified_signer_loop_clean() {
    let report = analyze_security(&build_exact_n_loop_contract());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redteam_nonce_dead_block_domain_decoy_ignored() {
    let mut code = build_exec_contract(&ExecOpts {
        domain: DomainMode::Neither,
        ..ExecOpts::default()
    });
    // Unreachable block after the terminal REVERT containing CHAINID/ADDRESS decoys.
    code.extend_from_slice(&[
        0x5b, 0x30, 0x46, 0x01, 0x60, 0x00, 0x52, 0x60, 0x40, 0x60, 0x00, 0x20, 0x50, 0x00,
    ]);
    let report = analyze_security(&code);
    assert!(report.dead_blocks >= 1);
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(reasons.iter().any(|r| r.contains("missing_chainid_domain")));
    assert!(reasons.iter().any(|r| r.contains("missing_address_domain")));
}

#[test]
fn redteam_nonce_unrelated_sstore_increment_is_not_consumption() {
    let opts = ExecOpts {
        nonce_consume: NonceConsumeMode::UnrelatedIncrementBefore,
        ..ExecOpts::default()
    };
    let report = analyze_security(&build_exec_contract(&opts));
    let reasons = reasons_for(&report, DET_NONCE);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_persistent_nonce_consumption")),
        "{:?}",
        report.findings
    );
    assert!(
        reasons
            .iter()
            .all(|r| !r.contains("missing_persistent_nonce_in_signed_hash")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_missing_auth_generic_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::Missing,
        ThresholdLowerMode::GtZero,
        ThresholdUpperMode::LeOwnerCount,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("missing_self_or_admin_auth")),
        "{:?}",
        report.findings
    );
}

#[test]
fn redteam_threshold_missing_bounds_generic_rejected() {
    let code = build_threshold_case(
        ThresholdAuthMode::CallerAddress,
        ThresholdLowerMode::Missing,
        ThresholdUpperMode::Missing,
    );
    let report = analyze_security(&code);
    let reasons = reasons_for(&report, DET_THRESHOLD);
    assert!(
        reasons.iter().any(|r| {
            r.contains("missing_positive_threshold_bound")
                && r.contains("missing_threshold_upper_bound")
        }),
        "{:?}",
        report.findings
    );
}
