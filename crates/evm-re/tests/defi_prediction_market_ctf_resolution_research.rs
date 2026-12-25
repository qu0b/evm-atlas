//! Standalone, deterministic, offline Stage-3 security research analyzer for
//! prediction markets and Conditional Token Framework (Gnosis CTF / Polymarket /
//! UMA-style) contracts.
//!
//! The analyzer lives entirely in this integration test: it includes a small
//! self-contained Keccak-256 implementation, a bounded EVM disassembler/CFG,
//! CBOR metadata stripping, block-level symbolic stack/dataflow, guard
//! polarity/dominance checks, and four detectors. No `src/` code is used or
//! modified.

#![allow(dead_code)]

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256
// ---------------------------------------------------------------------------

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    let mut st = [0u64; 25];
    let rate = 136usize;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(rate) {
        padded.push(0);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;
    for chunk in padded.chunks(rate) {
        for (i, b) in chunk.iter().enumerate() {
            st[i / 8] ^= (*b as u64) << (8 * (i % 8));
        }
        for &rc in RC.iter() {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    st[x + 5 * y] ^= d;
                }
            }
            let mut cur = st[1];
            for i in 0..24 {
                let j = PI[i];
                let tmp = st[j];
                st[j] = cur.rotate_left(RHO[i]);
                cur = tmp;
            }
            for y in 0..5 {
                let mut t = [0u64; 5];
                for x in 0..5 {
                    t[x] = st[x + 5 * y];
                }
                for x in 0..5 {
                    st[x + 5 * y] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
                }
            }
            st[0] ^= rc;
        }
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = ((st[i / 8] >> (8 * (i % 8))) & 0xff) as u8;
    }
    out
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{:02x}{:02x}{:02x}{:02x}", sel[0], sel[1], sel[2], sel[3])
}

const SIG_REPORT_PAYOUTS: &str = "reportPayouts(bytes32,uint256[])";
const SIG_RESOLVE_MARKET: &str = "resolveMarket(uint256,uint256)";
const SIG_REDEEM_POSITIONS: &str = "redeemPositions(address,bytes32,bytes32,uint256[])";
const SIG_SPLIT_POSITION: &str = "splitPosition(address,bytes32,bytes32,uint256[],uint256)";
const SIG_MERGE_POSITION: &str = "mergePositions(address,bytes32,bytes32,uint256[],uint256)";
const SIG_PAYOUT_DENOMINATOR: &str = "payoutDenominator(bytes32)";
const SIG_TRANSFER: &str = "transfer(address,uint256)";
const SIG_TRANSFER_FROM: &str = "transferFrom(address,address,uint256)";
const SIG_CLAIM_WINNINGS: &str = "claimWinnings(uint256)";
const SIG_BALANCE_OF: &str = "balanceOf(address)";

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize)]
struct Finding {
    detector: String,
    severity: Severity,
    function: String,
    selector: String,
    pc: usize,
    reasons: Vec<String>,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct FunctionReport {
    name: String,
    selector: String,
    entry_pc: usize,
    reachable_blocks: usize,
    effects: usize,
    findings: usize,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityReport {
    schema: &'static str,
    executable_bytes: usize,
    metadata_stripped: bool,
    reachable_blocks: usize,
    dead_blocks_ignored: usize,
    functions: Vec<FunctionReport>,
    findings: Vec<Finding>,
}

impl SecurityReport {
    fn to_json(&self) -> String {
        // Structs have fixed field order, functions and findings are sorted, so
        // serde_json output is deterministic and properly string-escaped.
        serde_json::to_string(self).expect("report JSON serialization cannot fail")
    }

    fn detectors_hit(&self) -> BTreeSet<String> {
        self.findings.iter().map(|f| f.detector.clone()).collect()
    }

    fn findings_for(&self, detector: &str) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.detector == detector)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// CBOR metadata stripping
// ---------------------------------------------------------------------------

fn cbor_read_len(data: &[u8], pos: &mut usize, ai: u8, depth: usize) -> Option<usize> {
    if depth > 16 {
        return None;
    }
    match ai {
        0..=23 => Some(ai as usize),
        24 => {
            let b = *data.get(*pos)?;
            *pos += 1;
            Some(b as usize)
        }
        25 => {
            let b = data.get(*pos..*pos + 2)?;
            *pos += 2;
            Some(u16::from_be_bytes([b[0], b[1]]) as usize)
        }
        26 => {
            let b = data.get(*pos..*pos + 4)?;
            *pos += 4;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        }
        27 => {
            let b = data.get(*pos..*pos + 8)?;
            *pos += 8;
            let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            usize::try_from(v).ok()
        }
        _ => None,
    }
}

fn cbor_skip_item(data: &[u8], pos: &mut usize, depth: usize) -> Option<()> {
    if depth > 16 || *pos >= data.len() {
        return None;
    }
    let ib = data[*pos];
    *pos += 1;
    let major = ib >> 5;
    let ai = ib & 0x1f;
    match major {
        0 | 1 => {
            let _ = cbor_read_len(data, pos, ai, depth + 1)?;
            Some(())
        }
        2 | 3 => {
            let len = cbor_read_len(data, pos, ai, depth + 1)?;
            let end = pos.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            *pos = end;
            Some(())
        }
        4 => {
            let len = cbor_read_len(data, pos, ai, depth + 1)?;
            if len > 64 {
                return None;
            }
            for _ in 0..len {
                cbor_skip_item(data, pos, depth + 1)?;
            }
            Some(())
        }
        5 => {
            let len = cbor_read_len(data, pos, ai, depth + 1)?;
            if len > 64 {
                return None;
            }
            for _ in 0..len {
                cbor_skip_item(data, pos, depth + 1)?;
                cbor_skip_item(data, pos, depth + 1)?;
            }
            Some(())
        }
        6 => {
            let _ = cbor_read_len(data, pos, ai, depth + 1)?;
            cbor_skip_item(data, pos, depth + 1)?;
            Some(())
        }
        7 => match ai {
            0..=23 => Some(()),
            24 => {
                if *pos + 1 > data.len() {
                    None
                } else {
                    *pos += 1;
                    Some(())
                }
            }
            25 => {
                if *pos + 2 > data.len() {
                    None
                } else {
                    *pos += 2;
                    Some(())
                }
            }
            26 => {
                if *pos + 4 > data.len() {
                    None
                } else {
                    *pos += 4;
                    Some(())
                }
            }
            27 => {
                if *pos + 8 > data.len() {
                    None
                } else {
                    *pos += 8;
                    Some(())
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn validate_metadata_cbor(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    let ib = data[pos];
    pos += 1;
    if ib >> 5 != 5 {
        return false;
    }
    let ai = ib & 0x1f;
    let Some(len) = cbor_read_len(data, &mut pos, ai, 0) else {
        return false;
    };
    if len == 0 || len > 32 {
        return false;
    }
    let mut keys = BTreeSet::new();
    for _ in 0..len {
        let item_start = pos;
        if cbor_skip_item(data, &mut pos, 1).is_none() {
            return false;
        }
        // Decode top-level text keys only.
        if item_start < data.len() {
            let kb = data[item_start];
            if kb >> 5 == 3 {
                let mut kpos = item_start + 1;
                if let Some(klen) = cbor_read_len(data, &mut kpos, kb & 0x1f, 0)
                    && kpos + klen <= data.len()
                    && let Ok(s) = std::str::from_utf8(&data[kpos..kpos + klen])
                {
                    keys.insert(s.to_string());
                }
            }
        }
        if cbor_skip_item(data, &mut pos, 1).is_none() {
            return false;
        }
    }
    if pos != data.len() {
        return false;
    }
    const KNOWN: &[&str] = &["ipfs", "bzzr0", "bzzr1", "solc", "experimental"];
    keys.iter().any(|k| KNOWN.contains(&k.as_str()))
}

fn strip_cbor_metadata(raw: &[u8]) -> (&[u8], bool) {
    if raw.len() < 4 {
        return (raw, false);
    }
    let len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    if len == 0 || len + 2 > raw.len() {
        return (raw, false);
    }
    let start = raw.len() - 2 - len;
    if validate_metadata_cbor(&raw[start..raw.len() - 2]) {
        (&raw[..start], true)
    } else {
        (raw, false)
    }
}

// ---------------------------------------------------------------------------
// EVM decoding / CFG
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Insn {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

impl Insn {
    fn imm_word(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        let n = self.imm.len().min(32);
        w[32 - n..].copy_from_slice(&self.imm[self.imm.len() - n..]);
        w
    }

    fn imm_u64(&self) -> Option<u64> {
        if self.op == 0x5f {
            return Some(0);
        }
        let first = self
            .imm
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(self.imm.len());
        let sig = &self.imm[first..];
        if sig.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[8 - sig.len()..].copy_from_slice(sig);
        Some(u64::from_be_bytes(buf))
    }
}

fn decode(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 2 + 1);
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let mut imm = Vec::with_capacity(imm_len);
        for i in 0..imm_len {
            imm.push(*code.get(pc + 1 + i).unwrap_or(&0));
        }
        out.push(Insn { pc, op, imm });
        pc += 1 + imm_len;
    }
    out
}

#[derive(Debug, Clone)]
struct Block {
    start_pc: usize,
    insn_start: usize,
    insn_end: usize,
}

fn build_blocks(insns: &[Insn]) -> (BTreeMap<usize, Block>, BTreeSet<usize>) {
    let mut leaders = BTreeSet::new();
    let mut jumpdests = BTreeSet::new();
    if !insns.is_empty() {
        leaders.insert(0usize);
    }
    for (i, ins) in insns.iter().enumerate() {
        if ins.op == 0x5b {
            jumpdests.insert(ins.pc);
            leaders.insert(i);
        }
        if matches!(ins.op, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff) && i + 1 < insns.len() {
            leaders.insert(i + 1);
        }
    }
    let leaders: Vec<usize> = leaders.into_iter().collect();
    let mut blocks = BTreeMap::new();
    for (idx, &start_idx) in leaders.iter().enumerate() {
        let end_idx = leaders.get(idx + 1).copied().unwrap_or(insns.len());
        if start_idx >= end_idx {
            continue;
        }
        blocks.insert(
            insns[start_idx].pc,
            Block {
                start_pc: insns[start_idx].pc,
                insn_start: start_idx,
                insn_end: end_idx,
            },
        );
    }
    (blocks, jumpdests)
}

fn static_jump_target(insns: &[Insn], block: &Block, jumpdests: &BTreeSet<usize>) -> Option<usize> {
    if block.insn_end <= block.insn_start + 1 {
        return None;
    }
    let term = &insns[block.insn_end - 1];
    if !matches!(term.op, 0x56 | 0x57) {
        return None;
    }
    let prev = &insns[block.insn_end - 2];
    if (0x5f..=0x7f).contains(&prev.op) {
        let target = prev.imm_u64()? as usize;
        if jumpdests.contains(&target) {
            return Some(target);
        }
    }
    None
}

fn next_block_start(blocks: &BTreeMap<usize, Block>, block: &Block) -> Option<usize> {
    blocks.keys().find(|&&pc| pc > block.start_pc).copied()
}

fn static_successors(
    blocks: &BTreeMap<usize, Block>,
    insns: &[Insn],
    jumpdests: &BTreeSet<usize>,
    pc: usize,
) -> Vec<usize> {
    let Some(block) = blocks.get(&pc) else {
        return vec![];
    };
    let term = &insns[block.insn_end - 1];
    let fall = next_block_start(blocks, block);
    match term.op {
        0x00 | 0xf3 | 0xfd | 0xfe | 0xff => vec![],
        0x56 => static_jump_target(insns, block, jumpdests)
            .into_iter()
            .collect(),
        0x57 => {
            let mut out = Vec::new();
            if let Some(t) = static_jump_target(insns, block, jumpdests) {
                out.push(t);
            }
            if let Some(f) = fall {
                out.push(f);
            }
            out
        }
        _ => fall.into_iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// Abstract values, storage keys, predicates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MapOrder {
    KeyFirst,
    SlotFirst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyInfo {
    Const([u8; 32]),
    Caller,
    Origin,
    Arg(u64),
    Hash {
        has_caller: bool,
        has_origin: bool,
        arg: Option<u64>,
    },
    Other,
}

impl KeyInfo {
    fn has_caller(&self) -> bool {
        matches!(self, KeyInfo::Caller)
            || matches!(
                self,
                KeyInfo::Hash {
                    has_caller: true,
                    ..
                }
            )
    }

    fn is_arg(&self, off: u64) -> bool {
        matches!(self, KeyInfo::Arg(a) if *a == off)
            || matches!(self, KeyInfo::Hash { arg: Some(a), .. } if *a == off)
    }

    fn has_hash_arg(&self) -> bool {
        matches!(self, KeyInfo::Hash { arg: Some(_), .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Slot {
    Static(u64),
    Mapping {
        base: Option<u64>,
        key: KeyInfo,
        order: MapOrder,
    },
    Dynamic,
}

impl Slot {
    fn key(&self) -> String {
        match self {
            Slot::Static(s) => format!("static:{s}"),
            Slot::Mapping { base, key, order } => {
                format!("map:{base:?}:{key:?}:{order:?}")
            }
            Slot::Dynamic => "dynamic".to_string(),
        }
    }

    fn is_mapping_keyed_by(&self, off: u64) -> bool {
        matches!(self, Slot::Mapping { key, .. } if key.is_arg(off))
    }

    fn base_slot(&self) -> Option<u64> {
        match self {
            Slot::Mapping { base, .. } => *base,
            Slot::Static(s) => Some(*s),
            Slot::Dynamic => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HashInfo {
    has_caller: bool,
    has_origin: bool,
    arg: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pred {
    neg: bool,
    kind: PredKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PredKind {
    Zero(Box<Val>),
    Eq(Box<Val>, Box<Val>),
    Lt(Box<Val>, Box<Val>),
    Gt(Box<Val>, Box<Val>),
    And(Box<Pred>, Box<Pred>),
    Or(Box<Pred>, Box<Pred>),
}

impl Pred {
    fn zero(v: Val) -> Pred {
        Pred {
            neg: false,
            kind: PredKind::Zero(Box::new(v)),
        }
    }

    fn eq(a: Val, b: Val) -> Pred {
        Pred {
            neg: false,
            kind: PredKind::Eq(Box::new(a), Box::new(b)),
        }
    }

    fn lt(a: Val, b: Val) -> Pred {
        Pred {
            neg: false,
            kind: PredKind::Lt(Box::new(a), Box::new(b)),
        }
    }

    fn gt(a: Val, b: Val) -> Pred {
        Pred {
            neg: false,
            kind: PredKind::Gt(Box::new(a), Box::new(b)),
        }
    }

    fn negate(&self) -> Pred {
        match &self.kind {
            PredKind::And(a, b) => Pred {
                neg: false,
                kind: PredKind::Or(Box::new(a.negate()), Box::new(b.negate())),
            },
            PredKind::Or(a, b) => Pred {
                neg: false,
                kind: PredKind::And(Box::new(a.negate()), Box::new(b.negate())),
            },
            _ => Pred {
                neg: !self.neg,
                kind: self.kind.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Val {
    kind: ValKind,
    add_derived: bool,
    sub_derived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValKind {
    Const([u8; 32], u8),
    Caller,
    Origin,
    Address,
    CallValue,
    CallDataSize,
    Selector,
    CalldataWord(u64),
    StorageSlot(Slot),
    Storage(Slot),
    Transient(Slot),
    Hash(HashInfo),
    Pred(Pred),
    Add {
        lhs: Box<Val>,
        rhs: Box<Val>,
        depth: u8,
    },
    Sub {
        lhs: Box<Val>,
        rhs: Box<Val>,
        depth: u8,
    },
    CallSuccess(u32),
    Other(u32),
}

fn word_from_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        if d < 0 {
            out[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            out[i] = d as u8;
            borrow = 0;
        }
    }
    out
}

impl Val {
    fn from_push(imm: &[u8]) -> Val {
        let mut w = [0u8; 32];
        let n = imm.len().min(32);
        if n > 0 {
            w[32 - n..].copy_from_slice(&imm[imm.len() - n..]);
        }
        Val {
            kind: ValKind::Const(w, n as u8),
            add_derived: false,
            sub_derived: false,
        }
    }

    fn const_word(w: [u8; 32], width: u8) -> Val {
        Val {
            kind: ValKind::Const(w, width),
            add_derived: false,
            sub_derived: false,
        }
    }

    fn const_u64(v: u64) -> Val {
        Val::const_word(word_from_u64(v), 1)
    }

    fn other(id: u32) -> Val {
        Val {
            kind: ValKind::Other(id),
            add_derived: false,
            sub_derived: false,
        }
    }

    fn other_flags(id: u32, add: bool, sub: bool) -> Val {
        Val {
            kind: ValKind::Other(id),
            add_derived: add,
            sub_derived: sub,
        }
    }

    fn is_zero_const(&self) -> bool {
        match &self.kind {
            ValKind::Const(w, _) => word_is_zero(w),
            _ => false,
        }
    }

    fn const_word_ref(&self) -> Option<&[u8; 32]> {
        match &self.kind {
            ValKind::Const(w, _) => Some(w),
            _ => None,
        }
    }

    fn const_width(&self) -> Option<u8> {
        match &self.kind {
            ValKind::Const(_, width) => Some(*width),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            ValKind::Const(w, _) => {
                if w[..24].iter().all(|&b| b == 0) {
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(&w[24..]);
                    Some(u64::from_be_bytes(buf))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn depth(&self) -> u8 {
        match &self.kind {
            ValKind::Add { depth, .. } | ValKind::Sub { depth, .. } => *depth,
            _ => 0,
        }
    }

    fn as_pred(&self) -> Option<Pred> {
        match &self.kind {
            ValKind::Pred(p) => Some(p.clone()),
            ValKind::Const(w, _) => Some(if word_is_zero(w) {
                Pred {
                    neg: true,
                    kind: PredKind::Zero(Box::new(Val::const_u64(1))),
                }
            } else {
                Pred {
                    neg: false,
                    kind: PredKind::Zero(Box::new(Val::const_u64(1))),
                }
            }),
            _ => Some(Pred::zero(Val {
                kind: self.kind.clone(),
                add_derived: self.add_derived,
                sub_derived: self.sub_derived,
            }))
            .map(|p| Pred {
                neg: true,
                kind: p.kind,
            }),
        }
    }
}

fn pred_is_zero_like(pred: &Pred, val: &Val, want_zero: bool, want_nonzero: bool) -> bool {
    if !matches!(pred.kind, PredKind::Zero(_)) {
        return false;
    }
    let PredKind::Zero(inner) = &pred.kind else {
        return false;
    };
    if **inner != *val {
        return false;
    }
    (want_zero && !pred.neg) || (want_nonzero && pred.neg)
}

fn pred_implies_auth(pred: &Pred) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_auth(a) || pred_implies_auth(b);
    }
    if let PredKind::Or(a, b) = &pred.kind {
        return pred_implies_auth(a) && pred_implies_auth(b);
    }
    match (&pred.kind, pred.neg) {
        (PredKind::Eq(a, b), false) => {
            let mut pairs = [(&**a, &**b), (&**b, &**a)];
            for (x, y) in pairs.iter_mut() {
                if let ValKind::Caller = x.kind {
                    if is_authority_address_const(y) {
                        return true;
                    }
                    if matches!(y.kind, ValKind::Storage(_)) {
                        return true;
                    }
                }
                if let ValKind::Hash(h) = &x.kind
                    && h.has_caller
                    && !h.has_origin
                    && matches!(
                        y.kind,
                        ValKind::CalldataWord(_) | ValKind::Storage(_) | ValKind::Const(_, _)
                    )
                {
                    return true;
                }
                // Role mapping value compared to a role constant.
                if matches!(&x.kind, ValKind::Storage(Slot::Mapping { key, .. }) if key.has_caller())
                    && matches!(y.kind, ValKind::Const(_, _))
                {
                    return true;
                }
            }
            false
        }
        (PredKind::Zero(inner), true) => match &inner.kind {
            ValKind::Storage(Slot::Mapping { key, .. }) if key.has_caller() => true,
            ValKind::Storage(_) => false,
            _ => false,
        },
        (PredKind::Gt(a, b), false) => {
            matches!(&a.kind, ValKind::Storage(Slot::Mapping { key, .. }) if key.has_caller())
                && b.is_zero_const()
        }
        (PredKind::Lt(a, b), false) => {
            a.is_zero_const()
                && matches!(&b.kind, ValKind::Storage(Slot::Mapping { key, .. }) if key.has_caller())
        }
        _ => false,
    }
}

fn is_authority_address_const(v: &Val) -> bool {
    let ValKind::Const(w, width) = &v.kind else {
        return false;
    };
    let width_ok = (15..=20).contains(width) || (*width == 32 && w[..12].iter().all(|&b| b == 0));
    width_ok && w[12..].iter().any(|&b| b != 0)
}

fn slot_is_resolution_state(slot: &Slot, cond_arg: u64, den_base: Option<u64>) -> bool {
    match slot {
        Slot::Mapping { base, key, .. } => {
            key.is_arg(cond_arg)
                || den_base.is_some_and(|b| *base == Some(b))
                || base.is_some_and(|b| den_base == Some(b))
        }
        Slot::Static(s) => den_base.is_some_and(|b| b == *s),
        Slot::Dynamic => false,
    }
}

fn pred_implies_finality_zero(
    pred: &Pred,
    cond_arg: u64,
    den_base: Option<u64>,
    written_slots: &BTreeSet<String>,
) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_finality_zero(a, cond_arg, den_base, written_slots)
            || pred_implies_finality_zero(b, cond_arg, den_base, written_slots);
    }
    let check_storage = |v: &Val| -> bool {
        matches!(&v.kind, ValKind::Storage(slot)
            if slot_is_resolution_state(slot, cond_arg, den_base)
                || written_slots.contains(&slot.key()))
    };
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), false) => check_storage(inner),
        (PredKind::Eq(a, b), false) => {
            (check_storage(a) && b.is_zero_const()) || (check_storage(b) && a.is_zero_const())
        }
        _ => false,
    }
}

fn pred_implies_resolved_active(pred: &Pred, cond_arg: u64, den_base: Option<u64>) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_resolved_active(a, cond_arg, den_base)
            || pred_implies_resolved_active(b, cond_arg, den_base);
    }
    let check_storage = |v: &Val| -> bool {
        matches!(&v.kind, ValKind::Storage(slot)
            if slot_is_resolution_state(slot, cond_arg, den_base))
    };
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), true) => check_storage(inner),
        (PredKind::Gt(a, b), false) => check_storage(a) && b.is_zero_const(),
        (PredKind::Lt(a, b), false) => a.is_zero_const() && check_storage(b),
        (PredKind::Eq(a, b), false) => {
            (check_storage(a) && matches!(&b.kind, ValKind::Const(w, _) if !word_is_zero(w)))
                || (check_storage(b) && matches!(&a.kind, ValKind::Const(w, _) if !word_is_zero(w)))
        }
        _ => false,
    }
}

fn pred_implies_positive(pred: &Pred, den_val: &Val) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_positive(a, den_val) || pred_implies_positive(b, den_val);
    }
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), true) => **inner == *den_val,
        (PredKind::Gt(a, b), false) => **a == *den_val && b.is_zero_const(),
        (PredKind::Lt(a, b), false) => a.is_zero_const() && **b == *den_val,
        (PredKind::Eq(a, b), false) => {
            let other = if **a == *den_val {
                Some(&**b)
            } else if **b == *den_val {
                Some(&**a)
            } else {
                None
            };
            other.is_some_and(|o| matches!(&o.kind, ValKind::Const(w, _) if !word_is_zero(w)))
        }
        _ => false,
    }
}

fn val_eq_loose(a: &Val, b: &Val) -> bool {
    match (&a.kind, &b.kind) {
        (ValKind::Const(wa, _), ValKind::Const(wb, _)) => wa == wb,
        _ => a == b,
    }
}

fn pred_implies_le_const(pred: &Pred, num: &Val, den: &Val) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_le_const(a, num, den) || pred_implies_le_const(b, num, den);
    }
    match (&pred.kind, pred.neg) {
        // NOT(num > den) => num <= den
        (PredKind::Gt(a, b), true) => val_eq_loose(a, num) && val_eq_loose(b, den),
        // NOT(den < num) => num <= den
        (PredKind::Lt(a, b), true) => val_eq_loose(a, den) && val_eq_loose(b, num),
        // Strict variants also imply <= den.
        (PredKind::Lt(a, b), false) => val_eq_loose(a, num) && val_eq_loose(b, den),
        (PredKind::Gt(a, b), false) => val_eq_loose(a, den) && val_eq_loose(b, num),
        _ => false,
    }
}

fn pred_implies_transient_zero(pred: &Pred, slot: &Slot) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_transient_zero(a, slot) || pred_implies_transient_zero(b, slot);
    }
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), false) => {
            matches!(&inner.kind, ValKind::Transient(s) if s == slot)
        }
        (PredKind::Eq(a, b), false) => {
            (matches!(&a.kind, ValKind::Transient(s) if s == slot) && b.is_zero_const())
                || (matches!(&b.kind, ValKind::Transient(s) if s == slot) && a.is_zero_const())
        }
        _ => false,
    }
}

fn pred_implies_storage_neq_const(pred: &Pred, slot: &Slot, enter: &Val) -> bool {
    let enter_word = enter.const_word_ref();
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_storage_neq_const(a, slot, enter)
            || pred_implies_storage_neq_const(b, slot, enter);
    }
    let is_slot = |v: &Val| matches!(&v.kind, ValKind::Storage(s) if s == slot);
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), false) => {
            is_slot(inner) && enter_word.is_some_and(|w| !word_is_zero(w))
        }
        (PredKind::Eq(a, b), false) => {
            // Slot == c implies slot != enter when c != enter.
            let pair_ok = |s: &Val, c: &Val| {
                is_slot(s)
                    && c.const_word_ref()
                        .is_some_and(|cw| enter_word.is_some_and(|ew| cw != ew))
            };
            pair_ok(a, b) || pair_ok(b, a)
        }
        (PredKind::Eq(a, b), true) => {
            // Slot != enter is exactly the guard we need.
            let pair_ok = |s: &Val, c: &Val| {
                is_slot(s)
                    && c.const_word_ref()
                        .is_some_and(|cw| enter_word.is_some_and(|ew| cw == ew))
            };
            pair_ok(a, b) || pair_ok(b, a)
        }
        _ => false,
    }
}

fn pred_val_mentions_call_success(v: &Val, call_id: u32) -> bool {
    match &v.kind {
        ValKind::CallSuccess(id) => *id == call_id,
        ValKind::Add { lhs, rhs, .. } | ValKind::Sub { lhs, rhs, .. } => {
            pred_val_mentions_call_success(lhs, call_id)
                || pred_val_mentions_call_success(rhs, call_id)
        }
        _ => false,
    }
}

fn pred_implies_call_success(pred: &Pred, call_id: u32) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_call_success(a, call_id) || pred_implies_call_success(b, call_id);
    }
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), true) => pred_val_mentions_call_success(inner, call_id),
        (PredKind::Eq(a, b), false) => {
            (pred_val_mentions_call_success(a, call_id)
                && matches!(&b.kind, ValKind::Const(w, _) if !word_is_zero(w)))
                || (pred_val_mentions_call_success(b, call_id)
                    && matches!(&a.kind, ValKind::Const(w, _) if !word_is_zero(w)))
        }
        _ => false,
    }
}

fn pred_implies_collateral_guard(pred: &Pred) -> bool {
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_collateral_guard(a) || pred_implies_collateral_guard(b);
    }
    // The compared operand must be the caller-supplied amount, not an
    // arbitrary/zero constant (which would make `msg.value > 0` look safe).
    let is_amount = |v: &Val| matches!(v.kind, ValKind::CalldataWord(_));
    match (&pred.kind, pred.neg) {
        // not(callvalue < amount) => callvalue >= amount
        (PredKind::Lt(a, b), true) => matches!(a.kind, ValKind::CallValue) && is_amount(b),
        // callvalue > amount
        (PredKind::Gt(a, b), false) => matches!(a.kind, ValKind::CallValue) && is_amount(b),
        // amount < callvalue => callvalue > amount
        (PredKind::Lt(a, b), false) => is_amount(a) && matches!(b.kind, ValKind::CallValue),
        // not(amount > callvalue) => callvalue >= amount
        (PredKind::Gt(a, b), true) => is_amount(a) && matches!(b.kind, ValKind::CallValue),
        // callvalue == amount
        (PredKind::Eq(a, b), false) => {
            (matches!(a.kind, ValKind::CallValue) && is_amount(b))
                || (matches!(b.kind, ValKind::CallValue) && is_amount(a))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Function roster
// ---------------------------------------------------------------------------

fn known_selectors() -> Vec<([u8; 4], &'static str)> {
    vec![
        (selector(SIG_REPORT_PAYOUTS), "reportPayouts"),
        (selector(SIG_RESOLVE_MARKET), "resolveMarket"),
        (selector(SIG_REDEEM_POSITIONS), "redeemPositions"),
        (selector(SIG_SPLIT_POSITION), "splitPosition"),
        (selector(SIG_MERGE_POSITION), "mergePositions"),
        (selector(SIG_PAYOUT_DENOMINATOR), "payoutDenominator"),
        (selector(SIG_TRANSFER), "transfer"),
        (selector(SIG_TRANSFER_FROM), "transferFrom"),
        (selector(SIG_CLAIM_WINNINGS), "claimWinnings"),
        (selector(SIG_BALANCE_OF), "balanceOf"),
    ]
}

// ---------------------------------------------------------------------------
// Symbolic block execution
// ---------------------------------------------------------------------------

const MAX_STACK: usize = 64;
const MAX_MEM_ENTRIES: usize = 128;
const MAX_EXPR_DEPTH: u8 = 4;

struct Budget {
    remaining: usize,
}

impl Budget {
    fn step(&mut self) -> bool {
        if self.remaining == 0 {
            false
        } else {
            self.remaining -= 1;
            true
        }
    }
}

#[derive(Debug, Clone)]
enum EffectKind {
    SStore {
        slot: Slot,
        value: Val,
    },
    SLoad {
        slot: Slot,
    },
    TLoad {
        slot: Slot,
    },
    TStore {
        slot: Slot,
        value: Val,
    },
    ExternalCall {
        call_id: u32,
        selector: Option<[u8; 4]>,
        has_value: bool,
    },
    Revert,
    Return,
}

#[derive(Debug, Clone)]
struct Effect {
    block_pc: usize,
    pc: usize,
    kind: EffectKind,
}

#[derive(Debug, Clone)]
struct BlockExec {
    stack_out: Vec<Val>,
    effects: Vec<Effect>,
    cond: Option<Val>,
}

struct ExecCtx<'a> {
    insns: &'a [Insn],
    budget: &'a mut Budget,
    transfer_sel: [u8; 4],
    transfer_from_sel: [u8; 4],
}

struct Runner<'c, 'a> {
    ctx: &'c mut ExecCtx<'a>,
    block_pc: usize,
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    effects: Vec<Effect>,
    recent_selector: Option<[u8; 4]>,
    underflow: u32,
    cond: Option<Val>,
    stopped: bool,
}

impl<'c, 'a> Runner<'c, 'a> {
    fn pop(&mut self) -> Val {
        if let Some(v) = self.stack.pop() {
            v
        } else {
            let id = (self.block_pc as u32)
                .wrapping_mul(257)
                .wrapping_add(self.underflow);
            self.underflow = self.underflow.wrapping_add(1);
            Val::other(id)
        }
    }

    fn push(&mut self, v: Val) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(v);
    }

    fn peek(&self) -> Option<&Val> {
        self.stack.last()
    }

    fn pop_slot(&mut self) -> Slot {
        let v = self.pop();
        self.val_to_slot(&v)
    }

    fn val_to_slot(&self, v: &Val) -> Slot {
        match &v.kind {
            ValKind::Const(w, _) => {
                if w[..24].iter().all(|&b| b == 0) {
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(&w[24..]);
                    Slot::Static(u64::from_be_bytes(buf))
                } else {
                    Slot::Dynamic
                }
            }
            ValKind::StorageSlot(s) => s.clone(),
            ValKind::Hash(h) => Slot::Mapping {
                base: None,
                key: KeyInfo::Hash {
                    has_caller: h.has_caller,
                    has_origin: h.has_origin,
                    arg: h.arg,
                },
                order: MapOrder::KeyFirst,
            },
            _ => Slot::Dynamic,
        }
    }

    fn val_key_info(&self, v: &Val) -> KeyInfo {
        match &v.kind {
            ValKind::Caller => KeyInfo::Caller,
            ValKind::Origin => KeyInfo::Origin,
            ValKind::CalldataWord(off) => KeyInfo::Arg(*off),
            ValKind::Const(w, _) => KeyInfo::Const(*w),
            ValKind::Hash(h) => KeyInfo::Hash {
                has_caller: h.has_caller,
                has_origin: h.has_origin,
                arg: h.arg,
            },
            ValKind::StorageSlot(Slot::Mapping { key, .. }) => key.clone(),
            _ => KeyInfo::Other,
        }
    }

    fn hash_from_vals(&self, values: &[Val]) -> HashInfo {
        let mut h = HashInfo {
            has_caller: false,
            has_origin: false,
            arg: None,
        };
        for v in values {
            match &v.kind {
                ValKind::Caller => h.has_caller = true,
                ValKind::Origin => h.has_origin = true,
                ValKind::CalldataWord(off) => {
                    if h.arg.is_none() {
                        h.arg = Some(*off);
                    }
                }
                ValKind::Hash(inner) => {
                    h.has_caller |= inner.has_caller;
                    h.has_origin |= inner.has_origin;
                    if h.arg.is_none() {
                        h.arg = inner.arg;
                    }
                }
                _ => {}
            }
        }
        h
    }

    fn small_slot_const(v: &Val) -> Option<u64> {
        match &v.kind {
            ValKind::Const(w, _) => {
                if w[..30].iter().all(|&b| b == 0) {
                    Some(u16::from_be_bytes([w[30], w[31]]) as u64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn do_keccak(&mut self, offset: &Val, size: &Val) -> Val {
        let off = offset.as_u64();
        let sz = size.as_u64();
        let vals: Vec<Val> = if let (Some(off), Some(sz)) = (off, sz) {
            if off <= 0x1000 && sz > 0 && sz <= 0x100 && sz % 0x20 == 0 {
                let mut out = Vec::new();
                for k in 0..(sz / 0x20) {
                    let key = off + 0x20 * k;
                    let v = self
                        .mem
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| Val::other(0x4000_0000u32.wrapping_add(key as u32)));
                    out.push(v);
                }
                out
            } else {
                vec![]
            }
        } else {
            vec![]
        };
        if vals.len() == 2 {
            let s0 = Self::small_slot_const(&vals[0]);
            let s1 = Self::small_slot_const(&vals[1]);
            match (s0, s1) {
                (Some(slot), None) => Val {
                    kind: ValKind::StorageSlot(Slot::Mapping {
                        base: Some(slot),
                        key: self.val_key_info(&vals[1]),
                        order: MapOrder::SlotFirst,
                    }),
                    add_derived: false,
                    sub_derived: false,
                },
                (None, Some(slot)) => Val {
                    kind: ValKind::StorageSlot(Slot::Mapping {
                        base: Some(slot),
                        key: self.val_key_info(&vals[0]),
                        order: MapOrder::KeyFirst,
                    }),
                    add_derived: false,
                    sub_derived: false,
                },
                (None, None) => {
                    let h = self.hash_from_vals(&vals);
                    Val {
                        kind: ValKind::Hash(h),
                        add_derived: false,
                        sub_derived: false,
                    }
                }
                (Some(_), Some(_)) => {
                    let h = self.hash_from_vals(&vals);
                    Val {
                        kind: ValKind::StorageSlot(Slot::Mapping {
                            base: s1,
                            key: self.val_key_info(&vals[0]),
                            order: MapOrder::KeyFirst,
                        }),
                        add_derived: false,
                        sub_derived: h.has_caller || h.has_origin || h.arg.is_some(),
                    }
                }
            }
        } else {
            let h = self.hash_from_vals(&vals);
            Val {
                kind: ValKind::Hash(h),
                add_derived: false,
                sub_derived: false,
            }
        }
    }

    fn exec(&mut self, block: &Block) {
        let insns = self.ctx.insns;
        for insn in &insns[block.insn_start..block.insn_end] {
            if !self.ctx.budget.step() || self.stopped {
                break;
            }
            let op = insn.op;
            match op {
                0x5f => self.push(Val::const_word([0u8; 32], 0)),
                0x60..=0x7f => {
                    if op == 0x63 && insn.imm.len() == 4 {
                        self.recent_selector =
                            Some([insn.imm[0], insn.imm[1], insn.imm[2], insn.imm[3]]);
                    }
                    self.push(Val::from_push(&insn.imm));
                }
                0x80..=0x8f => {
                    let depth = (op - 0x80) as usize;
                    let len = self.stack.len();
                    if len > depth {
                        let v = self.stack[len - 1 - depth].clone();
                        self.push(v);
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32)
                                .wrapping_mul(31)
                                .wrapping_add(depth as u32),
                        ));
                    }
                }
                0x90..=0x9f => {
                    let depth = (op - 0x90 + 1) as usize;
                    let len = self.stack.len();
                    if len > depth {
                        self.stack.swap(len - 1, len - 1 - depth);
                    }
                }
                0x50 => {
                    let _ = self.pop();
                }
                0x30 => self.push(Val {
                    kind: ValKind::Address,
                    add_derived: false,
                    sub_derived: false,
                }),
                0x32 => self.push(Val {
                    kind: ValKind::Origin,
                    add_derived: false,
                    sub_derived: false,
                }),
                0x33 => self.push(Val {
                    kind: ValKind::Caller,
                    add_derived: false,
                    sub_derived: false,
                }),
                0x34 => self.push(Val {
                    kind: ValKind::CallValue,
                    add_derived: false,
                    sub_derived: false,
                }),
                0x5a => self.push(Val::other(
                    (self.block_pc as u32).wrapping_mul(211).wrapping_add(9),
                )),
                0x35 => {
                    let off = self.pop();
                    if let Some(o) = off.as_u64() {
                        self.push(Val {
                            kind: ValKind::CalldataWord(o),
                            add_derived: false,
                            sub_derived: false,
                        });
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32).wrapping_mul(131).wrapping_add(1),
                        ));
                    }
                }
                0x36 => self.push(Val {
                    kind: ValKind::CallDataSize,
                    add_derived: false,
                    sub_derived: false,
                }),
                0x1c => {
                    let shift = self.pop();
                    let value = self.pop();
                    if shift.as_u64() == Some(224) && matches!(value.kind, ValKind::CalldataWord(0))
                    {
                        self.push(Val {
                            kind: ValKind::Selector,
                            add_derived: false,
                            sub_derived: false,
                        });
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32).wrapping_mul(149).wrapping_add(2),
                        ));
                    }
                }
                0x04 => {
                    let a = self.pop();
                    let b = self.pop();
                    let div_224 = Val::const_word(
                        {
                            let mut w = [0u8; 32];
                            w[0] = 1;
                            w
                        },
                        29,
                    );
                    if (a == div_224 && matches!(b.kind, ValKind::CalldataWord(0)))
                        || (b == div_224 && matches!(a.kind, ValKind::CalldataWord(0)))
                    {
                        self.push(Val {
                            kind: ValKind::Selector,
                            add_derived: false,
                            sub_derived: false,
                        });
                    } else if let (Some(x), Some(y)) = (a.const_word_ref(), b.const_word_ref()) {
                        if word_is_zero(y) {
                            self.push(Val::const_word([0u8; 32], 1));
                        } else {
                            self.push(Val::other(
                                (self.block_pc as u32).wrapping_mul(163).wrapping_add(3),
                            ));
                        }
                        let _ = x;
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32).wrapping_mul(163).wrapping_add(3),
                        ));
                    }
                }
                0x01 => {
                    let a = self.pop();
                    let b = self.pop();
                    let add = a.add_derived || b.add_derived;
                    let sub = a.sub_derived || b.sub_derived;
                    if let (Some(x), Some(y)) = (a.const_word_ref(), b.const_word_ref()) {
                        self.push(Val::const_word(word_add(x, y), 1));
                    } else {
                        let depth = a.depth().max(b.depth()).saturating_add(1);
                        if depth <= MAX_EXPR_DEPTH {
                            self.push(Val {
                                kind: ValKind::Add {
                                    lhs: Box::new(a),
                                    rhs: Box::new(b),
                                    depth,
                                },
                                add_derived: true,
                                sub_derived: sub,
                            });
                        } else {
                            self.push(Val::other_flags(
                                (self.block_pc as u32).wrapping_mul(173).wrapping_add(4),
                                true,
                                sub,
                            ));
                        }
                    }
                    let _ = add;
                }
                0x03 => {
                    let a = self.pop();
                    let b = self.pop();
                    let add = a.add_derived || b.add_derived;
                    if let (Some(x), Some(y)) = (a.const_word_ref(), b.const_word_ref()) {
                        self.push(Val::const_word(word_sub(x, y), 1));
                    } else {
                        let depth = a.depth().max(b.depth()).saturating_add(1);
                        if depth <= MAX_EXPR_DEPTH {
                            self.push(Val {
                                kind: ValKind::Sub {
                                    lhs: Box::new(a),
                                    rhs: Box::new(b),
                                    depth,
                                },
                                add_derived: add,
                                sub_derived: true,
                            });
                        } else {
                            self.push(Val::other_flags(
                                (self.block_pc as u32).wrapping_mul(179).wrapping_add(5),
                                add,
                                true,
                            ));
                        }
                    }
                }
                0x02 | 0x06 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1a => {
                    let a = self.pop();
                    let b = self.pop();
                    let add = a.add_derived || b.add_derived;
                    let sub = a.sub_derived || b.sub_derived;
                    if let (Some(x), Some(y)) = (a.const_word_ref(), b.const_word_ref()) {
                        let w = match op {
                            0x02 => {
                                let ax = a.as_u64().unwrap_or(0);
                                let by = b.as_u64().unwrap_or(0);
                                word_from_u64(ax.wrapping_mul(by))
                            }
                            0x16 => {
                                let mut out = [0u8; 32];
                                for i in 0..32 {
                                    out[i] = x[i] & y[i];
                                }
                                out
                            }
                            0x17 => {
                                let mut out = [0u8; 32];
                                for i in 0..32 {
                                    out[i] = x[i] | y[i];
                                }
                                out
                            }
                            0x18 => {
                                let mut out = [0u8; 32];
                                for i in 0..32 {
                                    out[i] = x[i] ^ y[i];
                                }
                                out
                            }
                            0x1b => {
                                let sh = a.as_u64().unwrap_or(0).min(255) as usize;
                                let v = b.as_u64().unwrap_or(0);
                                if sh < 64 {
                                    word_from_u64(v.wrapping_shl(sh as u32))
                                } else {
                                    [0u8; 32]
                                }
                            }
                            0x1a => [0u8; 32],
                            _ => [0u8; 32],
                        };
                        self.push(Val::const_word(w, 1));
                    } else {
                        self.push(Val::other_flags(
                            (self.block_pc as u32)
                                .wrapping_mul(191)
                                .wrapping_add(op as u32),
                            add,
                            sub,
                        ));
                    }
                }
                0x14 | 0x10 | 0x11 => {
                    let a = self.pop();
                    let b = self.pop();
                    if let (Some(x), Some(y)) = (a.const_word_ref(), b.const_word_ref()) {
                        let eq = x == y;
                        let lt = x < y;
                        let gt = x > y;
                        let res = match op {
                            0x14 => eq,
                            0x10 => lt,
                            _ => gt,
                        };
                        self.push(if res {
                            Val::const_u64(1)
                        } else {
                            Val::const_u64(0)
                        });
                    } else {
                        let p = match op {
                            0x14 => Pred::eq(a, b),
                            0x10 => Pred::lt(a, b),
                            _ => Pred::gt(a, b),
                        };
                        self.push(Val {
                            kind: ValKind::Pred(p),
                            add_derived: false,
                            sub_derived: false,
                        });
                    }
                }
                0x15 => {
                    let a = self.pop();
                    match &a.kind {
                        ValKind::Pred(p) => {
                            let mut q = p.clone();
                            q.neg = !q.neg;
                            self.push(Val {
                                kind: ValKind::Pred(q),
                                add_derived: false,
                                sub_derived: false,
                            });
                        }
                        ValKind::Const(w, _) => {
                            self.push(Val::const_u64(if word_is_zero(w) { 1 } else { 0 }));
                        }
                        _ => {
                            self.push(Val {
                                kind: ValKind::Pred(Pred::zero(a)),
                                add_derived: false,
                                sub_derived: false,
                            });
                        }
                    }
                }
                0x19 => {
                    let a = self.pop();
                    if let Some(w) = a.const_word_ref() {
                        let mut out = [0u8; 32];
                        for i in 0..32 {
                            out[i] = !w[i];
                        }
                        self.push(Val::const_word(out, 32));
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32).wrapping_mul(193).wrapping_add(6),
                        ));
                    }
                }
                0x52 => {
                    let offset = self.pop();
                    let value = self.pop();
                    if let Some(off) = offset.as_u64()
                        && off <= 0x1000
                    {
                        if self.mem.len() >= MAX_MEM_ENTRIES {
                            self.mem.clear();
                        }
                        self.mem.insert(off, value);
                    }
                }
                0x53 => {
                    let offset = self.pop();
                    let value = self.pop();
                    if let Some(off) = offset.as_u64()
                        && off <= 0x1000
                    {
                        if self.mem.len() >= MAX_MEM_ENTRIES {
                            self.mem.clear();
                        }
                        self.mem.insert(off, value);
                    }
                }
                0x51 => {
                    let offset = self.pop();
                    if let Some(off) = offset.as_u64()
                        && let Some(v) = self.mem.get(&off).cloned()
                    {
                        self.push(v);
                    } else {
                        self.push(Val::other(
                            (self.block_pc as u32).wrapping_mul(197).wrapping_add(7),
                        ));
                    }
                }
                0x20 => {
                    let offset = self.pop();
                    let size = self.pop();
                    let v = self.do_keccak(&offset, &size);
                    self.push(v);
                }
                0x54 => {
                    let slot = self.pop_slot();
                    let val = Val {
                        kind: ValKind::Storage(slot.clone()),
                        add_derived: false,
                        sub_derived: false,
                    };
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::SLoad { slot },
                    });
                    self.push(val);
                }
                0x55 => {
                    let slot = self.pop_slot();
                    let value = self.pop();
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::SStore { slot, value },
                    });
                }
                0x5d => {
                    let slot = self.pop_slot();
                    let value = self.pop();
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::TStore { slot, value },
                    });
                }
                0x5c => {
                    let slot = self.pop_slot();
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::TLoad { slot: slot.clone() },
                    });
                    self.push(Val {
                        kind: ValKind::Transient(slot),
                        add_derived: false,
                        sub_derived: false,
                    });
                }
                0xf1 | 0xf2 | 0xf4 | 0xfa => {
                    let arity = if op == 0xf4 || op == 0xfa { 6 } else { 7 };
                    let mut vals = Vec::with_capacity(arity);
                    for _ in 0..arity {
                        vals.push(self.pop());
                    }
                    // Stack pop order: gas, to, [value], in_off, in_size, out_off, out_size
                    let value = if arity == 7 { vals.get(2) } else { None };
                    let has_value = value.is_some_and(|v| !v.is_zero_const());
                    let selector = self.recent_selector.take();
                    let call_id = insn.pc as u32;
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::ExternalCall {
                            call_id,
                            selector,
                            has_value,
                        },
                    });
                    self.push(Val {
                        kind: ValKind::CallSuccess(call_id),
                        add_derived: false,
                        sub_derived: false,
                    });
                }
                0xf3 => {
                    let _offset = self.pop();
                    let _size = self.pop();
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::Return,
                    });
                    self.stopped = true;
                }
                0xfd | 0xfe => {
                    let _offset = self.pop();
                    let _size = self.pop();
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::Revert,
                    });
                    self.stopped = true;
                }
                0x00 => {
                    self.effects.push(Effect {
                        block_pc: self.block_pc,
                        pc: insn.pc,
                        kind: EffectKind::Return,
                    });
                    self.stopped = true;
                }
                0x56 => {
                    let _dest = self.pop();
                    self.stopped = true;
                }
                0x57 => {
                    let _dest = self.pop();
                    let cond = self.pop();
                    self.cond = Some(cond);
                    self.stopped = true;
                }
                _ => {}
            }
        }
    }
}

fn exec_block<'c, 'a>(block: &Block, entry_stack: &[Val], ctx: &'c mut ExecCtx<'a>) -> BlockExec {
    let mut runner = Runner {
        ctx,
        block_pc: block.start_pc,
        stack: entry_stack.to_vec(),
        mem: BTreeMap::new(),
        effects: Vec::new(),
        recent_selector: None,
        underflow: 0,
        cond: None,
        stopped: false,
    };
    runner.exec(block);
    if runner.stack.len() > MAX_STACK {
        let start = runner.stack.len() - MAX_STACK;
        runner.stack.drain(0..start);
    }
    BlockExec {
        stack_out: runner.stack,
        effects: runner.effects,
        cond: runner.cond,
    }
}

fn canonicalize_val(v: &Val, from_stack: &[Val], to_stack: &[Val]) -> Val {
    let mut out = match &v.kind {
        ValKind::Pred(p) => Val {
            kind: ValKind::Pred(canonicalize_pred(p, from_stack, to_stack)),
            add_derived: v.add_derived,
            sub_derived: v.sub_derived,
        },
        ValKind::Add { lhs, rhs, depth } => Val {
            kind: ValKind::Add {
                lhs: Box::new(canonicalize_val(lhs, from_stack, to_stack)),
                rhs: Box::new(canonicalize_val(rhs, from_stack, to_stack)),
                depth: *depth,
            },
            add_derived: v.add_derived,
            sub_derived: v.sub_derived,
        },
        ValKind::Sub { lhs, rhs, depth } => Val {
            kind: ValKind::Sub {
                lhs: Box::new(canonicalize_val(lhs, from_stack, to_stack)),
                rhs: Box::new(canonicalize_val(rhs, from_stack, to_stack)),
                depth: *depth,
            },
            add_derived: v.add_derived,
            sub_derived: v.sub_derived,
        },
        _ => v.clone(),
    };
    for (from, to) in from_stack.iter().zip(to_stack.iter()) {
        if out == *from {
            out = to.clone();
            break;
        }
    }
    out
}

fn canonicalize_pred(p: &Pred, from_stack: &[Val], to_stack: &[Val]) -> Pred {
    let kind = match &p.kind {
        PredKind::Zero(v) => PredKind::Zero(Box::new(canonicalize_val(v, from_stack, to_stack))),
        PredKind::Eq(a, b) => PredKind::Eq(
            Box::new(canonicalize_val(a, from_stack, to_stack)),
            Box::new(canonicalize_val(b, from_stack, to_stack)),
        ),
        PredKind::Lt(a, b) => PredKind::Lt(
            Box::new(canonicalize_val(a, from_stack, to_stack)),
            Box::new(canonicalize_val(b, from_stack, to_stack)),
        ),
        PredKind::Gt(a, b) => PredKind::Gt(
            Box::new(canonicalize_val(a, from_stack, to_stack)),
            Box::new(canonicalize_val(b, from_stack, to_stack)),
        ),
        PredKind::And(a, b) => PredKind::And(
            Box::new(canonicalize_pred(a, from_stack, to_stack)),
            Box::new(canonicalize_pred(b, from_stack, to_stack)),
        ),
        PredKind::Or(a, b) => PredKind::Or(
            Box::new(canonicalize_pred(a, from_stack, to_stack)),
            Box::new(canonicalize_pred(b, from_stack, to_stack)),
        ),
    };
    Pred { neg: p.neg, kind }
}

fn join_val(a: &Val, b: &Val, id: u32) -> Val {
    if a == b {
        a.clone()
    } else {
        let add = a.add_derived || b.add_derived;
        let sub = a.sub_derived || b.sub_derived;
        // Preserve structural add/sub provenance across loop merges without
        // growing expressions.
        if a.kind == b.kind {
            Val {
                kind: a.kind.clone(),
                add_derived: add,
                sub_derived: sub,
            }
        } else {
            Val::other_flags(id, add, sub)
        }
    }
}

fn join_stack(existing: &mut Vec<Val>, incoming: &[Val], base_id: u32) -> bool {
    if existing.is_empty() {
        existing.extend_from_slice(incoming);
        return true;
    }
    if existing.len() != incoming.len() {
        existing.clear();
        existing.extend_from_slice(incoming);
        return true;
    }
    let mut changed = false;
    for (i, (a, b)) in existing.iter_mut().zip(incoming.iter()).enumerate() {
        let joined = join_val(a, b, base_id.wrapping_add(i as u32));
        if joined != *a {
            *a = joined;
            changed = true;
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// Dispatcher discovery + function analysis
// ---------------------------------------------------------------------------

fn extract_selector_eq(pred: &Pred) -> Option<([u8; 4], bool)> {
    if let PredKind::Eq(a, b) = &pred.kind {
        let pair = [(**a).clone(), (**b).clone()];
        for (x, y) in [
            (pair[0].clone(), pair[1].clone()),
            (pair[1].clone(), pair[0].clone()),
        ] {
            if matches!(x.kind, ValKind::Selector)
                && let ValKind::Const(_, width) = y.kind
                && width == 4
                && let Some(w) = y.const_word_ref()
            {
                return Some(([w[28], w[29], w[30], w[31]], !pred.neg));
            }
        }
    }
    None
}

fn discover_functions(
    insns: &[Insn],
    blocks: &BTreeMap<usize, Block>,
    jumpdests: &BTreeSet<usize>,
    budget: &mut Budget,
) -> BTreeMap<[u8; 4], usize> {
    let known = known_selectors();
    let transfer_sel = selector(SIG_TRANSFER);
    let transfer_from_sel = selector(SIG_TRANSFER_FROM);
    let mut found = BTreeMap::new();
    if !blocks.contains_key(&0) {
        return found;
    }
    let mut entry: BTreeMap<usize, Vec<Val>> = BTreeMap::new();
    entry.insert(0, vec![]);
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut ctx = ExecCtx {
        insns,
        budget,
        transfer_sel,
        transfer_from_sel,
    };
    while let Some(pc) = queue.pop_front() {
        let count = visits.entry(pc).or_insert(0);
        *count += 1;
        if *count > 8 || !blocks.contains_key(&pc) {
            continue;
        }
        let stack_in = entry.get(&pc).cloned().unwrap_or_default();
        let block = &blocks[&pc];
        let out = exec_block(block, &stack_in, &mut ctx);
        let term = &insns[block.insn_end - 1];
        if term.op == 0x57 {
            let cond = out.cond.as_ref().and_then(|v| v.as_pred()).unwrap_or(Pred {
                neg: false,
                kind: PredKind::Zero(Box::new(Val::other(0x6000_0000))),
            });
            let take = static_jump_target(insns, block, jumpdests);
            let fall = next_block_start(blocks, block);
            if let Some((sel, positive)) = extract_selector_eq(&cond)
                && known.iter().any(|(k, _)| *k == sel)
            {
                if positive {
                    if let Some(t) = take {
                        found.insert(sel, t);
                    }
                    // Continue dispatcher on the false/fallthrough edge.
                    if let Some(f) = fall
                        && join_stack(
                            entry.entry(f).or_default(),
                            &out.stack_out,
                            (f as u32).wrapping_mul(41),
                        )
                    {
                        queue.push_back(f);
                    }
                } else if let Some(f) = fall {
                    // EQ ISZERO ... JUMPI style: fallthrough is the match.
                    found.insert(sel, f);
                }
                continue;
            }
            if let Some(t) = take
                && join_stack(
                    entry.entry(t).or_default(),
                    &out.stack_out,
                    (t as u32).wrapping_mul(43),
                )
            {
                queue.push_back(t);
            }
            if let Some(f) = fall
                && join_stack(
                    entry.entry(f).or_default(),
                    &out.stack_out,
                    (f as u32).wrapping_mul(47),
                )
            {
                queue.push_back(f);
            }
        } else {
            for succ in static_successors(blocks, insns, jumpdests, pc) {
                if join_stack(
                    entry.entry(succ).or_default(),
                    &out.stack_out,
                    (succ as u32).wrapping_mul(53),
                ) {
                    queue.push_back(succ);
                }
            }
        }
    }
    found
}

#[derive(Debug, Clone)]
struct FuncEdge {
    from: usize,
    to: usize,
    pred: Option<Pred>,
}

#[derive(Debug, Clone)]
struct FunctionAnalysis {
    selector: [u8; 4],
    name: &'static str,
    entry_pc: usize,
    reachable: BTreeSet<usize>,
    effects: Vec<Effect>,
    edges: Vec<FuncEdge>,
    block_effects: BTreeMap<usize, Vec<Effect>>,
}

fn analyze_function(
    selector_: [u8; 4],
    name: &'static str,
    entry_pc: usize,
    insns: &[Insn],
    blocks: &BTreeMap<usize, Block>,
    jumpdests: &BTreeSet<usize>,
    budget: &mut Budget,
) -> FunctionAnalysis {
    let transfer_sel = selector(SIG_TRANSFER);
    let transfer_from_sel = selector(SIG_TRANSFER_FROM);
    let mut entry_stacks: BTreeMap<usize, Vec<Val>> = BTreeMap::new();
    entry_stacks.insert(entry_pc, vec![]);
    let mut reachable = BTreeSet::new();
    reachable.insert(entry_pc);
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(entry_pc);

    // Fixed-point stack propagation across the CFG (bounded for loops and
    // adversarial code).
    while let Some(pc) = queue.pop_front() {
        let visit = visits.entry(pc).or_insert(0);
        *visit += 1;
        if *visit > 10 || !blocks.contains_key(&pc) {
            continue;
        }
        let stack_in = entry_stacks.get(&pc).cloned().unwrap_or_default();
        let block = &blocks[&pc];
        let mut ctx = ExecCtx {
            insns,
            budget,
            transfer_sel,
            transfer_from_sel,
        };
        let out = exec_block(block, &stack_in, &mut ctx);
        reachable.insert(pc);
        let term = &insns[block.insn_end - 1];
        let succs: Vec<(usize, Option<Pred>)> = if term.op == 0x57 {
            let cond = out.cond.as_ref().and_then(|v| v.as_pred()).unwrap_or(Pred {
                neg: false,
                kind: PredKind::Zero(Box::new(Val::other(0x7000_0000))),
            });
            let mut v = Vec::new();
            if let Some(t) = static_jump_target(insns, block, jumpdests) {
                v.push((t, Some(cond.clone())));
            }
            if let Some(f) = next_block_start(blocks, block) {
                v.push((f, Some(cond.negate())));
            }
            v
        } else {
            static_successors(blocks, insns, jumpdests, pc)
                .into_iter()
                .map(|s| (s, None))
                .collect()
        };
        for (succ, _) in &succs {
            if join_stack(
                entry_stacks.entry(*succ).or_default(),
                &out.stack_out,
                (*succ as u32).wrapping_mul(59),
            ) {
                reachable.insert(*succ);
                queue.push_back(*succ);
            }
        }
    }

    // Final pass gathers effects and branch predicates using the converged
    // entry stacks.
    let mut effects = Vec::new();
    let mut edges = Vec::new();
    let mut block_effects = BTreeMap::new();
    for &pc in &reachable {
        let Some(block) = blocks.get(&pc) else {
            continue;
        };
        let stack_in = entry_stacks.get(&pc).cloned().unwrap_or_default();
        let mut ctx = ExecCtx {
            insns,
            budget,
            transfer_sel,
            transfer_from_sel,
        };
        let out = exec_block(block, &stack_in, &mut ctx);
        for e in &out.effects {
            effects.push(e.clone());
        }
        block_effects.insert(pc, out.effects.clone());
        let term = &insns[block.insn_end - 1];
        if term.op == 0x57 {
            let cond = out.cond.as_ref().and_then(|v| v.as_pred()).unwrap_or(Pred {
                neg: false,
                kind: PredKind::Zero(Box::new(Val::other(0x7000_0000))),
            });
            let mut pushed_const: Option<bool> = None;
            if let ValKind::Const(w, _) = out
                .cond
                .as_ref()
                .map(|v| &v.kind)
                .unwrap_or(&ValKind::Other(0))
            {
                pushed_const = Some(!word_is_zero(w));
            }
            if let Some(t) = static_jump_target(insns, block, jumpdests)
                && pushed_const != Some(false)
            {
                edges.push(FuncEdge {
                    from: pc,
                    to: t,
                    pred: if pushed_const == Some(true) {
                        None
                    } else {
                        let target_stack = entry_stacks.get(&t).cloned().unwrap_or_default();
                        Some(canonicalize_pred(&cond, &out.stack_out, &target_stack))
                    },
                });
            }
            if let Some(f) = next_block_start(blocks, block)
                && pushed_const != Some(true)
            {
                edges.push(FuncEdge {
                    from: pc,
                    to: f,
                    pred: if pushed_const == Some(false) {
                        None
                    } else {
                        let target_stack = entry_stacks.get(&f).cloned().unwrap_or_default();
                        Some(canonicalize_pred(
                            &cond.negate(),
                            &out.stack_out,
                            &target_stack,
                        ))
                    },
                });
            }
        } else {
            for succ in static_successors(blocks, insns, jumpdests, pc) {
                edges.push(FuncEdge {
                    from: pc,
                    to: succ,
                    pred: None,
                });
            }
        }
    }
    effects.sort_by_key(|e| (e.block_pc, e.pc));
    edges.sort_by_key(|e| (e.from, e.to));
    FunctionAnalysis {
        selector: selector_,
        name,
        entry_pc,
        reachable,
        effects,
        edges,
        block_effects,
    }
}

// ---------------------------------------------------------------------------
// Dominance / path checks
// ---------------------------------------------------------------------------

fn block_reachable_without_guard(
    fa: &FunctionAnalysis,
    target_block: usize,
    accept: &dyn Fn(&Pred) -> bool,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(fa.entry_pc);
    queue.push_back(fa.entry_pc);
    if fa.entry_pc == target_block {
        return true;
    }
    while let Some(pc) = queue.pop_front() {
        for e in fa.edges.iter().filter(|e| e.from == pc) {
            if let Some(p) = &e.pred
                && accept(p)
            {
                continue;
            }
            if visited.insert(e.to) {
                if e.to == target_block {
                    return true;
                }
                queue.push_back(e.to);
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct BurnInfo {
    slot_key: String,
    amount: Option<Val>,
    is_zero: bool,
}

fn burn_from_effect(effect: &Effect) -> Option<BurnInfo> {
    let EffectKind::SStore { slot, value } = &effect.kind else {
        return None;
    };
    let mapping_has_caller = matches!(slot, Slot::Mapping { key, .. } if key.has_caller());
    if !mapping_has_caller {
        return None;
    }
    if value.is_zero_const() {
        return Some(BurnInfo {
            slot_key: slot.key(),
            amount: None,
            is_zero: true,
        });
    }
    if let ValKind::Sub { lhs, rhs, .. } = &value.kind {
        // The amount operand is the non-storage side when one side is a
        // storage load (balance) and the other is calldata/value.
        let amount = if matches!(lhs.kind, ValKind::Storage(_)) {
            Some((**rhs).clone())
        } else if matches!(rhs.kind, ValKind::Storage(_)) {
            Some((**lhs).clone())
        } else {
            Some((**rhs).clone())
        };
        return Some(BurnInfo {
            slot_key: slot.key(),
            amount,
            is_zero: false,
        });
    }
    if value.sub_derived {
        return Some(BurnInfo {
            slot_key: slot.key(),
            amount: Some(value.clone()),
            is_zero: false,
        });
    }
    None
}

fn val_mentions_storage_slot(v: &Val, slot_key: &str) -> bool {
    match &v.kind {
        ValKind::Storage(s) => s.key() == slot_key,
        ValKind::Add { lhs, rhs, .. } | ValKind::Sub { lhs, rhs, .. } => {
            val_mentions_storage_slot(lhs, slot_key) || val_mentions_storage_slot(rhs, slot_key)
        }
        _ => false,
    }
}

fn collect_sload_keys(fa: &FunctionAnalysis) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for e in &fa.effects {
        if let EffectKind::SLoad { slot } = &e.kind {
            keys.insert(slot.key());
        }
    }
    keys
}

fn burn_is_valid(
    effect: &Effect,
    burn: &BurnInfo,
    allowed_bases: Option<&BTreeSet<u64>>,
    sload_keys: &BTreeSet<String>,
    zero_needs_evidence: bool,
) -> bool {
    let EffectKind::SStore { slot, value } = &effect.kind else {
        return false;
    };
    if let Some(bases) = allowed_bases
        && !bases.is_empty()
        && let Slot::Mapping {
            base: Some(base), ..
        } = slot
        && !bases.contains(base)
    {
        return false;
    }
    if !burn.is_zero {
        let tied = match &value.kind {
            ValKind::Sub { lhs, rhs, .. } => {
                val_mentions_storage_slot(lhs, &burn.slot_key)
                    || val_mentions_storage_slot(rhs, &burn.slot_key)
            }
            _ => false,
        };
        if !tied && !sload_keys.contains(&burn.slot_key) {
            return false;
        }
    } else if zero_needs_evidence {
        let in_sload = sload_keys.contains(&burn.slot_key);
        let in_bases = allowed_bases.is_some_and(
            |bases| matches!(slot, Slot::Mapping { base: Some(b), .. } if bases.contains(b)),
        );
        if !in_sload && !in_bases {
            return false;
        }
    }
    true
}

fn is_payout_call(effect: &Effect, transfer_sel: [u8; 4]) -> bool {
    matches!(
        &effect.kind,
        EffectKind::ExternalCall {
            selector,
            has_value: true,
            ..
        } if selector.is_none() || *selector == Some(transfer_sel)
    ) || matches!(
        &effect.kind,
        EffectKind::ExternalCall {
            selector: Some(sel),
            has_value: false,
            ..
        } if *sel == transfer_sel
    )
}

fn payout_without_burn_or_lock(
    fa: &FunctionAnalysis,
    transfer_sel: [u8; 4],
    lock_ok: Option<&BTreeSet<(usize, usize)>>,
    allowed_bases: Option<&BTreeSet<u64>>,
    sload_keys: &BTreeSet<String>,
) -> bool {
    // State: (block_pc, burned, lock_written)
    let mut visited: BTreeSet<(usize, bool, bool)> = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((fa.entry_pc, false, false));
    while let Some((pc, mut burned, mut locked)) = queue.pop_front() {
        if !visited.insert((pc, burned, locked)) {
            continue;
        }
        let effects = fa.block_effects.get(&pc);
        if let Some(effects) = effects {
            for e in effects {
                if let Some(b) = burn_from_effect(e)
                    && burn_is_valid(e, &b, allowed_bases, sload_keys, false)
                {
                    burned = true;
                }
                if let Some(lock_effects) = lock_ok
                    && lock_effects.contains(&(pc, e.pc))
                {
                    locked = true;
                }
                if is_payout_call(e, transfer_sel) && !burned && !locked {
                    return true;
                }
            }
        }
        for edge in fa.edges.iter().filter(|e| e.from == pc) {
            queue.push_back((edge.to, burned, locked));
        }
    }
    false
}

fn pred_implies_transient_neq_const(pred: &Pred, slot: &Slot, enter: &Val) -> bool {
    let enter_word = enter.const_word_ref();
    if !pred.neg
        && let PredKind::And(a, b) = &pred.kind
    {
        return pred_implies_transient_neq_const(a, slot, enter)
            || pred_implies_transient_neq_const(b, slot, enter);
    }
    let is_slot = |v: &Val| matches!(&v.kind, ValKind::Transient(s) if s == slot);
    match (&pred.kind, pred.neg) {
        (PredKind::Zero(inner), false) => {
            is_slot(inner) && enter_word.is_some_and(|w| !word_is_zero(w))
        }
        (PredKind::Eq(a, b), false) => {
            let pair_ok = |s: &Val, c: &Val| {
                is_slot(s)
                    && c.const_word_ref()
                        .is_some_and(|cw| enter_word.is_some_and(|ew| cw != ew))
            };
            pair_ok(a, b) || pair_ok(b, a)
        }
        (PredKind::Eq(a, b), true) => {
            let pair_ok = |s: &Val, c: &Val| {
                is_slot(s)
                    && c.const_word_ref()
                        .is_some_and(|cw| enter_word.is_some_and(|ew| cw == ew))
            };
            pair_ok(a, b) || pair_ok(b, a)
        }
        _ => false,
    }
}

fn has_valid_reentrancy_lock(
    fa: &FunctionAnalysis,
    transfer_sel: [u8; 4],
    _cond_arg: u64,
    _den_base: Option<u64>,
) -> BTreeSet<(usize, usize)> {
    let mut lock_effects = BTreeSet::new();
    // Candidate persistent/transient lock acquisitions: static slot written
    // nonzero, guarded by a dominating initial-state check, and later released.
    for e in &fa.effects {
        let (slot, value, transient) = match &e.kind {
            EffectKind::SStore { slot, value } => (slot, value, false),
            EffectKind::TStore { slot, value } => (slot, value, true),
            _ => continue,
        };
        if !matches!(slot, Slot::Static(_)) || value.is_zero_const() {
            continue;
        }
        let lock_slot = slot.clone();
        let guard_ok = if transient {
            block_reachable_without_guard(fa, e.block_pc, &|p| {
                pred_implies_transient_neq_const(p, &lock_slot, value)
            })
        } else {
            block_reachable_without_guard(fa, e.block_pc, &|p| {
                pred_implies_storage_neq_const(p, &lock_slot, value)
            })
        };
        if guard_ok {
            continue;
        }
        // A real lock must be released (written back to a different value)
        // after acquisition; write-only / never-reset slots are decoys.
        let released = fa.effects.iter().any(|later| {
            if later.block_pc < e.block_pc || (later.block_pc == e.block_pc && later.pc <= e.pc) {
                return false;
            }
            match (&later.kind, transient) {
                (
                    EffectKind::SStore {
                        slot: s2,
                        value: v2,
                    },
                    false,
                ) => *s2 == lock_slot && !val_eq_loose(v2, value),
                (
                    EffectKind::TStore {
                        slot: s2,
                        value: v2,
                    },
                    true,
                ) => *s2 == lock_slot && !val_eq_loose(v2, value),
                _ => false,
            }
        });
        if !released {
            continue;
        }
        lock_effects.insert((e.block_pc, e.pc));
    }
    if lock_effects.is_empty() {
        return lock_effects;
    }
    // Verify payout cannot be reached before lock acquisition, respecting
    // instruction order within a block.
    let mut visited: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((fa.entry_pc, false));
    let mut ok = true;
    while let Some((pc, mut locked)) = queue.pop_front() {
        if !visited.insert((pc, locked)) {
            continue;
        }
        if let Some(effects) = fa.block_effects.get(&pc) {
            for e in effects {
                if lock_effects.contains(&(pc, e.pc)) {
                    locked = true;
                }
                if is_payout_call(e, transfer_sel) && !locked {
                    ok = false;
                }
            }
        }
        for edge in fa.edges.iter().filter(|e| e.from == pc) {
            queue.push_back((edge.to, locked));
        }
    }
    if ok { lock_effects } else { BTreeSet::new() }
}

// ---------------------------------------------------------------------------
// Four detectors
// ---------------------------------------------------------------------------

fn getter_denominator_base(functions: &[FunctionAnalysis], den_selector: [u8; 4]) -> Option<u64> {
    let f = functions.iter().find(|f| f.selector == den_selector)?;
    for e in &f.effects {
        if let EffectKind::SLoad {
            slot: Slot::Mapping { base: Some(b), .. },
        } = &e.kind
        {
            return Some(*b);
        }
    }
    None
}

fn getter_mapping_bases(functions: &[FunctionAnalysis], sel: [u8; 4]) -> BTreeSet<u64> {
    let mut bases = BTreeSet::new();
    if let Some(f) = functions.iter().find(|f| f.selector == sel) {
        for e in &f.effects {
            if let EffectKind::SLoad {
                slot: Slot::Mapping { base: Some(b), .. },
            } = &e.kind
            {
                bases.insert(*b);
            }
        }
    }
    bases
}

fn resolution_slot_writes(fa: &FunctionAnalysis) -> (BTreeSet<String>, Option<(Slot, Val)>) {
    let mut written = BTreeSet::new();
    let mut first_candidate: Option<(Slot, Val)> = None;
    for e in &fa.effects {
        if let EffectKind::SStore { slot, value } = &e.kind {
            written.insert(slot.key());
            if first_candidate.is_none() && !matches!(slot, Slot::Dynamic) {
                first_candidate = Some((slot.clone(), value.clone()));
            }
        }
    }
    (written, first_candidate)
}

fn find_denominator_write(
    fa: &FunctionAnalysis,
    den_base: Option<u64>,
    cond_arg: u64,
) -> Option<(usize, Slot, Val)> {
    let mut candidates: Vec<(usize, Slot, Val)> = Vec::new();
    for e in &fa.effects {
        if let EffectKind::SStore { slot, value } = &e.kind {
            let base_match = den_base.is_some()
                && matches!(slot, Slot::Mapping { base, .. } if *base == den_base);
            if base_match {
                candidates.push((e.block_pc, slot.clone(), value.clone()));
            }
        }
    }
    if candidates.is_empty() {
        // Fallback when no getter is deployed: a mapping write keyed by the
        // market/condition id whose value is not a boolean flag.
        for e in &fa.effects {
            if let EffectKind::SStore { slot, value } = &e.kind
                && let Slot::Mapping { key, .. } = slot
                && (key.is_arg(cond_arg) || key.has_caller())
                && !matches!(value.kind, ValKind::Const(_, 1) if value.as_u64() == Some(1) || value.as_u64() == Some(0))
            {
                candidates.push((e.block_pc, slot.clone(), value.clone()));
            }
        }
    }
    candidates.pop()
}

fn detector_unauthenticated_resolution(
    fa: &FunctionAnalysis,
    den_base: Option<u64>,
) -> Option<Finding> {
    if fa.name != "reportPayouts" && fa.name != "resolveMarket" {
        return None;
    }
    let stores: Vec<&Effect> = fa
        .effects
        .iter()
        .filter(|e| matches!(e.kind, EffectKind::SStore { .. }))
        .collect();
    if stores.is_empty() {
        return None;
    }
    let cond_arg = 4u64;
    let (written, _) = resolution_slot_writes(fa);
    let mut reasons = BTreeSet::new();
    for store in &stores {
        if block_reachable_without_guard(fa, store.block_pc, &pred_implies_auth) {
            reasons.insert("missing_dominating_oracle_or_resolver_authorization".to_string());
        }
        if block_reachable_without_guard(fa, store.block_pc, &|p| {
            pred_implies_finality_zero(p, cond_arg, den_base, &written)
        }) {
            reasons.insert("missing_dominating_unresolved_finality_guard".to_string());
        }
    }
    if reasons.is_empty() {
        return None;
    }
    let reasons: Vec<String> = reasons.into_iter().collect();
    let pc = stores[0].pc;
    Some(Finding {
        detector: "UnauthenticatedOrReplayableMarketResolution".to_string(),
        severity: Severity::Critical,
        function: fa.name.to_string(),
        selector: selector_hex(fa.selector),
        pc,
        reasons,
        message: "Market resolution writes are not dominated by both resolver authorization and a single-resolution finality guard".to_string(),
    })
}

fn binary_complement_valid(
    fa: &FunctionAnalysis,
    den_block: usize,
    den_val: &Val,
    num_writes: &[&Effect],
) -> bool {
    for (idx, e) in num_writes.iter().enumerate() {
        let EffectKind::SStore { value, .. } = &e.kind else {
            continue;
        };
        let ValKind::Sub { lhs, rhs, .. } = &value.kind else {
            continue;
        };
        let lhs_is_den = match (lhs.const_word_ref(), den_val.const_word_ref()) {
            (Some(a), Some(b)) => a == b,
            _ => **lhs == *den_val,
        };
        if !lhs_is_den {
            continue;
        }
        let yes = (**rhs).clone();
        let has_yes = num_writes.iter().enumerate().any(|(j, other)| {
            j != idx
                && matches!(&other.kind, EffectKind::SStore { value, .. } if val_eq_loose(value, &yes))
        });
        if !has_yes {
            continue;
        }
        let all_expected = num_writes.iter().all(|other| match &other.kind {
            EffectKind::SStore { value: v, .. } => val_eq_loose(v, &yes) || val_eq_loose(v, value),
            _ => false,
        });
        if !all_expected {
            continue;
        }
        let guard = |p: &Pred| pred_implies_le_const(p, &yes, den_val);
        if block_reachable_without_guard(fa, den_block, &guard) {
            continue;
        }
        if num_writes
            .iter()
            .any(|w| block_reachable_without_guard(fa, w.block_pc, &guard))
        {
            continue;
        }
        return true;
    }
    false
}

fn detector_denominator_mismatch(fa: &FunctionAnalysis, den_base: Option<u64>) -> Option<Finding> {
    if fa.name != "reportPayouts" && fa.name != "resolveMarket" {
        return None;
    }
    let cond_arg = 4u64;
    let (den_block, den_slot, den_val) = find_denominator_write(fa, den_base, cond_arg)?;
    // Identify numerator writes: mapping writes other than the denominator slot.
    let den_key = den_slot.key();
    let num_writes: Vec<&Effect> = fa
        .effects
        .iter()
        .filter(|e| match &e.kind {
            EffectKind::SStore { slot, .. } => {
                slot.key() != den_key && matches!(slot, Slot::Mapping { .. })
            }
            _ => false,
        })
        .collect();

    let mut reasons = BTreeSet::new();

    // 1) denominator > 0 check.
    let const_den = den_val.as_u64();
    let statically_positive = matches!(&den_val.kind, ValKind::Const(w, _) if !word_is_zero(w));
    if !statically_positive {
        if block_reachable_without_guard(fa, den_block, &|p| pred_implies_positive(p, &den_val)) {
            reasons.insert("missing_nonzero_payout_denominator_guard".to_string());
        }
    } else if const_den == Some(0) {
        reasons.insert("zero_payout_denominator".to_string());
    }

    // 2) Sum / individual-ratio validation.
    let num_consts: Option<Vec<u64>> = num_writes
        .iter()
        .map(|e| match &e.kind {
            EffectKind::SStore { value, .. } => value.as_u64(),
            _ => None,
        })
        .collect();
    if let (Some(den_c), Some(nums)) = (const_den, num_consts.as_ref()) {
        let sum: u128 = nums.iter().map(|&n| n as u128).sum();
        let too_high = nums.iter().any(|&n| n > den_c);
        if den_c == 0 || sum != den_c as u128 || too_high {
            reasons.insert("payout_numerators_do_not_match_denominator".to_string());
        }
    } else if matches!(&den_val.kind, ValKind::CalldataWord(_)) {
        reasons.insert("unvalidated_calldata_payout_denominator".to_string());
    } else if matches!(&den_val.kind, ValKind::Const(w, _) if !word_is_zero(w)) {
        // Non-constant numerator(s) against a hardcoded denominator are only
        // safe for a validated binary complement pair: yes <= den and
        // no = den - yes (sum of the two outcomes is exactly den).
        if !binary_complement_valid(fa, den_block, &den_val, &num_writes) {
            reasons.insert("unvalidated_individual_payout_ratio".to_string());
        }
    } else if !den_val.add_derived {
        // Non-constant denominator must be proven accumulated from numerators
        // via ADD (loop merge preserves add_derived provenance).
        reasons.insert("payout_denominator_not_accumulated_from_numerators".to_string());
    } else if !num_writes.is_empty() {
        // Accumulating ADD is present, but reject individual Const numerator
        // > Const denominator even when they are mixed.
        if let Some(den_c) = const_den
            && den_c > 0
        {
            for e in &num_writes {
                if let EffectKind::SStore { value, .. } = &e.kind
                    && let Some(n) = value.as_u64()
                    && n > den_c
                {
                    reasons.insert("unvalidated_individual_payout_ratio".to_string());
                }
            }
        }
    } else {
        reasons.insert("payout_denominator_without_numerator_writes".to_string());
    }

    if reasons.is_empty() {
        return None;
    }
    let reasons: Vec<String> = reasons.into_iter().collect();
    Some(Finding {
        detector: "PayoutDenominatorZeroOrSumMismatch".to_string(),
        severity: Severity::Critical,
        function: fa.name.to_string(),
        selector: selector_hex(fa.selector),
        pc: den_block,
        reasons,
        message: "Payout denominator can be zero or inconsistent with outcome payout numerators"
            .to_string(),
    })
}

fn detector_redeem_double_claim(
    fa: &FunctionAnalysis,
    den_base: Option<u64>,
    balance_bases: &BTreeSet<u64>,
) -> Option<Finding> {
    if fa.name != "redeemPositions" && fa.name != "claimWinnings" {
        return None;
    }
    let transfer_sel = selector(SIG_TRANSFER);
    let has_payout = fa.effects.iter().any(|e| is_payout_call(e, transfer_sel));
    if !has_payout {
        return None;
    }
    let cond_arg = if fa.name == "redeemPositions" {
        0x44u64
    } else {
        4u64
    };
    let mut reasons = BTreeSet::new();

    // Resolved check must dominate every external payout call block.
    let payout_blocks: BTreeSet<usize> = fa
        .effects
        .iter()
        .filter(|e| is_payout_call(e, transfer_sel))
        .map(|e| e.block_pc)
        .collect();
    for b in &payout_blocks {
        if block_reachable_without_guard(fa, *b, &|p| {
            pred_implies_resolved_active(p, cond_arg, den_base)
        }) {
            reasons.insert("missing_dominating_resolved_condition_check".to_string());
        }
    }

    // Persistent outcome-token burn (SSTORE) must precede payout on all paths,
    // or a valid persistent/transient reentrancy lock must do so. TSTORE-only
    // claim flags are transient and cannot prevent cross-transaction replay.
    let lock_effects = has_valid_reentrancy_lock(fa, transfer_sel, cond_arg, den_base);
    let lock_opt = if lock_effects.is_empty() {
        None
    } else {
        Some(&lock_effects)
    };
    let sload_keys = collect_sload_keys(fa);
    let allowed_bases = if balance_bases.is_empty() {
        None
    } else {
        Some(balance_bases)
    };
    let has_valid_burn = fa.effects.iter().any(|e| {
        burn_from_effect(e).is_some_and(|b| burn_is_valid(e, &b, allowed_bases, &sload_keys, false))
    });
    let has_tstore_claim = fa.effects.iter().any(|e| {
        matches!(e.kind, EffectKind::TStore { .. }) && !lock_effects.contains(&(e.block_pc, e.pc))
    });
    let transient_only_claim = !has_valid_burn && has_tstore_claim;
    if payout_without_burn_or_lock(fa, transfer_sel, lock_opt, allowed_bases, &sload_keys) {
        if transient_only_claim {
            reasons.insert("transient_tstore_only_does_not_burn_balance".to_string());
        }
        reasons.insert("missing_persistent_burn_or_reentrancy_lock_before_payout".to_string());
    } else if transient_only_claim {
        reasons.insert("transient_tstore_only_does_not_burn_balance".to_string());
    }

    if reasons.is_empty() {
        let _ = Instant::now();
        return None;
    }
    let reasons: Vec<String> = reasons.into_iter().collect();
    let pc = fa
        .effects
        .iter()
        .find(|e| is_payout_call(e, transfer_sel))
        .map(|e| e.pc)
        .unwrap_or(fa.entry_pc);
    Some(Finding {
        detector: "RedeemPositionsDoubleClaimOrUnresolvedBypass".to_string(),
        severity: Severity::Critical,
        function: fa.name.to_string(),
        selector: selector_hex(fa.selector),
        pc,
        reasons,
        message: "Redemption can pay collateral before resolution or without a persistent outcome-token burn".to_string(),
    })
}

fn is_mint_store(effect: &Effect) -> bool {
    matches!(
        &effect.kind,
        EffectKind::SStore { slot: Slot::Mapping { key, .. }, value }
            if key.has_caller() && !value.is_zero_const()
    )
}

fn block_can_reach(fa: &FunctionAnalysis, from: usize, to: usize) -> bool {
    if from == to {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(from);
    queue.push_back(from);
    while let Some(pc) = queue.pop_front() {
        for edge in fa.edges.iter().filter(|e| e.from == pc) {
            if edge.to == to {
                return true;
            }
            if visited.insert(edge.to) {
                queue.push_back(edge.to);
            }
        }
    }
    false
}

fn has_call_success_guard(fa: &FunctionAnalysis, call_id: u32) -> bool {
    fa.edges.iter().any(|e| {
        e.pred
            .as_ref()
            .is_some_and(|p| pred_implies_call_success(p, call_id))
    })
}

fn detector_split_merge_conservation(fa: &FunctionAnalysis) -> Option<Finding> {
    if fa.name != "splitPosition" && fa.name != "mergePositions" {
        return None;
    }
    let transfer_sel = selector(SIG_TRANSFER);
    let transfer_from_sel = selector(SIG_TRANSFER_FROM);
    let mut reasons = BTreeSet::new();

    if fa.name == "splitPosition" {
        let mints: Vec<&Effect> = fa.effects.iter().filter(|e| is_mint_store(e)).collect();
        if mints.is_empty() {
            return None;
        }
        let mut protected = true;
        for m in &mints {
            // Collateral guard: if collateral is pulled with transferFrom, its
            // return status must be checked and dominate the mint. Only when
            // no transferFrom is involved can CALLVALUE >= amount guard it.
            let mut reachable_without_pull = true;
            let tf_calls: Vec<(usize, u32)> = fa
                .effects
                .iter()
                .filter_map(|e| match &e.kind {
                    EffectKind::ExternalCall {
                        call_id,
                        selector: Some(sel),
                        ..
                    } if *sel == transfer_from_sel => Some((e.block_pc, *call_id)),
                    _ => None,
                })
                .collect();
            let relevant_tf: Vec<(usize, u32)> = tf_calls
                .iter()
                .copied()
                .filter(|(call_block, _)| block_can_reach(fa, *call_block, m.block_pc))
                .collect();
            if !relevant_tf.is_empty() {
                let all_checked = relevant_tf
                    .iter()
                    .all(|(_cb, call_id)| has_call_success_guard(fa, *call_id));
                let any_dominates = relevant_tf.iter().any(|(_cb, call_id)| {
                    !block_reachable_without_guard(fa, m.block_pc, &|p| {
                        pred_implies_call_success(p, *call_id)
                    })
                });
                if all_checked && any_dominates {
                    reachable_without_pull = false;
                }
            } else if !block_reachable_without_guard(fa, m.block_pc, &pred_implies_collateral_guard)
            {
                reachable_without_pull = false;
            }
            if reachable_without_pull {
                protected = false;
            }
        }
        if !protected {
            reasons
                .insert("split_mints_outcome_tokens_without_checked_collateral_pull".to_string());
        }
        let _ = transfer_sel;
    } else {
        // mergePositions: must burn equal amounts across all outcome positions
        // before releasing collateral.
        let release_exists = fa.effects.iter().any(|e| is_payout_call(e, transfer_sel));
        if !release_exists {
            return None;
        }
        let sload_keys = collect_sload_keys(fa);
        let mut violation = false;
        let mut mismatch = false;
        let mut insufficient = false;
        // BFS state: block pc -> burn infos seen so far.
        let mut visited: BTreeSet<(usize, Vec<String>)> = BTreeSet::new();
        let mut queue: VecDeque<(usize, Vec<BurnInfo>)> = VecDeque::new();
        queue.push_back((fa.entry_pc, vec![]));
        let mut state_cap = 0usize;
        while let Some((pc, mut burns)) = queue.pop_front() {
            state_cap += 1;
            if state_cap > 4096 {
                break;
            }
            let signature: Vec<String> = burns
                .iter()
                .map(|b| format!("{}:{:?}:{}", b.slot_key, b.amount, b.is_zero))
                .collect();
            if !visited.insert((pc, signature)) {
                continue;
            }
            if let Some(effects) = fa.block_effects.get(&pc) {
                for e in effects {
                    if let Some(b) = burn_from_effect(e)
                        && burn_is_valid(e, &b, None, &sload_keys, true)
                    {
                        burns.push(b);
                    }
                    if is_payout_call(e, transfer_sel) {
                        let distinct: BTreeSet<&str> =
                            burns.iter().map(|b| b.slot_key.as_str()).collect();
                        if distinct.len() < 2 {
                            insufficient = true;
                            violation = true;
                        } else {
                            let amounts: Vec<Option<Val>> =
                                burns.iter().map(|b| b.amount.clone()).collect();
                            let all_zero = burns.iter().all(|b| b.is_zero);
                            if !all_zero {
                                let first = amounts.first().cloned().flatten();
                                if first.is_none() || amounts.iter().any(|a| *a != first) {
                                    mismatch = true;
                                    violation = true;
                                }
                            }
                        }
                    }
                }
            }
            for edge in fa.edges.iter().filter(|e| e.from == pc) {
                queue.push_back((edge.to, burns.clone()));
            }
        }
        if violation {
            if insufficient {
                reasons.insert(
                    "merge_releases_collateral_without_burning_all_outcome_positions".to_string(),
                );
            }
            if mismatch {
                reasons.insert("merge_burns_unequal_outcome_amounts".to_string());
            }
        }
    }

    if reasons.is_empty() {
        return None;
    }
    let reasons: Vec<String> = reasons.into_iter().collect();
    let pc = fa
        .effects
        .iter()
        .find(|e| {
            matches!(
                e.kind,
                EffectKind::ExternalCall { .. } | EffectKind::SStore { .. }
            )
        })
        .map(|e| e.pc)
        .unwrap_or(fa.entry_pc);
    Some(Finding {
        detector: "SplitMergeCollateralConservationBypass".to_string(),
        severity: Severity::High,
        function: fa.name.to_string(),
        selector: selector_hex(fa.selector),
        pc,
        reasons,
        message: "Split/merge collateral accounting is not conserved across all outcome positions"
            .to_string(),
    })
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

fn analyze(raw_bytecode: &[u8]) -> SecurityReport {
    let (exec, metadata_stripped) = strip_cbor_metadata(raw_bytecode);
    let insns = decode(exec);
    let (blocks, jumpdests) = build_blocks(&insns);
    let mut budget = Budget { remaining: 300_000 };

    let discovered = discover_functions(&insns, &blocks, &jumpdests, &mut budget);
    let names: BTreeMap<[u8; 4], &'static str> = known_selectors().into_iter().collect();

    // Reachable blocks across the whole contract from PC 0 (dead blocks are
    // excluded from analysis and counted for anti-spoofing telemetry).
    let mut contract_reachable = BTreeSet::new();
    if blocks.contains_key(&0) {
        let mut queue = VecDeque::new();
        contract_reachable.insert(0usize);
        queue.push_back(0usize);
        while let Some(pc) = queue.pop_front() {
            for s in static_successors(&blocks, &insns, &jumpdests, pc) {
                if contract_reachable.insert(s) {
                    queue.push_back(s);
                }
            }
        }
    }
    let dead_blocks_ignored = blocks.len().saturating_sub(contract_reachable.len());

    let mut functions: Vec<FunctionAnalysis> = Vec::new();
    let mut sorted_disc: Vec<([u8; 4], usize)> = discovered.into_iter().collect();
    sorted_disc.sort_by_key(|(sel, _)| *sel);
    for (sel, entry) in sorted_disc {
        if !contract_reachable.contains(&entry) {
            continue;
        }
        let Some(name) = names.get(&sel).copied() else {
            continue;
        };
        // Only run detector-relevant functions and getters; still record views.
        let fa = analyze_function(sel, name, entry, &insns, &blocks, &jumpdests, &mut budget);
        functions.push(fa);
    }
    functions.sort_by_key(|f| f.selector);

    let den_selector = selector(SIG_PAYOUT_DENOMINATOR);
    let den_base = getter_denominator_base(&functions, den_selector);
    let balance_bases = getter_mapping_bases(&functions, selector(SIG_BALANCE_OF));

    let mut findings: Vec<Finding> = Vec::new();
    for fa in &functions {
        if let Some(f) = detector_unauthenticated_resolution(fa, den_base) {
            findings.push(f);
        }
        if let Some(f) = detector_denominator_mismatch(fa, den_base) {
            findings.push(f);
        }
        if let Some(f) = detector_redeem_double_claim(fa, den_base, &balance_bases) {
            findings.push(f);
        }
        if let Some(f) = detector_split_merge_conservation(fa) {
            findings.push(f);
        }
    }
    findings.sort_by(|a, b| {
        (
            a.detector.as_str(),
            a.function.as_str(),
            a.pc,
            a.selector.as_str(),
        )
            .cmp(&(
                b.detector.as_str(),
                b.function.as_str(),
                b.pc,
                b.selector.as_str(),
            ))
    });

    let function_reports: Vec<FunctionReport> = functions
        .iter()
        .map(|fa| {
            let fc = findings
                .iter()
                .filter(|f| f.selector == selector_hex(fa.selector))
                .count();
            FunctionReport {
                name: fa.name.to_string(),
                selector: selector_hex(fa.selector),
                entry_pc: fa.entry_pc,
                reachable_blocks: fa.reachable.len(),
                effects: fa.effects.len(),
                findings: fc,
            }
        })
        .collect();

    let mut all_reachable = contract_reachable.clone();
    for fa in &functions {
        all_reachable.extend(fa.reachable.iter().copied());
    }

    SecurityReport {
        schema: "evm-atlas.defi-prediction-market-ctf.v1",
        executable_bytes: exec.len(),
        metadata_stripped,
        reachable_blocks: all_reachable.len(),
        dead_blocks_ignored,
        functions: function_reports,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Bytecode assembly helpers for deterministic fixtures
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push2(&mut self, v: u16) {
        self.code.push(0x61);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push20(&mut self, addr: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&addr);
    }

    fn push_bytes_width(&mut self, bytes: &[u8]) {
        let len = bytes.len().clamp(1, 32);
        self.code.push(0x5f + len as u8);
        let mut padded = vec![0u8; len];
        let start = len - bytes.len().min(len);
        padded[start..].copy_from_slice(&bytes[bytes.len() - bytes.len().min(len)..]);
        self.code.extend_from_slice(&padded);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push_slot(&mut self, slot: u64) {
        if slot <= 0xff {
            self.push1(slot as u8);
        } else if slot <= 0xffff {
            self.push2(slot as u16);
        } else {
            self.push_bytes_width(&slot.to_be_bytes());
        }
    }

    fn push_u64(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes_width(&bytes[first..]);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.code.push(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self.labels.get(&name).unwrap_or_else(|| {
                panic!("undefined fixture label {name}");
            });
            let target = u16::try_from(target).expect("fixture target fits PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }

    fn dispatcher(&mut self, entries: &[([u8; 4], &str)]) {
        self.push1(0x00);
        self.op(0x35); // CALLDATALOAD
        self.push1(0xe0);
        self.op(0x1c); // SHR -> Selector
        for (sel, label) in entries {
            self.op(0x80); // DUP1
            self.push4(*sel);
            self.op(0x14); // EQ
            self.jumpi(label);
        }
        self.push0();
        self.push0();
        self.op(0xfd); // fallback REVERT
    }

    fn revert_block(&mut self, label: &str) {
        self.label(label);
        self.push0();
        self.push0();
        self.op(0xfd);
    }

    fn mapping_sload_key_arg(&mut self, arg_off: u8, base_slot: u64) {
        self.push1(arg_off);
        self.op(0x35); // key
        self.push0();
        self.op(0x52); // mstore(0, key)
        self.push_slot(base_slot);
        self.push1(0x20);
        self.op(0x52); // mstore(0x20, slot)
        self.push1(0x40);
        self.push0();
        self.op(0x20); // keccak256(0, 0x40)
        self.op(0x54); // SLOAD
    }

    fn mapping_sstore_key_arg_const(&mut self, arg_off: u8, base_slot: u64, value: u64) {
        self.push_u64(value);
        self.push1(arg_off);
        self.op(0x35);
        self.push0();
        self.op(0x52);
        self.push_slot(base_slot);
        self.push1(0x20);
        self.op(0x52);
        self.push1(0x40);
        self.push0();
        self.op(0x20);
        self.op(0x55);
    }

    fn mapping_sstore_key_arg_calldata(&mut self, arg_off: u8, base_slot: u64, val_off: u8) {
        self.push1(val_off);
        self.op(0x35);
        self.push1(arg_off);
        self.op(0x35);
        self.push0();
        self.op(0x52);
        self.push_slot(base_slot);
        self.push1(0x20);
        self.op(0x52);
        self.push1(0x40);
        self.push0();
        self.op(0x20);
        self.op(0x55);
    }

    fn mapping_sload_caller(&mut self, base_slot: u64, slot_first: bool) {
        if slot_first {
            self.push_slot(base_slot);
            self.push0();
            self.op(0x52); // mem[0] = slot
            self.op(0x33); // CALLER
            self.push1(0x20);
            self.op(0x52); // mem[0x20] = caller
        } else {
            self.op(0x33); // CALLER
            self.push0();
            self.op(0x52); // mem[0] = caller
            self.push_slot(base_slot);
            self.push1(0x20);
            self.op(0x52); // mem[0x20] = slot
        }
        self.push1(0x40);
        self.push0();
        self.op(0x20);
        self.op(0x54);
    }

    fn mapping_sstore_caller_zero(&mut self, base_slot: u64) {
        self.mapping_sstore_caller_const(base_slot, 0);
    }

    fn mapping_sstore_caller_const(&mut self, base_slot: u64, value: u64) {
        self.op(0x33); // CALLER
        self.push0();
        self.op(0x52);
        self.push_slot(base_slot);
        self.push1(0x20);
        self.op(0x52);
        self.push1(0x40);
        self.push0();
        self.op(0x20); // slot address
        self.push_u64(value); // value
        self.op(0x90); // SWAP1 => [value, slot] top slot
        self.op(0x55); // SSTORE
    }

    fn mapping_sstore_caller_sub(&mut self, base_slot: u64, amount_arg_off: u8) {
        self.mapping_sstore_caller_sub_order(base_slot, amount_arg_off, false);
    }

    fn mapping_sstore_caller_sub_order(
        &mut self,
        base_slot: u64,
        amount_arg_off: u8,
        slot_first: bool,
    ) {
        // value = SLOAD(balance) - calldata[amount_arg_off]
        // Push amount first, then balance on top so SUB yields Sub(balance, amount).
        self.push1(amount_arg_off);
        self.op(0x35); // amount
        self.mapping_sload_caller_without_dup_order(base_slot, slot_first);
        self.op(0x03); // SUB
        // value on stack; compute slot address
        if slot_first {
            self.push_slot(base_slot);
            self.push0();
            self.op(0x52);
            self.op(0x33); // CALLER
            self.push1(0x20);
            self.op(0x52);
        } else {
            self.op(0x33); // CALLER (but value below)
            self.push0();
            self.op(0x52);
            self.push_slot(base_slot);
            self.push1(0x20);
            self.op(0x52);
        }
        self.push1(0x40);
        self.push0();
        self.op(0x20); // slot address on top, value below
        self.op(0x55); // SSTORE pops slot(top), value(next)
    }

    fn mapping_sload_caller_without_dup(&mut self, base_slot: u64) {
        self.mapping_sload_caller_without_dup_order(base_slot, false);
    }

    fn mapping_sload_caller_without_dup_order(&mut self, base_slot: u64, slot_first: bool) {
        if slot_first {
            self.push_slot(base_slot);
            self.push0();
            self.op(0x52);
            self.op(0x33);
            self.push1(0x20);
            self.op(0x52);
        } else {
            self.op(0x33);
            self.push0();
            self.op(0x52);
            self.push_slot(base_slot);
            self.push1(0x20);
            self.op(0x52);
        }
        self.push1(0x40);
        self.push0();
        self.op(0x20);
        self.op(0x54);
    }

    fn guard_caller_eq(&mut self, addr: [u8; 20], fail: &str) {
        self.op(0x33); // CALLER
        self.push20(addr);
        self.op(0x14); // EQ
        self.op(0x15); // ISZERO => caller != addr
        self.jumpi(fail);
    }

    fn guard_caller_eq_padded(&mut self, bytes: &[u8], fail: &str) {
        self.op(0x33);
        self.push_bytes_width(bytes);
        self.op(0x14);
        self.op(0x15);
        self.jumpi(fail);
    }

    fn guard_revert_if_zero_on_stack(&mut self, fail: &str) {
        self.op(0x80); // DUP1
        self.op(0x15); // ISZERO
        self.jumpi(fail);
    }

    fn guard_require_zero_on_stack(&mut self, fail: &str) {
        // revert if value != 0
        self.op(0x15);
        self.op(0x15);
        self.jumpi(fail);
    }

    fn guard_require_nonzero_on_stack(&mut self, fail: &str) {
        self.op(0x15); // ISZERO => zero?
        self.jumpi(fail);
    }

    fn return_empty(&mut self) {
        self.push0();
        self.push0();
        self.op(0xf3);
    }

    fn emit_call_transfer(&mut self) {
        self.push4(selector(SIG_TRANSFER));
        self.push1(0xe0);
        self.op(0x1b); // SHL
        self.push0();
        self.op(0x52);
        // gas, to, value=0, in, insize=0x44, out, outsize
        self.push0(); // out_size
        self.push0(); // out_off
        self.push1(0x44); // in_size
        self.push0(); // in_off
        self.push0(); // value
        self.push20([0x11; 20]); // to
        self.op(0x5a); // GAS
        self.op(0xf1); // CALL
        self.op(0x50); // pop success
    }

    fn emit_call_transfer_checked(&mut self, fail: &str) {
        self.push4(selector(SIG_TRANSFER));
        self.push1(0xe0);
        self.op(0x1b);
        self.push0();
        self.op(0x52);
        self.push0();
        self.push0();
        self.push1(0x44);
        self.push0();
        self.push0();
        self.push20([0x11; 20]);
        self.op(0x5a);
        self.op(0xf1); // CALL pushes success
        self.op(0x15); // ISZERO => failed?
        self.jumpi(fail);
    }

    fn emit_call_transfer_from_checked(&mut self, fail: &str) {
        self.push4(selector(SIG_TRANSFER_FROM));
        self.push1(0xe0);
        self.op(0x1b);
        self.push0();
        self.op(0x52);
        self.push0();
        self.push0();
        self.push1(0x64);
        self.push0();
        self.push0();
        self.push20([0x22; 20]);
        self.op(0x5a);
        self.op(0xf1);
        self.op(0x15);
        self.jumpi(fail);
    }

    fn emit_call_transfer_from_unchecked(&mut self) {
        self.push4(selector(SIG_TRANSFER_FROM));
        self.push1(0xe0);
        self.op(0x1b);
        self.push0();
        self.op(0x52);
        self.push0();
        self.push0();
        self.push1(0x64);
        self.push0();
        self.push0();
        self.push20([0x22; 20]);
        self.op(0x5a);
        self.op(0xf1);
        self.op(0x50);
    }

    fn emit_call_eth_value(&mut self) {
        // CALL with nonzero value
        self.push0();
        self.push0();
        self.push0();
        self.push0();
        self.push1(1); // value
        self.push20([0x33; 20]);
        self.op(0x5a);
        self.op(0xf1);
        self.op(0x50);
    }
}

fn cbor_solc_metadata() -> Vec<u8> {
    // a1 65 "solc" 43 00080d  => map{"solc": h'00080d'}
    let payload = [0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x0d];
    let mut out = payload.to_vec();
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out
}

fn with_metadata(mut code: Vec<u8>) -> Vec<u8> {
    code.extend_from_slice(&cbor_solc_metadata());
    code
}

// Common constants for test fixtures.
const ORACLE: [u8; 20] = [0xaa; 20];
const OTHER: [u8; 20] = [0xbb; 20];
const DEN_SLOT: u64 = 3;
const DENOM_SLOT: u64 = 4;
const NUM_SLOT: u64 = 5;
const RESOLVED_SLOT: u64 = 6;
const BAL_SLOT_0: u64 = 7;
const BAL_SLOT_1: u64 = 8;
const ROLE_SLOT: u64 = 9;
const ORACLE_SLOT: u64 = 10;
const LOCK_SLOT: u64 = 11;

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

fn build_clean_binary_market() -> Vec<u8> {
    let report = selector(SIG_REPORT_PAYOUTS);
    let resolve = selector(SIG_RESOLVE_MARKET);
    let redeem = selector(SIG_REDEEM_POSITIONS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[
        (report, "report"),
        (resolve, "resolve"),
        (redeem, "redeem"),
        (den_view, "den_view"),
    ]);

    // reportPayouts: oracle auth, finality, sum accumulation with ADD,
    // nonzero den guard, writes numerator + denominator.
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail_report");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail_report");
    // num1 = calldata[0x44], num2 = calldata[0x64]
    a.push1(0x44);
    a.op(0x35); // num1
    // store numerator mapping keyed by calldata 0x44? use condition id key
    // Recompute slot: mem0 = conditionId arg0
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20); // slot addr
    // stack [num1, slot] => SSTORE slot top, value num1
    a.op(0x55);
    // den = num1 + num2
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01); // ADD
    a.op(0x80); // DUP den
    a.guard_revert_if_zero_on_stack("fail_report");
    // store den mapping keyed conditionId
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20); // slot addr top, den next
    a.op(0x55);
    a.return_empty();

    // resolveMarket(uint256 marketId, uint256 outcome): auth + finality,
    // binary payout: den=1 numerator=num arg guarded by nonzero.
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail_resolve");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail_resolve");
    a.push1(0x01); // constant denominator 1
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    // stack [1, slot] -> SSTORE den=1
    a.op(0x55);
    a.push1(0x01); // numerator constant 1 matches den
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();

    // redeemPositions: resolved check, persistent burn, checked transfer.
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail_redeem");
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.emit_call_transfer_checked("fail_redeem");
    a.return_empty();

    // payoutDenominator(bytes32) view getter
    a.label("den_view");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52); // mstore(0, value)
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail_report");
    a.revert_block("fail_resolve");
    a.revert_block("fail_redeem");
    a.finish()
}

// A helper to mint `value` into mapping[caller] at `slot` while preserving stack
// discipline: emits value computation then mapping slot computation then SSTORE.
fn emit_mint_caller(a: &mut Asm, value_arg_off: u8, base_slot: u64) {
    emit_mint_caller_order(a, value_arg_off, base_slot, false);
}

fn emit_mint_caller_order(a: &mut Asm, value_arg_off: u8, base_slot: u64, slot_first: bool) {
    // value = calldata[value_arg_off]
    a.push1(value_arg_off);
    a.op(0x35); // value on stack
    // slot address = keccak(caller, base_slot) (or slot||caller for Vyper)
    if slot_first {
        a.push_slot(base_slot);
        a.push0();
        a.op(0x52);
        a.op(0x33);
        a.push1(0x20);
        a.op(0x52);
    } else {
        a.op(0x33);
        a.push0();
        a.op(0x52); // mem[0] = caller
        a.push_slot(base_slot);
        a.push1(0x20);
        a.op(0x52); // mem[0x20] = slot
    }
    a.push1(0x40);
    a.push0();
    a.op(0x20); // slot addr top, value next
    a.op(0x55);
}

fn emit_report_clean_writes(a: &mut Asm, fail: &str) {
    // numerator = calldata[0x44] keyed by conditionId arg0
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    // denominator = calldata[0x44] + calldata[0x64], with ISZERO revert
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01);
    a.guard_revert_if_zero_on_stack(fail);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
}

fn emit_den_view(a: &mut Asm) {
    a.label("den_view");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
}

fn emit_balance_view(a: &mut Asm, base_slot: u64) {
    a.label("bal_view");
    a.op(0x50);
    a.mapping_sload_caller(base_slot, false);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
}

fn build_clean_full_market() -> Vec<u8> {
    let report = selector(SIG_REPORT_PAYOUTS);
    let resolve = selector(SIG_RESOLVE_MARKET);
    let redeem = selector(SIG_REDEEM_POSITIONS);
    let split = selector(SIG_SPLIT_POSITION);
    let merge = selector(SIG_MERGE_POSITION);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[
        (report, "report"),
        (resolve, "resolve"),
        (redeem, "redeem"),
        (split, "split"),
        (merge, "merge"),
        (den_view, "den_view"),
    ]);

    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail_report");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail_report");
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01);
    a.op(0x80);
    a.guard_revert_if_zero_on_stack("fail_report");
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();

    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail_resolve");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail_resolve");
    a.push1(0x01);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.push1(0x01);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();

    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail_redeem");
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.emit_call_transfer_checked("fail_redeem");
    a.return_empty();

    a.label("split");
    a.op(0x50);
    a.emit_call_transfer_from_checked("fail_split");
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_1);
    a.return_empty();

    // merge: burn equal amounts from both outcome balances (SUB with same
    // calldata amount offset), then release collateral.
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.mapping_sstore_caller_sub(BAL_SLOT_1, 0x84);
    a.emit_call_transfer_checked("fail_merge");
    a.return_empty();

    a.label("den_view");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);

    a.revert_block("fail_report");
    a.revert_block("fail_resolve");
    a.revert_block("fail_redeem");
    a.revert_block("fail_split");
    a.revert_block("fail_merge");
    a.finish()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_empty_vector() {
    let h = keccak256(b"");
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn selector_report_payouts_computed() {
    assert_eq!(selector_hex(selector(SIG_REPORT_PAYOUTS)), "0xc49298ac");
}

#[test]
fn selector_resolve_market_computed() {
    assert_eq!(selector_hex(selector(SIG_RESOLVE_MARKET)), "0x60557333");
}

#[test]
fn selector_redeem_positions_computed() {
    assert_eq!(selector_hex(selector(SIG_REDEEM_POSITIONS)), "0x01b7037c");
}

#[test]
fn selector_split_position_computed() {
    assert_eq!(selector_hex(selector(SIG_SPLIT_POSITION)), "0x72ce4275");
}

#[test]
fn selector_merge_positions_computed() {
    assert_eq!(selector_hex(selector(SIG_MERGE_POSITION)), "0x9e7212ad");
}

#[test]
fn selector_payout_denominator_computed() {
    assert_eq!(selector_hex(selector(SIG_PAYOUT_DENOMINATOR)), "0xdd34de67");
}

#[test]
fn selector_transfer_computed() {
    assert_eq!(selector_hex(selector(SIG_TRANSFER)), "0xa9059cbb");
}

#[test]
fn selector_transfer_from_computed() {
    assert_eq!(selector_hex(selector(SIG_TRANSFER_FROM)), "0x23b872dd");
}

#[test]
fn selector_claim_winnings_and_balance_of_computed() {
    assert_eq!(selector_hex(selector(SIG_CLAIM_WINNINGS)), "0x677bd9ff");
    assert_eq!(selector_hex(selector(SIG_BALANCE_OF)), "0x70a08231");
}

#[test]
fn cbor_metadata_validator_accepts_solc_map() {
    let meta = cbor_solc_metadata();
    let payload = &meta[..meta.len() - 2];
    assert!(validate_metadata_cbor(payload));
    let code = [0x60, 0x00, 0x00];
    let mut with = code.to_vec();
    with.extend_from_slice(&meta);
    let (stripped, flag) = strip_cbor_metadata(&with);
    assert!(flag);
    assert_eq!(stripped, &code);
}

#[test]
fn clean_full_market_has_no_findings() {
    let code = build_clean_full_market();
    let report = analyze(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {}",
        report.to_json()
    );
    assert!(report.functions.iter().any(|f| f.name == "reportPayouts"));
    assert!(report.functions.iter().any(|f| f.name == "redeemPositions"));
    assert!(report.functions.iter().any(|f| f.name == "splitPosition"));
    assert!(report.functions.iter().any(|f| f.name == "mergePositions"));
}

#[test]
fn clean_binary_market_has_no_findings() {
    let code = build_clean_binary_market();
    let report = analyze(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {}",
        report.to_json()
    );
}

#[test]
fn read_only_view_getters_produce_zero_findings() {
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let bal_view = selector(SIG_BALANCE_OF);
    let mut a = Asm::new();
    a.dispatcher(&[(den_view, "den"), (bal_view, "bal")]);
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.label("bal");
    a.op(0x50);
    a.mapping_sload_caller(BAL_SLOT_0, false);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    let code = a.finish();
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "view getters must stay clean");
    assert_eq!(report.functions.len(), 2);
}

#[test]
fn report_missing_auth_is_critical() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // finality guard only, no auth
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert!(hits[0].reasons.iter().any(|r| r.contains("authorization")));
}

#[test]
fn report_missing_finality_guard_is_critical() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    // no finality guard
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].reasons.iter().any(|r| r.contains("finality")));
}

#[test]
fn report_origin_auth_is_rejected() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // ORIGIN == owner auth (insecure)
    a.op(0x32);
    a.push20(ORACLE);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1);
}

#[test]
fn inverted_auth_polarity_is_rejected() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // CALLER == ORACLE jumps to BODY (unauthorized fallthrough also body? use inverted check)
    a.op(0x33);
    a.push20(ORACLE);
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO => !=
    a.jumpi("body"); // jump to body when NOT oracle: inverted
    a.jump("fail");
    a.label("body");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .len(),
        1
    );
}

#[test]
fn post_sstore_auth_check_does_not_dominate() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // write first
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    // check auth after SSTORE
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .len(),
        1
    );
}

#[test]
fn solver_role_mapping_auth_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // roles[msg.sender] != 0 guard (Solidity order key||slot)
    a.mapping_sload_caller(ROLE_SLOT, false);
    a.guard_require_nonzero_on_stack("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn vyper_slot_first_role_mapping_auth_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    a.mapping_sload_caller(ROLE_SLOT, true); // slot first (Vyper order)
    a.guard_require_nonzero_on_stack("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn push15_to_push20_address_width_auth_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // 15-byte address literal
    a.guard_caller_eq_padded(&[0x77; 15], "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn ctf_keccak_caller_question_binding_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // binding = keccak(caller, questionId arg0); compare with arg1
    a.op(0x33);
    a.push0();
    a.op(0x52); // mem0 = caller
    a.push1(0x04);
    a.op(0x35);
    a.push1(0x20);
    a.op(0x52); // mem0x20 = questionId
    a.push1(0x40);
    a.push0();
    a.op(0x20); // hash
    a.push1(0x24);
    a.op(0x35); // expected
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO
    a.jumpi("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn denomination_zero_guard_missing_is_flagged() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // numerator write from calldata
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    // store denominator directly from calldata without den>0 / sum check
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("nonzero") || r.contains("denominator"))
    );
}

#[test]
fn denominator_sum_mismatch_is_flagged() {
    let resolve_sel = selector(SIG_RESOLVE_MARKET);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(resolve_sel, "resolve"), (den_view, "den")]);
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // store denominator 1
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    // store numerator 2 (> denominator)
    a.push1(2);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("match") || r.contains("ratio"))
    );
}

#[test]
fn unvalidated_calldata_denominator_is_flagged() {
    let resolve_sel = selector(SIG_RESOLVE_MARKET);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(resolve_sel, "resolve"), (den_view, "den")]);
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // parser sees denominator from calldata arg1 (0x24) and no sum relation
    a.push1(0x24);
    a.op(0x35);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    // numerator from calldata arg0
    a.push1(0x04);
    a.op(0x35);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        !report
            .findings_for("PayoutDenominatorZeroOrSumMismatch")
            .is_empty()
    );
}

#[test]
fn redeem_missing_resolved_check_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    // burn then payout without resolved check
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].reasons.iter().any(|r| r.contains("resolved")));
}

#[test]
fn redeem_missing_burn_before_payout_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let _ = den_view;
    // resolved check via mapping? need den_base unknown: use mapping same base 4
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // payout with no burn
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].reasons.iter().any(|r| r.contains("burn")));
}

#[test]
fn redeem_tstore_only_burn_is_rejected() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // TSTORE "burn" instead of persistent SSTORE
    a.op(0x33);
    a.push0();
    a.op(0x52);
    a.push_slot(BAL_SLOT_0);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.push0();
    a.op(0x90);
    a.op(0x5d); // TSTORE
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("transient") || r.contains("burn"))
    );
}

#[test]
fn redeem_burn_after_payout_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // payout first
    a.emit_call_transfer_checked("fail");
    // burn after (post-interaction)
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1);
}

#[test]
fn redeem_inverted_resolved_polarity_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    // require payoutDenominator == 0 (inverted: allows unresolved)
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1
    );
}

#[test]
fn redeem_with_valid_reentrancy_lock_is_clean() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // require lock == 0 (SLOAD LOCK_SLOT; ISZERO? revert if nonzero)
    a.push_slot(LOCK_SLOT);
    a.op(0x54); // value
    a.guard_require_zero_on_stack("fail");
    // set lock = 1 (SSTORE static)
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.emit_call_transfer_checked("fail");
    // reset lock = 0
    a.push0();
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_eth_call_payout_without_burn_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    a.emit_call_eth_value();
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1
    );
}

#[test]
fn claim_winnings_detector_applies() {
    let claim = selector(SIG_CLAIM_WINNINGS);
    let mut a = Asm::new();
    a.dispatcher(&[(claim, "claim")]);
    a.label("claim");
    a.op(0x50);
    // no resolved check, transfer payout
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1
    );
}

#[test]
fn split_missing_checked_collateral_is_flagged() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_1);
    a.return_empty();
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].reasons.iter().any(|r| r.contains("collateral")));
}

#[test]
fn split_unchecked_transfer_from_is_flagged() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    a.emit_call_transfer_from_unchecked();
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    a.return_empty();
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1);
}

#[test]
fn split_checked_transfer_from_is_clean() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    a.emit_call_transfer_from_checked("fail");
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_1);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn split_callvalue_collateral_guard_is_clean() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    // require(msg.value >= amount) => revert if CALLVALUE < amount
    a.push1(0x84);
    a.op(0x35); // amount
    a.op(0x34); // CALLVALUE top
    a.op(0x10); // LT: callvalue < amount
    a.jumpi("fail");
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_missing_one_outcome_burn_is_flagged() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    // burn only outcome 0, then release
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("all_outcome") || r.contains("collateral"))
    );
}

#[test]
fn merge_unequal_burn_amounts_is_flagged() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.mapping_sstore_caller_sub(BAL_SLOT_1, 0xa4); // different amount offset
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].reasons.iter().any(|r| r.contains("unequal")));
}

#[test]
fn merge_both_burns_before_release_is_clean() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.mapping_sstore_caller_sub(BAL_SLOT_1, 0x84);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_release_before_second_burn_is_flagged() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.emit_call_transfer_checked("fail");
    a.mapping_sstore_caller_sub(BAL_SLOT_1, 0x84);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .len(),
        1
    );
}

#[test]
fn dead_block_fake_guard_does_not_spoof_auth() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // real body has no auth, just finality + SSTORE
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    // dead block that looks like a fake oracle guard, unreachable
    a.label("dead_guard");
    a.guard_caller_eq(ORACLE, "fail");
    a.op(0x00);
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let mut code = a.finish();
    // add an unconditional STOP before dead_guard by jumping over? The dead
    // block is already unreachable from dispatcher/entry because no edge
    // points to it; assert spoof guard did not rescue auth.
    let report = analyze(&code);
    assert_eq!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .len(),
        1
    );
    assert!(report.dead_blocks_ignored >= 1);
    let _ = &mut code;
}

#[test]
fn dead_block_vulnerable_body_is_ignored() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    // unreachable vulnerable body
    a.label("dead_vuln");
    a.push1(1);
    a.push1(DENOM_SLOT as u8);
    a.op(0x55);
    a.op(0x00);
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .len(),
        0
    );
    assert!(report.dead_blocks_ignored >= 1);
}

#[test]
fn cbor_metadata_is_stripped_before_analysis() {
    let clean = build_clean_binary_market();
    let with_meta = with_metadata(clean.clone());
    let report = analyze(&with_meta);
    assert!(report.metadata_stripped);
    assert_eq!(report.executable_bytes, clean.len());
    assert!(report.findings.is_empty(), "{}", report.to_json());
}

#[test]
fn cbor_metadata_cannot_spoof_findings_or_guards() {
    let clean = build_clean_binary_market();
    // Append a valid metadata map whose payload bytes happen to contain
    // selector/guard-looking opcodes; stripping must ignore them.
    let mut meta = vec![0xa1, 0x64, b's', b'o', b'l', b'c', 0x58, 0x40];
    // 64 bytes of fake bytecode: CALLER, PUSH20, EQ, ISZERO, ...
    meta.push(0x33);
    meta.push(0x73);
    meta.extend_from_slice(&[0xaa; 20]);
    meta.push(0x14);
    meta.push(0x15);
    meta.extend(std::iter::repeat_n(0x00, 40));
    let meta_len = meta.len();
    let mut code = clean.clone();
    code.extend_from_slice(&meta);
    code.extend_from_slice(&(meta_len as u16).to_be_bytes());
    let report = analyze(&code);
    assert!(report.metadata_stripped, "{}", report.to_json());
    assert_eq!(report.executable_bytes, clean.len());
    assert!(report.findings.is_empty(), "{}", report.to_json());
}

#[test]
fn invalid_trailing_bytes_are_not_stripped() {
    let clean = build_clean_binary_market();
    let mut code = clean.clone();
    code.extend_from_slice(&[0xff, 0xff]); // claims 65535 bytes metadata, invalid
    let report = analyze(&code);
    assert!(!report.metadata_stripped);
}

#[test]
fn report_json_is_deterministic_and_sorted() {
    let code = build_clean_binary_market();
    let r1 = analyze(&code);
    let r2 = analyze(&code);
    assert_eq!(r1.to_json(), r2.to_json());
    let mut funcs = r1.functions.clone();
    let _ = &mut funcs;
    let selectors: Vec<&String> = r1.functions.iter().map(|f| &f.selector).collect();
    let mut sorted = selectors.clone();
    sorted.sort();
    assert_eq!(selectors, sorted);
}

#[test]
fn report_json_escapes_special_strings() {
    let finding = Finding {
        detector: "TestDetector".to_string(),
        severity: Severity::High,
        function: "f".to_string(),
        selector: "0x00000000".to_string(),
        pc: 1,
        reasons: vec!["quote\" backslash\\ newline\n tab\t control\u{0001}".to_string()],
        message: "m\"\\\n".to_string(),
    };
    let report = SecurityReport {
        schema: "test",
        executable_bytes: 0,
        metadata_stripped: false,
        reachable_blocks: 0,
        dead_blocks_ignored: 0,
        functions: vec![],
        findings: vec![finding],
    };
    let json = report.to_json();
    assert!(json.contains("\\\""));
    assert!(json.contains("\\\\"));
    assert!(json.contains("\\n"));
    assert!(json.contains("\\t"));
    assert!(json.contains("\\u0001"));
    assert!(!json.contains('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        parsed["findings"][0]["reasons"][0].as_str().unwrap(),
        "quote\" backslash\\ newline\n tab\t control\u{0001}"
    );
}

#[test]
fn adversarial_24kib_latency_under_one_second() {
    // 24 KiB of unexecuted/dead padding plus a report function; bounded
    // analysis must finish well under 1 second and never allocate unbounded
    // expression trees.
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // Deliberately memory/stack churn pattern (not analyzed by evm_re::analyze)
    for _ in 0..200 {
        a.op(0x80); // DUP1
        a.op(0x01); // ADD
    }
    a.op(0x50);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    // Pad with unreachable STOP/JUMPDEST blocks to reach ~24 KiB.
    while a.code.len() < 24 * 1024 {
        a.op(0x00);
        a.label("pad");
        a.op(0x00);
    }
    let code = a.finish();
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB adversarial analysis took {:?}",
        elapsed
    );
    assert_eq!(report.schema, "evm-atlas.defi-prediction-market-ctf.v1");
}

#[test]
fn adversarial_loop_is_bounded() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.label("loop");
    a.op(0x80);
    a.op(0x01);
    a.op(0x50);
    a.jump("loop");
    a.revert_block("fail");
    let start = Instant::now();
    let report = analyze(&a.finish());
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs_f64() < 1.0);
    assert!(report.findings.is_empty());
}

#[test]
fn no_panic_on_empty_or_truncated_bytecode() {
    for code in [
        vec![],
        vec![0x60],
        vec![0x7f, 0x01, 0x02],
        vec![0xff, 0xfe, 0xfd],
    ] {
        let _ = analyze(&code);
    }
}

#[test]
fn multiple_vulnerabilities_sorted_and_counted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den")]);
    a.label("report");
    a.op(0x50);
    // no auth, no finality, denominator 1, numerator 2 => three Critical hits
    a.push1(1);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.push1(2);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    a.label("den");
    a.op(0x50);
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);
    let report = analyze(&a.finish());
    assert!(report.findings.len() >= 2);
    let detectors = report.detectors_hit();
    assert!(detectors.contains("UnauthenticatedOrReplayableMarketResolution"));
    assert!(detectors.contains("PayoutDenominatorZeroOrSumMismatch"));
    let mut fcopy = report.findings.clone();
    fcopy.sort_by(|a, b| {
        (
            a.detector.as_str(),
            a.function.as_str(),
            a.pc,
            a.selector.as_str(),
        )
            .cmp(&(
                b.detector.as_str(),
                b.function.as_str(),
                b.pc,
                b.selector.as_str(),
            ))
    });
    assert_eq!(
        report
            .findings
            .iter()
            .map(|f| f.detector.clone())
            .collect::<Vec<_>>(),
        fcopy.iter().map(|f| f.detector.clone()).collect::<Vec<_>>()
    );
}

#[test]
fn function_reports_include_all_discovered_market_selectors() {
    let code = build_clean_full_market();
    let report = analyze(&code);
    let names: BTreeSet<String> = report.functions.iter().map(|f| f.name.clone()).collect();
    for expected in [
        "reportPayouts",
        "resolveMarket",
        "redeemPositions",
        "splitPosition",
        "mergePositions",
        "payoutDenominator",
    ] {
        assert!(names.contains(expected), "missing {}", expected);
    }
}

// ---------------------------------------------------------------------------
// Red-team audit regressions
// ---------------------------------------------------------------------------

const BINARY_DEN: u64 = 1_000_000_000_000_000_000;
const UNRELATED_SLOT: u64 = 12;
const NUM_SLOT_ALT: u64 = 13;

#[test]
fn ctf_keccak_multiword_caller_binding_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    // conditionId = keccak(caller, arg0, arg1) compared with arg2.
    a.op(0x33);
    a.push0();
    a.op(0x52);
    a.push1(0x04);
    a.op(0x35);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x24);
    a.op(0x35);
    a.push1(0x40);
    a.op(0x52);
    a.push1(0x60);
    a.push0();
    a.op(0x20);
    a.push1(0x44);
    a.op(0x35);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    emit_report_clean_writes(&mut a, "fail");
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(report.findings.is_empty(), "{}", report.to_json());
}

#[test]
fn ctf_keccak_binding_mixing_origin_is_rejected() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    // keccak(caller, origin) compared with calldata arg0: ORIGIN phishing.
    a.op(0x33);
    a.push0();
    a.op(0x52);
    a.op(0x32);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.push1(0x04);
    a.op(0x35);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    emit_report_clean_writes(&mut a, "fail");
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("authorization")));
}

#[test]
fn push32_padded_oracle_authority_is_accepted() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(&ORACLE);
    a.op(0x33);
    a.push_bytes_width(&padded); // PUSH32 padded address immutable
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    emit_report_clean_writes(&mut a, "fail");
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("UnauthenticatedOrReplayableMarketResolution")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn report_inverted_finality_polarity_is_flagged() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    // Inverted finality: require(payoutDenominator == 1), allowing replay.
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.push1(1);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    emit_report_clean_writes(&mut a, "fail");
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("finality")));
}

#[test]
fn report_tstore_only_finality_is_flagged() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    // Finality flag lives in transient storage only.
    a.push_slot(RESOLVED_SLOT);
    a.op(0x5c); // TLOAD
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push_slot(RESOLVED_SLOT);
    a.op(0x5d); // TSTORE
    emit_report_clean_writes(&mut a, "fail");
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("UnauthenticatedOrReplayableMarketResolution");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("finality")));
}

#[test]
fn denominator_inverted_polarity_is_flagged() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01); // den = arg0x44 + arg0x64
    a.op(0x80); // keep den for SSTORE
    // Inverted guard: require(den == 0).
    a.guard_require_zero_on_stack("fail");
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("nonzero")));
}

#[test]
fn denominator_impossible_lt_guard_is_flagged() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01); // den
    a.op(0x80); // keep den
    // Compute den < 0 (impossible predicate); must not count as den > 0.
    a.push0();
    a.op(0x90);
    a.op(0x10); // LT => den < 0
    a.op(0x15);
    a.jumpi("fail");
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("nonzero")));
}

#[test]
fn binary_complement_payout_is_clean() {
    let resolve_sel = selector(SIG_RESOLVE_MARKET);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(resolve_sel, "resolve"), (den_view, "den_view")]);
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // require(yes <= 1e18): revert when yes > 1e18.
    a.push_u64(BINARY_DEN);
    a.push1(0x24);
    a.op(0x35);
    a.op(0x11); // GT(yes, den)
    a.jumpi("fail");
    // yes numerator
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x24);
    // no = 1e18 - yes
    a.push1(0x24);
    a.op(0x35);
    a.push_u64(BINARY_DEN);
    a.op(0x03);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT_ALT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    // denominator = 1e18 constant
    a.mapping_sstore_key_arg_const(0x04, DENOM_SLOT, BINARY_DEN);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("PayoutDenominatorZeroOrSumMismatch")
            .is_empty(),
        "{}",
        report.to_json()
    );
    assert!(report.findings.is_empty(), "{}", report.to_json());
}

#[test]
fn binary_complement_without_le_guard_is_flagged() {
    let resolve_sel = selector(SIG_RESOLVE_MARKET);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(resolve_sel, "resolve"), (den_view, "den_view")]);
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // missing yes <= 1e18 guard
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x24);
    a.push1(0x24);
    a.op(0x35);
    a.push_u64(BINARY_DEN);
    a.op(0x03);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(NUM_SLOT_ALT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.mapping_sstore_key_arg_const(0x04, DENOM_SLOT, BINARY_DEN);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("ratio") || r.contains("match"))
    );
}

#[test]
fn caller_supplied_denominator_mismatch_is_flagged() {
    let resolve_sel = selector(SIG_RESOLVE_MARKET);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(resolve_sel, "resolve"), (den_view, "den_view")]);
    a.label("resolve");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    // Caller-supplied denominator with a nonzero guard but no sum check.
    a.push1(0x24);
    a.op(0x35);
    a.op(0x80);
    a.guard_require_nonzero_on_stack("fail");
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("calldata") || r.contains("denominator"))
    );
}

#[test]
fn loop_accumulated_denominator_with_iszero_revert_is_clean() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    // Stack [i, den] with den on top.
    a.push1(2);
    a.push0();
    a.label("loop");
    a.op(0x81); // DUP2 -> i
    a.op(0x15); // ISZERO
    a.jumpi("done");
    a.push1(0x44);
    a.op(0x35);
    a.op(0x01); // den += calldata[0x44]
    a.op(0x90); // [newden, i]
    a.push1(1);
    a.op(0x90); // [newden, 1, i]
    a.op(0x03); // SUB -> i - 1
    a.op(0x90); // [i-1, newden]
    a.jump("loop");
    a.label("done");
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    // ISZERO(den) revert guard, keeping den for SSTORE.
    a.guard_revert_if_zero_on_stack("fail");
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(report.findings.is_empty(), "{}", report.to_json());
}

#[test]
fn dead_block_denominator_guard_cannot_spoof() {
    let report_sel = selector(SIG_REPORT_PAYOUTS);
    let den_view = selector(SIG_PAYOUT_DENOMINATOR);
    let mut a = Asm::new();
    a.dispatcher(&[(report_sel, "report"), (den_view, "den_view")]);
    a.label("report");
    a.op(0x50);
    a.guard_caller_eq(ORACLE, "fail");
    a.mapping_sload_key_arg(0x04, DENOM_SLOT);
    a.guard_require_zero_on_stack("fail");
    a.mapping_sstore_key_arg_calldata(0x04, NUM_SLOT, 0x44);
    a.push1(0x44);
    a.op(0x35);
    a.push1(0x64);
    a.op(0x35);
    a.op(0x01);
    a.push1(0x04);
    a.op(0x35);
    a.push0();
    a.op(0x52);
    a.push_slot(DENOM_SLOT);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.op(0x55);
    a.return_empty();
    // Unreachable block that looks like a nonzero denominator guard.
    a.label("dead_guard");
    a.push1(0x44);
    a.op(0x35);
    a.op(0x80);
    a.guard_require_nonzero_on_stack("fail");
    a.op(0x00);
    emit_den_view(&mut a);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(report.dead_blocks_ignored >= 1);
    let hits = report.findings_for("PayoutDenominatorZeroOrSumMismatch");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("nonzero")));
}

#[test]
fn redeem_post_call_burn_with_transient_lock_is_clean() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // Transient reentrancy lock: TLOAD(lock)==0, TSTORE(lock,1), release 0.
    a.push_slot(LOCK_SLOT);
    a.op(0x5c);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x5d);
    a.emit_call_transfer_checked("fail");
    // burn after CALL, protected by the transient lock.
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.push0();
    a.push_slot(LOCK_SLOT);
    a.op(0x5d);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_tstore_only_burn_with_valid_lock_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // valid persistent lock
    a.push_slot(LOCK_SLOT);
    a.op(0x54);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    // TSTORE-only claimed/burn mapping write
    a.op(0x33);
    a.push0();
    a.op(0x52);
    a.push_slot(BAL_SLOT_0);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push0();
    a.op(0x20);
    a.push0();
    a.op(0x90);
    a.op(0x5d);
    a.emit_call_transfer_checked("fail");
    a.push0();
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("transient") || r.contains("burn"))
    );
}

#[test]
fn redeem_inverted_lock_guard_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // Inverted lock guard: require(lock != 0), then set lock = 1.
    a.push_slot(LOCK_SLOT);
    a.op(0x54);
    a.guard_require_nonzero_on_stack("fail");
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.emit_call_transfer_checked("fail");
    a.push0();
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_mismatched_lock_slot_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // guard checks LOCK_SLOT but acquisition writes UNRELATED_SLOT.
    a.push_slot(LOCK_SLOT);
    a.op(0x54);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push_slot(UNRELATED_SLOT);
    a.op(0x55);
    a.emit_call_transfer_checked("fail");
    a.push0();
    a.push_slot(UNRELATED_SLOT);
    a.op(0x55);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_write_only_lock_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // Zero-guarded acquisition never released.
    a.push_slot(LOCK_SLOT);
    a.op(0x54);
    a.guard_require_zero_on_stack("fail");
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_unrelated_slot_write_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let bal_view = selector(SIG_BALANCE_OF);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem"), (bal_view, "bal_view")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // balanceOf getter exposes BAL_SLOT_0; redeem zeros an unrelated slot.
    a.mapping_sstore_caller_zero(UNRELATED_SLOT);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    emit_balance_view(&mut a, BAL_SLOT_0);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("burn")));
}

#[test]
fn redeem_unrelated_sub_slot_is_flagged() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let bal_view = selector(SIG_BALANCE_OF);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem"), (bal_view, "bal_view")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // self-consistent subtraction but on an unrelated slot vs balanceOf.
    a.mapping_sstore_caller_sub(UNRELATED_SLOT, 0x84);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    emit_balance_view(&mut a, BAL_SLOT_0);
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn split_unchecked_transfer_from_with_callvalue_guard_is_flagged() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    // CALLVALUE >= amount guard is present, but transferFrom return ignored.
    a.push1(0x84);
    a.op(0x35);
    a.op(0x34);
    a.op(0x10);
    a.jumpi("fail");
    a.emit_call_transfer_from_unchecked();
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(hits[0].reasons.iter().any(|r| r.contains("collateral")));
}

#[test]
fn split_callvalue_nonzero_only_is_flagged() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    // require(msg.value > 0) is not a msg.value >= amount check.
    a.push0();
    a.op(0x34);
    a.op(0x11);
    a.op(0x15);
    a.jumpi("fail");
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
}

#[test]
fn split_callvalue_ge_alternate_orientation_is_clean() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    // require(!(amount > msg.value)) == msg.value >= amount.
    a.op(0x34);
    a.push1(0x84);
    a.op(0x35);
    a.op(0x11);
    a.jumpi("fail");
    emit_mint_caller(&mut a, 0x84, BAL_SLOT_0);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn split_vyper_slot_first_mapping_order_is_clean() {
    let split_sel = selector(SIG_SPLIT_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(split_sel, "split")]);
    a.label("split");
    a.op(0x50);
    a.emit_call_transfer_from_checked("fail");
    emit_mint_caller_order(&mut a, 0x84, BAL_SLOT_0, true);
    emit_mint_caller_order(&mut a, 0x84, BAL_SLOT_1, true);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_vyper_slot_first_mapping_order_is_clean() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub_order(BAL_SLOT_0, 0x84, true);
    a.mapping_sstore_caller_sub_order(BAL_SLOT_1, 0x84, true);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_unrelated_zero_decoy_is_flagged_as_missing_burn() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.mapping_sstore_caller_zero(UNRELATED_SLOT);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    let hits = report.findings_for("SplitMergeCollateralConservationBypass");
    assert_eq!(hits.len(), 1, "{}", report.to_json());
    assert!(
        hits[0]
            .reasons
            .iter()
            .any(|r| r.contains("without_burning_all") || r.contains("collateral")),
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_all_zero_unrelated_writes_are_flagged() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.mapping_sstore_caller_zero(UNRELATED_SLOT);
    a.mapping_sstore_caller_zero(BAL_SLOT_0);
    a.emit_call_transfer_checked("fail");
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn merge_post_call_burns_without_lock_is_flagged() {
    let merge_sel = selector(SIG_MERGE_POSITION);
    let mut a = Asm::new();
    a.dispatcher(&[(merge_sel, "merge")]);
    a.label("merge");
    a.op(0x50);
    a.emit_call_transfer_checked("fail");
    a.mapping_sstore_caller_sub(BAL_SLOT_0, 0x84);
    a.mapping_sstore_caller_sub(BAL_SLOT_1, 0x84);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert_eq!(
        report
            .findings_for("SplitMergeCollateralConservationBypass")
            .len(),
        1,
        "{}",
        report.to_json()
    );
}

#[test]
fn redeem_oz_nonzero_sentinel_lock_is_clean() {
    let redeem_sel = selector(SIG_REDEEM_POSITIONS);
    let mut a = Asm::new();
    a.dispatcher(&[(redeem_sel, "redeem")]);
    a.label("redeem");
    a.op(0x50);
    a.mapping_sload_key_arg(0x44, DENOM_SLOT);
    a.guard_require_nonzero_on_stack("fail");
    // OZ-style status: require(status != 2), acquired=2, released=1.
    a.push_slot(LOCK_SLOT);
    a.op(0x54);
    a.push1(2);
    a.op(0x14);
    a.op(0x15);
    a.op(0x15);
    a.jumpi("fail");
    a.push1(2);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.emit_call_transfer_checked("fail");
    a.push1(1);
    a.push_slot(LOCK_SLOT);
    a.op(0x55);
    a.return_empty();
    a.revert_block("fail");
    let report = analyze(&a.finish());
    assert!(
        report
            .findings_for("RedeemPositionsDoubleClaimOrUnresolvedBypass")
            .is_empty(),
        "{}",
        report.to_json()
    );
}
