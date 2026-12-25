//! Stage-3 research prototype: ERC-2771 meta-transaction, multicall + ERC2771
//! sender-spoofing, and trusted-forwarder security analyzer.
//!
//! This integration test is intentionally self-contained and keeps all prototype
//! analysis code inside the test file so it can land without touching library
//! sources. It reuses `evm_re::analyze_bytecode` (metadata stripping, linear
//! disassembly, and static CFG construction) and adds bounded, reachable-only,
//! polarity-aware detectors.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::Instant;

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_BFS_STATES: usize = 8192;
const MAX_EXPR_DEPTH: u16 = 24;
const MAX_EXPR_NODES: u16 = 128;

const SEL_IS_TRUSTED_FORWARDER: [u8; 4] = [0x57, 0x2b, 0x6c, 0x05];
const SEL_TRUSTED_FORWARDER: [u8; 4] = [0x7d, 0xa0, 0xa8, 0x77];
const SEL_MULTICALL: [u8; 4] = [0xac, 0x96, 0x50, 0xd8];
const SEL_SET_TRUSTED_FORWARDER: [u8; 4] = [0xda, 0x74, 0x22, 0x28];
const SEL_EXECUTE: [u8; 4] = [0x47, 0x15, 0x3f, 0x82];
const SEL_EXECUTE_OZ_V5: [u8; 4] = [0x1c, 0x0f, 0x64, 0x7b];
const SEL_VERIFY: [u8; 4] = [0xbf, 0x5d, 0x3b, 0xdb];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

const DET_MULTICALL_SPOOF: &str = "MulticallErc2771SenderSpoof";
const DET_MISSING_LEN_CHECK: &str = "MissingCalldataLenCheckInMsgSender";
const DET_UNPROTECTED_FORWARDER_UPDATE: &str = "UnprotectedTrustedForwarderUpdate";
const DET_FORWARDER_REPLAY: &str = "ForwarderMissingNonceOrReplayGuard";

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (verified against known test vectors below).
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn rol64(x: u64, n: u32) -> u64 {
    x.rotate_left(n)
}

fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol64(a[x + 5 * y], KECCAK_RHO[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn self_keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while padded.len() % RATE != RATE - 1 {
        padded.push(0x00);
    }
    padded.push(0x80);

    let mut state = [0u64; 25];
    for block in padded.chunks(RATE) {
        for i in 0..RATE / 8 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
            state[i] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn selector(signature: &str) -> [u8; 4] {
    let hash = self_keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

// ---------------------------------------------------------------------------
// Bounded expression tracking used for per-block pattern recognition.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Expr {
    kind: Rc<ExprNode>,
    depth: u16,
    nodes: u16,
    has_chainid: bool,
}

#[derive(Debug)]
enum ExprNode {
    Const([u8; 32]),
    CalldataSize,
    Caller,
    Origin,
    Address,
    ChainId,
    Timestamp,
    Sload(Expr),
    CalldataLoad(Expr),
    Bin {
        op: &'static str,
        lhs: Expr,
        rhs: Expr,
    },
    Not(Expr),
    Other,
}

impl Expr {
    fn atom(kind: ExprNode, has_chainid: bool) -> Self {
        Self {
            kind: Rc::new(kind),
            depth: 1,
            nodes: 1,
            has_chainid,
        }
    }

    fn other() -> Self {
        Self::atom(ExprNode::Other, false)
    }

    fn const_word(word: [u8; 32]) -> Self {
        Self::atom(ExprNode::Const(word), false)
    }

    fn const_u64(value: u64) -> Self {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        Self::const_word(word)
    }

    fn calldata_size() -> Self {
        Self::atom(ExprNode::CalldataSize, false)
    }

    fn caller() -> Self {
        Self::atom(ExprNode::Caller, false)
    }

    fn origin() -> Self {
        Self::atom(ExprNode::Origin, false)
    }

    fn address() -> Self {
        Self::atom(ExprNode::Address, false)
    }

    fn chain_id() -> Self {
        Self::atom(ExprNode::ChainId, true)
    }

    fn timestamp() -> Self {
        Self::atom(ExprNode::Timestamp, false)
    }

    fn sload(slot: Expr) -> Self {
        let depth = slot.depth.saturating_add(1);
        let nodes = slot.nodes.saturating_add(1);
        if depth > MAX_EXPR_DEPTH || nodes > MAX_EXPR_NODES {
            return Self::other();
        }
        let has_chainid = slot.has_chainid;
        Self {
            kind: Rc::new(ExprNode::Sload(slot)),
            depth,
            nodes,
            has_chainid,
        }
    }

    fn calldata_load(offset: Expr) -> Self {
        let depth = offset.depth.saturating_add(1);
        let nodes = offset.nodes.saturating_add(1);
        if depth > MAX_EXPR_DEPTH || nodes > MAX_EXPR_NODES {
            return Self::other();
        }
        let has_chainid = offset.has_chainid;
        Self {
            kind: Rc::new(ExprNode::CalldataLoad(offset)),
            depth,
            nodes,
            has_chainid,
        }
    }

    fn bin(op: &'static str, lhs: Expr, rhs: Expr) -> Self {
        let depth = lhs.depth.max(rhs.depth).saturating_add(1);
        let nodes = lhs.nodes.saturating_add(rhs.nodes).saturating_add(1);
        if depth > MAX_EXPR_DEPTH || nodes > MAX_EXPR_NODES {
            return Self::other();
        }
        let has_chainid = lhs.has_chainid || rhs.has_chainid;
        Self {
            kind: Rc::new(ExprNode::Bin { op, lhs, rhs }),
            depth,
            nodes,
            has_chainid,
        }
    }

    fn not(inner: Expr) -> Self {
        let depth = inner.depth.saturating_add(1);
        let nodes = inner.nodes.saturating_add(1);
        if depth > MAX_EXPR_DEPTH || nodes > MAX_EXPR_NODES {
            return Self::other();
        }
        let has_chainid = inner.has_chainid;
        Self {
            kind: Rc::new(ExprNode::Not(inner)),
            depth,
            nodes,
            has_chainid,
        }
    }
}

fn expr_const_u64(expr: &Expr) -> Option<u64> {
    match &*expr.kind {
        ExprNode::Const(word) => {
            if word[..24].iter().any(|&b| b != 0) {
                return None;
            }
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&word[24..]);
            Some(u64::from_be_bytes(buf))
        }
        _ => None,
    }
}

fn expr_is_calldatasize(expr: &Expr) -> bool {
    matches!(&*expr.kind, ExprNode::CalldataSize)
}

fn expr_is_caller(expr: &Expr) -> bool {
    matches!(&*expr.kind, ExprNode::Caller)
}

fn expr_is_address(expr: &Expr) -> bool {
    matches!(&*expr.kind, ExprNode::Address)
}

fn expr_is_timestamp(expr: &Expr) -> bool {
    matches!(&*expr.kind, ExprNode::Timestamp)
}

fn expr_has_timestamp_comparison(expr: &Expr) -> bool {
    let mut budget = 256u32;
    expr_has_timestamp_comparison_inner(expr, &mut budget)
}

fn expr_has_timestamp_comparison_inner(expr: &Expr, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    match &*expr.kind {
        ExprNode::Not(inner) => expr_has_timestamp_comparison_inner(inner, budget),
        ExprNode::Bin { op, lhs, rhs } => {
            ((*op == "LT" || *op == "GT") && (expr_is_timestamp(lhs) || expr_is_timestamp(rhs)))
                || expr_has_timestamp_comparison_inner(lhs, budget)
                || expr_has_timestamp_comparison_inner(rhs, budget)
        }
        _ => false,
    }
}

fn expr_is_sub_calldatasize_20(expr: &Expr) -> bool {
    let ExprNode::Bin { op, lhs, rhs } = &*expr.kind else {
        return false;
    };
    *op == "SUB" && expr_is_calldatasize(lhs) && expr_const_u64(rhs) == Some(20)
}

fn expr_key(expr: &Expr) -> Option<String> {
    let mut budget = 128u32;
    expr_key_inner(expr, &mut budget)
}

fn expr_key_inner(expr: &Expr, budget: &mut u32) -> Option<String> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    match &*expr.kind {
        ExprNode::Const(word) => Some(format!("c:{}", hex::encode(word))),
        ExprNode::CalldataSize => Some("calldatasize".to_string()),
        ExprNode::Caller => Some("caller".to_string()),
        ExprNode::Origin => Some("origin".to_string()),
        ExprNode::Address => Some("address".to_string()),
        ExprNode::ChainId => Some("chainid".to_string()),
        ExprNode::Timestamp => Some("timestamp".to_string()),
        ExprNode::Sload(slot) => Some(format!("sload({})", expr_key_inner(slot, budget)?)),
        ExprNode::CalldataLoad(off) => {
            Some(format!("calldataload({})", expr_key_inner(off, budget)?))
        }
        ExprNode::Not(inner) => Some(format!("not({})", expr_key_inner(inner, budget)?)),
        ExprNode::Bin { op, lhs, rhs } => Some(format!(
            "({} {} {})",
            op,
            expr_key_inner(lhs, budget)?,
            expr_key_inner(rhs, budget)?
        )),
        ExprNode::Other => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TargetKey {
    Const([u8; 32]),
    Sload(String),
}

impl TargetKey {
    fn owner_valid(&self) -> bool {
        match self {
            TargetKey::Const(word) => word.iter().any(|&b| b != 0),
            TargetKey::Sload(_) => true,
        }
    }

    fn canonical(&self) -> String {
        match self {
            TargetKey::Const(word) => format!("c:{}", hex::encode(word)),
            TargetKey::Sload(slot) => format!("sload({slot})"),
        }
    }
}

fn caller_target_key(lhs: &Expr, rhs: &Expr) -> Option<TargetKey> {
    let other = if expr_is_caller(lhs) {
        rhs
    } else if expr_is_caller(rhs) {
        lhs
    } else {
        return None;
    };
    match &*other.kind {
        ExprNode::Const(word) => Some(TargetKey::Const(*word)),
        ExprNode::Sload(slot) => expr_key(slot).map(TargetKey::Sload),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Per-block evaluator: tracks expressions, storage accesses, and calls.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CalldataLoadInfo {
    pc: usize,
    offset: Expr,
}

#[derive(Clone, Debug)]
struct SloadInfo {
    pc: usize,
    slot: Expr,
}

#[derive(Clone, Debug)]
struct SstoreInfo {
    pc: usize,
    slot: Expr,
    value: Expr,
}

#[derive(Clone, Debug)]
struct CallInfo {
    pc: usize,
    addr: Expr,
}

#[derive(Clone, Debug, Default)]
struct BlockFacts {
    terminal_cond: Option<Expr>,
    calldata_loads: Vec<CalldataLoadInfo>,
    sloads: Vec<SloadInfo>,
    sstores: Vec<SstoreInfo>,
    delegatecalls: Vec<CallInfo>,
    calls: Vec<CallInfo>,
    staticcalls: Vec<CallInfo>,
    suffix_evidence_pcs: Vec<usize>,
    has_chainid_used: bool,
    has_add_one: bool,
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or_else(Expr::other)
}

fn push_bin(
    stack: &mut Vec<Expr>,
    facts: &mut BlockFacts,
    op: &'static str,
    lhs: Expr,
    rhs: Expr,
    add_one_candidate: bool,
) {
    if add_one_candidate
        && op == "ADD"
        && (expr_const_u64(&lhs) == Some(1) || expr_const_u64(&rhs) == Some(1))
    {
        facts.has_add_one = true;
    }
    let result = Expr::bin(op, lhs, rhs);
    if result.has_chainid {
        facts.has_chainid_used = true;
    }
    stack.push(result);
}

fn eval_block(insns: &[evm_re::disasm::Instruction]) -> BlockFacts {
    let mut facts = BlockFacts::default();
    let mut stack: Vec<Expr> = Vec::new();

    for insn in insns {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Expr::const_u64(0)),
            0x60..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                stack.push(Expr::const_word(word));
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    Expr::other()
                };
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_expr(&mut stack);
            }
            0x30 => stack.push(Expr::address()),
            0x32 => stack.push(Expr::origin()),
            0x33 => stack.push(Expr::caller()),
            0x35 => {
                let off = pop_expr(&mut stack);
                facts.calldata_loads.push(CalldataLoadInfo {
                    pc: insn.pc,
                    offset: off.clone(),
                });
                if expr_is_sub_calldatasize_20(&off) {
                    facts.suffix_evidence_pcs.push(insn.pc);
                }
                let loaded = Expr::calldata_load(off);
                if loaded.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(loaded);
            }
            0x36 => stack.push(Expr::calldata_size()),
            0x37 => {
                let dest = pop_expr(&mut stack);
                let offset = pop_expr(&mut stack);
                let size = pop_expr(&mut stack);
                if expr_const_u64(&size) == Some(20) {
                    facts.suffix_evidence_pcs.push(insn.pc);
                }
                if dest.has_chainid || offset.has_chainid || size.has_chainid {
                    facts.has_chainid_used = true;
                }
            }
            0x38 => stack.push(Expr::other()),
            0x39 | 0x3e => {
                let _ = pop_expr(&mut stack);
                let _ = pop_expr(&mut stack);
                let _ = pop_expr(&mut stack);
            }
            0x3d => stack.push(Expr::other()),
            0x42 => stack.push(Expr::timestamp()),
            0x43 => stack.push(Expr::other()),
            0x46 => stack.push(Expr::chain_id()),
            0x51 => {
                let off = pop_expr(&mut stack);
                if off.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(Expr::other());
            }
            0x52 => {
                let off = pop_expr(&mut stack);
                let value = pop_expr(&mut stack);
                if off.has_chainid || value.has_chainid {
                    facts.has_chainid_used = true;
                }
            }
            0x54 => {
                let slot = pop_expr(&mut stack);
                facts.sloads.push(SloadInfo {
                    pc: insn.pc,
                    slot: slot.clone(),
                });
                let loaded = Expr::sload(slot);
                if loaded.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(loaded);
            }
            0x55 => {
                let slot = pop_expr(&mut stack);
                let value = pop_expr(&mut stack);
                if slot.has_chainid || value.has_chainid {
                    facts.has_chainid_used = true;
                }
                facts.sstores.push(SstoreInfo {
                    pc: insn.pc,
                    slot,
                    value,
                });
            }
            0x20 => {
                let off = pop_expr(&mut stack);
                let size = pop_expr(&mut stack);
                if off.has_chainid || size.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(Expr::other());
            }
            0x15 => {
                let inner = pop_expr(&mut stack);
                let result = Expr::not(inner);
                if result.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(result);
            }
            0x19 => {
                let inner = pop_expr(&mut stack);
                if inner.has_chainid {
                    facts.has_chainid_used = true;
                }
                stack.push(Expr::other());
            }
            0x01 => {
                let a = pop_expr(&mut stack);
                let c = pop_expr(&mut stack);
                push_bin(&mut stack, &mut facts, "ADD", a, c, true);
            }
            0x03 => {
                let a = pop_expr(&mut stack);
                let c = pop_expr(&mut stack);
                push_bin(&mut stack, &mut facts, "SUB", a, c, false);
            }
            0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x02 | 0x04 | 0x06 | 0x0a => {
                let op = match b {
                    0x10 => "LT",
                    0x11 => "GT",
                    0x12 => "SLT",
                    0x13 => "SGT",
                    0x14 => "EQ",
                    0x16 => "AND",
                    0x17 => "OR",
                    0x18 => "XOR",
                    0x02 => "MUL",
                    0x04 => "DIV",
                    0x06 => "MOD",
                    _ => "EXP",
                };
                let a = pop_expr(&mut stack);
                let c = pop_expr(&mut stack);
                push_bin(&mut stack, &mut facts, op, a, c, false);
            }
            0x1b..=0x1d => {
                let op = match b {
                    0x1b => "SHL",
                    0x1c => "SHR",
                    _ => "SAR",
                };
                let shift = pop_expr(&mut stack);
                let value = pop_expr(&mut stack);
                push_bin(&mut stack, &mut facts, op, value, shift, false);
            }
            0x57 => {
                let _dest = pop_expr(&mut stack);
                let cond = pop_expr(&mut stack);
                facts.terminal_cond = Some(cond);
            }
            0x56 => {
                let _dest = pop_expr(&mut stack);
            }
            0xf1 => {
                let gas = pop_expr(&mut stack);
                let addr = pop_expr(&mut stack);
                let value = pop_expr(&mut stack);
                let in_off = pop_expr(&mut stack);
                let in_size = pop_expr(&mut stack);
                let out_off = pop_expr(&mut stack);
                let out_size = pop_expr(&mut stack);
                if gas.has_chainid
                    || addr.has_chainid
                    || value.has_chainid
                    || in_off.has_chainid
                    || in_size.has_chainid
                    || out_off.has_chainid
                    || out_size.has_chainid
                {
                    facts.has_chainid_used = true;
                }
                facts.calls.push(CallInfo { pc: insn.pc, addr });
                stack.push(Expr::other());
            }
            0xfa | 0xf4 => {
                let gas = pop_expr(&mut stack);
                let addr = pop_expr(&mut stack);
                let in_off = pop_expr(&mut stack);
                let in_size = pop_expr(&mut stack);
                let out_off = pop_expr(&mut stack);
                let out_size = pop_expr(&mut stack);
                if gas.has_chainid
                    || addr.has_chainid
                    || in_off.has_chainid
                    || in_size.has_chainid
                    || out_off.has_chainid
                    || out_size.has_chainid
                {
                    facts.has_chainid_used = true;
                }
                let info = CallInfo { pc: insn.pc, addr };
                if b == 0xfa {
                    facts.staticcalls.push(info);
                } else {
                    facts.delegatecalls.push(info);
                }
                stack.push(Expr::other());
            }
            0xf2 => {
                for _ in 0..7 {
                    let _ = pop_expr(&mut stack);
                }
                stack.push(Expr::other());
            }
            0xf0 => {
                let _ = pop_expr(&mut stack);
                let _ = pop_expr(&mut stack);
                let _ = pop_expr(&mut stack);
                stack.push(Expr::other());
            }
            0xf5 => {
                for _ in 0..4 {
                    let _ = pop_expr(&mut stack);
                }
                stack.push(Expr::other());
            }
            0xff | 0x00 => {}
            0x5b => {}
            0xa0..=0xa4 => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_expr(&mut stack);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_expr(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Expr::other());
                }
            }
        }
    }

    facts
}

// ---------------------------------------------------------------------------
// Polarity-aware edge facts and guarding analysis.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    CallerEq(TargetKey),
    CallerNe(TargetKey),
    CalldataLt(u64),
    CalldataGe(u64),
    CalldataGt(u64),
    CalldataLe(u64),
    TimestampSafe,
}

fn derive_calldata_facts(lhs: &Expr, rhs: &Expr, is_lt: bool, truth: bool) -> Vec<Fact> {
    if expr_is_calldatasize(lhs) {
        if let Some(n) = expr_const_u64(rhs) {
            return vec![match (is_lt, truth) {
                (true, true) => Fact::CalldataLt(n),
                (true, false) => Fact::CalldataGe(n),
                (false, true) => Fact::CalldataGt(n),
                (false, false) => Fact::CalldataLe(n),
            }];
        }
    } else if let Some(n) = expr_const_u64(lhs)
        && expr_is_calldatasize(rhs)
    {
        // `n < calldatasize` is `calldatasize > n`; `n > calldatasize` is `calldatasize < n`.
        return vec![match (is_lt, truth) {
            (true, true) => Fact::CalldataGt(n),
            (true, false) => Fact::CalldataLe(n),
            (false, true) => Fact::CalldataLt(n),
            (false, false) => Fact::CalldataGe(n),
        }];
    }
    Vec::new()
}

fn derive_timestamp_facts(lhs: &Expr, rhs: &Expr, is_lt: bool, truth: bool) -> Vec<Fact> {
    let ts_on_left = if expr_is_timestamp(lhs) {
        true
    } else if expr_is_timestamp(rhs) {
        false
    } else {
        return Vec::new();
    };
    // Only report facts that prove the safe side of a deadline check:
    // `timestamp < deadline` or `timestamp <= deadline`.
    let safe = if ts_on_left {
        match (is_lt, truth) {
            (true, true) => true,   // timestamp < deadline
            (false, false) => true, // !(timestamp > deadline) => timestamp <= deadline
            _ => false,
        }
    } else {
        match (is_lt, truth) {
            (true, false) => true, // !(deadline < timestamp) => timestamp <= deadline
            (false, true) => true, // deadline > timestamp => timestamp < deadline
            _ => false,
        }
    };
    if safe {
        vec![Fact::TimestampSafe]
    } else {
        Vec::new()
    }
}

fn derive_facts(expr: &Expr, truth: bool) -> Vec<Fact> {
    match &*expr.kind {
        ExprNode::Not(inner) => derive_facts(inner, !truth),
        ExprNode::Bin { op, lhs, rhs } => match *op {
            "EQ" => caller_target_key(lhs, rhs)
                .map(|key| {
                    vec![if truth {
                        Fact::CallerEq(key)
                    } else {
                        Fact::CallerNe(key)
                    }]
                })
                .unwrap_or_default(),
            "LT" => {
                let mut facts = derive_calldata_facts(lhs, rhs, true, truth);
                facts.extend(derive_timestamp_facts(lhs, rhs, true, truth));
                facts
            }
            "GT" => {
                let mut facts = derive_calldata_facts(lhs, rhs, false, truth);
                facts.extend(derive_timestamp_facts(lhs, rhs, false, truth));
                facts
            }
            "SUB" | "XOR" => caller_target_key(lhs, rhs)
                .map(|key| {
                    // XOR/SUB equals zero when the operands match; nonzero means unequal.
                    vec![if truth {
                        Fact::CallerNe(key)
                    } else {
                        Fact::CallerEq(key)
                    }]
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GuardState {
    Unknown,
    CalldataSat,
    OwnerSat(String),
    CallerNeSat(String),
    TimestampSat,
    Violated,
}

#[derive(Clone, Debug)]
enum Requirement {
    CalldataGe(usize),
    CallerIsOwner,
    CallerNotForwarder(TargetKey),
    TimestampSafe,
}

impl Requirement {
    fn advance(&self, state: &GuardState, facts: &[Fact]) -> GuardState {
        let mut next = state.clone();
        match self {
            Requirement::CalldataGe(min) => {
                for fact in facts {
                    match fact {
                        Fact::CalldataLt(n) if *n <= *min as u64 => {
                            next = GuardState::Violated;
                        }
                        Fact::CalldataLe(n) if *n < *min as u64 => {
                            next = GuardState::Violated;
                        }
                        Fact::CalldataGe(n)
                            if *n >= *min as u64 && next != GuardState::Violated =>
                        {
                            next = GuardState::CalldataSat;
                        }
                        Fact::CalldataGt(n)
                            if n.saturating_add(1) >= *min as u64
                                && next != GuardState::Violated =>
                        {
                            next = GuardState::CalldataSat;
                        }
                        _ => {}
                    }
                }
            }
            Requirement::CallerIsOwner => {
                for fact in facts {
                    match fact {
                        Fact::CallerEq(key)
                            if key.owner_valid() && next != GuardState::Violated =>
                        {
                            next = GuardState::OwnerSat(key.canonical());
                        }
                        Fact::CallerNe(key) => {
                            if let GuardState::OwnerSat(current) = &next
                                && *current == key.canonical()
                            {
                                next = GuardState::Violated;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Requirement::CallerNotForwarder(target) => {
                let target_key = target.canonical();
                for fact in facts {
                    match fact {
                        Fact::CallerEq(key) if key.canonical() == target_key => {
                            next = GuardState::Violated;
                        }
                        Fact::CallerNe(key)
                            if key.canonical() == target_key && next != GuardState::Violated =>
                        {
                            next = GuardState::CallerNeSat(target_key.clone());
                        }
                        _ => {}
                    }
                }
            }
            Requirement::TimestampSafe => {
                if facts.iter().any(|fact| matches!(fact, Fact::TimestampSafe)) {
                    next = GuardState::TimestampSat;
                }
            }
        }
        next
    }

    fn is_satisfied(&self, state: &GuardState) -> bool {
        match self {
            Requirement::CalldataGe(_) => matches!(state, GuardState::CalldataSat),
            Requirement::CallerIsOwner => matches!(state, GuardState::OwnerSat(_)),
            Requirement::CallerNotForwarder(target) => {
                matches!(state, GuardState::CallerNeSat(key) if *key == target.canonical())
            }
            Requirement::TimestampSafe => matches!(state, GuardState::TimestampSat),
        }
    }
}

/// Returns true when every static CFG path from `entry_pc` to `target_pc`
/// establishes `requirement` (i.e. the guard dominates the target with the
/// correct polarity).
fn all_paths_satisfy(
    cfg: &ControlFlowGraph,
    block_facts: &BTreeMap<usize, BlockFacts>,
    entry_pc: usize,
    target_pc: usize,
    requirement: &Requirement,
) -> bool {
    let mut visited: BTreeSet<(usize, GuardState)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, GuardState)> = VecDeque::new();
    visited.insert((entry_pc, GuardState::Unknown));
    queue.push_back((entry_pc, GuardState::Unknown));
    let mut processed = 0usize;

    while let Some((pc, state)) = queue.pop_front() {
        processed += 1;
        if processed > MAX_BFS_STATES {
            return false;
        }
        if pc == target_pc && !requirement.is_satisfied(&state) {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let facts = block_facts.get(&pc);
        for edge in &block.edges {
            let edge_facts = match edge.kind {
                EdgeKind::ConditionalJumpTrue => facts
                    .and_then(|f| f.terminal_cond.as_ref())
                    .map(|cond| derive_facts(cond, true))
                    .unwrap_or_default(),
                EdgeKind::ConditionalJumpFalse => facts
                    .and_then(|f| f.terminal_cond.as_ref())
                    .map(|cond| derive_facts(cond, false))
                    .unwrap_or_default(),
                EdgeKind::Fallthrough | EdgeKind::Jump => Vec::new(),
            };
            let next_state = requirement.advance(&state, &edge_facts);
            if visited.insert((edge.target_pc, next_state.clone())) {
                queue.push_back((edge.target_pc, next_state));
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Analyzer report types & main analyzer entry point.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct Finding {
    detector: String,
    severity: Severity,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, Serialize)]
struct Erc2771Report {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    findings: Vec<Finding>,
}

struct FunctionInfo {
    selector: Option<[u8; 4]>,
    entry_pc: usize,
    reachable: BTreeSet<usize>,
}

fn parse_selector_hex(text: &str) -> Option<[u8; 4]> {
    let raw = text.strip_prefix("0x")?;
    let bytes = hex::decode(raw).ok()?;
    if bytes.len() != 4 {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn collect_functions(
    dispatch: &evm_re::selector::DispatchAnalysis,
    cfg: &ControlFlowGraph,
) -> Vec<FunctionInfo> {
    let mut out = Vec::new();
    for f in &dispatch.functions {
        let reachable = cfg.reachable_from(f.entry_pc, MAX_REACHABLE_BLOCKS);
        out.push(FunctionInfo {
            selector: parse_selector_hex(&f.selector),
            entry_pc: f.entry_pc,
            reachable,
        });
    }
    if out.is_empty() {
        let reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
        if !reachable.is_empty() {
            out.push(FunctionInfo {
                selector: None,
                entry_pc: 0,
                reachable,
            });
        }
    }
    out.sort_by_key(|f| f.entry_pc);
    out
}

fn collect_caller_eq_targets(
    func: &FunctionInfo,
    block_facts: &BTreeMap<usize, BlockFacts>,
) -> BTreeSet<TargetKey> {
    let mut out = BTreeSet::new();
    for &bpc in &func.reachable {
        let Some(facts) = block_facts.get(&bpc) else {
            continue;
        };
        let Some(cond) = facts.terminal_cond.as_ref() else {
            continue;
        };
        for truth in [true, false] {
            for fact in derive_facts(cond, truth) {
                if let Fact::CallerEq(key) = fact {
                    out.insert(key);
                }
            }
        }
    }
    out
}

fn expr_has_add_one(expr: &Expr) -> bool {
    let mut budget = 256u32;
    expr_has_add_one_inner(expr, &mut budget)
}

fn expr_has_add_one_inner(expr: &Expr, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    match &*expr.kind {
        ExprNode::Bin { op, lhs, rhs } => {
            if *op == "ADD" && (expr_const_u64(lhs) == Some(1) || expr_const_u64(rhs) == Some(1)) {
                return true;
            }
            expr_has_add_one_inner(lhs, budget) || expr_has_add_one_inner(rhs, budget)
        }
        ExprNode::Sload(inner) | ExprNode::CalldataLoad(inner) | ExprNode::Not(inner) => {
            expr_has_add_one_inner(inner, budget)
        }
        _ => false,
    }
}

fn nonce_increment_ok(func: &FunctionInfo, block_facts: &BTreeMap<usize, BlockFacts>) -> bool {
    let mut saw_add_one = false;
    let mut sloads: Vec<(usize, String)> = Vec::new();
    let mut sstores: Vec<(usize, String, bool)> = Vec::new();
    for &bpc in &func.reachable {
        let Some(facts) = block_facts.get(&bpc) else {
            continue;
        };
        if facts.has_add_one {
            saw_add_one = true;
        }
        for sl in &facts.sloads {
            if let Some(key) = expr_key(&sl.slot) {
                sloads.push((sl.pc, key));
            }
        }
        for st in &facts.sstores {
            if let Some(key) = expr_key(&st.slot) {
                let increments = expr_has_add_one(&st.value);
                sstores.push((st.pc, key, increments));
            }
        }
    }
    for (load_pc, load_key) in &sloads {
        for (store_pc, store_key, increments) in &sstores {
            if load_key != store_key || load_pc >= store_pc {
                continue;
            }
            let unchanged = expr_key_of_store_value_equals_sload(store_key, *store_pc, block_facts);
            if *increments || (saw_add_one && !unchanged) {
                return true;
            }
        }
    }
    false
}

fn expr_key_of_store_value_equals_sload(
    slot_key: &str,
    store_pc: usize,
    block_facts: &BTreeMap<usize, BlockFacts>,
) -> bool {
    let expected = format!("sload({slot_key})");
    for facts in block_facts.values() {
        for st in &facts.sstores {
            if st.pc == store_pc {
                return expr_key(&st.value).as_deref() == Some(expected.as_str());
            }
        }
    }
    false
}

fn analyze_erc2771(raw_bytecode: &[u8]) -> Erc2771Report {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let functions = collect_functions(&analysis.dispatch, &cfg);

    let mut reachable_blocks = BTreeSet::new();
    for f in &functions {
        reachable_blocks.extend(f.reachable.iter().copied());
    }
    let mut block_facts: BTreeMap<usize, BlockFacts> = BTreeMap::new();
    for &bpc in &reachable_blocks {
        if let Some(block) = cfg.blocks.get(&bpc) {
            let facts = eval_block(&insns[block.insn_start..block.insn_end]);
            block_facts.insert(bpc, facts);
        }
    }

    // Deduplicate trailing-sender extraction sites across function reachability.
    let mut extraction_map: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for (fidx, func) in functions.iter().enumerate() {
        for &bpc in &func.reachable {
            let Some(facts) = block_facts.get(&bpc) else {
                continue;
            };
            for load in &facts.calldata_loads {
                if expr_is_sub_calldatasize_20(&load.offset) {
                    extraction_map.entry((bpc, load.pc)).or_insert(fidx);
                }
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();

    // Detector 2: MissingCalldataLenCheckInMsgSender.
    for (&(bpc, pc), &fidx) in &extraction_map {
        let func = &functions[fidx];
        let guarded = all_paths_satisfy(
            &cfg,
            &block_facts,
            func.entry_pc,
            bpc,
            &Requirement::CalldataGe(20),
        );
        if !guarded {
            findings.push(Finding {
                detector: DET_MISSING_LEN_CHECK.to_string(),
                severity: Severity::High,
                pc,
                detail: "trailing 20-byte _msgSender extraction lacks dominating CALLDATASIZE >= 20 guard"
                    .to_string(),
            });
        }
    }

    // Identify ERC2771-gated extraction sites and the forwarder target expressions.
    let mut forwarder_targets: BTreeSet<TargetKey> = BTreeSet::new();
    let mut has_erc2771 = false;
    for (&(_bpc, _pc), &fidx) in &extraction_map {
        let targets = collect_caller_eq_targets(&functions[fidx], &block_facts);
        if !targets.is_empty() {
            has_erc2771 = true;
            forwarder_targets.extend(targets);
        }
    }

    // Detector 1: MulticallErc2771SenderSpoof.
    if has_erc2771 {
        for (fidx, func) in functions.iter().enumerate() {
            if func.selector != Some(SEL_MULTICALL) {
                continue;
            }
            let mut self_delegate_pcs: Vec<(usize, usize)> = Vec::new();
            for &bpc in &func.reachable {
                let Some(facts) = block_facts.get(&bpc) else {
                    continue;
                };
                for dc in &facts.delegatecalls {
                    if expr_is_address(&dc.addr) {
                        self_delegate_pcs.push((bpc, dc.pc));
                    }
                }
            }
            if self_delegate_pcs.is_empty() {
                continue;
            }
            let blocked = !forwarder_targets.is_empty()
                && forwarder_targets.iter().any(|target| {
                    self_delegate_pcs.iter().all(|(bpc, _)| {
                        all_paths_satisfy(
                            &cfg,
                            &block_facts,
                            func.entry_pc,
                            *bpc,
                            &Requirement::CallerNotForwarder(target.clone()),
                        )
                    })
                });
            let reappend = extraction_map.iter().any(|(_, &efidx)| efidx == fidx);
            if !blocked && !reappend {
                findings.push(Finding {
                    detector: DET_MULTICALL_SPOOF.to_string(),
                    severity: Severity::Critical,
                    pc: self_delegate_pcs[0].1,
                    detail: "multicall self-DELEGATECALL does not block trusted forwarder callers and does not re-append the authentic 20-byte sender suffix"
                        .to_string(),
                });
            }
        }
    }

    // Detector 3: UnprotectedTrustedForwarderUpdate.
    for func in &functions {
        if func.selector != Some(SEL_SET_TRUSTED_FORWARDER) {
            continue;
        }
        let mut writes: Vec<(usize, usize)> = Vec::new();
        for &bpc in &func.reachable {
            let Some(facts) = block_facts.get(&bpc) else {
                continue;
            };
            for st in &facts.sstores {
                writes.push((bpc, st.pc));
            }
        }
        for (bpc, pc) in writes {
            if !all_paths_satisfy(
                &cfg,
                &block_facts,
                func.entry_pc,
                bpc,
                &Requirement::CallerIsOwner,
            ) {
                findings.push(Finding {
                    detector: DET_UNPROTECTED_FORWARDER_UPDATE.to_string(),
                    severity: Severity::Critical,
                    pc,
                    detail: "trustedForwarder storage write lacks a dominating CALLER owner guard"
                        .to_string(),
                });
            }
        }
    }

    // Detector 4: ForwarderMissingNonceOrReplayGuard.
    let execute_selectors = [SEL_EXECUTE, SEL_EXECUTE_OZ_V5];
    for func in &functions {
        let Some(selector) = func.selector else {
            continue;
        };
        if !execute_selectors.contains(&selector) {
            continue;
        }
        let mut has_ecrecover = false;
        let mut has_call = false;
        let mut has_suffix = false;
        let mut uses_chainid = false;
        let mut has_timestamp_cmp = false;
        let mut primary_pc = func.entry_pc;
        let mut sink_pcs: BTreeSet<usize> = BTreeSet::new();
        for &bpc in &func.reachable {
            let Some(facts) = block_facts.get(&bpc) else {
                continue;
            };
            if facts
                .terminal_cond
                .as_ref()
                .is_some_and(expr_has_timestamp_comparison)
            {
                has_timestamp_cmp = true;
            }
            let mut is_sink = false;
            for sc in &facts.staticcalls {
                if expr_const_u64(&sc.addr) == Some(1) {
                    has_ecrecover = true;
                    primary_pc = primary_pc.min(sc.pc);
                    is_sink = true;
                }
            }
            if !facts.calls.is_empty() {
                has_call = true;
                is_sink = true;
            }
            if is_sink {
                sink_pcs.insert(bpc);
            }
            if !facts.suffix_evidence_pcs.is_empty() {
                has_suffix = true;
            }
            if facts.has_chainid_used {
                uses_chainid = true;
            }
        }
        if !(has_ecrecover && has_call && has_suffix) {
            continue;
        }
        let nonce_ok = nonce_increment_ok(func, &block_facts);
        let deadline_ok = !has_timestamp_cmp
            || (!sink_pcs.is_empty()
                && sink_pcs.iter().all(|&bpc| {
                    all_paths_satisfy(
                        &cfg,
                        &block_facts,
                        func.entry_pc,
                        bpc,
                        &Requirement::TimestampSafe,
                    )
                }));
        if !(nonce_ok && uses_chainid && deadline_ok) {
            let missing = match (nonce_ok, uses_chainid, deadline_ok) {
                (false, false, _) => "nonce increment and CHAINID replay guard",
                (false, true, _) => "same-slot nonce SLOAD+SSTORE increment",
                (true, false, _) => "CHAINID replay guard",
                (true, true, false) => "safe dominating TIMESTAMP deadline guard",
                (true, true, true) => unreachable!(),
            };
            findings.push(Finding {
                detector: DET_FORWARDER_REPLAY.to_string(),
                severity: Severity::High,
                pc: primary_pc,
                detail: format!("ecrecover forwarder execute lacks {missing}"),
            });
        }
    }

    findings.sort_by(|a, b| {
        a.detector
            .cmp(&b.detector)
            .then(a.pc.cmp(&b.pc))
            .then(a.detail.cmp(&b.detail))
    });
    findings.dedup_by(|a, b| a.detector == b.detector && a.pc == b.pc && a.detail == b.detail);

    Erc2771Report {
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        metadata_stripped: analysis.metadata.is_some(),
        findings,
    }
}

fn detectors(report: &Erc2771Report) -> Vec<&str> {
    report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect()
}

fn has_detector(report: &Erc2771Report, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

// ---------------------------------------------------------------------------
// Synthetic bytecode assembler for offline detector tests.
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

    fn op(&mut self, byte: u8) -> usize {
        let pc = self.code.len();
        self.code.push(byte);
        pc
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u8(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&value);
    }

    fn push2_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.push(0x00);
        self.code.push(0x00);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) -> usize {
        let pc = self.op(0x5b);
        let previous = self.labels.insert(name.to_string(), pc);
        assert!(previous.is_none(), "duplicate label: {name}");
        pc
    }

    fn jump(&mut self, label: &str) {
        self.push2_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push2_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        let fixups = std::mem::take(&mut self.fixups);
        for (pos, label) in fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("undefined label: {label}"));
            assert!(target <= u16::MAX as usize);
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, funcs: &[([u8; 4], &str)], fallback: &str) {
    // if calldatasize < 4 -> fallback
    asm.push_u8(4);
    asm.op(0x36);
    asm.op(0x10);
    asm.jumpi(fallback);
    // selector = calldataload(0) >> 224
    asm.op(0x5f);
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c);
    for (sel, label) in funcs {
        asm.op(0x80);
        asm.push4(*sel);
        asm.op(0x14);
        asm.jumpi(label);
    }
    asm.jump(fallback);
}

fn build_contract(funcs: &[([u8; 4], &str)], bodies: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, funcs, "fallback");
    asm.label("fallback");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    bodies(&mut asm);
    asm.finish()
}

#[derive(Clone, Copy)]
enum FwdTarget {
    Immutable([u8; 20]),
    Storage(u8),
}

const FWD_ADDR: [u8; 20] = [0x11; 20];

fn push_fwd_target(asm: &mut Asm, target: FwdTarget) {
    match target {
        FwdTarget::Immutable(addr) => {
            // Compilers omit leading-zero address bytes, emitting PUSH15..PUSH20.
            let first_nz = addr.iter().position(|&b| b != 0).unwrap_or(addr.len());
            if first_nz == addr.len() {
                asm.op(0x5f);
            } else {
                asm.push_bytes(&addr[first_nz..]);
            }
        }
        FwdTarget::Storage(slot) => {
            asm.push_u8(slot);
            asm.op(0x54);
        }
    }
}

#[derive(Clone, Copy)]
enum LenGuardMode {
    Guarded,
    Unguarded,
    Inverted,
    AfterExtract,
    GuardedGt20,
    GuardedIszero,
    GuardedLt19,
}

fn emit_extract_pattern(asm: &mut Asm) {
    // CALLDATALOAD(CALLDATASIZE - 20) >> 96
    asm.push_u8(20);
    asm.op(0x36);
    asm.op(0x03);
    asm.op(0x35);
    asm.push_u8(0x60);
    asm.op(0x1c);
}

fn emit_extract_body(
    asm: &mut Asm,
    prefix: &str,
    fwd: FwdTarget,
    caller_gate: bool,
    len_mode: LenGuardMode,
) {
    let entry_label = format!("{prefix}:entry");
    if caller_gate {
        asm.op(0x33);
        push_fwd_target(asm, fwd);
        asm.op(0x14);
        asm.jumpi(&entry_label);
        asm.op(0x00);
    }
    asm.label(&entry_label);
    match len_mode {
        LenGuardMode::Guarded => {
            asm.push_u8(20);
            asm.op(0x36);
            asm.op(0x10);
            asm.jumpi(&format!("{prefix}:safe"));
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
            asm.label(&format!("{prefix}:safe"));
            asm.op(0x00);
        }
        LenGuardMode::Inverted => {
            asm.push_u8(20);
            asm.op(0x36);
            asm.op(0x10);
            asm.jumpi(&format!("{prefix}:bad"));
            asm.op(0x00);
            asm.label(&format!("{prefix}:bad"));
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
        }
        LenGuardMode::Unguarded => {
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
        }
        LenGuardMode::AfterExtract => {
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x33);
            push_fwd_target(asm, fwd);
            asm.op(0x14);
            asm.jumpi(&format!("{prefix}:safe"));
            asm.op(0x00);
            asm.label(&format!("{prefix}:safe"));
            asm.op(0x00);
        }
        LenGuardMode::GuardedGt20 => {
            // GT(20, CALLDATASIZE) -> fallback (i.e. CALLDATASIZE < 20 -> safe)
            asm.op(0x36);
            asm.push_u8(20);
            asm.op(0x11);
            asm.jumpi(&format!("{prefix}:safe"));
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
            asm.label(&format!("{prefix}:safe"));
            asm.op(0x00);
        }
        LenGuardMode::GuardedIszero => {
            // ISZERO(LT(CALLDATASIZE, 20)) -> extract (i.e. CALLDATASIZE >= 20)
            asm.push_u8(20);
            asm.op(0x36);
            asm.op(0x10);
            asm.op(0x15);
            asm.jumpi(&format!("{prefix}:extract"));
            asm.op(0x00);
            asm.label(&format!("{prefix}:extract"));
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
        }
        LenGuardMode::GuardedLt19 => {
            // CALLDATASIZE < 19 -> safe, so extraction can run with 19 bytes (underflow).
            asm.push_u8(19);
            asm.op(0x36);
            asm.op(0x10);
            asm.jumpi(&format!("{prefix}:safe"));
            emit_extract_pattern(asm);
            asm.op(0x50);
            asm.op(0x00);
            asm.label(&format!("{prefix}:safe"));
            asm.op(0x00);
        }
    }
}

fn emit_self_delegatecall_body(asm: &mut Asm) {
    asm.op(0x5f);
    asm.op(0x5f);
    asm.push_u8(0x20);
    asm.op(0x5f);
    asm.op(0x30);
    asm.push_u8(0xff);
    asm.op(0xf4);
    asm.op(0x50);
    asm.op(0x00);
}

#[derive(Clone, Copy)]
enum MulticallPatch {
    Vulnerable,
    RejectForwarder,
    ReappendSuffix,
    InvertedForwarderGuard,
    GuardAfterDelegatecall,
    ExternalCallOnly,
}

fn build_multicall_contract(fwd: FwdTarget, patch: MulticallPatch) -> Vec<u8> {
    let funcs = [(SEL_TRANSFER, "transfer"), (SEL_MULTICALL, "multicall")];
    build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(asm, "transfer", fwd, true, LenGuardMode::Guarded);

        asm.label("multicall");
        match patch {
            MulticallPatch::Vulnerable => {
                emit_self_delegatecall_body(asm);
            }
            MulticallPatch::RejectForwarder => {
                asm.op(0x33);
                push_fwd_target(asm, fwd);
                asm.op(0x14);
                asm.jumpi("multicall:revert");
                emit_self_delegatecall_body(asm);
                asm.label("multicall:revert");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
            }
            MulticallPatch::ReappendSuffix => {
                asm.push_u8(20);
                asm.op(0x36);
                asm.op(0x10);
                asm.jumpi("multicall:forward");
                emit_extract_pattern(asm);
                asm.op(0x50);
                asm.label("multicall:forward");
                emit_self_delegatecall_body(asm);
            }
            MulticallPatch::InvertedForwarderGuard => {
                // CALLER != trustedForwarder -> revert (only the forwarder can enter multicall).
                asm.op(0x33);
                push_fwd_target(asm, fwd);
                asm.op(0x14);
                asm.op(0x15);
                asm.jumpi("multicall:revert");
                emit_self_delegatecall_body(asm);
                asm.label("multicall:revert");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
            }
            MulticallPatch::GuardAfterDelegatecall => {
                // Forwarder rejection block is not dominating: delegatecall executes first.
                asm.op(0x5f);
                asm.op(0x5f);
                asm.push_u8(0x20);
                asm.op(0x5f);
                asm.op(0x30);
                asm.push_u8(0xff);
                asm.op(0xf4);
                asm.op(0x50);
                asm.label("multicall:after");
                asm.op(0x33);
                push_fwd_target(asm, fwd);
                asm.op(0x14);
                asm.jumpi("multicall:revert");
                asm.op(0x00);
                asm.label("multicall:revert");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
            }
            MulticallPatch::ExternalCallOnly => {
                // External CALL, not self-DELEGATECALL, must not trigger the spoof detector.
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0x5f);
                asm.push_u8(0x22);
                asm.push_u8(0xff);
                asm.op(0xf1);
                asm.op(0x50);
                asm.op(0x00);
            }
        }
    })
}

fn build_plain_erc2771_contract(fwd: FwdTarget) -> Vec<u8> {
    let funcs = [(SEL_TRANSFER, "transfer")];
    build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(asm, "transfer", fwd, true, LenGuardMode::Guarded);
    })
}

fn build_plain_multicall_contract() -> Vec<u8> {
    let funcs = [(SEL_MULTICALL, "multicall")];
    build_contract(&funcs, |asm| {
        asm.label("multicall");
        emit_self_delegatecall_body(asm);
    })
}

#[derive(Clone, Copy)]
enum SetterMode {
    Unprotected,
    CallerOwnerEqTrue,
    CallerOwnerOwnableStyle,
    OriginGuard,
    InvertedPolarity,
    GuardAfterSstore,
}

fn build_setter_contract(mode: SetterMode) -> Vec<u8> {
    let funcs = [(SEL_SET_TRUSTED_FORWARDER, "set")];
    build_contract(&funcs, |asm| {
        asm.label("set");
        match mode {
            SetterMode::Unprotected => {
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x00);
            }
            SetterMode::CallerOwnerEqTrue => {
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x54);
                asm.op(0x14);
                asm.jumpi("set:write");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("set:write");
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x00);
            }
            SetterMode::CallerOwnerOwnableStyle => {
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x54);
                asm.op(0x14);
                asm.op(0x15);
                asm.jumpi("set:revert");
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x00);
                asm.label("set:revert");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
            }
            SetterMode::OriginGuard => {
                asm.op(0x32);
                asm.op(0x5f);
                asm.op(0x54);
                asm.op(0x14);
                asm.jumpi("set:write");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("set:write");
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x00);
            }
            SetterMode::InvertedPolarity => {
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x54);
                asm.op(0x14);
                asm.op(0x15);
                asm.jumpi("set:write");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("set:write");
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x00);
            }
            SetterMode::GuardAfterSstore => {
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x55);
                asm.op(0x33);
                asm.op(0x5f);
                asm.op(0x54);
                asm.op(0x14);
                asm.jumpi("set:done");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("set:done");
                asm.op(0x00);
            }
        }
    })
}

#[derive(Clone, Copy)]
enum NonceMode {
    Good,
    Missing,
    DifferentSlot,
    NoIncrement,
    NoIncrementWithNoise,
    TransientTstore,
}

#[derive(Clone, Copy)]
enum DeadlineMode {
    Absent,
    Good,
    Inverted,
}

fn build_forwarder_contract(
    execute_selector: [u8; 4],
    nonce: NonceMode,
    chainid: bool,
    deadline: DeadlineMode,
    include_suffix: bool,
) -> Vec<u8> {
    let funcs = [(execute_selector, "execute")];
    build_contract(&funcs, |asm| {
        asm.label("execute");
        match deadline {
            DeadlineMode::Absent => {}
            DeadlineMode::Good => {
                // require(timestamp <= 0x50): if timestamp > deadline revert.
                asm.push_u8(0x50);
                asm.op(0x42);
                asm.op(0x11);
                asm.op(0x15);
                asm.jumpi("execute:deadline_ok");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("execute:deadline_ok");
            }
            DeadlineMode::Inverted => {
                // Inverted: timestamp > deadline -> continue (accepts expired signatures).
                asm.push_u8(0x50);
                asm.op(0x42);
                asm.op(0x11);
                asm.jumpi("execute:deadline_ok");
                asm.op(0x5f);
                asm.op(0x5f);
                asm.op(0xfd);
                asm.label("execute:deadline_ok");
            }
        }

        // ecrecover precompile 0x01 via STATICCALL(gas, 1, ...)
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(1);
        asm.push_u8(0xff);
        asm.op(0xfa);
        asm.op(0x50);

        if chainid {
            asm.op(0x46);
            asm.push_u8(1);
            asm.op(0x14);
            asm.jumpi("execute:chain_ok");
            asm.op(0x5f);
            asm.op(0x5f);
            asm.op(0xfd);
            asm.label("execute:chain_ok");
        }

        match nonce {
            NonceMode::Good => {
                asm.push_u8(5);
                asm.op(0x54);
                asm.push_u8(1);
                asm.op(0x01);
                asm.push_u8(5);
                asm.op(0x55);
            }
            NonceMode::DifferentSlot => {
                asm.push_u8(5);
                asm.op(0x54);
                asm.push_u8(1);
                asm.op(0x01);
                asm.push_u8(6);
                asm.op(0x55);
            }
            NonceMode::NoIncrement => {
                asm.push_u8(5);
                asm.op(0x54);
                asm.push_u8(5);
                asm.op(0x55);
            }
            NonceMode::NoIncrementWithNoise => {
                // Unrelated ADD 1 must not make an unchanged nonce write count as an increment.
                asm.push_u8(1);
                asm.push_u8(2);
                asm.op(0x01);
                asm.op(0x50);
                asm.push_u8(5);
                asm.op(0x54);
                asm.push_u8(5);
                asm.op(0x55);
            }
            NonceMode::TransientTstore => {
                // Transient storage nonce is replayable in the next transaction.
                asm.push_u8(5);
                asm.op(0x5c);
                asm.push_u8(1);
                asm.op(0x01);
                asm.push_u8(5);
                asm.op(0x5d);
            }
            NonceMode::Missing => {}
        }

        if include_suffix {
            // Copy 20 bytes of calldata into memory to model the appended suffix buffer.
            asm.push_u8(20);
            asm.op(0x5f);
            asm.op(0x5f);
            asm.op(0x37);
        }

        // Forward via CALL with an inner buffer.
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(0x34);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(0x22);
        asm.push_u8(0xff);
        asm.op(0xf1);
        asm.op(0x50);
        asm.op(0x00);
    })
}

// ---------------------------------------------------------------------------
// Offline tests.
// ---------------------------------------------------------------------------

#[test]
fn self_contained_keccak_matches_known_vectors() {
    assert_eq!(
        hex::encode(self_keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(self_keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn keccak_matches_evm_re_helper() {
    for data in [
        b"".as_slice(),
        b"abc".as_slice(),
        b"transfer(address,uint256)",
    ] {
        assert_eq!(
            format!("0x{}", hex::encode(self_keccak256(data))),
            keccak256_hex(data)
        );
    }
}

#[test]
fn selector_is_trusted_forwarder_matches_known_value() {
    assert_eq!(
        selector("isTrustedForwarder(address)"),
        SEL_IS_TRUSTED_FORWARDER
    );
    assert_eq!(selector_hex(SEL_IS_TRUSTED_FORWARDER), "0x572b6c05");
}

#[test]
fn selector_trusted_forwarder_matches_known_value() {
    assert_eq!(selector("trustedForwarder()"), SEL_TRUSTED_FORWARDER);
    assert_eq!(selector_hex(SEL_TRUSTED_FORWARDER), "0x7da0a877");
}

#[test]
fn selector_multicall_matches_known_value() {
    assert_eq!(selector("multicall(bytes[])"), SEL_MULTICALL);
    assert_eq!(selector_hex(SEL_MULTICALL), "0xac9650d8");
}

#[test]
fn selector_set_trusted_forwarder_matches_known_value() {
    assert_eq!(
        selector("setTrustedForwarder(address)"),
        SEL_SET_TRUSTED_FORWARDER
    );
    assert_eq!(selector_hex(SEL_SET_TRUSTED_FORWARDER), "0xda742228");
}

#[test]
fn selector_execute_and_verify_match_known_values() {
    assert_eq!(
        selector("execute((address,address,uint256,uint256,uint256,bytes),bytes)"),
        SEL_EXECUTE
    );
    assert_eq!(selector_hex(SEL_EXECUTE), "0x47153f82");
    assert_eq!(
        selector("execute((address,address,uint256,uint256,uint48,uint48,bytes))"),
        SEL_EXECUTE_OZ_V5
    );
    assert_eq!(selector_hex(SEL_EXECUTE_OZ_V5), "0x1c0f647b");
    assert_eq!(
        selector("verify((address,address,uint256,uint256,uint256,bytes),bytes)"),
        SEL_VERIFY
    );
    assert_eq!(selector_hex(SEL_VERIFY), "0xbf5d3bdb");
}

#[test]
fn selector_transfer_control_matches_known_value() {
    assert_eq!(selector("transfer(address,uint256)"), SEL_TRANSFER);
    assert_eq!(selector_hex(SEL_TRANSFER), "0xa9059cbb");
}

#[test]
fn vulnerable_multicall_erc2771_is_detected_as_critical() {
    let code = build_multicall_contract(FwdTarget::Immutable(FWD_ADDR), MulticallPatch::Vulnerable);
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_MULTICALL_SPOOF]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn vulnerable_multicall_with_storage_forwarder_is_detected() {
    let code = build_multicall_contract(FwdTarget::Storage(3), MulticallPatch::Vulnerable);
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MULTICALL_SPOOF));
    assert!(!has_detector(&report, DET_MISSING_LEN_CHECK));
}

#[test]
fn erc2771_without_multicall_is_clean() {
    let code = build_plain_erc2771_contract(FwdTarget::Immutable(FWD_ADDR));
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn plain_multicall_without_erc2771_is_clean() {
    let code = build_plain_multicall_contract();
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn patched_multicall_rejecting_forwarder_is_clean() {
    let code = build_multicall_contract(
        FwdTarget::Immutable(FWD_ADDR),
        MulticallPatch::RejectForwarder,
    );
    let report = analyze_erc2771(&code);
    assert!(!has_detector(&report, DET_MULTICALL_SPOOF));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn patched_multicall_reappending_suffix_is_clean() {
    let code = build_multicall_contract(
        FwdTarget::Immutable(FWD_ADDR),
        MulticallPatch::ReappendSuffix,
    );
    let report = analyze_erc2771(&code);
    assert!(!has_detector(&report, DET_MULTICALL_SPOOF));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn missing_calldata_length_check_is_detected_high() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Unguarded,
        );
    });
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == DET_MISSING_LEN_CHECK)
        .unwrap();
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn inverted_calldata_length_polarity_is_detected() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Inverted,
        );
    });
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
}

#[test]
fn calldata_length_guard_after_extraction_is_detected() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::AfterExtract,
        );
    });
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
}

#[test]
fn guarded_calldata_length_check_is_clean() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Guarded,
        );
    });
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn calldata_gt_19_guard_is_clean() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        asm.op(0x33);
        push_fwd_target(asm, FwdTarget::Immutable(FWD_ADDR));
        asm.op(0x14);
        asm.jumpi("transfer:body");
        asm.op(0x00);
        asm.label("transfer:body");
        // size > 19 => size >= 20
        asm.push_u8(19);
        asm.op(0x36);
        asm.op(0x11);
        asm.jumpi("transfer:extract");
        asm.op(0x00);
        asm.label("transfer:extract");
        emit_extract_pattern(asm);
        asm.op(0x50);
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unprotected_trusted_forwarder_setter_is_detected_critical() {
    let code = build_setter_contract(SetterMode::Unprotected);
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_UNPROTECTED_FORWARDER_UPDATE]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn caller_owner_guard_protects_forwarder_setter() {
    for mode in [
        SetterMode::CallerOwnerEqTrue,
        SetterMode::CallerOwnerOwnableStyle,
    ] {
        let code = build_setter_contract(mode);
        let report = analyze_erc2771(&code);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn origin_owner_guard_does_not_protect_forwarder_setter() {
    let code = build_setter_contract(SetterMode::OriginGuard);
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_UNPROTECTED_FORWARDER_UPDATE));
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn inverted_caller_guard_does_not_protect_forwarder_setter() {
    let code = build_setter_contract(SetterMode::InvertedPolarity);
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_UNPROTECTED_FORWARDER_UPDATE));
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn guard_after_sstore_does_not_protect_forwarder_setter() {
    let code = build_setter_contract(SetterMode::GuardAfterSstore);
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_UNPROTECTED_FORWARDER_UPDATE));
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn forwarder_missing_nonce_is_detected_high() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::Missing,
        true,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(report.findings[0].detail.contains("nonce"));
}

#[test]
fn forwarder_missing_chainid_is_detected_high() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::Good,
        false,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
    assert!(report.findings[0].detail.contains("CHAINID"));
}

#[test]
fn forwarder_same_slot_nonce_without_increment_is_detected() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::NoIncrement,
        true,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
}

#[test]
fn forwarder_nonce_on_different_slot_is_detected() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::DifferentSlot,
        true,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
}

#[test]
fn clean_forwarder_with_nonce_chainid_deadline_and_ecrecover_is_clean() {
    let code =
        build_forwarder_contract(SEL_EXECUTE, NonceMode::Good, true, DeadlineMode::Good, true);
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn forwarder_without_deadline_still_satisfies_replay_detector() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::Good,
        true,
        DeadlineMode::Absent,
        true,
    );
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn oz_v5_execute_selector_is_also_analyzed() {
    let bad = build_forwarder_contract(
        SEL_EXECUTE_OZ_V5,
        NonceMode::Good,
        false,
        DeadlineMode::Good,
        true,
    );
    let bad_report = analyze_erc2771(&bad);
    assert!(has_detector(&bad_report, DET_FORWARDER_REPLAY));

    let good = build_forwarder_contract(
        SEL_EXECUTE_OZ_V5,
        NonceMode::Good,
        true,
        DeadlineMode::Good,
        true,
    );
    let good_report = analyze_erc2771(&good);
    assert!(
        good_report.findings.is_empty(),
        "{:?}",
        good_report.findings
    );
}

#[test]
fn forwarder_without_suffix_append_is_not_flagged() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::Missing,
        false,
        DeadlineMode::Good,
        false,
    );
    let report = analyze_erc2771(&code);
    assert!(!has_detector(&report, DET_FORWARDER_REPLAY));
}

#[test]
fn cbor_metadata_spoof_is_stripped_and_ignored() {
    let mut code = build_plain_erc2771_contract(FwdTarget::Immutable(FWD_ADDR));
    let clean_len = code.len();
    // Payload embeds a raw trailing-sender + self-delegatecall byte sequence inside CBOR.
    let spoof_payload = [
        0x60, 0x14, 0x36, 0x03, 0x35, 0x60, 0x60, 0x1c, 0x50, 0x30, 0x5f, 0x5f, 0x5f, 0x5f, 0xff,
        0xf4,
    ];
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x64); // text(4)
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58); // bytes with 1-byte length
    cbor.push(spoof_payload.len() as u8);
    cbor.extend_from_slice(&spoof_payload);
    let cbor_len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_erc2771(&code);
    assert!(report.metadata_stripped);
    assert_eq!(report.exec_len, clean_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unreachable_data_section_does_not_trigger_detectors() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        asm.jump("transfer:end");
        // Dead data block jumped over: contains unguarded extraction + delegatecall.
        asm.raw(&[
            0x60, 0x14, 0x36, 0x03, 0x35, 0x60, 0x60, 0x1c, 0x50, 0x30, 0x5f, 0x5f, 0x5f, 0x5f,
            0xff, 0xf4, 0x00,
        ]);
        asm.label("transfer:end");
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let code = build_multicall_contract(FwdTarget::Immutable(FWD_ADDR), MulticallPatch::Vulnerable);
    let report_a = analyze_erc2771(&code);
    let report_b = analyze_erc2771(&code);
    let json_a = serde_json::to_string(&report_a).unwrap();
    let json_b = serde_json::to_string(&report_b).unwrap();
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\"detector\":\"MulticallErc2771SenderSpoof\""));
    assert!(json_a.contains("\"severity\":\"critical\""));

    let sorted_report = analyze_erc2771(&code);
    let found: Vec<&str> = sorted_report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect();
    let mut expected = found.clone();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn malformed_and_truncated_bytecode_do_not_panic() {
    for bytes in [
        [].as_slice(),
        &[0x61][..],
        &[0x61, 0x12][..],
        &[0x7f, 0x01, 0x02][..],
        &[0xfe, 0xff, 0x00][..],
    ] {
        let report = analyze_erc2771(bytes);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn adversarial_24kib_reachable_code_is_bounded_under_one_second() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        let block_count = 770usize;
        for i in 0..block_count {
            asm.label(&format!("adv{i}"));
            // Expression/stack churn plus a const-width filler.
            asm.push_u8(1);
            asm.op(0x5f);
            asm.op(0x01);
            asm.op(0x50);
            asm.push_bytes(&[i as u8; 20]);
            asm.op(0x50);
            if i + 1 < block_count {
                asm.jump(&format!("adv{}", i + 1));
            } else {
                asm.jump("adv:extract_entry");
            }
        }
        // Final guarded extraction so the analyzer also runs CFG guard BFS.
        asm.label("adv:extract_entry");
        asm.push_u8(20);
        asm.op(0x36);
        asm.op(0x10);
        asm.jumpi("adv:safe");
        emit_extract_pattern(asm);
        asm.op(0x50);
        asm.op(0x00);
        asm.label("adv:safe");
        asm.op(0x00);
    });
    assert!(code.len() >= 24 * 1024, "len={}", code.len());
    let start = Instant::now();
    let report = analyze_erc2771(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs_f64() < 1.0, "elapsed={elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn multi_finding_report_contains_all_expected_detectors() {
    // Compose one synthetic contract exposing all four weak patterns.
    let funcs = [
        (SEL_TRANSFER, "transfer"),
        (SEL_MULTICALL, "multicall"),
        (SEL_SET_TRUSTED_FORWARDER, "set"),
        (SEL_EXECUTE, "execute"),
    ];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Unguarded,
        );

        asm.label("multicall");
        emit_self_delegatecall_body(asm);

        asm.label("set");
        asm.op(0x33);
        asm.op(0x5f);
        asm.op(0x55);
        asm.op(0x00);

        asm.label("execute");
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(1);
        asm.push_u8(0xff);
        asm.op(0xfa);
        asm.op(0x50);
        asm.push_u8(20);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x37);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(0x34);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(0x22);
        asm.push_u8(0xff);
        asm.op(0xf1);
        asm.op(0x50);
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MULTICALL_SPOOF));
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
    assert!(has_detector(&report, DET_UNPROTECTED_FORWARDER_UPDATE));
    assert!(has_detector(&report, DET_FORWARDER_REPLAY));
    let mut sorted = detectors(&report);
    sorted.sort();
    let mut original = detectors(&report);
    assert_eq!(original, sorted);
    original.dedup();
    assert_eq!(original.len(), 4);
}

#[test]
fn inverted_multicall_forwarder_guard_still_flags_spoof() {
    let code = build_multicall_contract(
        FwdTarget::Immutable(FWD_ADDR),
        MulticallPatch::InvertedForwarderGuard,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_MULTICALL_SPOOF]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn non_dominating_forwarder_guard_after_delegatecall_still_flags_spoof() {
    let code = build_multicall_contract(
        FwdTarget::Immutable(FWD_ADDR),
        MulticallPatch::GuardAfterDelegatecall,
    );
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MULTICALL_SPOOF));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == DET_MULTICALL_SPOOF)
        .unwrap();
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn multicall_external_call_does_not_trigger_spoof_detector() {
    let code = build_multicall_contract(
        FwdTarget::Immutable(FWD_ADDR),
        MulticallPatch::ExternalCallOnly,
    );
    let report = analyze_erc2771(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn push15_to_push19_leading_zero_forwarders_are_recognized() {
    for zero_bytes in 1usize..=5 {
        let mut addr = [0u8; 20];
        addr[zero_bytes..].fill(0x22 + zero_bytes as u8);
        let sig_len = 20 - zero_bytes;
        let push_opcode = 0x5f + sig_len as u8;
        let code = build_multicall_contract(FwdTarget::Immutable(addr), MulticallPatch::Vulnerable);
        assert!(
            code.windows(sig_len + 1)
                .any(|w| w[0] == push_opcode && w[1..] == addr[zero_bytes..]),
            "expected PUSH{sig_len} encoding for {zero_bytes} leading zero byte(s)"
        );
        let report = analyze_erc2771(&code);
        assert!(
            has_detector(&report, DET_MULTICALL_SPOOF),
            "PUSH{sig_len} forwarder must be recognized"
        );

        let patched =
            build_multicall_contract(FwdTarget::Immutable(addr), MulticallPatch::RejectForwarder);
        let patched_report = analyze_erc2771(&patched);
        assert!(
            patched_report.findings.is_empty(),
            "PUSH{sig_len} reject-forwarder patch must be clean: {:?}",
            patched_report.findings
        );
    }
}

#[test]
fn dispatcher_lt_4_does_not_satisfy_calldata_ge_20() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Unguarded,
        );
    });
    assert!(
        code.windows(4).any(|w| w == [0x60, 0x04, 0x36, 0x10]),
        "dispatcher should contain the standard CALLDATASIZE < 4 guard"
    );
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
}

#[test]
fn calibrated_calldata_len_guards_have_expected_polarity() {
    for mode in [LenGuardMode::GuardedGt20, LenGuardMode::GuardedIszero] {
        let code = build_contract(&[(SEL_TRANSFER, "transfer")], |asm| {
            asm.label("transfer");
            emit_extract_body(asm, "transfer", FwdTarget::Immutable(FWD_ADDR), true, mode);
        });
        let report = analyze_erc2771(&code);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    let code = build_contract(&[(SEL_TRANSFER, "transfer")], |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::GuardedLt19,
        );
    });
    let report = analyze_erc2771(&code);
    assert!(has_detector(&report, DET_MISSING_LEN_CHECK));
}

#[test]
fn view_only_verify_is_not_flagged_as_missing_replay_guard() {
    let funcs = [(SEL_VERIFY, "verify")];
    let code = build_contract(&funcs, |asm| {
        asm.label("verify");
        // ecrecover STATICCALL only: no external CALL, no state mutation.
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(1);
        asm.push_u8(0xff);
        asm.op(0xfa);
        asm.op(0x50);
        // Suffix-buffer copy to make sure the suffix heuristic alone cannot trigger.
        asm.push_u8(20);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x37);
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    assert!(!has_detector(&report, DET_FORWARDER_REPLAY));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn transient_tstore_only_nonce_is_detected() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::TransientTstore,
        true,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(report.findings[0].detail.contains("nonce"));
}

#[test]
fn unchanged_nonce_with_unrelated_add_one_noise_is_detected() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::NoIncrementWithNoise,
        true,
        DeadlineMode::Good,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
    assert!(report.findings[0].detail.contains("nonce"));
}

#[test]
fn inverted_timestamp_deadline_check_is_detected() {
    let code = build_forwarder_contract(
        SEL_EXECUTE,
        NonceMode::Good,
        true,
        DeadlineMode::Inverted,
        true,
    );
    let report = analyze_erc2771(&code);
    assert_eq!(detectors(&report), vec![DET_FORWARDER_REPLAY]);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(report.findings[0].detail.contains("TIMESTAMP"));
}

#[test]
fn decoy_caller_owner_guard_in_other_function_does_not_protect_setter() {
    let funcs = [(SEL_TRANSFER, "decoy"), (SEL_SET_TRUSTED_FORWARDER, "set")];
    let code = build_contract(&funcs, |asm| {
        asm.label("decoy");
        asm.op(0x33); // CALLER
        asm.op(0x5f);
        asm.op(0x54); // SLOAD(0)
        asm.op(0x14);
        asm.jumpi("decoy:ok");
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0xfd);
        asm.label("decoy:ok");
        asm.op(0x00);
        asm.label("set");
        asm.op(0x33);
        asm.op(0x5f);
        asm.op(0x55);
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == DET_UNPROTECTED_FORWARDER_UPDATE)
        .expect("setter must be flagged despite unrelated owner guard");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn cbor_and_dead_data_with_selectors_and_delegatecall_are_ignored() {
    let funcs = [(SEL_TRANSFER, "transfer")];
    let mut code = build_contract(&funcs, |asm| {
        asm.label("transfer");
        emit_extract_body(
            asm,
            "transfer",
            FwdTarget::Immutable(FWD_ADDR),
            true,
            LenGuardMode::Guarded,
        );
        // Dead data after STOP: selectors + self-DELEGATECALL must be unreachable.
        asm.raw(&[
            0x63, 0xac, 0x96, 0x50, 0xd8, // multicall(bytes[])
            0x63, 0x57, 0x2b, 0x6c, 0x05, // isTrustedForwarder(address)
            0x30, 0x5f, 0x5f, 0x5f, 0x5f, 0xff, 0xf4, // ADDRESS ... DELEGATECALL
            0x00,
        ]);
    });
    let spoof_payload = [
        0x63, 0xac, 0x96, 0x50, 0xd8, 0x63, 0x57, 0x2b, 0x6c, 0x05, 0x30, 0x5f, 0x5f, 0x5f, 0x5f,
        0xff, 0xf4,
    ];
    let mut cbor = vec![
        0xa1,
        0x64,
        b'i',
        b'p',
        b'f',
        b's',
        0x58,
        spoof_payload.len() as u8,
    ];
    cbor.extend_from_slice(&spoof_payload);
    let cbor_len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_erc2771(&code);
    assert!(report.metadata_stripped);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn ecrecover_suffix_without_external_call_is_not_flagged() {
    let funcs = [(SEL_EXECUTE, "execute")];
    let code = build_contract(&funcs, |asm| {
        asm.label("execute");
        // View-only ecrecover path without external CALL or state mutation.
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.push_u8(1);
        asm.push_u8(0xff);
        asm.op(0xfa);
        asm.op(0x50);
        asm.push_u8(20);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x37);
        asm.op(0x00);
    });
    let report = analyze_erc2771(&code);
    assert!(!has_detector(&report, DET_FORWARDER_REPLAY));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
