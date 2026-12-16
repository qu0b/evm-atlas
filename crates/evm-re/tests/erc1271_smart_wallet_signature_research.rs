//! Offline Stage-3 research analyzer for EIP-1271 smart-wallet and ERC-6492
//! counterfactual-signature verifiers.
//!
//! The test target is intentionally self-contained: a small EVM disassembler,
//! CBOR metadata stripper, CFG builder, symbolic stack/memory dataflow engine,
//! four guard/dominance detectors, and deterministic JSON report writer live
//! in this file. It never calls the unmerged `evm_re::analyze` pipeline.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256
// ---------------------------------------------------------------------------

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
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
    const ROT: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    let rol = |x: u64, n: u32| -> u64 { if n == 0 { x } else { x.rotate_left(n) } };
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                a[idx] = b[idx] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + RATE <= data.len() {
        let block = &data[offset..offset + RATE];
        for (i, lane) in block.chunks_exact(8).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
        offset += RATE;
    }
    let mut block = [0u8; RATE];
    let rem = &data[offset..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for (i, lane) in block.chunks_exact(8).enumerate() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(lane);
        state[i] ^= u64::from_le_bytes(bytes);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (i, lane) in state[..4].iter().enumerate() {
        let bytes = lane.to_le_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
    }
    out
}

fn selector4(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn selector_u32(sig: &str) -> u32 {
    u32::from_be_bytes(selector4(sig))
}

const SEL_1271: u32 = 0x1626_ba7e;
const SEL_1271_LEGACY: u32 = 0x20c1_3b0b;
const SEL_OWNER: u32 = 0x8da5_cb5b;
const SEL_IS_OWNER: u32 = 0x2f54_bf6e;

fn sel_bytes(sel: u32) -> [u8; 4] {
    sel.to_be_bytes()
}

fn left_aligned_bytes(sel: [u8; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&sel);
    out
}

fn right_aligned_bytes(sel: [u8; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[28..].copy_from_slice(&sel);
    out
}

fn erc6492_magic_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        out[i] = 0x64;
        out[i + 1] = 0x92;
        i += 2;
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal U256 (big-endian bytes)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct U256([u8; 32]);

impl U256 {
    const ZERO: Self = Self([0u8; 32]);

    fn from_u64(v: u64) -> Self {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&v.to_be_bytes());
        Self(out)
    }

    fn from_be_slice(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[32 - n..].copy_from_slice(&bytes[bytes.len() - n..]);
        Self(out)
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        self.0
    }

    fn is_zero(self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    fn as_u64(self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[24..]);
        Some(u64::from_be_bytes(b))
    }

    fn high4(self) -> [u8; 4] {
        [self.0[0], self.0[1], self.0[2], self.0[3]]
    }

    fn low4(self) -> [u8; 4] {
        [self.0[28], self.0[29], self.0[30], self.0[31]]
    }

    fn bit(self, idx: usize) -> bool {
        let byte = 31 - idx / 8;
        let shift = idx % 8;
        ((self.0[byte] >> shift) & 1) != 0
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let mut out = [0u8; 32];
        for i in 0..256 {
            if self.bit(i) && i + (shift as usize) < 256 {
                let dest = i + shift as usize;
                out[31 - dest / 8] |= 1 << (dest % 8);
            }
        }
        Self(out)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let mut out = [0u8; 32];
        for i in shift as usize..256 {
            if self.bit(i) {
                let dest = i - shift as usize;
                out[31 - dest / 8] |= 1 << (dest % 8);
            }
        }
        Self(out)
    }

    fn and(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] & other.0[i];
        }
        Self(out)
    }

    fn or(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] | other.0[i];
        }
        Self(out)
    }

    fn xor(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] ^ other.0[i];
        }
        Self(out)
    }

    fn not(self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = !self.0[i];
        }
        Self(out)
    }

    fn wrapping_add(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = self.0[i] as u16 + other.0[i] as u16 + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        Self(out)
    }

    fn wrapping_sub(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let diff = self.0[i] as i16 - other.0[i] as i16 - borrow;
            if diff < 0 {
                out[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                out[i] = diff as u8;
                borrow = 0;
            }
        }
        Self(out)
    }
}

fn bool_word(cond: bool) -> U256 {
    U256::from_u64(u64::from(cond))
}

// ---------------------------------------------------------------------------
// Report schema + deterministic JSON serializer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    High,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    detector: &'static str,
    severity: Severity,
    pc: usize,
    reason: String,
    function: Option<String>,
}

#[derive(Clone, Debug)]
struct Report {
    schema: &'static str,
    bytecode_len: usize,
    metadata_stripped: bool,
    reachable_blocks: usize,
    total_blocks: usize,
    findings: Vec<Finding>,
}

impl Report {
    fn detectors(&self) -> BTreeSet<&'static str> {
        self.findings.iter().map(|f| f.detector).collect()
    }

    fn findings_for(&self, detector: &str) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.detector == detector)
            .collect()
    }

    fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"schema\":\"");
        out.push_str(&json_escape(self.schema));
        out.push_str("\",\"bytecode_len\":");
        out.push_str(&self.bytecode_len.to_string());
        out.push_str(",\"metadata_stripped\":");
        out.push_str(if self.metadata_stripped {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"reachable_blocks\":");
        out.push_str(&self.reachable_blocks.to_string());
        out.push_str(",\"total_blocks\":");
        out.push_str(&self.total_blocks.to_string());
        out.push_str(",\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"detector\":\"");
            out.push_str(&json_escape(f.detector));
            out.push_str("\",\"severity\":\"");
            out.push_str(f.severity.as_str());
            out.push_str("\",\"pc\":");
            out.push_str(&f.pc.to_string());
            out.push_str(",\"reason\":\"");
            out.push_str(&json_escape(&f.reason));
            out.push_str("\",\"function\":");
            match &f.function {
                Some(name) => {
                    out.push('"');
                    out.push_str(&json_escape(name));
                    out.push('"');
                }
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Metadata stripping, disassembly, basic blocks
// ---------------------------------------------------------------------------

fn strip_cbor_metadata(code: &[u8]) -> (&[u8], bool) {
    if code.len() < 3 {
        return (code, false);
    }
    let end = code.len() - 2;
    let meta_len = u16::from_be_bytes([code[end], code[end + 1]]) as usize;
    if meta_len == 0 || meta_len + 2 > code.len() {
        return (code, false);
    }
    let start = end - meta_len;
    let candidate = &code[start..end];
    if valid_cbor_map(candidate) {
        (&code[..start], true)
    } else {
        (code, false)
    }
}

fn valid_cbor_map(bytes: &[u8]) -> bool {
    if bytes.is_empty() || (bytes[0] >> 5) != 5 {
        return false;
    }
    match cbor_item_len(bytes, 0, 0) {
        Ok(next) => next == bytes.len(),
        Err(()) => false,
    }
}

fn cbor_head(bytes: &[u8], pos: usize) -> Result<(u8, u64, usize), ()> {
    let first = *bytes.get(pos).ok_or(())?;
    let major = first >> 5;
    let ai = first & 0x1f;
    let (value, next) = match ai {
        0..=23 => (u64::from(ai), pos + 1),
        24 => (u64::from(*bytes.get(pos + 1).ok_or(())?), pos + 2),
        25 => {
            let b = bytes.get(pos + 1..pos + 3).ok_or(())?;
            (u64::from(u16::from_be_bytes([b[0], b[1]])), pos + 3)
        }
        26 => {
            let b = bytes.get(pos + 1..pos + 5).ok_or(())?;
            (
                u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
                pos + 5,
            )
        }
        27 => {
            let b = bytes.get(pos + 1..pos + 9).ok_or(())?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(b);
            (u64::from_be_bytes(arr), pos + 9)
        }
        _ => return Err(()),
    };
    Ok((major, value, next))
}

fn cbor_item_len(bytes: &[u8], pos: usize, depth: usize) -> Result<usize, ()> {
    if depth > 16 {
        return Err(());
    }
    let (major, value, next) = cbor_head(bytes, pos)?;
    match major {
        0 | 1 => Ok(next),
        2 | 3 => {
            let n = usize::try_from(value).map_err(|_| ())?;
            let end = next.checked_add(n).ok_or(())?;
            if end > bytes.len() { Err(()) } else { Ok(end) }
        }
        4 => {
            let mut cur = next;
            for _ in 0..value {
                cur = cbor_item_len(bytes, cur, depth + 1)?;
            }
            Ok(cur)
        }
        5 => {
            let mut cur = next;
            for _ in 0..value {
                cur = cbor_item_len(bytes, cur, depth + 1)?;
                cur = cbor_item_len(bytes, cur, depth + 1)?;
            }
            Ok(cur)
        }
        6 => cbor_item_len(bytes, next, depth + 1),
        7 => Ok(next),
        _ => Err(()),
    }
}

#[derive(Clone, Debug)]
struct Insn {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

fn disassemble(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 2 + 1);
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let imm_start = pc + 1;
        let imm_end = (imm_start + imm_len).min(code.len());
        let mut imm = code[imm_start..imm_end].to_vec();
        if imm.len() < imm_len {
            imm.resize(imm_len, 0);
        }
        let byte_len = 1 + imm_len;
        out.push(Insn { pc, op, imm });
        pc += byte_len;
    }
    out
}

fn is_terminator(op: u8) -> bool {
    matches!(op, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff)
}

#[derive(Clone, Debug)]
struct Block {
    start_pc: usize,
    insn_start: usize,
    insn_end: usize,
}

fn build_blocks(insns: &[Insn]) -> Vec<Block> {
    if insns.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (i, insn) in insns.iter().enumerate() {
        if insn.op == 0x5b {
            leaders.insert(i);
        }
        if is_terminator(insn.op) && i + 1 < insns.len() {
            leaders.insert(i + 1);
        }
    }
    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut blocks = Vec::with_capacity(leader_vec.len());
    for (k, &start_idx) in leader_vec.iter().enumerate() {
        let end_idx = if k + 1 < leader_vec.len() {
            leader_vec[k + 1]
        } else {
            insns.len()
        };
        if start_idx >= end_idx {
            continue;
        }
        blocks.push(Block {
            start_pc: insns[start_idx].pc,
            insn_start: start_idx,
            insn_end: end_idx,
        });
    }
    blocks
}

// ---------------------------------------------------------------------------
// Symbolic values and conditions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MagicAlign {
    Left,
    Right,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SizeCmpOp {
    Lt,
    Gt,
    Eq,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CmpOp {
    Lt,
    Gt,
    Eq,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CondKind {
    CallSuccess(usize),
    RetSizeCmp {
        call: usize,
        op: SizeCmpOp,
        bound: u64,
    },
    MagicEq {
        call: usize,
        align: MagicAlign,
        selector: u32,
    },
    RetWordTruthy(usize),
    RetWordEqConst(usize, U256),
    SignerZero(usize),
    SignerEqOwner(usize),
    SignerStorageZero(usize),
    StorageZero(Option<U256>),
    StorageEq(Option<U256>, U256),
    TransientStorageZero(Option<U256>),
    TransientStorageEq(Option<U256>, U256),
    ExtCodeSizeZero,
    SelectorEq(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Cond {
    kind: CondKind,
    negated: bool,
}

impl Cond {
    fn new(kind: CondKind) -> Self {
        Self {
            kind,
            negated: false,
        }
    }

    fn negated(self) -> Self {
        Self {
            kind: self.kind,
            negated: !self.negated,
        }
    }

    /// Underlying kind boolean value when the whole `Cond` has value `branch_value`.
    fn kind_holds(&self, branch_value: bool) -> bool {
        if self.negated {
            !branch_value
        } else {
            branch_value
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    Unknown,
    Const(U256),
    CallSuccess(usize),
    RetSize(usize),
    RetWord(usize),
    RetHeader(usize),
    RetHighMasked(usize),
    RetLow4(usize),
    EcrecoverRetWord(usize),
    OwnerRetWord(usize),
    Signer(usize),
    OwnerCall(usize),
    SignerStorage(usize),
    MappingKey(usize),
    Storage(Option<U256>),
    TransientStorage(Option<U256>),
    CalldataWord0,
    CalldataSelector,
    ExtCodeSize,
    Cond(Cond),
}

impl Val {
    fn as_const(&self) -> Option<U256> {
        match self {
            Val::Const(v) => Some(*v),
            _ => None,
        }
    }

    fn as_condition(&self) -> Option<Cond> {
        match self {
            Val::Cond(c) => Some(c.clone()),
            Val::CallSuccess(id) => Some(Cond::new(CondKind::CallSuccess(*id))),
            Val::RetWord(id)
            | Val::RetHeader(id)
            | Val::RetHighMasked(id)
            | Val::RetLow4(id)
            | Val::EcrecoverRetWord(id)
            | Val::OwnerRetWord(id) => Some(Cond::new(CondKind::RetWordTruthy(*id))),
            Val::Signer(id) => Some(Cond {
                kind: CondKind::SignerZero(*id),
                negated: true,
            }),
            Val::SignerStorage(id) => Some(Cond {
                kind: CondKind::SignerStorageZero(*id),
                negated: true,
            }),
            Val::Storage(slot) => Some(Cond {
                kind: CondKind::StorageZero(*slot),
                negated: true,
            }),
            Val::TransientStorage(slot) => Some(Cond {
                kind: CondKind::TransientStorageZero(*slot),
                negated: true,
            }),
            Val::ExtCodeSize => Some(Cond {
                kind: CondKind::ExtCodeSizeZero,
                negated: true,
            }),
            _ => None,
        }
    }
}

fn magic_align_for_const(word: U256, sel: u32) -> MagicAlign {
    let sb = sel_bytes(sel);
    let left = U256::from_be_bytes(left_aligned_bytes(sb));
    let right = U256::from_be_bytes(right_aligned_bytes(sb));
    if word == left {
        MagicAlign::Left
    } else if word == right {
        MagicAlign::Right
    } else if word.high4() == sb {
        MagicAlign::Other
    } else if word.low4() == sb {
        MagicAlign::Right
    } else {
        MagicAlign::Other
    }
}

fn eval_iszero(a: Val) -> Val {
    match a {
        Val::Const(v) => Val::Const(bool_word(v.is_zero())),
        Val::Cond(c) => Val::Cond(c.negated()),
        Val::CallSuccess(id) => Val::Cond(Cond {
            kind: CondKind::CallSuccess(id),
            negated: true,
        }),
        Val::RetWord(id)
        | Val::RetHeader(id)
        | Val::RetHighMasked(id)
        | Val::RetLow4(id)
        | Val::EcrecoverRetWord(id)
        | Val::OwnerRetWord(id) => Val::Cond(Cond {
            kind: CondKind::RetWordTruthy(id),
            negated: true,
        }),
        Val::Signer(id) => Val::Cond(Cond::new(CondKind::SignerZero(id))),
        Val::SignerStorage(id) => Val::Cond(Cond::new(CondKind::SignerStorageZero(id))),
        Val::Storage(slot) => Val::Cond(Cond::new(CondKind::StorageZero(slot))),
        Val::TransientStorage(slot) => Val::Cond(Cond::new(CondKind::TransientStorageZero(slot))),
        Val::ExtCodeSize => Val::Cond(Cond::new(CondKind::ExtCodeSizeZero)),
        _ => Val::Unknown,
    }
}

fn ret_eq_cond(id: usize, view: RetView, c: U256) -> Cond {
    match view {
        RetView::Word => {
            if !c.is_zero() && magic_align_for_const(c, SEL_1271) != MagicAlign::Other {
                Cond::new(CondKind::MagicEq {
                    call: id,
                    align: magic_align_for_const(c, SEL_1271),
                    selector: SEL_1271,
                })
            } else if !c.is_zero() && magic_align_for_const(c, SEL_1271_LEGACY) != MagicAlign::Other
            {
                Cond::new(CondKind::MagicEq {
                    call: id,
                    align: magic_align_for_const(c, SEL_1271_LEGACY),
                    selector: SEL_1271_LEGACY,
                })
            } else if c.is_zero() {
                Cond::new(CondKind::RetWordTruthy(id)).negated()
            } else {
                Cond::new(CondKind::RetWordEqConst(id, c))
            }
        }
        RetView::Header => {
            if let Some(v) = c.as_u64()
                && let Ok(sel) = u32::try_from(v)
                && (sel == SEL_1271 || sel == SEL_1271_LEGACY)
            {
                Cond::new(CondKind::MagicEq {
                    call: id,
                    align: MagicAlign::Left,
                    selector: sel,
                })
            } else {
                Cond::new(CondKind::RetWordEqConst(id, c))
            }
        }
        RetView::HighMasked => {
            let align = magic_align_for_const(c, SEL_1271);
            if align == MagicAlign::Left {
                Cond::new(CondKind::MagicEq {
                    call: id,
                    align,
                    selector: SEL_1271,
                })
            } else {
                Cond::new(CondKind::RetWordEqConst(id, c))
            }
        }
        RetView::Low4 => {
            if let Some(v) = c.as_u64()
                && let Ok(sel) = u32::try_from(v)
                && (sel == SEL_1271 || sel == SEL_1271_LEGACY)
            {
                Cond::new(CondKind::MagicEq {
                    call: id,
                    align: MagicAlign::Right,
                    selector: sel,
                })
            } else {
                Cond::new(CondKind::RetWordEqConst(id, c))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RetView {
    Word,
    Header,
    HighMasked,
    Low4,
}

fn compare_vals(op: CmpOp, a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        let result = match op {
            CmpOp::Lt => x < y,
            CmpOp::Gt => x > y,
            CmpOp::Eq => x == y,
        };
        return Val::Const(bool_word(result));
    }
    if op == CmpOp::Eq {
        return eval_eq(a, b);
    }
    let a_zero = a.as_const().is_some_and(|v| v.is_zero());
    let b_zero = b.as_const().is_some_and(|v| v.is_zero());
    match op {
        CmpOp::Gt => {
            // `x > 0` is the same as truthiness of `x` for symbolic values.
            if b_zero && let Some(cond) = a.as_condition() {
                return Val::Cond(cond);
            }
            if a_zero {
                return Val::Const(U256::ZERO);
            }
            match (&a, &b) {
                (Val::RetSize(call), Val::Const(c)) => {
                    if let Some(bound) = c.as_u64() {
                        return Val::Cond(Cond::new(CondKind::RetSizeCmp {
                            call: *call,
                            op: SizeCmpOp::Gt,
                            bound,
                        }));
                    }
                }
                (Val::Const(c), Val::RetSize(call)) => {
                    if let Some(bound) = c.as_u64() {
                        return Val::Cond(Cond::new(CondKind::RetSizeCmp {
                            call: *call,
                            op: SizeCmpOp::Lt,
                            bound,
                        }));
                    }
                }
                _ => {}
            }
        }
        CmpOp::Lt => {
            // `0 < x` is the same as truthiness of `x`; `x < 0` is false.
            if a_zero && let Some(cond) = b.as_condition() {
                return Val::Cond(cond);
            }
            if b_zero {
                return Val::Const(U256::ZERO);
            }
            match (&a, &b) {
                (Val::RetSize(call), Val::Const(c)) => {
                    if let Some(bound) = c.as_u64() {
                        return Val::Cond(Cond::new(CondKind::RetSizeCmp {
                            call: *call,
                            op: SizeCmpOp::Lt,
                            bound,
                        }));
                    }
                }
                (Val::Const(c), Val::RetSize(call)) => {
                    if let Some(bound) = c.as_u64() {
                        return Val::Cond(Cond::new(CondKind::RetSizeCmp {
                            call: *call,
                            op: SizeCmpOp::Gt,
                            bound,
                        }));
                    }
                }
                _ => {}
            }
        }
        CmpOp::Eq => unreachable!(),
    }
    Val::Unknown
}

fn eval_eq(a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        return Val::Const(bool_word(x == y));
    }
    match (a, b) {
        (Val::Cond(c), Val::Const(k)) | (Val::Const(k), Val::Cond(c)) => {
            if k.is_zero() {
                Val::Cond(c.negated())
            } else if k.as_u64() == Some(1) {
                Val::Cond(c)
            } else {
                Val::Unknown
            }
        }
        (Val::CallSuccess(id), Val::Const(c)) | (Val::Const(c), Val::CallSuccess(id)) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::CallSuccess(id)).negated())
            } else if c.as_u64() == Some(1) {
                Val::Cond(Cond::new(CondKind::CallSuccess(id)))
            } else {
                Val::Unknown
            }
        }
        (Val::Signer(id), Val::Const(c)) | (Val::Const(c), Val::Signer(id)) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::SignerZero(id)))
            } else {
                Val::Cond(Cond::new(CondKind::SignerEqOwner(id)))
            }
        }
        (Val::SignerStorage(id), Val::Const(c)) | (Val::Const(c), Val::SignerStorage(id)) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::SignerStorageZero(id)))
            } else {
                Val::Cond(Cond::new(CondKind::SignerStorageZero(id)).negated())
            }
        }
        (Val::Signer(id), Val::Storage(_))
        | (Val::Storage(_), Val::Signer(id))
        | (Val::Signer(id), Val::OwnerCall(_))
        | (Val::OwnerCall(_), Val::Signer(id)) => Val::Cond(Cond::new(CondKind::SignerEqOwner(id))),
        (Val::RetWord(id), Val::Const(c)) | (Val::Const(c), Val::RetWord(id)) => {
            Val::Cond(ret_eq_cond(id, RetView::Word, c))
        }
        (Val::RetHeader(id), Val::Const(c)) | (Val::Const(c), Val::RetHeader(id)) => {
            Val::Cond(ret_eq_cond(id, RetView::Header, c))
        }
        (Val::RetHighMasked(id), Val::Const(c)) | (Val::Const(c), Val::RetHighMasked(id)) => {
            Val::Cond(ret_eq_cond(id, RetView::HighMasked, c))
        }
        (Val::RetLow4(id), Val::Const(c)) | (Val::Const(c), Val::RetLow4(id)) => {
            Val::Cond(ret_eq_cond(id, RetView::Low4, c))
        }
        (Val::RetSize(call), Val::Const(c)) | (Val::Const(c), Val::RetSize(call)) => {
            if let Some(bound) = c.as_u64() {
                Val::Cond(Cond::new(CondKind::RetSizeCmp {
                    call,
                    op: SizeCmpOp::Eq,
                    bound,
                }))
            } else {
                Val::Unknown
            }
        }
        (Val::ExtCodeSize, Val::Const(c)) | (Val::Const(c), Val::ExtCodeSize) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::ExtCodeSizeZero))
            } else {
                Val::Cond(Cond::new(CondKind::ExtCodeSizeZero).negated())
            }
        }
        (Val::Storage(slot), Val::Const(c)) | (Val::Const(c), Val::Storage(slot)) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::StorageZero(slot)))
            } else {
                Val::Cond(Cond::new(CondKind::StorageEq(slot, c)))
            }
        }
        (Val::TransientStorage(slot), Val::Const(c))
        | (Val::Const(c), Val::TransientStorage(slot)) => {
            if c.is_zero() {
                Val::Cond(Cond::new(CondKind::TransientStorageZero(slot)))
            } else {
                Val::Cond(Cond::new(CondKind::TransientStorageEq(slot, c)))
            }
        }
        (Val::CalldataSelector, Val::Const(c)) | (Val::Const(c), Val::CalldataSelector) => {
            if let Some(v) = c.as_u64()
                && let Ok(sel) = u32::try_from(v)
            {
                Val::Cond(Cond::new(CondKind::SelectorEq(sel)))
            } else {
                Val::Unknown
            }
        }
        _ => Val::Unknown,
    }
}

fn xor_with_const(v: Val, c: U256) -> Option<Val> {
    let eq = match v {
        Val::RetWord(id) => Some(ret_eq_cond(id, RetView::Word, c)),
        Val::RetHeader(id) => Some(ret_eq_cond(id, RetView::Header, c)),
        Val::RetHighMasked(id) => Some(ret_eq_cond(id, RetView::HighMasked, c)),
        Val::RetLow4(id) => Some(ret_eq_cond(id, RetView::Low4, c)),
        Val::Signer(id) => Some(if c.is_zero() {
            Cond::new(CondKind::SignerZero(id))
        } else {
            Cond::new(CondKind::SignerEqOwner(id))
        }),
        Val::SignerStorage(id) => Some(if c.is_zero() {
            Cond::new(CondKind::SignerStorageZero(id))
        } else {
            Cond::new(CondKind::SignerStorageZero(id)).negated()
        }),
        Val::Storage(slot) => Some(if c.is_zero() {
            Cond::new(CondKind::StorageZero(slot))
        } else {
            Cond::new(CondKind::StorageEq(slot, c))
        }),
        Val::TransientStorage(slot) => Some(if c.is_zero() {
            Cond::new(CondKind::TransientStorageZero(slot))
        } else {
            Cond::new(CondKind::TransientStorageEq(slot, c))
        }),
        Val::CalldataSelector => c.as_u64().and_then(|v| {
            u32::try_from(v)
                .ok()
                .map(|sel| Cond::new(CondKind::SelectorEq(sel)))
        }),
        _ => None,
    }?;
    // XOR(v, c) is nonzero exactly when v != c, i.e. the negation of equality.
    Some(Val::Cond(eq.negated()))
}

// ---------------------------------------------------------------------------
// Symbolic execution / CFG construction
// ---------------------------------------------------------------------------

const MAX_STACK: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Normal,
    Ecrecover,
    OwnerQuery,
}

#[derive(Clone, Debug)]
struct SimState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    last_call: Option<(usize, CallKind)>,
}

impl SimState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            last_call: None,
        }
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or(Val::Unknown)
    }

    fn push(&mut self, v: Val) {
        self.stack.push(v);
        if self.stack.len() > MAX_STACK {
            self.stack.remove(0);
        }
    }

    fn dup(&mut self, n: usize) {
        let len = self.stack.len();
        let v = if len >= n {
            self.stack[len - n].clone()
        } else {
            Val::Unknown
        };
        self.push(v);
    }

    fn swap(&mut self, n: usize) {
        let len = self.stack.len();
        if len > n {
            self.stack.swap(len - 1, len - 1 - n);
        }
    }

    fn mem_set(&mut self, off: Option<u64>, value: Val) {
        if let Some(o) = off
            && o <= (1 << 24)
        {
            self.mem.insert(o, value);
            if self.mem.len() > 128
                && let Some(k) = self.mem.keys().next().copied()
            {
                self.mem.remove(&k);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CallInfo {
    pc: usize,
    block: usize,
    opcode: u8,
    selector: Option<[u8; 4]>,
    kind: CallKind,
}

#[derive(Clone, Debug)]
struct SstoreEvent {
    pc: usize,
    opcode: u8,
    slot: Option<U256>,
    value: Val,
}

#[derive(Clone, Debug)]
struct TermInfo {
    pc: usize,
    op: u8,
    return_word: Option<U256>,
}

#[derive(Clone, Debug)]
struct GuardInfo {
    cond: Option<Cond>,
    true_block: Option<usize>,
    false_block: Option<usize>,
}

#[derive(Clone, Debug, Default)]
struct BlockTrace {
    calls: Vec<CallInfo>,
    sstores: Vec<SstoreEvent>,
    has_ecrecover: bool,
    has_extcodesize: bool,
    term: Option<TermInfo>,
    guard: Option<GuardInfo>,
}

#[derive(Clone, Debug)]
enum NextKind {
    Fallthrough,
    Halt,
    Jump(Val),
    Jumpi(Val),
}

#[derive(Clone, Debug)]
struct BlockRun {
    state: SimState,
    next: NextKind,
}

fn stack_effect(op: u8) -> (usize, usize) {
    match op {
        0x01..=0x07 | 0x0a | 0x0b => (2, 1),
        0x08 | 0x09 => (3, 1),
        0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => (2, 1),
        0x15 | 0x19 | 0x1e => (1, 1),
        0x20 => (2, 1),
        0x30 | 0x32..=0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x41..=0x48 | 0x4a | 0x58..=0x5a => (0, 1),
        0x31 | 0x35 | 0x3b | 0x3f | 0x40 | 0x49 | 0x51 | 0x54 | 0x5c => (1, 1),
        0x37 | 0x39 | 0x3e | 0x5e => (3, 0),
        0x3c => (4, 0),
        0x50 => (1, 0),
        0x52 | 0x53 | 0x55 | 0x5d => (2, 0),
        0x56 | 0x57 => (1, 0),
        0x5b => (0, 0),
        0x5f => (0, 1),
        0x60..=0x7f => (0, 1),
        0x80..=0x8f => {
            let n = (op - 0x80) as usize + 1;
            (n, n + 1)
        }
        0x90..=0x9f => {
            let n = (op - 0x90) as usize + 2;
            (n, n)
        }
        0xa0..=0xa4 => (2 + (op - 0xa0) as usize, 0),
        0xf0 => (3, 1),
        0xf1 | 0xf2 => (7, 1),
        0xf3 | 0xfd => (2, 0),
        0xf4 => (6, 1),
        0xf5 => (4, 1),
        0xfa => (6, 1),
        0xfe => (0, 0),
        0xff => (1, 0),
        _ => (0, 0),
    }
}

fn eval_shift(op: u8, a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        let shift = x.as_u64().unwrap_or(u64::MAX);
        let shift32 = u32::try_from(shift).unwrap_or(256);
        return match op {
            0x1b => Val::Const(y.shl(shift32)),
            0x1c | 0x1d => Val::Const(y.shr(shift32)),
            _ => Val::Unknown,
        };
    }
    match op {
        0x1c | 0x1d => {
            let (shift, value) = (a.as_const(), b);
            if let Some(s) = shift.and_then(|v| v.as_u64()) {
                match value {
                    Val::RetWord(id) if s == 224 => Val::RetHeader(id),
                    Val::CalldataWord0 if s == 224 => Val::CalldataSelector,
                    _ => Val::Unknown,
                }
            } else {
                Val::Unknown
            }
        }
        0x1b => {
            let (shift, value) = (a.as_const(), b);
            if let (Some(s), Val::Const(v)) = (shift.and_then(|v| v.as_u64()), value) {
                Val::Const(v.shl(u32::try_from(s).unwrap_or(256)))
            } else {
                Val::Unknown
            }
        }
        _ => Val::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_call(
    insn_pc: usize,
    block_id: usize,
    opcode: u8,
    to: Val,
    in_off: Val,
    out_off: Val,
    out_size: Val,
    state: &mut SimState,
    trace: &mut BlockTrace,
    collect: bool,
) {
    let in_off_u64 = in_off.as_const().and_then(|v| v.as_u64());
    let selector = in_off_u64
        .and_then(|off| state.mem.get(&off))
        .and_then(|v| v.as_const())
        .map(|w| w.high4());
    let out_off_u64 = out_off.as_const().and_then(|v| v.as_u64());
    let out_size_u64 = out_size.as_const().and_then(|v| v.as_u64());
    let kind = if to.as_const().and_then(|v| v.as_u64()) == Some(1) {
        CallKind::Ecrecover
    } else if selector.map(u32::from_be_bytes) == Some(SEL_OWNER) {
        CallKind::OwnerQuery
    } else {
        CallKind::Normal
    };
    let call_id = insn_pc;
    if collect {
        if kind == CallKind::Ecrecover {
            trace.has_ecrecover = true;
        }
        trace.calls.push(CallInfo {
            pc: insn_pc,
            block: block_id,
            opcode,
            selector,
            kind,
        });
    }
    state.last_call = Some((call_id, kind));
    if let Some(off) = out_off_u64 {
        let should_write = out_size_u64.is_none_or(|s| s >= 32);
        if should_write {
            let mem_val = match kind {
                CallKind::Ecrecover => Val::EcrecoverRetWord(call_id),
                CallKind::OwnerQuery => Val::OwnerRetWord(call_id),
                CallKind::Normal => Val::RetWord(call_id),
            };
            state.mem_set(Some(off), mem_val);
        }
    }
}

fn memory_contains_signer(
    mem: &BTreeMap<u64, Val>,
    off: Option<u64>,
    size: Option<u64>,
) -> Option<usize> {
    let off = off?;
    let size = size?;
    if size == 0 {
        return None;
    }
    let end = off.checked_add(size)?;
    for (&k, v) in mem {
        if k < off || k >= end {
            continue;
        }
        match v {
            Val::Signer(id) | Val::EcrecoverRetWord(id) => return Some(*id),
            _ => {}
        }
    }
    None
}

fn simulate_block(
    block_id: usize,
    block: &Block,
    insns: &[Insn],
    entry: &SimState,
    collect: bool,
) -> (BlockRun, Option<BlockTrace>) {
    let mut state = entry.clone();
    let mut trace = BlockTrace::default();
    let mut next = NextKind::Fallthrough;
    for insn in &insns[block.insn_start..block.insn_end] {
        let op = insn.op;
        match op {
            0x00 => {
                if collect {
                    trace.term = Some(TermInfo {
                        pc: insn.pc,
                        op,
                        return_word: None,
                    });
                }
                next = NextKind::Halt;
                break;
            }
            0x56 => {
                let dest = state.pop();
                next = NextKind::Jump(dest);
                break;
            }
            0x57 => {
                let dest = state.pop();
                let cond = state.pop();
                if collect {
                    trace.guard = Some(GuardInfo {
                        cond: cond.as_condition(),
                        true_block: None,
                        false_block: None,
                    });
                }
                next = NextKind::Jumpi(dest);
                break;
            }
            0xf3 => {
                let off = state.pop();
                let _size = state.pop();
                let return_word = off
                    .as_const()
                    .and_then(|v| v.as_u64())
                    .and_then(|o| state.mem.get(&o))
                    .and_then(|v| v.as_const());
                if collect {
                    trace.term = Some(TermInfo {
                        pc: insn.pc,
                        op,
                        return_word,
                    });
                }
                next = NextKind::Halt;
                break;
            }
            0xfd => {
                let _ = state.pop();
                let _ = state.pop();
                if collect {
                    trace.term = Some(TermInfo {
                        pc: insn.pc,
                        op,
                        return_word: None,
                    });
                }
                next = NextKind::Halt;
                break;
            }
            0xfe => {
                if collect {
                    trace.term = Some(TermInfo {
                        pc: insn.pc,
                        op,
                        return_word: None,
                    });
                }
                next = NextKind::Halt;
                break;
            }
            0xff => {
                let _ = state.pop();
                if collect {
                    trace.term = Some(TermInfo {
                        pc: insn.pc,
                        op,
                        return_word: None,
                    });
                }
                next = NextKind::Halt;
                break;
            }
            0x5b => {}
            0x5f => state.push(Val::Const(U256::ZERO)),
            0x60..=0x7f => {
                state.push(Val::Const(U256::from_be_slice(&insn.imm)));
            }
            0x80..=0x8f => {
                let n = (op - 0x80) as usize + 1;
                state.dup(n);
            }
            0x90..=0x9f => {
                let n = (op - 0x90) as usize + 1;
                state.swap(n);
            }
            0x01 => {
                let a = state.pop();
                let b = state.pop();
                let v = match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => Val::Const(x.wrapping_add(y)),
                    _ => Val::Unknown,
                };
                state.push(v);
            }
            0x03 => {
                let a = state.pop();
                let b = state.pop();
                let v = match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => Val::Const(x.wrapping_sub(y)),
                    _ => Val::Unknown,
                };
                state.push(v);
            }
            0x02 | 0x04..=0x07 | 0x0a | 0x0b => {
                let a = state.pop();
                let b = state.pop();
                let v =
                    match (a.as_const(), b.as_const()) {
                        (Some(x), Some(y)) => match op {
                            0x02 => x
                                .as_u64()
                                .zip(y.as_u64())
                                .and_then(|(u, v)| u.checked_mul(v))
                                .map_or(Val::Unknown, |z| Val::Const(U256::from_u64(z))),
                            0x04 => match y.as_u64() {
                                Some(0) => Val::Const(U256::ZERO),
                                _ => x.as_u64().zip(y.as_u64()).map_or(Val::Unknown, |(u, v)| {
                                    Val::Const(U256::from_u64(u / v))
                                }),
                            },
                            0x06 => match y.as_u64() {
                                Some(0) => Val::Const(U256::ZERO),
                                _ => x.as_u64().zip(y.as_u64()).map_or(Val::Unknown, |(u, v)| {
                                    Val::Const(U256::from_u64(u % v))
                                }),
                            },
                            _ => Val::Unknown,
                        },
                        _ => Val::Unknown,
                    };
                state.push(v);
            }
            0x08 | 0x09 => {
                let _ = state.pop();
                let _ = state.pop();
                let _ = state.pop();
                state.push(Val::Unknown);
            }
            0x10 => {
                let a = state.pop();
                let b = state.pop();
                state.push(compare_vals(CmpOp::Lt, a, b));
            }
            0x11 => {
                let a = state.pop();
                let b = state.pop();
                state.push(compare_vals(CmpOp::Gt, a, b));
            }
            0x12 => {
                let a = state.pop();
                let b = state.pop();
                state.push(compare_vals(CmpOp::Lt, a, b));
            }
            0x13 => {
                let a = state.pop();
                let b = state.pop();
                state.push(compare_vals(CmpOp::Gt, a, b));
            }
            0x14 => {
                let a = state.pop();
                let b = state.pop();
                state.push(eval_eq(a, b));
            }
            0x15 => {
                let a = state.pop();
                state.push(eval_iszero(a));
            }
            0x16 => {
                let a = state.pop();
                let b = state.pop();
                let v = match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => Val::Const(x.and(y)),
                    _ => {
                        let (retword, mask) = match (&a, &b) {
                            (Val::RetWord(id), Val::Const(m)) => (Some(*id), Some(*m)),
                            (Val::Const(m), Val::RetWord(id)) => (Some(*id), Some(*m)),
                            _ => (None, None),
                        };
                        let signer_mask = match (&a, &b) {
                            (Val::Signer(id), Val::Const(m)) | (Val::Const(m), Val::Signer(id)) => {
                                let mut mask_bytes = [0u8; 32];
                                mask_bytes[12..].fill(0xff);
                                let addr_mask = U256::from_be_bytes(mask_bytes);
                                (m.and(addr_mask) == addr_mask).then_some(*id)
                            }
                            _ => None,
                        };
                        if let Some(id) = signer_mask {
                            Val::Signer(id)
                        } else {
                            match (retword, mask) {
                                (Some(id), Some(m)) if m == U256::from_u64(0xffff_ffff) => {
                                    Val::RetLow4(id)
                                }
                                (Some(id), Some(m))
                                    if m == U256::from_be_bytes(left_aligned_bytes([
                                        0xff, 0xff, 0xff, 0xff,
                                    ])) =>
                                {
                                    Val::RetHighMasked(id)
                                }
                                _ => Val::Unknown,
                            }
                        }
                    }
                };
                state.push(v);
            }
            0x17 => {
                let a = state.pop();
                let b = state.pop();
                let v = match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => Val::Const(x.or(y)),
                    _ => Val::Unknown,
                };
                state.push(v);
            }
            0x18 => {
                let a = state.pop();
                let b = state.pop();
                let v = match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => Val::Const(x.xor(y)),
                    (Some(x), None) => xor_with_const(b, x).unwrap_or(Val::Unknown),
                    (None, Some(y)) => xor_with_const(a, y).unwrap_or(Val::Unknown),
                    _ => Val::Unknown,
                };
                state.push(v);
            }
            0x19 => {
                let a = state.pop();
                let v = match a.as_const() {
                    Some(x) => Val::Const(x.not()),
                    None => Val::Unknown,
                };
                state.push(v);
            }
            0x1a => {
                let _ = state.pop();
                let _ = state.pop();
                state.push(Val::Unknown);
            }
            0x1b..=0x1d => {
                let a = state.pop();
                let b = state.pop();
                state.push(eval_shift(op, a, b));
            }
            0x1e => {
                let _ = state.pop();
                state.push(Val::Unknown);
            }
            0x20 => {
                let off = state.pop();
                let size = state.pop();
                let hashed = memory_contains_signer(
                    &state.mem,
                    off.as_const().and_then(|v| v.as_u64()),
                    size.as_const().and_then(|v| v.as_u64()),
                );
                state.push(match hashed {
                    Some(id) => Val::MappingKey(id),
                    None => Val::Unknown,
                });
            }
            0x35 => {
                let off = state.pop();
                if off.as_const().is_some_and(|v| v.is_zero()) {
                    state.push(Val::CalldataWord0);
                } else {
                    state.push(Val::Unknown);
                }
            }
            0x3b => {
                let _ = state.pop();
                if collect {
                    trace.has_extcodesize = true;
                }
                state.push(Val::ExtCodeSize);
            }
            0x3d => {
                let v = match state.last_call {
                    Some((id, _)) => Val::RetSize(id),
                    None => Val::Unknown,
                };
                state.push(v);
            }
            0x3e => {
                let dest = state.pop();
                let _data_off = state.pop();
                let size = state.pop();
                if let Some((id, kind)) = state.last_call {
                    let ok = size
                        .as_const()
                        .and_then(|v| v.as_u64())
                        .is_none_or(|s| s >= 32);
                    if ok {
                        let val = match kind {
                            CallKind::Ecrecover => Val::EcrecoverRetWord(id),
                            CallKind::OwnerQuery => Val::OwnerRetWord(id),
                            CallKind::Normal => Val::RetWord(id),
                        };
                        state.mem_set(dest.as_const().and_then(|v| v.as_u64()), val);
                    }
                }
            }
            0x51 => {
                let off = state.pop();
                let v = off
                    .as_const()
                    .and_then(|v| v.as_u64())
                    .and_then(|o| state.mem.get(&o))
                    .cloned()
                    .map(|v| match v {
                        Val::EcrecoverRetWord(id) => Val::Signer(id),
                        Val::OwnerRetWord(id) => Val::OwnerCall(id),
                        other => other,
                    })
                    .unwrap_or(Val::Unknown);
                state.push(v);
            }
            0x52 => {
                let off = state.pop();
                let value = state.pop();
                state.mem_set(off.as_const().and_then(|v| v.as_u64()), value);
            }
            0x53 => {
                let _ = state.pop();
                let _ = state.pop();
            }
            0x54 => {
                let key = state.pop();
                let slot = key.as_const();
                let v = match key {
                    Val::MappingKey(id) => Val::SignerStorage(id),
                    _ => Val::Storage(slot),
                };
                state.push(v);
            }
            0x55 | 0x5d => {
                let key = state.pop();
                let value = state.pop();
                if collect {
                    trace.sstores.push(SstoreEvent {
                        pc: insn.pc,
                        opcode: op,
                        slot: key.as_const(),
                        value,
                    });
                }
            }
            0x5c => {
                let key = state.pop();
                state.push(Val::TransientStorage(key.as_const()));
            }
            0xf1 | 0xf2 => {
                let _gas = state.pop();
                let to = state.pop();
                let _value = state.pop();
                let in_off = state.pop();
                let _in_size = state.pop();
                let out_off = state.pop();
                let out_size = state.pop();
                process_call(
                    insn.pc, block_id, op, to, in_off, out_off, out_size, &mut state, &mut trace,
                    collect,
                );
                state.push(Val::CallSuccess(insn.pc));
            }
            0xf4 | 0xfa => {
                let _gas = state.pop();
                let to = state.pop();
                let in_off = state.pop();
                let _in_size = state.pop();
                let out_off = state.pop();
                let out_size = state.pop();
                process_call(
                    insn.pc, block_id, op, to, in_off, out_off, out_size, &mut state, &mut trace,
                    collect,
                );
                state.push(Val::CallSuccess(insn.pc));
            }
            _ => {
                let (inputs, outputs) = stack_effect(op);
                for _ in 0..inputs {
                    let _ = state.pop();
                }
                for _ in 0..outputs {
                    state.push(Val::Unknown);
                }
            }
        }
    }
    (
        BlockRun { state, next },
        if collect { Some(trace) } else { None },
    )
}

fn join_stack(a: &[Val], b: &[Val]) -> Vec<Val> {
    if a == b {
        return a.to_vec();
    }
    if a.len() != b.len() {
        let len = a.len().max(b.len()).min(MAX_STACK);
        return vec![Val::Unknown; len];
    }
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| if x == y { x.clone() } else { Val::Unknown })
        .collect()
}

fn join_state(old: &SimState, new: &SimState) -> Option<SimState> {
    let stack = join_stack(&old.stack, &new.stack);
    let mut mem = BTreeMap::new();
    for (k, v) in &old.mem {
        if let Some(nv) = new.mem.get(k)
            && nv == v
        {
            mem.insert(*k, v.clone());
        }
    }
    let last_call = if old.last_call == new.last_call {
        old.last_call
    } else {
        None
    };
    let candidate = SimState {
        stack,
        mem,
        last_call,
    };
    if candidate.stack == old.stack
        && candidate.mem == old.mem
        && candidate.last_call == old.last_call
    {
        None
    } else {
        Some(candidate)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeKind {
    Fallthrough,
    Jump,
    CondTrue,
    CondFalse,
}

#[derive(Clone, Debug)]
struct ProgramAnalysis {
    blocks: Vec<Block>,
    reachable: Vec<bool>,
    edges: Vec<Vec<(usize, EdgeKind)>>,
    traces: Vec<Option<BlockTrace>>,
    calls: BTreeMap<usize, CallInfo>,
    dispatch: BTreeMap<[u8; 4], usize>,
    magic32_present: bool,
    metadata_stripped: bool,
    raw_len: usize,
}

fn build_program(raw: &[u8]) -> ProgramAnalysis {
    let (exec, metadata_stripped) = strip_cbor_metadata(raw);
    let insns = disassemble(exec);
    let blocks = build_blocks(&insns);
    let n = blocks.len();
    if n == 0 {
        return ProgramAnalysis {
            blocks,
            reachable: Vec::new(),
            edges: Vec::new(),
            traces: Vec::new(),
            calls: BTreeMap::new(),
            dispatch: BTreeMap::new(),
            magic32_present: false,
            metadata_stripped,
            raw_len: raw.len(),
        };
    }
    let mut valid_jumpdests = BTreeSet::new();
    for insn in &insns {
        if insn.op == 0x5b {
            valid_jumpdests.insert(insn.pc);
        }
    }
    let mut block_of_pc = BTreeMap::new();
    for (b, block) in blocks.iter().enumerate() {
        block_of_pc.insert(block.start_pc, b);
    }
    let fallthrough_block = |b: usize| -> Option<usize> {
        let block = &blocks[b];
        if block.insn_end < insns.len() {
            block_of_pc.get(&insns[block.insn_end].pc).copied()
        } else {
            None
        }
    };
    let resolve_block = |v: &Val| -> Option<usize> {
        let target = v.as_const()?.as_u64()? as usize;
        if !valid_jumpdests.contains(&target) {
            return None;
        }
        block_of_pc.get(&target).copied()
    };

    let mut entry: Vec<Option<SimState>> = vec![None; n];
    entry[0] = Some(SimState::new());
    let mut edge_sets: Vec<BTreeSet<(usize, EdgeKind)>> = vec![BTreeSet::new(); n];
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    let mut visits = vec![0usize; n];
    let max_total = (n.saturating_mul(16)).saturating_add(128).min(250_000);
    let mut total = 0usize;
    while let Some(b) = queue.pop_front() {
        total += 1;
        if total > max_total || visits[b] >= 16 {
            continue;
        }
        visits[b] += 1;
        let Some(state) = entry[b].clone() else {
            continue;
        };
        let (run, _) = simulate_block(b, &blocks[b], &insns, &state, false);
        match &run.next {
            NextKind::Fallthrough => {
                if let Some(t) = fallthrough_block(b) {
                    edge_sets[b].insert((t, EdgeKind::Fallthrough));
                }
            }
            NextKind::Halt => {}
            NextKind::Jump(dest) => {
                if let Some(t) = resolve_block(dest) {
                    edge_sets[b].insert((t, EdgeKind::Jump));
                }
            }
            NextKind::Jumpi(dest) => {
                if let Some(t) = resolve_block(dest) {
                    edge_sets[b].insert((t, EdgeKind::CondTrue));
                }
                if let Some(f) = fallthrough_block(b) {
                    edge_sets[b].insert((f, EdgeKind::CondFalse));
                }
            }
        }
        let mut succs: Vec<usize> = edge_sets[b].iter().map(|(t, _)| *t).collect();
        succs.sort_unstable();
        succs.dedup();
        for succ in succs {
            if succ >= n {
                continue;
            }
            let changed = match &mut entry[succ] {
                Some(old) => match join_state(old, &run.state) {
                    Some(merged) => {
                        *old = merged;
                        true
                    }
                    None => false,
                },
                slot @ None => {
                    *slot = Some(run.state.clone());
                    true
                }
            };
            if changed {
                queue.push_back(succ);
            }
        }
    }

    let reachable: Vec<bool> = entry.iter().map(Option::is_some).collect();
    let mut edges: Vec<Vec<(usize, EdgeKind)>> = vec![Vec::new(); n];
    for (b, set) in edge_sets.iter().enumerate() {
        if !reachable[b] {
            continue;
        }
        edges[b] = set
            .iter()
            .copied()
            .filter(|(t, _)| *t < n && reachable[*t])
            .collect();
    }
    let mut traces = vec![None; n];
    let mut calls = BTreeMap::new();
    for b in 0..n {
        if !reachable[b] {
            continue;
        }
        let state = entry[b].clone().unwrap_or_else(SimState::new);
        let (_, trace) = simulate_block(b, &blocks[b], &insns, &state, true);
        if let Some(mut trace) = trace {
            if let Some(guard) = &mut trace.guard {
                for &(t, kind) in &edges[b] {
                    match kind {
                        EdgeKind::CondTrue => guard.true_block = Some(t),
                        EdgeKind::CondFalse => guard.false_block = Some(t),
                        _ => {}
                    }
                }
            }
            for call in &trace.calls {
                calls.insert(call.pc, call.clone());
            }
            traces[b] = Some(trace);
        }
    }
    let mut dispatch = BTreeMap::new();
    for b in 0..n {
        if !reachable[b] {
            continue;
        }
        if let Some(trace) = &traces[b]
            && let Some(guard) = &trace.guard
            && let Some(cond) = &guard.cond
            && let CondKind::SelectorEq(sel) = cond.kind
        {
            let target = if cond.negated {
                guard.false_block
            } else {
                guard.true_block
            };
            if let Some(t) = target {
                dispatch.insert(sel_bytes(sel), t);
            }
        }
    }
    let magic32 = U256::from_be_bytes(erc6492_magic_bytes());
    let mut magic32_present = false;
    'outer: for b in 0..n {
        if !reachable[b] {
            continue;
        }
        let block = &blocks[b];
        for insn in &insns[block.insn_start..block.insn_end] {
            if (0x60..=0x7f).contains(&insn.op) && U256::from_be_slice(&insn.imm) == magic32 {
                magic32_present = true;
                break 'outer;
            }
        }
    }
    ProgramAnalysis {
        blocks,
        reachable,
        edges,
        traces,
        calls,
        dispatch,
        magic32_present,
        metadata_stripped,
        raw_len: raw.len(),
    }
}

// ---------------------------------------------------------------------------
// Graph helpers
// ---------------------------------------------------------------------------

fn reachable_from_block(a: &ProgramAnalysis, start: usize) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    if start >= a.blocks.len() || !a.reachable[start] {
        return seen;
    }
    let mut q = VecDeque::new();
    seen.insert(start);
    q.push_back(start);
    while let Some(b) = q.pop_front() {
        for &(t, _) in &a.edges[b] {
            if a.reachable[t] && seen.insert(t) {
                q.push_back(t);
            }
        }
    }
    seen
}

fn can_reach(a: &ProgramAnalysis, from: usize, target: usize) -> bool {
    if from == target {
        return a.reachable[from];
    }
    if from >= a.blocks.len()
        || target >= a.blocks.len()
        || !a.reachable[from]
        || !a.reachable[target]
    {
        return false;
    }
    let mut seen = vec![false; a.blocks.len()];
    let mut q = VecDeque::new();
    seen[from] = true;
    q.push_back(from);
    while let Some(b) = q.pop_front() {
        for &(t, _) in &a.edges[b] {
            if !a.reachable[t] || seen[t] {
                continue;
            }
            if t == target {
                return true;
            }
            seen[t] = true;
            q.push_back(t);
        }
    }
    false
}

fn dominates(a: &ProgramAnalysis, d: usize, node: usize) -> bool {
    if d >= a.blocks.len() || node >= a.blocks.len() {
        return false;
    }
    if !a.reachable[d] || !a.reachable[node] {
        return false;
    }
    if d == node {
        return true;
    }
    if d == 0 {
        return true;
    }
    let mut seen = vec![false; a.blocks.len()];
    let mut q = VecDeque::new();
    seen[0] = true;
    q.push_back(0);
    while let Some(b) = q.pop_front() {
        for &(t, _) in &a.edges[b] {
            if !a.reachable[t] || t == d || seen[t] {
                continue;
            }
            if t == node {
                return false;
            }
            seen[t] = true;
            q.push_back(t);
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Detector 1: Eip1271NonMagicTruthyAccept
// ---------------------------------------------------------------------------

fn size_cmp_guarantees_ge32(op: SizeCmpOp, bound: u64, holds: bool) -> bool {
    match op {
        SizeCmpOp::Lt => !holds && bound >= 32,
        SizeCmpOp::Gt => holds && bound >= 31,
        SizeCmpOp::Eq => holds && bound >= 32,
    }
}

fn apply_call_cond(cond: &Cond, branch_value: bool, call_id: usize, bits: u8) -> u8 {
    let kind_holds = cond.kind_holds(branch_value);
    match &cond.kind {
        CondKind::CallSuccess(cid) if *cid == call_id => {
            if kind_holds {
                bits | 1
            } else {
                bits
            }
        }
        CondKind::RetSizeCmp { call, op, bound } if *call == call_id => {
            if size_cmp_guarantees_ge32(*op, *bound, kind_holds) {
                bits | 2
            } else {
                bits
            }
        }
        CondKind::MagicEq {
            call,
            align: MagicAlign::Left,
            selector,
        } if *call == call_id && *selector == SEL_1271 => {
            if kind_holds {
                bits | 4
            } else {
                bits
            }
        }
        _ => bits,
    }
}

fn classify_magic_defect(a: &ProgramAnalysis, call: &CallInfo) -> String {
    let mut has_left = false;
    let mut has_right = false;
    let mut has_truthy = false;
    for b in reachable_from_block(a, call.block) {
        if let Some(trace) = &a.traces[b]
            && let Some(guard) = &trace.guard
            && let Some(cond) = &guard.cond
        {
            match &cond.kind {
                CondKind::MagicEq {
                    call: cid, align, ..
                } if *cid == call.pc => match align {
                    MagicAlign::Left => has_left = true,
                    MagicAlign::Right => has_right = true,
                    MagicAlign::Other => {}
                },
                CondKind::RetWordTruthy(cid) | CondKind::RetWordEqConst(cid, _)
                    if *cid == call.pc =>
                {
                    has_truthy = true;
                }
                _ => {}
            }
        }
    }
    if has_right {
        "right_aligned_magic_confusion".to_string()
    } else if has_truthy {
        "truthy_nonzero_returndata_accept".to_string()
    } else if has_left {
        "inverted_magic_polarity".to_string()
    } else {
        "missing_exact_left_aligned_magic_check".to_string()
    }
}

fn analyze_call_guards(a: &ProgramAnalysis, call: &CallInfo) -> (bool, bool, bool, bool) {
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    let start = (call.block, 0u8);
    visited.insert(start);
    q.push_back(start);
    let mut has_accept = false;
    let mut missing_success = false;
    let mut missing_size = false;
    let mut missing_magic = false;
    while let Some((b, bits)) = q.pop_front() {
        let Some(trace) = &a.traces[b] else {
            continue;
        };
        if let Some(term) = &trace.term {
            match term.op {
                0xf3 => {
                    let accept = term.return_word.is_none_or(|w| !w.is_zero());
                    if accept {
                        has_accept = true;
                        if bits & 1 == 0 {
                            missing_success = true;
                        }
                        if bits & 2 == 0 {
                            missing_size = true;
                        }
                        if bits & 4 == 0 {
                            missing_magic = true;
                        }
                    }
                }
                0x00 => {
                    has_accept = true;
                    if bits & 1 == 0 {
                        missing_success = true;
                    }
                    if bits & 2 == 0 {
                        missing_size = true;
                    }
                    if bits & 4 == 0 {
                        missing_magic = true;
                    }
                }
                _ => {}
            }
            continue;
        }
        for &(t, kind) in &a.edges[b] {
            let mut nbits = bits;
            if let Some(guard) = &trace.guard
                && let Some(cond) = &guard.cond
            {
                match kind {
                    EdgeKind::CondTrue => {
                        nbits = apply_call_cond(cond, true, call.pc, nbits);
                    }
                    EdgeKind::CondFalse => {
                        nbits = apply_call_cond(cond, false, call.pc, nbits);
                    }
                    _ => {}
                }
            }
            if visited.insert((t, nbits)) {
                q.push_back((t, nbits));
            }
        }
    }
    (has_accept, missing_success, missing_size, missing_magic)
}

fn detect_verifier_non_magic(a: &ProgramAnalysis) -> Vec<Finding> {
    let mut findings = Vec::new();
    for call in a.calls.values() {
        if call.selector != Some(sel_bytes(SEL_1271)) {
            continue;
        }
        let (has_accept, missing_success, missing_size, missing_magic) =
            analyze_call_guards(a, call);
        if !has_accept || (!missing_success && !missing_size && !missing_magic) {
            continue;
        }
        let mut reasons = Vec::new();
        if missing_success {
            reasons.push("missing_call_success_check".to_string());
        }
        if missing_size {
            reasons.push("missing_returndatasize_ge_32_check".to_string());
        }
        if missing_magic {
            reasons.push(classify_magic_defect(a, call));
        }
        reasons.sort();
        reasons.dedup();
        findings.push(Finding {
            detector: "Eip1271NonMagicTruthyAccept",
            severity: Severity::Critical,
            pc: call.pc,
            reason: reasons.join(";"),
            function: Some("isValidSignature(bytes32,bytes)".to_string()),
        });
    }
    findings
}

// ---------------------------------------------------------------------------
// Detector 2: Eip1271MutableCallOrReentrancyRisk
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageNs {
    Persistent,
    Transient,
}

fn storage_guard_predicate(cond: &Cond) -> Option<(StorageNs, Option<U256>, U256)> {
    match &cond.kind {
        CondKind::StorageZero(slot) => Some((StorageNs::Persistent, *slot, U256::ZERO)),
        CondKind::StorageEq(slot, expected) => Some((StorageNs::Persistent, *slot, *expected)),
        CondKind::TransientStorageZero(slot) => Some((StorageNs::Transient, *slot, U256::ZERO)),
        CondKind::TransientStorageEq(slot, expected) => {
            Some((StorageNs::Transient, *slot, *expected))
        }
        _ => None,
    }
}

fn has_dominating_reentrancy_lock(a: &ProgramAnalysis, call: &CallInfo) -> bool {
    let n = a.blocks.len();
    let mut dom_blocks = Vec::new();
    for b in 0..n {
        if a.reachable[b] && dominates(a, b, call.block) {
            dom_blocks.push(b);
        }
    }
    for &b in &dom_blocks {
        // A guard in the call block itself executes at the end of the block,
        // after the call, so it cannot protect the call entry.
        if b == call.block {
            continue;
        }
        let Some(trace_b) = &a.traces[b] else {
            continue;
        };
        let Some(guard) = &trace_b.guard else {
            continue;
        };
        let Some(cond) = &guard.cond else {
            continue;
        };
        let Some((ns, slot_opt, expected)) = storage_guard_predicate(cond) else {
            continue;
        };
        let Some(slot) = slot_opt else {
            continue;
        };
        let edges = &a.edges[b];
        if edges.is_empty() {
            continue;
        }
        let mut branches_to_call = 0usize;
        let mut call_predicate: Option<bool> = None;
        let mut inconsistent = false;
        for &(t, kind) in edges {
            if !can_reach(a, t, call.block) {
                continue;
            }
            branches_to_call += 1;
            let branch_value = match kind {
                EdgeKind::CondTrue => Some(true),
                EdgeKind::CondFalse => Some(false),
                _ => None,
            };
            let Some(bv) = branch_value else {
                inconsistent = true;
                break;
            };
            let holds = cond.kind_holds(bv);
            match call_predicate {
                Some(prev) if prev != holds => {
                    inconsistent = true;
                    break;
                }
                _ => call_predicate = Some(holds),
            }
        }
        if inconsistent || branches_to_call == 0 || branches_to_call == edges.len() {
            continue;
        }
        let Some(unlocked_eq_expected) = call_predicate else {
            continue;
        };
        for &b2 in &dom_blocks {
            if b2 == b || !dominates(a, b, b2) {
                continue;
            }
            let Some(trace_2) = &a.traces[b2] else {
                continue;
            };
            for ev in &trace_2.sstores {
                let event_ns = if ev.opcode == 0x5d {
                    StorageNs::Transient
                } else {
                    StorageNs::Persistent
                };
                if event_ns != ns || ev.slot != Some(slot) {
                    continue;
                }
                let Some(write_val) = ev.value.as_const() else {
                    continue;
                };
                if b2 == call.block && ev.pc >= call.pc {
                    continue;
                }
                let locks = if unlocked_eq_expected {
                    // Unlocked when storage == expected: locked state must differ.
                    write_val != expected
                } else {
                    // Unlocked when storage != expected: locked state must equal expected.
                    write_val == expected
                };
                if locks {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_mutable_call_risk(a: &ProgramAnalysis) -> Vec<Finding> {
    let mut findings = Vec::new();
    for call in a.calls.values() {
        if call.selector != Some(sel_bytes(SEL_1271)) || call.opcode != 0xf1 {
            continue;
        }
        if !has_dominating_reentrancy_lock(a, call) {
            findings.push(Finding {
                detector: "Eip1271MutableCallOrReentrancyRisk",
                severity: Severity::High,
                pc: call.pc,
                reason: "mutable_call_without_dominating_reentrancy_lock".to_string(),
                function: Some("isValidSignature(bytes32,bytes)".to_string()),
            });
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Detector 3: Eip1271WalletMissingDomainOrStateBypass
// ---------------------------------------------------------------------------

fn is_magic_return_word(w: U256) -> bool {
    let sb = sel_bytes(SEL_1271);
    w.high4() == sb || w.low4() == sb
}

fn apply_wallet_cond(cond: &Cond, branch_value: bool, bits: u8) -> u8 {
    let kind_holds = cond.kind_holds(branch_value);
    match &cond.kind {
        CondKind::SignerZero(_) => {
            if !kind_holds {
                bits | 2
            } else {
                bits
            }
        }
        CondKind::SignerEqOwner(_) => {
            if kind_holds {
                bits | 4
            } else {
                bits
            }
        }
        CondKind::SignerStorageZero(_) => {
            if !kind_holds {
                bits | 4
            } else {
                bits
            }
        }
        _ => bits,
    }
}

fn detect_wallet_bypass(a: &ProgramAnalysis) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (&sel, &target) in &a.dispatch {
        if sel != sel_bytes(SEL_1271) {
            continue;
        }
        let function_blocks = reachable_from_block(a, target);
        if function_blocks.is_empty() {
            continue;
        }
        let mut reasons = BTreeSet::new();
        let mut first_pc = a.blocks[target].start_pc;
        let mut magic_return_blocks = BTreeSet::new();
        for &b in &function_blocks {
            let Some(trace) = &a.traces[b] else {
                continue;
            };
            for ev in &trace.sstores {
                let reason = if ev.opcode == 0x5d {
                    "tstore_in_isvalid_signature"
                } else {
                    "sstore_in_isvalid_signature"
                };
                reasons.insert(reason.to_string());
                first_pc = first_pc.min(ev.pc);
            }
            if let Some(term) = &trace.term
                && term.op == 0xf3
                && term.return_word.is_some_and(is_magic_return_word)
            {
                magic_return_blocks.insert(b);
                first_pc = first_pc.min(term.pc);
            }
        }
        if !magic_return_blocks.is_empty() {
            let mut visited = BTreeSet::new();
            let mut q = VecDeque::new();
            visited.insert((target, 0u8));
            q.push_back((target, 0u8));
            while let Some((b, mut bits)) = q.pop_front() {
                let Some(trace) = &a.traces[b] else {
                    continue;
                };
                if trace.has_ecrecover {
                    bits |= 1;
                }
                if magic_return_blocks.contains(&b) {
                    if bits & 1 == 0 {
                        reasons.insert("returns_magic_without_ecrecover_verification".to_string());
                    } else {
                        if bits & 2 == 0 {
                            reasons.insert("missing_signer_nonzero_check".to_string());
                        }
                        if bits & 4 == 0 {
                            reasons.insert("missing_signer_owner_check".to_string());
                        }
                    }
                    continue;
                }
                if trace.term.is_some() {
                    continue;
                }
                for &(t, kind) in &a.edges[b] {
                    let mut nbits = bits;
                    if let Some(guard) = &trace.guard
                        && let Some(cond) = &guard.cond
                    {
                        match kind {
                            EdgeKind::CondTrue => {
                                nbits = apply_wallet_cond(cond, true, nbits);
                            }
                            EdgeKind::CondFalse => {
                                nbits = apply_wallet_cond(cond, false, nbits);
                            }
                            _ => {}
                        }
                    }
                    if visited.insert((t, nbits)) {
                        q.push_back((t, nbits));
                    }
                }
            }
        }
        if !reasons.is_empty() {
            findings.push(Finding {
                detector: "Eip1271WalletMissingDomainOrStateBypass",
                severity: Severity::Critical,
                pc: first_pc,
                reason: reasons.into_iter().collect::<Vec<_>>().join(";"),
                function: Some("isValidSignature(bytes32,bytes)".to_string()),
            });
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Detector 4: Erc6492CounterfactualDeployUnsafeOrUnchecked
// ---------------------------------------------------------------------------

fn extcodesize_zero_guards_factory(a: &ProgramAnalysis, factory: &CallInfo) -> bool {
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert((0usize, false));
    q.push_back((0usize, false));
    while let Some((b, known_zero)) = q.pop_front() {
        if b == factory.block && !known_zero {
            return false;
        }
        let Some(trace) = &a.traces[b] else {
            continue;
        };
        if trace.term.is_some() {
            continue;
        }
        for &(t, kind) in &a.edges[b] {
            let mut nzero = known_zero;
            if let Some(guard) = &trace.guard
                && let Some(cond) = &guard.cond
                && let CondKind::ExtCodeSizeZero = cond.kind
            {
                let branch_value = match kind {
                    EdgeKind::CondTrue => Some(true),
                    EdgeKind::CondFalse => Some(false),
                    _ => None,
                };
                if let Some(bv) = branch_value
                    && cond.kind_holds(bv)
                {
                    nzero = true;
                }
            }
            if visited.insert((t, nzero)) {
                q.push_back((t, nzero));
            }
        }
    }
    true
}

fn factory_success_checked(a: &ProgramAnalysis, factory: &CallInfo) -> bool {
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert((factory.block, false));
    q.push_back((factory.block, false));
    while let Some((b, checked)) = q.pop_front() {
        let Some(trace) = &a.traces[b] else {
            continue;
        };
        if let Some(term) = &trace.term {
            match term.op {
                0xf3 => {
                    let accept = term.return_word.is_none_or(|w| !w.is_zero());
                    if accept && !checked {
                        return false;
                    }
                }
                0x00 if !checked => return false,
                _ => {}
            }
            continue;
        }
        for &(t, kind) in &a.edges[b] {
            let mut nchecked = checked;
            if let Some(guard) = &trace.guard
                && let Some(cond) = &guard.cond
                && let CondKind::CallSuccess(cid) = cond.kind
                && cid == factory.pc
            {
                let branch_value = match kind {
                    EdgeKind::CondTrue => Some(true),
                    EdgeKind::CondFalse => Some(false),
                    _ => None,
                };
                if let Some(bv) = branch_value
                    && cond.kind_holds(bv)
                {
                    nchecked = true;
                }
            }
            if visited.insert((t, nchecked)) {
                q.push_back((t, nchecked));
            }
        }
    }
    true
}

fn post_deploy_staticcall_magic_valid(a: &ProgramAnalysis, factory: &CallInfo) -> bool {
    let candidates = post_deploy_staticcall_candidates(a, factory);
    for call in candidates {
        let (has_accept, missing_success, missing_size, missing_magic) =
            analyze_call_guards(a, call);
        if has_accept && !missing_success && !missing_size && !missing_magic {
            return true;
        }
    }
    false
}

fn post_deploy_staticcall_candidates<'a>(
    a: &'a ProgramAnalysis,
    factory: &CallInfo,
) -> Vec<&'a CallInfo> {
    let reachable = reachable_from_block(a, factory.block);
    let mut out = Vec::new();
    for call in a.calls.values() {
        if call.selector != Some(sel_bytes(SEL_1271)) || call.opcode != 0xfa {
            continue;
        }
        if !reachable.contains(&call.block) {
            continue;
        }
        if call.block == factory.block && call.pc < factory.pc {
            continue;
        }
        out.push(call);
    }
    out
}

fn post_deploy_extcodesize_nonzero_checked(
    a: &ProgramAnalysis,
    factory: &CallInfo,
    target_block: usize,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert((factory.block, false));
    q.push_back((factory.block, false));
    while let Some((b, known_nonzero)) = q.pop_front() {
        if b == target_block {
            if !known_nonzero {
                return false;
            }
            continue;
        }
        let Some(trace) = &a.traces[b] else {
            continue;
        };
        if trace.term.is_some() {
            continue;
        }
        for &(t, kind) in &a.edges[b] {
            let mut nknown = known_nonzero;
            if let Some(guard) = &trace.guard
                && let Some(cond) = &guard.cond
                && let CondKind::ExtCodeSizeZero = cond.kind
            {
                let branch_value = match kind {
                    EdgeKind::CondTrue => Some(true),
                    EdgeKind::CondFalse => Some(false),
                    _ => None,
                };
                if let Some(bv) = branch_value
                    && !cond.kind_holds(bv)
                {
                    nknown = true;
                }
            }
            if visited.insert((t, nknown)) {
                q.push_back((t, nknown));
            }
        }
    }
    true
}

fn detect_erc6492_unsafe(a: &ProgramAnalysis) -> Vec<Finding> {
    if !a.magic32_present {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for call in a.calls.values() {
        let factory_candidate = call.opcode == 0xf1
            && call.kind != CallKind::Ecrecover
            && call.kind != CallKind::OwnerQuery
            && call.selector != Some(sel_bytes(SEL_1271));
        if !factory_candidate {
            continue;
        }
        let mut reasons = BTreeSet::new();
        if !extcodesize_zero_guards_factory(a, call) {
            reasons.insert("factory_call_without_extcodesize_zero_guard".to_string());
        }
        if !factory_success_checked(a, call) {
            reasons.insert("factory_call_success_unchecked".to_string());
        }
        let candidates = post_deploy_staticcall_candidates(a, call);
        if !post_deploy_staticcall_magic_valid(a, call) {
            reasons.insert("missing_post_deploy_staticcall_magic_check".to_string());
        }
        let ext_nonzero = candidates
            .iter()
            .any(|target| post_deploy_extcodesize_nonzero_checked(a, call, target.block));
        if !ext_nonzero {
            reasons.insert("missing_post_deploy_extcodesize_positive_check".to_string());
        }
        if !reasons.is_empty() {
            findings.push(Finding {
                detector: "Erc6492CounterfactualDeployUnsafeOrUnchecked",
                severity: Severity::High,
                pc: call.pc,
                reason: reasons.into_iter().collect::<Vec<_>>().join(";"),
                function: None,
            });
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

fn analyze_erc1271_bytecode(raw: &[u8]) -> Report {
    let program = build_program(raw);
    let mut findings = Vec::new();
    findings.extend(detect_verifier_non_magic(&program));
    findings.extend(detect_mutable_call_risk(&program));
    findings.extend(detect_wallet_bypass(&program));
    findings.extend(detect_erc6492_unsafe(&program));
    findings.sort();
    findings.dedup();
    Report {
        schema: "evm-atlas.erc1271.research.v1",
        bytecode_len: program.raw_len,
        metadata_stripped: program.metadata_stripped,
        reachable_blocks: program.reachable.iter().filter(|&&r| r).count(),
        total_blocks: program.blocks.len(),
        findings,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler and fixture builders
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

    fn op(&mut self, op: u8) {
        self.code.push(op);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push4(&mut self, v: u32) {
        self.code.push(0x63);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u256(&mut self, v: U256) {
        self.push_bytes(&v.to_be_bytes());
    }

    fn jumpdest(&mut self, name: &str) {
        self.code.push(0x5b);
        let pc = self.code.len() - 1;
        assert!(self.labels.insert(name.to_string(), pc).is_none());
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
        for (pos, name) in &self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("missing label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[*pos] = bytes[0];
            self.code[*pos + 1] = bytes[1];
        }
        self.code
    }
}

fn selector_slot() -> [u8; 4] {
    [0xaa; 4]
}

fn emit_magic_calldata(a: &mut Asm, selector: u32) {
    a.push4(selector);
    a.push1(0xe0);
    a.op(0x1b); // SHL
    a.push0();
    a.op(0x52); // MSTORE at 0x00
}

fn emit_call(
    a: &mut Asm,
    opcode: u8,
    to: &[u8],
    in_off: u8,
    in_size: u8,
    out_off: u8,
    out_size: u8,
) {
    a.push1(out_size);
    a.push1(out_off);
    a.push1(in_size);
    a.push1(in_off);
    if opcode == 0xf1 || opcode == 0xf2 {
        a.push0();
    }
    a.push_bytes(to);
    a.op(0x5a); // GAS
    a.op(opcode);
}

fn emit_success_size_guards(a: &mut Asm, fail_label: &str) {
    a.op(0x15); // ISZERO (true on failure)
    a.jumpi(fail_label);
    a.push1(0x20);
    a.op(0x3d); // RETURNDATASIZE
    a.op(0x10); // LT: size < 32
    a.jumpi(fail_label);
}

fn emit_clean_magic_guards(a: &mut Asm, fail_label: &str, out_off: u8) {
    // Call success is on top of stack here.
    a.op(0x15); // ISZERO (true on failure)
    a.jumpi(fail_label);
    a.push1(0x20);
    a.op(0x3d); // RETURNDATASIZE
    a.op(0x10); // LT: size < 32
    a.jumpi(fail_label);
    a.push1(out_off);
    a.op(0x51); // MLOAD returndata word
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO (true on mismatch)
    a.jumpi(fail_label);
}

fn emit_return_word(a: &mut Asm, word: U256) {
    a.push_u256(word);
    a.push0();
    a.op(0x52); // MSTORE(0, word)
    a.push1(0x20);
    a.push0();
    a.op(0xf3); // RETURN(0, 32)
}

fn emit_revert(a: &mut Asm) {
    a.push0();
    a.push0();
    a.op(0xfd);
}

#[derive(Clone, Copy)]
struct VerifierOpts {
    call_opcode: u8,
    lock_mode: LockMode,
    success_guard: bool,
    size_guard: bool,
    magic_guard: MagicGuardMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockMode {
    None,
    Complete,
    GuardOnly,
    WrongSlot,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MagicGuardMode {
    LeftExact,
    Truthy,
    RightMasked,
    RightWord,
    Inverted,
    Missing,
}

fn emit_reentrancy_lock_prefix(a: &mut Asm, mode: LockMode) {
    if mode == LockMode::None {
        return;
    }
    a.push1(0x00); // slot 0
    a.op(0x54); // SLOAD
    a.op(0x15); // ISZERO: lock == 0
    a.push_label("lock_ok");
    a.op(0x57); // JUMPI if unlocked
    emit_revert(a);
    a.jumpdest("lock_ok");
    if mode == LockMode::Complete {
        a.push1(0x01); // value
        a.push1(0x00); // key
        a.op(0x55); // SSTORE slot 0 = 1
    } else if mode == LockMode::WrongSlot {
        a.push1(0x01);
        a.push1(0x02); // wrong slot
        a.op(0x55);
    }
}

fn verifier_code(opts: VerifierOpts) -> Vec<u8> {
    let mut a = Asm::new();
    emit_reentrancy_lock_prefix(&mut a, opts.lock_mode);
    emit_magic_calldata(&mut a, SEL_1271);
    emit_call(
        &mut a,
        opts.call_opcode,
        &selector_slot(),
        0x00,
        0x44,
        0x40,
        0x20,
    );
    let mut fail_label = "fail";
    if opts.success_guard && opts.size_guard && opts.magic_guard != MagicGuardMode::Missing {
        // Use a dedicated guard sequence built inline so individual guards can be toggled.
        if opts.success_guard {
            a.op(0x15);
            a.jumpi(fail_label);
        } else {
            a.op(0x50); // POP result
        }
        if opts.size_guard {
            a.push1(0x20);
            a.op(0x3d);
            a.op(0x10);
            a.jumpi(fail_label);
        }
        match opts.magic_guard {
            MagicGuardMode::LeftExact => {
                a.push1(0x40);
                a.op(0x51);
                a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
                a.op(0x14);
                a.op(0x15);
                a.jumpi(fail_label);
            }
            MagicGuardMode::Truthy => {
                a.push1(0x40);
                a.op(0x51);
                a.op(0x15); // ISZERO: reject zero word
                a.jumpi(fail_label);
            }
            MagicGuardMode::RightMasked => {
                a.push1(0x40);
                a.op(0x51);
                a.push4(0xffff_ffff);
                a.op(0x16); // AND low 4 bytes
                a.push4(SEL_1271);
                a.op(0x14);
                a.op(0x15);
                a.jumpi(fail_label);
            }
            MagicGuardMode::RightWord => {
                a.push1(0x40);
                a.op(0x51);
                a.push_u256(U256::from_be_bytes(right_aligned_bytes(sel_bytes(
                    SEL_1271,
                ))));
                a.op(0x14);
                a.op(0x15);
                a.jumpi(fail_label);
            }
            MagicGuardMode::Inverted => {
                a.push1(0x40);
                a.op(0x51);
                a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
                a.op(0x14);
                a.jumpi(fail_label); // jumps to fail on match
            }
            MagicGuardMode::Missing => {}
        }
        emit_return_word(&mut a, U256::from_u64(1));
        a.jumpdest(fail_label);
        emit_revert(&mut a);
    } else {
        if opts.success_guard {
            a.op(0x15);
            fail_label = "fail_success";
            a.jumpi(fail_label);
        } else {
            a.op(0x50);
        }
        if opts.size_guard {
            a.push1(0x20);
            a.op(0x3d);
            a.op(0x10);
            a.jumpi(fail_label);
        }
        emit_return_word(&mut a, U256::from_u64(1));
        if opts.success_guard || opts.size_guard {
            a.jumpdest(fail_label);
            emit_revert(&mut a);
        }
    }
    a.finish()
}

fn verifier_with_left_guards(call_opcode: u8, lock_mode: LockMode) -> Vec<u8> {
    verifier_code(VerifierOpts {
        call_opcode,
        lock_mode,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::LeftExact,
    })
}

fn oz_signature_checker_code() -> Vec<u8> {
    let mut a = Asm::new();
    // Branch: calldatasize > 64 -> EOA ecrecover path, otherwise ERC-1271 wallet path.
    a.op(0x36); // CALLDATASIZE
    a.push1(0x40);
    a.op(0x11); // GT: callsize > 64
    a.jumpi("eoa");
    // Wallet path: exact left-aligned STATICCALL magic check.
    emit_magic_calldata(&mut a, SEL_1271);
    emit_call(&mut a, 0xfa, &selector_slot(), 0x00, 0x44, 0x40, 0x20);
    emit_clean_magic_guards(&mut a, "fail", 0x40);
    emit_return_word(&mut a, U256::from_u64(1));
    a.jumpdest("fail");
    emit_revert(&mut a);
    // EOA path: ecrecover precompile then return recovered signer.
    a.jumpdest("eoa");
    emit_call(&mut a, 0xfa, &[0x01], 0x00, 0x80, 0x80, 0x20);
    a.op(0x15); // ISZERO failure
    a.jumpi("eoa_fail");
    a.push1(0x80);
    a.op(0x51); // MLOAD recovered signer
    a.op(0x50); // POP (analysis path only)
    emit_return_word(&mut a, U256::from_u64(1));
    a.jumpdest("eoa_fail");
    emit_revert(&mut a);
    a.finish()
}

fn wallet_dispatcher(a: &mut Asm, body_label: &str) {
    a.push0();
    a.op(0x35); // CALLDATALOAD(0)
    a.push1(0xe0);
    a.op(0x1c); // SHR 224
    a.push4(SEL_1271);
    a.op(0x14); // EQ
    a.jumpi(body_label);
    emit_revert(a);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalletBody {
    Clean,
    OwnerCallClean,
    NoEcrecover,
    MissingSignerNonzero,
    MissingOwner,
    InvertedOwner,
    Sstore,
    BypassOnOnePath,
}

fn emit_wallet_ecrecover_checked(a: &mut Asm, fail_label: &str) {
    emit_wallet_ecrecover_call(a);
    a.op(0x15); // ISZERO call failure
    a.jumpi(fail_label);
    a.push1(0x80);
    a.op(0x51); // MLOAD recovered signer -> Signer
    a.op(0x80); // DUP1 signer for nonzero check
    a.op(0x15); // ISZERO
    a.jumpi(fail_label);
}

fn emit_wallet_ecrecover_call(a: &mut Asm) {
    a.push1(0x20); // out_size
    a.push1(0x80); // out_off
    a.push1(0x80); // in_size
    a.push0(); // in_off
    a.push1(0x01); // ecrecover address
    a.op(0x5a); // GAS
    a.op(0xfa); // STATICCALL
}

fn wallet_code(body: WalletBody) -> Vec<u8> {
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    let magic_word = U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271)));
    let invalid_word = U256::from_be_bytes(left_aligned_bytes([0xff, 0xff, 0xff, 0xff]));
    match body {
        WalletBody::NoEcrecover => {
            emit_return_word(&mut a, magic_word);
        }
        WalletBody::OwnerCallClean => {
            emit_wallet_ecrecover_call(&mut a);
            a.op(0x15);
            a.jumpi("fail");
            a.push1(0x80);
            a.op(0x51); // signer
            a.op(0x15);
            a.jumpi("fail");
            // owner() query via STATICCALL to self
            a.push4(SEL_OWNER);
            a.push1(0xe0);
            a.op(0x1b);
            a.push1(0x40);
            a.op(0x52); // MSTORE(0x40, owner()) calldata
            emit_call(&mut a, 0xfa, &[0xbb; 20], 0x40, 0x04, 0x60, 0x20);
            a.op(0x15);
            a.jumpi("fail");
            a.push1(0x60);
            a.op(0x51); // owner call result
            // signer was consumed? reload signer from memory
            a.push1(0x80);
            a.op(0x51); // signer
            a.op(0x14); // EQ
            a.op(0x15);
            a.jumpi("fail");
            emit_return_word(&mut a, magic_word);
            a.jumpdest("fail");
            emit_return_word(&mut a, invalid_word);
        }
        WalletBody::Clean
        | WalletBody::MissingSignerNonzero
        | WalletBody::MissingOwner
        | WalletBody::InvertedOwner
        | WalletBody::Sstore
        | WalletBody::BypassOnOnePath => {
            emit_wallet_ecrecover_call(&mut a);
            a.op(0x15); // ISZERO success result
            a.jumpi("fail");
            if body == WalletBody::BypassOnOnePath {
                // Unreachable/branch cheat: toggle based on calldatasize, one magic path skips checks.
                a.op(0x36);
                a.push1(0x7f);
                a.op(0x11);
                a.jumpi("magic_direct");
            }
            a.push1(0x80);
            a.op(0x51); // signer
            match body {
                WalletBody::MissingSignerNonzero => {}
                _ => {
                    a.op(0x80); // DUP1
                    a.op(0x15); // ISZERO(signer)
                    a.jumpi("fail");
                }
            }
            match body {
                WalletBody::MissingOwner => {
                    a.op(0x50); // POP signer
                }
                WalletBody::InvertedOwner => {
                    a.push0();
                    a.op(0x54); // SLOAD owner slot 0
                    a.op(0x14); // EQ owner == signer (top pops)
                    a.jumpi("fail"); // inverted: jump fail on match
                }
                _ => {
                    a.push0();
                    a.op(0x54); // SLOAD owner slot 0
                    a.op(0x14); // EQ owner == signer
                    a.op(0x15); // ISZERO
                    a.jumpi("fail");
                }
            }
            if body == WalletBody::Sstore {
                a.push1(0x01);
                a.push0();
                a.op(0x55);
            }
            emit_return_word(&mut a, magic_word);
            if body == WalletBody::BypassOnOnePath {
                a.jumpdest("magic_direct");
                emit_return_word(&mut a, magic_word);
            }
            a.jumpdest("fail");
            emit_return_word(&mut a, invalid_word);
        }
    }
    a.finish()
}

#[derive(Clone, Copy)]
struct Erc6492Opts {
    extcodesize_guard: ExtGuard,
    factory_success: bool,
    post_wallet_opcode: u8,
    post_wallet_guards: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtGuard {
    Proper,
    Missing,
    Inverted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PostExtGuard {
    Missing,
    Proper,
    Inverted,
}

fn erc6492_verifier_code(opts: Erc6492Opts) -> Vec<u8> {
    erc6492_verifier_code_ext(opts, false)
}

fn erc6492_verifier_code_ext(opts: Erc6492Opts, post_deploy_extcodesize: bool) -> Vec<u8> {
    erc6492_verifier_code_post(
        opts,
        if post_deploy_extcodesize {
            PostExtGuard::Proper
        } else {
            PostExtGuard::Missing
        },
    )
}

fn erc6492_verifier_code_post(opts: Erc6492Opts, post_guard: PostExtGuard) -> Vec<u8> {
    let mut a = Asm::new();
    // Magic suffix constant in reachable code.
    a.push_u256(U256::from_be_bytes(erc6492_magic_bytes()));
    a.op(0x50); // POP (just matches/uses magic)
    match opts.extcodesize_guard {
        ExtGuard::Proper => {
            a.op(0x33); // CALLER as signer placeholder
            a.op(0x3b); // EXTCODESIZE
            a.op(0x15); // ISZERO: size == 0
            a.jumpi("deploy");
            a.jump("verify");
        }
        ExtGuard::Inverted => {
            a.op(0x33);
            a.op(0x3b);
            a.op(0x15); // ISZERO
            a.op(0x15); // ISZERO again -> nonzero size
            a.jumpi("deploy");
            a.jump("verify");
        }
        ExtGuard::Missing => {
            a.jump("deploy");
        }
    }
    a.jumpdest("deploy");
    emit_magic_calldata(&mut a, 0xdead_beef);
    emit_call(&mut a, 0xf1, &selector_slot(), 0x00, 0x44, 0x40, 0x20);
    if opts.factory_success {
        a.op(0x15); // ISZERO failure
        a.jumpi("deploy_fail");
    } else {
        a.op(0x50);
    }
    a.jump("verify");
    a.jumpdest("deploy_fail");
    emit_revert(&mut a);
    a.jumpdest("verify");
    match post_guard {
        PostExtGuard::Missing => {}
        PostExtGuard::Proper => {
            // Require EXTCODESIZE(signer) > 0 after counterfactual deployment.
            a.op(0x33); // CALLER as signer placeholder
            a.op(0x3b); // EXTCODESIZE
            a.op(0x15); // ISZERO: size == 0
            a.jumpi("verify_fail");
        }
        PostExtGuard::Inverted => {
            // Broken guard: reject deployed wallets, accept zero-size signers.
            a.op(0x33);
            a.op(0x3b);
            a.op(0x15); // ISZERO: size == 0
            a.op(0x15); // ISZERO again: size != 0
            a.jumpi("verify_fail");
        }
    }
    emit_magic_calldata(&mut a, SEL_1271);
    emit_call(
        &mut a,
        opts.post_wallet_opcode,
        &selector_slot(),
        0x00,
        0x44,
        0x40,
        0x20,
    );
    if opts.post_wallet_guards {
        emit_clean_magic_guards(&mut a, "verify_fail", 0x40);
    } else {
        a.op(0x50); // ignore call result
    }
    emit_return_word(&mut a, U256::from_u64(1));
    a.jumpdest("verify_fail");
    emit_revert(&mut a);
    a.finish()
}

fn clean_erc6492_code() -> Vec<u8> {
    erc6492_verifier_code_ext(
        Erc6492Opts {
            extcodesize_guard: ExtGuard::Proper,
            factory_success: true,
            post_wallet_opcode: 0xfa,
            post_wallet_guards: true,
        },
        true,
    )
}

fn with_cbor_metadata(code: &[u8], cbor: &[u8]) -> Vec<u8> {
    let mut out = code.to_vec();
    out.extend_from_slice(cbor);
    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Tests: Keccak-256 and selector assertions
// ---------------------------------------------------------------------------

#[test]
fn keccak_empty_vector() {
    let h = keccak256(b"");
    let expected = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03,
        0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85,
        0xa4, 0x70,
    ];
    assert_eq!(h, expected);
}

#[test]
fn keccak_abc_vector() {
    let h = keccak256(b"abc");
    assert_eq!(
        hex32(&h),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn selector_isvalid_signature_bytes32_bytes() {
    assert_eq!(
        selector4("isValidSignature(bytes32,bytes)"),
        [0x16, 0x26, 0xba, 0x7e]
    );
    assert_eq!(selector_u32("isValidSignature(bytes32,bytes)"), SEL_1271);
}

#[test]
fn selector_isvalid_signature_legacy_bytes_bytes() {
    assert_eq!(
        selector4("isValidSignature(bytes,bytes)"),
        [0x20, 0xc1, 0x3b, 0x0b]
    );
    assert_eq!(
        selector_u32("isValidSignature(bytes,bytes)"),
        SEL_1271_LEGACY
    );
}

#[test]
fn selector_owner() {
    assert_eq!(selector4("owner()"), [0x8d, 0xa5, 0xcb, 0x5b]);
    assert_eq!(selector_u32("owner()"), SEL_OWNER);
}

#[test]
fn selector_isowner_address() {
    assert_eq!(selector4("isOwner(address)"), [0x2f, 0x54, 0xbf, 0x6e]);
    assert_eq!(selector_u32("isOwner(address)"), SEL_IS_OWNER);
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn keccak_handles_multiple_rate_blocks() {
    let data = vec![0x61u8; 300];
    let h1 = keccak256(&data);
    let mut appended = data.clone();
    appended.extend_from_slice(&[0u8; 0]);
    assert_eq!(h1, keccak256(&appended));
    assert_ne!(h1, keccak256(&data[..136]));
}

#[test]
fn u256_helpers_roundtrip() {
    let v = U256::from_u64(0x1626_ba7e);
    assert_eq!(v.as_u64(), Some(0x1626_ba7e));
    assert_eq!(U256::from_be_slice(&[0x12, 0x34]).as_u64(), Some(0x1234));
    assert!(U256::ZERO.is_zero());
    assert!(!U256::from_u64(1).is_zero());
    assert_eq!(U256::from_u64(1).shl(8).as_u64(), Some(256));
    assert_eq!(U256::from_u64(256).shr(8).as_u64(), Some(1));
}

// ---------------------------------------------------------------------------
// Tests: metadata / dead-block anti-spoofing and CFG hygiene
// ---------------------------------------------------------------------------

fn cbor_metadata_with(extra_key: &str) -> Vec<u8> {
    // CBOR map {"bzzr0": h'<4 bytes>', extra_key: h'<magic bytes>'}
    let mut out = vec![0xa2];
    // text key 0: bzzr0
    out.push(0x65);
    out.extend_from_slice(b"bzzr0");
    out.push(0x44);
    out.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    // extra key with magic bytes
    out.push(0x60 + extra_key.len() as u8);
    out.extend_from_slice(extra_key.as_bytes());
    out.push(0x58);
    out.push(32);
    out.extend_from_slice(&erc6492_magic_bytes());
    out
}

#[test]
fn metadata_strip_cbor_ipfs() {
    let cbor = cbor_metadata_with("ipfs");
    let code = with_cbor_metadata(&[0x60, 0x01, 0x50, 0x00], &cbor);
    let (exec, stripped) = strip_cbor_metadata(&code);
    assert!(stripped);
    assert_eq!(exec, &[0x60, 0x01, 0x50, 0x00]);
}

#[test]
fn metadata_spoof_erc6492_magic_not_counted() {
    let mut a = Asm::new();
    a.push_u256(U256::from_u64(1));
    a.op(0x50);
    a.op(0x00); // STOP
    let prefix = a.finish();
    let cbor = cbor_metadata_with("ipfs");
    assert!(cbor.windows(2).any(|w| w == [0x64, 0x92]));
    let code = with_cbor_metadata(&prefix, &cbor);
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.metadata_stripped);
    assert!(
        report
            .findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked")
            .is_empty()
    );
}

#[test]
fn metadata_spoof_clean_wallet_stays_clean() {
    let clean = wallet_code(WalletBody::Clean);
    let cbor = cbor_metadata_with("bzzr0");
    let code = with_cbor_metadata(&clean, &cbor);
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.metadata_stripped);
    assert!(report.findings.is_empty());
}

#[test]
fn dead_block_after_stop_wallet_not_detected() {
    let mut code = vec![0x00]; // STOP at entry
    code.extend_from_slice(&wallet_code(WalletBody::NoEcrecover));
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn dead_block_after_return_erc6492_not_detected() {
    let mut a = Asm::new();
    emit_return_word(&mut a, U256::from_u64(1));
    let mut code = a.finish();
    code.extend_from_slice(&erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Missing,
        factory_success: false,
        post_wallet_opcode: 0xf1,
        post_wallet_guards: false,
    }));
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn dead_block_after_revert_verifier_call_not_detected() {
    let mut a = Asm::new();
    emit_revert(&mut a);
    let mut code = a.finish();
    code.extend_from_slice(&verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: false,
        magic_guard: MagicGuardMode::Missing,
    }));
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn empty_and_truncated_bytecode_is_safe() {
    for code in [
        vec![],
        vec![0x7f, 0x11],
        vec![0xfe],
        vec![0x56],
        vec![0x5b, 0x00],
        vec![0x60],
    ] {
        let r = analyze_erc1271_bytecode(&code);
        let j = r.to_json();
        assert!(j.contains("\"findings\""));
    }
}

// ---------------------------------------------------------------------------
// Tests: detector controls (zero false positives)
// ---------------------------------------------------------------------------

#[test]
fn clean_oz_signature_checker_zero_findings() {
    let report = analyze_erc1271_bytecode(&oz_signature_checker_code());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_view_wallet_zero_findings() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::Clean));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_owner_call_wallet_zero_findings() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::OwnerCallClean));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_erc6492_verifier_zero_findings() {
    let report = analyze_erc1271_bytecode(&clean_erc6492_code());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn clean_verifier_staticcall_zero_findings() {
    let report = analyze_erc1271_bytecode(&verifier_with_left_guards(0xfa, LockMode::None));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: detector 1 (Eip1271NonMagicTruthyAccept)
// ---------------------------------------------------------------------------

#[test]
fn verifier_truthy_nonzero_accept_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::Truthy,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Critical);
    assert!(f[0].reason.contains("truthy_nonzero_returndata_accept"));
}

#[test]
fn verifier_right_masked_magic_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::RightMasked,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("right_aligned_magic_confusion"));
}

#[test]
fn verifier_right_word_magic_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::RightWord,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("right_aligned_magic_confusion"));
}

#[test]
fn verifier_inverted_magic_polarity_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::Inverted,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("inverted_magic_polarity"));
}

#[test]
fn verifier_missing_returndatasize_check_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: false,
        magic_guard: MagicGuardMode::LeftExact,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_returndatasize_ge_32_check"));
}

#[test]
fn verifier_missing_call_success_check_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: true,
        magic_guard: MagicGuardMode::LeftExact,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_call_success_check"));
}

#[test]
fn verifier_missing_magic_check_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: true,
        size_guard: true,
        magic_guard: MagicGuardMode::Missing,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason
            .contains("missing_exact_left_aligned_magic_check")
    );
}

#[test]
fn verifier_unconditional_accept_after_call_flagged() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xfa,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: false,
        magic_guard: MagicGuardMode::Missing,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_call_success_check"));
    assert!(f[0].reason.contains("missing_returndatasize_ge_32_check"));
}

// ---------------------------------------------------------------------------
// Tests: detector 2 (Eip1271MutableCallOrReentrancyRisk)
// ---------------------------------------------------------------------------

#[test]
fn mutable_call_without_lock_high_finding() {
    let code = verifier_with_left_guards(0xf1, LockMode::None);
    let report = analyze_erc1271_bytecode(&code);
    assert!(
        report
            .findings_for("Eip1271NonMagicTruthyAccept")
            .is_empty()
    );
    let f = report.findings_for("Eip1271MutableCallOrReentrancyRisk");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
}

#[test]
fn mutable_call_with_complete_lock_no_finding() {
    let code = verifier_with_left_guards(0xf1, LockMode::Complete);
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mutable_call_with_guard_only_no_sstore_flagged() {
    let code = verifier_with_left_guards(0xf1, LockMode::GuardOnly);
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271MutableCallOrReentrancyRisk");
    assert_eq!(f.len(), 1);
}

#[test]
fn mutable_call_with_wrong_lock_slot_flagged() {
    let code = verifier_with_left_guards(0xf1, LockMode::WrongSlot);
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271MutableCallOrReentrancyRisk");
    assert_eq!(f.len(), 1);
}

#[test]
fn staticcall_never_triggers_mutable_call_detector() {
    let code = verifier_with_left_guards(0xfa, LockMode::Complete);
    let report = analyze_erc1271_bytecode(&code);
    assert!(
        report
            .findings_for("Eip1271MutableCallOrReentrancyRisk")
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Tests: detector 3 (Eip1271WalletMissingDomainOrStateBypass)
// ---------------------------------------------------------------------------

#[test]
fn wallet_missing_ecrecover_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::NoEcrecover));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Critical);
    assert!(
        f[0].reason
            .contains("returns_magic_without_ecrecover_verification")
    );
}

#[test]
fn wallet_missing_signer_nonzero_check_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::MissingSignerNonzero));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_signer_nonzero_check"));
}

#[test]
fn wallet_missing_owner_check_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::MissingOwner));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_signer_owner_check"));
}

#[test]
fn wallet_inverted_owner_polarity_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::InvertedOwner));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_signer_owner_check"));
}

#[test]
fn wallet_sstore_inside_view_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::Sstore));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("sstore_in_isvalid_signature"));
}

#[test]
fn wallet_bypassed_check_on_one_path_flagged() {
    let report = analyze_erc1271_bytecode(&wallet_code(WalletBody::BypassOnOnePath));
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason.contains("missing_signer_nonzero_check")
            || f[0].reason.contains("missing_signer_owner_check")
    );
}

// ---------------------------------------------------------------------------
// Tests: detector 4 (Erc6492CounterfactualDeployUnsafeOrUnchecked)
// ---------------------------------------------------------------------------

#[test]
fn erc6492_missing_extcodesize_guard_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Missing,
        factory_success: true,
        post_wallet_opcode: 0xfa,
        post_wallet_guards: true,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
    assert!(
        f[0].reason
            .contains("factory_call_without_extcodesize_zero_guard")
    );
}

#[test]
fn erc6492_inverted_extcodesize_guard_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Inverted,
        factory_success: true,
        post_wallet_opcode: 0xfa,
        post_wallet_guards: true,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason
            .contains("factory_call_without_extcodesize_zero_guard")
    );
}

#[test]
fn erc6492_unchecked_factory_success_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Proper,
        factory_success: false,
        post_wallet_opcode: 0xfa,
        post_wallet_guards: true,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("factory_call_success_unchecked"));
}

#[test]
fn erc6492_missing_post_deploy_magic_check_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Proper,
        factory_success: true,
        post_wallet_opcode: 0xfa,
        post_wallet_guards: false,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason
            .contains("missing_post_deploy_staticcall_magic_check")
    );
    // Detector 1 also catches the unguarded post-deploy magic call.
    assert_eq!(report.findings_for("Eip1271NonMagicTruthyAccept").len(), 1);
}

#[test]
fn erc6492_mutable_post_deploy_call_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Proper,
        factory_success: true,
        post_wallet_opcode: 0xf1,
        post_wallet_guards: true,
    });
    let report = analyze_erc1271_bytecode(&code);
    assert_eq!(
        report
            .findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked")
            .len(),
        1
    );
    assert_eq!(
        report
            .findings_for("Eip1271MutableCallOrReentrancyRisk")
            .len(),
        1
    );
}

#[test]
fn erc6492_magic_without_factory_call_not_flagged() {
    let mut a = Asm::new();
    a.push_u256(U256::from_be_bytes(erc6492_magic_bytes()));
    a.op(0x50);
    emit_return_word(&mut a, U256::from_u64(1));
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(
        report
            .findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked")
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Tests: deterministic JSON report and adversarial latency
// ---------------------------------------------------------------------------

#[test]
fn json_escape_handles_quotes_backslashes_and_controls() {
    assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    assert_eq!(json_escape("line\nnext\ttab"), "line\\nnext\\ttab");
    assert_eq!(json_escape("\u{01}\u{08}\u{0c}"), "\\u0001\\b\\f");
}

#[test]
fn report_json_is_valid_and_deterministic() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xf1,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: false,
        magic_guard: MagicGuardMode::Truthy,
    });
    let r1 = analyze_erc1271_bytecode(&code);
    let r2 = analyze_erc1271_bytecode(&code);
    let j1 = r1.to_json();
    let j2 = r2.to_json();
    assert_eq!(j1, j2);
    let parsed: serde_json::Value = serde_json::from_str(&j1).expect("valid JSON report");
    assert_eq!(parsed["schema"], "evm-atlas.erc1271.research.v1");
    assert!(parsed["findings"].is_array());
    assert!(r1.findings.len() >= 2);
}

#[test]
fn report_findings_are_sorted_by_detector_pc_reason() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xf1,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: false,
        magic_guard: MagicGuardMode::Truthy,
    });
    let report = analyze_erc1271_bytecode(&code);
    let mut sorted = report.findings.clone();
    sorted.sort();
    assert_eq!(report.findings, sorted);
    let detectors: Vec<&str> = report.findings.iter().map(|f| f.detector).collect();
    let mut expected = detectors.clone();
    expected.sort_unstable();
    assert_eq!(detectors, expected);
}

#[test]
fn adversarial_24kib_latency_under_one_second() {
    let mut a = Asm::new();
    // Reachable straight-line noise with frequent stack churn and dead metadata.
    for i in 0..1800u32 {
        a.push1((i & 0xff) as u8);
        a.push1(0x01);
        a.op(0x01); // ADD
        a.op(0x50); // POP
    }
    // Bounded symbolic stack growth/churn (DUP1/ADD repeated) without calling evm_re::analyze.
    for _ in 0..64 {
        a.op(0x80); // DUP1
        a.op(0x01); // ADD
    }
    a.op(0x50);
    // A few jumps over dead blocks containing spoofed constants.
    a.push_label("tail");
    a.op(0x56);
    a.push_u256(U256::from_be_bytes(erc6492_magic_bytes()));
    a.op(0x50);
    a.jumpdest("tail");
    a.op(0x00); // STOP
    // 24 KiB-ish total with CBOR metadata.
    let mut code = a.finish();
    while code.len() < 24 * 1024 {
        let mut pad = Asm::new();
        pad.push1(0x00);
        pad.op(0x50);
        code.extend_from_slice(&pad.finish());
    }
    let cbor = cbor_metadata_with("ipfs");
    let code = with_cbor_metadata(&code, &cbor);
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze_erc1271_bytecode(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "analysis took {elapsed:?}");
    assert!(report.metadata_stripped);
    assert!(
        report
            .findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked")
            .is_empty()
    );
}

#[test]
fn adversarial_duplicated_dead_selectors_no_spoof() {
    let mut code = vec![0x00];
    for _ in 0..200 {
        code.extend_from_slice(&wallet_code(WalletBody::NoEcrecover));
    }
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn analyzer_report_exposes_only_known_detector_names() {
    let code = verifier_code(VerifierOpts {
        call_opcode: 0xf1,
        lock_mode: LockMode::None,
        success_guard: false,
        size_guard: false,
        magic_guard: MagicGuardMode::Truthy,
    });
    let report = analyze_erc1271_bytecode(&code);
    let allowed: BTreeSet<&str> = [
        "Eip1271NonMagicTruthyAccept",
        "Eip1271MutableCallOrReentrancyRisk",
        "Eip1271WalletMissingDomainOrStateBypass",
        "Erc6492CounterfactualDeployUnsafeOrUnchecked",
    ]
    .into_iter()
    .collect();
    for det in report.detectors() {
        assert!(allowed.contains(det), "unexpected detector {det}");
    }
}

// ---------------------------------------------------------------------------
// Tests: red-team audit regressions
// ---------------------------------------------------------------------------

fn emit_verifier_call_prefix(a: &mut Asm, call_opcode: u8) {
    emit_magic_calldata(a, SEL_1271);
    emit_call(a, call_opcode, &selector_slot(), 0x00, 0x44, 0x40, 0x20);
}

fn emit_verifier_return_accept(a: &mut Asm, fail_label: &str) {
    emit_return_word(a, U256::from_u64(1));
    a.jumpdest(fail_label);
    emit_revert(a);
}

#[test]
fn verifier_shr224_magic_form_accepted() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.push1(0xe0);
    a.op(0x1c); // SHR 224
    a.push4(SEL_1271);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn verifier_sar224_magic_form_accepted() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.push1(0xe0);
    a.op(0x1d); // SAR 224
    a.push4(SEL_1271);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn verifier_high_byte_mask_magic_form_accepted() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.push_bytes(&left_aligned_bytes([0xff; 4]));
    a.op(0x16); // AND high 4 bytes
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn verifier_iszero_xor_magic_form_accepted() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x18); // XOR
    a.op(0x15); // ISZERO -> equality
    a.jumpi("ok");
    a.jump("fail");
    a.jumpdest("ok");
    emit_return_word(&mut a, U256::from_u64(1));
    a.jumpdest("fail");
    emit_revert(&mut a);
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn verifier_returndatacopy_mload_magic_form_accepted() {
    let mut a = Asm::new();
    emit_magic_calldata(&mut a, SEL_1271);
    emit_call(&mut a, 0xfa, &selector_slot(), 0x00, 0x44, 0x00, 0x00);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x20); // size
    a.push0(); // offset
    a.push1(0x40); // dest offset
    a.op(0x3e); // RETURNDATACOPY
    a.push1(0x40);
    a.op(0x51); // MLOAD
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn verifier_gt_ret_zero_truthy_flagged() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push0();
    a.push1(0x40);
    a.op(0x51);
    a.op(0x11); // GT ret > 0
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Critical);
    assert!(f[0].reason.contains("truthy_nonzero_returndata_accept"));
}

#[test]
fn verifier_xor_inverted_polarity_flagged() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x18); // XOR
    a.op(0x15); // ISZERO true on match
    a.jumpi("fail"); // inverted: rejects valid signatures
    emit_verifier_return_accept(&mut a, "fail");
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("inverted_magic_polarity"));
}

#[test]
fn verifier_dead_block_magic_decoy_does_not_hide_truthy_accept() {
    let mut a = Asm::new();
    emit_verifier_call_prefix(&mut a, 0xfa);
    emit_success_size_guards(&mut a, "fail");
    a.push1(0x40);
    a.op(0x51);
    a.op(0x15);
    a.jumpi("fail");
    emit_verifier_return_accept(&mut a, "fail");
    // Unreachable block after the terminal revert with a clean-looking guard.
    a.jumpdest("dead_decoy");
    a.push1(0x40);
    a.op(0x51);
    a.push_u256(U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("dead_decoy");
    emit_return_word(&mut a, U256::from_u64(1));
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Eip1271NonMagicTruthyAccept");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("truthy_nonzero_returndata_accept"));
}

fn verifier_with_lock_prefix(lock: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut a = Asm::new();
    lock(&mut a);
    emit_verifier_call_prefix(&mut a, 0xf1);
    emit_clean_magic_guards(&mut a, "fail", 0x40);
    emit_verifier_return_accept(&mut a, "fail");
    a.finish()
}

#[test]
fn mutable_call_inverted_lock_branch_flagged() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x54); // SLOAD slot 0
        a.push_label("body");
        a.op(0x57); // JUMPI body when lock != 0 (inverted)
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x01);
        a.push1(0x00);
        a.op(0x55); // SSTORE slot 0 = 1
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Eip1271MutableCallOrReentrancyRisk");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
}

#[test]
fn mutable_call_write_zero_lock_flagged() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x54);
        a.op(0x15); // ISZERO: lock == 0
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push0();
        a.push0();
        a.op(0x55); // SSTORE slot 0 = 0 (never locks)
    });
    let report = analyze_erc1271_bytecode(&code);
    assert_eq!(
        report
            .findings_for("Eip1271MutableCallOrReentrancyRisk")
            .len(),
        1
    );
}

#[test]
fn mutable_call_vyper_two_three_lock_no_finding() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x54);
        a.push1(0x02);
        a.op(0x14); // EQ: lock == 2
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x03);
        a.push1(0x00);
        a.op(0x55); // SSTORE slot 0 = 3
    });
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mutable_call_oz_not_entered_lock_no_finding() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x54);
        a.push1(0x02);
        a.op(0x14); // EQ: lock == 2
        a.op(0x15); // ISZERO: lock != 2
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x02);
        a.push1(0x00);
        a.op(0x55); // SSTORE slot 0 = 2
    });
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mutable_call_transient_lock_no_finding() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x5c); // TLOAD slot 0
        a.op(0x15);
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x01);
        a.push1(0x00);
        a.op(0x5d); // TSTORE slot 0 = 1
    });
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mutable_call_transient_guard_with_persistent_sstore_flagged() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x5c); // TLOAD slot 0
        a.op(0x15);
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x01);
        a.push1(0x00);
        a.op(0x55); // SSTORE persistent slot 0 (wrong namespace)
    });
    let report = analyze_erc1271_bytecode(&code);
    assert_eq!(
        report
            .findings_for("Eip1271MutableCallOrReentrancyRisk")
            .len(),
        1
    );
}

#[test]
fn mutable_call_same_value_eq_lock_write_flagged() {
    let code = verifier_with_lock_prefix(|a| {
        a.push1(0x00);
        a.op(0x54);
        a.push1(0x02);
        a.op(0x14); // EQ: lock == 2
        a.jumpi("body");
        emit_revert(a);
        a.jumpdest("body");
        a.push1(0x02);
        a.push1(0x00);
        a.op(0x55); // SSTORE slot 0 = 2 (no state transition)
    });
    let report = analyze_erc1271_bytecode(&code);
    assert_eq!(
        report
            .findings_for("Eip1271MutableCallOrReentrancyRisk")
            .len(),
        1
    );
}

fn magic_and_invalid_words() -> (U256, U256) {
    (
        U256::from_be_bytes(left_aligned_bytes(sel_bytes(SEL_1271))),
        U256::from_be_bytes(left_aligned_bytes([0xff, 0xff, 0xff, 0xff])),
    )
}

fn emit_mapping_storage_load(a: &mut Asm) {
    // Stack contains Signer. Compute isOwner[signer] at mapping slot 3.
    a.push0();
    a.op(0x52); // MSTORE(0, signer)
    a.push1(0x03);
    a.push1(0x20);
    a.op(0x52); // MSTORE(0x20, slot 3)
    a.push1(0x40); // size
    a.push0(); // offset
    a.op(0x20); // SHA3
    a.op(0x54); // SLOAD(mapping key) -> SignerStorage
}

#[test]
fn wallet_isowner_mapping_clean_no_findings() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    emit_wallet_ecrecover_checked(&mut a, "fail");
    emit_mapping_storage_load(&mut a);
    a.op(0x15); // ISZERO: mapping == 0
    a.jumpi("fail");
    emit_return_word(&mut a, magic_word);
    a.jumpdest("fail");
    emit_return_word(&mut a, invalid_word);
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn wallet_immutable_owner_push_sizes_clean() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    for size in 15usize..=20usize {
        let mut a = Asm::new();
        wallet_dispatcher(&mut a, "fn");
        a.jumpdest("fn");
        emit_wallet_ecrecover_checked(&mut a, "fail");
        a.push_bytes(&vec![0x11u8; size]);
        a.op(0x14); // EQ signer == owner
        a.op(0x15);
        a.jumpi("fail");
        emit_return_word(&mut a, magic_word);
        a.jumpdest("fail");
        emit_return_word(&mut a, invalid_word);
        let report = analyze_erc1271_bytecode(&a.finish());
        assert!(
            report.findings.is_empty(),
            "push{size}: {:?}",
            report.findings
        );
    }
}

#[test]
fn wallet_xor_owner_check_clean_no_findings() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    emit_wallet_ecrecover_checked(&mut a, "fail");
    a.push_bytes(&[0x22; 20]);
    a.op(0x18); // XOR signer ^ owner (nonzero on mismatch)
    a.jumpi("fail");
    emit_return_word(&mut a, magic_word);
    a.jumpdest("fail");
    emit_return_word(&mut a, invalid_word);
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn wallet_tstore_inside_view_flagged() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    emit_wallet_ecrecover_checked(&mut a, "fail");
    a.push0();
    a.op(0x54); // owner slot 0
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fail");
    a.push1(0x01);
    a.push1(0x00);
    a.op(0x5d); // TSTORE in view isValidSignature
    emit_return_word(&mut a, magic_word);
    a.jumpdest("fail");
    emit_return_word(&mut a, invalid_word);
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("tstore_in_isvalid_signature"));
    assert!(!f[0].reason.contains("missing_signer_owner_check"));
}

#[test]
fn wallet_inverted_mapping_polarity_flagged() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    emit_wallet_ecrecover_checked(&mut a, "fail");
    emit_mapping_storage_load(&mut a);
    a.op(0x15); // ISZERO true when not owner
    a.jumpi("magic_ok"); // inverted: accepts zero mapping as valid
    a.jump("fail");
    a.jumpdest("magic_ok");
    emit_return_word(&mut a, magic_word);
    a.jumpdest("fail");
    emit_return_word(&mut a, invalid_word);
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Eip1271WalletMissingDomainOrStateBypass");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("missing_signer_owner_check"));
}

#[test]
fn erc6492_missing_post_deploy_extcodesize_check_flagged() {
    let code = erc6492_verifier_code(Erc6492Opts {
        extcodesize_guard: ExtGuard::Proper,
        factory_success: true,
        post_wallet_opcode: 0xfa,
        post_wallet_guards: true,
    });
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason
            .contains("missing_post_deploy_extcodesize_positive_check")
    );
}

#[test]
fn erc6492_inverted_post_deploy_extcodesize_guard_flagged() {
    let code = erc6492_verifier_code_post(
        Erc6492Opts {
            extcodesize_guard: ExtGuard::Proper,
            factory_success: true,
            post_wallet_opcode: 0xfa,
            post_wallet_guards: true,
        },
        PostExtGuard::Inverted,
    );
    let report = analyze_erc1271_bytecode(&code);
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(
        f[0].reason
            .contains("missing_post_deploy_extcodesize_positive_check")
    );
    assert!(
        !f[0]
            .reason
            .contains("missing_post_deploy_staticcall_magic_check")
    );
}

#[test]
fn erc6492_proper_post_deploy_extcodesize_guard_zero_findings() {
    let code = erc6492_verifier_code_ext(
        Erc6492Opts {
            extcodesize_guard: ExtGuard::Proper,
            factory_success: true,
            post_wallet_opcode: 0xfa,
            post_wallet_guards: true,
        },
        true,
    );
    let report = analyze_erc1271_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc6492_inverted_factory_success_check_flagged() {
    let mut a = Asm::new();
    a.push_u256(U256::from_be_bytes(erc6492_magic_bytes()));
    a.op(0x50);
    a.op(0x33);
    a.op(0x3b);
    a.op(0x15);
    a.jumpi("deploy");
    emit_revert(&mut a);
    a.jumpdest("deploy");
    emit_magic_calldata(&mut a, 0xdead_beef);
    emit_call(&mut a, 0xf1, &selector_slot(), 0x00, 0x44, 0x40, 0x20);
    a.op(0x15); // ISZERO true on failure
    a.jumpi("verify"); // inverted: proceeds to verify on failure
    a.jump("deploy_fail");
    a.jumpdest("deploy_fail");
    emit_revert(&mut a);
    a.jumpdest("verify");
    a.op(0x33);
    a.op(0x3b);
    a.op(0x15);
    a.jumpi("verify_fail");
    emit_magic_calldata(&mut a, SEL_1271);
    emit_call(&mut a, 0xfa, &selector_slot(), 0x00, 0x44, 0x40, 0x20);
    emit_clean_magic_guards(&mut a, "verify_fail", 0x40);
    emit_return_word(&mut a, U256::from_u64(1));
    a.jumpdest("verify_fail");
    emit_revert(&mut a);
    let report = analyze_erc1271_bytecode(&a.finish());
    let f = report.findings_for("Erc6492CounterfactualDeployUnsafeOrUnchecked");
    assert_eq!(f.len(), 1);
    assert!(f[0].reason.contains("factory_call_success_unchecked"));
}

#[test]
fn erc6492_reachable_magic_with_owner_query_call_not_flagged() {
    let mut a = Asm::new();
    a.push_u256(U256::from_be_bytes(erc6492_magic_bytes()));
    a.op(0x50);
    emit_magic_calldata(&mut a, SEL_OWNER);
    emit_call(&mut a, 0xf1, &[0xbb; 20], 0x00, 0x04, 0x40, 0x20);
    a.op(0x50);
    emit_return_word(&mut a, U256::from_u64(1));
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn metadata_strip_cbor_float_item() {
    let mut cbor = vec![0xa2, 0x65];
    cbor.extend_from_slice(b"bzzr0");
    cbor.push(0x44);
    cbor.extend_from_slice(&[1, 2, 3, 4]);
    cbor.push(0x61);
    cbor.push(b'x');
    cbor.extend_from_slice(&[0xf9, 0x3c, 0x00]); // half-precision float 1.0
    let code = with_cbor_metadata(&[0x60, 0x01, 0x50, 0x00], &cbor);
    let (exec, stripped) = strip_cbor_metadata(&code);
    assert!(stripped);
    assert_eq!(exec, &[0x60, 0x01, 0x50, 0x00]);
}

#[test]
fn metadata_invalid_cbor_suffix_not_stripped() {
    let mut code = vec![0x60, 0x01, 0x50, 0x00];
    code.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    code.extend_from_slice(&4u16.to_be_bytes());
    let (exec, stripped) = strip_cbor_metadata(&code);
    assert!(!stripped);
    assert_eq!(exec, &code[..]);
}

#[test]
fn wallet_masked_signer_isowner_mapping_clean() {
    let (magic_word, invalid_word) = magic_and_invalid_words();
    let mut a = Asm::new();
    wallet_dispatcher(&mut a, "fn");
    a.jumpdest("fn");
    emit_wallet_ecrecover_checked(&mut a, "fail");
    let mut mask_bytes = [0u8; 32];
    mask_bytes[12..].fill(0xff);
    a.push_u256(U256::from_be_bytes(mask_bytes));
    a.op(0x16); // AND address mask
    emit_mapping_storage_load(&mut a);
    a.op(0x15);
    a.jumpi("fail");
    emit_return_word(&mut a, magic_word);
    a.jumpdest("fail");
    emit_return_word(&mut a, invalid_word);
    let report = analyze_erc1271_bytecode(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
