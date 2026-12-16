//! Standalone, deterministic, offline Stage-3 bytecode security analyzer for
//! regulated RWA / ERC-3643 T-REX compliance tokens, blacklist/freeze tokens
//! and ERC-1404-style transfer restrictions.
//!
//! The analyzer in this test target is intentionally self-contained (zero
//! edits to `src/`):
//! - metadata-tail stripping via `evm_re::metadata` (CBOR / Vyper trailer aware)
//! - linear disassembly and static CFG reachability (dead code is never analyzed)
//! - bounded symbolic stack, memory, storage-mapping and call-return dataflow
//! - reachable-only selector dispatcher discovery
//! - guard polarity, dominance and all-paths-revert checks
//! - four detectors with deterministic, properly escaped JSON reports:
//!   1. `FrozenOrUnverifiedTransferBypass` (Critical)
//!   2. `UnauthenticatedFreezeOrForcedTransferSeizure` (Critical)
//!   3. `FrozenPartialTokensUnderflowOrBypass` (High)
//!   4. `ComplianceModuleCallUncheckedOrMutable` (High)
//! - a small assembler used to synthesize clean controls and adversarial
//!   bytecode fixtures.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 selector helpers
// ---------------------------------------------------------------------------

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn selector4(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

// Canonical selectors. Every constant is asserted against its Keccak-256
// signature in `all_selectors_match_self_contained_keccak256`.
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_SET_ADDRESS_FROZEN: [u8; 4] = [0xc6, 0x9c, 0x09, 0xcf];
const SEL_FREEZE_PARTIAL_TOKENS: [u8; 4] = [0x12, 0x5c, 0x4a, 0x33];
const SEL_UNFREEZE_PARTIAL_TOKENS: [u8; 4] = [0x1f, 0xe5, 0x6f, 0x7d];
const SEL_FORCED_TRANSFER: [u8; 4] = [0x9f, 0xc1, 0xd0, 0xe7];
const SEL_IS_FROZEN: [u8; 4] = [0xe5, 0x83, 0x98, 0x36];
const SEL_GET_FROZEN_TOKENS: [u8; 4] = [0x15, 0x8b, 0x1a, 0x57];
const SEL_IS_VERIFIED: [u8; 4] = [0xb9, 0x20, 0x9e, 0x33];
const SEL_CAN_TRANSFER: [u8; 4] = [0xe4, 0x66, 0x38, 0xe6];
const SEL_SET_COMPLIANCE: [u8; 4] = [0xf8, 0x98, 0x17, 0x89];
const SEL_BLACKLIST: [u8; 4] = [0xf9, 0xf9, 0x2b, 0xe4];
const SEL_DESTROY_BLACK_FUNDS: [u8; 4] = [0xf3, 0xbd, 0xc2, 0x28];
const SEL_SET_IDENTITY_REGISTRY: [u8; 4] = [0xcb, 0xf3, 0xf8, 0x61];

#[derive(Clone, Copy, Debug)]
struct Selectors {
    transfer: [u8; 4],
    transfer_from: [u8; 4],
    balance_of: [u8; 4],
    set_address_frozen: [u8; 4],
    freeze_partial_tokens: [u8; 4],
    unfreeze_partial_tokens: [u8; 4],
    forced_transfer: [u8; 4],
    is_frozen: [u8; 4],
    get_frozen_tokens: [u8; 4],
    is_verified: [u8; 4],
    can_transfer: [u8; 4],
    set_compliance: [u8; 4],
    blacklist: [u8; 4],
    destroy_black_funds: [u8; 4],
    set_identity_registry: [u8; 4],
}

impl Selectors {
    fn new() -> Self {
        Self {
            transfer: SEL_TRANSFER,
            transfer_from: SEL_TRANSFER_FROM,
            balance_of: SEL_BALANCE_OF,
            set_address_frozen: SEL_SET_ADDRESS_FROZEN,
            freeze_partial_tokens: SEL_FREEZE_PARTIAL_TOKENS,
            unfreeze_partial_tokens: SEL_UNFREEZE_PARTIAL_TOKENS,
            forced_transfer: SEL_FORCED_TRANSFER,
            is_frozen: SEL_IS_FROZEN,
            get_frozen_tokens: SEL_GET_FROZEN_TOKENS,
            is_verified: SEL_IS_VERIFIED,
            can_transfer: SEL_CAN_TRANSFER,
            set_compliance: SEL_SET_COMPLIANCE,
            blacklist: SEL_BLACKLIST,
            destroy_black_funds: SEL_DESTROY_BLACK_FUNDS,
            set_identity_registry: SEL_SET_IDENTITY_REGISTRY,
        }
    }

    fn is_compliance_call(self, sel: [u8; 4]) -> bool {
        sel == self.can_transfer || sel == self.is_verified
    }

    fn is_auth_action(self, sel: [u8; 4]) -> bool {
        matches!(
            sel,
            x if x == self.set_address_frozen
                || x == self.freeze_partial_tokens
                || x == self.unfreeze_partial_tokens
                || x == self.forced_transfer
                || x == self.blacklist
                || x == self.destroy_black_funds
        )
    }
}

// ---------------------------------------------------------------------------
// Deterministic JSON report
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: String,
    selector: String,
    entry_pc: usize,
    pc: usize,
    reason: String,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Report {
    schema_version: u32,
    contract_label: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    selectors_analyzed: Vec<String>,
    findings: Vec<Finding>,
}

fn report_to_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("report serialization cannot fail")
}

// ---------------------------------------------------------------------------
// 256-bit word helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Word([u8; 32]);

impl std::fmt::Debug for Word {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl Word {
    fn zero() -> Self {
        Self([0u8; 32])
    }

    fn one() -> Self {
        Self::from_u64(1)
    }

    fn from_u64(v: u64) -> Self {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&v.to_be_bytes());
        Self(out)
    }

    fn all_ones() -> Self {
        Self([0xff; 32])
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        if n > 0 {
            out[32 - n..].copy_from_slice(&bytes[bytes.len() - n..]);
        }
        Self(out)
    }

    fn is_zero(self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.0[24..]);
        Some(u64::from_be_bytes(buf))
    }

    fn wrapping_add(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = self.0[i] as u16 + other.0[i] as u16 + carry;
            out[i] = (sum & 0xff) as u8;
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

    fn bit_and(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (a, b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a & b;
        }
        Self(out)
    }

    fn bit_or(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (a, b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a | b;
        }
        Self(out)
    }

    fn bit_xor(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (a, b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a ^ b;
        }
        Self(out)
    }

    fn bit_not(self) -> Self {
        let mut out = [0u8; 32];
        for (slot, a) in out.iter_mut().zip(self.0.iter()) {
            *slot = !a;
        }
        Self(out)
    }

    fn shl(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::zero();
        }
        let byte_shift = shift / 8;
        let bit_shift = shift % 8;
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + byte_shift;
            let mut v = if src < 32 { self.0[src] } else { 0 };
            v <<= bit_shift as u8;
            if bit_shift > 0 && src + 1 < 32 {
                v |= self.0[src + 1] >> (8 - bit_shift as u8);
            }
            *slot = v;
        }
        Self(out)
    }

    fn shr(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::zero();
        }
        let byte_shift = shift / 8;
        let bit_shift = shift % 8;
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            if i < byte_shift {
                continue;
            }
            let src = i - byte_shift;
            let mut v = self.0[src] >> (bit_shift as u8);
            if bit_shift > 0 && src > 0 {
                v |= self.0[src - 1] << (8 - bit_shift as u8);
            }
            *slot = v;
        }
        Self(out)
    }

    fn wrapping_div(self, other: Self) -> Self {
        self.div_rem(other).0
    }

    fn wrapping_mod(self, other: Self) -> Self {
        self.div_rem(other).1
    }

    fn div_rem(self, other: Self) -> (Self, Self) {
        if other.is_zero() {
            return (Self::zero(), Self::zero());
        }
        let mut quotient = Self::zero();
        let mut remainder = Self::zero();
        for bit in (0..256).rev() {
            remainder = remainder.shl(1);
            let byte_idx = 31 - bit / 8;
            let bit_mask = 1u8 << (bit % 8);
            if self.0[byte_idx] & bit_mask != 0 {
                remainder.0[31] |= 1;
            }
            if remainder >= other {
                remainder = remainder.wrapping_sub(other);
                quotient.0[byte_idx] |= bit_mask;
            }
        }
        (quotient, remainder)
    }

    fn wrapping_mul(self, other: Self) -> Self {
        let mut out = Self::zero();
        for bit in 0..256 {
            let byte_idx = 31 - bit / 8;
            let bit_mask = 1u8 << (bit % 8);
            if other.0[byte_idx] & bit_mask != 0 {
                out = out.wrapping_add(self.shl(bit));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Abstract values, roles and evaluation environments
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Unknown,
    Balance,
    Frozen,
    FrozenTokens,
    Blacklist,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KeyTag {
    Arg(u8),
    Caller,
    Origin,
    Const(Word),
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlotKey {
    Static(Word),
    Mapping { base: u64, key: KeyTag },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Unknown,
    Const(Word),
    AddressConst(Word),
    Arg(u8),
    Caller,
    Origin,
    This,
    MapSlot {
        base: u64,
        key: KeyTag,
    },
    SLoad {
        role: Role,
        slot: SlotKey,
    },
    Op {
        op: u8,
        lhs: Box<Value>,
        rhs: Box<Value>,
    },
    UnOp {
        op: u8,
        arg: Box<Value>,
    },
    CallSuccess(usize),
    CallReturn(usize),
    ReturnDataSize(usize),
}

impl Value {
    fn const_u64(v: u64) -> Self {
        Value::Const(Word::from_u64(v))
    }
}

fn key_tag(value: &Value) -> KeyTag {
    match value {
        Value::Arg(i) => KeyTag::Arg(*i),
        Value::Caller => KeyTag::Caller,
        Value::Origin => KeyTag::Origin,
        Value::Const(w) | Value::AddressConst(w) => KeyTag::Const(*w),
        _ => KeyTag::Other,
    }
}

fn slot_from_key(key: &Value) -> SlotKey {
    match key {
        Value::Const(w) | Value::AddressConst(w) => SlotKey::Static(*w),
        Value::MapSlot { base, key } => SlotKey::Mapping {
            base: *base,
            key: key.clone(),
        },
        Value::SLoad {
            slot: SlotKey::Mapping { base, key },
            ..
        } => SlotKey::Mapping {
            base: *base,
            key: key.clone(),
        },
        Value::SLoad {
            slot: SlotKey::Static(w),
            ..
        } => SlotKey::Static(*w),
        _ => SlotKey::Unknown,
    }
}

fn join_value(a: &Value, b: &Value) -> Value {
    if a == b { a.clone() } else { Value::Unknown }
}

#[derive(Clone, Default)]
struct EvalEnv {
    caller: Option<Word>,
    origin: Option<Word>,
    args: BTreeMap<u8, Word>,
    storage_map: BTreeMap<(Role, KeyTag), Word>,
    storage_role_default: BTreeMap<Role, Word>,
    static_default: Option<Word>,
    mapping_caller_value: Option<Word>,
    call_success: BTreeMap<usize, Word>,
    call_return: BTreeMap<usize, Word>,
    return_size: BTreeMap<usize, Word>,
}

fn eval_value(value: &Value, env: &EvalEnv) -> Option<Word> {
    match value {
        Value::Unknown => None,
        Value::Const(w) | Value::AddressConst(w) => Some(*w),
        Value::Arg(i) => Some(env.args.get(i).copied().unwrap_or_else(Word::zero)),
        Value::Caller => Some(env.caller.unwrap_or_else(Word::zero)),
        Value::Origin => Some(env.origin.unwrap_or_else(Word::zero)),
        Value::This => Some(Word::from_u64(0xcccc)),
        Value::MapSlot { .. } => None,
        Value::SLoad { role, slot } => match slot {
            SlotKey::Mapping { key, .. } => {
                if let Some(v) = env.storage_map.get(&(*role, key.clone())) {
                    Some(*v)
                } else if let Some(v) = env.storage_role_default.get(role) {
                    Some(*v)
                } else if matches!(key, KeyTag::Caller) && env.mapping_caller_value.is_some() {
                    env.mapping_caller_value
                } else {
                    Some(Word::zero())
                }
            }
            SlotKey::Static(w) => {
                if let Some(v) = env.storage_map.get(&(*role, KeyTag::Const(*w))) {
                    Some(*v)
                } else if let Some(v) = env.static_default {
                    Some(v)
                } else if let Some(v) = env.storage_role_default.get(role) {
                    Some(*v)
                } else {
                    Some(Word::zero())
                }
            }
            SlotKey::Unknown => Some(Word::zero()),
        },
        Value::Op { op, lhs, rhs } => {
            let a = eval_value(lhs, env)?;
            let b = eval_value(rhs, env)?;
            let out = match *op {
                0x01 => a.wrapping_add(b),
                0x02 => a.wrapping_mul(b),
                0x03 => a.wrapping_sub(b),
                0x04 => a.wrapping_div(b),
                0x06 => a.wrapping_mod(b),
                0x10 => Word::from_u64(u64::from(a < b)),
                0x11 => Word::from_u64(u64::from(a > b)),
                0x14 => Word::from_u64(u64::from(a == b)),
                0x16 => a.bit_and(b),
                0x17 => a.bit_or(b),
                0x18 => a.bit_xor(b),
                0x1b => a.shl(b.to_u64().unwrap_or(256) as usize),
                0x1c => a.shr(b.to_u64().unwrap_or(256) as usize),
                _ => return None,
            };
            Some(out)
        }
        Value::UnOp { op, arg } => {
            let a = eval_value(arg, env)?;
            match *op {
                0x15 => Some(Word::from_u64(u64::from(a.is_zero()))),
                0x19 => Some(a.bit_not()),
                _ => None,
            }
        }
        Value::CallSuccess(pc) => {
            Some(env.call_success.get(pc).copied().unwrap_or_else(Word::zero))
        }
        Value::CallReturn(pc) => Some(env.call_return.get(pc).copied().unwrap_or_else(Word::zero)),
        Value::ReturnDataSize(pc) => {
            Some(env.return_size.get(pc).copied().unwrap_or_else(Word::zero))
        }
    }
}

// ---------------------------------------------------------------------------
// Value tree inspection helpers
// ---------------------------------------------------------------------------

fn value_contains_origin(v: &Value) -> bool {
    match v {
        Value::Origin => true,
        Value::Op { lhs, rhs, .. } => value_contains_origin(lhs) || value_contains_origin(rhs),
        Value::UnOp { arg, .. } => value_contains_origin(arg),
        _ => false,
    }
}

fn value_contains_caller(v: &Value) -> bool {
    match v {
        Value::Caller => true,
        Value::Op { lhs, rhs, .. } => value_contains_caller(lhs) || value_contains_caller(rhs),
        Value::UnOp { arg, .. } => value_contains_caller(arg),
        Value::SLoad {
            role: Role::Unknown,
            slot:
                SlotKey::Mapping {
                    key: KeyTag::Caller,
                    ..
                },
        } => true,
        _ => false,
    }
}

fn value_contains_arg(v: &Value, index: u8) -> bool {
    match v {
        Value::Arg(i) => *i == index,
        Value::Op { lhs, rhs, .. } => {
            value_contains_arg(lhs, index) || value_contains_arg(rhs, index)
        }
        Value::UnOp { arg, .. } => value_contains_arg(arg, index),
        _ => false,
    }
}

fn value_contains_role(v: &Value, role: Role) -> bool {
    match v {
        Value::SLoad { role: r, .. } => *r == role,
        Value::Op { lhs, rhs, .. } => {
            value_contains_role(lhs, role) || value_contains_role(rhs, role)
        }
        Value::UnOp { arg, .. } => value_contains_role(arg, role),
        _ => false,
    }
}

fn value_contains_role_key(v: &Value, role: Role, key: &KeyTag) -> bool {
    match v {
        Value::SLoad {
            role: r,
            slot: SlotKey::Mapping { key: k, .. },
        } => *r == role && k == key,
        Value::Op { lhs, rhs, .. } => {
            value_contains_role_key(lhs, role, key) || value_contains_role_key(rhs, role, key)
        }
        Value::UnOp { arg, .. } => value_contains_role_key(arg, role, key),
        _ => false,
    }
}

fn collect_role_keys(v: &Value, roles: &[Role], keys: &mut BTreeSet<KeyTag>) {
    match v {
        Value::SLoad {
            role: r,
            slot: SlotKey::Mapping { key, .. },
        } => {
            if roles.contains(r) {
                keys.insert(key.clone());
            }
        }
        Value::Op { lhs, rhs, .. } => {
            collect_role_keys(lhs, roles, keys);
            collect_role_keys(rhs, roles, keys);
        }
        Value::UnOp { arg, .. } => collect_role_keys(arg, roles, keys),
        _ => {}
    }
}

fn collect_const_words(v: &Value, out: &mut Vec<Word>) {
    match v {
        Value::Const(w) | Value::AddressConst(w) => out.push(*w),
        Value::Op { lhs, rhs, .. } => {
            collect_const_words(lhs, out);
            collect_const_words(rhs, out);
        }
        Value::UnOp { arg, .. } => collect_const_words(arg, out),
        _ => {}
    }
}

fn value_contains_static_slot(v: &Value, slot: &Word) -> bool {
    match v {
        Value::SLoad {
            slot: SlotKey::Static(s),
            ..
        } => s == slot,
        Value::Op { lhs, rhs, .. } => {
            value_contains_static_slot(lhs, slot) || value_contains_static_slot(rhs, slot)
        }
        Value::UnOp { arg, .. } => value_contains_static_slot(arg, slot),
        _ => false,
    }
}

fn value_contains_address_const(v: &Value) -> Option<Word> {
    match v {
        Value::AddressConst(w) => Some(*w),
        Value::Op { lhs, rhs, .. } => {
            value_contains_address_const(lhs).or_else(|| value_contains_address_const(rhs))
        }
        Value::UnOp { arg, .. } => value_contains_address_const(arg),
        _ => None,
    }
}

fn is_static_sload(v: &Value) -> bool {
    matches!(
        v,
        Value::SLoad {
            slot: SlotKey::Static(_),
            ..
        }
    )
}

fn has_auth_anchor(v: &Value) -> bool {
    match v {
        Value::SLoad {
            slot:
                SlotKey::Mapping {
                    key: KeyTag::Caller,
                    ..
                },
            ..
        } => true,
        Value::Op { op: 0x14, lhs, rhs } => {
            let caller_const = (value_contains_caller(lhs)
                && (matches!(rhs.as_ref(), Value::AddressConst(_)) || is_static_sload(rhs)))
                || (value_contains_caller(rhs)
                    && (matches!(lhs.as_ref(), Value::AddressConst(_)) || is_static_sload(lhs)));
            caller_const || has_auth_anchor(lhs) || has_auth_anchor(rhs)
        }
        Value::Op { lhs, rhs, .. } => has_auth_anchor(lhs) || has_auth_anchor(rhs),
        Value::UnOp { arg, .. } => has_auth_anchor(arg),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// CFG + symbolic stack/dataflow
// ---------------------------------------------------------------------------

const MAX_STACK: usize = 256;
const MAX_MEM_ENTRIES: usize = 256;
const MAX_STEPS_PER_FUNCTION: usize = 150_000;
const MAX_BLOCK_VISITS: usize = 8192;
const MAX_FUNCTIONS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExecState {
    stack: Vec<Value>,
    mem: BTreeMap<u64, Value>,
    last_call: Option<usize>,
}

impl ExecState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            last_call: None,
        }
    }

    fn push(&mut self, v: Value) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(v);
        }
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or(Value::Unknown)
    }

    fn peek(&self, depth: usize) -> Value {
        let len = self.stack.len();
        if depth < len {
            self.stack[len - 1 - depth].clone()
        } else {
            Value::Unknown
        }
    }

    fn set_mem(&mut self, offset: Option<u64>, value: Value) {
        let Some(off) = offset else {
            return;
        };
        if self.mem.len() >= MAX_MEM_ENTRIES && !self.mem.contains_key(&off) {
            return;
        }
        self.mem.insert(off, value);
    }
}

fn join_state(a: &ExecState, b: &ExecState) -> ExecState {
    let stack_len = a.stack.len().max(b.stack.len());
    let mut stack = Vec::with_capacity(stack_len.min(MAX_STACK));
    for i in 0..stack_len.min(MAX_STACK) {
        let va = a.stack.get(i).cloned().unwrap_or(Value::Unknown);
        let vb = b.stack.get(i).cloned().unwrap_or(Value::Unknown);
        stack.push(join_value(&va, &vb));
    }
    let mut mem = BTreeMap::new();
    for (k, va) in &a.mem {
        if let Some(vb) = b.mem.get(k) {
            mem.insert(*k, join_value(va, vb));
        }
    }
    let last_call = if a.last_call == b.last_call {
        a.last_call
    } else {
        None
    };
    ExecState {
        stack,
        mem,
        last_call,
    }
}

#[derive(Clone, Debug)]
struct CallOp {
    pc: usize,
    selector: [u8; 4],
    is_static: bool,
}

#[derive(Clone, Debug)]
struct StoreOp {
    pc: usize,
    block_pc: usize,
    slot: SlotKey,
}

#[derive(Clone, Debug)]
struct BranchOp {
    pc: usize,
    block_pc: usize,
    cond: Value,
    true_pc: Option<usize>,
    false_pc: Option<usize>,
}

#[derive(Clone, Debug)]
struct FunctionAnalysis {
    selector: [u8; 4],
    entry_pc: usize,
    reachable_blocks: BTreeSet<usize>,
    calls: Vec<CallOp>,
    stores: Vec<StoreOp>,
    branches: Vec<BranchOp>,
    reads: Vec<SlotKey>,
    writes: Vec<SlotKey>,
}

fn edge_target(block: &BasicBlock, kind: EdgeKind) -> Option<usize> {
    block
        .edges
        .iter()
        .find(|e| e.kind == kind)
        .map(|e| e.target_pc)
}

fn parse_selector_branch(
    block_insns: &[Instruction],
    block: &BasicBlock,
) -> Option<([u8; 4], usize, bool)> {
    let n = block_insns.len();
    if n < 5 || block_insns[n - 1].opcode.byte != 0x57 {
        return None;
    }
    if !block_insns[n - 2].opcode.is_push() {
        return None;
    }
    let mut cmp_idx = n - 3;
    let mut saw_iszero = false;
    if block_insns[cmp_idx].opcode.byte == 0x15 {
        saw_iszero = true;
        if cmp_idx == 0 {
            return None;
        }
        cmp_idx -= 1;
    }
    if block_insns[cmp_idx].opcode.byte != 0x14 {
        return None;
    }
    let mut selector = None;
    let start = cmp_idx.saturating_sub(8);
    for insn in block_insns[start..cmp_idx].iter().rev() {
        if insn.opcode.byte == 0x63 && insn.immediate.len() == 4 {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&insn.immediate);
            selector = Some(bytes);
            break;
        }
        if matches!(insn.opcode.byte, 0x14 | 0x18 | 0x03 | 0x57) {
            break;
        }
    }
    let selector = selector?;
    let true_pc = edge_target(block, EdgeKind::ConditionalJumpTrue)?;
    let false_pc = edge_target(block, EdgeKind::ConditionalJumpFalse)?;
    let equal_polarity = !saw_iszero;
    let body_pc = if equal_polarity { true_pc } else { false_pc };
    Some((selector, body_pc, equal_polarity))
}

fn discover_functions(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeMap<[u8; 4], usize> {
    let mut functions = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    if cfg.blocks.contains_key(&0) {
        queue.push_back(0usize);
    }
    while let Some(bpc) = queue.pop_front() {
        if visited.len() >= MAX_FUNCTIONS * 8 || !visited.insert(bpc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let block_insns = &insns[block.insn_start..block.insn_end];
        if let Some((sel, body_pc, equal_polarity)) = parse_selector_branch(block_insns, block) {
            if cfg.blocks.contains_key(&body_pc) {
                functions.entry(sel).or_insert(body_pc);
            }
            let continuation = if equal_polarity {
                edge_target(block, EdgeKind::ConditionalJumpFalse)
            } else {
                edge_target(block, EdgeKind::ConditionalJumpTrue)
            };
            if let Some(pc) = continuation {
                queue.push_back(pc);
            }
        } else {
            for edge in &block.edges {
                queue.push_back(edge.target_pc);
            }
        }
    }
    functions
}

fn map_slot_from_memory(w0: &Value, w1: &Value) -> Value {
    let as_base = |v: &Value| -> Option<u64> {
        match v {
            Value::Const(w) => w.to_u64(),
            _ => None,
        }
    };
    if let Some(base) = as_base(w0) {
        Value::MapSlot {
            base,
            key: key_tag(w1),
        }
    } else if let Some(base) = as_base(w1) {
        Value::MapSlot {
            base,
            key: key_tag(w0),
        }
    } else {
        Value::Unknown
    }
}

fn selector_from_memory_word(v: &Value) -> Option<[u8; 4]> {
    match v {
        Value::Const(w) => Some([w.0[0], w.0[1], w.0[2], w.0[3]]),
        _ => None,
    }
}

fn is_concrete_value(v: &Value) -> bool {
    match v {
        Value::Const(_) | Value::AddressConst(_) => true,
        Value::Op { lhs, rhs, .. } => is_concrete_value(lhs) && is_concrete_value(rhs),
        Value::UnOp { arg, .. } => is_concrete_value(arg),
        _ => false,
    }
}

fn fold_value(v: Value) -> Value {
    if is_concrete_value(&v)
        && let Some(w) = eval_value(&v, &EvalEnv::default())
    {
        return Value::Const(w);
    }
    v
}

fn bin_value(op: u8, top: Value, second: Value) -> Value {
    match op {
        // Arithmetic/comparison ops compute top op second.
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 => {
            fold_value(Value::Op {
                op,
                lhs: Box::new(top),
                rhs: Box::new(second),
            })
        }
        // SHL/SHR pop shift (top) and value (second).
        0x1b | 0x1c => fold_value(Value::Op {
            op,
            lhs: Box::new(second),
            rhs: Box::new(top),
        }),
        _ => Value::Unknown,
    }
}

fn call_args_selector(mem: &BTreeMap<u64, Value>, offset: Option<u64>) -> [u8; 4] {
    offset
        .and_then(|off| mem.get(&off))
        .and_then(selector_from_memory_word)
        .unwrap_or([0, 0, 0, 0])
}

#[allow(clippy::too_many_arguments)]
fn exec_block(
    block: &BasicBlock,
    entry_state: &ExecState,
    insns: &[Instruction],
    roles: &BTreeMap<u64, Role>,
    calls: &mut BTreeMap<usize, CallOp>,
    stores: &mut BTreeMap<usize, StoreOp>,
    branches: &mut BTreeMap<usize, BranchOp>,
    reads: &mut BTreeSet<SlotKey>,
    writes: &mut BTreeSet<SlotKey>,
    steps: &mut usize,
) -> ExecState {
    let mut st = entry_state.clone();
    for insn in &insns[block.insn_start..block.insn_end] {
        if *steps >= MAX_STEPS_PER_FUNCTION {
            break;
        }
        *steps += 1;
        let op = insn.opcode.byte;
        match op {
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff | 0x5b => {}
            0x5f => st.push(Value::const_u64(0)),
            0x60..=0x7f => {
                let imm_len = insn.immediate.len();
                let word = Word::from_be_bytes(&insn.immediate);
                let val = if (15..=20).contains(&imm_len) {
                    Value::AddressConst(word)
                } else {
                    Value::Const(word)
                };
                st.push(val);
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let v = st.peek(depth);
                st.push(v);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                let len = st.stack.len();
                if depth < len {
                    st.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x15 | 0x19 => {
                let a = st.pop();
                st.push(fold_value(Value::UnOp {
                    op,
                    arg: Box::new(a),
                }));
            }
            0x01..=0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a | 0x1b | 0x1c | 0x1d | 0x1e => {
                let top = st.pop();
                let second = st.pop();
                st.push(bin_value(op, top, second));
            }
            0x20 => {
                let offset = st.pop();
                let size = st.pop();
                let slot_value = match (offset.as_const_u64(), size.as_const_u64()) {
                    (Some(off), Some(0x40)) => {
                        let w0 = st.mem.get(&off).cloned().unwrap_or(Value::Unknown);
                        let w1 = st
                            .mem
                            .get(&off.saturating_add(0x20))
                            .cloned()
                            .unwrap_or(Value::Unknown);
                        if matches!(w0, Value::Const(_)) || matches!(w1, Value::Const(_)) {
                            map_slot_from_memory(&w0, &w1)
                        } else {
                            Value::Unknown
                        }
                    }
                    _ => Value::Unknown,
                };
                st.push(slot_value);
            }
            0x30 => st.push(Value::This),
            0x31 => {
                st.pop();
                st.push(Value::Unknown);
            }
            0x32 => st.push(Value::Origin),
            0x33 => st.push(Value::Caller),
            0x34 => st.push(Value::const_u64(0)),
            0x35 => {
                let off = st.pop();
                let val = match off.as_const_u64() {
                    Some(0) => Value::Unknown,
                    Some(n) if n >= 4 && (n - 4) % 32 == 0 => Value::Arg(((n - 4) / 32) as u8),
                    _ => Value::Unknown,
                };
                st.push(val);
            }
            0x36 => st.push(Value::const_u64(0x100)),
            0x37 => {
                let _ = (st.pop(), st.pop(), st.pop());
            }
            0x38 => st.push(Value::const_u64(0)),
            0x39 => {
                let _ = (st.pop(), st.pop(), st.pop());
            }
            0x3a => st.push(Value::Unknown),
            0x3b => {
                st.pop();
                st.push(Value::Unknown);
            }
            0x3c => {
                let _ = (st.pop(), st.pop(), st.pop(), st.pop());
            }
            0x3d => {
                let site = st.last_call.unwrap_or(0);
                st.push(Value::ReturnDataSize(site));
            }
            0x3e => {
                // RETURNDATACOPY: top destOffset, second dataOffset, third size.
                let dest = st.pop();
                let _source = st.pop();
                let size = st.pop();
                if let Some(site) = st.last_call
                    && size.as_const_u64().unwrap_or(0) > 0
                {
                    st.set_mem(dest.as_const_u64(), Value::CallReturn(site));
                }
            }
            0x3f => {
                st.pop();
                st.push(Value::Unknown);
            }
            0x40..=0x4a => st.push(Value::Unknown),
            0x50 => {
                st.pop();
            }
            0x51 => {
                let off = st.pop();
                let val = off
                    .as_const_u64()
                    .and_then(|o| st.mem.get(&o).cloned())
                    .unwrap_or(Value::Unknown);
                st.push(val);
            }
            0x52 | 0x53 => {
                let off = st.pop();
                let value = st.pop();
                st.set_mem(off.as_const_u64(), value);
            }
            0x54 => {
                let key = st.pop();
                let slot = slot_from_key(&key);
                let role = match &slot {
                    SlotKey::Mapping { base, .. } => {
                        roles.get(base).copied().unwrap_or(Role::Unknown)
                    }
                    _ => Role::Unknown,
                };
                reads.insert(slot.clone());
                st.push(Value::SLoad { role, slot });
            }
            0x55 => {
                let key = st.pop();
                let _value = st.pop();
                let slot = slot_from_key(&key);
                writes.insert(slot.clone());
                stores.insert(
                    insn.pc,
                    StoreOp {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                    },
                );
            }
            0x56 => {
                st.pop();
            }
            0x57 => {
                let _dest = st.pop();
                let cond = st.pop();
                branches.insert(
                    insn.pc,
                    BranchOp {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        cond,
                        true_pc: edge_target(block, EdgeKind::ConditionalJumpTrue),
                        false_pc: edge_target(block, EdgeKind::ConditionalJumpFalse),
                    },
                );
            }
            0x58 => st.push(Value::const_u64(insn.pc as u64)),
            0x59 | 0x5a => st.push(Value::Unknown),
            0x5c => {
                st.pop();
                st.push(Value::Unknown);
            }
            0x5d => {
                let _ = (st.pop(), st.pop());
            }
            0x5e => {
                let _ = (st.pop(), st.pop(), st.pop());
            }
            0xa0..=0xa4 => {
                for _ in 0..(op - 0xa0 + 2) {
                    st.pop();
                }
            }
            0xf0 => {
                let _ = (st.pop(), st.pop(), st.pop());
                st.push(Value::Unknown);
            }
            0xf5 => {
                let _ = (st.pop(), st.pop(), st.pop(), st.pop());
                st.push(Value::Unknown);
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let gas = st.pop();
                let addr = st.pop();
                let _ = (gas, addr);
                let (value, in_off, _in_size, out_off, out_size) = if op == 0xf1 || op == 0xf2 {
                    let value = st.pop();
                    let in_off = st.pop();
                    let in_size = st.pop();
                    let out_off = st.pop();
                    let out_size = st.pop();
                    (Some(value), in_off, in_size, out_off, out_size)
                } else {
                    let in_off = st.pop();
                    let in_size = st.pop();
                    let out_off = st.pop();
                    let out_size = st.pop();
                    (None, in_off, in_size, out_off, out_size)
                };
                let _ = value;
                let selector = call_args_selector(&st.mem, in_off.as_const_u64());
                let site = insn.pc;
                st.last_call = Some(site);
                if out_size.as_const_u64().unwrap_or(0) > 0 {
                    st.set_mem(out_off.as_const_u64(), Value::CallReturn(site));
                }
                calls.insert(
                    site,
                    CallOp {
                        pc: site,
                        selector,
                        is_static: op == 0xfa,
                    },
                );
                st.push(Value::CallSuccess(site));
            }
            _ => {}
        }
    }
    st
}

impl Value {
    fn as_const_u64(&self) -> Option<u64> {
        match self {
            Value::Const(w) | Value::AddressConst(w) => w.to_u64(),
            Value::Arg(_) | Value::Caller | Value::Origin | Value::This => None,
            _ => None,
        }
    }
}

fn analyze_function(
    selector: [u8; 4],
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    roles: &BTreeMap<u64, Role>,
) -> FunctionAnalysis {
    let reachable_blocks = cfg.reachable_from(entry_pc, MAX_BLOCK_VISITS);
    let mut calls = BTreeMap::new();
    let mut stores = BTreeMap::new();
    let mut branches = BTreeMap::new();
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut steps = 0usize;

    let mut block_entries: BTreeMap<usize, ExecState> = BTreeMap::new();
    let mut queue: VecDeque<(usize, ExecState)> = VecDeque::new();
    queue.push_back((entry_pc, ExecState::new()));

    while let Some((bpc, incoming)) = queue.pop_front() {
        if steps >= MAX_STEPS_PER_FUNCTION || queue.len() > 4096 {
            break;
        }
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let state = if let Some(prev) = block_entries.get(&bpc) {
            let merged = join_state(prev, &incoming);
            if merged == *prev {
                continue;
            }
            block_entries.insert(bpc, merged.clone());
            merged
        } else {
            block_entries.insert(bpc, incoming);
            block_entries
                .get(&bpc)
                .cloned()
                .unwrap_or_else(ExecState::new)
        };
        let out_state = exec_block(
            block,
            &state,
            insns,
            roles,
            &mut calls,
            &mut stores,
            &mut branches,
            &mut reads,
            &mut writes,
            &mut steps,
        );
        for edge in &block.edges {
            if reachable_blocks.contains(&edge.target_pc) {
                queue.push_back((edge.target_pc, out_state.clone()));
            }
        }
    }

    FunctionAnalysis {
        selector,
        entry_pc,
        reachable_blocks,
        calls: calls.into_values().collect(),
        stores: stores.into_values().collect(),
        branches: branches.into_values().collect(),
        reads: reads.into_iter().collect(),
        writes: writes.into_iter().collect(),
    }
}

fn compute_dominators(
    cfg: &ControlFlowGraph,
    entry: usize,
    reachable: &BTreeSet<usize>,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        preds.entry(b).or_default();
    }
    for &b in reachable {
        if let Some(block) = cfg.blocks.get(&b) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().insert(b);
                }
            }
        }
    }
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        if b == entry {
            let mut set = BTreeSet::new();
            set.insert(b);
            dom.insert(b, set);
        } else {
            dom.insert(b, reachable.clone());
        }
    }
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds < reachable.len().min(128) + 1 {
        rounds += 1;
        changed = false;
        for &b in reachable {
            if b == entry {
                continue;
            }
            let pred_list = preds.get(&b).cloned().unwrap_or_default();
            if pred_list.is_empty() {
                continue;
            }
            let mut intersect: Option<BTreeSet<usize>> = None;
            for p in pred_list {
                if let Some(pd) = dom.get(&p) {
                    intersect = Some(match intersect {
                        None => pd.clone(),
                        Some(cur) => cur.intersection(pd).copied().collect(),
                    });
                }
            }
            let mut new_set = intersect.unwrap_or_default();
            new_set.insert(b);
            if dom.get(&b) != Some(&new_set) {
                dom.insert(b, new_set);
                changed = true;
            }
        }
    }
    dom
}

// ---------------------------------------------------------------------------
// Role inference from compliance getters and mutators
// ---------------------------------------------------------------------------

fn infer_roles(analyses: &[FunctionAnalysis], sels: &Selectors) -> BTreeMap<u64, Role> {
    let mut votes: BTreeMap<u64, BTreeMap<Role, u32>> = BTreeMap::new();
    let add_vote = |votes: &mut BTreeMap<u64, BTreeMap<Role, u32>>,
                    slot: &SlotKey,
                    role: Role,
                    weight: u32| {
        if let SlotKey::Mapping { base, .. } = slot {
            *votes.entry(*base).or_default().entry(role).or_insert(0) += weight;
        }
    };
    for fa in analyses {
        let sel = fa.selector;
        let getter_role = if sel == sels.is_frozen {
            Some(Role::Frozen)
        } else if sel == sels.get_frozen_tokens {
            Some(Role::FrozenTokens)
        } else if sel == sels.balance_of {
            Some(Role::Balance)
        } else if sel == sels.is_verified {
            Some(Role::Verified)
        } else {
            None
        };
        if let Some(role) = getter_role {
            for slot in &fa.reads {
                add_vote(&mut votes, slot, role, 3);
            }
        }
        let writer_role = if sel == sels.set_address_frozen {
            Some(Role::Frozen)
        } else if sel == sels.freeze_partial_tokens || sel == sels.unfreeze_partial_tokens {
            Some(Role::FrozenTokens)
        } else if sel == sels.blacklist {
            Some(Role::Blacklist)
        } else {
            None
        };
        if let Some(role) = writer_role {
            for slot in &fa.writes {
                add_vote(&mut votes, slot, role, 2);
            }
        }
    }
    let mut roles = BTreeMap::new();
    for (base, counts) in votes {
        if let Some((role, _)) = counts.iter().max_by_key(|(role, count)| (**count, **role)) {
            roles.insert(base, *role);
        }
    }
    roles
}

// ---------------------------------------------------------------------------
// Guard classification, polarity and dominance
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GuardCategory {
    FreezeStorage,
    KycStorage,
    Auth,
    PartialTokens,
    CallSuccess(usize),
    CallReturn(usize),
    ReturnDataSize(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Polarity {
    Normal,
    Inverted,
    Broken,
}

#[derive(Clone, Debug)]
struct GuardRecord {
    category: GuardCategory,
    block_pc: usize,
    pc: usize,
    polarity: Polarity,
    keys: BTreeSet<KeyTag>,
}

const AUTH_ADDR: Word = Word([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
]);
const ATTACKER_ADDR: Word = Word([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
]);

fn contains_origin_value(v: &Value) -> bool {
    value_contains_origin(v)
}

fn classify_auth_guard(branch: &BranchOp) -> Option<(Option<usize>, Option<usize>)> {
    let cond = &branch.cond;
    if contains_origin_value(cond) {
        return None;
    }
    if !has_auth_anchor(cond) {
        return None;
    }
    let authority = value_contains_address_const(cond).unwrap_or(AUTH_ADDR);
    let attacker = if authority == ATTACKER_ADDR {
        AUTH_ADDR
    } else {
        ATTACKER_ADDR
    };
    let env_unsafe = EvalEnv {
        caller: Some(attacker),
        origin: Some(attacker),
        static_default: Some(authority),
        mapping_caller_value: Some(Word::zero()),
        ..EvalEnv::default()
    };
    let unsafe_val = eval_value(cond, &env_unsafe)?;
    // Role mappings are not always booleans: `onlyAgent` can compare
    // `roles[msg.sender]` against a role hash, a bit mask or an enum. Probe
    // every constant in the condition (plus common truthy values) as the
    // authorised caller's mapping value instead of assuming `1`.
    let mut candidates = vec![Word::one(), Word::all_ones()];
    collect_const_words(cond, &mut candidates);
    candidates.sort();
    candidates.dedup();
    for candidate in candidates {
        let env_safe = EvalEnv {
            caller: Some(authority),
            origin: Some(attacker),
            static_default: Some(authority),
            mapping_caller_value: Some(candidate),
            ..EvalEnv::default()
        };
        let Some(safe_val) = eval_value(cond, &env_safe) else {
            continue;
        };
        if safe_val == unsafe_val {
            continue;
        }
        let (safe, bad) = branch_split(branch, &safe_val);
        return Some((safe, bad));
    }
    None
}

fn compliance_base_env(call_sites: &[usize]) -> EvalEnv {
    let mut env = EvalEnv {
        origin: Some(ATTACKER_ADDR),
        ..EvalEnv::default()
    };
    env.storage_role_default.insert(Role::Frozen, Word::zero());
    env.storage_role_default
        .insert(Role::Blacklist, Word::zero());
    env.storage_role_default.insert(Role::Verified, Word::one());
    env.storage_role_default
        .insert(Role::Balance, Word::from_u64(100));
    env.storage_role_default
        .insert(Role::FrozenTokens, Word::from_u64(40));
    for &pc in call_sites {
        env.call_success.insert(pc, Word::one());
        env.call_return.insert(pc, Word::one());
        env.return_size.insert(pc, Word::from_u64(32));
    }
    env
}

fn branch_split(branch: &BranchOp, eval: &Word) -> (Option<usize>, Option<usize>) {
    if !eval.is_zero() {
        (branch.true_pc, branch.false_pc)
    } else {
        (branch.false_pc, branch.true_pc)
    }
}

struct RawGuard {
    category: GuardCategory,
    safe: Option<usize>,
    bad: Option<usize>,
    keys: BTreeSet<KeyTag>,
}

fn eval_freeze_unsafe_probe(cond: &Value, base: &EvalEnv, base_val: &Word) -> bool {
    for probe in [Word::one(), Word::all_ones()] {
        let mut env = base.clone();
        env.storage_role_default.insert(Role::Frozen, probe);
        env.storage_role_default.insert(Role::Blacklist, probe);
        if let Some(v) = eval_value(cond, &env)
            && v != *base_val
        {
            return true;
        }
    }
    false
}

fn classify_branch(
    branch: &BranchOp,
    call_sites: &[usize],
    sels: &Selectors,
    fa: &FunctionAnalysis,
    has_partial_surface: bool,
) -> Vec<RawGuard> {
    let mut out = Vec::new();
    let cond = &branch.cond;

    // ---- freeze / blacklist / local verified storage guards ----
    let base = compliance_base_env(call_sites);
    if let Some(base_val) = eval_value(cond, &base) {
        let (safe, bad) = branch_split(branch, &base_val);
        let has_freeze_role =
            value_contains_role(cond, Role::Frozen) || value_contains_role(cond, Role::Blacklist);
        if has_freeze_role && eval_freeze_unsafe_probe(cond, &base, &base_val) {
            let mut keys = BTreeSet::new();
            collect_role_keys(cond, &[Role::Frozen, Role::Blacklist], &mut keys);
            out.push(RawGuard {
                category: GuardCategory::FreezeStorage,
                safe,
                bad,
                keys,
            });
        }
        let mut kyc_unsafe = base.clone();
        kyc_unsafe
            .storage_role_default
            .insert(Role::Verified, Word::zero());
        if let Some(v) = eval_value(cond, &kyc_unsafe)
            && v != base_val
            && value_contains_role(cond, Role::Verified)
        {
            out.push(RawGuard {
                category: GuardCategory::KycStorage,
                safe,
                bad,
                keys: BTreeSet::new(),
            });
        }
    }

    // ---- partial frozen-token arithmetic guard ----
    if has_partial_surface && (fa.selector == sels.transfer || fa.selector == sels.transfer_from) {
        let amount_idx = if fa.selector == sels.transfer_from {
            2
        } else {
            1
        };
        let from_key = if fa.selector == sels.transfer_from {
            KeyTag::Arg(0)
        } else {
            KeyTag::Caller
        };
        if value_contains_role_key(cond, Role::Balance, &from_key)
            && value_contains_role_key(cond, Role::FrozenTokens, &from_key)
            && value_contains_arg(cond, amount_idx)
        {
            let mut env_safe = compliance_base_env(call_sites);
            env_safe
                .storage_role_default
                .insert(Role::Balance, Word::from_u64(100));
            env_safe
                .storage_role_default
                .insert(Role::FrozenTokens, Word::from_u64(40));
            env_safe.args.insert(0, Word::from_u64(0x1111));
            env_safe.args.insert(1, Word::from_u64(0x2222));
            env_safe.args.insert(2, Word::from_u64(0x3333));
            env_safe.args.insert(amount_idx, Word::from_u64(50));
            let mut env_unsafe = env_safe.clone();
            env_unsafe
                .storage_role_default
                .insert(Role::FrozenTokens, Word::from_u64(60));
            if let (Some(safe_val), Some(unsafe_val)) =
                (eval_value(cond, &env_safe), eval_value(cond, &env_unsafe))
                && safe_val != unsafe_val
            {
                let (safe, bad) = branch_split(branch, &safe_val);
                out.push(RawGuard {
                    category: GuardCategory::PartialTokens,
                    safe,
                    bad,
                    keys: BTreeSet::new(),
                });
            }
        }
    }

    // ---- owner / role-mapping authentication guard ----
    if let Some((safe, bad)) = classify_auth_guard(branch) {
        out.push(RawGuard {
            category: GuardCategory::Auth,
            safe,
            bad,
            keys: BTreeSet::new(),
        });
    }

    // ---- external compliance call result guards ----
    for &site in call_sites {
        let base_env = compliance_base_env(call_sites);
        let Some(base_val) = eval_value(cond, &base_env) else {
            continue;
        };
        let mut categories = Vec::new();

        let mut success_env = base_env.clone();
        success_env.call_success.insert(site, Word::zero());
        if let Some(v) = eval_value(cond, &success_env)
            && v != base_val
        {
            categories.push(GuardCategory::CallSuccess(site));
        }

        let mut ret_env = base_env.clone();
        ret_env.call_return.insert(site, Word::zero());
        if let Some(v) = eval_value(cond, &ret_env)
            && v != base_val
        {
            categories.push(GuardCategory::CallReturn(site));
        }

        let mut size0_env = base_env.clone();
        size0_env.return_size.insert(site, Word::zero());
        let mut size31_env = base_env.clone();
        size31_env.return_size.insert(site, Word::from_u64(31));
        if let (Some(v0), Some(v31)) = (eval_value(cond, &size0_env), eval_value(cond, &size31_env))
        {
            // A real `returndatasize() >= 32` guard rejects both 0 and 31 while
            // accepting 32; an `ISZERO(returndatasize())` check only rejects 0.
            if v0 != base_val && v31 != base_val {
                categories.push(GuardCategory::ReturnDataSize(site));
            }
        }

        if !categories.is_empty() {
            let (safe, bad) = branch_split(branch, &base_val);
            for category in categories {
                out.push(RawGuard {
                    category,
                    safe,
                    bad,
                    keys: BTreeSet::new(),
                });
            }
        }
    }

    out
}

fn any_path_reaches_blocks(
    cfg: &ControlFlowGraph,
    start: usize,
    targets: &BTreeSet<usize>,
    max_blocks: usize,
) -> bool {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if targets.contains(&pc) {
            return true;
        }
        if !seen.insert(pc) || seen.len() > max_blocks {
            continue;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            queue.push_back(edge.target_pc);
        }
    }
    false
}

fn all_paths_revert_without_store(
    cfg: &ControlFlowGraph,
    start: usize,
    store_blocks: &BTreeSet<usize>,
    max_blocks: usize,
) -> bool {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut saw_revert = false;
    queue.push_back(start);
    while let Some(pc) = queue.pop_front() {
        if store_blocks.contains(&pc) {
            return false;
        }
        if !seen.insert(pc) {
            continue;
        }
        if seen.len() > max_blocks {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            return false;
        };
        if block.ends_with_revert {
            saw_revert = true;
            continue;
        }
        if block.ends_with_stop || block.ends_with_return || block.edges.is_empty() {
            return false;
        }
        for edge in &block.edges {
            queue.push_back(edge.target_pc);
        }
    }
    saw_revert
}

fn classify_polarity(
    cfg: &ControlFlowGraph,
    safe: Option<usize>,
    bad: Option<usize>,
    store_blocks: &BTreeSet<usize>,
) -> Polarity {
    let (Some(safe_pc), Some(bad_pc)) = (safe, bad) else {
        return Polarity::Broken;
    };
    let bad_hits_store = any_path_reaches_blocks(cfg, bad_pc, store_blocks, 512);
    let safe_hits_store = any_path_reaches_blocks(cfg, safe_pc, store_blocks, 512);
    let bad_all_revert = all_paths_revert_without_store(cfg, bad_pc, store_blocks, 512);
    let safe_all_revert = all_paths_revert_without_store(cfg, safe_pc, store_blocks, 512);
    if bad_all_revert && !bad_hits_store {
        Polarity::Normal
    } else if safe_all_revert && !safe_hits_store && bad_hits_store {
        Polarity::Inverted
    } else {
        Polarity::Broken
    }
}

fn prepare_guards(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    sels: &Selectors,
    has_partial_surface: bool,
) -> Vec<GuardRecord> {
    let call_sites: Vec<usize> = fa.calls.iter().map(|c| c.pc).collect();
    let store_blocks: BTreeSet<usize> = fa.stores.iter().map(|s| s.block_pc).collect();
    let mut out = Vec::new();
    for branch in &fa.branches {
        for raw in classify_branch(branch, &call_sites, sels, fa, has_partial_surface) {
            let polarity = classify_polarity(cfg, raw.safe, raw.bad, &store_blocks);
            out.push(GuardRecord {
                category: raw.category,
                block_pc: branch.block_pc,
                pc: branch.pc,
                polarity,
                keys: raw.keys,
            });
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardStatus {
    Valid,
    Missing,
    Inverted,
    NonDominating,
    Broken,
}

fn guard_dominates_store(
    guard: &GuardRecord,
    store: &StoreOp,
    dom: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    if guard.block_pc == store.block_pc {
        return guard.pc < store.pc;
    }
    dom.get(&store.block_pc)
        .is_some_and(|set| set.contains(&guard.block_pc))
}

fn category_status(
    guards: &[GuardRecord],
    category: GuardCategory,
    stores: &[StoreOp],
    dom: &BTreeMap<usize, BTreeSet<usize>>,
) -> GuardStatus {
    category_status_keys(guards, category, stores, dom, &[])
}

fn category_status_keys(
    guards: &[GuardRecord],
    category: GuardCategory,
    stores: &[StoreOp],
    dom: &BTreeMap<usize, BTreeSet<usize>>,
    required_keys: &[KeyTag],
) -> GuardStatus {
    let matching: Vec<&GuardRecord> = guards.iter().filter(|g| g.category == category).collect();
    if matching.is_empty() {
        return GuardStatus::Missing;
    }
    let any_inverted = matching.iter().any(|g| g.polarity == Polarity::Inverted);
    let any_normal = matching.iter().any(|g| g.polarity == Polarity::Normal);
    let every_key_guarded = required_keys.iter().all(|key| {
        matching
            .iter()
            .any(|g| g.polarity == Polarity::Normal && g.keys.contains(key))
    });
    if stores.is_empty() {
        return if any_normal && every_key_guarded {
            GuardStatus::Valid
        } else if any_inverted {
            GuardStatus::Inverted
        } else if any_normal {
            GuardStatus::Missing
        } else {
            GuardStatus::Broken
        };
    }
    let store_covered = |store: &StoreOp| {
        if required_keys.is_empty() {
            matching
                .iter()
                .any(|g| g.polarity == Polarity::Normal && guard_dominates_store(g, store, dom))
        } else {
            required_keys.iter().all(|key| {
                matching.iter().any(|g| {
                    g.polarity == Polarity::Normal
                        && g.keys.contains(key)
                        && guard_dominates_store(g, store, dom)
                })
            })
        }
    };
    let all_covered = stores.iter().all(store_covered);
    if all_covered {
        GuardStatus::Valid
    } else if any_inverted {
        GuardStatus::Inverted
    } else if any_normal {
        if every_key_guarded {
            GuardStatus::NonDominating
        } else {
            GuardStatus::Missing
        }
    } else {
        GuardStatus::Broken
    }
}

fn status_suffix(status: GuardStatus) -> &'static str {
    match status {
        GuardStatus::Valid => "valid",
        GuardStatus::Missing => "missing",
        GuardStatus::Inverted => "inverted_polarity",
        GuardStatus::NonDominating => "post_sstore_or_non_dominating",
        GuardStatus::Broken => "broken_guard",
    }
}

struct PreparedFunction<'a> {
    fa: &'a FunctionAnalysis,
    dom: BTreeMap<usize, BTreeSet<usize>>,
    guards: Vec<GuardRecord>,
}

// ---------------------------------------------------------------------------
// Detectors and report generation
// ---------------------------------------------------------------------------

fn transfer_relevant_stores(fa: &FunctionAnalysis) -> Vec<StoreOp> {
    let mapping: Vec<StoreOp> = fa
        .stores
        .iter()
        .filter(|s| matches!(s.slot, SlotKey::Mapping { .. }))
        .cloned()
        .collect();
    if mapping.is_empty() {
        fa.stores.clone()
    } else {
        mapping
    }
}

fn lock_acquire_store(fa: &FunctionAnalysis, call: &CallOp, store: &StoreOp) -> bool {
    let SlotKey::Static(slot) = &store.slot else {
        return false;
    };
    if store.pc >= call.pc {
        return false;
    }
    let guarded = fa
        .branches
        .iter()
        .any(|b| b.pc < call.pc && value_contains_static_slot(&b.cond, slot));
    let released = fa
        .stores
        .iter()
        .any(|o| o.pc > call.pc && o.slot == store.slot);
    guarded && released
}

fn has_reentrancy_lock(fa: &FunctionAnalysis, call: &CallOp) -> bool {
    fa.stores
        .iter()
        .any(|store| lock_acquire_store(fa, call, store))
}

fn relevant_call_stores(fa: &FunctionAnalysis, call: &CallOp) -> Vec<StoreOp> {
    fa.stores
        .iter()
        .filter(|store| !lock_acquire_store(fa, call, store))
        .cloned()
        .collect()
}

fn make_finding(
    detector: &str,
    severity: &str,
    fa: &FunctionAnalysis,
    pc: usize,
    reason: String,
    detail: String,
) -> Finding {
    Finding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        selector: selector_hex(fa.selector),
        entry_pc: fa.entry_pc,
        pc,
        reason,
        detail,
    }
}

fn analyze_labeled(bytecode: &[u8], label: &str) -> Report {
    let sels = Selectors::new();
    let (exec, metadata) = strip_metadata(bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let codehash = keccak256_hex(bytecode);
    let functions = discover_functions(&insns, &cfg);

    // Pass 1: collect storage access patterns with an empty role map.
    let empty_roles = BTreeMap::new();
    let mut pass1 = Vec::new();
    let mut ordered_functions: Vec<([u8; 4], usize)> =
        functions.iter().map(|(s, p)| (*s, *p)).collect();
    ordered_functions.sort_by_key(|(_, entry)| *entry);
    for (sel, entry) in ordered_functions.iter().take(MAX_FUNCTIONS) {
        pass1.push(analyze_function(*sel, *entry, &insns, &cfg, &empty_roles));
    }
    let roles = infer_roles(&pass1, &sels);
    // Read-only `getFrozenTokens` getters alone do not turn a full-freeze-only
    // token into a partial-freeze token; require an actual partial-freeze
    // mutator surface.
    let has_partial_surface = functions.contains_key(&sels.freeze_partial_tokens)
        || functions.contains_key(&sels.unfreeze_partial_tokens);

    // Pass 2: final analysis with inferred storage roles.
    let mut analyses = Vec::new();
    for (sel, entry) in ordered_functions.iter().take(MAX_FUNCTIONS) {
        analyses.push(analyze_function(*sel, *entry, &insns, &cfg, &roles));
    }

    let prepared: Vec<PreparedFunction<'_>> = analyses
        .iter()
        .map(|fa| PreparedFunction {
            fa,
            dom: compute_dominators(&cfg, fa.entry_pc, &fa.reachable_blocks),
            guards: prepare_guards(fa, &cfg, &sels, has_partial_surface),
        })
        .collect();

    let mut findings = Vec::new();

    let has_sel = |s: [u8; 4]| functions.contains_key(&s);
    let requires_freeze = has_sel(sels.is_frozen)
        || has_sel(sels.get_frozen_tokens)
        || has_sel(sels.set_address_frozen)
        || has_sel(sels.freeze_partial_tokens)
        || has_sel(sels.unfreeze_partial_tokens)
        || has_sel(sels.blacklist)
        || has_sel(sels.destroy_black_funds);
    let requires_kyc = has_sel(sels.is_verified)
        || has_sel(sels.can_transfer)
        || has_sel(sels.set_compliance)
        || has_sel(sels.set_identity_registry);

    for pf in &prepared {
        let fa = pf.fa;
        let is_transfer_like = fa.selector == sels.transfer || fa.selector == sels.transfer_from;
        let transfer_stores = transfer_relevant_stores(fa);

        // ---- Detector 1: FrozenOrUnverifiedTransferBypass ----
        if is_transfer_like && (requires_freeze || requires_kyc) {
            if requires_freeze {
                let required_keys: Vec<KeyTag> = if fa.selector == sels.transfer_from {
                    vec![KeyTag::Arg(0), KeyTag::Arg(1)]
                } else {
                    vec![KeyTag::Caller, KeyTag::Arg(0)]
                };
                let status = category_status_keys(
                    &pf.guards,
                    GuardCategory::FreezeStorage,
                    &transfer_stores,
                    &pf.dom,
                    &required_keys,
                );
                if status != GuardStatus::Valid {
                    findings.push(make_finding(
                        "FrozenOrUnverifiedTransferBypass",
                        "Critical",
                        fa,
                        fa.entry_pc,
                        format!("freeze_or_blacklist_check_{}", status_suffix(status)),
                        format!(
                            "regulated transfer path does not enforce a dominating freeze/blacklist check ({})",
                            status_suffix(status)
                        ),
                    ));
                }
            }
            if requires_kyc {
                let storage_status = category_status(
                    &pf.guards,
                    GuardCategory::KycStorage,
                    &transfer_stores,
                    &pf.dom,
                );
                let has_valid_compliance_call = fa.calls.iter().any(|call| {
                    if !sels.is_compliance_call(call.selector) {
                        return false;
                    }
                    let call_stores = relevant_call_stores(fa, call);
                    let success = category_status(
                        &pf.guards,
                        GuardCategory::CallSuccess(call.pc),
                        &call_stores,
                        &pf.dom,
                    );
                    let size = category_status(
                        &pf.guards,
                        GuardCategory::ReturnDataSize(call.pc),
                        &call_stores,
                        &pf.dom,
                    );
                    let ret = category_status(
                        &pf.guards,
                        GuardCategory::CallReturn(call.pc),
                        &call_stores,
                        &pf.dom,
                    );
                    success == GuardStatus::Valid
                        && size == GuardStatus::Valid
                        && ret == GuardStatus::Valid
                });
                if storage_status != GuardStatus::Valid && !has_valid_compliance_call {
                    findings.push(make_finding(
                        "FrozenOrUnverifiedTransferBypass",
                        "Critical",
                        fa,
                        fa.entry_pc,
                        format!("kyc_verification_check_{}", status_suffix(storage_status)),
                        format!(
                            "regulated transfer path does not enforce a dominating KYC/verification check ({})",
                            status_suffix(storage_status)
                        ),
                    ));
                }
            }
        }

        // ---- Detector 2: UnauthenticatedFreezeOrForcedTransferSeizure ----
        if sels.is_auth_action(fa.selector) {
            let status = category_status(&pf.guards, GuardCategory::Auth, &fa.stores, &pf.dom);
            if status != GuardStatus::Valid {
                findings.push(make_finding(
                    "UnauthenticatedFreezeOrForcedTransferSeizure",
                    "Critical",
                    fa,
                    fa.entry_pc,
                    format!("privileged_action_auth_{}", status_suffix(status)),
                    format!(
                        "privileged compliance action lacks dominating onlyAgent/onlyOwner/role-mapping auth ({})",
                        status_suffix(status)
                    ),
                ));
            }
        }

        // ---- Detector 3: FrozenPartialTokensUnderflowOrBypass ----
        if is_transfer_like && has_partial_surface {
            let status = category_status(
                &pf.guards,
                GuardCategory::PartialTokens,
                &transfer_stores,
                &pf.dom,
            );
            if status != GuardStatus::Valid {
                findings.push(make_finding(
                    "FrozenPartialTokensUnderflowOrBypass",
                    "High",
                    fa,
                    fa.entry_pc,
                    format!("partial_frozen_balance_check_{}", status_suffix(status)),
                    format!(
                        "transfer path omits dominating amount <= balance - frozenTokens check ({})",
                        status_suffix(status)
                    ),
                ));
            }
        }

        // ---- Detector 4: ComplianceModuleCallUncheckedOrMutable ----
        for call in &fa.calls {
            if !sels.is_compliance_call(call.selector) {
                continue;
            }
            let required = [
                (GuardCategory::CallSuccess(call.pc), "call_success"),
                (
                    GuardCategory::ReturnDataSize(call.pc),
                    "returndatasize_gte_32",
                ),
                (GuardCategory::CallReturn(call.pc), "return_bool_nonzero"),
            ];
            let call_stores = relevant_call_stores(fa, call);
            let mut failed = Vec::new();
            for (category, name) in required {
                let status = category_status(&pf.guards, category, &call_stores, &pf.dom);
                if status != GuardStatus::Valid {
                    failed.push(format!("{name}_{}", status_suffix(status)));
                }
            }
            if !call.is_static && !has_reentrancy_lock(fa, call) {
                failed.push("mutable_call_without_lock".to_string());
            }
            if !failed.is_empty() {
                findings.push(make_finding(
                    "ComplianceModuleCallUncheckedOrMutable",
                    "High",
                    fa,
                    call.pc,
                    failed.join("+"),
                    format!(
                        "external compliance call {} at pc=0x{:x} lacks dominating success + returndatasize>=32 + return!=0 checks or uses a mutable CALL without a lock",
                        selector_hex(call.selector),
                        call.pc
                    ),
                ));
            }
        }
        if fa.selector == sels.set_compliance || fa.selector == sels.set_identity_registry {
            let status = category_status(&pf.guards, GuardCategory::Auth, &fa.stores, &pf.dom);
            if status != GuardStatus::Valid {
                findings.push(make_finding(
                    "ComplianceModuleCallUncheckedOrMutable",
                    "High",
                    fa,
                    fa.entry_pc,
                    format!("compliance_module_setter_auth_{}", status_suffix(status)),
                    format!(
                        "compliance module/registry setter can be reconfigured without dominating owner auth ({})",
                        status_suffix(status)
                    ),
                ));
            }
        }
    }

    findings.sort();
    findings.dedup();
    let mut selectors_analyzed: Vec<String> = functions.keys().map(|s| selector_hex(*s)).collect();
    selectors_analyzed.sort();

    Report {
        schema_version: 1,
        contract_label: label.to_string(),
        codehash,
        raw_len: bytecode.len(),
        exec_len: exec.len(),
        metadata_stripped: metadata.is_some(),
        selectors_analyzed,
        findings,
    }
}

fn analyze(bytecode: &[u8]) -> Report {
    analyze_labeled(bytecode, "")
}

// ---------------------------------------------------------------------------
// Minimal EVM assembler and synthetic token/compliance-contract builders
// ---------------------------------------------------------------------------

const SLOT_BALANCE: u64 = 0;
const SLOT_FROZEN: u64 = 1;
const SLOT_FROZEN_TOKENS: u64 = 2;
const SLOT_BLACKLIST: u64 = 3;
const SLOT_VERIFIED: u64 = 4;
const SLOT_ROLE: u64 = 5;
const SLOT_OWNER: u64 = 6;
const SLOT_COMPLIANCE: u64 = 7;
const SLOT_IDENTITY: u64 = 8;
const SLOT_LOCK: u64 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MapOrder {
    Solidity,
    Vyper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyExpr {
    Arg(u8),
    Caller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallArg {
    Arg(u8),
    Caller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardMode {
    Valid,
    Missing,
    Inverted,
    PostSStore,
    PackedAnd,
    PackedShrAnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartialMode {
    None,
    BalanceOnly,
    ValidSub,
    ValidSubGt,
    ValidAdd,
    ValidAddGt,
    Inverted,
    PostSStore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallMode {
    None,
    Valid,
    MissingSuccess,
    MissingRet,
    MissingSize,
    InvertedRet,
    WeakSizeZero,
    PostSStore,
    MissingAll,
    SuccessOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthMode {
    RoleMapping,
    RoleHash,
    Missing,
    InvertedRole,
    OwnerSlot,
    OwnerConst15,
    OwnerConst18,
    OwnerConst20,
    PostSStore,
    OriginOnly,
    OriginOrOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivFn {
    SetAddressFrozen,
    FreezePartialTokens,
    UnfreezePartialTokens,
    ForcedTransfer,
    Blacklist,
    DestroyBlackFunds,
}

#[derive(Clone, Copy, Debug)]
struct PrivSpec {
    func: PrivFn,
    auth: AuthMode,
}

#[derive(Clone, Debug)]
struct TokenConfig {
    map_order: MapOrder,
    freeze_slot: u64,
    include_transfer: bool,
    include_transfer_from: bool,
    include_balance_of: bool,
    include_is_frozen: bool,
    include_get_frozen_tokens: bool,
    include_is_verified: bool,
    include_can_transfer: bool,
    include_set_compliance: Option<AuthMode>,
    include_set_identity_registry: Option<AuthMode>,
    privileged: Vec<PrivSpec>,
    transfer_freeze: GuardMode,
    transfer_from_freeze: GuardMode,
    transfer_partial: PartialMode,
    transfer_from_partial: PartialMode,
    transfer_call: CallMode,
    transfer_from_call: CallMode,
    call_selector: [u8; 4],
    call_via_call: bool,
    ret_via_copy: bool,
    call_lock: bool,
    transfer_freeze_keys: Option<Vec<KeyExpr>>,
    transfer_from_freeze_keys: Option<Vec<KeyExpr>>,
    transfer_partial_key: Option<KeyExpr>,
    transfer_from_partial_key: Option<KeyExpr>,
}

fn base_config() -> TokenConfig {
    TokenConfig {
        map_order: MapOrder::Solidity,
        freeze_slot: SLOT_FROZEN,
        include_transfer: true,
        include_transfer_from: true,
        include_balance_of: true,
        include_is_frozen: false,
        include_get_frozen_tokens: false,
        include_is_verified: false,
        include_can_transfer: false,
        include_set_compliance: None,
        include_set_identity_registry: None,
        privileged: Vec::new(),
        transfer_freeze: GuardMode::Missing,
        transfer_from_freeze: GuardMode::Missing,
        transfer_partial: PartialMode::None,
        transfer_from_partial: PartialMode::None,
        transfer_call: CallMode::None,
        transfer_from_call: CallMode::None,
        call_selector: SEL_CAN_TRANSFER,
        call_via_call: false,
        ret_via_copy: false,
        call_lock: false,
        transfer_freeze_keys: None,
        transfer_from_freeze_keys: None,
        transfer_partial_key: None,
        transfer_from_partial_key: None,
    }
}

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn pc(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_const(&mut self, value: u64) {
        if value == 0 {
            self.code.push(0x5f);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let sig = &bytes[first..];
        self.code.push(0x5f + sig.len() as u8);
        self.code.extend_from_slice(sig);
    }

    fn push_selector4(&mut self, sel: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push_raw_imm(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.pc());
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn failure_jumpi(&mut self, revert_label: &str) {
        self.jumpi(revert_label);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in std::mem::take(&mut self.fixups) {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label: {label}"));
            assert!(target <= u16::MAX as usize, "label target too large");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }

    fn revert_block(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
        self.push_const(0);
        self.push_const(0);
        self.op(0xfd);
    }

    fn emit_arg(&mut self, index: u8) {
        self.push_const(4 + 32 * index as u64);
        self.op(0x35);
    }

    fn emit_key(&mut self, key: KeyExpr) {
        match key {
            KeyExpr::Arg(i) => self.emit_arg(i),
            KeyExpr::Caller => self.op(0x33),
        }
    }

    fn emit_map_slot(&mut self, base: u64, key: KeyExpr, order: MapOrder) {
        self.emit_key(key);
        match order {
            MapOrder::Solidity => {
                // keccak256(key . slot): key at mem[0], base at mem[32].
                self.push_const(base);
                self.push_const(0x20);
                self.op(0x52);
                self.push_const(0);
                self.op(0x52);
            }
            MapOrder::Vyper => {
                // Vyper mapping layout: keccak256(slot . key).
                self.push_const(0x20);
                self.op(0x52);
                self.push_const(base);
                self.push_const(0);
                self.op(0x52);
            }
        }
        self.push_const(0x40);
        self.push_const(0);
        self.op(0x20);
    }

    fn emit_map_sload(&mut self, base: u64, key: KeyExpr, order: MapOrder) {
        self.emit_map_slot(base, key, order);
        self.op(0x54);
    }

    fn emit_return_word(&mut self) {
        self.push_const(0);
        self.op(0x52);
        self.push_const(0x20);
        self.push_const(0);
        self.op(0xf3);
    }

    fn emit_freeze_guard(
        &mut self,
        freeze_slot: u64,
        keys: &[KeyExpr],
        order: MapOrder,
        mode: GuardMode,
        revert_label: &str,
    ) {
        match mode {
            GuardMode::Missing | GuardMode::PostSStore => {}
            GuardMode::Valid => {
                for &key in keys {
                    self.emit_map_sload(freeze_slot, key, order);
                    self.failure_jumpi(revert_label);
                }
            }
            GuardMode::Inverted => {
                for &key in keys {
                    self.emit_map_sload(freeze_slot, key, order);
                    self.op(0x15);
                    self.failure_jumpi(revert_label);
                }
            }
            GuardMode::PackedAnd => {
                for &key in keys {
                    self.emit_map_sload(freeze_slot, key, order);
                    self.push_const(1);
                    self.op(0x16); // AND 1
                    self.failure_jumpi(revert_label);
                }
            }
            GuardMode::PackedShrAnd => {
                for &key in keys {
                    self.emit_map_sload(freeze_slot, key, order);
                    self.push_const(8);
                    self.op(0x1c); // SHR 8
                    self.push_const(1);
                    self.op(0x16); // AND 1
                    self.failure_jumpi(revert_label);
                }
            }
        }
    }

    fn emit_partial_guard(
        &mut self,
        from: KeyExpr,
        amount_idx: u8,
        order: MapOrder,
        mode: PartialMode,
        revert_label: &str,
    ) {
        match mode {
            PartialMode::None | PartialMode::PostSStore => {}
            PartialMode::BalanceOnly => {
                // Ordinary ERC-20 check `balanceOf[from] >= amount` only; it
                // ignores frozenTokens[from] and therefore permits spending frozen tokens.
                self.emit_arg(amount_idx);
                self.emit_map_sload(SLOT_BALANCE, from, order);
                self.op(0x10); // LT: balance < amount
                self.failure_jumpi(revert_label);
            }
            PartialMode::ValidSub | PartialMode::Inverted => {
                // failure = (balance - frozenTokens) < amount
                self.emit_arg(amount_idx);
                self.emit_map_sload(SLOT_FROZEN_TOKENS, from, order);
                self.emit_map_sload(SLOT_BALANCE, from, order);
                self.op(0x03); // SUB: balance - frozen
                self.op(0x10); // LT: available < amount
                if mode == PartialMode::Inverted {
                    self.op(0x15);
                }
                self.failure_jumpi(revert_label);
            }
            PartialMode::ValidSubGt => {
                // failure = amount > (balance - frozenTokens)
                self.emit_map_sload(SLOT_FROZEN_TOKENS, from, order);
                self.emit_map_sload(SLOT_BALANCE, from, order);
                self.op(0x03); // SUB: balance - frozen
                self.emit_arg(amount_idx);
                self.op(0x11); // GT: amount > available
                self.failure_jumpi(revert_label);
            }
            PartialMode::ValidAdd => {
                // failure = balance < frozenTokens + amount
                self.emit_arg(amount_idx);
                self.emit_map_sload(SLOT_FROZEN_TOKENS, from, order);
                self.op(0x01); // ADD
                self.emit_map_sload(SLOT_BALANCE, from, order);
                self.op(0x10); // LT: balance < frozen + amount
                self.failure_jumpi(revert_label);
            }
            PartialMode::ValidAddGt => {
                // failure = (frozenTokens + amount) > balance
                self.emit_map_sload(SLOT_BALANCE, from, order);
                self.emit_arg(amount_idx);
                self.emit_map_sload(SLOT_FROZEN_TOKENS, from, order);
                self.op(0x01); // ADD: frozen + amount
                self.op(0x11); // GT: frozen + amount > balance
                self.failure_jumpi(revert_label);
            }
        }
    }

    fn emit_balance_update(&mut self, from: KeyExpr, to: KeyExpr, amount_idx: u8, order: MapOrder) {
        // balance[from] = balance[from] - amount
        self.emit_arg(amount_idx);
        self.emit_map_sload(SLOT_BALANCE, from, order);
        self.op(0x03);
        self.emit_map_slot(SLOT_BALANCE, from, order);
        self.op(0x55);
        // balance[to] = balance[to] + amount
        self.emit_arg(amount_idx);
        self.emit_map_sload(SLOT_BALANCE, to, order);
        self.op(0x01);
        self.emit_map_slot(SLOT_BALANCE, to, order);
        self.op(0x55);
    }

    fn emit_call_arg_word(&mut self, arg: CallArg) {
        match arg {
            CallArg::Arg(i) => self.emit_arg(i),
            CallArg::Caller => self.op(0x33),
        }
    }

    fn emit_staticcall_start(
        &mut self,
        sel: [u8; 4],
        args: &[CallArg],
        via_call: bool,
        inline_out: bool,
    ) {
        // Memory layout: selector word at 0, ABI args at 4, 36, 68...
        self.push_selector4(sel);
        self.push_const(0xe0);
        self.op(0x1b); // SHL 224
        self.push_const(0);
        self.op(0x52);
        for (i, &arg) in args.iter().enumerate() {
            self.emit_call_arg_word(arg);
            self.push_const(4 + 32 * i as u64);
            self.op(0x52);
        }
        let in_size = 4 + 32 * args.len() as u64;
        // STATICCALL(gas, addr, in_off, in_size, out_off, out_size)
        self.push_const(if inline_out { 0x20 } else { 0 });
        self.push_const(0x80);
        self.push_const(in_size);
        self.push_const(0);
        if via_call {
            self.push_const(0); // CALL value
        }
        self.push_raw_imm(&[
            0xc0, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        self.op(0x5a); // GAS
        self.op(if via_call { 0xf1 } else { 0xfa }); // CALL / STATICCALL
    }

    fn emit_success_guard(&mut self, revert_label: &str) {
        self.op(0x15); // ISZERO(success)
        self.failure_jumpi(revert_label);
    }

    fn emit_size_guard(&mut self, revert_label: &str) {
        // failure = returndatasize() < 32
        self.push_const(0x20);
        self.op(0x3d);
        self.op(0x10);
        self.failure_jumpi(revert_label);
    }

    fn emit_weak_size_guard(&mut self, revert_label: &str) {
        // failure = returndatasize() == 0 (does not reject 1..31)
        self.op(0x3d);
        self.op(0x15);
        self.failure_jumpi(revert_label);
    }

    fn emit_ret_guard(&mut self, revert_label: &str) {
        self.push_const(0x80);
        self.op(0x51); // MLOAD(0x80)
        self.op(0x15);
        self.failure_jumpi(revert_label);
    }

    fn emit_inverted_ret_guard(&mut self, revert_label: &str) {
        // inverted: revert when returned bool is non-zero
        self.push_const(0x80);
        self.op(0x51);
        self.failure_jumpi(revert_label);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_call_pre(
        &mut self,
        mode: CallMode,
        sel: [u8; 4],
        args: &[CallArg],
        via_call: bool,
        ret_via_copy: bool,
        revert_label: &str,
    ) {
        if mode == CallMode::None {
            return;
        }
        self.emit_staticcall_start(sel, args, via_call, !ret_via_copy);
        if ret_via_copy {
            // RETURNDATACOPY(destOffset=0x80, offset=0, size=0x20)
            self.push_const(0x20);
            self.push_const(0);
            self.push_const(0x80);
            self.op(0x3e);
        }
        match mode {
            CallMode::None => {}
            CallMode::Valid => {
                self.emit_success_guard(revert_label);
                self.emit_size_guard(revert_label);
                self.emit_ret_guard(revert_label);
            }
            CallMode::SuccessOnly => {
                self.emit_success_guard(revert_label);
            }
            CallMode::MissingSuccess => {
                self.op(0x50); // POP success
                self.emit_size_guard(revert_label);
                self.emit_ret_guard(revert_label);
            }
            CallMode::MissingSize => {
                self.emit_success_guard(revert_label);
                self.emit_ret_guard(revert_label);
            }
            CallMode::MissingRet => {
                self.emit_success_guard(revert_label);
                self.emit_size_guard(revert_label);
            }
            CallMode::InvertedRet => {
                self.emit_success_guard(revert_label);
                self.emit_size_guard(revert_label);
                self.emit_inverted_ret_guard(revert_label);
            }
            CallMode::WeakSizeZero => {
                self.emit_success_guard(revert_label);
                self.emit_weak_size_guard(revert_label);
                self.emit_ret_guard(revert_label);
            }
            CallMode::PostSStore => {
                // Save success bool at 0xA0 for a post-SSTORE check.
                self.push_const(0xa0);
                self.op(0x52);
            }
            CallMode::MissingAll => {
                self.op(0x50); // POP success
            }
        }
    }

    fn emit_call_post_guards(&mut self, mode: CallMode, revert_label: &str) {
        if mode != CallMode::PostSStore {
            return;
        }
        self.push_const(0xa0);
        self.op(0x51); // saved success
        self.op(0x15);
        self.failure_jumpi(revert_label);
        self.emit_size_guard(revert_label);
        self.emit_ret_guard(revert_label);
    }

    fn emit_auth_guard(&mut self, mode: AuthMode, order: MapOrder, revert_label: &str) {
        match mode {
            AuthMode::Missing | AuthMode::PostSStore => {}
            AuthMode::RoleMapping => {
                self.emit_map_sload(SLOT_ROLE, KeyExpr::Caller, order);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::RoleHash => {
                self.emit_map_sload(SLOT_ROLE, KeyExpr::Caller, order);
                self.push_const(0xdead_beef);
                self.op(0x14); // EQ: roles[caller] == ROLE_HASH
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::InvertedRole => {
                self.emit_map_sload(SLOT_ROLE, KeyExpr::Caller, order);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OwnerSlot => {
                self.op(0x33);
                self.push_const(SLOT_OWNER);
                self.op(0x54);
                self.op(0x14);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OwnerConst15 => {
                self.op(0x33);
                self.push_raw_imm(&[0x11u8; 15]);
                self.op(0x14);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OwnerConst18 => {
                self.op(0x33);
                self.push_raw_imm(&[0x11u8; 18]);
                self.op(0x14);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OwnerConst20 => {
                self.op(0x33);
                self.push_raw_imm(&[0x22u8; 20]);
                self.op(0x14);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OriginOnly => {
                self.op(0x32);
                self.push_const(SLOT_OWNER);
                self.op(0x54);
                self.op(0x14);
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
            AuthMode::OriginOrOwner => {
                self.op(0x32); // ORIGIN == owner
                self.push_const(SLOT_OWNER);
                self.op(0x54);
                self.op(0x14);
                self.op(0x33); // CALLER == owner
                self.push_const(SLOT_OWNER);
                self.op(0x54);
                self.op(0x14);
                self.op(0x17); // OR
                self.op(0x15);
                self.failure_jumpi(revert_label);
            }
        }
    }

    fn emit_transfer_like_body(
        &mut self,
        cfg: &TokenConfig,
        is_transfer_from: bool,
        revert_label: &str,
    ) {
        let order = cfg.map_order;
        let (from, to, amount_idx, freeze_mode, partial_mode, call_mode) = if is_transfer_from {
            (
                KeyExpr::Arg(0),
                KeyExpr::Arg(1),
                2u8,
                cfg.transfer_from_freeze,
                cfg.transfer_from_partial,
                cfg.transfer_from_call,
            )
        } else {
            (
                KeyExpr::Caller,
                KeyExpr::Arg(0),
                1u8,
                cfg.transfer_freeze,
                cfg.transfer_partial,
                cfg.transfer_call,
            )
        };
        let freeze_keys: Vec<KeyExpr> = if is_transfer_from {
            cfg.transfer_from_freeze_keys
                .clone()
                .unwrap_or_else(|| vec![KeyExpr::Arg(0), KeyExpr::Arg(1)])
        } else {
            cfg.transfer_freeze_keys
                .clone()
                .unwrap_or_else(|| vec![KeyExpr::Caller, KeyExpr::Arg(0)])
        };
        let partial_from = if is_transfer_from {
            cfg.transfer_from_partial_key.unwrap_or(from)
        } else {
            cfg.transfer_partial_key.unwrap_or(from)
        };
        if freeze_mode != GuardMode::PostSStore {
            self.emit_freeze_guard(
                cfg.freeze_slot,
                &freeze_keys,
                order,
                freeze_mode,
                revert_label,
            );
        }
        if partial_mode != PartialMode::PostSStore {
            self.emit_partial_guard(partial_from, amount_idx, order, partial_mode, revert_label);
        }
        if call_mode != CallMode::None {
            if cfg.call_lock {
                // require(lock == 0); lock = 1;
                self.push_const(SLOT_LOCK);
                self.op(0x54);
                self.failure_jumpi(revert_label);
                self.push_const(1);
                self.push_const(SLOT_LOCK);
                self.op(0x55);
            }
            let args: Vec<CallArg> = if cfg.call_selector == SEL_IS_VERIFIED {
                if is_transfer_from {
                    vec![CallArg::Arg(1)]
                } else {
                    vec![CallArg::Arg(0)]
                }
            } else if is_transfer_from {
                vec![CallArg::Arg(0), CallArg::Arg(1), CallArg::Arg(2)]
            } else {
                vec![CallArg::Caller, CallArg::Arg(0), CallArg::Arg(1)]
            };
            self.emit_call_pre(
                call_mode,
                cfg.call_selector,
                &args,
                cfg.call_via_call,
                cfg.ret_via_copy,
                revert_label,
            );
        }
        if cfg.include_balance_of {
            self.emit_balance_update(from, to, amount_idx, order);
        } else {
            // Still produce a visible state mutation so dominance is meaningful.
            self.emit_arg(amount_idx);
            self.emit_map_slot(SLOT_BALANCE, from, order);
            self.op(0x55);
        }
        if freeze_mode == GuardMode::PostSStore {
            self.emit_freeze_guard(
                cfg.freeze_slot,
                &freeze_keys,
                order,
                GuardMode::Valid,
                revert_label,
            );
        }
        if partial_mode == PartialMode::PostSStore {
            self.emit_partial_guard(
                partial_from,
                amount_idx,
                order,
                PartialMode::ValidSub,
                revert_label,
            );
        }
        self.emit_call_post_guards(call_mode, revert_label);
        if cfg.call_lock && call_mode != CallMode::None {
            // lock = 0;
            self.push_const(0);
            self.push_const(SLOT_LOCK);
            self.op(0x55);
        }
    }

    fn emit_privileged_body(
        &mut self,
        cfg: &TokenConfig,
        func: PrivFn,
        auth: AuthMode,
        revert_label: &str,
    ) {
        let order = cfg.map_order;
        let post = auth == AuthMode::PostSStore;
        if !post {
            self.emit_auth_guard(auth, order, revert_label);
        }
        match func {
            PrivFn::SetAddressFrozen => {
                self.emit_arg(1);
                self.emit_map_slot(SLOT_FROZEN, KeyExpr::Arg(0), order);
                self.op(0x55);
            }
            PrivFn::FreezePartialTokens => {
                self.emit_arg(1);
                self.emit_map_slot(SLOT_FROZEN_TOKENS, KeyExpr::Arg(0), order);
                self.op(0x55);
            }
            PrivFn::UnfreezePartialTokens => {
                self.push_const(0);
                self.emit_map_slot(SLOT_FROZEN_TOKENS, KeyExpr::Arg(0), order);
                self.op(0x55);
            }
            PrivFn::ForcedTransfer => {
                self.emit_balance_update(KeyExpr::Arg(0), KeyExpr::Arg(1), 2, order);
            }
            PrivFn::Blacklist => {
                self.push_const(1);
                self.emit_map_slot(SLOT_BLACKLIST, KeyExpr::Arg(0), order);
                self.op(0x55);
            }
            PrivFn::DestroyBlackFunds => {
                self.push_const(1);
                self.emit_map_slot(SLOT_BLACKLIST, KeyExpr::Arg(0), order);
                self.op(0x55);
                self.push_const(0);
                self.emit_map_slot(SLOT_BALANCE, KeyExpr::Arg(0), order);
                self.op(0x55);
            }
        }
        if post {
            self.emit_auth_guard(AuthMode::RoleMapping, order, revert_label);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum FnKind {
    Transfer,
    TransferFrom,
    BalanceOf,
    IsFrozen,
    GetFrozenTokens,
    IsVerified,
    CanTransfer,
    SetCompliance(AuthMode),
    SetIdentityRegistry(AuthMode),
    Privileged(PrivFn, AuthMode),
}

fn function_selector(kind: FnKind, sels: &Selectors) -> [u8; 4] {
    match kind {
        FnKind::Transfer => sels.transfer,
        FnKind::TransferFrom => sels.transfer_from,
        FnKind::BalanceOf => sels.balance_of,
        FnKind::IsFrozen => sels.is_frozen,
        FnKind::GetFrozenTokens => sels.get_frozen_tokens,
        FnKind::IsVerified => sels.is_verified,
        FnKind::CanTransfer => sels.can_transfer,
        FnKind::SetCompliance(_) => sels.set_compliance,
        FnKind::SetIdentityRegistry(_) => sels.set_identity_registry,
        FnKind::Privileged(func, _) => match func {
            PrivFn::SetAddressFrozen => sels.set_address_frozen,
            PrivFn::FreezePartialTokens => sels.freeze_partial_tokens,
            PrivFn::UnfreezePartialTokens => sels.unfreeze_partial_tokens,
            PrivFn::ForcedTransfer => sels.forced_transfer,
            PrivFn::Blacklist => sels.blacklist,
            PrivFn::DestroyBlackFunds => sels.destroy_black_funds,
        },
    }
}

fn build_token(cfg: &TokenConfig) -> Vec<u8> {
    let sels = Selectors::new();
    let mut entries: Vec<(FnKind, String)> = Vec::new();
    if cfg.include_transfer {
        entries.push((FnKind::Transfer, "fn_transfer".to_string()));
    }
    if cfg.include_transfer_from {
        entries.push((FnKind::TransferFrom, "fn_transfer_from".to_string()));
    }
    if cfg.include_balance_of {
        entries.push((FnKind::BalanceOf, "fn_balance_of".to_string()));
    }
    if cfg.include_is_frozen {
        entries.push((FnKind::IsFrozen, "fn_is_frozen".to_string()));
    }
    if cfg.include_get_frozen_tokens {
        entries.push((FnKind::GetFrozenTokens, "fn_get_frozen_tokens".to_string()));
    }
    if cfg.include_is_verified {
        entries.push((FnKind::IsVerified, "fn_is_verified".to_string()));
    }
    if cfg.include_can_transfer {
        entries.push((FnKind::CanTransfer, "fn_can_transfer".to_string()));
    }
    if let Some(auth) = cfg.include_set_compliance {
        entries.push((FnKind::SetCompliance(auth), "fn_set_compliance".to_string()));
    }
    if let Some(auth) = cfg.include_set_identity_registry {
        entries.push((
            FnKind::SetIdentityRegistry(auth),
            "fn_set_identity_registry".to_string(),
        ));
    }
    for (i, spec) in cfg.privileged.iter().enumerate() {
        entries.push((
            FnKind::Privileged(spec.func, spec.auth),
            format!("fn_priv_{i}"),
        ));
    }

    let mut a = Asm::new();
    // Selector extraction: calldataload(0) >> 224
    a.push_const(0);
    a.op(0x35);
    a.push_const(0xe0);
    a.op(0x1c);
    for (kind, label) in &entries {
        let sel = function_selector(*kind, &sels);
        a.op(0x80); // DUP1
        a.push_selector4(sel);
        a.op(0x14); // EQ
        a.push_label(label);
        a.op(0x57); // JUMPI
    }
    a.push_const(0); // PUSH0
    a.op(0x80); // DUP1
    a.op(0xfd); // REVERT

    for (idx, (kind, label)) in entries.iter().enumerate() {
        a.label(label);
        a.op(0x5b); // JUMPDEST
        let revert_label = format!("rev_{idx}");
        match kind {
            FnKind::Transfer => {
                let owned = TokenConfig::clone(cfg);
                a.emit_transfer_like_body(&owned, false, &revert_label);
            }
            FnKind::TransferFrom => {
                let owned = TokenConfig::clone(cfg);
                a.emit_transfer_like_body(&owned, true, &revert_label);
            }
            FnKind::BalanceOf => {
                a.emit_map_sload(SLOT_BALANCE, KeyExpr::Arg(0), cfg.map_order);
                a.emit_return_word();
            }
            FnKind::IsFrozen => {
                a.emit_map_sload(SLOT_FROZEN, KeyExpr::Arg(0), cfg.map_order);
                a.emit_return_word();
            }
            FnKind::GetFrozenTokens => {
                a.emit_map_sload(SLOT_FROZEN_TOKENS, KeyExpr::Arg(0), cfg.map_order);
                a.emit_return_word();
            }
            FnKind::IsVerified => {
                a.emit_map_sload(SLOT_VERIFIED, KeyExpr::Arg(0), cfg.map_order);
                a.emit_return_word();
            }
            FnKind::CanTransfer => {
                a.push_const(1);
                a.emit_return_word();
            }
            FnKind::SetCompliance(auth) => {
                let owned = TokenConfig::clone(cfg);
                let post = *auth == AuthMode::PostSStore;
                if !post {
                    a.emit_auth_guard(*auth, owned.map_order, &revert_label);
                }
                a.emit_arg(0);
                a.push_const(SLOT_COMPLIANCE);
                a.op(0x55);
                if post {
                    a.emit_auth_guard(AuthMode::RoleMapping, owned.map_order, &revert_label);
                }
            }
            FnKind::SetIdentityRegistry(auth) => {
                let owned = TokenConfig::clone(cfg);
                let post = *auth == AuthMode::PostSStore;
                if !post {
                    a.emit_auth_guard(*auth, owned.map_order, &revert_label);
                }
                a.emit_arg(0);
                a.push_const(SLOT_IDENTITY);
                a.op(0x55);
                if post {
                    a.emit_auth_guard(AuthMode::RoleMapping, owned.map_order, &revert_label);
                }
            }
            FnKind::Privileged(func, auth) => {
                let owned = TokenConfig::clone(cfg);
                a.emit_privileged_body(&owned, *func, *auth, &revert_label);
            }
        }
        a.op(0x00); // STOP
        a.revert_block(&revert_label);
    }
    a.finish()
}

fn trex_clean_config(order: MapOrder) -> TokenConfig {
    let mut cfg = base_config();
    cfg.map_order = order;
    cfg.include_is_frozen = true;
    cfg.include_get_frozen_tokens = true;
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.include_set_compliance = Some(AuthMode::OwnerSlot);
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::FreezePartialTokens,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::UnfreezePartialTokens,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::ForcedTransfer,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::Blacklist,
            auth: AuthMode::RoleMapping,
        },
    ];
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.transfer_partial = PartialMode::ValidSub;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg
}

fn build_trex_clean() -> Vec<u8> {
    build_token(&trex_clean_config(MapOrder::Solidity))
}

fn build_plain_erc20() -> Vec<u8> {
    let mut cfg = base_config();
    cfg.transfer_freeze = GuardMode::Missing;
    cfg.transfer_from_freeze = GuardMode::Missing;
    build_token(&cfg)
}

fn add_cbor_solc_tail(mut code: Vec<u8>) -> Vec<u8> {
    // Canonical CBOR map {"solc": bytes(0, 8, 26)}: 10 payload bytes + 2-byte length.
    let canonical: [u8; 10] = [0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a];
    code.extend_from_slice(&canonical);
    code.extend_from_slice(&10u16.to_be_bytes());
    code
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn findings_for<'a>(report: &'a Report, detector: &str, selector: [u8; 4]) -> Vec<&'a Finding> {
    let sel = selector_hex(selector);
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector && f.selector == sel)
        .collect()
}

fn has_finding(report: &Report, detector: &str, selector: [u8; 4]) -> bool {
    !findings_for(report, detector, selector).is_empty()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn all_selectors_match_self_contained_keccak256() {
    let vectors: [(&str, [u8; 4]); 15] = [
        ("transfer(address,uint256)", SEL_TRANSFER),
        ("transferFrom(address,address,uint256)", SEL_TRANSFER_FROM),
        ("balanceOf(address)", SEL_BALANCE_OF),
        ("setAddressFrozen(address,bool)", SEL_SET_ADDRESS_FROZEN),
        (
            "freezePartialTokens(address,uint256)",
            SEL_FREEZE_PARTIAL_TOKENS,
        ),
        (
            "unfreezePartialTokens(address,uint256)",
            SEL_UNFREEZE_PARTIAL_TOKENS,
        ),
        (
            "forcedTransfer(address,address,uint256)",
            SEL_FORCED_TRANSFER,
        ),
        ("isFrozen(address)", SEL_IS_FROZEN),
        ("getFrozenTokens(address)", SEL_GET_FROZEN_TOKENS),
        ("isVerified(address)", SEL_IS_VERIFIED),
        ("canTransfer(address,address,uint256)", SEL_CAN_TRANSFER),
        ("setCompliance(address)", SEL_SET_COMPLIANCE),
        ("blacklist(address)", SEL_BLACKLIST),
        ("destroyBlackFunds(address)", SEL_DESTROY_BLACK_FUNDS),
        ("setIdentityRegistry(address)", SEL_SET_IDENTITY_REGISTRY),
    ];
    for (sig, expected) in vectors {
        assert_eq!(selector4(sig), expected, "selector mismatch for {sig}");
    }
}

#[test]
fn hardened_erc3643_trex_clean_control_no_findings() {
    let report = analyze(&build_trex_clean());
    assert!(
        report.findings.is_empty(),
        "clean ERC-3643 T-REX token produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn plain_unregulated_erc20_clean_control_no_findings() {
    let report = analyze(&build_plain_erc20());
    assert!(
        report.findings.is_empty(),
        "plain ERC-20 produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn freeze_bypass_missing_on_transfer_from_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Missing;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn freeze_bypass_missing_on_transfer_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Missing;
    cfg.transfer_from_freeze = GuardMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn freeze_bypass_inverted_polarity_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Inverted;
    cfg.transfer_from_freeze = GuardMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(&report, "FrozenOrUnverifiedTransferBypass", SEL_TRANSFER);
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("inverted"));
}

#[test]
fn freeze_bypass_post_sstore_nondominating_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::PostSStore;
    cfg.transfer_from_freeze = GuardMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(&report, "FrozenOrUnverifiedTransferBypass", SEL_TRANSFER);
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("post_sstore") || fs[0].reason.contains("non_dominating"));
}

#[test]
fn unauthenticated_set_address_frozen_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::Missing,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn origin_only_auth_is_rejected_critical() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OriginOnly,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn partial_frozen_missing_on_transfer_high() {
    let mut cfg = base_config();
    cfg.include_get_frozen_tokens = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::FreezePartialTokens,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.transfer_partial = PartialMode::None;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER
    ));
    assert!(!has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER_FROM
    ));
}

fn config_with_valid_freeze_surface() -> TokenConfig {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg
}

fn config_with_partial_surface() -> TokenConfig {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.include_get_frozen_tokens = true;
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::FreezePartialTokens,
            auth: AuthMode::RoleMapping,
        },
    ];
    cfg.transfer_partial = PartialMode::ValidSub;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    cfg
}

#[test]
fn kyc_bypass_missing_compliance_call_on_transfer_from_critical() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::None;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn kyc_bypass_missing_compliance_call_on_transfer_critical() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::None;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn unauthenticated_freeze_partial_tokens_critical() {
    let mut cfg = config_with_partial_surface();
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::FreezePartialTokens,
            auth: AuthMode::Missing,
        },
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
    ];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_FREEZE_PARTIAL_TOKENS
    ));
}

#[test]
fn unauthenticated_unfreeze_partial_tokens_critical() {
    let mut cfg = config_with_partial_surface();
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::UnfreezePartialTokens,
            auth: AuthMode::Missing,
        },
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
    ];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_UNFREEZE_PARTIAL_TOKENS
    ));
}

#[test]
fn unauthenticated_forced_transfer_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::ForcedTransfer,
        auth: AuthMode::Missing,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_FORCED_TRANSFER
    ));
}

#[test]
fn unauthenticated_blacklist_critical() {
    let mut cfg = base_config();
    cfg.freeze_slot = SLOT_BLACKLIST;
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::Blacklist,
        auth: AuthMode::Missing,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_BLACKLIST
    ));
}

#[test]
fn unauthenticated_destroy_black_funds_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::DestroyBlackFunds,
        auth: AuthMode::Missing,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_DESTROY_BLACK_FUNDS
    ));
}

#[test]
fn auth_inverted_polarity_rejected_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::InvertedRole,
    }];
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("inverted"));
}

#[test]
fn auth_post_sstore_nondominating_rejected_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::PostSStore,
    }];
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("post_sstore") || fs[0].reason.contains("non_dominating"));
}

#[test]
fn auth_owner_slot_accepted_clean() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OwnerSlot,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn auth_push15_leading_zero_owner_const_accepted_clean() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OwnerConst15,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn auth_push20_owner_const_accepted_clean() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OwnerConst20,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn vyper_mapping_order_auth_and_clean_controls_no_findings() {
    let mut cfg = trex_clean_config(MapOrder::Vyper);
    cfg.privileged
        .retain(|p| p.func != PrivFn::DestroyBlackFunds);
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "clean Vyper-order ERC-3643 token produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn vyper_mapping_order_freeze_bypass_still_detected() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.map_order = MapOrder::Vyper;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_from_freeze = GuardMode::Missing;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn partial_frozen_missing_on_transfer_from_high() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidSub;
    cfg.transfer_from_partial = PartialMode::None;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn partial_frozen_inverted_polarity_high() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::Inverted;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("inverted"));
}

#[test]
fn partial_frozen_post_sstore_nondominating_high() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::PostSStore;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("post_sstore") || fs[0].reason.contains("non_dominating"));
}

#[test]
fn partial_frozen_valid_sub_form_clean_control() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidSub;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "valid balance - frozenTokens check produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn partial_frozen_valid_add_form_clean_control() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidAdd;
    cfg.transfer_from_partial = PartialMode::ValidAdd;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "valid frozenTokens + amount > balance guard produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn compliance_call_missing_success_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::MissingSuccess;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("call_success_missing"));
}

#[test]
fn compliance_call_missing_returndatasize_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::MissingSize;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("returndatasize"));
}

#[test]
fn compliance_call_missing_return_bool_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::MissingRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("return_bool"));
}

#[test]
fn compliance_call_inverted_return_polarity_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::InvertedRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("inverted"));
}

#[test]
fn compliance_call_weak_returndatasize_zero_only_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::WeakSizeZero;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("returndatasize"));
}

#[test]
fn compliance_call_post_sstore_nondominating_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::PostSStore;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("post_sstore") || fs[0].reason.contains("non_dominating"));
}

#[test]
fn compliance_call_missing_all_checks_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::MissingAll;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("call_success"));
    assert!(fs[0].reason.contains("return_bool"));
    assert!(fs[0].reason.contains("returndatasize"));
}

#[test]
fn compliance_call_fully_checked_clean_control() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "fully checked compliance call produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn set_compliance_unauthenticated_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_set_compliance = Some(AuthMode::Missing);
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_SET_COMPLIANCE
    ));
}

#[test]
fn set_compliance_owner_authenticated_clean_control() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_set_compliance = Some(AuthMode::OwnerSlot);
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "authenticated setCompliance produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn set_compliance_inverted_auth_is_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_set_compliance = Some(AuthMode::InvertedRole);
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_SET_COMPLIANCE
    ));
}

#[test]
fn set_identity_registry_unauthenticated_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_set_identity_registry = Some(AuthMode::Missing);
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_SET_IDENTITY_REGISTRY
    ));
}

#[test]
fn hardened_blacklist_stablecoin_clean_control_no_findings() {
    let mut cfg = base_config();
    cfg.freeze_slot = SLOT_BLACKLIST;
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::Blacklist,
        auth: AuthMode::RoleMapping,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "hardened blacklist stablecoin produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn blacklist_stablecoin_missing_blacklist_check_detected() {
    let mut cfg = base_config();
    cfg.freeze_slot = SLOT_BLACKLIST;
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Missing;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::Blacklist,
        auth: AuthMode::RoleMapping,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn read_only_view_getters_no_false_positives() {
    let mut cfg = base_config();
    cfg.include_transfer = false;
    cfg.include_transfer_from = false;
    cfg.include_is_frozen = true;
    cfg.include_get_frozen_tokens = true;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "read-only view getters produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn mixed_vulnerable_contract_emits_all_four_detectors() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Missing;
    cfg.transfer_partial = PartialMode::None;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::Missing,
        },
        PrivSpec {
            func: PrivFn::FreezePartialTokens,
            auth: AuthMode::Missing,
        },
    ];
    cfg.include_is_verified = true;
    cfg.include_set_compliance = Some(AuthMode::Missing);
    cfg.call_selector = SEL_IS_VERIFIED;
    cfg.transfer_call = CallMode::MissingRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    for detector in [
        "FrozenOrUnverifiedTransferBypass",
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        "FrozenPartialTokensUnderflowOrBypass",
        "ComplianceModuleCallUncheckedOrMutable",
    ] {
        assert!(
            report.findings.iter().any(|f| f.detector == detector),
            "missing detector {detector} in {:?}",
            report.findings
        );
    }
}

#[test]
fn deterministic_json_report_is_sorted_and_parseable() {
    let code = {
        let mut cfg = config_with_partial_surface();
        cfg.transfer_freeze = GuardMode::Valid;
        cfg.transfer_from_freeze = GuardMode::Missing;
        cfg.transfer_partial = PartialMode::None;
        cfg.privileged = vec![PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::Missing,
        }];
        build_token(&cfg)
    };
    let r1 = analyze(&code);
    let r2 = analyze(&code);
    let j1 = report_to_json(&r1);
    let j2 = report_to_json(&r2);
    assert_eq!(j1, j2);
    let parsed: Report = serde_json::from_str(&j1).expect("JSON report must parse");
    assert_eq!(parsed, r1);
    let mut sorted = r1.findings.clone();
    sorted.sort();
    assert_eq!(sorted, r1.findings);
    assert!(!r1.findings.is_empty());
}

#[test]
fn json_report_escapes_label_quotes_newlines_and_backslashes() {
    let code = build_plain_erc20();
    let nasty = "evil\"label\\with\nnewline\tand</script>";
    let report = analyze_labeled(&code, nasty);
    let json = report_to_json(&report);
    assert!(json.contains("evil\\\"label\\\\with\\nnewline\\tand</script>"));
    let parsed: Report = serde_json::from_str(&json).expect("escaped JSON must parse");
    assert_eq!(parsed.contract_label, nasty);
    assert_eq!(parsed, report);
}

#[test]
fn cbor_metadata_anti_spoof_preserves_findings() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_from_freeze = GuardMode::Missing;
    let plain = build_token(&cfg);
    let with_tail = add_cbor_solc_tail(build_token(&cfg));
    let r1 = analyze(&plain);
    let r2 = analyze(&with_tail);
    assert!(!r2.metadata_stripped || r2.exec_len < r2.raw_len);
    assert!(r2.metadata_stripped);
    assert!(has_finding(
        &r2,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert_eq!(
        r1.findings
            .iter()
            .map(|f| (&f.detector, &f.selector, &f.reason))
            .collect::<Vec<_>>(),
        r2.findings
            .iter()
            .map(|f| (&f.detector, &f.selector, &f.reason))
            .collect::<Vec<_>>()
    );
}

#[test]
fn cbor_metadata_selectors_are_not_injected() {
    let code = add_cbor_solc_tail(build_plain_erc20());
    let report = analyze(&code);
    assert!(report.findings.is_empty());
    assert!(
        !report
            .selectors_analyzed
            .contains(&selector_hex(SEL_SET_ADDRESS_FROZEN))
    );
}

#[test]
fn unreachable_dead_block_vulnerable_code_not_flagged() {
    let mut code = build_plain_erc20();
    // Appending after the final REVERT makes the extra block unreachable.
    code.extend_from_slice(&[
        0x5b, // JUMPDEST
        0x60, 0x01, // PUSH1 1
        0x60, 0x00, // PUSH1 0
        0x55, // SSTORE (unguarded privileged-looking write)
        0x00, // STOP
    ]);
    let report = analyze(&code);
    assert!(
        report.findings.is_empty(),
        "unreachable dead block produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn unreachable_dispatcher_selector_spoof_ignored() {
    let mut code = build_plain_erc20();
    // Dead selector comparison after final REVERT, not reachable from pc 0.
    code.extend_from_slice(&[
        0x5b, // JUMPDEST
        0x80, // DUP1
        0x63, 0xc6, 0x9c, 0x09, 0xcf, // PUSH4 setAddressFrozen
        0x14, // EQ
        0x61, 0x00, 0x00, // PUSH2 0
        0x57, // JUMPI
        0x00, // STOP
    ]);
    let report = analyze(&code);
    assert!(
        !report
            .selectors_analyzed
            .contains(&selector_hex(SEL_SET_ADDRESS_FROZEN))
    );
    assert!(
        report.findings.is_empty(),
        "unreachable selector spoof produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn malformed_and_truncated_bytecode_no_panic() {
    for code in [
        vec![],
        vec![0x60],
        vec![0x63, 0xaa, 0xbb],
        vec![0x7f, 0x01, 0x02],
        vec![0x5b, 0x5b, 0xfd],
        vec![0xff, 0xff, 0xff, 0xff, 0x00, 0x60, 0xaa],
    ] {
        let report = analyze(&code);
        assert_eq!(report.schema_version, 1);
    }
}

fn build_large_reachable_24kib() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_const(0);
    a.op(0x35);
    a.push_const(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector4(SEL_TRANSFER);
    a.op(0x14);
    a.push_label("big");
    a.op(0x57);
    a.push_const(0);
    a.op(0x80);
    a.op(0xfd);
    a.label("big");
    a.op(0x5b);
    let mut block = 0usize;
    while a.pc() < 24 * 1024 {
        for _ in 0..16 {
            a.push_const(1);
            a.op(0x80); // DUP1
            a.op(0x01); // ADD
            a.op(0x50); // POP
        }
        block += 1;
        let next = format!("b{block}");
        a.push_label(&next);
        a.op(0x56); // JUMP
        a.label(&next);
        a.op(0x5b); // JUMPDEST
    }
    a.op(0x00);
    a.finish()
}

#[test]
fn adversarial_24kib_dead_code_latency_under_one_second() {
    let mut code = build_plain_erc20();
    let start_len = code.len();
    while code.len() < start_len + 24 * 1024 {
        code.extend_from_slice(&[0x60, 0x01, 0x80, 0x01, 0x50]);
    }
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(report.findings.is_empty());
    assert!(code.len() >= 24 * 1024);
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB dead-code analysis took {:?}",
        elapsed
    );
}

#[test]
fn adversarial_24kib_reachable_chain_latency_under_one_second() {
    let code = build_large_reachable_24kib();
    assert!(code.len() >= 24 * 1024, "code len = {}", code.len());
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        report
            .selectors_analyzed
            .contains(&selector_hex(SEL_TRANSFER))
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB reachable-chain analysis took {:?}",
        elapsed
    );
}

#[test]
fn partial_frozen_balance_only_check_bypass_high() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::BalanceOnly;
    cfg.transfer_from_partial = PartialMode::BalanceOnly;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER
    ));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn compliance_call_via_call_missing_return_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.call_via_call = true;
    cfg.transfer_call = CallMode::MissingRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("return_bool"));
}

// ---------------------------------------------------------------------------
// Adversarial red-team regression suite
// ---------------------------------------------------------------------------

#[test]
fn freeze_bypass_transfer_from_checks_spender_not_from_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    // transferFrom checks only isFrozen[msg.sender] (the spender), skipping
    // both isFrozen[from] (calldataload(0x04)) and isFrozen[to].
    cfg.transfer_from_freeze_keys = Some(vec![KeyExpr::Caller]);
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn freeze_bypass_transfer_checks_sender_not_recipient_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    // transfer checks only isFrozen[msg.sender] and skips isFrozen[to].
    cfg.transfer_freeze_keys = Some(vec![KeyExpr::Caller]);
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn freeze_bypass_packed_and1_flag_clean_control() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_freeze = GuardMode::PackedAnd;
    cfg.transfer_from_freeze = GuardMode::PackedAnd;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "packed isFrozen & 1 guards produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn freeze_bypass_packed_shr_and1_flag_clean_control() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_freeze = GuardMode::PackedShrAnd;
    cfg.transfer_from_freeze = GuardMode::PackedShrAnd;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "packed (isFrozen >> 8) & 1 guards produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn freeze_bypass_packed_shr_and1_flag_missing_on_transfer_from_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.transfer_freeze = GuardMode::PackedShrAnd;
    cfg.transfer_from_freeze = GuardMode::Missing;
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER_FROM
    ));
    assert!(!has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn auth_partial_protection_guarded_freeze_unguarded_forced_transfer() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::ForcedTransfer,
            auth: AuthMode::Missing,
        },
    ];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_FORCED_TRANSFER
    ));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn auth_partial_protection_guarded_freeze_unguarded_freeze_partial() {
    let mut cfg = config_with_partial_surface();
    cfg.privileged = vec![
        PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleMapping,
        },
        PrivSpec {
            func: PrivFn::FreezePartialTokens,
            auth: AuthMode::Missing,
        },
    ];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_FREEZE_PARTIAL_TOKENS
    ));
    assert!(!has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn auth_origin_phishing_mixed_with_owner_branch_rejected_critical() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OriginOrOwner,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "UnauthenticatedFreezeOrForcedTransferSeizure",
        SEL_SET_ADDRESS_FROZEN
    ));
}

#[test]
fn auth_role_hash_mapping_accepted_clean_solidity_and_vyper() {
    for order in [MapOrder::Solidity, MapOrder::Vyper] {
        let mut cfg = config_with_valid_freeze_surface();
        cfg.map_order = order;
        cfg.privileged = vec![PrivSpec {
            func: PrivFn::SetAddressFrozen,
            auth: AuthMode::RoleHash,
        }];
        let report = analyze(&build_token(&cfg));
        assert!(
            report.findings.is_empty(),
            "role-hash auth ({order:?}) produced FPs: {:?}",
            report.findings
        );
    }
}

#[test]
fn auth_push18_leading_zero_owner_const_accepted_clean() {
    let mut cfg = config_with_valid_freeze_surface();
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::OwnerConst18,
    }];
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "PUSH18 owner constant produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn partial_frozen_valid_gt_of_sub_form_clean_control() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidSubGt;
    cfg.transfer_from_partial = PartialMode::ValidSubGt;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "GT(amount, balance - frozenTokens) produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn partial_frozen_valid_gt_of_add_form_clean_control() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidAddGt;
    cfg.transfer_from_partial = PartialMode::ValidAddGt;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "GT(frozenTokens + amount, balance) produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn partial_frozen_full_freeze_only_with_getter_no_false_positive() {
    let mut cfg = base_config();
    cfg.include_is_frozen = true;
    cfg.include_get_frozen_tokens = true;
    cfg.privileged = vec![PrivSpec {
        func: PrivFn::SetAddressFrozen,
        auth: AuthMode::RoleMapping,
    }];
    cfg.transfer_freeze = GuardMode::Valid;
    cfg.transfer_from_freeze = GuardMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "full-freeze-only token with getFrozenTokens getter produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn partial_frozen_wrong_account_key_bypass_high() {
    let mut cfg = config_with_partial_surface();
    cfg.transfer_partial = PartialMode::ValidSub;
    cfg.transfer_from_partial = PartialMode::ValidSub;
    // transfer checks balance/frozen of the recipient instead of msg.sender;
    // transferFrom checks the spender instead of calldataload(0x04).
    cfg.transfer_partial_key = Some(KeyExpr::Arg(0));
    cfg.transfer_from_partial_key = Some(KeyExpr::Caller);
    let report = analyze(&build_token(&cfg));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER
    ));
    assert!(has_finding(
        &report,
        "FrozenPartialTokensUnderflowOrBypass",
        SEL_TRANSFER_FROM
    ));
}

#[test]
fn vyper_mapping_order_partial_frozen_valid_forms_clean_control() {
    let mut cfg = config_with_partial_surface();
    cfg.map_order = MapOrder::Vyper;
    cfg.transfer_partial = PartialMode::ValidAddGt;
    cfg.transfer_from_partial = PartialMode::ValidSubGt;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "Vyper-order partial-frozen forms produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn compliance_call_via_returndatacopy_valid_clean_control() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.ret_via_copy = true;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "RETURNDATACOPY + MLOAD checked compliance call produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn compliance_call_via_returndatacopy_missing_return_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.ret_via_copy = true;
    cfg.transfer_call = CallMode::MissingRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("return_bool"));
    // An unchecked compliance return also bypasses KYC verification.
    assert!(has_finding(
        &report,
        "FrozenOrUnverifiedTransferBypass",
        SEL_TRANSFER
    ));
}

#[test]
fn compliance_call_via_returndatacopy_inverted_return_polarity_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.ret_via_copy = true;
    cfg.transfer_call = CallMode::InvertedRet;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("inverted"));
}

#[test]
fn compliance_call_success_only_check_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.transfer_call = CallMode::SuccessOnly;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("returndatasize"));
    assert!(fs[0].reason.contains("return_bool"));
    assert!(!fs[0].reason.contains("call_success_missing"));
}

#[test]
fn compliance_call_mutable_call_without_lock_high() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.call_via_call = true;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    let fs = findings_for(
        &report,
        "ComplianceModuleCallUncheckedOrMutable",
        SEL_TRANSFER,
    );
    assert!(!fs.is_empty());
    assert!(fs[0].reason.contains("mutable_call_without_lock"));
}

#[test]
fn compliance_call_mutable_call_with_reentrancy_lock_clean_control() {
    let mut cfg = base_config();
    cfg.include_is_verified = true;
    cfg.include_can_transfer = true;
    cfg.call_selector = SEL_CAN_TRANSFER;
    cfg.call_via_call = true;
    cfg.call_lock = true;
    cfg.transfer_call = CallMode::Valid;
    cfg.transfer_from_call = CallMode::Valid;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "locked mutable compliance call produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn locked_mutable_compliance_call_in_full_trex_clean_control() {
    let mut cfg = trex_clean_config(MapOrder::Solidity);
    cfg.call_via_call = true;
    cfg.call_lock = true;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "locked mutable compliance call in clean T-REX produced FPs: {:?}",
        report.findings
    );
}

#[test]
fn compliance_call_vyper_order_returndatacopy_clean_control() {
    let mut cfg = trex_clean_config(MapOrder::Vyper);
    cfg.ret_via_copy = true;
    let report = analyze(&build_token(&cfg));
    assert!(
        report.findings.is_empty(),
        "Vyper-order RETURNDATACOPY compliance call produced FPs: {:?}",
        report.findings
    );
}
