//! Offline Stage-3 Solidity interface synthesizer & ABI signature inferrer research harness.
//!
//! This integration test is intentionally self-contained: it implements reachable-only
//! selector/event/error recovery, per-function parameter/return/mutability inference,
//! selector-collision disambiguation, a deterministic Solidity `interface IRecovered`
//! emitter, a strict recursive-descent interface parser, and JSON telemetry without
//! modifying `src/`.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Hashing helpers
// ---------------------------------------------------------------------------

fn keccak_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn keccak_hex(data: &[u8]) -> String {
    format!("0x{}", hex::encode(keccak_bytes(data)))
}

fn signature_selector(signature: &str) -> [u8; 4] {
    let h = keccak_bytes(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn signature_topic(signature: &str) -> [u8; 32] {
    keccak_bytes(signature.as_bytes())
}

fn hex4(sel: [u8; 4]) -> String {
    hex::encode(sel)
}

fn hex32(word: [u8; 32]) -> String {
    hex::encode(word)
}

// ---------------------------------------------------------------------------
// Solidity ABI type model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SolType {
    Address,
    Bool,
    Uint(u16),
    Int(u16),
    BytesN(u8),
    Bytes,
    String,
    UintArray,
}

impl SolType {
    fn canonical(&self) -> String {
        match self {
            SolType::Address => "address".to_string(),
            SolType::Bool => "bool".to_string(),
            SolType::Uint(n) => format!("uint{n}"),
            SolType::Int(n) => format!("int{n}"),
            SolType::BytesN(n) => format!("bytes{n}"),
            SolType::Bytes => "bytes".to_string(),
            SolType::String => "string".to_string(),
            SolType::UintArray => "uint256[]".to_string(),
        }
    }

    fn is_dynamic(&self) -> bool {
        matches!(self, SolType::Bytes | SolType::String | SolType::UintArray)
    }

    fn is_static_word(&self) -> bool {
        !self.is_dynamic()
    }

    fn parse(text: &str) -> Option<Self> {
        let t = text.trim();
        if t == "address" {
            return Some(SolType::Address);
        }
        if t == "bool" {
            return Some(SolType::Bool);
        }
        if t == "bytes" {
            return Some(SolType::Bytes);
        }
        if t == "string" {
            return Some(SolType::String);
        }
        if t == "uint256[]" {
            return Some(SolType::UintArray);
        }
        if let Some(rest) = t.strip_prefix("uint") {
            let n: u16 = rest.parse().ok()?;
            if (8..=256).contains(&n) && n.is_multiple_of(8) {
                return Some(SolType::Uint(n));
            }
            return None;
        }
        if let Some(rest) = t.strip_prefix("int") {
            let n: u16 = rest.parse().ok()?;
            if (8..=256).contains(&n) && n.is_multiple_of(8) {
                return Some(SolType::Int(n));
            }
            return None;
        }
        if let Some(rest) = t.strip_prefix("bytes") {
            let n: u8 = rest.parse().ok()?;
            if (1..=32).contains(&n) {
                return Some(SolType::BytesN(n));
            }
            return None;
        }
        None
    }
}

impl Serialize for SolType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mutability {
    Pure,
    View,
    Nonpayable,
    Payable,
}

impl Mutability {
    fn solidity_clause(self) -> &'static str {
        match self {
            Mutability::Pure => " pure",
            Mutability::View => " view",
            Mutability::Nonpayable => "",
            Mutability::Payable => " payable",
        }
    }
}

// ---------------------------------------------------------------------------
// Known-signature dictionary (self-contained; verified by Keccak in tests)
// ---------------------------------------------------------------------------

const KNOWN_FN_SIGS: &[(&str, Mutability, &str)] = &[
    // ERC-20
    ("totalSupply()", Mutability::View, "uint256"),
    ("balanceOf(address)", Mutability::View, "uint256"),
    ("allowance(address,address)", Mutability::View, "uint256"),
    ("transfer(address,uint256)", Mutability::Nonpayable, "bool"),
    ("approve(address,uint256)", Mutability::Nonpayable, "bool"),
    (
        "transferFrom(address,address,uint256)",
        Mutability::Nonpayable,
        "bool",
    ),
    ("name()", Mutability::View, "string"),
    ("symbol()", Mutability::View, "string"),
    ("decimals()", Mutability::View, "uint8"),
    // Known 4-byte collisions.
    ("many_msg_babbage(bytes1)", Mutability::Nonpayable, ""),
    ("gasprice_bit_ether(int128)", Mutability::View, "uint256"),
    // ERC-4626
    ("asset()", Mutability::View, "address"),
    ("totalAssets()", Mutability::View, "uint256"),
    ("convertToShares(uint256)", Mutability::View, "uint256"),
    ("convertToAssets(uint256)", Mutability::View, "uint256"),
    ("maxDeposit(address)", Mutability::View, "uint256"),
    ("previewDeposit(uint256)", Mutability::View, "uint256"),
    (
        "deposit(uint256,address)",
        Mutability::Nonpayable,
        "uint256",
    ),
    ("mint(uint256,address)", Mutability::Nonpayable, "uint256"),
    (
        "withdraw(uint256,address,address)",
        Mutability::Nonpayable,
        "uint256",
    ),
    (
        "redeem(uint256,address,address)",
        Mutability::Nonpayable,
        "uint256",
    ),
    ("withdraw(uint256)", Mutability::Nonpayable, ""),
    // ERC-721
    ("ownerOf(uint256)", Mutability::View, "address"),
    (
        "safeTransferFrom(address,address,uint256)",
        Mutability::Nonpayable,
        "",
    ),
    ("getApproved(uint256)", Mutability::View, "address"),
    (
        "setApprovalForAll(address,bool)",
        Mutability::Nonpayable,
        "",
    ),
    (
        "isApprovedForAll(address,address)",
        Mutability::View,
        "bool",
    ),
    ("tokenURI(uint256)", Mutability::View, "string"),
    // Ownable / payable vault
    ("owner()", Mutability::View, "address"),
    ("transferOwnership(address)", Mutability::Nonpayable, ""),
    ("renounceOwnership()", Mutability::Nonpayable, ""),
    ("deposit()", Mutability::Payable, ""),
    ("sweep(address)", Mutability::Nonpayable, ""),
    // Pure math library
    ("add(uint256,uint256)", Mutability::Pure, "uint256"),
    (
        "mulDiv(uint256,uint256,uint256)",
        Mutability::Pure,
        "uint256",
    ),
    ("sqrt(uint256)", Mutability::Pure, "uint256"),
    ("abs(int256)", Mutability::Pure, "int256"),
    ("max(uint256,uint256)", Mutability::Pure, "uint256"),
    // Bytes/string/dynamic-array signatures
    ("hash(bytes32)", Mutability::Pure, "bytes32"),
    ("setWord(bytes32)", Mutability::Nonpayable, ""),
    ("sum(uint256[])", Mutability::Pure, "uint256"),
    ("setMany(uint256[])", Mutability::Nonpayable, ""),
    ("echo(bytes)", Mutability::Pure, "bytes"),
    ("getData(bytes)", Mutability::View, "bytes"),
    ("setName(string)", Mutability::Nonpayable, ""),
    ("getString()", Mutability::View, "string"),
    (
        "tupleOf(address,uint256)",
        Mutability::View,
        "address,uint256",
    ),
    ("getReserves()", Mutability::View, "uint256,uint256"),
];

#[derive(Debug, Clone)]
struct FnCandidate {
    signature: String,
    name: String,
    params: Vec<SolType>,
    returns: Vec<SolType>,
    mutability: Mutability,
    selector: [u8; 4],
}

fn split_type_list(text: &str) -> Vec<SolType> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    text.split(',')
        .map(|part| SolType::parse(part).expect("valid built-in signature type"))
        .collect()
}

fn build_fn_candidates() -> Vec<FnCandidate> {
    KNOWN_FN_SIGS
        .iter()
        .map(|(sig, mutability, returns)| {
            let (name, rest) = sig.split_once('(').expect("signature has paren");
            let params_text = rest.strip_suffix(')').expect("signature closes paren");
            FnCandidate {
                signature: (*sig).to_string(),
                name: name.to_string(),
                params: split_type_list(params_text),
                returns: split_type_list(returns),
                mutability: *mutability,
                selector: signature_selector(sig),
            }
        })
        .collect()
}

static FN_CANDIDATES: LazyLock<Vec<FnCandidate>> = LazyLock::new(build_fn_candidates);

const KNOWN_EVENT_SIGS: &[(&str, &[usize])] = &[
    ("Transfer(address,address,uint256)", &[0, 1]),
    ("Approval(address,address,uint256)", &[0, 1]),
    ("ApprovalForAll(address,address,bool)", &[0, 1]),
    ("Deposit(address,address,uint256,uint256)", &[0, 1]),
    (
        "Withdraw(address,address,address,uint256,uint256)",
        &[0, 1, 2],
    ),
    ("Minted(address,uint256)", &[0]),
    ("Burned(address,uint256)", &[0]),
    ("OwnershipTransferred(address,address)", &[0, 1]),
    ("Paused(address)", &[]),
    ("Unpaused(address)", &[]),
];

#[derive(Debug, Clone)]
struct EventCandidate {
    signature: String,
    name: String,
    types: Vec<SolType>,
    indexed: Vec<usize>,
    topic0: [u8; 32],
}

fn build_event_candidates() -> Vec<EventCandidate> {
    KNOWN_EVENT_SIGS
        .iter()
        .map(|(sig, indexed)| {
            let (name, rest) = sig.split_once('(').expect("event signature has paren");
            let params_text = rest
                .strip_suffix(')')
                .expect("event signature closes paren");
            EventCandidate {
                signature: (*sig).to_string(),
                name: name.to_string(),
                types: split_type_list(params_text),
                indexed: indexed.to_vec(),
                topic0: signature_topic(sig),
            }
        })
        .collect()
}

static EVENT_CANDIDATES: LazyLock<Vec<EventCandidate>> = LazyLock::new(build_event_candidates);

const KNOWN_ERROR_SIGS: &[&str] = &[
    "Unauthorized(address)",
    "InsufficientBalance(uint256,uint256)",
    "InsufficientAllowance(uint256,uint256)",
    "ZeroAddress()",
    "MathOverflow()",
    "InvalidInput(bytes32)",
    "NotOwner(address)",
    "DeadlineExpired()",
];

#[derive(Debug, Clone)]
struct ErrorCandidate {
    signature: String,
    name: String,
    params: Vec<SolType>,
    selector: [u8; 4],
}

fn build_error_candidates() -> Vec<ErrorCandidate> {
    KNOWN_ERROR_SIGS
        .iter()
        .map(|sig| {
            let (name, rest) = sig.split_once('(').expect("error signature has paren");
            let params_text = rest
                .strip_suffix(')')
                .expect("error signature closes paren");
            ErrorCandidate {
                signature: (*sig).to_string(),
                name: name.to_string(),
                params: split_type_list(params_text),
                selector: signature_selector(sig),
            }
        })
        .collect()
}

static ERROR_CANDIDATES: LazyLock<Vec<ErrorCandidate>> = LazyLock::new(build_error_candidates);

const BUILTIN_ERROR_STRING: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
const BUILTIN_PANIC: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

/// Hard upper bound on inferred ABI words to keep adversarial calldata offsets/sizes bounded.
const MAX_ABI_WORDS: usize = 256;

/// Hard upper bound on return-tuple words to avoid huge allocations from malformed RETURN sizes.
const MAX_RETURN_WORDS: usize = 256;

// ---------------------------------------------------------------------------
// 256-bit word helpers
// ---------------------------------------------------------------------------

fn word_from_immediate(imm: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(imm.len());
    let take = imm.len().min(32);
    out[start..start + take].copy_from_slice(&imm[imm.len() - take..]);
    out
}

fn word_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn word_to_u64(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(buf))
}

fn word_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_bitand(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_shl(v: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src_idx = i + byte_shift;
        if src_idx >= 32 {
            continue;
        }
        let hi = (v[src_idx] as u16) << bit_shift;
        let lo = if bit_shift == 0 {
            0
        } else if src_idx + 1 < 32 {
            (v[src_idx + 1] as u16) >> (8 - bit_shift)
        } else {
            0
        };
        *slot = (hi | lo) as u8;
    }
    out
}

fn word_shr(v: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if i < byte_shift {
            continue;
        }
        let src_idx = i - byte_shift;
        let hi = (v[src_idx] as u16) >> bit_shift;
        let lo = if bit_shift == 0 {
            0
        } else if src_idx > 0 {
            (v[src_idx - 1] as u16) << (8 - bit_shift)
        } else {
            0
        };
        *slot = (hi | lo) as u8;
    }
    out
}

/// If `word` is a contiguous low-bit mask `2^bits - 1`, return the number of set bits.
fn contiguous_low_mask(word: &[u8; 32]) -> Option<u16> {
    let mut bits: u16 = 0;
    let mut idx = 32usize;
    while idx > 0 {
        idx -= 1;
        let b = word[idx];
        if b == 0xff {
            bits += 8;
            if bits == 256 {
                return Some(256);
            }
            continue;
        }
        let ones = b.trailing_ones() as u16;
        let expected = ((1u16 << ones) - 1) as u8;
        if b != expected {
            return None;
        }
        bits += ones;
        for &more in &word[..idx] {
            if more != 0 {
                return None;
            }
        }
        return if bits == 0 { None } else { Some(bits) };
    }
    Some(bits)
}

fn type_from_mask(word: &[u8; 32]) -> Option<SolType> {
    let bits = contiguous_low_mask(word)?;
    if bits == 256 {
        return None;
    }
    if bits == 160 {
        return Some(SolType::Address);
    }
    if bits == 1 {
        return Some(SolType::Bool);
    }
    if (8..=248).contains(&bits) && bits % 8 == 0 {
        return Some(SolType::Uint(bits));
    }
    None
}

// ---------------------------------------------------------------------------
// Abstract stack/memory expressions for body analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    CalldataSlot(usize),
    CalldataPtr { slot: usize, extra: u64 },
    CalldataDynLen(usize),
    CalldataDynElem { slot: usize },
    CallDataSize,
    CallValue,
    IsZero(Box<Expr>),
    Typed { ty: SolType, inner: Box<Expr> },
    DynamicSize,
    MemLoad(u64),
    Hash,
    Unknown,
}

impl Expr {
    fn typed(ty: SolType) -> Self {
        Expr::Typed {
            ty,
            inner: Box::new(Expr::Unknown),
        }
    }
}

fn expr_const(expr: &Expr) -> Option<[u8; 32]> {
    match expr {
        Expr::Const(w) => Some(*w),
        Expr::Typed { inner, .. } => expr_const(inner),
        _ => None,
    }
}

fn expr_u64(expr: &Expr) -> Option<u64> {
    expr_const(expr).and_then(|w| word_to_u64(&w))
}

#[derive(Debug, Clone, Default)]
struct ParamHint {
    explicit: Option<SolType>,
    dynamic: bool,
    array_evidence: bool,
    used: bool,
}

impl ParamHint {
    fn mark_explicit(&mut self, ty: SolType) {
        self.used = true;
        if self.explicit.is_none() {
            self.explicit = Some(ty);
        }
    }

    fn mark_dynamic(&mut self) {
        self.used = true;
        self.dynamic = true;
    }

    fn mark_array(&mut self) {
        self.used = true;
        self.dynamic = true;
        self.array_evidence = true;
    }
}

#[derive(Debug, Clone)]
struct InferredType {
    ty: SolType,
    explicit: bool,
    dynamic_generic: bool,
}

impl InferredType {
    fn explicit(ty: SolType) -> Self {
        InferredType {
            ty,
            explicit: true,
            dynamic_generic: false,
        }
    }

    fn implicit_word() -> Self {
        InferredType {
            ty: SolType::Uint(256),
            explicit: false,
            dynamic_generic: false,
        }
    }

    fn generic_dynamic() -> Self {
        InferredType {
            ty: SolType::Bytes,
            explicit: false,
            dynamic_generic: true,
        }
    }
}

#[derive(Debug, Clone)]
struct EventObs {
    topic0: [u8; 32],
    log_arity: u8,
    data_words: Option<u8>,
}

#[derive(Debug, Default)]
struct SimData {
    hints: BTreeMap<usize, ParamHint>,
    events: BTreeMap<[u8; 32], EventObs>,
    errors: BTreeSet<[u8; 4]>,
    returns: Option<Vec<InferredType>>,
    calldata_min_bytes: usize,
}

impl SimData {
    fn hint_mut(&mut self, slot: usize) -> &mut ParamHint {
        self.hints.entry(slot).or_default()
    }

    fn mark_slot_explicit(&mut self, slot: usize, ty: SolType) {
        self.hint_mut(slot).mark_explicit(ty);
    }

    fn record_return(&mut self, ret: Vec<InferredType>) {
        let replace = match &self.returns {
            None => true,
            Some(existing) => {
                let existing_dyn = existing
                    .iter()
                    .any(|t| t.dynamic_generic || t.ty.is_dynamic());
                let new_dyn = ret.iter().any(|t| t.dynamic_generic || t.ty.is_dynamic());
                if new_dyn != existing_dyn {
                    new_dyn
                } else if ret.len() != existing.len() {
                    ret.len() > existing.len()
                } else {
                    // Deterministic tie-break by canonical type vector.
                    let a: Vec<String> = ret.iter().map(|t| t.ty.canonical()).collect();
                    let b: Vec<String> = existing.iter().map(|t| t.ty.canonical()).collect();
                    a < b
                }
            }
        };
        if replace {
            self.returns = Some(ret);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SymState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
}

impl SymState {
    fn pop(&mut self) -> Expr {
        self.stack.pop().unwrap_or(Expr::Unknown)
    }

    fn push(&mut self, e: Expr) {
        self.stack.push(e);
    }

    fn store_mem(&mut self, offset: u64, value: Expr) {
        if self.mem.len() >= 1024 && !self.mem.contains_key(&offset) {
            return;
        }
        self.mem.insert(offset, value);
    }

    fn dup(&mut self, depth: usize) {
        let len = self.stack.len();
        if len > depth {
            let v = self.stack[len - 1 - depth].clone();
            self.stack.push(v);
        } else {
            self.stack.push(Expr::Unknown);
        }
    }

    fn swap(&mut self, depth: usize) {
        let len = self.stack.len();
        if len > depth {
            self.stack.swap(len - 1, len - 1 - depth);
        }
    }
}

fn mark_from_expr(expr: &Expr, data: &mut SimData, ty: SolType) {
    match expr {
        Expr::CalldataSlot(slot) => data.mark_slot_explicit(*slot, ty),
        Expr::Typed { inner, .. } => mark_from_expr(inner, data, ty),
        _ => {}
    }
}

fn mark_dynamic_from_expr(expr: &Expr, data: &mut SimData) {
    match expr {
        Expr::CalldataSlot(slot) | Expr::CalldataPtr { slot, .. } => {
            data.hint_mut(*slot).mark_dynamic();
        }
        Expr::Typed { inner, .. } => mark_dynamic_from_expr(inner, data),
        _ => {}
    }
}

fn mark_array_evidence(expr: &Expr, data: &mut SimData) {
    match expr {
        Expr::CalldataDynElem { slot } | Expr::CalldataDynLen(slot) => {
            data.hint_mut(*slot).mark_array();
        }
        Expr::Typed { inner, .. } => mark_array_evidence(inner, data),
        _ => {}
    }
}

fn infer_expr_type(expr: &Expr, data: &SimData) -> Option<SolType> {
    match expr {
        Expr::Typed { ty, .. } => Some(ty.clone()),
        Expr::CalldataSlot(slot) => data
            .hints
            .get(slot)
            .and_then(|h| h.explicit.clone())
            .or(Some(SolType::Uint(256))),
        Expr::CalldataDynElem { .. } | Expr::CalldataDynLen(_) => Some(SolType::Uint(256)),
        Expr::CallDataSize | Expr::CallValue => Some(SolType::Uint(256)),
        Expr::IsZero(_) => Some(SolType::Bool),
        Expr::Hash => Some(SolType::BytesN(32)),
        Expr::Const(_) => Some(SolType::Uint(256)),
        Expr::DynamicSize | Expr::MemLoad(_) | Expr::CalldataPtr { .. } | Expr::Unknown => None,
    }
}

fn add_calldata_min(data: &mut SimData, expr: &Expr) {
    if let Some(v) = expr_u64(expr) {
        let max_needed = 4 + 32 * MAX_ABI_WORDS;
        if let Ok(needed) = usize::try_from(v)
            && (4..=max_needed).contains(&needed)
        {
            data.calldata_min_bytes = data.calldata_min_bytes.max(needed);
        }
    }
}

fn combine_add(a: Expr, b: Expr, data: &mut SimData) -> Expr {
    if matches!(a, Expr::CallDataSize) || matches!(b, Expr::CallDataSize) {
        let other = if matches!(a, Expr::CallDataSize) {
            &b
        } else {
            &a
        };
        if expr_u64(other).is_some() {
            return Expr::DynamicSize;
        }
        return Expr::Unknown;
    }
    if matches!(a, Expr::CalldataDynLen(_))
        || matches!(b, Expr::CalldataDynLen(_))
        || matches!(a, Expr::DynamicSize)
        || matches!(b, Expr::DynamicSize)
    {
        return Expr::DynamicSize;
    }
    if matches!(a, Expr::CalldataDynElem { .. }) || matches!(b, Expr::CalldataDynElem { .. }) {
        mark_array_evidence(&a, data);
        mark_array_evidence(&b, data);
        return Expr::typed(SolType::Uint(256));
    }
    if let (Expr::CalldataSlot(slot), Some(c)) = (&a, expr_u64(&b))
        && c == 4
    {
        data.hint_mut(*slot).mark_dynamic();
        return Expr::CalldataPtr {
            slot: *slot,
            extra: 0,
        };
    }
    if let (Expr::CalldataSlot(slot), Some(c)) = (&b, expr_u64(&a))
        && c == 4
    {
        data.hint_mut(*slot).mark_dynamic();
        return Expr::CalldataPtr {
            slot: *slot,
            extra: 0,
        };
    }
    if let (Expr::CalldataPtr { slot, extra }, Some(c)) = (&a, expr_u64(&b)) {
        return Expr::CalldataPtr {
            slot: *slot,
            extra: extra.saturating_add(c),
        };
    }
    if let (Expr::CalldataPtr { slot, extra }, Some(c)) = (&b, expr_u64(&a)) {
        return Expr::CalldataPtr {
            slot: *slot,
            extra: extra.saturating_add(c),
        };
    }
    if let (Some(x), Some(y)) = (expr_u64(&a), expr_u64(&b)) {
        let sum = x.wrapping_add(y);
        if let Some(w) = expr_const(&a)
            && word_to_u64(&w).is_some()
        {
            return Expr::Const(word_from_u64(sum));
        }
    }
    Expr::Unknown
}

fn combine_arith(expr: Expr, data: &mut SimData) -> Expr {
    mark_array_evidence(&expr, data);
    if matches!(expr, Expr::CalldataDynElem { .. } | Expr::CalldataDynLen(_)) {
        return Expr::typed(SolType::Uint(256));
    }
    Expr::Unknown
}

#[allow(clippy::too_many_lines)]
fn exec_block(slice: &[Instruction], state: &mut SymState, data: &mut SimData) {
    for insn in slice {
        let b = insn.opcode.byte;
        match b {
            0x00 => {}
            0x01..=0x0a => {
                let top = state.pop();
                let second = state.pop();
                if b == 0x01 {
                    state.push(combine_add(second, top, data));
                } else if b == 0x03 {
                    // SUB: mark arithmetic evidence but only keep constants when simple.
                    if let (Some(a), Some(c)) = (expr_u64(&second), expr_u64(&top)) {
                        state.push(Expr::Const(word_from_u64(a.wrapping_sub(c))));
                    } else {
                        state.push(combine_arith(second, data));
                    }
                } else if b == 0x04 {
                    // DIV: used by legacy dispatcher selector extraction.
                    if let (Some(a), Some(c)) = (expr_u64(&second), expr_u64(&top)) {
                        state.push(Expr::Const(word_from_u64(a.checked_div(c).unwrap_or(0))));
                    } else {
                        state.push(combine_arith(second, data));
                    }
                } else if let (Some(a), Some(c)) = (expr_u64(&second), expr_u64(&top)) {
                    let value = match b {
                        0x02 => a.wrapping_mul(c),
                        0x05 => a.wrapping_div(c.max(1)),
                        0x06 => a.wrapping_rem(c.max(1)),
                        0x07 => a.wrapping_rem(c.max(1)),
                        0x0a => a.wrapping_pow(c as u32),
                        _ => 0,
                    };
                    state.push(Expr::Const(word_from_u64(value)));
                } else {
                    state.push(combine_arith(second, data));
                }
            }
            0x0b => {
                // SIGNEXTEND: top is byte index, second is value.
                let idx = state.pop();
                let val = state.pop();
                let bits = expr_u64(&idx)
                    .map(|b| ((b.min(31) + 1) * 8) as u16)
                    .unwrap_or(256);
                let ty = SolType::Int(bits.max(8));
                mark_from_expr(&val, data, ty.clone());
                state.push(Expr::typed(ty));
            }
            0x10..=0x13 => {
                let top = state.pop();
                let second = state.pop();
                if matches!(top, Expr::CallDataSize) {
                    add_calldata_min(data, &second);
                }
                if matches!(second, Expr::CallDataSize) {
                    add_calldata_min(data, &top);
                }
                for operand in [&top, &second] {
                    if let Expr::CalldataSlot(slot) = operand {
                        let other = if std::ptr::eq(operand, &top) {
                            &second
                        } else {
                            &top
                        };
                        if expr_u64(other) == Some(1) {
                            data.mark_slot_explicit(*slot, SolType::Bool);
                        }
                    }
                }
                mark_array_evidence(&top, data);
                mark_array_evidence(&second, data);
                let result = match (expr_const(&top), expr_const(&second)) {
                    (Some(a), Some(c)) if matches!(b, 0x10..=0x14) => {
                        let av = word_to_u64(&a).unwrap_or(0);
                        let cv = word_to_u64(&c).unwrap_or(0);
                        let res = match b {
                            0x10 => cv < av,
                            0x11 => cv > av,
                            0x12 => (cv as i64) < (av as i64),
                            0x13 => (cv as i64) > (av as i64),
                            0x14 => av == cv,
                            _ => false,
                        };
                        word_from_u64(u64::from(res))
                    }
                    _ => [0u8; 32],
                };
                state.push(Expr::Typed {
                    ty: SolType::Bool,
                    inner: Box::new(Expr::Const(result)),
                });
            }
            0x14 => {
                let top = state.pop();
                let second = state.pop();
                if matches!(top, Expr::CallDataSize) {
                    add_calldata_min(data, &second);
                }
                if matches!(second, Expr::CallDataSize) {
                    add_calldata_min(data, &top);
                }
                mark_array_evidence(&top, data);
                mark_array_evidence(&second, data);
                let result = match (expr_const(&top), expr_const(&second)) {
                    (Some(a), Some(c)) => {
                        let equal = word_to_u64(&a)
                            .zip(word_to_u64(&c))
                            .is_some_and(|(x, y)| x == y)
                            || (word_is_zero(&a) && word_is_zero(&c));
                        word_from_u64(u64::from(equal))
                    }
                    _ => [0u8; 32],
                };
                state.push(Expr::Typed {
                    ty: SolType::Bool,
                    inner: Box::new(Expr::Const(result)),
                });
            }
            0x15 => {
                let a = state.pop();
                match a {
                    Expr::Const(w) => {
                        state.push(Expr::Const(word_from_u64(u64::from(word_is_zero(&w)))));
                    }
                    Expr::IsZero(inner) => {
                        mark_from_expr(&inner, data, SolType::Bool);
                        state.push(Expr::Typed {
                            ty: SolType::Bool,
                            inner: Box::new(Expr::IsZero(inner)),
                        });
                    }
                    Expr::Typed { inner, .. } if expr_const(&inner).is_some() => {
                        let is_zero = expr_const(&inner).is_some_and(|w| word_is_zero(&w));
                        state.push(Expr::Typed {
                            ty: SolType::Bool,
                            inner: Box::new(Expr::Const(word_from_u64(u64::from(is_zero)))),
                        });
                    }
                    other => state.push(Expr::IsZero(Box::new(other))),
                }
            }
            0x16 => {
                // AND
                let top = state.pop();
                let second = state.pop();
                let mask_expr = expr_const(&top);
                let mask_ty = mask_expr.and_then(|w| type_from_mask(&w));
                if let (Some(mask), Some(a)) = (mask_expr, expr_const(&second)) {
                    state.push(Expr::Const(word_bitand(&a, &mask)));
                    continue;
                }
                if let Some(ty) = mask_ty {
                    let target = if mask_expr.is_some() { &second } else { &top };
                    mark_from_expr(target, data, ty.clone());
                    state.push(Expr::Typed {
                        ty,
                        inner: Box::new(target.clone()),
                    });
                } else if mask_expr.is_some() {
                    state.push(second);
                } else if expr_const(&top).is_some() {
                    state.push(top);
                } else {
                    state.push(Expr::Unknown);
                }
            }
            0x17..=0x19 => {
                let top = state.pop();
                let second = state.pop();
                if let (Some(a), Some(c)) = (expr_const(&second), expr_const(&top)) {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = match b {
                            0x17 => a[i] | c[i],
                            0x18 => a[i] ^ c[i],
                            _ => !a[i],
                        };
                    }
                    state.push(Expr::Const(out));
                } else {
                    state.push(Expr::Unknown);
                }
            }
            0x1a => {
                // BYTE(index, word): marks a loaded word as bytes32 evidence.
                let idx = state.pop();
                let value = state.pop();
                mark_from_expr(&value, data, SolType::BytesN(32));
                if let (Some(i), Some(w)) = (expr_u64(&idx), expr_const(&value)) {
                    let byte = if (i as usize) < 32 { w[i as usize] } else { 0 };
                    state.push(Expr::Const(word_from_u64(u64::from(byte))));
                } else {
                    state.push(Expr::typed(SolType::Uint(8)));
                }
            }
            0x1b => {
                let shift = state.pop();
                let value = state.pop();
                if let (Some(s), Some(w)) = (expr_u64(&shift), expr_const(&value)) {
                    state.push(Expr::Const(word_shl(&w, s)));
                } else if let Expr::Const(w) = &value
                    && let Some(s) = expr_u64(&shift)
                {
                    state.push(Expr::Const(word_shl(w, s)));
                } else {
                    state.push(Expr::Unknown);
                }
            }
            0x1c => {
                let shift = state.pop();
                let value = state.pop();
                if let (Some(s), Some(w)) = (expr_u64(&shift), expr_const(&value)) {
                    state.push(Expr::Const(word_shr(&w, s)));
                } else {
                    state.push(Expr::Unknown);
                }
            }
            0x1d => {
                // SAR
                let shift = state.pop();
                let value = state.pop();
                mark_from_expr(&value, data, SolType::Int(256));
                if let (Some(s), Some(w)) = (expr_u64(&shift), expr_const(&value)) {
                    state.push(Expr::Const(word_shr(&w, s)));
                } else {
                    state.push(Expr::typed(SolType::Int(256)));
                }
            }
            0x20 => {
                // KECCAK256(offset, size)
                let _size = state.pop();
                let _offset = state.pop();
                state.push(Expr::Hash);
            }
            0x30 => state.push(Expr::typed(SolType::Address)),
            0x31 => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::Uint(256)));
            }
            0x32 | 0x33 => state.push(Expr::typed(SolType::Address)),
            0x34 => state.push(Expr::CallValue),
            0x35 => {
                // CALLDATALOAD
                let off = state.pop();
                match off {
                    Expr::Const(w) => {
                        let v = word_to_u64(&w).unwrap_or(u64::MAX);
                        if v >= 4
                            && (v - 4).is_multiple_of(32)
                            && ((v - 4) / 32) < MAX_ABI_WORDS as u64
                        {
                            let slot = ((v - 4) / 32) as usize;
                            data.hint_mut(slot).used = true;
                            state.push(Expr::CalldataSlot(slot));
                        } else {
                            state.push(Expr::Unknown);
                        }
                    }
                    Expr::CalldataPtr { slot, extra } => {
                        data.hint_mut(slot).mark_dynamic();
                        if extra == 0 {
                            state.push(Expr::CalldataDynLen(slot));
                        } else {
                            state.push(Expr::CalldataDynElem { slot });
                        }
                    }
                    other => {
                        mark_dynamic_from_expr(&other, data);
                        state.push(Expr::Unknown);
                    }
                }
            }
            0x36 => state.push(Expr::CallDataSize),
            0x37 => {
                for _ in 0..3 {
                    state.pop();
                }
            }
            0x38 => state.push(Expr::typed(SolType::Uint(256))),
            0x39 => {
                for _ in 0..3 {
                    state.pop();
                }
            }
            0x3a => state.push(Expr::typed(SolType::Uint(256))),
            0x3b => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::Uint(256)));
            }
            0x3c => {
                for _ in 0..4 {
                    state.pop();
                }
            }
            0x3d => state.push(Expr::typed(SolType::Uint(256))),
            0x3e => {
                for _ in 0..3 {
                    state.pop();
                }
            }
            0x3f => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::BytesN(32)));
            }
            0x40 => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::BytesN(32)));
            }
            0x41 | 0x42 | 0x43 | 0x44 | 0x45 | 0x46 | 0x47 | 0x48 | 0x4a => {
                state.push(Expr::typed(SolType::Uint(256)));
            }
            0x49 => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::BytesN(32)));
            }
            0x50 => {
                let _ = state.pop();
            }
            0x51 => {
                // MLOAD
                let off = state.pop();
                if let Some(o) = expr_u64(&off) {
                    if let Some(v) = state.mem.get(&o).cloned() {
                        state.push(v);
                    } else {
                        state.push(Expr::MemLoad(o));
                    }
                } else {
                    state.push(Expr::Unknown);
                }
            }
            0x52 => {
                // MSTORE(offset, value)
                let off = state.pop();
                let val = state.pop();
                if let Some(o) = expr_u64(&off) {
                    state.store_mem(o, val);
                }
            }
            0x53 => {
                let _ = state.pop();
                let _ = state.pop();
            }
            0x54 | 0x5c => {
                let _ = state.pop();
                state.push(Expr::typed(SolType::Uint(256)));
            }
            0x55 | 0x5d => {
                let _ = state.pop();
                let _ = state.pop();
            }
            0x56 => {
                let _ = state.pop();
            }
            0x57 => {
                let _ = state.pop();
                let _ = state.pop();
            }
            0x58..=0x5a => state.push(Expr::typed(SolType::Uint(256))),
            0x5b => {}
            0x5e => {
                for _ in 0..3 {
                    state.pop();
                }
            }
            0x5f => state.push(Expr::Const([0u8; 32])),
            b if (0x60..=0x7f).contains(&b) => {
                state.push(Expr::Const(word_from_immediate(&insn.immediate)));
            }
            b if (0x80..=0x8f).contains(&b) => state.dup((b - 0x80) as usize),
            b if (0x90..=0x9f).contains(&b) => state.swap((b - 0x90 + 1) as usize),
            0xa0..=0xa4 => {
                // LOGn(offset, size, topic0, [topic1..]); LOG0 has no topics and must be ignored.
                let arity = b - 0xa0;
                let off = state.pop();
                let size = state.pop();
                let _ = off;
                if arity >= 1 {
                    let topic0_expr = state.pop();
                    for _ in 1..arity {
                        let _ = state.pop();
                    }
                    if let Some(topic0) = expr_const(&topic0_expr)
                        && !word_is_zero(&topic0)
                    {
                        let data_words = expr_u64(&size)
                            .filter(|s| s.is_multiple_of(32))
                            .map(|s| (s / 32).min(255) as u8);
                        data.events.insert(
                            topic0,
                            EventObs {
                                topic0,
                                log_arity: arity,
                                data_words,
                            },
                        );
                    }
                }
            }
            0xf0 | 0xf5 => {
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    state.pop();
                }
                state.push(Expr::typed(SolType::Address));
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    state.pop();
                }
                state.push(Expr::typed(SolType::Bool));
            }
            0xf3 => {
                // RETURN(offset, size)
                let off = state.pop();
                let size = state.pop();
                let ret = infer_return(&off, &size, state, data);
                data.record_return(ret);
            }
            0xfd => {
                // REVERT(offset, size): only treat it as a custom error when size >= 4.
                let off = state.pop();
                let size = state.pop();
                let size_reveals_selector = expr_u64(&size).is_none_or(|s| s >= 4);
                if size_reveals_selector
                    && let Some(o) = expr_u64(&off)
                    && let Some(word_expr) = state.mem.get(&o)
                    && let Some(word) = expr_const(word_expr)
                {
                    let sel = [word[0], word[1], word[2], word[3]];
                    if sel != [0, 0, 0, 0] && sel != BUILTIN_ERROR_STRING && sel != BUILTIN_PANIC {
                        data.errors.insert(sel);
                    }
                }
            }
            0xfe => {}
            0xff => {
                let _ = state.pop();
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    state.push(Expr::Unknown);
                }
            }
        }
        if state.stack.len() > 256 {
            let drop_n = state.stack.len() - 256;
            state.stack.drain(0..drop_n);
        }
    }
}

fn infer_return(off: &Expr, size: &Expr, state: &SymState, data: &SimData) -> Vec<InferredType> {
    if matches!(
        size,
        Expr::DynamicSize | Expr::CalldataDynLen(_) | Expr::CalldataDynElem { .. }
    ) {
        return vec![InferredType::generic_dynamic()];
    }
    if let Some(size_u64) = expr_u64(size) {
        if size_u64 == 0 {
            return Vec::new();
        }
        if size_u64 % 32 == 0 {
            let words_u64 = size_u64 / 32;
            if words_u64 > MAX_RETURN_WORDS as u64 {
                return vec![InferredType::generic_dynamic()];
            }
            let words = words_u64 as usize;
            let base = expr_u64(off).unwrap_or(0);
            let mut out = Vec::with_capacity(words);
            for i in 0..words {
                let key = base.saturating_add((i * 32) as u64);
                if let Some(expr) = state.mem.get(&key) {
                    match infer_expr_type(expr, data) {
                        Some(ty) if expr_is_explicit(expr, data) => {
                            out.push(InferredType::explicit(ty));
                        }
                        Some(ty) => {
                            out.push(InferredType {
                                ty,
                                explicit: false,
                                dynamic_generic: false,
                            });
                        }
                        None => out.push(InferredType::implicit_word()),
                    }
                } else {
                    out.push(InferredType::implicit_word());
                }
            }
            return out;
        }
    }
    if !matches!(size, Expr::Const(_)) {
        return vec![InferredType::generic_dynamic()];
    }
    vec![InferredType::implicit_word()]
}

fn expr_is_explicit(expr: &Expr, data: &SimData) -> bool {
    match expr {
        Expr::Typed { .. } => true,
        Expr::IsZero(_) => true,
        Expr::Hash => true,
        Expr::CalldataSlot(slot) => data
            .hints
            .get(slot)
            .and_then(|h| h.explicit.as_ref())
            .is_some(),
        Expr::CalldataDynElem { .. } => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Dispatcher recovery (reachable-only)
// ---------------------------------------------------------------------------

struct DispatchRecovery {
    selectors: BTreeMap<[u8; 4], usize>,
    has_fallback_or_receive: bool,
}

enum DispatchBranch {
    Eq {
        selector: [u8; 4],
        body_pc: usize,
        next_pc: Option<usize>,
    },
    Pivot {
        true_pc: Option<usize>,
        false_pc: Option<usize>,
    },
}

fn find_nearby_selector_push(slice: &[Instruction], cmp_idx: usize) -> Option<[u8; 4]> {
    let start = cmp_idx.saturating_sub(4);
    if slice[start..cmp_idx].iter().any(|i| i.opcode.byte == 0x36) {
        return None;
    }
    let mut idx = cmp_idx;
    while idx > start {
        idx -= 1;
        let insn = &slice[idx];
        if insn.opcode.byte == 0x51 && idx > start {
            idx -= 1;
            continue;
        }
        if (0x60..=0x63).contains(&insn.opcode.byte) {
            return insn.imm_as_selector4();
        }
        if insn.opcode.byte == 0x5f {
            return Some([0, 0, 0, 0]);
        }
    }
    None
}

fn classify_dispatcher_jumpi(
    slice: &[Instruction],
    true_pc: Option<usize>,
    false_pc: Option<usize>,
) -> Option<DispatchBranch> {
    let n = slice.len();
    if n < 4 || slice[n - 1].opcode.byte != 0x57 || !slice[n - 2].opcode.is_push() {
        return None;
    }
    let mut cmp_idx = n - 3;
    let mut inverted = false;
    if slice[cmp_idx].opcode.byte == 0x15 {
        inverted = true;
        if cmp_idx == 0 {
            return None;
        }
        cmp_idx -= 1;
    }
    let cmp_byte = slice[cmp_idx].opcode.byte;
    let sel = find_nearby_selector_push(slice, cmp_idx);
    match cmp_byte {
        0x14 => {
            let selector = sel?;
            if inverted {
                Some(DispatchBranch::Eq {
                    selector,
                    body_pc: false_pc?,
                    next_pc: true_pc,
                })
            } else {
                Some(DispatchBranch::Eq {
                    selector,
                    body_pc: true_pc?,
                    next_pc: false_pc,
                })
            }
        }
        0x18 | 0x03 => {
            let selector = sel?;
            if inverted {
                Some(DispatchBranch::Eq {
                    selector,
                    body_pc: true_pc?,
                    next_pc: false_pc,
                })
            } else {
                Some(DispatchBranch::Eq {
                    selector,
                    body_pc: false_pc?,
                    next_pc: true_pc,
                })
            }
        }
        0x10 | 0x11 if sel.is_some() => Some(DispatchBranch::Pivot { true_pc, false_pc }),
        _ => None,
    }
}

fn recover_dispatcher(insns: &[Instruction], cfg: &ControlFlowGraph) -> DispatchRecovery {
    let mut selectors: BTreeMap<[u8; 4], usize> = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut has_fallback_or_receive = false;
    if cfg.blocks.contains_key(&0) {
        visited.insert(0usize);
        queue.push_back(0usize);
    }
    while let Some(pc) = queue.pop_front() {
        if visited.len() > 4096 {
            break;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let true_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| e.target_pc);
        let false_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| e.target_pc);
        let last = slice.last();
        if let Some(last_insn) = last {
            if last_insn.opcode.byte == 0x57 {
                if let Some(branch) = classify_dispatcher_jumpi(slice, true_pc, false_pc) {
                    match branch {
                        DispatchBranch::Eq {
                            selector,
                            body_pc,
                            next_pc,
                        } => {
                            selectors.entry(selector).or_insert(body_pc);
                            if let Some(next) = next_pc
                                && cfg.blocks.contains_key(&next)
                                && !cfg.blocks.get(&next).is_some_and(|b| b.ends_with_revert)
                                && visited.insert(next)
                            {
                                queue.push_back(next);
                            }
                            continue;
                        }
                        DispatchBranch::Pivot { true_pc, false_pc } => {
                            for target in [true_pc, false_pc].into_iter().flatten() {
                                if cfg.blocks.contains_key(&target)
                                    && !cfg.blocks.get(&target).is_some_and(|b| b.ends_with_revert)
                                    && visited.insert(target)
                                {
                                    queue.push_back(target);
                                }
                            }
                            continue;
                        }
                    }
                }
                let has_calldatasize = slice.iter().any(|i| i.opcode.byte == 0x36);
                let has_cmp = slice
                    .iter()
                    .any(|i| matches!(i.opcode.byte, 0x10 | 0x11 | 0x14));
                if has_calldatasize && has_cmp {
                    let true_reverts = true_pc
                        .and_then(|p| cfg.blocks.get(&p))
                        .is_some_and(|b| b.ends_with_revert);
                    let false_reverts = false_pc
                        .and_then(|p| cfg.blocks.get(&p))
                        .is_some_and(|b| b.ends_with_revert);
                    if true_reverts && !false_reverts {
                        if let Some(f) = false_pc
                            && cfg.blocks.contains_key(&f)
                            && visited.insert(f)
                        {
                            queue.push_back(f);
                        }
                    } else if false_reverts && !true_reverts {
                        if let Some(t) = true_pc
                            && cfg.blocks.contains_key(&t)
                            && visited.insert(t)
                        {
                            queue.push_back(t);
                        }
                    } else {
                        if true_pc.is_some() && !true_reverts {
                            has_fallback_or_receive = true;
                        }
                        if let Some(f) = false_pc
                            && cfg.blocks.contains_key(&f)
                            && visited.insert(f)
                        {
                            queue.push_back(f);
                        }
                    }
                    continue;
                }
                for edge in &block.edges {
                    let target = edge.target_pc;
                    if cfg.blocks.contains_key(&target)
                        && !cfg.blocks.get(&target).is_some_and(|b| b.ends_with_revert)
                        && visited.insert(target)
                    {
                        queue.push_back(target);
                    }
                }
            } else if last_insn.opcode.byte == 0x56 {
                if let Some(edge) = block.edges.iter().find(|e| e.kind == EdgeKind::Jump) {
                    let target = edge.target_pc;
                    if cfg.blocks.contains_key(&target)
                        && !cfg.blocks.get(&target).is_some_and(|b| b.ends_with_revert)
                        && visited.insert(target)
                    {
                        queue.push_back(target);
                    }
                }
            } else if !last_insn.opcode.is_terminator {
                for edge in &block.edges {
                    let target = edge.target_pc;
                    if cfg.blocks.contains_key(&target) && visited.insert(target) {
                        queue.push_back(target);
                    }
                }
            }
        }
    }
    DispatchRecovery {
        selectors,
        has_fallback_or_receive,
    }
}

// ---------------------------------------------------------------------------
// Reachability, mutability, and body analysis
// ---------------------------------------------------------------------------

fn block_reaches_revert(cfg: &ControlFlowGraph, start_pc: usize, depth: usize) -> bool {
    let Some(block) = cfg.blocks.get(&start_pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if depth == 0 {
        return false;
    }
    block
        .edges
        .iter()
        .any(|e| block_reaches_revert(cfg, e.target_pc, depth - 1))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GuardExpr {
    Const(bool),
    CallValue,
    IsZero(Box<GuardExpr>),
    Eq(Box<GuardExpr>, Box<GuardExpr>),
    Other,
}

impl GuardExpr {
    fn contains_callvalue(&self) -> bool {
        match self {
            GuardExpr::CallValue => true,
            GuardExpr::Const(_) | GuardExpr::Other => false,
            GuardExpr::IsZero(inner) => inner.contains_callvalue(),
            GuardExpr::Eq(a, b) => a.contains_callvalue() || b.contains_callvalue(),
        }
    }

    /// Evaluate truthiness of this expression for a zero / nonzero CALLVALUE.
    /// Returns None when the expression cannot be reduced to a CALLVALUE predicate.
    fn eval(&self, callvalue_is_zero: bool) -> Option<bool> {
        match self {
            GuardExpr::Const(b) => Some(*b),
            GuardExpr::CallValue => Some(!callvalue_is_zero),
            GuardExpr::IsZero(inner) => Some(!inner.eval(callvalue_is_zero)?),
            GuardExpr::Eq(a, b) => match (a.as_ref(), b.as_ref()) {
                (GuardExpr::CallValue, GuardExpr::Const(false))
                | (GuardExpr::Const(false), GuardExpr::CallValue) => Some(callvalue_is_zero),
                _ => {
                    if a.contains_callvalue() || b.contains_callvalue() {
                        return None;
                    }
                    let av = a.eval(callvalue_is_zero)?;
                    let bv = b.eval(callvalue_is_zero)?;
                    Some(av == bv)
                }
            },
            GuardExpr::Other => None,
        }
    }
}

/// Symbolically evaluate the JUMPI condition of a block, tracking CALLVALUE,
/// ISZERO, and EQ(CALLVALUE, 0) without mutating body analysis state.
fn simulate_guard_condition(slice: &[Instruction]) -> Option<GuardExpr> {
    let mut stack: Vec<GuardExpr> = Vec::new();
    let mut condition = None;
    for insn in slice {
        let b = insn.opcode.byte;
        match b {
            _ if insn.opcode.is_push() => {
                let truthy = insn.imm_as_u64().is_none_or(|v| v != 0);
                stack.push(GuardExpr::Const(truthy));
            }
            0x34 => stack.push(GuardExpr::CallValue),
            0x15 => {
                let v = stack.pop().unwrap_or(GuardExpr::Other);
                stack.push(match v {
                    GuardExpr::Const(b) => GuardExpr::Const(!b),
                    other => GuardExpr::IsZero(Box::new(other)),
                });
            }
            0x14 => {
                let a = stack.pop().unwrap_or(GuardExpr::Other);
                let b = stack.pop().unwrap_or(GuardExpr::Other);
                stack.push(GuardExpr::Eq(Box::new(a), Box::new(b)));
            }
            0x57 => {
                let _dest = stack.pop().unwrap_or(GuardExpr::Other);
                condition = Some(stack.pop().unwrap_or(GuardExpr::Other));
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let len = stack.len();
                let v = if len > depth {
                    stack[len - 1 - depth].clone()
                } else {
                    GuardExpr::Other
                };
                stack.push(v);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = stack.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(GuardExpr::Other);
                }
            }
        }
    }
    condition
}

fn has_nonpayable_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    for &pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        if !slice.iter().any(|i| i.opcode.byte == 0x34) {
            continue;
        }
        if slice.last().is_none_or(|i| i.opcode.byte != 0x57) {
            continue;
        }
        let Some(condition) = simulate_guard_condition(slice) else {
            continue;
        };
        let (Some(zero_takes_true), Some(nonzero_takes_true)) =
            (condition.eval(true), condition.eval(false))
        else {
            continue;
        };
        if zero_takes_true == nonzero_takes_true {
            // The branch condition does not actually depend on CALLVALUE polarity.
            continue;
        }
        let true_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| e.target_pc);
        let false_pc = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| e.target_pc);
        let true_reverts = true_pc.is_some_and(|p| block_reaches_revert(cfg, p, 2));
        let false_reverts = false_pc.is_some_and(|p| block_reaches_revert(cfg, p, 2));
        let zero_reverts = if zero_takes_true {
            true_reverts
        } else {
            false_reverts
        };
        let nonzero_reverts = if nonzero_takes_true {
            true_reverts
        } else {
            false_reverts
        };
        if nonzero_reverts && !zero_reverts {
            return true;
        }
    }
    false
}

struct BodyAnalysis {
    params: Vec<InferredType>,
    returns: Vec<InferredType>,
    mutability: Mutability,
    errors: BTreeSet<[u8; 4]>,
    events: BTreeMap<[u8; 32], EventObs>,
}

fn analyze_body(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> BodyAnalysis {
    let reachable = cfg.reachable_from(entry_pc, 8192);
    let mut modifies_state = false;
    let mut reads_state = false;
    for &pc in &reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                if insn.opcode.is_state_modifying {
                    modifies_state = true;
                }
                if insn.opcode.is_state_reading {
                    reads_state = true;
                }
            }
        }
    }
    let guard = has_nonpayable_guard(insns, cfg, &reachable);
    let mutability = if !guard {
        Mutability::Payable
    } else if modifies_state {
        Mutability::Nonpayable
    } else if reads_state {
        Mutability::View
    } else {
        Mutability::Pure
    };

    let mut data = SimData::default();
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<(usize, SymState)> = VecDeque::new();
    if cfg.blocks.contains_key(&entry_pc) {
        visited.insert(entry_pc);
        queue.push_back((entry_pc, SymState::default()));
    }
    while let Some((pc, mut state)) = queue.pop_front() {
        if visited.len() > 8192 {
            break;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let start = block.insn_start;
        let end = block.insn_end;
        let edges: Vec<usize> = block.edges.iter().map(|e| e.target_pc).collect();
        exec_block(&insns[start..end], &mut state, &mut data);
        for target in edges {
            if cfg.blocks.contains_key(&target) && visited.insert(target) {
                queue.push_back((target, state.clone()));
            }
        }
    }

    let max_slot = data.hints.keys().copied().max().map(|m| m + 1).unwrap_or(0);
    let guard_arity = if data.calldata_min_bytes >= 4 {
        (data.calldata_min_bytes - 4).div_ceil(32)
    } else {
        0
    };
    let arity = max_slot.max(guard_arity);
    let mut params = Vec::with_capacity(arity);
    for slot in 0..arity {
        let hint = data.hints.get(&slot).cloned().unwrap_or_default();
        if let Some(ty) = hint.explicit.clone() {
            params.push(InferredType::explicit(ty));
        } else if hint.dynamic {
            if hint.array_evidence {
                params.push(InferredType::explicit(SolType::UintArray));
            } else {
                params.push(InferredType::generic_dynamic());
            }
        } else {
            params.push(InferredType::implicit_word());
        }
    }
    let returns = data.returns.clone().unwrap_or_default();
    BodyAnalysis {
        params,
        returns,
        mutability,
        errors: data.errors,
        events: data.events,
    }
}

// ---------------------------------------------------------------------------
// Collision disambiguation and report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FnReport {
    selector: String,
    signature: String,
    name: String,
    params: Vec<SolType>,
    returns: Vec<SolType>,
    mutability: Mutability,
    entry_pc: usize,
    known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct EventReport {
    topic0: String,
    signature: String,
    name: String,
    indexed_count: u8,
    unindexed_count: u8,
    log_arity: u8,
    indexed_positions: Vec<usize>,
    types: Vec<SolType>,
    known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ErrorReport {
    selector: String,
    signature: String,
    name: String,
    params: Vec<SolType>,
    known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SynthesisReport {
    codehash: String,
    exec_len: usize,
    functions: Vec<FnReport>,
    events: Vec<EventReport>,
    errors: Vec<ErrorReport>,
    has_fallback_or_receive: bool,
    interface: String,
}

fn score_param(candidate: &SolType, inferred: &InferredType) -> Option<i32> {
    if inferred.dynamic_generic {
        return candidate.is_dynamic().then_some(6);
    }
    if inferred.explicit {
        if candidate == &inferred.ty {
            Some(10)
        } else {
            None
        }
    } else if candidate.is_static_word() {
        if candidate == &SolType::Uint(256) {
            Some(4)
        } else {
            Some(2)
        }
    } else {
        None
    }
}

fn score_returns(candidate: &[SolType], inferred: &[InferredType]) -> Option<i32> {
    if candidate.len() != inferred.len() {
        return None;
    }
    let mut score = 0;
    for (c, inf) in candidate.iter().zip(inferred.iter()) {
        score += score_param(c, inf)?;
    }
    Some(score)
}

fn select_fn_candidate(
    selector: [u8; 4],
    params: &[InferredType],
    returns: &[InferredType],
    mutability: Mutability,
) -> Option<FnCandidate> {
    let mut best: Option<(i32, &FnCandidate)> = None;
    for cand in FN_CANDIDATES.iter() {
        if cand.selector != selector || cand.params.len() != params.len() {
            continue;
        }
        let mut score = 0;
        let mut ok = true;
        for (c, inf) in cand.params.iter().zip(params.iter()) {
            match score_param(c, inf) {
                Some(s) => score += s,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let Some(rs) = score_returns(&cand.returns, returns) else {
            continue;
        };
        score += rs;
        if cand.mutability == mutability {
            score += 3;
        }
        match best {
            None => best = Some((score, cand)),
            Some((best_score, best_cand)) => {
                if score > best_score
                    || (score == best_score && cand.signature < best_cand.signature)
                {
                    best = Some((score, cand));
                }
            }
        }
    }
    best.map(|(_, c)| c.clone())
}

fn resolve_function(selector: [u8; 4], entry_pc: usize, body: &BodyAnalysis) -> FnReport {
    if let Some(cand) = select_fn_candidate(selector, &body.params, &body.returns, body.mutability)
    {
        // Mutability and arity come from bytecode; names/types refined by candidate.
        if cand.params.len() == body.params.len() {
            return FnReport {
                selector: format!("0x{}", hex4(selector)),
                signature: cand.signature.clone(),
                name: cand.name.clone(),
                params: cand.params.clone(),
                returns: cand.returns.clone(),
                mutability: body.mutability,
                entry_pc,
                known: true,
            };
        }
    }
    let name = format!("fn_{}", hex4(selector));
    let params: Vec<SolType> = body.params.iter().map(|p| p.ty.clone()).collect();
    let returns: Vec<SolType> = body.returns.iter().map(|r| r.ty.clone()).collect();
    let signature = format!(
        "{name}({})",
        params
            .iter()
            .map(SolType::canonical)
            .collect::<Vec<_>>()
            .join(",")
    );
    FnReport {
        selector: format!("0x{}", hex4(selector)),
        signature,
        name,
        params,
        returns,
        mutability: body.mutability,
        entry_pc,
        known: false,
    }
}

fn resolve_event(obs: &EventObs) -> EventReport {
    let indexed_count = obs.log_arity.saturating_sub(1);
    let mut best: Option<EventCandidate> = None;
    for cand in EVENT_CANDIDATES.iter() {
        if cand.topic0 != obs.topic0 {
            continue;
        }
        let expected_indexed = cand.indexed.len() as u8;
        let expected_unindexed = (cand.types.len() as u8).saturating_sub(expected_indexed);
        let data_ok = obs.data_words.is_none_or(|w| w == expected_unindexed);
        if expected_indexed == indexed_count && data_ok {
            best = Some(cand.clone());
            break;
        }
        if best.is_none() && expected_indexed == indexed_count {
            best = Some(cand.clone());
        }
    }
    if let Some(cand) = best {
        let unindexed = obs
            .data_words
            .unwrap_or((cand.types.len() as u8).saturating_sub(indexed_count));
        return EventReport {
            topic0: format!("0x{}", hex32(obs.topic0)),
            signature: cand.signature.clone(),
            name: cand.name.clone(),
            indexed_count,
            unindexed_count: unindexed,
            log_arity: obs.log_arity,
            indexed_positions: cand.indexed.clone(),
            types: cand.types.clone(),
            known: true,
        };
    }
    let prefix = hex32(obs.topic0);
    let name = format!("UnknownEvent_{}", &prefix[..8]);
    let unindexed = obs.data_words.unwrap_or(0);
    let mut types = Vec::new();
    for _ in 0..indexed_count {
        types.push(SolType::BytesN(32));
    }
    for _ in 0..unindexed {
        types.push(SolType::Uint(256));
    }
    let signature = format!(
        "{name}({})",
        types
            .iter()
            .map(SolType::canonical)
            .collect::<Vec<_>>()
            .join(",")
    );
    EventReport {
        topic0: format!("0x{}", hex32(obs.topic0)),
        signature,
        name,
        indexed_count,
        unindexed_count: unindexed,
        log_arity: obs.log_arity,
        indexed_positions: (0..indexed_count as usize).collect(),
        types,
        known: false,
    }
}

fn resolve_error(selector: [u8; 4]) -> ErrorReport {
    if let Some(cand) = ERROR_CANDIDATES.iter().find(|c| c.selector == selector) {
        return ErrorReport {
            selector: format!("0x{}", hex4(selector)),
            signature: cand.signature.clone(),
            name: cand.name.clone(),
            params: cand.params.clone(),
            known: true,
        };
    }
    let name = format!("error_{}", hex4(selector));
    ErrorReport {
        selector: format!("0x{}", hex4(selector)),
        signature: format!("{name}()"),
        name,
        params: Vec::new(),
        known: false,
    }
}

// ---------------------------------------------------------------------------
// Emitter
// ---------------------------------------------------------------------------

fn render_param(ty: &SolType, location: Option<&'static str>, name: &str) -> String {
    let mut out = ty.canonical();
    if let Some(loc) = location {
        let _ = write!(out, " {loc}");
    }
    let _ = write!(out, " {name}");
    out
}

#[allow(clippy::too_many_lines)]
fn emit_interface(
    functions: &[FnReport],
    events: &[EventReport],
    errors: &[ErrorReport],
) -> String {
    let mut out = String::new();
    out.push_str("pragma solidity ^0.8.20;\n\ninterface IRecovered {\n");

    let mut sorted_errors: Vec<&ErrorReport> = errors.iter().collect();
    sorted_errors.sort_by(|a, b| {
        a.signature
            .cmp(&b.signature)
            .then_with(|| a.selector.cmp(&b.selector))
    });
    for err in sorted_errors {
        let params = err
            .params
            .iter()
            .enumerate()
            .map(|(i, ty)| render_param(ty, None, &format!("arg{i}")))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "    error {}({});", err.name, params);
    }
    if !errors.is_empty() {
        out.push('\n');
    }

    let mut sorted_events: Vec<&EventReport> = events.iter().collect();
    sorted_events.sort_by(|a, b| {
        a.signature
            .cmp(&b.signature)
            .then_with(|| a.topic0.cmp(&b.topic0))
    });
    for ev in sorted_events {
        let indexed_set: BTreeSet<usize> = ev.indexed_positions.iter().copied().collect();
        let params = ev
            .types
            .iter()
            .enumerate()
            .map(|(i, ty)| {
                let mut s = ty.canonical();
                if indexed_set.contains(&i) {
                    s.push_str(" indexed");
                }
                let _ = write!(s, " arg{i}");
                s
            })
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "    event {}({});", ev.name, params);
    }
    if !events.is_empty() {
        out.push('\n');
    }

    let mut sorted_fns: Vec<&FnReport> = functions.iter().collect();
    sorted_fns.sort_by(|a, b| {
        a.signature
            .cmp(&b.signature)
            .then_with(|| a.selector.cmp(&b.selector))
    });
    for f in sorted_fns {
        let params = f
            .params
            .iter()
            .enumerate()
            .map(|(i, ty)| {
                let loc = if ty.is_dynamic() {
                    Some("calldata")
                } else {
                    None
                };
                render_param(ty, loc, &format!("arg{i}"))
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut line = format!(
            "    function {}({}) external{}",
            f.name,
            params,
            f.mutability.solidity_clause()
        );
        if !f.returns.is_empty() {
            let rets = f
                .returns
                .iter()
                .map(|ty| {
                    let loc = if ty.is_dynamic() { " memory" } else { "" };
                    format!("{}{loc}", ty.canonical())
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = write!(line, " returns ({rets})");
        }
        line.push(';');
        let _ = writeln!(out, "{line}");
    }
    out.push_str("}\n");
    out
}

// ---------------------------------------------------------------------------
// Public synthesis entrypoint
// ---------------------------------------------------------------------------

fn synthesize(raw_bytecode: &[u8]) -> SynthesisReport {
    let (exec, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = recover_dispatcher(&insns, &cfg);

    let mut functions = Vec::new();
    let mut events: BTreeMap<[u8; 32], EventObs> = BTreeMap::new();
    let mut errors: BTreeSet<[u8; 4]> = BTreeSet::new();
    for (selector, entry_pc) in &dispatch.selectors {
        let body = analyze_body(&insns, &cfg, *entry_pc);
        for (topic, obs) in &body.events {
            events.entry(*topic).or_insert_with(|| obs.clone());
        }
        errors.extend(body.errors.iter().copied());
        functions.push(resolve_function(*selector, *entry_pc, &body));
    }
    functions.sort_by(|a, b| {
        a.signature
            .cmp(&b.signature)
            .then_with(|| a.selector.cmp(&b.selector))
    });
    let event_reports: Vec<EventReport> = events.values().map(resolve_event).collect();
    let error_reports: Vec<ErrorReport> = errors.iter().map(|s| resolve_error(*s)).collect();
    let interface = emit_interface(&functions, &event_reports, &error_reports);
    SynthesisReport {
        codehash: keccak_hex(raw_bytecode),
        exec_len: exec.len(),
        functions,
        events: event_reports,
        errors: error_reports,
        has_fallback_or_receive: dispatch.has_fallback_or_receive,
        interface,
    }
}

// ---------------------------------------------------------------------------
// Strict Solidity interface lexer + recursive-descent grammar verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Number(String),
    Punct(char),
    Eof,
}

fn lex_interface(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment".to_string());
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Number(chars[start..i].iter().collect()));
            continue;
        }
        if matches!(c, '^' | '.' | ';' | '{' | '}' | '(' | ')' | ',' | '[' | ']') {
            out.push(Tok::Punct(c));
            i += 1;
            continue;
        }
        return Err(format!("unexpected character '{c}'"));
    }
    out.push(Tok::Eof);
    Ok(out)
}

fn is_reserved_keyword(s: &str) -> bool {
    matches!(
        s,
        "pragma"
            | "solidity"
            | "interface"
            | "error"
            | "event"
            | "function"
            | "external"
            | "public"
            | "internal"
            | "private"
            | "pure"
            | "view"
            | "payable"
            | "nonpayable"
            | "returns"
            | "indexed"
            | "calldata"
            | "memory"
            | "storage"
            | "address"
            | "bool"
            | "string"
            | "bytes"
            | "uint"
            | "int"
    )
}

fn valid_identifier(name: &str) -> bool {
    if name.is_empty() || is_reserved_keyword(name) {
        return false;
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[derive(Debug, Clone)]
struct ParsedParam {
    ty: SolType,
    location: Option<String>,
    indexed: bool,
    name: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedFunction {
    name: String,
    params: Vec<ParsedParam>,
    mutability: Mutability,
    returns: Vec<ParsedParam>,
    signature: String,
}

#[derive(Debug, Clone)]
struct ParsedEvent {
    name: String,
    params: Vec<ParsedParam>,
    signature: String,
}

#[derive(Debug, Clone)]
struct ParsedError {
    name: String,
    params: Vec<ParsedParam>,
    signature: String,
}

#[derive(Debug, Clone, Default)]
struct ParsedInterface {
    functions: Vec<ParsedFunction>,
    events: Vec<ParsedEvent>,
    errors: Vec<ParsedError>,
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(src: &str) -> Result<Self, String> {
        Ok(Parser {
            tokens: lex_interface(src)?,
            pos: 0,
        })
    }

    fn peek(&self) -> &Tok {
        self.tokens.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn expect_punct(&mut self, ch: char) -> Result<(), String> {
        match self.bump() {
            Tok::Punct(c) if c == ch => Ok(()),
            other => Err(format!("expected '{ch}', found {other:?}")),
        }
    }

    fn expect_ident(&mut self, text: &str) -> Result<(), String> {
        match self.bump() {
            Tok::Ident(s) if s == text => Ok(()),
            other => Err(format!("expected '{text}', found {other:?}")),
        }
    }

    fn expect_identifier(&mut self) -> Result<String, String> {
        let tok = self.bump();
        match tok {
            Tok::Ident(s) => {
                if valid_identifier(&s) {
                    Ok(s)
                } else {
                    Err(format!("invalid identifier '{s}'"))
                }
            }
            other => Err(format!("expected identifier, found {other:?}")),
        }
    }

    fn expect_number(&mut self) -> Result<String, String> {
        match self.bump() {
            Tok::Number(n) => Ok(n),
            other => Err(format!("expected number, found {other:?}")),
        }
    }

    fn parse_type(&mut self) -> Result<SolType, String> {
        let base = match self.bump() {
            Tok::Ident(s) => s,
            other => return Err(format!("expected type name, found {other:?}")),
        };
        if base == "uint" || base == "int" {
            return Err(format!("non-canonical type '{base}'"));
        }
        let mut ty =
            SolType::parse(&base).ok_or_else(|| format!("unknown elementary type '{base}'"))?;
        while matches!(self.peek(), Tok::Punct('[')) {
            self.bump();
            self.expect_punct(']')?;
            ty = match ty {
                SolType::Uint(256) => SolType::UintArray,
                _ => return Err("only uint256[] dynamic arrays are supported".to_string()),
            };
        }
        Ok(ty)
    }

    fn parse_data_location(&mut self) -> Option<String> {
        if let Tok::Ident(s) = self.peek()
            && matches!(s.as_str(), "calldata" | "memory" | "storage")
        {
            let loc = s.clone();
            self.bump();
            return Some(loc);
        }
        None
    }

    fn parse_optional_param_name(&mut self) -> Result<Option<String>, String> {
        match self.peek() {
            Tok::Punct(',' | ')') => Ok(None),
            Tok::Ident(s) => {
                let s = s.clone();
                if matches!(
                    s.as_str(),
                    "calldata" | "memory" | "storage" | "indexed" | "external" | "returns"
                ) {
                    return Err(format!("unexpected keyword '{s}' in parameter list"));
                }
                let _ = self.bump();
                if !valid_identifier(&s) {
                    return Err(format!("invalid parameter identifier '{s}'"));
                }
                Ok(Some(s))
            }
            Tok::Eof => Err("unexpected end of input in parameter list".to_string()),
            _ => Ok(None),
        }
    }

    fn parse_dynamic_param_list(&mut self, kind: ParamKind) -> Result<Vec<ParsedParam>, String> {
        let mut params = Vec::new();
        if matches!(self.peek(), Tok::Punct(')')) {
            return Ok(params);
        }
        loop {
            let ty = self.parse_type()?;
            let mut location = None;
            let mut indexed = false;
            match kind {
                ParamKind::Function => {
                    location = self.parse_data_location();
                    if ty.is_dynamic() {
                        if !matches!(location.as_deref(), Some("calldata" | "memory")) {
                            return Err(format!(
                                "dynamic type '{}' requires calldata or memory location",
                                ty.canonical()
                            ));
                        }
                    } else if location.is_some() {
                        return Err(format!(
                            "data location is not allowed on static type '{}'",
                            ty.canonical()
                        ));
                    }
                }
                ParamKind::Event => {
                    if let Tok::Ident(s) = self.peek()
                        && s == "indexed"
                    {
                        self.bump();
                        indexed = true;
                    }
                    if let Tok::Ident(s) = self.peek()
                        && matches!(s.as_str(), "calldata" | "memory" | "storage")
                    {
                        return Err("data location is not allowed on event parameters".to_string());
                    }
                }
                ParamKind::Error => {
                    if let Tok::Ident(s) = self.peek()
                        && matches!(s.as_str(), "calldata" | "memory" | "storage" | "indexed")
                    {
                        return Err(
                            "location/indexed is not allowed on error parameters".to_string()
                        );
                    }
                }
                ParamKind::Return => {
                    location = self.parse_data_location();
                    if ty.is_dynamic() {
                        if location.as_deref() != Some("memory") {
                            return Err(format!(
                                "dynamic return type '{}' requires memory location",
                                ty.canonical()
                            ));
                        }
                    } else if location.is_some() {
                        return Err(format!(
                            "data location is not allowed on static return type '{}'",
                            ty.canonical()
                        ));
                    }
                }
            }
            let name = self.parse_optional_param_name()?;
            params.push(ParsedParam {
                ty,
                location,
                indexed,
                name,
            });
            if matches!(self.peek(), Tok::Punct(',')) {
                self.bump();
                continue;
            }
            break;
        }
        Ok(params)
    }

    fn canonical_signature(name: &str, params: &[ParsedParam]) -> String {
        format!(
            "{name}({})",
            params
                .iter()
                .map(|p| p.ty.canonical())
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    fn parse_pragma(&mut self) -> Result<(), String> {
        self.expect_ident("pragma")?;
        self.expect_ident("solidity")?;
        self.expect_punct('^')?;
        let major = self.expect_number()?;
        self.expect_punct('.')?;
        let minor = self.expect_number()?;
        self.expect_punct('.')?;
        let patch = self.expect_number()?;
        self.expect_punct(';')?;
        if major != "0" || minor != "8" || patch != "20" {
            return Err(format!(
                "unsupported pragma version ^{major}.{minor}.{patch}"
            ));
        }
        Ok(())
    }

    fn parse_interface(&mut self) -> Result<ParsedInterface, String> {
        self.parse_pragma()?;
        self.expect_ident("interface")?;
        let iface_name = self.expect_identifier()?;
        if iface_name != "IRecovered" {
            return Err(format!("unexpected interface name '{iface_name}'"));
        }
        self.expect_punct('{')?;
        let mut parsed = ParsedInterface::default();
        let mut fn_sigs = BTreeSet::new();
        let mut ev_sigs = BTreeSet::new();
        let mut err_sigs = BTreeSet::new();
        while !matches!(self.peek(), Tok::Punct('}')) {
            match self.peek().clone() {
                Tok::Ident(kw) if kw == "error" => {
                    self.bump();
                    let name = self.expect_identifier()?;
                    self.expect_punct('(')?;
                    let params = self.parse_dynamic_param_list(ParamKind::Error)?;
                    self.expect_punct(')')?;
                    self.expect_punct(';')?;
                    let signature = Self::canonical_signature(&name, &params);
                    if !err_sigs.insert(signature.clone()) {
                        return Err(format!("duplicate error signature '{signature}'"));
                    }
                    parsed.errors.push(ParsedError {
                        name,
                        params,
                        signature,
                    });
                }
                Tok::Ident(kw) if kw == "event" => {
                    self.bump();
                    let name = self.expect_identifier()?;
                    self.expect_punct('(')?;
                    let params = self.parse_dynamic_param_list(ParamKind::Event)?;
                    self.expect_punct(')')?;
                    self.expect_punct(';')?;
                    let signature = Self::canonical_signature(&name, &params);
                    if !ev_sigs.insert(signature.clone()) {
                        return Err(format!("duplicate event signature '{signature}'"));
                    }
                    parsed.events.push(ParsedEvent {
                        name,
                        params,
                        signature,
                    });
                }
                Tok::Ident(kw) if kw == "function" => {
                    self.bump();
                    let name = self.expect_identifier()?;
                    self.expect_punct('(')?;
                    let params = self.parse_dynamic_param_list(ParamKind::Function)?;
                    self.expect_punct(')')?;
                    let mut saw_external = false;
                    let mut mutability: Option<Mutability> = None;
                    loop {
                        match self.peek().clone() {
                            Tok::Ident(kw) if kw == "external" => {
                                self.bump();
                                if saw_external {
                                    return Err("duplicate 'external' keyword".to_string());
                                }
                                saw_external = true;
                            }
                            Tok::Ident(kw) if kw == "pure" => {
                                self.bump();
                                if mutability.is_some() {
                                    return Err("invalid mutability combination".to_string());
                                }
                                mutability = Some(Mutability::Pure);
                            }
                            Tok::Ident(kw) if kw == "view" => {
                                self.bump();
                                if mutability.is_some() {
                                    return Err("invalid mutability combination".to_string());
                                }
                                mutability = Some(Mutability::View);
                            }
                            Tok::Ident(kw) if kw == "payable" => {
                                self.bump();
                                if mutability.is_some() {
                                    return Err("invalid mutability combination".to_string());
                                }
                                mutability = Some(Mutability::Payable);
                            }
                            Tok::Ident(kw) if kw == "nonpayable" => {
                                return Err(
                                    "'nonpayable' keyword is not valid Solidity".to_string()
                                );
                            }
                            Tok::Ident(kw)
                                if matches!(kw.as_str(), "public" | "internal" | "private") =>
                            {
                                return Err(format!(
                                    "interface functions must be 'external', not '{kw}'"
                                ));
                            }
                            Tok::Ident(kw) if kw == "returns" => break,
                            Tok::Punct(';') => break,
                            other => {
                                return Err(format!(
                                    "unexpected token in function header: {other:?}"
                                ));
                            }
                        }
                    }
                    if !saw_external {
                        return Err(format!("function '{name}' is missing 'external'"));
                    }
                    if !matches!(self.peek(), Tok::Punct(';')) {
                        self.expect_ident("returns")?;
                        self.expect_punct('(')?;
                        let returns = self.parse_dynamic_param_list(ParamKind::Return)?;
                        self.expect_punct(')')?;
                        self.expect_punct(';')?;
                        let signature = Self::canonical_signature(&name, &params);
                        if !fn_sigs.insert(signature.clone()) {
                            return Err(format!("duplicate function signature '{signature}'"));
                        }
                        parsed.functions.push(ParsedFunction {
                            name,
                            params,
                            mutability: mutability.unwrap_or(Mutability::Nonpayable),
                            returns,
                            signature,
                        });
                    } else {
                        self.expect_punct(';')?;
                        let signature = Self::canonical_signature(&name, &params);
                        if !fn_sigs.insert(signature.clone()) {
                            return Err(format!("duplicate function signature '{signature}'"));
                        }
                        parsed.functions.push(ParsedFunction {
                            name,
                            params,
                            mutability: mutability.unwrap_or(Mutability::Nonpayable),
                            returns: Vec::new(),
                            signature,
                        });
                    }
                }
                other => return Err(format!("unexpected interface member: {other:?}")),
            }
        }
        self.expect_punct('}')?;
        if !matches!(self.peek(), Tok::Eof) {
            return Err("trailing tokens after interface".to_string());
        }
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy)]
enum ParamKind {
    Function,
    Return,
    Event,
    Error,
}

fn parse_interface(src: &str) -> Result<ParsedInterface, String> {
    let mut parser = Parser::new(src)?;
    parser.parse_interface()
}

fn assert_valid_interface(src: &str) -> ParsedInterface {
    parse_interface(src).unwrap_or_else(|e| panic!("interface should parse: {e}\n{src}"))
}

// ---------------------------------------------------------------------------
// Bytecode fixture assembler
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Asm {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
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

    fn push4_sel(&mut self, sel: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_word(&mut self, word: [u8; 32]) {
        self.push_bytes(&word);
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let patch_at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((patch_at, name.to_string()));
    }

    fn jump(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn jumpdest(&mut self, name: &str) {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (patch_at, name) in self.fixups {
            let target = *self.labels.get(&name).unwrap_or_else(|| {
                panic!("unresolved label {name}");
            });
            let target_u16 = u16::try_from(target).expect("label fits PUSH2");
            let bytes = target_u16.to_be_bytes();
            self.code[patch_at] = bytes[0];
            self.code[patch_at + 1] = bytes[1];
        }
        self.code
    }

    fn emit_nonpayable_guard(&mut self, ok_label: &str) {
        self.op(0x34); // CALLVALUE
        self.op(0x15); // ISZERO
        self.push_label(ok_label);
        self.op(0x57); // JUMPI
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd); // REVERT
        self.jumpdest(ok_label);
    }

    fn emit_load_slot(&mut self, slot: usize) {
        let offset = 4 + 32 * slot;
        if offset <= 255 {
            self.push1(offset as u8);
        } else {
            self.push2(offset as u16);
        }
        self.op(0x35); // CALLDATALOAD
    }
}

fn emit_revert_bytes(asm: &mut Asm, signature: &str) {
    let sel = signature_selector(signature);
    asm.push4_sel(sel);
    asm.push1(0xe0);
    asm.op(0x1b); // SHL
    asm.op(0x5f);
    asm.op(0x52); // MSTORE
    asm.push1(4);
    asm.op(0x5f);
    asm.op(0xfd); // REVERT
}

fn emit_static_return(asm: &mut Asm, word_offset: u64) {
    asm.push1(0x20);
    match word_offset {
        0..=255 => asm.push1(word_offset as u8),
        _ => asm.push2(word_offset as u16),
    }
    asm.op(0xf3); // RETURN
}

fn emit_params_marker(asm: &mut Asm, ty: &SolType, slot: usize) {
    asm.emit_load_slot(slot);
    match ty {
        SolType::Address => {
            asm.push_bytes(&[0xff; 20]);
            asm.op(0x16); // AND
            asm.op(0x50); // POP marker
        }
        SolType::Bool => {
            asm.op(0x15);
            asm.op(0x15);
            asm.op(0x50);
        }
        SolType::Uint(n) => {
            if *n < 256 {
                let bytes = (*n / 8) as usize;
                asm.push_bytes(&vec![0xff; bytes]);
                asm.op(0x16); // AND
                asm.op(0x50);
            } else {
                asm.op(0x50);
            }
        }
        SolType::Int(n) => {
            let byte_idx = (*n / 8).saturating_sub(1) as u8;
            asm.push1(byte_idx);
            asm.op(0x0b); // SIGNEXTEND
            asm.op(0x50);
        }
        SolType::BytesN(32) => {
            asm.op(0x80); // DUP1
            asm.push1(0);
            asm.op(0x1a); // BYTE
            asm.op(0x50);
            asm.op(0x50);
        }
        _ => {
            asm.op(0x50);
        }
    }
}

fn emit_event_log(
    asm: &mut Asm,
    signature: &str,
    indexed_positions: &[usize],
    param_types: &[SolType],
    data_words: usize,
) {
    let topic0 = signature_topic(signature);
    let total_log_arity = indexed_positions.len() + 1;
    // Stack order: topics from last to first, then size, then offset.
    // LOGn pops offset, size, topic0, topic1, ...
    for _ in 0..indexed_positions.len() + 1 {
        // placeholder topics; only topic0 must be exact for event recovery.
        asm.push_word(topic0);
    }
    let data_size = (data_words * 32) as u8;
    asm.push1(data_size);
    asm.op(0x5f);
    asm.op(0xa0 + total_log_arity as u8);
    let _ = param_types;
}

fn emit_body_for_type(asm: &mut Asm, ty: &SolType) -> bool {
    // Emits representative code that returns a value of `ty`, leaving it valid for inference.
    match ty {
        SolType::Address => {
            asm.op(0x5f);
            asm.op(0x54); // SLOAD
            asm.push_bytes(&[0xff; 20]);
            asm.op(0x16); // AND
            asm.op(0x5f);
            asm.op(0x52); // MSTORE
            emit_static_return(asm, 0);
            true
        }
        SolType::Bool => {
            asm.push1(1);
            asm.push1(1);
            asm.op(0x14); // EQ -> bool
            asm.op(0x5f);
            asm.op(0x52);
            emit_static_return(asm, 0);
            true
        }
        SolType::Uint(n) => {
            asm.op(0x5f);
            asm.op(0x54);
            if *n < 256 {
                asm.push_bytes(&vec![0xff; (*n / 8) as usize]);
                asm.op(0x16); // AND
            }
            asm.op(0x5f);
            asm.op(0x52);
            emit_static_return(asm, 0);
            true
        }
        SolType::Int(_) => {
            asm.push1(0xff);
            asm.push1(0x1f);
            asm.op(0x0b);
            asm.op(0x5f);
            asm.op(0x52);
            emit_static_return(asm, 0);
            true
        }
        SolType::BytesN(32) => {
            asm.op(0x5f);
            asm.op(0x54);
            asm.push1(0);
            asm.op(0x1a);
            asm.op(0x50);
            asm.op(0x5f);
            asm.op(0x54);
            asm.op(0x5f);
            asm.op(0x52);
            emit_static_return(asm, 0);
            true
        }
        SolType::BytesN(_) => {
            asm.op(0x5f);
            asm.op(0x54);
            asm.op(0x5f);
            asm.op(0x52);
            emit_static_return(asm, 0);
            true
        }
        SolType::Bytes | SolType::String | SolType::UintArray => false,
    }
}

// ---------------------------------------------------------------------------
// Contract fixture builders
// ---------------------------------------------------------------------------

fn build_erc20_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36); // CALLDATASIZE
    a.push1(4);
    a.op(0x10); // LT: calldatasize < 4
    a.jumpi("revert_guard");
    a.op(0x5f);
    a.op(0x35); // CALLDATALOAD(0)
    a.push1(0xe0);
    a.op(0x1c); // SHR 224

    // totalSupply() view returns (uint256)
    let s_total = signature_selector("totalSupply()");
    a.op(0x80);
    a.push4_sel(s_total);
    a.op(0x14);
    a.jumpi("fn_total");
    // balanceOf(address)
    let s_bal = signature_selector("balanceOf(address)");
    a.op(0x80);
    a.push4_sel(s_bal);
    a.op(0x14);
    a.jumpi("fn_bal");
    // transfer(address,uint256)
    let s_transfer = signature_selector("transfer(address,uint256)");
    a.op(0x80);
    a.push4_sel(s_transfer);
    a.op(0x14);
    a.jumpi("fn_transfer");
    a.jump("dead_end");

    a.jumpdest("revert_guard");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);

    a.jumpdest("dead_end");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);

    // totalSupply
    a.jumpdest("fn_total");
    a.emit_nonpayable_guard("total_ok");
    a.op(0x5f);
    a.op(0x54);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);

    // balanceOf(address)
    a.jumpdest("fn_bal");
    a.emit_nonpayable_guard("bal_ok");
    emit_params_marker(&mut a, &SolType::Address, 0);
    asm_return_uint(&mut a);

    // transfer(address,uint256)
    a.jumpdest("fn_transfer");
    a.emit_nonpayable_guard("transfer_ok");
    emit_params_marker(&mut a, &SolType::Address, 0);
    emit_params_marker(&mut a, &SolType::Uint(256), 1);
    a.push1(1);
    a.op(0x5f);
    a.op(0x55); // SSTORE marker state write
    // Event Transfer(from, to, value) with 2 indexed and 1 data word.
    emit_event_log(
        &mut a,
        "Transfer(address,address,uint256)",
        &[0, 1],
        &[SolType::Address, SolType::Address, SolType::Uint(256)],
        1,
    );
    a.push1(1);
    a.push1(1);
    a.op(0x14);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);

    a.finish()
}

fn asm_return_uint(a: &mut Asm) {
    a.op(0x5f);
    a.op(0x54);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(a, 0);
}

fn build_unknown_fixture() -> Vec<u8> {
    let sel = signature_selector("mystery(uint256)");
    let mut a = Asm::new();
    a.op(0x36);
    a.push1(4);
    a.op(0x10);
    a.jumpi("revert_guard");
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("revert_guard2");
    a.jumpdest("revert_guard");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("revert_guard2");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    emit_params_marker(&mut a, &SolType::Uint(256), 0);
    a.push1(1);
    a.op(0x5f);
    a.op(0x55); // nonpayable
    asm_return_uint(&mut a);
    a.finish()
}

fn build_div_selector_fixture() -> Vec<u8> {
    // Uses DIV(2^224) selector extraction instead of SHR(224).
    let sel = signature_selector("totalSupply()");
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    let mut divisor = [0u8; 32];
    divisor[3] = 1; // 2^224
    a.push_word(divisor);
    a.op(0x04); // DIV
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    a.op(0x5f);
    a.op(0x54);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    a.finish()
}

fn build_binary_search_fixture() -> Vec<u8> {
    // 4 functions dispatched via LT/GT binary pivots.
    let entries = [
        ("totalSupply()", "uint256"),
        ("decimals()", "uint8"),
        ("balanceOf(address)", "uint256"),
        ("owner()", "address"),
    ];
    let mut sorted: Vec<(&str, &str, [u8; 4])> = entries
        .iter()
        .map(|(sig, ret)| (*sig, *ret, signature_selector(sig)))
        .collect();
    sorted.sort_by_key(|(_, _, sel)| *sel);
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    // pivot at sorted[1]
    a.op(0x80);
    a.push4_sel(sorted[1].2);
    a.op(0x11); // GT: selector > pivot
    a.jumpi("right");
    // left: only sorted[0] exists
    a.op(0x80);
    a.push4_sel(sorted[0].2);
    a.op(0x14);
    a.jumpi("fn0");
    a.jump("rev");
    a.jumpdest("right");
    a.op(0x80);
    a.push4_sel(sorted[1].2);
    a.op(0x14);
    a.jumpi("fn1");
    a.op(0x80);
    a.push4_sel(sorted[2].2);
    a.op(0x14);
    a.jumpi("fn2");
    a.op(0x80);
    a.push4_sel(sorted[3].2);
    a.op(0x14);
    a.jumpi("fn3");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, (sig, ret, _)) in sorted.iter().enumerate() {
        a.jumpdest(&format!("fn{idx}"));
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        for p in 0..signature_arity(sig) {
            emit_params_marker(&mut a, &SolType::Address, p);
        }
        if *ret == "address" {
            emit_body_for_type(&mut a, &SolType::Address);
        } else if *ret == "uint8" {
            emit_body_for_type(&mut a, &SolType::Uint(8));
        } else {
            asm_return_uint(&mut a);
        }
    }
    a.finish()
}

fn build_erc4626_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let entries = [
        ("asset()", "address"),
        ("totalAssets()", "uint256"),
        ("convertToShares(uint256)", "uint256"),
        ("convertToAssets(uint256)", "uint256"),
        ("deposit(uint256,address)", "uint256"),
        ("withdraw(uint256,address,address)", "uint256"),
        ("Deposit(address,address,uint256,uint256)", "event:Deposit"),
        (
            "Withdraw(address,address,address,uint256,uint256)",
            "event:Withdraw",
        ),
    ];
    let mut labels = Vec::new();
    for (idx, (sig, _)) in entries.iter().enumerate() {
        let label = format!("f{idx}");
        let sel = signature_selector(sig);
        a.op(0x80);
        a.push4_sel(sel);
        a.op(0x14);
        a.jumpi(&label);
        labels.push(label);
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, (sig, kind)) in entries.iter().enumerate() {
        a.jumpdest(&labels[idx]);
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        match *kind {
            "uint256" | "address" => {
                for p in 0..signature_arity(sig) {
                    let ty = if matches!(
                        *sig,
                        "deposit(uint256,address)" | "withdraw(uint256,address,address)"
                    ) && p > 0
                    {
                        SolType::Address
                    } else {
                        SolType::Uint(256)
                    };
                    emit_params_marker(&mut a, &ty, p);
                }
                if matches!(*sig, "deposit(uint256,address)") {
                    a.push1(1);
                    a.op(0x5f);
                    a.op(0x55);
                    emit_event_log(
                        &mut a,
                        "Deposit(address,address,uint256,uint256)",
                        &[0, 1],
                        &[
                            SolType::Address,
                            SolType::Address,
                            SolType::Uint(256),
                            SolType::Uint(256),
                        ],
                        2,
                    );
                }
                if *kind == "address" {
                    emit_body_for_type(&mut a, &SolType::Address);
                } else {
                    asm_return_uint(&mut a);
                }
            }
            _ => {
                if sig.starts_with("Deposit") {
                    emit_event_log(
                        &mut a,
                        "Deposit(address,address,uint256,uint256)",
                        &[0, 1],
                        &[
                            SolType::Address,
                            SolType::Address,
                            SolType::Uint(256),
                            SolType::Uint(256),
                        ],
                        2,
                    );
                    a.op(0x00);
                } else {
                    emit_event_log(
                        &mut a,
                        "Withdraw(address,address,address,uint256,uint256)",
                        &[0, 1, 2],
                        &[
                            SolType::Address,
                            SolType::Address,
                            SolType::Address,
                            SolType::Uint(256),
                            SolType::Uint(256),
                        ],
                        2,
                    );
                    a.op(0x00);
                }
            }
        }
    }
    a.finish()
}

fn signature_arity(sig: &str) -> usize {
    let Some((_, rest)) = sig.split_once('(') else {
        return 0;
    };
    let Some(params) = rest.strip_suffix(')') else {
        return 0;
    };
    if params.trim().is_empty() {
        0
    } else {
        params.split(',').count()
    }
}

fn build_erc721_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let items = [
        "ownerOf(uint256)",
        "getApproved(uint256)",
        "balanceOf(address)",
        "tokenURI(uint256)",
        "isApprovedForAll(address,address)",
    ];
    for (idx, sig) in items.iter().enumerate() {
        let sel = signature_selector(sig);
        a.op(0x80);
        a.push4_sel(sel);
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, sig) in items.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        if *sig == "ownerOf(uint256)" || *sig == "getApproved(uint256)" {
            emit_params_marker(&mut a, &SolType::Uint(256), 0);
            emit_body_for_type(&mut a, &SolType::Address);
        } else if *sig == "balanceOf(address)" {
            emit_params_marker(&mut a, &SolType::Address, 0);
            asm_return_uint(&mut a);
        } else if *sig == "tokenURI(uint256)" {
            emit_params_marker(&mut a, &SolType::Uint(256), 0);
            emit_dynamic_return_no_param(&mut a);
        } else if *sig == "isApprovedForAll(address,address)" {
            emit_params_marker(&mut a, &SolType::Address, 0);
            emit_params_marker(&mut a, &SolType::Address, 1);
            a.push1(1);
            a.push1(1);
            a.op(0x14);
            a.op(0x5f);
            a.op(0x52);
            emit_static_return(&mut a, 0);
        }
    }
    a.finish()
}

fn build_erc721_event_only_fixture() -> Vec<u8> {
    // Adds the three ERC-721 events into separate functions to keep fixture logic linear.
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(signature_selector("setApprovalForAll(address,bool)"));
    a.op(0x14);
    a.jumpi("fn_set");
    a.op(0x80);
    a.push4_sel(signature_selector(
        "safeTransferFrom(address,address,uint256)",
    ));
    a.op(0x14);
    a.jumpi("fn_safe");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn_set");
    a.emit_nonpayable_guard("set_ok");
    emit_params_marker(&mut a, &SolType::Address, 0);
    emit_params_marker(&mut a, &SolType::Bool, 1);
    a.push1(1);
    a.op(0x5f);
    a.op(0x55);
    emit_event_log(
        &mut a,
        "ApprovalForAll(address,address,bool)",
        &[0, 1],
        &[SolType::Address, SolType::Address, SolType::Bool],
        1,
    );
    a.op(0x00);
    a.jumpdest("fn_safe");
    a.emit_nonpayable_guard("safe_ok");
    emit_params_marker(&mut a, &SolType::Address, 0);
    emit_params_marker(&mut a, &SolType::Address, 1);
    emit_params_marker(&mut a, &SolType::Uint(256), 2);
    emit_event_log(
        &mut a,
        "Transfer(address,address,uint256)",
        &[0, 1],
        &[SolType::Address, SolType::Address, SolType::Uint(256)],
        1,
    );
    emit_event_log(
        &mut a,
        "Approval(address,address,uint256)",
        &[0, 1],
        &[SolType::Address, SolType::Address, SolType::Uint(256)],
        1,
    );
    a.op(0x00);
    a.finish()
}

fn emit_dynamic_return(a: &mut Asm) {
    // Dynamic param slot 0 -> length -> memory -> return(length + 0x20, 0x40)
    a.push1(4);
    a.op(0x35); // offset
    a.push1(4);
    a.op(0x01); // ADD -> ptr
    a.op(0x35); // CALLDATALOAD -> length
    a.push1(0x40);
    a.op(0x52); // MSTORE mem[0x40]=len
    a.push1(0x40);
    a.op(0x51); // MLOAD len
    a.push1(0x20);
    a.op(0x01); // ADD -> len+32 dynamic size
    a.push1(0x40);
    a.op(0xf3); // RETURN
}

fn emit_dynamic_return_no_param(a: &mut Asm) {
    // Returns a dynamically sized memory region without touching any calldata parameter.
    a.op(0x36); // CALLDATASIZE
    a.push1(0x20);
    a.op(0x01); // ADD -> dynamic size
    a.push1(0x40);
    a.op(0xf3); // RETURN
}

fn emit_dynamic_param_marker(a: &mut Asm, slot: usize) {
    a.emit_load_slot(slot);
    a.push1(4);
    a.op(0x01); // ptr
    a.op(0x35); // length (marks slot dynamic)
    a.op(0x50); // pop
}

fn build_payable_vault_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let items = [
        "owner()",
        "transferOwnership(address)",
        "renounceOwnership()",
        "deposit()",
        "withdraw(uint256)",
    ];
    for (idx, sig) in items.iter().enumerate() {
        a.op(0x80);
        a.push4_sel(signature_selector(sig));
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, sig) in items.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        match *sig {
            "owner()" => {
                a.emit_nonpayable_guard("owner_ok");
                emit_body_for_type(&mut a, &SolType::Address);
            }
            "transferOwnership(address)" => {
                a.emit_nonpayable_guard("to_ok");
                emit_params_marker(&mut a, &SolType::Address, 0);
                a.push1(1);
                a.op(0x5f);
                a.op(0x55);
                emit_event_log(
                    &mut a,
                    "OwnershipTransferred(address,address)",
                    &[0, 1],
                    &[SolType::Address, SolType::Address],
                    0,
                );
                a.op(0x00);
            }
            "renounceOwnership()" => {
                a.emit_nonpayable_guard("ro_ok");
                a.push1(0);
                a.op(0x5f);
                a.op(0x55);
                a.op(0x00);
            }
            "deposit()" => {
                // Payable: no CALLVALUE guard, modifies state.
                a.push1(1);
                a.op(0x5f);
                a.op(0x55);
                a.op(0x00);
            }
            "withdraw(uint256)" => {
                a.emit_nonpayable_guard("wd_ok");
                emit_params_marker(&mut a, &SolType::Uint(256), 0);
                a.push1(0);
                a.op(0x5f);
                a.op(0x55);
                a.op(0x00);
            }
            _ => {}
        }
    }
    a.finish()
}

fn build_pure_math_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let items = [
        ("add(uint256,uint256)", "uint256,uint256"),
        ("mulDiv(uint256,uint256,uint256)", "uint256,uint256,uint256"),
        ("sqrt(uint256)", "uint256"),
        ("abs(int256)", "int256"),
        ("max(uint256,uint256)", "uint256,uint256"),
    ];
    for (idx, (sig, _)) in items.iter().enumerate() {
        a.op(0x80);
        a.push4_sel(signature_selector(sig));
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, (sig, params)) in items.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        for (p, ty) in split_type_list(params).iter().enumerate() {
            emit_params_marker(&mut a, ty, p);
        }
        // Pure arithmetic returned value.
        if *sig == "abs(int256)" {
            a.push1(0xff);
            a.push1(0x1f);
            a.op(0x0b);
            a.op(0x5f);
            a.op(0x52);
            emit_static_return(&mut a, 0);
        } else {
            a.push1(1);
            a.push1(2);
            a.op(0x01);
            a.op(0x5f);
            a.op(0x52);
            emit_static_return(&mut a, 0);
        }
    }
    a.finish()
}

fn build_dynamic_types_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let items = [
        "hash(bytes32)",
        "sum(uint256[])",
        "echo(bytes)",
        "setName(string)",
        "getString()",
        "tupleOf(address,uint256)",
    ];
    for (idx, sig) in items.iter().enumerate() {
        a.op(0x80);
        a.push4_sel(signature_selector(sig));
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, sig) in items.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        match *sig {
            "hash(bytes32)" => {
                a.emit_nonpayable_guard("h_ok");
                emit_params_marker(&mut a, &SolType::BytesN(32), 0);
                // Return the loaded bytes32 param.
                a.emit_load_slot(0);
                a.op(0x5f);
                a.op(0x52);
                emit_static_return(&mut a, 0);
            }
            "sum(uint256[])" => {
                a.emit_nonpayable_guard("s_ok");
                a.push1(4);
                a.op(0x35);
                a.push1(4);
                a.op(0x01); // ptr
                a.op(0x80);
                a.op(0x35); // length
                a.op(0x50); // pop length after marking dynamic
                a.push1(0x20);
                a.op(0x01); // ptr + 32
                a.op(0x35); // first element
                a.push1(1);
                a.op(0x01); // arithmetic on element -> array evidence
                a.op(0x5f);
                a.op(0x52);
                emit_static_return(&mut a, 0);
            }
            "echo(bytes)" => {
                a.emit_nonpayable_guard("e_ok");
                emit_dynamic_return(&mut a);
            }
            "setName(string)" => {
                a.emit_nonpayable_guard("sn_ok");
                emit_dynamic_param_marker(&mut a, 0);
                a.push1(1);
                a.op(0x5f);
                a.op(0x55); // nonpayable storage write
                a.op(0x00);
            }
            "getString()" => {
                a.emit_nonpayable_guard("gs_ok");
                emit_dynamic_return_no_param(&mut a);
            }
            "tupleOf(address,uint256)" => {
                a.emit_nonpayable_guard("tp_ok");
                emit_params_marker(&mut a, &SolType::Address, 0);
                emit_params_marker(&mut a, &SolType::Uint(256), 1);
                // store address at mem 0 and uint at mem 32
                a.op(0x5f);
                a.op(0x54);
                a.push_bytes(&[0xff; 20]);
                a.op(0x16);
                a.op(0x5f);
                a.op(0x52);
                a.op(0x5f);
                a.op(0x54);
                a.push1(0x20);
                a.op(0x52);
                a.push1(0x40);
                a.op(0x5f);
                a.op(0xf3);
            }
            _ => {}
        }
    }
    a.finish()
}

fn build_collision_fixture() -> Vec<u8> {
    // transfer(address,uint256) selector collides with many_msg_babbage(bytes1).
    let sel = signature_selector("transfer(address,uint256)");
    assert_eq!(sel, signature_selector("many_msg_babbage(bytes1)"));
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    emit_params_marker(&mut a, &SolType::Address, 0);
    emit_params_marker(&mut a, &SolType::Uint(256), 1);
    a.push1(1);
    a.op(0x5f);
    a.op(0x55);
    a.push1(1);
    a.push1(1);
    a.op(0x14);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    a.finish()
}

fn build_events_and_errors_fixture() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    let fns = [
        "mint(address,uint256)",
        "burn(address,uint256)",
        "failUnauthorized(address)",
        "failZero()",
        "failBuiltin()",
        "failPanic()",
        "emitCustom(address,uint256)",
    ];
    for (idx, sig) in fns.iter().enumerate() {
        a.op(0x80);
        a.push4_sel(signature_selector(sig));
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, sig) in fns.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        match *sig {
            "mint(address,uint256)" => {
                emit_params_marker(&mut a, &SolType::Address, 0);
                emit_params_marker(&mut a, &SolType::Uint(256), 1);
                a.push1(1);
                a.op(0x5f);
                a.op(0x55);
                emit_event_log(
                    &mut a,
                    "Minted(address,uint256)",
                    &[0],
                    &[SolType::Address, SolType::Uint(256)],
                    1,
                );
                a.op(0x00);
            }
            "burn(address,uint256)" => {
                emit_params_marker(&mut a, &SolType::Address, 0);
                emit_params_marker(&mut a, &SolType::Uint(256), 1);
                a.push1(1);
                a.op(0x5f);
                a.op(0x55);
                emit_event_log(
                    &mut a,
                    "Burned(address,uint256)",
                    &[0],
                    &[SolType::Address, SolType::Uint(256)],
                    1,
                );
                a.op(0x00);
            }
            "failUnauthorized(address)" => {
                emit_params_marker(&mut a, &SolType::Address, 0);
                emit_revert_bytes(&mut a, "Unauthorized(address)");
            }
            "failZero()" => {
                emit_revert_bytes(&mut a, "ZeroAddress()");
            }
            "failBuiltin()" => {
                // Error(string) selector must be filtered out.
                emit_revert_bytes(&mut a, "Error(string)");
            }
            "failPanic()" => {
                // Panic(uint256) selector must be filtered out.
                emit_revert_bytes(&mut a, "Panic(uint256)");
            }
            "emitCustom(address,uint256)" => {
                emit_params_marker(&mut a, &SolType::Address, 0);
                emit_params_marker(&mut a, &SolType::Uint(256), 1);
                a.push1(1);
                a.op(0x5f);
                a.op(0x55);
                emit_event_log(&mut a, "Paused(address)", &[], &[SolType::Address], 1);
                a.op(0x00);
            }
            _ => {}
        }
    }
    a.finish()
}

// ---------------------------------------------------------------------------
// Extra parser / analysis tests helpers
// ---------------------------------------------------------------------------

fn parse_json_report(report: &SynthesisReport) -> serde_json::Value {
    let text = serde_json::to_string(report).expect("serialize report");
    serde_json::from_str(&text).expect("parse serialized report")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_dictionary_verification() {
    assert_eq!(
        signature_selector("totalSupply()"),
        [0x18, 0x16, 0x0d, 0xdd]
    );
    assert_eq!(
        signature_selector("transfer(address,uint256)"),
        signature_selector("many_msg_babbage(bytes1)")
    );
    assert_eq!(
        signature_selector("transferFrom(address,address,uint256)"),
        signature_selector("gasprice_bit_ether(int128)")
    );
    for cand in FN_CANDIDATES.iter() {
        assert_eq!(
            cand.selector,
            signature_selector(&cand.signature),
            "function selector mismatch for {}",
            cand.signature
        );
    }
    for cand in EVENT_CANDIDATES.iter() {
        assert_eq!(
            cand.topic0,
            signature_topic(&cand.signature),
            "event topic mismatch for {}",
            cand.signature
        );
    }
    for cand in ERROR_CANDIDATES.iter() {
        assert_eq!(
            cand.selector,
            signature_selector(&cand.signature),
            "error selector mismatch for {}",
            cand.signature
        );
    }
    assert_eq!(BUILTIN_ERROR_STRING, signature_selector("Error(string)"));
    assert_eq!(BUILTIN_PANIC, signature_selector("Panic(uint256)"));
}

#[test]
fn erc20_end_to_end_interface() {
    let report = synthesize(&build_erc20_fixture());
    assert_eq!(report.functions.len(), 3);
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    let total = by_sig.get("totalSupply()").expect("totalSupply");
    assert_eq!(total.mutability, Mutability::View);
    assert_eq!(total.returns, vec![SolType::Uint(256)]);
    assert_eq!(
        total.selector,
        format!("0x{}", hex4(signature_selector("totalSupply()")))
    );
    let bal = by_sig.get("balanceOf(address)").expect("balanceOf");
    assert_eq!(bal.params, vec![SolType::Address]);
    assert_eq!(bal.returns, vec![SolType::Uint(256)]);
    assert_eq!(bal.mutability, Mutability::View);
    assert_eq!(
        bal.selector,
        format!("0x{}", hex4(signature_selector("balanceOf(address)")))
    );
    let tr = by_sig.get("transfer(address,uint256)").expect("transfer");
    assert_eq!(tr.params, vec![SolType::Address, SolType::Uint(256)]);
    assert_eq!(tr.returns, vec![SolType::Bool]);
    assert_eq!(tr.mutability, Mutability::Nonpayable);
    assert_eq!(
        tr.selector,
        format!(
            "0x{}",
            hex4(signature_selector("transfer(address,uint256)"))
        )
    );
    // Event recovery.
    assert_eq!(report.events.len(), 1);
    let ev = &report.events[0];
    assert_eq!(ev.signature, "Transfer(address,address,uint256)");
    assert_eq!(ev.indexed_count, 2);
    assert_eq!(ev.unindexed_count, 1);
    assert_eq!(
        ev.topic0,
        format!("0x{}", hex32(signature_topic(&ev.signature)))
    );
    // Emitted interface must parse and preserve declarations.
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 3);
    assert_eq!(parsed.events.len(), 1);
    assert!(report.interface.contains("function transfer("));
    assert!(report.interface.contains("external"));
    assert!(report.interface.contains("returns (bool)"));
}

#[test]
fn erc4626_end_to_end_interface() {
    let report = synthesize(&build_erc4626_fixture());
    let parsed = assert_valid_interface(&report.interface);
    assert!(parsed.functions.len() >= 6);
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    for sig in [
        "asset()",
        "totalAssets()",
        "convertToShares(uint256)",
        "convertToAssets(uint256)",
        "deposit(uint256,address)",
        "withdraw(uint256,address,address)",
    ] {
        let f = by_sig.get(sig).unwrap_or_else(|| panic!("missing {sig}"));
        assert_eq!(f.selector, format!("0x{}", hex4(signature_selector(sig))));
    }
    assert_eq!(by_sig["asset()"].mutability, Mutability::View);
    assert_eq!(
        by_sig["deposit(uint256,address)"].mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        by_sig["withdraw(uint256,address,address)"].params,
        vec![SolType::Uint(256), SolType::Address, SolType::Address]
    );
    assert_eq!(
        by_sig["deposit(uint256,address)"].returns,
        vec![SolType::Uint(256)]
    );
    // Both Deposit and Withdraw events reachable.
    let ev_map: BTreeMap<&str, &EventReport> = report
        .events
        .iter()
        .map(|e| (e.signature.as_str(), e))
        .collect();
    assert!(ev_map.contains_key("Deposit(address,address,uint256,uint256)"));
    assert!(ev_map.contains_key("Withdraw(address,address,address,uint256,uint256)"));
    for ev in &report.events {
        assert_eq!(
            ev.topic0,
            format!("0x{}", hex32(signature_topic(&ev.signature)))
        );
    }
}

#[test]
fn erc721_functions_and_events() {
    // The event-only fixture is analyzed in its own test; here verify ERC-721 functions.
    let report = synthesize(&build_erc721_fixture());
    let parsed = assert_valid_interface(&report.interface);
    assert!(parsed.functions.len() >= 5);
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    assert_eq!(by_sig["ownerOf(uint256)"].returns, vec![SolType::Address]);
    assert_eq!(
        by_sig["getApproved(uint256)"].returns,
        vec![SolType::Address]
    );
    assert_eq!(by_sig["tokenURI(uint256)"].returns, vec![SolType::String]);
    assert_eq!(
        by_sig["isApprovedForAll(address,address)"].returns,
        vec![SolType::Bool]
    );
    // Dynamic return must carry memory location in the interface.
    assert!(report.interface.contains("returns (string memory)"));
    for f in &report.functions {
        assert_eq!(
            f.selector,
            format!("0x{}", hex4(signature_selector(&f.signature)))
        );
    }
}

#[test]
fn erc721_custom_events() {
    let report = synthesize(&build_erc721_event_only_fixture());
    let parsed = assert_valid_interface(&report.interface);
    assert!(parsed.events.len() >= 3);
    let map: BTreeMap<&str, &EventReport> = report
        .events
        .iter()
        .map(|e| (e.signature.as_str(), e))
        .collect();
    for sig in [
        "Transfer(address,address,uint256)",
        "Approval(address,address,uint256)",
        "ApprovalForAll(address,address,bool)",
    ] {
        let ev = map
            .get(sig)
            .unwrap_or_else(|| panic!("missing event {sig}"));
        assert_eq!(ev.topic0, format!("0x{}", hex32(signature_topic(sig))));
        assert_eq!(ev.indexed_count, 2);
        assert_eq!(ev.unindexed_count, 1);
    }
}

#[test]
fn payable_vault_mutability_precision() {
    let report = synthesize(&build_payable_vault_fixture());
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 5);
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    assert_eq!(by_sig["owner()"].mutability, Mutability::View);
    assert_eq!(
        by_sig["transferOwnership(address)"].mutability,
        Mutability::Nonpayable
    );
    assert_eq!(
        by_sig["renounceOwnership()"].mutability,
        Mutability::Nonpayable
    );
    assert_eq!(by_sig["deposit()"].mutability, Mutability::Payable);
    assert_eq!(
        by_sig["withdraw(uint256)"].mutability,
        Mutability::Nonpayable
    );
    assert!(
        report
            .interface
            .contains("function deposit() external payable;")
    );
    assert!(
        report
            .interface
            .contains("function owner() external view returns (address);")
    );
    // Ownership event verified by Keccak.
    let ev = report
        .events
        .iter()
        .find(|e| e.signature == "OwnershipTransferred(address,address)")
        .expect("OwnershipTransferred event");
    assert_eq!(
        ev.topic0,
        format!(
            "0x{}",
            hex32(signature_topic("OwnershipTransferred(address,address)"))
        )
    );
    assert_eq!(ev.indexed_count, 2);
    assert_eq!(ev.unindexed_count, 0);
    for f in &report.functions {
        assert_eq!(
            f.selector,
            format!("0x{}", hex4(signature_selector(&f.signature)))
        );
    }
}

#[test]
fn pure_math_library_mutability_and_types() {
    let report = synthesize(&build_pure_math_fixture());
    assert_eq!(report.functions.len(), 5);
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 5);
    for f in &report.functions {
        assert_eq!(f.mutability, Mutability::Pure, "{}", f.signature);
        assert_eq!(
            f.selector,
            format!("0x{}", hex4(signature_selector(&f.signature)))
        );
    }
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    assert_eq!(by_sig["add(uint256,uint256)"].params.len(), 2);
    assert_eq!(by_sig["mulDiv(uint256,uint256,uint256)"].params.len(), 3);
    assert_eq!(by_sig["abs(int256)"].params, vec![SolType::Int(256)]);
    assert_eq!(by_sig["abs(int256)"].returns, vec![SolType::Int(256)]);
}

#[test]
fn dynamic_bytes_string_and_uint_array_inference() {
    let report = synthesize(&build_dynamic_types_fixture());
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 6);
    let by_sig: BTreeMap<&str, &FnReport> = report
        .functions
        .iter()
        .map(|f| (f.signature.as_str(), f))
        .collect();
    assert_eq!(by_sig["hash(bytes32)"].params, vec![SolType::BytesN(32)]);
    assert_eq!(by_sig["hash(bytes32)"].returns, vec![SolType::BytesN(32)]);
    assert_eq!(by_sig["sum(uint256[])"].params, vec![SolType::UintArray]);
    assert_eq!(by_sig["sum(uint256[])"].returns, vec![SolType::Uint(256)]);
    assert_eq!(by_sig["echo(bytes)"].params, vec![SolType::Bytes]);
    assert_eq!(by_sig["echo(bytes)"].returns, vec![SolType::Bytes]);
    assert_eq!(by_sig["setName(string)"].params, vec![SolType::String]);
    assert_eq!(by_sig["getString()"].returns, vec![SolType::String]);
    assert_eq!(
        by_sig["tupleOf(address,uint256)"].returns,
        vec![SolType::Address, SolType::Uint(256)]
    );
    // Dynamic locations in emitted interface.
    assert!(report.interface.contains("bytes calldata"));
    assert!(report.interface.contains("uint256[] calldata"));
    assert!(report.interface.contains("string calldata"));
    assert!(report.interface.contains("returns (bytes memory)"));
    assert!(report.interface.contains("returns (string memory)"));
    for f in &report.functions {
        if f.known {
            assert_eq!(
                f.selector,
                format!("0x{}", hex4(signature_selector(&f.signature)))
            );
        }
    }
}

#[test]
fn unknown_selector_falls_back_to_fn_hex() {
    let report = synthesize(&build_unknown_fixture());
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    let expected_sel = signature_selector("mystery(uint256)");
    assert!(!f.known);
    assert_eq!(f.name, format!("fn_{}", hex4(expected_sel)));
    assert_eq!(f.signature, format!("fn_{}(uint256)", hex4(expected_sel)));
    assert_eq!(f.params, vec![SolType::Uint(256)]);
    assert_eq!(f.returns, vec![SolType::Uint(256)]);
    assert_eq!(f.mutability, Mutability::Nonpayable);
    assert_eq!(f.selector, format!("0x{}", hex4(expected_sel)));
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 1);
    assert!(parsed.functions[0].name.starts_with("fn_"));
}

#[test]
fn collision_disambiguation_prefers_transfer() {
    let report = synthesize(&build_collision_fixture());
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    assert_eq!(f.signature, "transfer(address,uint256)");
    assert!(f.known);
    assert_eq!(f.params, vec![SolType::Address, SolType::Uint(256)]);
    assert_eq!(f.returns, vec![SolType::Bool]);
    assert_eq!(f.mutability, Mutability::Nonpayable);
    assert_eq!(
        f.selector,
        format!(
            "0x{}",
            hex4(signature_selector("transfer(address,uint256)"))
        )
    );
}

#[test]
fn collision_disambiguation_ranking_unit() {
    // Same selector, different arity/type/return/mutability: deterministic score selection.
    let sel = signature_selector("transfer(address,uint256)");
    let params = vec![
        InferredType::explicit(SolType::Address),
        InferredType::explicit(SolType::Uint(256)),
    ];
    let returns = vec![InferredType::explicit(SolType::Bool)];
    let picked = select_fn_candidate(sel, &params, &returns, Mutability::Nonpayable)
        .expect("candidate selected");
    assert_eq!(picked.signature, "transfer(address,uint256)");

    // Wrong inferred arity forces a clean fallback rather than a bogus match.
    let params_one = vec![InferredType::explicit(SolType::BytesN(1))];
    let picked_one = select_fn_candidate(sel, &params_one, &[], Mutability::Nonpayable)
        .expect("collision candidate selected");
    assert_eq!(picked_one.signature, "many_msg_babbage(bytes1)");

    // Unknown selector with no candidates returns None (caller emits fn_<hex>).
    let unknown = signature_selector("mystery(uint256)");
    assert!(
        select_fn_candidate(
            unknown,
            &[InferredType::explicit(SolType::Uint(256))],
            &[InferredType::explicit(SolType::Uint(256))],
            Mutability::Nonpayable
        )
        .is_none()
    );

    // transferFrom collision selects transferFrom by arity/type, not gasprice_bit_ether.
    let sel_from = signature_selector("transferFrom(address,address,uint256)");
    let picked_from = select_fn_candidate(
        sel_from,
        &[
            InferredType::explicit(SolType::Address),
            InferredType::explicit(SolType::Address),
            InferredType::explicit(SolType::Uint(256)),
        ],
        &[InferredType::explicit(SolType::Bool)],
        Mutability::Nonpayable,
    )
    .expect("transferFrom selected");
    assert_eq!(
        picked_from.signature,
        "transferFrom(address,address,uint256)"
    );
}

#[test]
fn div_selector_extraction_pattern() {
    let report = synthesize(&build_div_selector_fixture());
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    assert_eq!(f.signature, "totalSupply()");
    assert_eq!(f.mutability, Mutability::View);
    assert_eq!(
        f.selector,
        format!("0x{}", hex4(signature_selector("totalSupply()")))
    );
}

#[test]
fn binary_search_dispatcher_recovery() {
    let report = synthesize(&build_binary_search_fixture());
    assert_eq!(report.functions.len(), 4);
    let sigs: BTreeSet<&str> = report
        .functions
        .iter()
        .map(|f| f.signature.as_str())
        .collect();
    for expected in [
        "balanceOf(address)",
        "totalSupply()",
        "owner()",
        "decimals()",
    ] {
        assert!(sigs.contains(expected), "missing {expected}");
    }
    for f in &report.functions {
        assert_eq!(
            f.selector,
            format!("0x{}", hex4(signature_selector(&f.signature)))
        );
    }
    assert_eq!(report.functions.len(), 4);
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions.len(), 4);
}

#[test]
fn custom_events_and_errors_are_recovered_and_builtins_filtered() {
    let report = synthesize(&build_events_and_errors_fixture());
    let ev_map: BTreeMap<&str, &EventReport> = report
        .events
        .iter()
        .map(|e| (e.signature.as_str(), e))
        .collect();
    for sig in [
        "Minted(address,uint256)",
        "Burned(address,uint256)",
        "Paused(address)",
    ] {
        let ev = ev_map.get(sig).unwrap_or_else(|| panic!("missing {sig}"));
        assert_eq!(ev.topic0, format!("0x{}", hex32(signature_topic(sig))));
    }
    let err_map: BTreeMap<&str, &ErrorReport> = report
        .errors
        .iter()
        .map(|e| (e.signature.as_str(), e))
        .collect();
    for sig in ["Unauthorized(address)", "ZeroAddress()"] {
        let err = err_map.get(sig).unwrap_or_else(|| panic!("missing {sig}"));
        assert_eq!(err.selector, format!("0x{}", hex4(signature_selector(sig))));
    }
    assert!(!err_map.contains_key("Error(string)"));
    assert!(!err_map.contains_key("Panic(uint256)"));
    assert!(
        !report
            .errors
            .iter()
            .any(|e| e.selector == "0x08c379a0" || e.selector == "0x4e487b71")
    );
    // Emitted interface includes errors/events and parses.
    let parsed = assert_valid_interface(&report.interface);
    assert!(parsed.errors.len() >= 2);
    assert!(parsed.events.len() >= 3);
    assert!(report.interface.contains("error Unauthorized(address"));
    assert!(
        report
            .interface
            .contains("event Minted(address indexed arg0, uint256 arg1);")
    );
}

#[test]
fn anti_spoofing_dead_blocks_ignored() {
    // Reachable one function, then a dead block with fake selector/event/error stuffing.
    let real_sig = "totalSupply()";
    let fake_sel = signature_selector("transfer(address,uint256)");
    let fake_topic = signature_topic("Transfer(address,address,uint256)");
    let fake_err = signature_selector("Unauthorized(address)");
    let mut a = Asm::new();
    a.op(0x36);
    a.push1(4);
    a.op(0x10);
    a.jumpi("rev");
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(signature_selector(real_sig));
    a.op(0x14);
    a.jumpi("real");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("real");
    a.emit_nonpayable_guard("ok");
    a.op(0x5f);
    a.op(0x54);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    // Dead block after RETURN (no incoming edge).
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.push4_sel(fake_sel);
    a.op(0x14);
    a.op(0x50);
    a.push_word(fake_topic);
    a.push1(0x20);
    a.op(0x5f);
    a.op(0xa2);
    emit_revert_bytes(&mut a, "Unauthorized(address)");
    let raw = a.finish();
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].signature, real_sig);
    assert!(
        report.events.is_empty(),
        "dead event leaked: {:?}",
        report.events
    );
    assert!(
        report.errors.is_empty(),
        "dead error leaked: {:?}",
        report.errors
    );
    assert!(!report.interface.contains(&hex4(fake_sel)));
    assert_ne!(signature_selector("totalSupply()"), fake_sel);
    assert_ne!(fake_err, BUILTIN_ERROR_STRING);
}

#[test]
fn anti_spoofing_cbor_tail_ignored() {
    let base = build_div_selector_fixture();
    // Construct a valid Solidity-like CBOR metadata tail containing fake selector/topic bytes.
    let fake_sel = signature_selector("transfer(address,uint256)");
    let fake_topic = signature_topic("Transfer(address,address,uint256)");
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xa2, 0x64]);
    payload.extend_from_slice(b"ipfs");
    payload.extend_from_slice(&[0x58, 0x20]);
    payload.extend_from_slice(&fake_topic);
    payload.extend_from_slice(&[0x64]);
    payload.extend_from_slice(b"solc");
    payload.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let cbor_len = u16::try_from(payload.len()).expect("small cbor");
    let mut raw = base.clone();
    raw.extend_from_slice(&payload);
    raw.extend_from_slice(&cbor_len.to_be_bytes());
    let (exec, meta) = strip_metadata(&raw);
    assert!(meta.is_some());
    assert_eq!(exec.len(), base.len());
    let report = synthesize(&raw);
    assert!(
        report
            .functions
            .iter()
            .all(|f| f.signature != "transfer(address,uint256)")
    );
    assert!(
        report
            .functions
            .iter()
            .any(|f| f.signature == "totalSupply()")
    );
    assert!(report.events.is_empty());
    let _ = fake_sel;
}

#[test]
fn anti_spoofing_unreachable_selector_in_branch_not_taken() {
    // Unreachable code after an unconditional JUMP/STOP is ignored even if it contains EQ+JUMPI.
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(signature_selector("owner()"));
    a.op(0x14);
    a.jumpi("real");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("real");
    a.emit_nonpayable_guard("ok");
    a.op(0x5f);
    a.op(0x54);
    a.push_bytes(&[0xff; 20]);
    a.op(0x16);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    // Dead block after RETURN: fake selector dispatch and fake revert.
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.push4_sel(signature_selector("transfer(address,uint256)"));
    a.op(0x14);
    a.jump("real");
    emit_revert_bytes(&mut a, "ZeroAddress()");
    let report = synthesize(&a.finish());
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].signature, "owner()");
    assert!(report.errors.is_empty());
}

#[test]
fn empty_fallback_proxy_only_contracts_do_not_panic() {
    let empty = synthesize(&[]);
    assert!(empty.functions.is_empty());
    assert!(empty.events.is_empty());
    assert!(empty.errors.is_empty());
    let parsed = assert_valid_interface(&empty.interface);
    assert!(parsed.functions.is_empty());
    assert!(empty.interface.contains("pragma solidity ^0.8.20;"));
    assert!(empty.interface.contains("interface IRecovered {"));

    // Fallback-only: CALLDATASIZE guard jumps to a revert fallback; no selectors.
    let mut a = Asm::new();
    a.op(0x36);
    a.push1(4);
    a.op(0x10);
    a.jumpi("fallback");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fallback");
    a.op(0x00);
    let fb = synthesize(&a.finish());
    assert!(fb.functions.is_empty());
    let _ = assert_valid_interface(&fb.interface);

    // Proxy-like contract: delegatecall then return.
    let mut p = Asm::new();
    p.op(0x5f);
    p.op(0x5f);
    p.op(0x5f);
    p.op(0x5f);
    p.op(0x5f);
    p.op(0x5f);
    p.op(0xf4); // DELEGATECALL
    p.op(0x50);
    p.op(0x00);
    let proxy = synthesize(&p.finish());
    let _ = assert_valid_interface(&proxy.interface);
}

#[test]
fn parser_negative_missing_external() {
    for bad in [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo() view returns (uint256);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo() returns (uint256);\n}\n",
    ] {
        let err = parse_interface(bad).expect_err("missing external must fail");
        assert!(err.contains("missing 'external'"), "{err}");
    }
}

#[test]
fn parser_negative_missing_dynamic_data_location() {
    for bad in [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(bytes) external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(string) external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(uint256[]) external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external returns (bytes);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external returns (string);\n}\n",
    ] {
        let err = parse_interface(bad).expect_err("missing dynamic location must fail");
        assert!(err.contains("requires"), "{err}");
    }
}

#[test]
fn parser_negative_invalid_mutability_combinations() {
    for bad in [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external payable view;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external pure view;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external payable pure;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external nonpayable;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external view pure;\n}\n",
    ] {
        let err = parse_interface(bad).expect_err("invalid mutability must fail");
        assert!(
            err.contains("mutability") || err.contains("nonpayable"),
            "{err}"
        );
    }
}

#[test]
fn parser_negative_duplicate_signatures() {
    let dup_fn = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(uint256 a) external;\n    function f(uint256 b) external;\n}\n";
    assert!(
        parse_interface(dup_fn)
            .expect_err("duplicate function")
            .contains("duplicate")
    );
    let dup_event = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(address a);\n    event E(address b);\n}\n";
    assert!(
        parse_interface(dup_event)
            .expect_err("duplicate event")
            .contains("duplicate")
    );
    let dup_error = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(uint256 a);\n    error E(uint256 b);\n}\n";
    assert!(
        parse_interface(dup_error)
            .expect_err("duplicate error")
            .contains("duplicate")
    );
}

#[test]
fn parser_negative_malformed_and_bad_identifiers() {
    let bad_cases = [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo( external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo() external\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function bad-name() external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function $bad() external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo(uint256 calldata) external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(bytes calldata x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(bytes calldata x);\n}\n",
        "pragma solidity ^0.8.19;\ninterface IRecovered {\n}\n",
        "pragma solidity ^0.8.20;\ninterface Wrong {\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function foo() external; }\n trailing\n",
    ];
    for bad in bad_cases {
        assert!(parse_interface(bad).is_err(), "should reject: {bad}");
    }
}

#[test]
fn parser_accepts_valid_interface_features() {
    let src = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(uint256, bytes32);\n    event Ev(address indexed from, bytes32 indexed id, uint256 value);\n    function f(bytes calldata a, string calldata b, uint256[] calldata c) external view returns (bytes memory, string memory, uint256);\n    function g() external pure returns (bool);\n    function h() external payable;\n}\n";
    let parsed = assert_valid_interface(src);
    assert_eq!(parsed.functions.len(), 3);
    assert_eq!(parsed.events.len(), 1);
    assert_eq!(parsed.errors.len(), 1);
    assert_eq!(parsed.functions[0].mutability, Mutability::View);
    assert_eq!(parsed.functions[1].mutability, Mutability::Pure);
    assert_eq!(parsed.functions[2].mutability, Mutability::Payable);
    assert_eq!(parsed.functions[0].params.len(), 3);
    assert_eq!(parsed.functions[0].params[0].name.as_deref(), Some("a"));
    assert_eq!(
        parsed.functions[0].params[0].location.as_deref(),
        Some("calldata")
    );
    assert!(parsed.events[0].params[0].indexed);
    assert_eq!(parsed.events[0].params[0].name.as_deref(), Some("from"));
    assert_eq!(parsed.events[0].name, "Ev");
    assert_eq!(parsed.events[0].signature, "Ev(address,bytes32,uint256)");
    assert_eq!(parsed.errors[0].name, "E");
    assert_eq!(parsed.errors[0].params.len(), 2);
    assert_eq!(parsed.errors[0].signature, "E(uint256,bytes32)");
    assert_eq!(parsed.functions[0].signature, "f(bytes,string,uint256[])");
}

#[test]
fn emitter_canonical_sorting_and_determinism() {
    let raw = build_dynamic_types_fixture();
    let a = synthesize(&raw);
    let b = synthesize(&raw);
    assert_eq!(a, b);
    assert_eq!(a.interface, b.interface);
    // Lexicographic canonical ordering within each section.
    let fn_lines: Vec<&str> = a
        .interface
        .lines()
        .filter(|l| l.trim_start().starts_with("function "))
        .collect();
    let mut sorted = fn_lines.clone();
    sorted.sort();
    assert_eq!(fn_lines, sorted);
    let ev_lines: Vec<&str> = a
        .interface
        .lines()
        .filter(|l| l.trim_start().starts_with("event "))
        .collect();
    let mut sorted_ev = ev_lines.clone();
    sorted_ev.sort();
    assert_eq!(ev_lines, sorted_ev);
    let err_lines: Vec<&str> = a
        .interface
        .lines()
        .filter(|l| l.trim_start().starts_with("error "))
        .collect();
    let mut sorted_err = err_lines.clone();
    sorted_err.sort();
    assert_eq!(err_lines, sorted_err);
    assert!(
        a.interface
            .starts_with("pragma solidity ^0.8.20;\n\ninterface IRecovered {\n")
    );
    let _ = assert_valid_interface(&a.interface);
}

#[test]
fn json_report_is_deterministic_and_escaped() {
    let raw = build_erc20_fixture();
    let report = synthesize(&raw);
    let text1 = serde_json::to_string_pretty(&report).expect("json");
    let text2 = serde_json::to_string_pretty(&synthesize(&raw)).expect("json2");
    assert_eq!(text1, text2);
    let value = parse_json_report(&report);
    assert_eq!(value["functions"].as_array().unwrap().len(), 3);
    assert_eq!(value["events"].as_array().unwrap().len(), 1);
    assert!(value["functions"][0]["mutability"].is_string());
    assert_eq!(value["interface"].as_str().unwrap(), report.interface);
    assert!(value["codehash"].as_str().unwrap().starts_with("0x"));
    assert!(value["exec_len"].as_u64().unwrap() > 0);
    // Ensure no raw newlines survive inside JSON string values.
    assert!(text1.contains("\\n"));
    // Re-parse report from JSON must round-trip if deserialized? We only need validity/escaping.
    let parsed_json: serde_json::Value = serde_json::from_str(&text1).expect("valid json");
    assert_eq!(parsed_json, value);
}

#[test]
fn latency_24kib_contract_and_adversarial_bounds() {
    // Build a realistic ~24 KiB dispatcher + repeated body instructions.
    let sigs = [
        "totalSupply()",
        "balanceOf(address)",
        "transfer(address,uint256)",
        "approve(address,uint256)",
        "allowance(address,address)",
        "owner()",
        "deposit()",
        "getReserves()",
    ];
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    for (idx, sig) in sigs.iter().enumerate() {
        a.op(0x80);
        a.push4_sel(signature_selector(sig));
        a.op(0x14);
        a.jumpi(&format!("f{idx}"));
    }
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    for (idx, sig) in sigs.iter().enumerate() {
        a.jumpdest(&format!("f{idx}"));
        a.emit_nonpayable_guard(&format!("ok{idx}"));
        if *sig == "balanceOf(address)" {
            emit_params_marker(&mut a, &SolType::Address, 0);
        } else if *sig == "transfer(address,uint256)" || *sig == "approve(address,uint256)" {
            emit_params_marker(&mut a, &SolType::Address, 0);
            emit_params_marker(&mut a, &SolType::Uint(256), 1);
        } else if *sig == "allowance(address,address)" {
            emit_params_marker(&mut a, &SolType::Address, 0);
            emit_params_marker(&mut a, &SolType::Address, 1);
        }
        // Pad body with harmless deterministic operations to reach ~24 KiB total.
        for _ in 0..140 {
            a.push1(1);
            a.op(0x50); // PUSH1 1; POP
        }
        if *sig == "owner()" {
            emit_body_for_type(&mut a, &SolType::Address);
        } else {
            asm_return_uint(&mut a);
        }
    }
    let mut raw = a.finish();
    while raw.len() < 24 * 1024 {
        // Reachable-free padding after the last RETURN? STOP at end of body; append NOP-ish
        // unreachable bytes after a STOP to reach the 24 KiB bound without changing dispatch.
        raw.extend_from_slice(&[0x00]);
    }
    assert!(raw.len() >= 24 * 1024);
    let start = Instant::now();
    let report = synthesize(&raw);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB synthesis took {elapsed:?}"
    );
    assert!(report.functions.len() >= 6);
    let _ = assert_valid_interface(&report.interface);

    // Adversarial malformed/repeated opcode stream must stay bounded and not panic.
    let mut adversarial = vec![0x80u8, 0x01]; // DUP1; ADD repeated (not passed to evm_re::analyze)
    adversarial.extend(std::iter::repeat_n(0x80u8, 4096));
    adversarial.extend(std::iter::repeat_n(0xfeu8, 256));
    let start2 = Instant::now();
    let adv_report = synthesize(&adversarial);
    assert!(
        start2.elapsed() < Duration::from_secs(1),
        "adversarial synthesis exceeded latency bound"
    );
    let _ = assert_valid_interface(&adv_report.interface);
}

#[test]
fn mutability_staticcall_counts_as_view_not_pure() {
    let sig = "totalSupply()";
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(signature_selector(sig));
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    // STATICCALL with six zero args then POP result.
    for _ in 0..6 {
        a.op(0x5f);
    }
    a.op(0xfa); // STATICCALL
    a.op(0x50);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    let report = synthesize(&a.finish());
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].mutability, Mutability::View);
}

#[test]
fn callvalue_guard_absent_is_payable() {
    let sig = "deposit()";
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(signature_selector(sig));
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    // no CALLVALUE guard; writes storage -> payable
    a.push1(1);
    a.op(0x5f);
    a.op(0x55);
    a.op(0x00);
    let report = synthesize(&a.finish());
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].mutability, Mutability::Payable);
    assert_eq!(
        report.functions[0].selector,
        format!("0x{}", hex4(signature_selector(sig)))
    );
}

#[test]
fn param_mask_inference_uint_variants() {
    let cases = [
        ("uint8", SolType::Uint(8)),
        ("uint64", SolType::Uint(64)),
        ("uint128", SolType::Uint(128)),
    ];
    for (name, expected) in cases {
        let sig = format!("mystery{name}({name})");
        let sel = signature_selector(&sig);
        let mut a = Asm::new();
        a.op(0x5f);
        a.op(0x35);
        a.push1(0xe0);
        a.op(0x1c);
        a.op(0x80);
        a.push4_sel(sel);
        a.op(0x14);
        a.jumpi("fn");
        a.jump("rev");
        a.jumpdest("rev");
        a.op(0x5f);
        a.op(0x5f);
        a.op(0xfd);
        a.jumpdest("fn");
        a.emit_nonpayable_guard("ok");
        emit_params_marker(&mut a, &expected, 0);
        a.op(0x5f);
        a.op(0x54);
        a.op(0x5f);
        a.op(0x52);
        emit_static_return(&mut a, 0);
        let report = synthesize(&a.finish());
        assert_eq!(report.functions.len(), 1);
        assert_eq!(report.functions[0].params, vec![expected.clone()]);
        assert!(!report.functions[0].known);
    }
}

#[test]
fn bool_calldata_mask_and_iszero_inference() {
    let sig = "mysteryBool(bool)";
    let sel = signature_selector(sig);
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    emit_params_marker(&mut a, &SolType::Bool, 0);
    a.push1(1);
    a.push1(1);
    a.op(0x14);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    let report = synthesize(&a.finish());
    assert_eq!(report.functions[0].params, vec![SolType::Bool]);
    assert_eq!(report.functions[0].returns, vec![SolType::Bool]);
}

#[test]
fn bytes32_and_int256_param_inference() {
    let sig = "mysteryBytes32(bytes32,int256)";
    let sel = signature_selector(sig);
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    emit_params_marker(&mut a, &SolType::BytesN(32), 0);
    emit_params_marker(&mut a, &SolType::Int(256), 1);
    a.emit_load_slot(0);
    a.op(0x5f);
    a.op(0x52);
    emit_static_return(&mut a, 0);
    let report = synthesize(&a.finish());
    assert_eq!(
        report.functions[0].params,
        vec![SolType::BytesN(32), SolType::Int(256)]
    );
    assert_eq!(report.functions[0].returns, vec![SolType::BytesN(32)]);
}

#[test]
fn tuple_return_inference() {
    let report = synthesize(&build_dynamic_types_fixture());
    let f = report
        .functions
        .iter()
        .find(|f| f.signature == "tupleOf(address,uint256)")
        .expect("tupleOf");
    assert_eq!(f.returns, vec![SolType::Address, SolType::Uint(256)]);
    assert!(report.interface.contains("returns (address, uint256)"));
}

#[test]
fn void_return_inference() {
    let report = synthesize(&build_payable_vault_fixture());
    let f = report
        .functions
        .iter()
        .find(|f| f.signature == "renounceOwnership()")
        .expect("renounceOwnership");
    assert!(f.returns.is_empty());
    assert!(
        report
            .interface
            .contains("function renounceOwnership() external;")
    );
}

#[test]
fn event_unindexed_count_from_log_data_size() {
    let report = synthesize(&build_events_and_errors_fixture());
    let minted = report
        .events
        .iter()
        .find(|e| e.signature == "Minted(address,uint256)")
        .expect("Minted");
    assert_eq!(minted.indexed_count, 1);
    assert_eq!(minted.unindexed_count, 1);
    let paused = report
        .events
        .iter()
        .find(|e| e.signature == "Paused(address)")
        .expect("Paused");
    assert_eq!(paused.indexed_count, 0);
    assert_eq!(paused.unindexed_count, 1);
}

#[test]
fn duplicate_signature_parser_rejects_overload_same_signature_only() {
    let ok = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(uint256 a) external;\n    function f(address a) external;\n}\n";
    let parsed = assert_valid_interface(ok);
    assert_eq!(parsed.functions.len(), 2);
    let bad = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(uint256 a) external;\n    function f(uint256) external;\n}\n";
    assert!(parse_interface(bad).is_err());
}

#[test]
fn interface_emitter_rejects_invalid_if_mutated() {
    // Take valid emitted interface and ensure parser catches corruptions.
    let report = synthesize(&build_erc20_fixture());
    let valid = report.interface;
    assert_valid_interface(&valid);
    let no_external = valid.replacen(" external", "", 1);
    assert!(parse_interface(&no_external).is_err());
    let no_pragma = valid.replace("pragma solidity ^0.8.20;\n", "");
    assert!(parse_interface(&no_pragma).is_err());
    let dup = valid.replace(
        "    function totalSupply() external view returns (uint256);\n",
        "    function totalSupply() external view returns (uint256);\n    function totalSupply() external view returns (uint256);\n",
    );
    assert!(parse_interface(&dup).is_err());
}

#[test]
fn selector_collision_unknown_fallback_without_known_match() {
    // Known selector but bytecode arity/types contradict every candidate -> fn_<hex> fallback.
    let sel = signature_selector("transfer(address,uint256)");
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(sel);
    a.op(0x14);
    a.jumpi("fn");
    a.jump("rev");
    a.jumpdest("rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("fn");
    a.emit_nonpayable_guard("ok");
    // One uint64 parameter only: neither transfer (2 args) nor many_msg_babbage(bytes1) matches.
    emit_params_marker(&mut a, &SolType::Uint(64), 0);
    a.op(0x00);
    let report = synthesize(&a.finish());
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    assert!(!f.known);
    assert_eq!(f.name, format!("fn_{}", hex4(sel)));
    assert_eq!(f.params, vec![SolType::Uint(64)]);
    assert_eq!(f.selector, format!("0x{}", hex4(sel)));
}

#[test]
fn event_dictionary_topic_keccak_matches_fixture_topics() {
    let report = synthesize(&build_events_and_errors_fixture());
    for ev in &report.events {
        assert_eq!(
            ev.topic0,
            format!("0x{}", hex32(signature_topic(&ev.signature))),
            "recovered event topic0 must match its signature"
        );
    }
    let report2 = synthesize(&build_payable_vault_fixture());
    for ev in &report2.events {
        assert_eq!(
            ev.topic0,
            format!("0x{}", hex32(signature_topic(&ev.signature)))
        );
    }
}

#[test]
fn report_contains_codehash_and_exec_len_after_metadata_strip() {
    let raw = build_div_selector_fixture();
    let report = synthesize(&raw);
    assert_eq!(report.codehash, keccak_hex(&raw));
    assert_eq!(report.exec_len, raw.len());
    assert!(!report.has_fallback_or_receive);
    let report_erc20 = synthesize(&build_erc20_fixture());
    assert!(!report_erc20.has_fallback_or_receive);
}

#[test]
fn emitted_interface_roundtrips_canonical_signatures() {
    let raw = build_dynamic_types_fixture();
    let report = synthesize(&raw);
    let parsed = assert_valid_interface(&report.interface);
    let mut parsed_fns: Vec<String> = parsed
        .functions
        .iter()
        .map(|f| f.signature.clone())
        .collect();
    parsed_fns.sort();
    let mut report_fns: Vec<String> = report
        .functions
        .iter()
        .map(|f| f.signature.clone())
        .collect();
    report_fns.sort();
    assert_eq!(parsed_fns, report_fns);
    for fnr in &parsed.functions {
        if fnr.returns.iter().any(|p| p.ty.is_dynamic()) {
            assert!(
                fnr.returns
                    .iter()
                    .filter(|p| p.ty.is_dynamic())
                    .all(|p| p.location.is_some())
            );
        }
    }
}

#[test]
fn parser_rejects_trailing_garbage_and_unclosed_brace() {
    let base = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external;\n}\n";
    assert_valid_interface(base);
    assert!(parse_interface(&format!("{base} function x() external;")).is_err());
    assert!(parse_interface(&base.replacen('}', "", 1)).is_err());
    assert!(
        parse_interface(&base.replace("interface IRecovered {", "contract IRecovered {")).is_err()
    );
}

#[test]
fn multiple_events_and_errors_in_same_reachable_body() {
    // Safe transfer emits Transfer + Approval; both reachable from one body.
    let report = synthesize(&build_erc721_event_only_fixture());
    let slugs: BTreeSet<&str> = report.events.iter().map(|e| e.signature.as_str()).collect();
    assert!(slugs.contains("Transfer(address,address,uint256)"));
    assert!(slugs.contains("Approval(address,address,uint256)"));
    assert!(slugs.contains("ApprovalForAll(address,address,bool)"));
    assert!(report.functions.len() >= 2);
}

// ---------------------------------------------------------------------------
// Red-team regression tests
// ---------------------------------------------------------------------------

fn build_single_selector_contract(
    selector: [u8; 4],
    with_default_guard: bool,
    body: impl FnOnce(&mut Asm),
) -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4_sel(selector);
    a.op(0x14);
    a.jumpi("rt_fn");
    a.jump("rt_rev");
    a.jumpdest("rt_rev");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.jumpdest("rt_fn");
    if with_default_guard {
        a.emit_nonpayable_guard("rt_guard_ok");
    }
    body(&mut a);
    a.finish()
}

#[test]
fn redteam_mutability_both_nonpayable_guard_shapes() {
    // solc 0.8 shape: CALLVALUE ISZERO JUMPI over a REVERT block.
    let solc_raw =
        build_single_selector_contract(signature_selector("mysteryViewSolc()"), true, |a| {
            a.op(0x5f);
            a.op(0x54); // SLOAD -> view
            a.op(0x50);
            a.op(0x5f);
            a.op(0x5f);
            a.op(0x55); // SSTORE -> state modifying
            a.op(0x00);
        });
    let solc = synthesize(&solc_raw);
    assert_eq!(solc.functions.len(), 1);
    assert_eq!(solc.functions[0].mutability, Mutability::Nonpayable);
    assert!(!solc.interface.contains("payable"));

    // Direct shape: CALLVALUE PUSH dest JUMPI -> REVERT on nonzero callvalue.
    let direct_raw =
        build_single_selector_contract(signature_selector("mysteryViewDirect()"), false, |a| {
            a.op(0x34); // CALLVALUE condition
            a.push_label("rt_direct_rev");
            a.op(0x57); // JUMPI nonzero -> revert
            a.op(0x5f);
            a.op(0x54); // SLOAD -> view
            a.op(0x50);
            a.op(0x5f);
            a.op(0x5f);
            a.op(0x55); // SSTORE -> state modifying
            a.op(0x00);
            a.jumpdest("rt_direct_rev");
            a.op(0x5f);
            a.op(0x5f);
            a.op(0xfd);
        });
    let direct = synthesize(&direct_raw);
    assert_eq!(direct.functions.len(), 1);
    assert_eq!(direct.functions[0].mutability, Mutability::Nonpayable);
    assert!(!direct.interface.contains("payable"));
}

#[test]
fn redteam_deposit_callvalue_to_sstore_is_payable() {
    // Reading CALLVALUE into SSTORE with no guard is payable, never nonpayable.
    let raw = build_single_selector_contract(signature_selector("deposit()"), false, |a| {
        a.op(0x34); // CALLVALUE
        a.op(0x5f); // key 0
        a.op(0x55); // SSTORE
        a.op(0x00);
    });
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].mutability, Mutability::Payable);
    assert!(
        report
            .interface
            .contains("function deposit() external payable;")
    );

    // Guard that rejects callvalue == 0 (require(msg.value > 0)) is still payable.
    let zero_reject_raw =
        build_single_selector_contract(signature_selector("depositMore()"), false, |a| {
            a.op(0x34); // CALLVALUE
            a.op(0x15); // ISZERO -> true when zero
            a.push_label("rt_zero_rev");
            a.op(0x57); // zero jumps to revert
            a.op(0x34);
            a.op(0x5f);
            a.op(0x55);
            a.op(0x00);
            a.jumpdest("rt_zero_rev");
            a.op(0x5f);
            a.op(0x5f);
            a.op(0xfd);
        });
    let zero_reject = synthesize(&zero_reject_raw);
    assert_eq!(zero_reject.functions.len(), 1);
    assert_eq!(
        zero_reject.functions[0].mutability,
        Mutability::Payable,
        "rejecting zero callvalue must not become a nonpayable guard"
    );
}

#[test]
fn redteam_every_environment_read_opcode_promotes_to_view() {
    // Opcodes that need a zero-supplied input before the read opcode.
    let input_reads: &[(&str, u8)] = &[
        ("SLOAD", 0x54),
        ("TLOAD", 0x5c),
        ("BALANCE", 0x31),
        ("EXTCODESIZE", 0x3b),
        ("BLOCKHASH", 0x40),
        ("BLOBHASH", 0x49),
        ("EXTCODEHASH", 0x3f),
    ];
    for (name, op) in input_reads {
        let sel = signature_selector(&format!("read{name}()"));
        let raw = build_single_selector_contract(sel, true, |a| {
            a.op(0x5f);
            a.op(*op);
            a.op(0x50);
            a.op(0x00);
        });
        let report = synthesize(&raw);
        assert_eq!(report.functions.len(), 1);
        assert_eq!(
            report.functions[0].mutability,
            Mutability::View,
            "{name} must promote to view"
        );
    }

    let nullary_reads: &[(&str, u8)] = &[
        ("SELFBALANCE", 0x47),
        ("TIMESTAMP", 0x42),
        ("NUMBER", 0x43),
        ("CALLER", 0x33),
        ("ADDRESS", 0x30),
        ("CHAINID", 0x46),
        ("BLOBBASEFEE", 0x4a),
        ("ORIGIN", 0x32),
        ("GASPRICE", 0x3a),
        ("COINBASE", 0x41),
        ("PREVRANDAO", 0x44),
        ("GASLIMIT", 0x45),
        ("BASEFEE", 0x48),
    ];
    for (name, op) in nullary_reads {
        let sel = signature_selector(&format!("read{name}()"));
        let raw = build_single_selector_contract(sel, true, |a| {
            a.op(*op);
            a.op(0x50);
            a.op(0x00);
        });
        let report = synthesize(&raw);
        assert_eq!(report.functions.len(), 1);
        assert_eq!(
            report.functions[0].mutability,
            Mutability::View,
            "{name} must promote to view"
        );
    }

    // STATICCALL reads external state and must force view (not pure).
    let staticcall_raw =
        build_single_selector_contract(signature_selector("readStaticcall()"), true, |a| {
            for _ in 0..6 {
                a.op(0x5f);
            }
            a.op(0xfa);
            a.op(0x50);
            a.op(0x00);
        });
    let staticcall = synthesize(&staticcall_raw);
    assert_eq!(staticcall.functions[0].mutability, Mutability::View);

    // Baseline pure arithmetic with a nonpayable guard remains pure.
    let pure_raw = build_single_selector_contract(signature_selector("pureAdd()"), true, |a| {
        a.push1(1);
        a.push1(2);
        a.op(0x01);
        a.op(0x50);
        a.op(0x00);
    });
    let pure = synthesize(&pure_raw);
    assert_eq!(pure.functions[0].mutability, Mutability::Pure);
}

#[test]
fn redteam_every_state_mutating_opcode_prevents_view_or_pure() {
    let cases: &[(&str, u8, usize, bool)] = &[
        ("SSTORE", 0x55, 2, false),
        ("TSTORE", 0x5d, 2, false),
        ("LOG0", 0xa0, 2, false),
        ("LOG1", 0xa1, 3, false),
        ("LOG2", 0xa2, 4, false),
        ("LOG3", 0xa3, 5, false),
        ("LOG4", 0xa4, 6, false),
        ("CREATE", 0xf0, 3, true),
        ("CREATE2", 0xf5, 4, true),
        ("CALL", 0xf1, 7, true),
        ("CALLCODE", 0xf2, 7, true),
        ("DELEGATECALL", 0xf4, 6, true),
        ("SELFDESTRUCT", 0xff, 1, false),
    ];
    for (name, op, inputs, has_output) in cases {
        let sel = signature_selector(&format!("mutate{name}()"));
        let raw = build_single_selector_contract(sel, true, |a| {
            for _ in 0..*inputs {
                a.op(0x5f);
            }
            a.op(*op);
            if *has_output {
                a.op(0x50);
                a.op(0x00);
            }
        });
        let report = synthesize(&raw);
        assert_eq!(report.functions.len(), 1, "{name}");
        assert_eq!(
            report.functions[0].mutability,
            Mutability::Nonpayable,
            "{name} must prevent view/pure"
        );
        assert_valid_interface(&report.interface);
    }
}

#[test]
fn redteam_emitter_never_emits_illegal_payable_view_or_pure() {
    let mutateness = [
        Mutability::Pure,
        Mutability::View,
        Mutability::Nonpayable,
        Mutability::Payable,
    ];
    for m in mutateness {
        let fns = vec![FnReport {
            selector: format!("0x{}", hex4(signature_selector("f(uint256)"))),
            signature: "f(uint256)".to_string(),
            name: "f".to_string(),
            params: vec![SolType::Uint(256)],
            returns: vec![SolType::Bytes],
            mutability: m,
            entry_pc: 0,
            known: false,
        }];
        let events = vec![EventReport {
            topic0: format!("0x{}", hex32(signature_topic("E(bytes,uint256)"))),
            signature: "E(bytes,uint256)".to_string(),
            name: "E".to_string(),
            indexed_count: 0,
            unindexed_count: 2,
            log_arity: 1,
            indexed_positions: Vec::new(),
            types: vec![SolType::Bytes, SolType::Uint(256)],
            known: false,
        }];
        let errors = vec![ErrorReport {
            selector: format!("0x{}", hex4(signature_selector("E(bytes)"))),
            signature: "E(bytes)".to_string(),
            name: "E".to_string(),
            params: vec![SolType::Bytes],
            known: false,
        }];
        let iface = emit_interface(&fns, &events, &errors);
        assert_valid_interface(&iface);
        assert!(!iface.contains("payable view"));
        assert!(!iface.contains("payable pure"));
        // Dynamic event/error parameters must never carry data locations.
        let ev_line = iface
            .lines()
            .find(|l| l.trim_start().starts_with("event "))
            .expect("event line");
        assert!(!ev_line.contains("calldata") && !ev_line.contains("memory"));
        let err_line = iface
            .lines()
            .find(|l| l.trim_start().starts_with("error "))
            .expect("error line");
        assert!(!err_line.contains("calldata") && !err_line.contains("memory"));
    }
}

#[test]
fn redteam_dynamic_unknown_params_and_returns_have_data_locations() {
    let dyn_in_raw =
        build_single_selector_contract(signature_selector("mysteryDynInput(bytes)"), true, |a| {
            emit_dynamic_param_marker(a, 0);
            a.op(0x00);
        });
    let dyn_in = synthesize(&dyn_in_raw);
    let f_in = &dyn_in.functions[0];
    assert_eq!(f_in.params, vec![SolType::Bytes]);
    assert!(
        dyn_in.interface.contains("function fn_")
            && dyn_in.interface.contains("bytes calldata arg0")
    );
    let parsed_in = assert_valid_interface(&dyn_in.interface);
    assert_eq!(
        parsed_in.functions[0].params[0].location.as_deref(),
        Some("calldata")
    );

    let dyn_out_raw =
        build_single_selector_contract(signature_selector("mysteryDynOutput()"), true, |a| {
            emit_dynamic_return_no_param(a);
        });
    let dyn_out = synthesize(&dyn_out_raw);
    assert_eq!(dyn_out.functions[0].returns, vec![SolType::Bytes]);
    assert!(dyn_out.interface.contains("returns (bytes memory)"));
    let parsed_out = assert_valid_interface(&dyn_out.interface);
    assert_eq!(
        parsed_out.functions[0].returns[0].location.as_deref(),
        Some("memory")
    );

    let arr_raw =
        build_single_selector_contract(signature_selector("mysteryArray(uint256[])"), true, |a| {
            a.push1(4);
            a.op(0x35);
            a.push1(4);
            a.op(0x01);
            a.op(0x80);
            a.op(0x35);
            a.op(0x50);
            a.push1(0x20);
            a.op(0x01);
            a.op(0x35);
            a.push1(1);
            a.op(0x01);
            a.op(0x50);
            a.op(0x00);
        });
    let arr = synthesize(&arr_raw);
    assert_eq!(arr.functions[0].params, vec![SolType::UintArray]);
    assert!(arr.interface.contains("uint256[] calldata arg0"));
    let _ = assert_valid_interface(&arr.interface);
}

#[test]
fn redteam_return_zero_zero_emits_no_returns() {
    let raw = build_single_selector_contract(signature_selector("mysteryVoid()"), true, |a| {
        a.op(0x5f);
        a.op(0x5f);
        a.op(0xf3); // RETURN(0, 0)
    });
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].returns.is_empty());
    assert!(!report.interface.contains("returns ("));
    let parsed = assert_valid_interface(&report.interface);
    assert!(parsed.functions[0].returns.is_empty());
}

#[test]
fn redteam_multiword_tuple_return_emits_all_words() {
    let raw = build_single_selector_contract(signature_selector("mysteryTriple()"), true, |a| {
        // mem[0] = address
        a.op(0x5f);
        a.op(0x54);
        a.push_bytes(&[0xff; 20]);
        a.op(0x16);
        a.op(0x5f);
        a.op(0x52);
        // mem[32] = bool
        a.push1(1);
        a.push1(1);
        a.op(0x14);
        a.push1(0x20);
        a.op(0x52);
        // mem[64] = uint8
        a.op(0x5f);
        a.op(0x54);
        a.push_bytes(&[0xff]);
        a.op(0x16);
        a.push1(0x40);
        a.op(0x52);
        a.push1(0x60);
        a.op(0x5f);
        a.op(0xf3);
    });
    let report = synthesize(&raw);
    let f = &report.functions[0];
    assert_eq!(
        f.returns,
        vec![SolType::Address, SolType::Bool, SolType::Uint(8)]
    );
    assert!(report.interface.contains("returns (address, bool, uint8)"));
    let parsed = assert_valid_interface(&report.interface);
    assert_eq!(parsed.functions[0].returns.len(), 3);
}

#[test]
fn redteam_body_push4_outbound_selector_never_leaks_as_entry() {
    let owner_sel = signature_selector("owner()");
    let outbound_sel = signature_selector("transfer(address,uint256)");
    let raw = build_single_selector_contract(owner_sel, true, |a| {
        a.push4_sel(outbound_sel);
        a.push1(0xe0);
        a.op(0x1b);
        a.op(0x5f);
        a.op(0x52);
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1); // CALL using body-local selector
        a.op(0x50);
        a.op(0x5f);
        a.op(0x54);
        a.push_bytes(&[0xff; 20]);
        a.op(0x16);
        a.op(0x5f);
        a.op(0x52);
        emit_static_return(a, 0);
    });
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(
        report.functions[0].selector,
        format!("0x{}", hex4(owner_sel))
    );
    assert_eq!(report.functions[0].signature, "owner()");
    assert!(
        report
            .functions
            .iter()
            .all(|f| f.signature != "transfer(address,uint256)")
    );
    assert!(!report.interface.contains(&hex4(outbound_sel)));
}

#[test]
fn redteam_log0_and_non_log_push32_slot_ignored() {
    let fake_topic = signature_topic("Transfer(address,address,uint256)");
    let log0_raw = build_single_selector_contract(signature_selector("emitLog0()"), true, |a| {
        a.push_word(fake_topic);
        a.push1(0x20);
        a.op(0x5f);
        a.op(0xa0); // LOG0(0, 32) leaves stale topic constant below
        a.op(0x00);
    });
    let log0 = synthesize(&log0_raw);
    assert!(
        log0.events.is_empty(),
        "LOG0 must never synthesize an event"
    );
    assert_eq!(log0.functions[0].mutability, Mutability::Nonpayable);

    let slot_bytes: [u8; 32] =
        hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
            .expect("eip1967 slot hex")
            .try_into()
            .expect("32-byte slot");
    let slot_raw = build_single_selector_contract(signature_selector("readSlot()"), true, |a| {
        a.push_word(slot_bytes);
        a.op(0x54);
        a.op(0x50);
        a.op(0x00);
    });
    let slot = synthesize(&slot_raw);
    assert!(
        slot.events.is_empty(),
        "non-LOG PUSH32 must not be an event"
    );
    assert_eq!(slot.functions[0].mutability, Mutability::View);
}

#[test]
fn redteam_log1_to_log4_stack_aware_topic0_and_arity() {
    let specs: &[(u8, &str, usize, usize)] = &[
        (1, "Paused(address)", 0, 1),
        (2, "Minted(address,uint256)", 1, 1),
        (3, "Transfer(address,address,uint256)", 2, 1),
        (4, "Withdraw(address,address,address,uint256,uint256)", 3, 2),
    ];
    for (arity, event_sig, indexed_topics, data_words) in specs {
        let topic0 = signature_topic(event_sig);
        let sel = signature_selector(&format!("emitLog{arity}()"));
        let raw = build_single_selector_contract(sel, true, |a| {
            // Stack order: topics bottom..top with topic0 topmost among topics, then size, offset.
            for idx in 0..*indexed_topics {
                let fake = word_from_u64(0x1000 + idx as u64);
                a.push_word(fake);
            }
            a.push_word(topic0);
            a.push1((data_words * 32) as u8);
            a.op(0x5f);
            a.op(0xa0 + *arity);
            a.op(0x00);
        });
        let report = synthesize(&raw);
        assert_eq!(report.events.len(), 1, "LOG{arity}");
        let ev = &report.events[0];
        assert_eq!(ev.signature, *event_sig, "LOG{arity}");
        assert_eq!(ev.log_arity, *arity, "LOG{arity}");
        assert_eq!(ev.indexed_count as usize, *indexed_topics, "LOG{arity}");
        assert_eq!(ev.unindexed_count as usize, *data_words, "LOG{arity}");
        assert_eq!(
            ev.topic0,
            format!("0x{}", hex32(topic0)),
            "LOG{arity} topic0"
        );
        let _ = assert_valid_interface(&report.interface);
    }
}

#[test]
fn redteam_revert_zero_size_with_stale_memory_ignored() {
    let err_sel = signature_selector("Unauthorized(address)");
    for size in [0u8, 1, 3] {
        let raw = build_single_selector_contract(
            signature_selector(&format!("staleRevert{size}()")),
            true,
            |a| {
                a.push4_sel(err_sel);
                a.push1(0xe0);
                a.op(0x1b);
                a.op(0x5f);
                a.op(0x52);
                a.push1(size);
                a.op(0x5f);
                a.op(0xfd); // REVERT(0, size < 4)
            },
        );
        let report = synthesize(&raw);
        assert!(
            report.errors.is_empty(),
            "REVERT with size {size} must not recover stale memory selector"
        );
    }

    // A valid size >= 4 still recovers the memory-backed custom error.
    let valid_raw = build_single_selector_contract(signature_selector("validError()"), true, |a| {
        emit_revert_bytes(a, "Unauthorized(address)");
    });
    let valid = synthesize(&valid_raw);
    assert_eq!(valid.errors.len(), 1);
    assert_eq!(valid.errors[0].signature, "Unauthorized(address)");
}

#[test]
fn redteam_parser_rejects_non_external_visibility() {
    for vis in ["public", "internal", "private"] {
        let src = format!(
            "pragma solidity ^0.8.20;\ninterface IRecovered {{\n    function f() {vis};\n}}\n"
        );
        let err = parse_interface(&src).expect_err("non-external interface function must fail");
        assert!(err.contains("external"), "{err}");
    }
    let double_vis =
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external public;\n}\n";
    assert!(parse_interface(double_vis).is_err());
}

#[test]
fn redteam_parser_rejects_storage_param_and_calldata_return_location() {
    let bad_cases = [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(bytes storage a) external;\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(string memory a) external returns (bytes calldata);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external returns (uint256[] calldata);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f() external returns (bytes storage);\n}\n",
    ];
    for bad in bad_cases {
        assert!(
            parse_interface(bad).is_err(),
            "invalid data location must fail: {bad}"
        );
    }
    let valid = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    function f(bytes memory a) external returns (bytes memory);\n}\n";
    let parsed = assert_valid_interface(valid);
    assert_eq!(
        parsed.functions[0].params[0].location.as_deref(),
        Some("memory")
    );
    assert_eq!(
        parsed.functions[0].returns[0].location.as_deref(),
        Some("memory")
    );
}

#[test]
fn redteam_parser_rejects_memory_and_indexed_on_event_error_params() {
    let bad_cases = [
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(bytes memory x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(string calldata x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(uint256[] storage x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(bytes memory x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(bytes calldata x);\n}\n",
        "pragma solidity ^0.8.20;\ninterface IRecovered {\n    error E(address indexed x);\n}\n",
    ];
    for bad in bad_cases {
        assert!(
            parse_interface(bad).is_err(),
            "event/error location must fail: {bad}"
        );
    }
    let valid = "pragma solidity ^0.8.20;\ninterface IRecovered {\n    event E(bytes x);\n    error D(string s);\n}\n";
    let parsed = assert_valid_interface(valid);
    assert_eq!(parsed.events.len(), 1);
    assert_eq!(parsed.errors.len(), 1);
}

#[test]
fn redteam_collision_explicit_type_mismatch_falls_back_not_known() {
    let transfer_sel = signature_selector("transfer(address,uint256)");
    let raw = build_single_selector_contract(transfer_sel, true, |a| {
        emit_params_marker(a, &SolType::Uint(256), 0);
        emit_params_marker(a, &SolType::Uint(256), 1);
        a.op(0x00);
    });
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    assert!(
        !f.known,
        "contradicting explicit types must not match transfer"
    );
    assert_eq!(f.params, vec![SolType::Uint(256), SolType::Uint(256)]);
    assert_eq!(f.name, format!("fn_{}", hex4(transfer_sel)));

    // Matching params but contradicting explicit return type also falls back.
    let raw_ret = build_single_selector_contract(transfer_sel, true, |a| {
        emit_params_marker(a, &SolType::Address, 0);
        emit_params_marker(a, &SolType::Uint(256), 1);
        asm_return_uint(a);
    });
    let report_ret = synthesize(&raw_ret);
    let f_ret = &report_ret.functions[0];
    assert!(
        !f_ret.known,
        "contradicting explicit return must not match transfer"
    );
    assert_eq!(f_ret.returns, vec![SolType::Uint(256)]);
}

#[test]
fn redteam_collision_transfer_from_vs_gasprice_bit_ether_end_to_end() {
    let sel = signature_selector("transferFrom(address,address,uint256)");
    assert_eq!(sel, signature_selector("gasprice_bit_ether(int128)"));
    let raw = build_single_selector_contract(sel, true, |a| {
        emit_params_marker(a, &SolType::Int(128), 0);
        emit_body_for_type(a, &SolType::Uint(256));
    });
    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    let f = &report.functions[0];
    assert!(f.known);
    assert_eq!(f.signature, "gasprice_bit_ether(int128)");
    assert_eq!(f.params, vec![SolType::Int(128)]);
    assert_eq!(f.returns, vec![SolType::Uint(256)]);
    assert_eq!(f.mutability, Mutability::View);
    let _ = assert_valid_interface(&report.interface);
}

#[test]
fn redteam_anti_spoofing_cbor_tail_with_embedded_dispatcher_and_event() {
    let base = build_single_selector_contract(signature_selector("owner()"), true, |a| {
        a.op(0x5f);
        a.op(0x54);
        a.push_bytes(&[0xff; 20]);
        a.op(0x16);
        a.op(0x5f);
        a.op(0x52);
        emit_static_return(a, 0);
    });
    let fake_sel = signature_selector("transfer(address,uint256)");
    let fake_topic = signature_topic("Transfer(address,address,uint256)");
    let mut embedded = Vec::new();
    embedded.extend_from_slice(&[0x63]);
    embedded.extend_from_slice(&fake_sel);
    embedded.extend_from_slice(&[0x14, 0x57, 0x7f]);
    embedded.extend_from_slice(&fake_topic);
    embedded.extend_from_slice(&[0xa2, 0x00]);
    assert!(embedded.len() <= 64);

    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xa3]); // map(3)
    payload.extend_from_slice(&[0x64]);
    payload.extend_from_slice(b"ipfs");
    payload.extend_from_slice(&[0x58, 0x20]);
    payload.extend_from_slice(&fake_topic);
    payload.extend_from_slice(&[0x64]);
    payload.extend_from_slice(b"solc");
    payload.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    payload.extend_from_slice(&[0x61]);
    payload.extend_from_slice(b"x");
    payload.extend_from_slice(&[0x58, 0x40]);
    embedded.resize(64, 0);
    payload.extend_from_slice(&embedded);
    let cbor_len = u16::try_from(payload.len()).expect("small cbor");
    let mut raw = base.clone();
    raw.extend_from_slice(&payload);
    raw.extend_from_slice(&cbor_len.to_be_bytes());
    let (exec, meta) = strip_metadata(&raw);
    assert!(meta.is_some());
    assert_eq!(exec.len(), base.len());

    let report = synthesize(&raw);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].signature, "owner()");
    assert!(
        report.events.is_empty(),
        "spoofed event leaked: {:?}",
        report.events
    );
    assert!(!report.interface.contains(&hex4(fake_sel)));
}

#[test]
fn redteam_json_escaping_and_roundtrip_on_mixed_report() {
    let report = synthesize(&build_events_and_errors_fixture());
    let compact = serde_json::to_string(&report).expect("compact json");
    assert!(!compact.contains('\n') && !compact.contains('\r'));
    assert!(
        compact.contains("\\n"),
        "interface newlines must be escaped"
    );
    let value: serde_json::Value = serde_json::from_str(&compact).expect("valid json");
    assert_eq!(value["interface"].as_str(), Some(report.interface.as_str()));
    assert_eq!(
        value["functions"].as_array().map(Vec::len),
        Some(report.functions.len())
    );
    assert_eq!(
        value["events"].as_array().map(Vec::len),
        Some(report.events.len())
    );
    assert_eq!(
        value["errors"].as_array().map(Vec::len),
        Some(report.errors.len())
    );
}

#[test]
fn redteam_adversarial_huge_constants_malformed_jumpi_and_latency() {
    let start = Instant::now();

    // Huge RETURN size must not allocate an enormous tuple.
    let huge_return =
        build_single_selector_contract(signature_selector("hugeReturn()"), true, |a| {
            a.push_word(word_from_u64(0xffff_ffff_ffff_ffe0));
            a.op(0x5f);
            a.op(0xf3);
        });
    let huge_ret_report = synthesize(&huge_return);
    assert_eq!(huge_ret_report.functions.len(), 1);
    let _ = assert_valid_interface(&huge_ret_report.interface);

    // Huge CALLDATALOAD offset must not create billions of ABI parameters.
    let huge_offset =
        build_single_selector_contract(signature_selector("hugeOffset()"), true, |a| {
            a.push_word(word_from_u64(4 + 32 * (MAX_ABI_WORDS as u64 + 100_000)));
            a.op(0x35);
            a.op(0x50);
            a.op(0x00);
        });
    let huge_offset_report = synthesize(&huge_offset);
    assert!(huge_offset_report.functions[0].params.is_empty());

    // Huge CALLDATASIZE comparison constant must not inflate arity.
    let huge_cmp = build_single_selector_contract(signature_selector("hugeCompare()"), true, |a| {
        a.op(0x36);
        a.push_bytes(&[0xff; 8]);
        a.op(0x14);
        a.op(0x50);
        a.op(0x00);
    });
    let huge_cmp_report = synthesize(&huge_cmp);
    assert!(huge_cmp_report.functions[0].params.is_empty());

    // SIGNEXTEND with u64::MAX byte index must not overflow in debug builds.
    let huge_signextend =
        build_single_selector_contract(signature_selector("hugeSignextend()"), true, |a| {
            a.op(0x5f);
            a.push_bytes(&[0xff; 8]);
            a.op(0x0b);
            a.op(0x50);
            a.op(0x00);
        });
    let _ = synthesize(&huge_signextend);

    // Malformed block where CALLVALUE is the penultimate JUMPI instruction must not panic.
    let malformed_jumpi =
        build_single_selector_contract(signature_selector("malformedJumpi()"), true, |a| {
            a.op(0x5f);
            a.op(0x34);
            a.op(0x57);
            a.op(0x00);
        });
    let _ = synthesize(&malformed_jumpi);

    // 24 KiB reachable body spam must remain bounded.
    let mut spam = Asm::new();
    spam.op(0x5f);
    spam.op(0x35);
    spam.push1(0xe0);
    spam.op(0x1c);
    spam.op(0x80);
    spam.push4_sel(signature_selector("spam()"));
    spam.op(0x14);
    spam.jumpi("spam_fn");
    spam.jump("spam_rev");
    spam.jumpdest("spam_rev");
    spam.op(0x5f);
    spam.op(0x5f);
    spam.op(0xfd);
    spam.jumpdest("spam_fn");
    spam.emit_nonpayable_guard("spam_ok");
    for i in 0..4000u32 {
        spam.push2((i * 32 % 60_000) as u16);
        spam.op(0x5f);
        spam.op(0x52); // MSTORE
    }
    spam.op(0x00);
    let spam_raw = spam.finish();
    assert!(spam_raw.len() >= 16 * 1024);
    let spam_report = synthesize(&spam_raw);
    assert_eq!(spam_report.functions.len(), 1);
    let _ = assert_valid_interface(&spam_report.interface);

    assert!(
        start.elapsed() < Duration::from_secs(1),
        "adversarial batch exceeded 1s: {:?}",
        start.elapsed()
    );
}
