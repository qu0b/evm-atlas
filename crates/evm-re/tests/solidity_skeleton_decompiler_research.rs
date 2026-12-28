//! Stage-3 research prototype: end-to-end structured pseudo-Solidity decompiler pipeline.
//!
//! This module is intentionally self-contained inside the integration-test crate. It reuses the
//! public `evm-re` front-end APIs (`disasm`, `cfg`, `metadata`, `proxy`, `selector`, `cfa`) and
//! layers a Stage-3 storage/event/signature recovery, structured CFG lifter, sanitized renderer,
//! and deterministic JSON AST exporter on top. Only public APIs are used; no production files are
//! touched by this research task.

use evm_re::cfa::CfaResult;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::proxy::ProxyKind;
use evm_re::selector::Mutability;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use tiny_keccak::{Hasher, Keccak};

const MAX_FUNCTIONS: usize = 128;
const MAX_EVENTS: usize = 64;
const MAX_SLOTS: usize = 128;
const MAX_BLOCKS_PER_FN: usize = 512;
const MAX_STMTS_PER_FN: usize = 192;
const MAX_STRUCT_DEPTH: usize = 24;
const MAX_EXPR_DEPTH: usize = 6;
const MAX_SIGNATURE_LEN: usize = 256;

// ---------------------------------------------------------------------------
// Public signature map & sanitization
// ---------------------------------------------------------------------------

/// Caller-provided candidate signature map keyed by selector / topic0.
#[derive(Debug, Clone, Default)]
pub struct SignatureMap {
    /// `0x<8 hex>` selector -> candidate Solidity function signatures.
    pub functions: BTreeMap<String, Vec<String>>,
    /// `0x<64 hex>` topic0 -> candidate Solidity event signatures.
    pub events: BTreeMap<String, Vec<String>>,
}

impl SignatureMap {
    pub fn insert_function(&mut self, selector: &str, signatures: &[&str]) {
        let key = normalize_hex_key(selector);
        self.functions
            .entry(key)
            .or_default()
            .extend(signatures.iter().map(|s| (*s).to_string()));
    }

    pub fn insert_event(&mut self, topic0: &str, signatures: &[&str]) {
        let key = normalize_hex_key(topic0);
        self.events
            .entry(key)
            .or_default()
            .extend(signatures.iter().map(|s| (*s).to_string()));
    }

    fn function_candidates(&self, selector: &str) -> Option<&Vec<String>> {
        let key = normalize_hex_key(selector);
        self.functions.get(&key)
    }

    fn event_candidates(&self, topic0: &str) -> Option<&Vec<String>> {
        let key = normalize_hex_key(topic0);
        self.events.get(&key)
    }
}

fn normalize_hex_key(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with("0x") {
        trimmed
    } else {
        format!("0x{trimmed}")
    }
}

/// Strictly sanitize an untrusted function/event signature string.
///
/// Any control character (newlines, CR, tabs, NUL, ESC, ...), bidi/unicode control code point,
/// or non-grammar character (including `*`, `/`, `{`, `}`, `;`, quotes, backslashes) terminates
/// the candidate. Candidates longer than `MAX_SIGNATURE_LEN` bytes are rejected outright so a
/// hostile signature map cannot inject megabyte identifiers into rendered Solidity. The remaining
/// text is validated against a strict `name(type,...) [returns (type,...)]` grammar. Returns a
/// canonical signature without whitespace, or `None` if invalid.
pub fn sanitize_signature(raw: &str) -> Option<String> {
    let mut candidate = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '(' | ')' | ',' | '[' | ']' | ' ') {
            if candidate.len() + ch.len_utf8() > MAX_SIGNATURE_LEN {
                return None;
            }
            candidate.push(ch);
        } else {
            // Rejects non-ASCII (including bidi overrides), comment delimiters, statement
            // separators, braces and every other character outside the signature grammar.
            break;
        }
    }
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    parse_function_signature(trimmed).map(|sig| sig.to_canonical())
}

/// Sanitize an untrusted event signature string (no `returns` clause).
pub fn sanitize_event_signature(raw: &str) -> Option<String> {
    let cleaned = sanitize_signature(raw)?;
    let parsed = parse_function_signature(&cleaned)?;
    if !parsed.returns.is_empty() {
        return None;
    }
    Some(parsed.to_canonical())
}

fn sanitize_comment_fragment(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ' ') {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push(' ');
        }
    }
    out.trim().to_string()
}

fn valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_type_token(t: &str) -> bool {
    if t.is_empty() {
        return false;
    }
    let mut base = t;
    while let Some(pos) = base.rfind('[') {
        if !base.ends_with(']') {
            return false;
        }
        let inner = &base[pos + 1..base.len() - 1];
        if !inner.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        base = &base[..pos];
    }
    valid_ident(base)
}

fn normalize_type(ty: &str) -> String {
    match ty {
        "uint" => "uint256".to_string(),
        "int" => "int256".to_string(),
        other => other.to_string(),
    }
}

fn parse_params_str(s: &str) -> Option<Vec<String>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    if trimmed.contains("()") || trimmed.contains('(') {
        return None;
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if !valid_type_token(token) {
            return None;
        }
        out.push(normalize_type(token));
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedFunctionSig {
    name: String,
    params: Vec<String>,
    returns: Vec<String>,
}

impl ParsedFunctionSig {
    fn to_canonical(&self) -> String {
        let base = format!("{}({})", self.name, self.params.join(","));
        if self.returns.is_empty() {
            base
        } else {
            format!("{base} returns ({})", self.returns.join(","))
        }
    }
}

fn parse_function_signature(raw: &str) -> Option<ParsedFunctionSig> {
    let s = raw.trim();
    let open = s.find('(')?;
    let name = &s[..open];
    if !valid_ident(name) {
        return None;
    }
    let after_open = &s[open + 1..];
    let close_rel = after_open.find(')')?;
    let params_str = &after_open[..close_rel];
    let params = parse_params_str(params_str)?;
    let rest = after_open[close_rel + 1..].trim();
    let returns = if rest.is_empty() {
        Vec::new()
    } else {
        let clause = rest.strip_prefix("returns")?;
        let clause = clause.trim_start();
        if !clause.starts_with('(') || !clause.ends_with(')') {
            return None;
        }
        let inner = &clause[1..clause.len() - 1];
        if inner.trim().is_empty() {
            return None;
        }
        parse_params_str(inner)?
    };
    Some(ParsedFunctionSig {
        name: name.to_string(),
        params,
        returns,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEventSig {
    name: String,
    params: Vec<String>,
}

fn parse_event_signature(raw: &str) -> Option<ParsedEventSig> {
    let parsed = parse_function_signature(raw)?;
    if !parsed.returns.is_empty() {
        return None;
    }
    Some(ParsedEventSig {
        name: parsed.name,
        params: parsed.params,
    })
}

// ---------------------------------------------------------------------------
// Public structured output schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct DecompiledContract {
    pub codehash: String,
    pub solidity: String,
    pub ast: serde_json::Value,
    pub ast_json: String,
    pub compiler: String,
    pub compiler_version: Option<String>,
    pub proxy_kind: String,
    pub proxy_slots: Vec<String>,
    pub storage: Vec<StorageDecl>,
    pub events: Vec<EventDecl>,
    pub functions: Vec<FunctionDecl>,
    pub fallback: Option<FallbackDecl>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageDecl {
    pub name: String,
    pub slot: u64,
    /// Full 256-bit slot key for namespaced (e.g. ERC-7201) storage reads/writes.
    pub slot_hex: Option<String>,
    pub ty: String,
    pub layout: String,
    pub read: bool,
    pub write: bool,
    pub packed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventParam {
    pub ty: String,
    pub name: String,
    pub indexed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventDecl {
    pub name: String,
    pub topic0: String,
    pub params: Vec<EventParam>,
    pub log_arity: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamDecl {
    pub ty: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionDecl {
    pub selector: String,
    pub name: String,
    pub params: Vec<ParamDecl>,
    pub returns: Vec<String>,
    pub mutability: String,
    pub modifiers: Vec<String>,
    pub entry_pc: usize,
    pub statements: Vec<Statement>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FallbackDecl {
    pub mutability: String,
    pub statements: Vec<Statement>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Statement {
    Require {
        condition: String,
    },
    Assign {
        target: String,
        value: String,
    },
    If {
        condition: String,
        then_body: Vec<Statement>,
        else_body: Vec<Statement>,
    },
    While {
        condition: String,
        body: Vec<Statement>,
    },
    Emit {
        event: String,
        args: Vec<String>,
    },
    ExternalCall {
        success_var: String,
        target: String,
        call_kind: String,
        value: Option<String>,
    },
    DelegateCall {
        success_var: String,
        target: String,
    },
    StaticCall {
        success_var: String,
        target: String,
    },
    Return {
        value: Option<String>,
        ty: String,
    },
    Revert,
    Raw {
        detail: String,
    },
}

// ---------------------------------------------------------------------------
// Internal expression & storage representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TypeHint {
    Bool,
    Address,
    Uint256,
    Bytes32,
}

impl TypeHint {
    fn solidity(self) -> &'static str {
        match self {
            TypeHint::Bool => "bool",
            TypeHint::Address => "address",
            TypeHint::Uint256 => "uint256",
            TypeHint::Bytes32 => "bytes32",
        }
    }

    fn from_sol_type(ty: &str) -> TypeHint {
        match ty {
            "bool" => TypeHint::Bool,
            "address" => TypeHint::Address,
            "bytes32" => TypeHint::Bytes32,
            _ => TypeHint::Uint256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingLayout {
    Solidity,
    Vyper,
}

impl MappingLayout {
    fn as_str(self) -> &'static str {
        match self {
            MappingLayout::Solidity => "solidity",
            MappingLayout::Vyper => "vyper",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotRef {
    Static(u64),
    StaticHex(String),
    Mapping {
        base: u64,
        keys: Vec<Expr>,
        layout: MappingLayout,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const(u64),
    ConstBytes(Vec<u8>),
    Caller,
    CallValue,
    Calldata {
        offset: Option<u64>,
    },
    CalldataSize,
    Slot(SlotRef),
    SLoad(SlotRef),
    BinOp {
        op: String,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    IsZero(Box<Expr>),
    MLoad(Box<Expr>),
    Keccak {
        offset: Box<Expr>,
        size: Box<Expr>,
    },
    Unknown(String),
}

impl Expr {
    fn nested_depth(&self) -> usize {
        match self {
            Expr::BinOp { lhs, rhs, .. } => 1 + lhs.nested_depth().max(rhs.nested_depth()),
            Expr::IsZero(arg) | Expr::MLoad(arg) => 1 + arg.nested_depth(),
            Expr::Keccak { offset, size } => 1 + offset.nested_depth().max(size.nested_depth()),
            _ => 0,
        }
    }
}

fn calldata_arg_index(offset: u64) -> Option<usize> {
    if offset >= 4 && (offset - 4).is_multiple_of(32) {
        usize::try_from((offset - 4) / 32).ok()
    } else {
        None
    }
}

fn const_u64(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(v) => Some(*v),
        _ => None,
    }
}

fn expr_to_slot(expr: &Expr) -> SlotRef {
    match expr {
        Expr::Const(v) => SlotRef::Static(*v),
        Expr::ConstBytes(bytes) => SlotRef::StaticHex(format!("0x{}", hex::encode(bytes))),
        Expr::Slot(slot) => slot.clone(),
        Expr::BinOp { op, lhs, rhs } if op == "ADD" => match (expr_to_slot(lhs), const_u64(rhs)) {
            (SlotRef::Static(a), Some(b)) => SlotRef::Static(a.saturating_add(b)),
            (SlotRef::Mapping { base, keys, layout }, Some(_)) => {
                SlotRef::Mapping { base, keys, layout }
            }
            (SlotRef::Unknown, _) => expr_to_slot(rhs),
            (other, _) => other,
        },
        _ => SlotRef::Unknown,
    }
}

fn is_address_mask(expr: &Expr) -> bool {
    match expr {
        Expr::ConstBytes(bytes) => {
            if bytes.is_empty() || bytes.len() > 32 {
                return false;
            }
            let mut padded = [0u8; 32];
            padded[32 - bytes.len()..].copy_from_slice(bytes);
            padded[..12].iter().all(|&b| b == 0) && padded[12..].iter().all(|&b| b == 0xff)
        }
        _ => false,
    }
}

fn render_slot_ref(slot: &SlotRef) -> String {
    match slot {
        SlotRef::Static(n) => format!("slot_{n}"),
        SlotRef::StaticHex(h) => format!("slot_{h}"),
        SlotRef::Mapping { base, keys, .. } => render_mapping_access(*base, keys),
        SlotRef::Unknown => "storage_unknown".to_string(),
    }
}

fn render_mapping_access(base: u64, keys: &[Expr]) -> String {
    let mut out = format!("mapping_{base}");
    for key in keys {
        let _ = write!(out, "[{}]", render_expr(key));
    }
    out
}

fn render_expr(expr: &Expr) -> String {
    match expr {
        Expr::Const(v) => v.to_string(),
        Expr::ConstBytes(bytes) => format!("0x{}", hex::encode(bytes)),
        Expr::Caller => "msg.sender".to_string(),
        Expr::CallValue => "msg.value".to_string(),
        Expr::Calldata { offset } => match offset.and_then(calldata_arg_index) {
            Some(idx) => format!("arg{idx}"),
            None => match offset {
                Some(o) => format!("calldata[{o}]"),
                None => "calldata[?]".to_string(),
            },
        },
        Expr::CalldataSize => "msg.data.length".to_string(),
        Expr::Slot(slot) => render_slot_ref(slot),
        Expr::SLoad(slot) => match slot {
            SlotRef::Static(n) => format!("slot_{n}"),
            SlotRef::StaticHex(h) => format!("slot_{h}"),
            SlotRef::Mapping { base, keys, .. } => render_mapping_access(*base, keys),
            SlotRef::Unknown => "storage_unknown".to_string(),
        },
        Expr::BinOp { op, lhs, rhs } => render_binop(op, lhs, rhs),
        Expr::IsZero(arg) => format!("({} == 0)", render_expr(arg)),
        Expr::MLoad(off) => format!("mload({})", render_expr(off)),
        Expr::Keccak { offset, size } => {
            format!("keccak256({}, {})", render_expr(offset), render_expr(size))
        }
        Expr::Unknown(name) => name.clone(),
    }
}

fn render_operand(expr: &Expr) -> String {
    match expr {
        Expr::BinOp { .. } => format!("({})", render_expr(expr)),
        _ => render_expr(expr),
    }
}

fn render_binop(op: &str, lhs: &Expr, rhs: &Expr) -> String {
    let l = render_operand(lhs);
    let r = render_operand(rhs);
    match op {
        "ADD" => format!("{l} + {r}"),
        "MUL" => format!("{l} * {r}"),
        "SUB" => format!("{l} - {r}"),
        "DIV" => format!("{l} / {r}"),
        "MOD" => format!("{l} % {r}"),
        "EXP" => format!("{l} ** {r}"),
        "EQ" => format!("{l} == {r}"),
        "NEQ" => format!("{l} != {r}"),
        "LT" => format!("{l} < {r}"),
        "GT" => format!("{l} > {r}"),
        "LE" => format!("{l} <= {r}"),
        "GE" => format!("{l} >= {r}"),
        "AND" => format!("{l} & {r}"),
        "OR" => format!("{l} | {r}"),
        "XOR" => format!("{l} ^ {r}"),
        "SHL" => format!("{l} << {r}"),
        "SHR" => format!("{l} >> {r}"),
        other => format!("{l} {other} {r}"),
    }
}

fn is_comparison_op(op: &str) -> bool {
    matches!(op, "EQ" | "NEQ" | "LT" | "GT" | "LE" | "GE")
}

fn negate_condition(expr: &Expr) -> Expr {
    match expr {
        Expr::IsZero(inner) => (**inner).clone(),
        Expr::BinOp { op, lhs, rhs } => {
            let flipped = match op.as_str() {
                "EQ" => "NEQ",
                "NEQ" => "EQ",
                "LT" => "GE",
                "GT" => "LE",
                "LE" => "GT",
                "GE" => "LT",
                _ => return Expr::IsZero(Box::new(expr.clone())),
            };
            Expr::BinOp {
                op: flipped.to_string(),
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            }
        }
        other => Expr::IsZero(Box::new(other.clone())),
    }
}

fn render_condition(expr: &Expr) -> String {
    match expr {
        Expr::IsZero(inner) => match inner.as_ref() {
            Expr::BinOp { op, lhs, rhs } if is_comparison_op(op) => {
                render_condition(&negate_condition(&Expr::BinOp {
                    op: op.clone(),
                    lhs: lhs.clone(),
                    rhs: rhs.clone(),
                }))
            }
            other => format!("{} == 0", render_expr(other)),
        },
        Expr::BinOp { op, .. } if is_comparison_op(op) => render_expr(expr),
        Expr::BinOp { op, lhs, rhs } if op == "AND" || op == "OR" => {
            let joiner = if op == "AND" { " && " } else { " || " };
            format!(
                "{}{}{}",
                render_condition(lhs),
                joiner,
                render_condition(rhs)
            )
        }
        other => format!("{} != 0", render_expr(other)),
    }
}

// ---------------------------------------------------------------------------
// Block lifting & symbolic evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum BlockTerm {
    CondJump {
        cond: Expr,
        true_target: Option<usize>,
        false_target: Option<usize>,
    },
    Jump(Option<usize>),
    Return(Option<Expr>),
    Revert,
    Stop,
    Fallthrough(Option<usize>),
}

#[derive(Debug, Clone)]
struct LiftedBlock {
    stmts: Vec<Statement>,
    term: BlockTerm,
    stack_out: Vec<Expr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessKind {
    Read,
    Write,
}

#[derive(Debug, Clone)]
struct SlotObservation {
    slot: SlotRef,
    access: AccessKind,
    value: Option<Expr>,
}

#[derive(Debug, Clone)]
struct EventRuntime {
    name: String,
    params: Vec<EventParam>,
}

#[derive(Debug, Default)]
struct LiftCtx {
    arg_hints: BTreeMap<usize, TypeHint>,
    slot_hints: BTreeMap<u64, TypeHint>,
    arg_used: BTreeSet<usize>,
    observations: Vec<SlotObservation>,
    packed_slots: BTreeSet<u64>,
    next_call_id: usize,
}

fn pop_expr(stack: &mut Vec<Expr>, fresh: &mut usize) -> Expr {
    stack.pop().unwrap_or_else(|| {
        let id = *fresh;
        *fresh += 1;
        Expr::Unknown(format!("stack_{id}"))
    })
}

fn push_expr(stack: &mut Vec<Expr>, expr: Expr) {
    stack.push(expr);
    if stack.len() > 256 {
        let excess = stack.len() - 256;
        stack.drain(0..excess);
    }
}

fn imm_to_expr(insn: &Instruction) -> Expr {
    if insn.opcode.byte == 0x5f {
        return Expr::Const(0);
    }
    if let Some(v) = insn.imm_as_u64() {
        Expr::Const(v)
    } else {
        Expr::ConstBytes(insn.immediate.clone())
    }
}

fn build_binop(op: &str, a: Expr, b: Expr, ctx: &mut LiftCtx) -> Expr {
    // EVM LT/GT/SLT/SGT compare `top op next`; SHL/SHR shift `next` by `top`.
    let (mut lhs, mut rhs, display_op) = match op {
        "SHL" | "SHR" => (b, a, op),
        _ => (a, b, op),
    };
    // Normalize commutative operations so a constant appears on the right.
    if matches!(op, "ADD" | "MUL" | "EQ" | "AND" | "OR" | "XOR")
        && matches!(lhs, Expr::Const(_) | Expr::ConstBytes(_))
        && !matches!(rhs, Expr::Const(_) | Expr::ConstBytes(_))
    {
        std::mem::swap(&mut lhs, &mut rhs);
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&lhs, &rhs) {
        let folded = match op {
            "ADD" => Some(x.wrapping_add(*y)),
            "MUL" => Some(x.wrapping_mul(*y)),
            "SUB" => Some(x.wrapping_sub(*y)),
            "DIV" if *y != 0 => Some(x / y),
            "MOD" if *y != 0 => Some(x % y),
            "AND" => Some(x & y),
            "OR" => Some(x | y),
            "XOR" => Some(x ^ y),
            "SHL" if *y < 64 => Some(x.wrapping_shl(*y as u32)),
            "SHR" if *y < 64 => Some(x.wrapping_shr(*y as u32)),
            "EQ" => Some(u64::from(x == y)),
            "LT" => Some(u64::from(x < y)),
            "GT" => Some(u64::from(x > y)),
            _ => None,
        };
        if let Some(v) = folded {
            return Expr::Const(v);
        }
    }
    // Address masking: `AND(x, 0xffff...ffff)` reveals an address-typed argument.
    if op == "AND" {
        if is_address_mask(&rhs) {
            if let Expr::Calldata {
                offset: Some(off), ..
            } = &lhs
                && let Some(idx) = calldata_arg_index(*off)
            {
                ctx.arg_hints.insert(idx, TypeHint::Address);
            }
            return lhs;
        }
        if is_address_mask(&lhs) {
            if let Expr::Calldata {
                offset: Some(off), ..
            } = &rhs
                && let Some(idx) = calldata_arg_index(*off)
            {
                ctx.arg_hints.insert(idx, TypeHint::Address);
            }
            return rhs;
        }
    }
    // Packed storage slot field extraction on a static slot load.
    if matches!(op, "AND" | "SHR" | "SHL")
        && let Some(slot) = static_slot_in_expr(&lhs).or_else(|| static_slot_in_expr(&rhs))
    {
        ctx.packed_slots.insert(slot);
    }
    if lhs.nested_depth() >= MAX_EXPR_DEPTH || rhs.nested_depth() >= MAX_EXPR_DEPTH {
        return Expr::Unknown("expr".to_string());
    }
    Expr::BinOp {
        op: display_op.to_string(),
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn static_slot_in_expr(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::SLoad(SlotRef::Static(n)) | Expr::Slot(SlotRef::Static(n)) => Some(*n),
        _ => None,
    }
}

fn mapping_from_parts(mem0: &Expr, mem20: &Expr) -> Option<SlotRef> {
    // Solidity layout: keccak256(key || slot) -> mem[0x00] = key, mem[0x20] = slot/base hash.
    let slot = match mem20 {
        Expr::Const(base) => Some(SlotRef::Static(*base)),
        Expr::Slot(SlotRef::Mapping { base, keys, layout }) => Some(SlotRef::Mapping {
            base: *base,
            keys: keys.clone(),
            layout: *layout,
        }),
        _ => None,
    };
    if let Some(slot) = slot {
        return Some(extend_mapping(slot, mem0.clone(), MappingLayout::Solidity));
    }
    // Vyper layout: keccak256(slot || key) -> mem[0x00] = slot, mem[0x20] = key.
    match mem0 {
        Expr::Const(base) => Some(SlotRef::Mapping {
            base: *base,
            keys: vec![mem20.clone()],
            layout: MappingLayout::Vyper,
        }),
        Expr::Slot(SlotRef::Mapping { base, keys, layout }) => Some(extend_mapping(
            SlotRef::Mapping {
                base: *base,
                keys: keys.clone(),
                layout: *layout,
            },
            mem20.clone(),
            MappingLayout::Vyper,
        )),
        _ => None,
    }
}

fn extend_mapping(slot: SlotRef, key: Expr, layout: MappingLayout) -> SlotRef {
    match slot {
        SlotRef::Static(base) => SlotRef::Mapping {
            base,
            keys: vec![key],
            layout,
        },
        SlotRef::Mapping {
            base,
            mut keys,
            layout: existing_layout,
        } => {
            keys.push(key);
            SlotRef::Mapping {
                base,
                keys,
                layout: existing_layout,
            }
        }
        _ => SlotRef::Mapping {
            base: 0,
            keys: vec![key],
            layout,
        },
    }
}

fn trace_call_arg_hints(addr: &Expr, value: Option<&Expr>, ctx: &mut LiftCtx) {
    for expr in [Some(addr), value].into_iter().flatten() {
        match expr {
            Expr::Calldata {
                offset: Some(off), ..
            } => {
                if let Some(idx) = calldata_arg_index(*off) {
                    ctx.arg_hints.insert(idx, TypeHint::Address);
                }
            }
            Expr::Caller => {}
            _ => {}
        }
    }
}

fn record_observation(ctx: &mut LiftCtx, slot: SlotRef, access: AccessKind, value: Option<Expr>) {
    if ctx.observations.len() < 4096 {
        ctx.observations.push(SlotObservation {
            slot,
            access,
            value,
        });
    }
}

fn eval_block(
    slice: &[Instruction],
    block: &BasicBlock,
    entry_stack: Vec<Expr>,
    ctx: &mut LiftCtx,
    events: &BTreeMap<String, EventRuntime>,
) -> LiftedBlock {
    let mut stack = entry_stack;
    let mut mem: BTreeMap<u64, Expr> = BTreeMap::new();
    let mut stmts: Vec<Statement> = Vec::new();
    let mut fresh = 0usize;
    let mut term: Option<BlockTerm> = None;

    for insn in slice {
        let b = insn.opcode.byte;
        match b {
            0x00 => {
                term = Some(BlockTerm::Stop);
                break;
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16
            | 0x17 | 0x18 | 0x1b | 0x1c => {
                let a = pop_expr(&mut stack, &mut fresh);
                let c = pop_expr(&mut stack, &mut fresh);
                // Track slot hints from equality comparisons and caller usage.
                if b == 0x14 {
                    match (&a, &c) {
                        (Expr::Caller, Expr::SLoad(SlotRef::Static(s)))
                        | (Expr::SLoad(SlotRef::Static(s)), Expr::Caller) => {
                            ctx.slot_hints.insert(*s, TypeHint::Address);
                        }
                        (Expr::Caller, Expr::Calldata { offset: Some(o) })
                        | (Expr::Calldata { offset: Some(o) }, Expr::Caller) => {
                            if let Some(idx) = calldata_arg_index(*o) {
                                ctx.arg_hints.insert(idx, TypeHint::Address);
                            }
                        }
                        _ => {}
                    }
                }
                let op_name = match b {
                    0x01 => "ADD",
                    0x02 => "MUL",
                    0x03 => "SUB",
                    0x04 => "DIV",
                    0x06 => "MOD",
                    0x0a => "EXP",
                    0x10 => "LT",
                    0x11 => "GT",
                    0x12 => "SLT",
                    0x13 => "SGT",
                    0x14 => "EQ",
                    0x16 => "AND",
                    0x17 => "OR",
                    0x18 => "XOR",
                    0x1b => "SHL",
                    0x1c => "SHR",
                    _ => "OP",
                };
                let res = build_binop(op_name, a, c, ctx);
                push_expr(&mut stack, res);
            }
            0x15 => {
                let a = pop_expr(&mut stack, &mut fresh);
                let res = if let Expr::Const(v) = a {
                    Expr::Const(u64::from(v == 0))
                } else if a.nested_depth() >= MAX_EXPR_DEPTH {
                    Expr::Unknown("iszero".to_string())
                } else {
                    Expr::IsZero(Box::new(a))
                };
                push_expr(&mut stack, res);
            }
            0x19 | 0x1a | 0x1d..=0x1f => {
                let _ = pop_expr(&mut stack, &mut fresh);
                push_expr(&mut stack, Expr::Unknown(insn.opcode.name.to_string()));
            }
            0x20 => {
                let offset = pop_expr(&mut stack, &mut fresh);
                let size = pop_expr(&mut stack, &mut fresh);
                let mut handled = false;
                if const_u64(&offset) == Some(0)
                    && const_u64(&size) == Some(0x40)
                    && let (Some(m0), Some(m20)) = (mem.get(&0).cloned(), mem.get(&0x20).cloned())
                    && let Some(slot) = mapping_from_parts(&m0, &m20)
                {
                    push_expr(&mut stack, Expr::Slot(slot));
                    handled = true;
                }
                if !handled {
                    if offset.nested_depth() >= MAX_EXPR_DEPTH
                        || size.nested_depth() >= MAX_EXPR_DEPTH
                    {
                        push_expr(&mut stack, Expr::Unknown("keccak256".to_string()));
                    } else {
                        push_expr(
                            &mut stack,
                            Expr::Keccak {
                                offset: Box::new(offset),
                                size: Box::new(size),
                            },
                        );
                    }
                }
            }
            0x30 => push_expr(&mut stack, Expr::Unknown("address(this)".to_string())),
            0x32 => push_expr(&mut stack, Expr::Unknown("tx.origin".to_string())),
            0x33 => push_expr(&mut stack, Expr::Caller),
            0x34 => push_expr(&mut stack, Expr::CallValue),
            0x35 => {
                let off_expr = pop_expr(&mut stack, &mut fresh);
                let offset = const_u64(&off_expr);
                if let Some(o) = offset
                    && let Some(idx) = calldata_arg_index(o)
                {
                    ctx.arg_used.insert(idx);
                }
                push_expr(&mut stack, Expr::Calldata { offset });
            }
            0x36 => push_expr(&mut stack, Expr::CalldataSize),
            0x37 => {
                // CALLDATACOPY(destOffset, offset, size)
                let dest = pop_expr(&mut stack, &mut fresh);
                let _offset = pop_expr(&mut stack, &mut fresh);
                let size = pop_expr(&mut stack, &mut fresh);
                if let (Some(d), Some(sz)) = (const_u64(&dest), const_u64(&size)) {
                    let end = d.saturating_add(sz);
                    let to_remove: Vec<u64> = mem
                        .keys()
                        .copied()
                        .filter(|k| *k >= d && *k < end)
                        .collect();
                    for k in to_remove {
                        mem.remove(&k);
                    }
                }
            }
            0x38 => push_expr(&mut stack, Expr::CalldataSize),
            0x3d => push_expr(&mut stack, Expr::Unknown("returndatasize()".to_string())),
            0x3e => {
                let _ = pop_expr(&mut stack, &mut fresh);
                let _ = pop_expr(&mut stack, &mut fresh);
                let _ = pop_expr(&mut stack, &mut fresh);
            }
            0x41 => push_expr(&mut stack, Expr::Unknown("block.coinbase".to_string())),
            0x42 => push_expr(&mut stack, Expr::Unknown("block.timestamp".to_string())),
            0x43 => push_expr(&mut stack, Expr::Unknown("block.number".to_string())),
            0x46 => push_expr(&mut stack, Expr::Unknown("block.chainid".to_string())),
            0x50 => {
                let _ = pop_expr(&mut stack, &mut fresh);
            }
            0x51 => {
                let off = pop_expr(&mut stack, &mut fresh);
                let val = const_u64(&off).and_then(|o| mem.get(&o).cloned());
                match val {
                    Some(v) => push_expr(&mut stack, v),
                    None => push_expr(&mut stack, Expr::MLoad(Box::new(off))),
                }
            }
            0x52 => {
                let off = pop_expr(&mut stack, &mut fresh);
                let val = pop_expr(&mut stack, &mut fresh);
                if let Some(o) = const_u64(&off)
                    && mem.len() < 128
                {
                    mem.insert(o, val);
                }
            }
            0x54 => {
                let slot_operand = pop_expr(&mut stack, &mut fresh);
                let slot = expr_to_slot(&slot_operand);
                record_observation(ctx, slot.clone(), AccessKind::Read, None);
                push_expr(&mut stack, Expr::SLoad(slot));
            }
            0x55 => {
                let slot_operand = pop_expr(&mut stack, &mut fresh);
                let value = pop_expr(&mut stack, &mut fresh);
                let slot = expr_to_slot(&slot_operand);
                record_observation(ctx, slot.clone(), AccessKind::Write, Some(value.clone()));
                if stmts.len() < 64 {
                    stmts.push(Statement::Assign {
                        target: render_slot_ref(&slot),
                        value: render_expr(&value),
                    });
                }
            }
            0x56 => {
                let target_expr = pop_expr(&mut stack, &mut fresh);
                let target = const_u64(&target_expr).and_then(|v| usize::try_from(v).ok());
                term = Some(BlockTerm::Jump(target));
                break;
            }
            0x57 => {
                let target_expr = pop_expr(&mut stack, &mut fresh);
                let cond = pop_expr(&mut stack, &mut fresh);
                let true_target = const_u64(&target_expr).and_then(|v| usize::try_from(v).ok());
                term = Some(BlockTerm::CondJump {
                    cond,
                    true_target,
                    false_target: None,
                });
                break;
            }
            0x58 => push_expr(&mut stack, Expr::Const(insn.pc as u64)),
            0x5b => {}
            0x5c => {
                let _ = pop_expr(&mut stack, &mut fresh);
                push_expr(&mut stack, Expr::Unknown("tload".to_string()));
            }
            0x5d => {
                let _ = pop_expr(&mut stack, &mut fresh);
                let _ = pop_expr(&mut stack, &mut fresh);
            }
            0x5e => {
                let _ = pop_expr(&mut stack, &mut fresh);
                let _ = pop_expr(&mut stack, &mut fresh);
                let _ = pop_expr(&mut stack, &mut fresh);
            }
            0x5f..=0x7f => push_expr(&mut stack, imm_to_expr(insn)),
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    push_expr(&mut stack, v);
                } else {
                    let id = fresh;
                    fresh += 1;
                    push_expr(&mut stack, Expr::Unknown(format!("stack_{id}")));
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0xa0..=0xa4 => {
                let arity = (b - 0xa0) as usize;
                let offset = pop_expr(&mut stack, &mut fresh);
                let _size = pop_expr(&mut stack, &mut fresh);
                let mut topics = Vec::with_capacity(arity);
                for _ in 0..arity {
                    topics.push(pop_expr(&mut stack, &mut fresh));
                }
                if stmts.len() < 64 {
                    let topic0_hex = topics
                        .first()
                        .and_then(expr_const_hex32)
                        .unwrap_or_else(|| "0xunknown".to_string());
                    if let Some(ev) = events.get(&topic0_hex) {
                        let indexed_count = ev.params.iter().take_while(|p| p.indexed).count();
                        let mut args = Vec::with_capacity(ev.params.len());
                        for (i, _param) in ev.params.iter().enumerate() {
                            if i < indexed_count {
                                if let Some(topic_expr) = topics.get(i + 1) {
                                    args.push(render_expr(topic_expr));
                                } else {
                                    args.push("bytes32(0)".to_string());
                                }
                            } else {
                                let data_idx = i - indexed_count;
                                let base_off = const_u64(&offset).unwrap_or(0);
                                let slot_off = base_off.saturating_add((data_idx as u64) * 32);
                                if let Some(v) = mem.get(&slot_off) {
                                    args.push(render_expr(v));
                                } else {
                                    args.push(format!("mload(0x{slot_off:x})"));
                                }
                            }
                        }
                        stmts.push(Statement::Emit {
                            event: ev.name.clone(),
                            args,
                        });
                    } else {
                        let short = topic0_hex
                            .trim_start_matches("0x")
                            .chars()
                            .take(8)
                            .collect::<String>();
                        let args = topics.iter().skip(1).map(render_expr).collect::<Vec<_>>();
                        stmts.push(Statement::Emit {
                            event: format!("Event_{short}"),
                            args,
                        });
                    }
                }
            }
            0xf0 | 0xf5 => {
                // CREATE / CREATE2: pop inputs and push a fresh address-like placeholder.
                let inputs = if b == 0xf0 { 3 } else { 4 };
                for _ in 0..inputs {
                    let _ = pop_expr(&mut stack, &mut fresh);
                }
                let id = ctx.next_call_id;
                ctx.next_call_id += 1;
                push_expr(&mut stack, Expr::Unknown(format!("create{id}")));
            }
            0xf1 => {
                // CALL(gas, addr, value, argsOffset, argsSize, retOffset, retSize)
                let _gas = pop_expr(&mut stack, &mut fresh);
                let addr = pop_expr(&mut stack, &mut fresh);
                let value = pop_expr(&mut stack, &mut fresh);
                let _in_off = pop_expr(&mut stack, &mut fresh);
                let _in_size = pop_expr(&mut stack, &mut fresh);
                let _out_off = pop_expr(&mut stack, &mut fresh);
                let _out_size = pop_expr(&mut stack, &mut fresh);
                trace_call_arg_hints(&addr, Some(&value), ctx);
                let id = ctx.next_call_id;
                ctx.next_call_id += 1;
                let var = format!("ok{id}");
                if stmts.len() < 64 {
                    stmts.push(Statement::ExternalCall {
                        success_var: var.clone(),
                        target: render_expr(&addr),
                        call_kind: "call".to_string(),
                        value: Some(render_expr(&value)),
                    });
                }
                push_expr(&mut stack, Expr::Unknown(var));
            }
            0xf4 => {
                // DELEGATECALL(gas, addr, argsOffset, argsSize, retOffset, retSize)
                let _gas = pop_expr(&mut stack, &mut fresh);
                let addr = pop_expr(&mut stack, &mut fresh);
                let _in_off = pop_expr(&mut stack, &mut fresh);
                let _in_size = pop_expr(&mut stack, &mut fresh);
                let _out_off = pop_expr(&mut stack, &mut fresh);
                let _out_size = pop_expr(&mut stack, &mut fresh);
                trace_call_arg_hints(&addr, None, ctx);
                let id = ctx.next_call_id;
                ctx.next_call_id += 1;
                let var = format!("ok{id}");
                if stmts.len() < 64 {
                    stmts.push(Statement::DelegateCall {
                        success_var: var.clone(),
                        target: render_expr(&addr),
                    });
                }
                push_expr(&mut stack, Expr::Unknown(var));
            }
            0xfa => {
                let _gas = pop_expr(&mut stack, &mut fresh);
                let addr = pop_expr(&mut stack, &mut fresh);
                let _in_off = pop_expr(&mut stack, &mut fresh);
                let _in_size = pop_expr(&mut stack, &mut fresh);
                let _out_off = pop_expr(&mut stack, &mut fresh);
                let _out_size = pop_expr(&mut stack, &mut fresh);
                let id = ctx.next_call_id;
                ctx.next_call_id += 1;
                let var = format!("ok{id}");
                if stmts.len() < 64 {
                    stmts.push(Statement::StaticCall {
                        success_var: var.clone(),
                        target: render_expr(&addr),
                    });
                }
                push_expr(&mut stack, Expr::Unknown(var));
            }
            0xf3 => {
                let off = pop_expr(&mut stack, &mut fresh);
                let size = pop_expr(&mut stack, &mut fresh);
                let value = const_u64(&off).and_then(|o| mem.get(&o).cloned());
                let value = match (value, const_u64(&size)) {
                    (_, Some(0)) => None,
                    (v, _) => v,
                };
                term = Some(BlockTerm::Return(value));
                break;
            }
            0xfd | 0xfe => {
                term = Some(BlockTerm::Revert);
                break;
            }
            0xff => {
                let _ = pop_expr(&mut stack, &mut fresh);
                if stmts.len() < 64 {
                    stmts.push(Statement::Raw {
                        detail: "selfdestruct".to_string(),
                    });
                }
                term = Some(BlockTerm::Stop);
                break;
            }
            _ => {
                // Generic opcode fallback using table arity (unknown bytes are terminators).
                if insn.opcode.is_terminator {
                    term = Some(BlockTerm::Stop);
                    break;
                }
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_expr(&mut stack, &mut fresh);
                }
                for _ in 0..insn.opcode.outputs {
                    push_expr(&mut stack, Expr::Unknown(insn.opcode.name.to_string()));
                }
            }
        }
    }

    let mut term = term.unwrap_or_else(|| {
        let fallthrough = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::Fallthrough)
            .map(|e| e.target_pc);
        BlockTerm::Fallthrough(fallthrough)
    });
    if let BlockTerm::CondJump {
        true_target,
        false_target,
        ..
    } = &mut term
    {
        if true_target.is_none() {
            *true_target = block
                .edges
                .iter()
                .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                .map(|e| e.target_pc);
        }
        if false_target.is_none() {
            *false_target = block
                .edges
                .iter()
                .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                .map(|e| e.target_pc);
        }
    }
    if let BlockTerm::Fallthrough(None) = &term
        && let Some(target) = block.edges.first().map(|e| e.target_pc)
    {
        term = BlockTerm::Fallthrough(Some(target));
    }

    LiftedBlock {
        stmts,
        term,
        stack_out: stack,
    }
}

fn expr_const_hex32(expr: &Expr) -> Option<String> {
    match expr {
        Expr::ConstBytes(bytes) if bytes.len() == 32 => Some(format!("0x{}", hex::encode(bytes))),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Structure recovery from lifted CFG
// ---------------------------------------------------------------------------

struct Structurizer<'a> {
    lifted: &'a BTreeMap<usize, LiftedBlock>,
    params: &'a [TypeHint],
    slot_hints: &'a BTreeMap<u64, TypeHint>,
    has_bool_ops: bool,
    budget: usize,
}

impl<'a> Structurizer<'a> {
    fn successors(&self, pc: usize) -> Vec<usize> {
        let Some(block) = self.lifted.get(&pc) else {
            return Vec::new();
        };
        match &block.term {
            BlockTerm::CondJump {
                true_target,
                false_target,
                ..
            } => {
                let mut out = Vec::new();
                if let Some(t) = true_target {
                    out.push(*t);
                }
                if let Some(f) = false_target {
                    out.push(*f);
                }
                out
            }
            BlockTerm::Jump(Some(t)) => vec![*t],
            BlockTerm::Fallthrough(Some(t)) => vec![*t],
            _ => Vec::new(),
        }
    }

    fn is_revert_region(&self, start: usize) -> bool {
        let mut pc = start;
        let mut seen = BTreeSet::new();
        for _ in 0..8 {
            if !seen.insert(pc) {
                return false;
            }
            let Some(block) = self.lifted.get(&pc) else {
                return false;
            };
            if matches!(block.term, BlockTerm::Revert) {
                return true;
            }
            if !block.stmts.is_empty() {
                return false;
            }
            match &block.term {
                BlockTerm::Jump(Some(t)) | BlockTerm::Fallthrough(Some(t)) => pc = *t,
                _ => return false,
            }
        }
        false
    }

    fn reaches(&self, start: usize, target: usize, limit: usize) -> bool {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.lifted.contains_key(&start) {
            visited.insert(start);
            queue.push_back(start);
        }
        let mut steps = 0usize;
        while let Some(pc) = queue.pop_front() {
            if pc == target {
                return true;
            }
            steps += 1;
            if steps > limit || visited.len() > limit {
                break;
            }
            for succ in self.successors(pc) {
                if visited.insert(succ) {
                    queue.push_back(succ);
                }
            }
        }
        false
    }

    fn find_join(&self, a: usize, b: usize, limit: usize) -> Option<usize> {
        let dist_a = self.bfs_distances(a, limit);
        let dist_b = self.bfs_distances(b, limit);
        let mut best: Option<(usize, usize, usize)> = None;
        for (pc, da) in &dist_a {
            if let Some(db) = dist_b.get(pc) {
                let score = da.saturating_add(*db);
                match best {
                    Some((_, _, best_score)) if score >= best_score => {}
                    _ => best = Some((*pc, score, *da)),
                }
            }
        }
        best.map(|(pc, _, _)| pc)
    }

    fn bfs_distances(&self, start: usize, limit: usize) -> BTreeMap<usize, usize> {
        let mut dist = BTreeMap::new();
        let mut queue = VecDeque::new();
        if self.lifted.contains_key(&start) {
            dist.insert(start, 0usize);
            queue.push_back(start);
        }
        while let Some(pc) = queue.pop_front() {
            if dist.len() > limit {
                break;
            }
            let d = dist[&pc];
            for succ in self.successors(pc) {
                if !dist.contains_key(&succ) && dist.len() < limit {
                    dist.insert(succ, d + 1);
                    queue.push_back(succ);
                }
            }
        }
        dist
    }

    fn return_statement(&self, value: Option<&Expr>) -> Statement {
        let ty = infer_return_type(value, self.params, self.slot_hints, self.has_bool_ops);
        let rendered = value.map(|expr| render_typed_value(expr, ty));
        Statement::Return {
            value: rendered,
            ty: ty.solidity().to_string(),
        }
    }

    fn push_stmt(out: &mut Vec<Statement>, stmt: Statement, budget: &mut usize) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        out.push(stmt);
    }

    fn structurize_sequence(
        &mut self,
        start: usize,
        stop: &BTreeSet<usize>,
        ancestors: &BTreeSet<usize>,
        depth: usize,
    ) -> Vec<Statement> {
        let mut out = Vec::new();
        if depth > MAX_STRUCT_DEPTH {
            return out;
        }
        let mut current = Some(start);
        let mut seen = BTreeSet::new();
        while let Some(pc) = current {
            if stop.contains(&pc) || ancestors.contains(&pc) {
                break;
            }
            if !seen.insert(pc) {
                break;
            }
            let Some(block) = self.lifted.get(&pc) else {
                break;
            };
            for stmt in &block.stmts {
                Self::push_stmt(&mut out, stmt.clone(), &mut self.budget);
            }
            let mut next = None;
            match &block.term {
                BlockTerm::Stop => break,
                BlockTerm::Revert => {
                    Self::push_stmt(&mut out, Statement::Revert, &mut self.budget);
                    break;
                }
                BlockTerm::Return(value) => {
                    let stmt = self.return_statement(value.as_ref());
                    Self::push_stmt(&mut out, stmt, &mut self.budget);
                    break;
                }
                BlockTerm::Jump(target) => match target {
                    Some(t) if !stop.contains(t) && !ancestors.contains(t) => next = Some(*t),
                    _ => break,
                },
                BlockTerm::Fallthrough(target) => match target {
                    Some(t) if !stop.contains(t) && !ancestors.contains(t) => next = Some(*t),
                    _ => break,
                },
                BlockTerm::CondJump {
                    cond,
                    true_target,
                    false_target,
                } => {
                    let t = *true_target;
                    let f = *false_target;
                    match (t, f) {
                        (Some(t_pc), Some(f_pc)) => {
                            let t_rev = self.is_revert_region(t_pc);
                            let f_rev = self.is_revert_region(f_pc);
                            if t_rev && !f_rev {
                                let cond_expr = negate_condition(cond);
                                let condition = render_condition(&cond_expr);
                                Self::push_stmt(
                                    &mut out,
                                    Statement::Require { condition },
                                    &mut self.budget,
                                );
                                next = Some(f_pc);
                            } else if f_rev && !t_rev {
                                let condition = render_condition(cond);
                                Self::push_stmt(
                                    &mut out,
                                    Statement::Require { condition },
                                    &mut self.budget,
                                );
                                next = Some(t_pc);
                            } else {
                                // Loop detection: a branch that reaches back to this header.
                                let t_back = self.reaches(t_pc, pc, 512);
                                let f_back = self.reaches(f_pc, pc, 512);
                                if f_back && !t_back {
                                    let cond_expr = negate_condition(cond);
                                    let condition = render_condition(&cond_expr);
                                    let mut body_stop = stop.clone();
                                    body_stop.insert(pc);
                                    let mut body_anc = ancestors.clone();
                                    body_anc.insert(pc);
                                    let body = self.structurize_sequence(
                                        f_pc,
                                        &body_stop,
                                        &body_anc,
                                        depth + 1,
                                    );
                                    Self::push_stmt(
                                        &mut out,
                                        Statement::While { condition, body },
                                        &mut self.budget,
                                    );
                                    if !stop.contains(&t_pc) && !ancestors.contains(&t_pc) {
                                        next = Some(t_pc);
                                    }
                                } else if t_back && !f_back {
                                    let condition = render_condition(cond);
                                    let mut body_stop = stop.clone();
                                    body_stop.insert(pc);
                                    let mut body_anc = ancestors.clone();
                                    body_anc.insert(pc);
                                    let body = self.structurize_sequence(
                                        t_pc,
                                        &body_stop,
                                        &body_anc,
                                        depth + 1,
                                    );
                                    Self::push_stmt(
                                        &mut out,
                                        Statement::While { condition, body },
                                        &mut self.budget,
                                    );
                                    if !stop.contains(&f_pc) && !ancestors.contains(&f_pc) {
                                        next = Some(f_pc);
                                    }
                                } else {
                                    let join = self.find_join(t_pc, f_pc, 256);
                                    let mut branch_stop = stop.clone();
                                    if let Some(j) = join {
                                        branch_stop.insert(j);
                                    }
                                    let mut branch_anc = ancestors.clone();
                                    branch_anc.insert(pc);
                                    let then_body = self.structurize_sequence(
                                        t_pc,
                                        &branch_stop,
                                        &branch_anc,
                                        depth + 1,
                                    );
                                    let else_body = self.structurize_sequence(
                                        f_pc,
                                        &branch_stop,
                                        &branch_anc,
                                        depth + 1,
                                    );
                                    Self::push_stmt(
                                        &mut out,
                                        Statement::If {
                                            condition: render_condition(cond),
                                            then_body,
                                            else_body,
                                        },
                                        &mut self.budget,
                                    );
                                    match join {
                                        Some(j)
                                            if !stop.contains(&j) && !ancestors.contains(&j) =>
                                        {
                                            next = Some(j);
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                        (Some(t_pc), None) => {
                            let t_rev = self.is_revert_region(t_pc);
                            if t_rev {
                                let cond_expr = negate_condition(cond);
                                let condition = render_condition(&cond_expr);
                                Self::push_stmt(
                                    &mut out,
                                    Statement::Require { condition },
                                    &mut self.budget,
                                );
                                break;
                            }
                            let join = self.find_join(t_pc, t_pc, 256);
                            let _ = join;
                            let mut branch_stop = stop.clone();
                            branch_stop.insert(t_pc);
                            let mut branch_anc = ancestors.clone();
                            branch_anc.insert(pc);
                            let then_body = self.structurize_sequence(
                                t_pc,
                                &branch_stop,
                                &branch_anc,
                                depth + 1,
                            );
                            Self::push_stmt(
                                &mut out,
                                Statement::If {
                                    condition: render_condition(cond),
                                    then_body,
                                    else_body: Vec::new(),
                                },
                                &mut self.budget,
                            );
                            break;
                        }
                        (None, Some(f_pc)) => {
                            let mut body_stop = stop.clone();
                            body_stop.insert(f_pc);
                            let mut body_anc = ancestors.clone();
                            body_anc.insert(pc);
                            let body =
                                self.structurize_sequence(f_pc, &body_stop, &body_anc, depth + 1);
                            Self::push_stmt(
                                &mut out,
                                Statement::If {
                                    condition: render_condition(&negate_condition(cond)),
                                    then_body: body,
                                    else_body: Vec::new(),
                                },
                                &mut self.budget,
                            );
                            break;
                        }
                        (None, None) => break,
                    }
                }
            }
            if !seen.contains(&pc) {
                break;
            }
            current = next;
            if self.budget == 0 {
                break;
            }
        }
        out
    }
}

fn infer_return_type(
    value: Option<&Expr>,
    params: &[TypeHint],
    slot_hints: &BTreeMap<u64, TypeHint>,
    has_bool_ops: bool,
) -> TypeHint {
    let Some(expr) = value else {
        return TypeHint::Uint256;
    };
    match expr {
        Expr::Caller => TypeHint::Address,
        Expr::Calldata {
            offset: Some(off), ..
        } => calldata_arg_index(*off)
            .and_then(|i| params.get(i).copied())
            .unwrap_or(TypeHint::Uint256),
        Expr::SLoad(SlotRef::Static(s)) => slot_hints.get(s).copied().unwrap_or(TypeHint::Uint256),
        Expr::BinOp { op, .. } if is_comparison_op(op) || op == "AND" || op == "OR" => {
            TypeHint::Bool
        }
        Expr::IsZero(_) => TypeHint::Bool,
        Expr::Const(v) if *v <= 1 && has_bool_ops => TypeHint::Bool,
        Expr::ConstBytes(bytes) if bytes.len() == 32 => TypeHint::Bytes32,
        _ => TypeHint::Uint256,
    }
}

fn render_typed_value(expr: &Expr, ty: TypeHint) -> String {
    if ty == TypeHint::Bool {
        match expr {
            Expr::Const(0) => return "false".to_string(),
            Expr::Const(1) => return "true".to_string(),
            _ => {}
        }
    }
    render_expr(expr)
}

fn find_return_types(statements: &[Statement]) -> Vec<String> {
    fn walk(stmts: &[Statement], out: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                Statement::Return { ty, .. } => {
                    if !out.contains(ty) {
                        out.push(ty.clone());
                    }
                }
                Statement::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    walk(then_body, out);
                    walk(else_body, out);
                }
                Statement::While { body, .. } => walk(body, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(statements, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Function / fallback lifting
// ---------------------------------------------------------------------------

struct LiftedBody {
    statements: Vec<Statement>,
    ctx: LiftCtx,
    param_hints: Vec<TypeHint>,
}

fn has_bool_op(insns: &[Instruction], blocks: &BTreeSet<usize>, cfg: &ControlFlowGraph) -> bool {
    for pc in blocks {
        let Some(blk) = cfg.blocks.get(pc) else {
            continue;
        };
        for insn in &insns[blk.insn_start..blk.insn_end] {
            if matches!(insn.opcode.byte, 0x10..=0x17) {
                return true;
            }
        }
    }
    false
}

fn lift_body(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    events: &BTreeMap<String, EventRuntime>,
    seed_params: &[String],
) -> LiftedBody {
    let mut ctx = LiftCtx::default();
    let mut reachable = BTreeSet::new();
    if cfg.blocks.contains_key(&entry_pc) {
        let (cfa_reach, _) =
            CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2048);
        reachable = cfa_reach;
        if reachable.is_empty() {
            reachable = cfg.reachable_from(entry_pc, MAX_BLOCKS_PER_FN);
        }
        reachable.insert(entry_pc);
    }
    let reachable: BTreeSet<usize> = reachable.into_iter().take(MAX_BLOCKS_PER_FN).collect();

    let mut pred_count: BTreeMap<usize, usize> = BTreeMap::new();
    for &pc in &reachable {
        if let Some(blk) = cfg.blocks.get(&pc) {
            for edge in &blk.edges {
                if reachable.contains(&edge.target_pc) && edge.target_pc != pc {
                    *pred_count.entry(edge.target_pc).or_insert(0) += 1;
                }
            }
        }
    }

    let mut lifted: BTreeMap<usize, LiftedBlock> = BTreeMap::new();
    let mut entry_stacks: BTreeMap<usize, Vec<Expr>> = BTreeMap::new();
    if reachable.contains(&entry_pc) {
        entry_stacks.insert(entry_pc, Vec::new());
    }
    let mut queue: VecDeque<usize> = VecDeque::new();
    if reachable.contains(&entry_pc) {
        queue.push_back(entry_pc);
    }
    while let Some(pc) = queue.pop_front() {
        if lifted.contains_key(&pc) {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        let entry_stack = entry_stacks.get(&pc).cloned().unwrap_or_default();
        let lift = eval_block(slice, blk, entry_stack, &mut ctx, events);
        for edge in &blk.edges {
            let target = edge.target_pc;
            if !reachable.contains(&target) {
                continue;
            }
            if pred_count.get(&target).copied().unwrap_or(0) == 1
                && !entry_stacks.contains_key(&target)
            {
                entry_stacks.insert(target, lift.stack_out.clone());
            }
            if !lifted.contains_key(&target) {
                queue.push_back(target);
            }
        }
        lifted.insert(pc, lift);
    }
    // Lift any reachable blocks that were only reachable via dynamic edges.
    for &pc in &reachable {
        if lifted.contains_key(&pc) {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        let lift = eval_block(slice, blk, Vec::new(), &mut ctx, events);
        lifted.insert(pc, lift);
    }

    let max_used = ctx
        .arg_used
        .iter()
        .copied()
        .max()
        .map(|i| i + 1)
        .unwrap_or(0);
    let arg_count = seed_params.len().max(max_used);
    let mut param_hints = Vec::with_capacity(arg_count);
    for i in 0..arg_count {
        let from_sig = seed_params.get(i).map(|ty| TypeHint::from_sol_type(ty));
        let hint = from_sig
            .or_else(|| ctx.arg_hints.get(&i).copied())
            .unwrap_or(TypeHint::Uint256);
        param_hints.push(hint);
    }
    let has_bool_ops = has_bool_op(insns, &reachable, cfg);

    let statements = if reachable.contains(&entry_pc) {
        let mut structurizer = Structurizer {
            lifted: &lifted,
            params: &param_hints,
            slot_hints: &ctx.slot_hints,
            has_bool_ops,
            budget: MAX_STMTS_PER_FN,
        };
        structurizer.structurize_sequence(entry_pc, &BTreeSet::new(), &BTreeSet::new(), 0)
    } else {
        Vec::new()
    };

    LiftedBody {
        statements,
        ctx,
        param_hints,
    }
}

// ---------------------------------------------------------------------------
// Storage aggregation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ScalarAgg {
    read: bool,
    write: bool,
    hint: Option<TypeHint>,
}

#[derive(Debug)]
struct MappingAgg {
    layout: MappingLayout,
    key_len: usize,
    key_hints: Vec<Option<TypeHint>>,
    read: bool,
    write: bool,
    value_hint: Option<TypeHint>,
}

impl MappingAgg {
    fn new(layout: MappingLayout, key_len: usize) -> Self {
        Self {
            layout,
            key_len,
            key_hints: vec![None; key_len],
            read: false,
            write: false,
            value_hint: None,
        }
    }
}

#[derive(Debug, Default)]
struct StorageAgg {
    scalars: BTreeMap<u64, ScalarAgg>,
    mappings: BTreeMap<u64, MappingAgg>,
    namespaced: BTreeMap<String, ScalarAgg>,
    packed: BTreeSet<u64>,
}

fn key_type_hint(key: &Expr, params: &[TypeHint]) -> TypeHint {
    match key {
        Expr::Caller => TypeHint::Address,
        Expr::Calldata {
            offset: Some(off), ..
        } => calldata_arg_index(*off)
            .and_then(|i| params.get(i).copied())
            .unwrap_or(TypeHint::Uint256),
        Expr::IsZero(_) => TypeHint::Bool,
        Expr::BinOp { op, .. } if is_comparison_op(op) => TypeHint::Bool,
        _ => TypeHint::Uint256,
    }
}

fn value_type_hint(
    value: &Expr,
    params: &[TypeHint],
    slot_hints: &BTreeMap<u64, TypeHint>,
) -> Option<TypeHint> {
    match value {
        Expr::Caller => Some(TypeHint::Address),
        Expr::Calldata {
            offset: Some(off), ..
        } => calldata_arg_index(*off).and_then(|i| params.get(i).copied()),
        Expr::SLoad(SlotRef::Static(s)) => slot_hints.get(s).copied(),
        Expr::IsZero(_) => Some(TypeHint::Bool),
        Expr::BinOp { op, .. } if is_comparison_op(op) => Some(TypeHint::Bool),
        Expr::BinOp { op, .. } if op == "ADD" || op == "SUB" || op == "MUL" || op == "DIV" => {
            Some(TypeHint::Uint256)
        }
        _ => None,
    }
}

impl StorageAgg {
    fn merge_body(&mut self, body: &LiftedBody) {
        for (slot, hint) in &body.ctx.slot_hints {
            let entry = self.scalars.entry(*slot).or_default();
            if entry.hint.is_none() || *hint == TypeHint::Address {
                entry.hint = Some(*hint);
            }
        }
        for slot in &body.ctx.packed_slots {
            self.packed.insert(*slot);
        }
        for obs in &body.ctx.observations {
            match &obs.slot {
                SlotRef::Static(slot) => {
                    let entry = self.scalars.entry(*slot).or_default();
                    match obs.access {
                        AccessKind::Read => entry.read = true,
                        AccessKind::Write => {
                            entry.write = true;
                            if let Some(value) = &obs.value
                                && let Some(hint) =
                                    value_type_hint(value, &body.param_hints, &body.ctx.slot_hints)
                                && (entry.hint.is_none() || hint == TypeHint::Address)
                            {
                                entry.hint = Some(hint);
                            }
                        }
                    }
                }
                SlotRef::Mapping { base, keys, layout } => {
                    let key_len = keys.len().max(1);
                    let entry = self
                        .mappings
                        .entry(*base)
                        .or_insert_with(|| MappingAgg::new(*layout, key_len));
                    if entry.key_len < key_len {
                        entry.key_len = key_len;
                        entry.key_hints.resize(key_len, None);
                    }
                    if entry.layout != *layout && *layout == MappingLayout::Vyper {
                        entry.layout = MappingLayout::Vyper;
                    }
                    for (i, key) in keys.iter().enumerate() {
                        let hint = key_type_hint(key, &body.param_hints);
                        if i < entry.key_hints.len()
                            && (entry.key_hints[i].is_none() || hint == TypeHint::Address)
                        {
                            entry.key_hints[i] = Some(hint);
                        }
                    }
                    match obs.access {
                        AccessKind::Read => entry.read = true,
                        AccessKind::Write => {
                            entry.write = true;
                            if let Some(value) = &obs.value
                                && let Some(hint) =
                                    value_type_hint(value, &body.param_hints, &body.ctx.slot_hints)
                                && (entry.value_hint.is_none() || hint == TypeHint::Bool)
                            {
                                entry.value_hint = Some(hint);
                            }
                        }
                    }
                }
                SlotRef::StaticHex(hex) => {
                    let entry = self.namespaced.entry(hex.clone()).or_default();
                    match obs.access {
                        AccessKind::Read => entry.read = true,
                        AccessKind::Write => {
                            entry.write = true;
                            if let Some(value) = &obs.value
                                && let Some(hint) =
                                    value_type_hint(value, &body.param_hints, &body.ctx.slot_hints)
                                && (entry.hint.is_none() || hint == TypeHint::Address)
                            {
                                entry.hint = Some(hint);
                            }
                        }
                    }
                }
                SlotRef::Unknown => {}
            }
        }
    }

    fn declarations(&self) -> Vec<StorageDecl> {
        let mut out = Vec::new();
        for (slot, agg) in &self.scalars {
            if out.len() >= MAX_SLOTS {
                break;
            }
            let ty = agg.hint.unwrap_or(TypeHint::Uint256);
            out.push(StorageDecl {
                name: format!("slot_{slot}"),
                slot: *slot,
                slot_hex: None,
                ty: ty.solidity().to_string(),
                layout: "solc".to_string(),
                read: agg.read,
                write: agg.write,
                packed: self.packed.contains(slot),
            });
        }
        for (base, agg) in &self.mappings {
            if out.len() >= MAX_SLOTS {
                break;
            }
            let mut ty = agg
                .value_hint
                .unwrap_or(TypeHint::Uint256)
                .solidity()
                .to_string();
            for i in (0..agg.key_len).rev() {
                let key_ty = agg
                    .key_hints
                    .get(i)
                    .and_then(|h| *h)
                    .unwrap_or(TypeHint::Uint256)
                    .solidity();
                ty = format!("mapping({key_ty} => {ty})");
            }
            out.push(StorageDecl {
                name: format!("mapping_{base}"),
                slot: *base,
                slot_hex: None,
                ty,
                layout: agg.layout.as_str().to_string(),
                read: agg.read,
                write: agg.write,
                packed: self.packed.contains(base),
            });
        }
        for (hex_key, agg) in &self.namespaced {
            if out.len() >= MAX_SLOTS {
                break;
            }
            let ty = agg.hint.unwrap_or(TypeHint::Uint256);
            out.push(StorageDecl {
                name: format!("slot_{hex_key}"),
                slot: 0,
                slot_hex: Some(hex_key.clone()),
                ty: ty.solidity().to_string(),
                layout: "namespaced".to_string(),
                read: agg.read,
                write: agg.write,
                packed: false,
            });
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Modifier inference
// ---------------------------------------------------------------------------

fn exact_equality_operands(condition: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = condition.split_once("==")?;
    if lhs.contains("==") || rhs.contains("==") {
        return None;
    }
    Some((lhs.trim(), rhs.trim()))
}

fn simple_storage_ref(s: &str) -> bool {
    (s.starts_with("slot_") || s.starts_with("mapping_"))
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn detect_modifiers(statements: &[Statement]) -> Vec<String> {
    let mut modifiers = Vec::new();
    let mut only_owner = false;
    let mut lock_slot: Option<String> = None;
    let mut saw_lock_set = false;
    let mut saw_lock_reset = false;
    for stmt in statements {
        if let Statement::Require { condition } = stmt
            && let Some((lhs, rhs)) = exact_equality_operands(condition)
        {
            // Only an exact `msg.sender == <storage>` equality is an ownership guard. Negated
            // checks such as `msg.sender != slot_0` (blacklist style) and compound expressions
            // must never be mislabeled `onlyOwner`.
            let owner_cmp = (lhs == "msg.sender" && simple_storage_ref(rhs))
                || (rhs == "msg.sender" && simple_storage_ref(lhs));
            if owner_cmp {
                only_owner = true;
            }
            let lock_zero = (rhs == "0" && lhs.starts_with("slot_") && simple_storage_ref(lhs))
                .then(|| lhs.to_string())
                .or_else(|| {
                    (lhs == "0" && rhs.starts_with("slot_") && simple_storage_ref(rhs))
                        .then(|| rhs.to_string())
                });
            if let Some(lock) = lock_zero {
                lock_slot = Some(lock);
            }
        }
        if let Statement::Assign { target, value } = stmt
            && let Some(lock) = &lock_slot
        {
            if target == lock && value.trim() == "1" {
                saw_lock_set = true;
            }
            if target == lock && value.trim() == "0" && saw_lock_set {
                saw_lock_reset = true;
            }
        }
    }
    if only_owner {
        modifiers.push("onlyOwner".to_string());
    }
    if lock_slot.is_some() && saw_lock_set && saw_lock_reset {
        modifiers.push("nonReentrant".to_string());
    }
    modifiers
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn render_statement(stmt: &Statement, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match stmt {
        Statement::Require { condition } => {
            let _ = writeln!(out, "{pad}require({condition});");
        }
        Statement::Assign { target, value } => {
            let _ = writeln!(out, "{pad}{target} = {value};");
        }
        Statement::If {
            condition,
            then_body,
            else_body,
        } => {
            let _ = writeln!(out, "{pad}if ({condition}) {{");
            for s in then_body {
                render_statement(s, indent + 4, out);
            }
            if else_body.is_empty() {
                let _ = writeln!(out, "{pad}}}");
            } else {
                let _ = writeln!(out, "{pad}}} else {{");
                for s in else_body {
                    render_statement(s, indent + 4, out);
                }
                let _ = writeln!(out, "{pad}}}");
            }
        }
        Statement::While { condition, body } => {
            let _ = writeln!(out, "{pad}while ({condition}) {{");
            for s in body {
                render_statement(s, indent + 4, out);
            }
            let _ = writeln!(out, "{pad}}}");
        }
        Statement::Emit { event, args } => {
            let _ = writeln!(out, "{pad}emit {event}({});", args.join(", "));
        }
        Statement::ExternalCall {
            success_var,
            target,
            call_kind,
            value,
        } => {
            let value_part = match value {
                Some(v) => format!("{{value: {v}}}"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "{pad}(bool {success_var}, ) = {target}.{call_kind}{value_part}(\"\");"
            );
        }
        Statement::DelegateCall {
            success_var,
            target,
        } => {
            let _ = writeln!(
                out,
                "{pad}(bool {success_var}, ) = {target}.delegatecall(msg.data);"
            );
        }
        Statement::StaticCall {
            success_var,
            target,
        } => {
            let _ = writeln!(
                out,
                "{pad}(bool {success_var}, ) = {target}.staticcall(\"\");"
            );
        }
        Statement::Return { value, ty } => match value {
            Some(v) => {
                let _ = writeln!(out, "{pad}return {v}; // {ty}");
            }
            None => {
                let _ = writeln!(out, "{pad}return;");
            }
        },
        Statement::Revert => {
            let _ = writeln!(out, "{pad}revert;");
        }
        Statement::Raw { detail } => {
            let _ = writeln!(out, "{pad}// {detail}");
        }
    }
}

struct ContractRender<'a> {
    codehash: &'a str,
    compiler: &'a str,
    compiler_version: Option<&'a str>,
    proxy_kind: &'a str,
    proxy_slots: &'a [String],
    storage: &'a [StorageDecl],
    events: &'a [EventDecl],
    functions: &'a [FunctionDecl],
    fallback: Option<&'a FallbackDecl>,
}

fn render_contract(data: &ContractRender<'_>) -> String {
    let ContractRender {
        codehash,
        compiler,
        compiler_version,
        proxy_kind,
        proxy_slots,
        storage,
        events,
        functions,
        fallback,
    } = *data;
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: UNLICENSED");
    let _ = writeln!(
        out,
        "// Reverse-engineered structured pseudo-Solidity (evm-atlas Stage-3 research prototype)"
    );
    let _ = writeln!(out, "// Codehash: {codehash}");
    let compiler_desc = match compiler_version {
        Some(v) => format!("{compiler} {v}"),
        None => compiler.to_string(),
    };
    let _ = writeln!(out, "// Compiler: {compiler_desc}");
    if proxy_kind != "none" {
        let _ = writeln!(out, "// Proxy: {proxy_kind}");
        if !proxy_slots.is_empty() {
            let _ = writeln!(out, "// Proxy probe slots: {}", proxy_slots.join(", "));
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "pragma solidity ^0.8.0;");
    let _ = writeln!(out);
    let short_hash = codehash.get(2..10).unwrap_or("00000000");
    let _ = writeln!(out, "contract Contract_{short_hash} {{");

    if !storage.is_empty() {
        let _ = writeln!(out, "    // --- Storage Layout ---");
        for decl in storage {
            let mut comment = String::new();
            let mut notes = Vec::new();
            if decl.layout == "vyper" {
                notes.push("vyper keccak256(slot, key) layout");
            }
            if decl.slot_hex.is_some() {
                notes.push("ERC-7201/namespaced 256-bit slot");
            }
            if decl.packed {
                notes.push("packed slot bitfield");
            }
            match (decl.read, decl.write) {
                (true, true) => notes.push("read/write"),
                (true, false) => notes.push("read"),
                (false, true) => notes.push("write"),
                (false, false) => {}
            }
            if !notes.is_empty() {
                comment = format!(" // {}", notes.join("; "));
            }
            let _ = writeln!(
                out,
                "    {} internal {}{};{}",
                decl.ty,
                decl.name,
                String::new(),
                comment
            );
        }
        let _ = writeln!(out);
    }

    if !events.is_empty() {
        let _ = writeln!(out, "    // --- Events ---");
        for ev in events {
            let params = ev
                .params
                .iter()
                .map(|p| {
                    if p.indexed {
                        format!("{} indexed {}", p.ty, p.name)
                    } else {
                        format!("{} {}", p.ty, p.name)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "    event {}({params}); // topic0={}",
                ev.name, ev.topic0
            );
        }
        let _ = writeln!(out);
    }

    for f in functions {
        let params = f
            .params
            .iter()
            .map(|p| format!("{} {}", p.ty, p.name))
            .collect::<Vec<_>>()
            .join(", ");
        let returns = if f.returns.is_empty() {
            String::new()
        } else {
            format!(" returns ({})", f.returns.join(", "))
        };
        let modifiers = if f.modifiers.is_empty() {
            String::new()
        } else {
            format!(" {}", f.modifiers.join(" "))
        };
        let _ = writeln!(
            out,
            "    function {}({params}) external {}{}{} {{",
            f.name, f.mutability, returns, modifiers
        );
        for stmt in &f.statements {
            render_statement(stmt, 8, &mut out);
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    if let Some(fb) = fallback {
        let _ = writeln!(out, "    fallback() external {} {{", fb.mutability);
        for stmt in &fb.statements {
            render_statement(stmt, 8, &mut out);
        }
        let _ = writeln!(out, "    }}");
    }

    let _ = writeln!(out, "}}");
    out
}

// ---------------------------------------------------------------------------
// Top-level pipeline
// ---------------------------------------------------------------------------

/// Decompile raw EVM runtime bytecode into structured pseudo-Solidity plus a JSON AST.
pub fn decompile_to_solidity(bytecode: &[u8], sig_map: &SignatureMap) -> DecompiledContract {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(bytecode);

    let compiler = analysis
        .metadata
        .as_ref()
        .and_then(|m| m.compiler.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let compiler_version = analysis
        .metadata
        .as_ref()
        .and_then(|m| m.compiler_version.clone())
        .map(|v| sanitize_comment_fragment(&v));
    let proxy_kind = match analysis.proxy.kind {
        ProxyKind::None => "none".to_string(),
        other => format!("{other:?}"),
    };
    let proxy_slots = analysis.proxy.slots_to_probe.clone();

    // 1. Events (sorted by topic0 for determinism)
    let mut raw_events = analysis.dispatch.events.clone();
    raw_events.sort_by(|a, b| a.topic0.cmp(&b.topic0));
    raw_events.dedup_by(|a, b| a.topic0 == b.topic0);
    raw_events.truncate(MAX_EVENTS);

    let mut events: Vec<EventDecl> = Vec::new();
    let mut event_runtime: BTreeMap<String, EventRuntime> = BTreeMap::new();
    for ev in &raw_events {
        let indexed_count = ev.log_arity.saturating_sub(1) as usize;
        let explicit = sig_map.event_candidates(&ev.topic0).and_then(|cands| {
            cands
                .iter()
                .find_map(|raw| sanitize_event_signature(raw))
                .and_then(|canonical| parse_event_signature(&canonical))
        });
        let decl = if let Some(parsed) = explicit {
            let params = parsed
                .params
                .iter()
                .enumerate()
                .map(|(i, ty)| EventParam {
                    ty: ty.clone(),
                    name: format!("arg{i}"),
                    indexed: i < indexed_count,
                })
                .collect::<Vec<_>>();
            EventDecl {
                name: parsed.name,
                topic0: ev.topic0.clone(),
                params,
                log_arity: ev.log_arity,
            }
        } else {
            let short: String = ev.topic0.trim_start_matches("0x").chars().take(8).collect();
            let params = (0..indexed_count)
                .map(|i| EventParam {
                    ty: "bytes32".to_string(),
                    name: format!("arg{i}"),
                    indexed: true,
                })
                .collect::<Vec<_>>();
            EventDecl {
                name: format!("Event_{short}"),
                topic0: ev.topic0.clone(),
                params,
                log_arity: ev.log_arity,
            }
        };
        event_runtime.insert(
            decl.topic0.clone(),
            EventRuntime {
                name: decl.name.clone(),
                params: decl.params.clone(),
            },
        );
        events.push(decl);
    }

    // 2. Functions
    let mut storage_agg = StorageAgg::default();
    let mut functions: Vec<FunctionDecl> = Vec::new();
    let mut function_entries = analysis.dispatch.functions.clone();
    function_entries.sort_by(|a, b| a.selector.cmp(&b.selector));
    function_entries.truncate(MAX_FUNCTIONS);

    for entry in &function_entries {
        let parsed_sig = sig_map
            .function_candidates(&entry.selector)
            .and_then(|cands| {
                cands
                    .iter()
                    .find_map(|raw| sanitize_signature(raw))
                    .and_then(|canonical| parse_function_signature(&canonical))
            });
        let (name, seed_params, explicit_returns) = match &parsed_sig {
            Some(sig) => (sig.name.clone(), sig.params.clone(), sig.returns.clone()),
            None => {
                let short = entry.selector.trim_start_matches("0x");
                (format!("unresolved_{short}"), Vec::new(), Vec::new())
            }
        };
        let body = lift_body(entry.entry_pc, &insns, &cfg, &event_runtime, &seed_params);
        storage_agg.merge_body(&body);
        let param_decls = body
            .param_hints
            .iter()
            .enumerate()
            .map(|(i, ty)| ParamDecl {
                ty: ty.solidity().to_string(),
                name: format!("arg{i}"),
            })
            .collect::<Vec<_>>();
        let returns = if explicit_returns.is_empty() {
            let inferred = find_return_types(&body.statements);
            if inferred.is_empty() {
                Vec::new()
            } else {
                vec![inferred[0].clone()]
            }
        } else {
            explicit_returns.iter().map(|t| normalize_type(t)).collect()
        };
        let msg = match entry.mutability {
            Mutability::Pure => "pure",
            Mutability::View => "view",
            Mutability::Payable => "payable",
            Mutability::Nonpayable => "nonpayable",
        };
        let modifiers = detect_modifiers(&body.statements);
        functions.push(FunctionDecl {
            selector: entry.selector.clone(),
            name,
            params: param_decls,
            returns,
            mutability: msg.to_string(),
            modifiers,
            entry_pc: entry.entry_pc,
            statements: body.statements,
        });
    }

    // 3. Fallback / receive-only contract
    let fallback = if functions.is_empty() && !bytecode.is_empty() {
        let body = lift_body(0, &insns, &cfg, &event_runtime, &[]);
        storage_agg.merge_body(&body);
        let mutability = if body.statements.iter().any(|s| {
            matches!(
                s,
                Statement::Require { condition } if condition.contains("msg.value == 0")
            )
        }) {
            "nonpayable"
        } else {
            "payable"
        };
        Some(FallbackDecl {
            mutability: mutability.to_string(),
            statements: body.statements,
        })
    } else if analysis.dispatch.has_fallback_or_receive {
        Some(FallbackDecl {
            mutability: "payable".to_string(),
            statements: Vec::new(),
        })
    } else {
        None
    };

    let storage = storage_agg.declarations();

    // Guarantee unique contract-level identifiers: untrusted signature maps may assign the same
    // name to several selectors, or a name that collides with a storage/event declaration.
    let mut used_names: BTreeSet<String> = storage.iter().map(|d| d.name.clone()).collect();
    used_names.extend(events.iter().map(|e| e.name.clone()));
    for f in &mut functions {
        if used_names.insert(f.name.clone()) {
            continue;
        }
        let base = f.name.clone();
        let sel = f.selector.trim_start_matches("0x");
        let mut candidate = format!("{base}_{sel}");
        let mut salt = 1usize;
        while !used_names.insert(candidate.clone()) {
            candidate = format!("{base}_{sel}_{salt}");
            salt += 1;
        }
        f.name = candidate;
    }

    // 4. Deterministic Solidity + AST rendering
    let solidity = render_contract(&ContractRender {
        codehash: &analysis.codehash,
        compiler: &compiler,
        compiler_version: compiler_version.as_deref(),
        proxy_kind: &proxy_kind,
        proxy_slots: &proxy_slots,
        storage: &storage,
        events: &events,
        functions: &functions,
        fallback: fallback.as_ref(),
    });

    let ast = serde_json::json!({
        "schema": "evm-atlas.stage3.solidity-skeleton.v1",
        "codehash": analysis.codehash,
        "raw_len": analysis.raw_len,
        "exec_len": analysis.exec_len,
        "compiler": compiler,
        "compiler_version": compiler_version,
        "proxy": {
            "kind": proxy_kind,
            "slots": proxy_slots,
        },
        "storage": storage,
        "events": events,
        "functions": functions,
        "fallback": fallback,
    });
    let ast_json = serde_json::to_string_pretty(&ast).unwrap_or_else(|_| "{}".to_string());

    DecompiledContract {
        codehash: analysis.codehash,
        solidity,
        ast,
        ast_json,
        compiler,
        compiler_version,
        proxy_kind,
        proxy_slots,
        storage,
        events,
        functions,
        fallback,
    }
}

// ---------------------------------------------------------------------------
// Test fixtures & offline test suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn keccak(data: &[u8]) -> [u8; 32] {
        let mut hasher = Keccak::v256();
        let mut out = [0u8; 32];
        hasher.update(data);
        hasher.finalize(&mut out);
        out
    }

    fn selector(signature: &str) -> [u8; 4] {
        let hash = keccak(signature.as_bytes());
        [hash[0], hash[1], hash[2], hash[3]]
    }

    fn topic0(signature: &str) -> [u8; 32] {
        keccak(signature.as_bytes())
    }

    fn hex32(bytes: &[u8; 32]) -> String {
        format!("0x{}", hex::encode(bytes))
    }

    fn selector_hex(signature: &str) -> String {
        format!("0x{}", hex::encode(selector(signature)))
    }

    struct Asm {
        code: Vec<u8>,
        labels: BTreeMap<String, usize>,
        patches: Vec<(usize, String)>,
    }

    impl Asm {
        fn new() -> Self {
            Self {
                code: Vec::new(),
                labels: BTreeMap::new(),
                patches: Vec::new(),
            }
        }

        fn op(&mut self, byte: u8) -> &mut Self {
            self.code.push(byte);
            self
        }

        fn push_u8(&mut self, value: u8) -> &mut Self {
            self.code.push(0x60);
            self.code.push(value);
            self
        }

        fn push_u32(&mut self, value: u32) -> &mut Self {
            self.code.push(0x63);
            self.code.extend_from_slice(&value.to_be_bytes());
            self
        }

        fn push_selector(&mut self, sel: [u8; 4]) -> &mut Self {
            self.push_u32(u32::from_be_bytes(sel))
        }

        fn push_topic(&mut self, topic: [u8; 32]) -> &mut Self {
            self.code.push(0x7f);
            self.code.extend_from_slice(&topic);
            self
        }

        fn push_label(&mut self, label: &str) -> &mut Self {
            // PUSH2 placeholder patched on finish.
            self.code.push(0x61);
            let patch_at = self.code.len();
            self.code.extend_from_slice(&[0, 0]);
            self.patches.push((patch_at, label.to_string()));
            self
        }

        fn jump(&mut self, label: &str) -> &mut Self {
            self.push_label(label).op(0x56)
        }

        fn jumpi(&mut self, label: &str) -> &mut Self {
            self.push_label(label).op(0x57)
        }

        fn label(&mut self, name: &str) -> &mut Self {
            self.labels.insert(name.to_string(), self.code.len());
            self.op(0x5b)
        }

        fn finish(mut self) -> Vec<u8> {
            for (patch_at, label) in &self.patches {
                let target = *self
                    .labels
                    .get(label)
                    .unwrap_or_else(|| panic!("missing fixture label: {label}"));
                let bytes = (target as u16).to_be_bytes();
                self.code[*patch_at] = bytes[0];
                self.code[*patch_at + 1] = bytes[1];
            }
            self.code
        }
    }

    fn emit_guard(asm: &mut Asm, ok_label: &str) {
        asm.op(0x34); // CALLVALUE
        asm.op(0x80); // DUP1
        asm.op(0x15); // ISZERO
        asm.jumpi(ok_label);
        asm.op(0x5f); // PUSH0
        asm.op(0x80); // DUP1
        asm.op(0xfd); // REVERT
        asm.label(ok_label);
    }

    fn emit_calldata_arg(asm: &mut Asm, index: usize) {
        let offset = 4 + index * 32;
        asm.push_u8(offset as u8).op(0x35); // CALLDATALOAD
    }

    fn emit_mapping_slot1(asm: &mut Asm, base: u64, key: impl FnOnce(&mut Asm)) {
        key(asm);
        asm.op(0x5f).op(0x52); // PUSH0 MSTORE -> mem[0] = key
        asm.push_u8(base as u8);
        asm.push_u8(0x20);
        asm.op(0x52); // MSTORE -> mem[0x20] = base
        asm.push_u8(0x40);
        asm.op(0x5f);
        asm.op(0x20); // KECCAK256(0, 0x40)
    }

    fn emit_mapping_slot2(
        asm: &mut Asm,
        base: u64,
        key1: impl FnOnce(&mut Asm),
        key2: impl FnOnce(&mut Asm),
    ) {
        key1(asm);
        asm.op(0x5f).op(0x52);
        asm.push_u8(base as u8);
        asm.push_u8(0x20);
        asm.op(0x52);
        asm.push_u8(0x40);
        asm.op(0x5f);
        asm.op(0x20); // outer slot hash on stack
        asm.push_u8(0x20).op(0x52); // mem[0x20] = outer slot hash
        key2(asm);
        asm.op(0x5f).op(0x52); // mem[0] = inner key
        asm.push_u8(0x40);
        asm.op(0x5f);
        asm.op(0x20); // inner slot hash
    }

    fn emit_vyper_mapping_slot(asm: &mut Asm, base: u8, key: impl FnOnce(&mut Asm)) {
        asm.push_u8(base);
        asm.op(0x5f);
        asm.op(0x52); // mem[0] = base slot
        key(asm);
        asm.push_u8(0x20);
        asm.op(0x52); // mem[0x20] = key
        asm.push_u8(0x40);
        asm.op(0x5f);
        asm.op(0x20);
    }

    fn sstore_static(asm: &mut Asm, slot: u8, value: impl FnOnce(&mut Asm)) {
        value(asm);
        asm.push_u8(slot);
        asm.op(0x55); // SSTORE(pop slot, pop value)
    }

    fn sload_static(asm: &mut Asm, slot: u8) {
        asm.push_u8(slot);
        asm.op(0x54);
    }

    fn emit_return_value(asm: &mut Asm, value: impl FnOnce(&mut Asm)) {
        value(asm);
        asm.op(0x5f);
        asm.op(0x52); // mem[0] = value
        asm.push_u8(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // RETURN(0, 32)
    }

    fn emit_call(asm: &mut Asm, addr: impl FnOnce(&mut Asm), value: impl FnOnce(&mut Asm)) {
        asm.op(0x5f); // outSize
        asm.op(0x5f); // outOffset
        asm.op(0x5f); // inSize
        asm.op(0x5f); // inOffset
        value(asm);
        addr(asm);
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL
        asm.op(0x50); // POP success
    }

    fn emit_transfer_event(
        asm: &mut Asm,
        topic: [u8; 32],
        from: impl FnOnce(&mut Asm),
        to: impl FnOnce(&mut Asm),
        amount: impl FnOnce(&mut Asm),
    ) {
        // Store non-indexed amount at mem[0].
        amount(asm);
        asm.op(0x5f);
        asm.op(0x52);
        // LOG3 stack push order: topic2, topic1, topic0, size, offset.
        to(asm);
        from(asm);
        asm.push_topic(topic);
        asm.push_u8(0x20);
        asm.op(0x5f);
        asm.op(0xa3); // LOG3
    }

    fn emit_dispatcher(asm: &mut Asm, entries: &[(&str, [u8; 4])], fallback_label: &str) {
        // if calldatasize < 4 -> revert
        asm.push_u8(4);
        asm.op(0x36);
        asm.op(0x10); // LT
        asm.jumpi("revert_entry");
        asm.op(0x5f);
        asm.op(0x35); // CALLDATALOAD(0)
        asm.push_u8(0xe0);
        asm.op(0x1c); // SHR(0xe0)
        for (label, sel) in entries {
            asm.op(0x80); // DUP1
            asm.push_selector(*sel);
            asm.op(0x14); // EQ
            asm.jumpi(label);
        }
        asm.jump(fallback_label);
        asm.label("revert_entry");
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0xfd); // REVERT
    }

    fn empty_sig_map() -> SignatureMap {
        SignatureMap::default()
    }

    fn assert_balanced(code: &str) {
        let mut stack: Vec<char> = Vec::new();
        for ch in code.chars() {
            match ch {
                '{' | '(' | '[' => stack.push(ch),
                '}' => assert_eq!(stack.pop(), Some('{'), "unbalanced }} in output"),
                ')' => assert_eq!(stack.pop(), Some('('), "unbalanced ) in output"),
                ']' => assert_eq!(stack.pop(), Some('['), "unbalanced ] in output"),
                _ => {}
            }
        }
        assert!(stack.is_empty(), "unclosed delimiters: {stack:?}");
    }

    fn counter_bytecode() -> Vec<u8> {
        let increment = selector("increment()");
        let count = selector("count()");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[("fn_increment", increment), ("fn_count", count)],
            "revert_entry",
        );
        asm.label("fn_increment");
        emit_guard(&mut asm, "inc_ok");
        // slot_0 = slot_0 + 1
        sload_static(&mut asm, 0);
        asm.push_u8(1).op(0x01);
        asm.push_u8(0).op(0x55);
        asm.op(0x00);

        asm.label("fn_count");
        emit_guard(&mut asm, "count_ok");
        sload_static(&mut asm, 0);
        emit_return_value(&mut asm, |_| {});
        asm.finish()
    }

    #[test]
    fn counter_decompiles_increment_and_view_getter() {
        let code = counter_bytecode();
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("increment()"), &["increment()"]);
        sigs.insert_function(&selector_hex("count()"), &["count()"]);
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("uint256 internal slot_0;"));
        assert!(
            out.solidity
                .contains("function increment() external nonpayable")
        );
        assert!(
            out.solidity
                .contains("function count() external view returns (uint256)")
        );
        assert!(out.solidity.contains("require(msg.value == 0);"));
        assert!(out.solidity.contains("slot_0 = slot_0 + 1;"));
        assert!(out.solidity.contains("return slot_0;"));
        assert_eq!(out.functions.len(), 2);
        assert!(
            out.functions
                .iter()
                .any(|f| f.name == "increment" && f.mutability == "nonpayable")
        );
        assert!(
            out.functions
                .iter()
                .any(|f| f.name == "count" && f.mutability == "view")
        );
    }

    #[test]
    fn pure_constant_return_mutability() {
        let answer = selector("answer()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_answer", answer)], "revert_entry");
        asm.label("fn_answer");
        emit_guard(&mut asm, "answer_ok");
        emit_return_value(&mut asm, |a| {
            a.push_u8(42);
        });
        let code = asm.finish();
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("answer()"), &["answer()"]);
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(
            out.solidity
                .contains("function answer() external pure returns (uint256)")
        );
        assert!(out.solidity.contains("return 42;"));
        assert_eq!(out.functions[0].mutability, "pure");
    }

    #[test]
    fn packed_slot_annotation_recovered() {
        let unpack = selector("unpack()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_unpack", unpack)], "revert_entry");
        asm.label("fn_unpack");
        emit_guard(&mut asm, "unpack_ok");
        sload_static(&mut asm, 0);
        asm.push_u8(0xff);
        asm.op(0x16); // AND
        emit_return_value(&mut asm, |_| {});
        let code = asm.finish();
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("unpack()"), &["unpack()"]);
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.storage.iter().any(|s| s.slot == 0 && s.packed));
        assert!(out.solidity.contains("packed slot bitfield"));
    }

    #[test]
    fn empty_bytecode_is_safe_and_balanced() {
        let out = decompile_to_solidity(&[], &empty_sig_map());
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("contract Contract_"));
        assert!(out.functions.is_empty());
        assert!(out.fallback.is_none());
        assert_eq!(
            out.codehash,
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn fallback_only_contract_lifts_entry_body() {
        let mut asm = Asm::new();
        // slot_0 = 1 + msg.value; stop
        sstore_static(&mut asm, 0, |a| {
            a.push_u8(1);
            a.op(0x34);
            a.op(0x01);
        });
        asm.op(0x00);
        let code = asm.finish();
        let out = decompile_to_solidity(&code, &empty_sig_map());
        assert_balanced(&out.solidity);
        assert!(out.functions.is_empty());
        assert!(out.solidity.contains("fallback() external payable"));
        assert!(out.solidity.contains("slot_0 = msg.value + 1;"));
    }

    // -----------------------------------------------------------------------
    // Extended fixture builders
    // -----------------------------------------------------------------------

    fn counter_fixture() -> (Vec<u8>, SignatureMap) {
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("increment()"), &["increment()"]);
        sigs.insert_function(&selector_hex("count()"), &["count()"]);
        (counter_bytecode(), sigs)
    }

    fn ownable_vault_fixture() -> (Vec<u8>, SignatureMap) {
        let withdraw = selector("withdraw(uint256)");
        let deposit = selector("deposit()");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[("fn_withdraw", withdraw), ("fn_deposit", deposit)],
            "revert_entry",
        );

        asm.label("fn_deposit");
        // Payable: no CALLVALUE guard; slot_1 = slot_1 + msg.value.
        sstore_static(&mut asm, 1, |a| {
            sload_static(a, 1);
            a.op(0x34);
            a.op(0x01);
        });
        asm.op(0x00);

        asm.label("fn_withdraw");
        emit_guard(&mut asm, "w_guard1");
        // onlyOwner: require(msg.sender == slot_0)
        sload_static(&mut asm, 0);
        asm.op(0x33);
        asm.op(0x14);
        asm.jumpi("w_guard2");
        asm.op(0x5f).op(0x80).op(0xfd);
        asm.label("w_guard2");
        // require(arg0 <= mapping_1[msg.sender])
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x54);
        emit_calldata_arg(&mut asm, 0);
        asm.op(0x11); // GT: arg0 > balance
        asm.op(0x15); // ISZERO: arg0 <= balance
        asm.jumpi("w_guard3");
        asm.op(0x5f).op(0x80).op(0xfd);
        asm.label("w_guard3");
        // mapping_1[msg.sender] = mapping_1[msg.sender] - arg0
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x54);
        emit_calldata_arg(&mut asm, 0);
        asm.op(0x90); // SWAP1
        asm.op(0x03); // SUB
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x55);
        emit_call(
            &mut asm,
            |a| {
                a.op(0x33);
            },
            |a| emit_calldata_arg(a, 0),
        );
        asm.op(0x00);

        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("withdraw(uint256)"), &["withdraw(uint256)"]);
        sigs.insert_function(&selector_hex("deposit()"), &["deposit()"]);
        (asm.finish(), sigs)
    }

    fn non_reentrant_fixture() -> (Vec<u8>, SignatureMap) {
        let withdraw = selector("withdraw()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_withdraw", withdraw)], "revert_entry");
        asm.label("fn_withdraw");
        emit_guard(&mut asm, "nr_guard1");
        // require(slot_2 == 0)
        sload_static(&mut asm, 2);
        asm.op(0x15);
        asm.jumpi("nr_guard2");
        asm.op(0x5f).op(0x80).op(0xfd);
        asm.label("nr_guard2");
        // onlyOwner: require(msg.sender == slot_0)
        sload_static(&mut asm, 0);
        asm.op(0x33);
        asm.op(0x14);
        asm.jumpi("nr_guard3");
        asm.op(0x5f).op(0x80).op(0xfd);
        asm.label("nr_guard3");
        sstore_static(&mut asm, 2, |a| {
            a.push_u8(1);
        });
        emit_call(
            &mut asm,
            |a| {
                a.op(0x33);
            },
            |a| {
                a.op(0x5f);
            },
        );
        sstore_static(&mut asm, 2, |a| {
            a.op(0x5f);
        });
        asm.op(0x00);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("withdraw()"), &["withdraw()"]);
        (asm.finish(), sigs)
    }

    fn erc20_fixture() -> (Vec<u8>, SignatureMap) {
        let transfer = selector("transfer(address,uint256)");
        let balance_of = selector("balanceOf(address)");
        let approve = selector("approve(address,uint256)");
        let transfer_topic = topic0("Transfer(address,address,uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[
                ("fn_transfer", transfer),
                ("fn_balanceOf", balance_of),
                ("fn_approve", approve),
            ],
            "revert_entry",
        );

        asm.label("fn_transfer");
        emit_guard(&mut asm, "tr_guard");
        // require(arg1 <= mapping_1[msg.sender])
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x54);
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x11);
        asm.op(0x15);
        asm.jumpi("tr_ok");
        asm.op(0x5f).op(0x80).op(0xfd);
        asm.label("tr_ok");
        // sender balance -= arg1
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x54);
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x90).op(0x03);
        emit_mapping_slot1(&mut asm, 1, |a| {
            a.op(0x33);
        });
        asm.op(0x55);
        // recipient balance += arg1
        emit_mapping_slot1(&mut asm, 1, |a| emit_calldata_arg(a, 0));
        asm.op(0x54);
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x01);
        emit_mapping_slot1(&mut asm, 1, |a| emit_calldata_arg(a, 0));
        asm.op(0x55);
        // emit Transfer(msg.sender, arg0, arg1)
        emit_transfer_event(
            &mut asm,
            transfer_topic,
            |a| {
                a.op(0x33);
            },
            |a| emit_calldata_arg(a, 0),
            |a| emit_calldata_arg(a, 1),
        );
        emit_return_value(&mut asm, |a| {
            a.push_u8(1);
        });

        asm.label("fn_balanceOf");
        emit_guard(&mut asm, "bo_ok");
        emit_mapping_slot1(&mut asm, 1, |a| emit_calldata_arg(a, 0));
        asm.op(0x54);
        emit_return_value(&mut asm, |_| {});

        asm.label("fn_approve");
        emit_guard(&mut asm, "ap_ok");
        emit_mapping_slot2(
            &mut asm,
            2,
            |a| {
                a.op(0x33);
            },
            |a| emit_calldata_arg(a, 0),
        );
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x90).op(0x55);
        emit_return_value(&mut asm, |a| {
            a.push_u8(1);
        });

        let mut sigs = SignatureMap::default();
        sigs.insert_function(
            &selector_hex("transfer(address,uint256)"),
            &["transfer(address,uint256)"],
        );
        sigs.insert_function(&selector_hex("balanceOf(address)"), &["balanceOf(address)"]);
        sigs.insert_function(
            &selector_hex("approve(address,uint256)"),
            &["approve(address,uint256)"],
        );
        sigs.insert_event(
            &hex32(&transfer_topic),
            &["Transfer(address,address,uint256)"],
        );
        (asm.finish(), sigs)
    }

    fn branch_fixture() -> (Vec<u8>, SignatureMap) {
        let choose = selector("choose(uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_choose", choose)], "revert_entry");
        asm.label("fn_choose");
        emit_guard(&mut asm, "ch_ok");
        // if (arg0 > 5) { slot_0 = 1; } else { slot_0 = 2; }
        asm.push_u8(5);
        emit_calldata_arg(&mut asm, 0);
        asm.op(0x11);
        asm.jumpi("ch_then");
        sstore_static(&mut asm, 0, |a| {
            a.push_u8(2);
        });
        asm.jump("ch_join");
        asm.label("ch_then");
        sstore_static(&mut asm, 0, |a| {
            a.push_u8(1);
        });
        asm.jump("ch_join");
        asm.label("ch_join");
        asm.op(0x00);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("choose(uint256)"), &["choose(uint256)"]);
        (asm.finish(), sigs)
    }

    fn while_fixture() -> (Vec<u8>, SignatureMap) {
        let sum = selector("sum()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_sum", sum)], "revert_entry");
        asm.label("fn_sum");
        emit_guard(&mut asm, "sum_ok");
        sstore_static(&mut asm, 0, |a| {
            a.op(0x5f);
        });
        asm.label("loop_header");
        asm.push_u8(3);
        sload_static(&mut asm, 0);
        asm.op(0x10); // LT: slot_0 < 3
        asm.op(0x15);
        asm.jumpi("loop_exit");
        sstore_static(&mut asm, 1, |a| {
            sload_static(a, 1);
            sload_static(a, 0);
            a.op(0x01);
        });
        sstore_static(&mut asm, 0, |a| {
            sload_static(a, 0);
            a.push_u8(1);
            a.op(0x01);
        });
        asm.jump("loop_header");
        asm.label("loop_exit");
        asm.op(0x00);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("sum()"), &["sum()"]);
        (asm.finish(), sigs)
    }

    fn vyper_fixture() -> (Vec<u8>, SignatureMap) {
        let get = selector("get(uint256)");
        let set = selector("set(uint256,uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[("fn_get", get), ("fn_set", set)],
            "revert_entry",
        );

        asm.label("fn_get");
        emit_guard(&mut asm, "get_ok");
        emit_vyper_mapping_slot(&mut asm, 1, |a| emit_calldata_arg(a, 0));
        asm.op(0x54);
        emit_return_value(&mut asm, |_| {});

        asm.label("fn_set");
        emit_guard(&mut asm, "set_ok");
        emit_vyper_mapping_slot(&mut asm, 1, |a| emit_calldata_arg(a, 0));
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x90).op(0x55);
        asm.op(0x00);

        let mut code = asm.finish();
        // Vyper 0.3.10 metadata: CBOR array [0, 3, 10] plus 2-byte big-endian length.
        code.extend_from_slice(&[0x83, 0x00, 0x03, 0x0a, 0x00, 0x04]);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("get(uint256)"), &["get(uint256)"]);
        sigs.insert_function(
            &selector_hex("set(uint256,uint256)"),
            &["set(uint256,uint256)"],
        );
        (code, sigs)
    }

    fn proxy_fixture() -> (Vec<u8>, SignatureMap) {
        let slot_bytes =
            hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
                .unwrap();
        let mut slot = [0u8; 32];
        slot.copy_from_slice(&slot_bytes);
        let mut asm = Asm::new();
        asm.push_topic(slot);
        asm.op(0x54); // SLOAD implementation slot
        asm.push_u8(0x80);
        asm.op(0x52); // mem[0x80] = implementation
        asm.push_u8(0x24);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x37); // CALLDATACOPY(0, 0, 0x24)
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x36);
        asm.op(0x5f);
        asm.push_u8(0x80);
        asm.op(0x51); // MLOAD(0x80)
        asm.op(0x5a);
        asm.op(0xf4); // DELEGATECALL
        asm.op(0x50);
        asm.op(0x3d);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0x3e); // RETURNDATACOPY
        asm.op(0x3d);
        asm.op(0x5f);
        asm.op(0xf3); // RETURN
        (asm.finish(), empty_sig_map())
    }

    fn pure_fixture() -> (Vec<u8>, SignatureMap) {
        let answer = selector("answer()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_answer", answer)], "revert_entry");
        asm.label("fn_answer");
        emit_guard(&mut asm, "answer_ok");
        emit_return_value(&mut asm, |a| {
            a.push_u8(42);
        });
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("answer()"), &["answer()"]);
        (asm.finish(), sigs)
    }

    fn packed_fixture() -> (Vec<u8>, SignatureMap) {
        let unpack = selector("unpack()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_unpack", unpack)], "revert_entry");
        asm.label("fn_unpack");
        emit_guard(&mut asm, "unpack_ok");
        sload_static(&mut asm, 0);
        asm.push_u8(0xff);
        asm.op(0x16);
        emit_return_value(&mut asm, |_| {});
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("unpack()"), &["unpack()"]);
        (asm.finish(), sigs)
    }

    fn fallback_fixture() -> (Vec<u8>, SignatureMap) {
        let mut asm = Asm::new();
        sstore_static(&mut asm, 0, |a| {
            a.push_u8(1);
            a.op(0x34);
            a.op(0x01);
        });
        asm.op(0x00);
        (asm.finish(), empty_sig_map())
    }

    fn unknown_event_fixture() -> (Vec<u8>, SignatureMap) {
        let ping = selector("ping()");
        let topic = topic0("Ping(address,uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_ping", ping)], "revert_entry");
        asm.label("fn_ping");
        emit_guard(&mut asm, "ping_ok");
        asm.push_topic(topic);
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0xa1); // LOG1 with unknown topic0
        asm.op(0x00);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("ping()"), &["ping()"]);
        (asm.finish(), sigs)
    }

    fn adversarial_bytecode(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.push((x >> 24) as u8);
        }
        out
    }

    // -----------------------------------------------------------------------
    // Stage-3 feature tests
    // -----------------------------------------------------------------------

    #[test]
    fn ownable_vault_recovers_only_owner_call_and_payable_deposit() {
        let (code, sigs) = ownable_vault_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("address internal slot_0;"));
        assert!(
            out.solidity
                .contains("mapping(address => uint256) internal mapping_1;")
        );
        assert!(
            out.solidity
                .contains("function withdraw(uint256 arg0) external nonpayable")
        );
        assert!(out.solidity.contains("onlyOwner"));
        assert!(out.solidity.contains("function deposit() external payable"));
        assert!(out.solidity.contains("require(msg.sender == slot_0);"));
        assert!(out.solidity.contains("require(msg.value == 0);"));
        assert!(
            out.solidity
                .contains("mapping_1[msg.sender] = mapping_1[msg.sender] - arg0;")
        );
        assert!(out.solidity.contains("msg.sender.call{value: arg0}(\"\");"));
        let withdraw = out
            .functions
            .iter()
            .find(|f| f.name == "withdraw")
            .expect("withdraw function");
        assert!(withdraw.modifiers.iter().any(|m| m == "onlyOwner"));
        let deposit = out
            .functions
            .iter()
            .find(|f| f.name == "deposit")
            .expect("deposit function");
        assert_eq!(deposit.mutability, "payable");
    }

    #[test]
    fn non_reentrant_guard_and_only_owner_modifiers_inferred() {
        let (code, sigs) = non_reentrant_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("require(slot_2 == 0);"));
        assert!(out.solidity.contains("slot_2 = 1;"));
        assert!(out.solidity.contains("slot_2 = 0;"));
        let f = &out.functions[0];
        assert!(f.modifiers.iter().any(|m| m == "onlyOwner"));
        assert!(f.modifiers.iter().any(|m| m == "nonReentrant"));
        assert!(out.solidity.contains("onlyOwner nonReentrant"));
    }

    #[test]
    fn erc20_subset_recovers_mappings_event_and_bool_returns() {
        let (code, sigs) = erc20_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(
            out.solidity
                .contains("mapping(address => uint256) internal mapping_1;")
        );
        assert!(
            out.solidity
                .contains("mapping(address => mapping(address => uint256)) internal mapping_2;")
        );
        assert!(
            out.solidity.contains(
                "event Transfer(address indexed arg0, address indexed arg1, uint256 arg2);"
            )
        );
        assert!(
            out.solidity
                .contains("emit Transfer(msg.sender, arg0, arg1);")
        );
        assert!(out.solidity.contains(
            "function transfer(address arg0, uint256 arg1) external nonpayable returns (bool)"
        ));
        assert!(
            out.solidity
                .contains("function balanceOf(address arg0) external view returns (uint256)")
        );
        assert!(out.solidity.contains(
            "function approve(address arg0, uint256 arg1) external nonpayable returns (bool)"
        ));
        assert!(out.solidity.contains("return true;"));
        assert!(out.events.len() == 1);
        assert_eq!(out.events[0].name, "Transfer");
        assert_eq!(out.events[0].params.len(), 3);
        assert!(out.events[0].params[0].indexed);
        assert!(out.events[0].params[1].indexed);
        assert!(!out.events[0].params[2].indexed);
    }

    #[test]
    fn branching_if_else_is_structured() {
        let (code, sigs) = branch_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(
            out.solidity
                .contains("function choose(uint256 arg0) external nonpayable")
        );
        assert!(out.solidity.contains("if (arg0 > 5) {"));
        assert!(out.solidity.contains("} else {"));
        assert!(out.solidity.contains("slot_0 = 1;"));
        assert!(out.solidity.contains("slot_0 = 2;"));
        let f = &out.functions[0];
        assert!(
            f.statements
                .iter()
                .any(|s| matches!(s, Statement::If { .. }))
        );
    }

    #[test]
    fn while_loop_accumulator_is_structured() {
        let (code, sigs) = while_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("function sum() external nonpayable"));
        assert!(out.solidity.contains("while (slot_0 < 3) {"));
        assert!(out.solidity.contains("slot_1 = slot_0 + slot_1;"));
        assert!(out.solidity.contains("slot_0 = slot_0 + 1;"));
        let f = &out.functions[0];
        assert!(
            f.statements
                .iter()
                .any(|s| matches!(s, Statement::While { .. }))
        );
    }

    #[test]
    fn eip1967_proxy_fallback_delegatecall() {
        let (code, sigs) = proxy_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.proxy_kind.contains("Eip1967"));
        assert!(out.solidity.contains("// Proxy: Eip1967TransparentOrUups"));
        assert!(out.functions.is_empty());
        assert!(out.fallback.is_some());
        assert!(out.solidity.contains("fallback() external payable"));
        assert!(out.solidity.contains("delegatecall(msg.data);"));
        assert!(out.solidity.contains("Proxy probe slots: 0x360894"));
    }

    #[test]
    fn vyper_mapping_layout_and_metadata_recovered() {
        let (code, sigs) = vyper_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert_eq!(out.compiler, "vyper");
        assert_eq!(out.compiler_version.as_deref(), Some("0.3.10"));
        let mapping = out
            .storage
            .iter()
            .find(|s| s.name == "mapping_1")
            .expect("vyper mapping declaration");
        assert_eq!(mapping.layout, "vyper");
        assert_eq!(mapping.ty, "mapping(uint256 => uint256)");
        assert!(out.solidity.contains("vyper keccak256(slot, key) layout"));
        assert!(
            out.solidity
                .contains("function get(uint256 arg0) external view returns (uint256)")
        );
        assert!(
            out.solidity
                .contains("function set(uint256 arg0, uint256 arg1) external nonpayable")
        );
        assert!(out.solidity.contains("mapping_1[arg0]"));
    }

    #[test]
    fn pure_and_packed_fixtures_are_stable() {
        let (pure_code, pure_sigs) = pure_fixture();
        let pure_out = decompile_to_solidity(&pure_code, &pure_sigs);
        assert_balanced(&pure_out.solidity);
        assert!(
            pure_out
                .solidity
                .contains("external pure returns (uint256)")
        );
        let (packed_code, packed_sigs) = packed_fixture();
        let packed_out = decompile_to_solidity(&packed_code, &packed_sigs);
        assert_balanced(&packed_out.solidity);
        assert!(packed_out.storage.iter().any(|s| s.slot == 0 && s.packed));
        assert!(packed_out.solidity.contains("packed slot bitfield"));
    }

    #[test]
    fn unknown_event_is_declared_and_emitted() {
        let (code, sigs) = unknown_event_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert_eq!(out.events.len(), 1);
        assert!(out.events[0].name.starts_with("Event_"));
        assert!(
            out.solidity
                .contains(&format!("event {}", out.events[0].name))
        );
        assert!(
            out.solidity
                .contains(&format!("emit {}(", out.events[0].name))
        );
    }

    #[test]
    fn untrusted_sig_map_strings_are_strictly_sanitized() {
        assert_eq!(
            sanitize_signature("transfer(address,uint256)\nfunction pwn() {}").as_deref(),
            Some("transfer(address,uint256)")
        );
        assert_eq!(
            sanitize_signature("approve(address,uint256) */ contract Evil {}").as_deref(),
            Some("approve(address,uint256)")
        );
        assert_eq!(
            sanitize_signature("transfer(address,uint256)\u{7}\u{1b}").as_deref(),
            Some("transfer(address,uint256)")
        );
        assert_eq!(sanitize_signature("*/ transfer(address,uint256)"), None);
        assert_eq!(sanitize_signature("bad\nname()"), None);
        assert_eq!(
            sanitize_event_signature("Transfer(address,address,uint256) // drop").as_deref(),
            Some("Transfer(address,address,uint256)")
        );

        let (code, _) = counter_fixture();
        let mut sigs = SignatureMap::default();
        sigs.insert_function(
            &selector_hex("increment()"),
            &["increment()\nfunction pwn() public { selfdestruct(msg.sender); } /*"],
        );
        sigs.insert_function(
            &selector_hex("count()"),
            &["*/ count() // injected\u{7}\ncontract Evil { }"],
        );
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(
            out.solidity
                .contains("function increment() external nonpayable")
        );
        assert!(!out.solidity.contains("selfdestruct"));
        assert!(!out.solidity.contains("pwn"));
        assert!(!out.solidity.contains("Evil"));
        assert!(!out.solidity.contains("*/"));
        assert_eq!(out.solidity.matches("contract Contract_").count(), 1);

        let (erc_code, _) = erc20_fixture();
        let mut erc_sigs = SignatureMap::default();
        erc_sigs.insert_function(
            &selector_hex("transfer(address,uint256)"),
            &["transfer(address,uint256) returns (bool)"],
        );
        erc_sigs.insert_function(
            &selector_hex("balanceOf(address)"),
            &["balanceOf(address) returns (uint256)"],
        );
        erc_sigs.insert_function(
            &selector_hex("approve(address,uint256)"),
            &["approve(address,uint256) returns (bool)"],
        );
        let transfer_topic = hex32(&topic0("Transfer(address,address,uint256)"));
        erc_sigs.insert_event(
            &transfer_topic,
            &["Transfer(address,address,uint256) */ contract Evil { } //"],
        );
        let erc_out = decompile_to_solidity(&erc_code, &erc_sigs);
        assert_balanced(&erc_out.solidity);
        assert!(
            erc_out.solidity.contains(
                "event Transfer(address indexed arg0, address indexed arg1, uint256 arg2);"
            )
        );
        assert!(!erc_out.solidity.contains("Evil"));
        assert!(!erc_out.solidity.contains("*/"));
    }

    #[test]
    fn adversarial_24k_bytecode_is_bounded_and_balanced() {
        let code = adversarial_bytecode(24 * 1024);
        let start = std::time::Instant::now();
        let out = decompile_to_solidity(&code, &empty_sig_map());
        let elapsed = start.elapsed();
        assert_balanced(&out.solidity);
        assert!(out.solidity.len() < 4_000_000);
        assert!(
            elapsed.as_secs_f64() < 15.0,
            "24 KiB adversarial decompile took {elapsed:?}"
        );
        let out2 = decompile_to_solidity(&code, &empty_sig_map());
        assert_eq!(out.solidity, out2.solidity);
        assert_eq!(out.ast_json, out2.ast_json);
    }

    #[test]
    fn all_fixtures_satisfy_balance_and_determinism_invariants() {
        let fixtures = vec![
            counter_fixture(),
            ownable_vault_fixture(),
            non_reentrant_fixture(),
            erc20_fixture(),
            branch_fixture(),
            while_fixture(),
            vyper_fixture(),
            proxy_fixture(),
            pure_fixture(),
            packed_fixture(),
            fallback_fixture(),
            unknown_event_fixture(),
        ];
        for (code, sigs) in fixtures {
            let first = decompile_to_solidity(&code, &sigs);
            let second = decompile_to_solidity(&code, &sigs);
            assert_balanced(&first.solidity);
            assert_eq!(first.solidity, second.solidity);
            assert_eq!(first.ast_json, second.ast_json);
            assert_eq!(first.codehash, second.codehash);
            assert_eq!(first.ast, second.ast);
            assert!(
                first
                    .ast_json
                    .contains("\"schema\": \"evm-atlas.stage3.solidity-skeleton.v1\"")
            );
        }
    }

    #[test]
    fn json_ast_exports_structured_nodes() {
        let (code, sigs) = erc20_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        let functions = out.ast["functions"]
            .as_array()
            .expect("functions AST array");
        assert_eq!(functions.len(), 3);
        assert!(out.ast_json.contains("\"kind\": \"require\""));
        assert!(out.ast_json.contains("\"kind\": \"assign\""));
        assert!(out.ast_json.contains("\"kind\": \"emit\""));
        assert!(out.ast_json.contains("\"kind\": \"return\""));
        let parsed: serde_json::Value = serde_json::from_str(&out.ast_json).unwrap();
        assert_eq!(parsed, out.ast);

        let (branch_code, branch_sigs) = branch_fixture();
        let branch_out = decompile_to_solidity(&branch_code, &branch_sigs);
        assert!(branch_out.ast_json.contains("\"kind\": \"if\""));
        let (loop_code, loop_sigs) = while_fixture();
        let loop_out = decompile_to_solidity(&loop_code, &loop_sigs);
        assert!(loop_out.ast_json.contains("\"kind\": \"while\""));
    }

    // -----------------------------------------------------------------------
    // Red-team hardening regression fixtures
    // -----------------------------------------------------------------------

    fn blacklist_fixture() -> (Vec<u8>, SignatureMap) {
        let poke = selector("poke()");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_poke", poke)], "revert_entry");
        asm.label("fn_poke");
        emit_guard(&mut asm, "poke_ok");
        // Inverted blacklist: EQ(CALLER, banned) -> JUMPI(revert) => require(msg.sender != slot_0).
        sload_static(&mut asm, 0);
        asm.op(0x33);
        asm.op(0x14);
        asm.jumpi("poke_revert");
        sstore_static(&mut asm, 1, |a| {
            a.push_u8(1);
        });
        asm.op(0x00);
        asm.label("poke_revert");
        asm.op(0x5f);
        asm.op(0x80);
        asm.op(0xfd);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("poke()"), &["poke()"]);
        (asm.finish(), sigs)
    }

    fn callvalue_guard_forms_fixture() -> (Vec<u8>, SignatureMap) {
        let vyper_style = selector("vyper_style()");
        let solidity_style = selector("solidity_style()");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[
                ("fn_vyper_style", vyper_style),
                ("fn_solidity_style", solidity_style),
            ],
            "revert_entry",
        );

        asm.label("fn_vyper_style");
        // CALLVALUE -> JUMPI(revert) (Vyper-style guard).
        asm.op(0x34);
        asm.jumpi("vs_revert");
        sstore_static(&mut asm, 0, |a| {
            a.push_u8(1);
        });
        asm.op(0x00);
        asm.label("vs_revert");
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0xfd);

        asm.label("fn_solidity_style");
        // CALLVALUE -> ISZERO -> JUMPI(body); REVERT.
        emit_guard(&mut asm, "ss_ok");
        sstore_static(&mut asm, 1, |a| {
            a.push_u8(1);
        });
        asm.op(0x00);

        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("vyper_style()"), &["vyper_style()"]);
        sigs.insert_function(&selector_hex("solidity_style()"), &["solidity_style()"]);
        (asm.finish(), sigs)
    }

    fn diamond_fixture(stages: usize) -> (Vec<u8>, SignatureMap) {
        let diamond = selector("diamond(uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_diamond", diamond)], "revert_entry");
        asm.label("fn_diamond");
        emit_guard(&mut asm, "dia_ok");
        for i in 0..stages {
            let then_label = format!("stage_{i}_then");
            let join_label = format!("stage_{i}_join");
            asm.push_u8(i as u8);
            emit_calldata_arg(&mut asm, 0);
            asm.op(0x11); // GT: arg0 > i
            asm.jumpi(&then_label);
            sstore_static(&mut asm, 0, |a| {
                a.push_u8(0);
            });
            asm.jump(&join_label);
            asm.label(&then_label);
            sstore_static(&mut asm, 0, |a| {
                a.push_u8(1);
            });
            asm.jump(&join_label);
            asm.label(&join_label);
        }
        asm.op(0x00);
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("diamond(uint256)"), &["diamond(uint256)"]);
        (asm.finish(), sigs)
    }

    fn irreducible_loop_fixture() -> (Vec<u8>, SignatureMap) {
        let spin = selector("spin(uint256)");
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_spin", spin)], "revert_entry");
        asm.label("fn_spin");
        emit_guard(&mut asm, "spin_ok");
        emit_calldata_arg(&mut asm, 0);
        asm.jumpi("spin_a");
        asm.jump("spin_b");
        asm.label("spin_a");
        asm.jump("spin_b");
        asm.label("spin_b");
        asm.jump("spin_a");
        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("spin(uint256)"), &["spin(uint256)"]);
        (asm.finish(), sigs)
    }

    fn namespaced_storage_fixture() -> (Vec<u8>, SignatureMap) {
        let mix = selector("mix(address,uint256,uint256)");
        let mut ns_slot = topic0("example.erc7201.namespaced.storage");
        ns_slot[31] = 0x00;
        let mut asm = Asm::new();
        emit_dispatcher(&mut asm, &[("fn_mix", mix)], "revert_entry");
        asm.label("fn_mix");
        emit_guard(&mut asm, "mix_ok");
        // mapping_2[msg.sender][arg0] = arg1 (nested 2D mapping write).
        emit_mapping_slot2(
            &mut asm,
            2,
            |a| {
                a.op(0x33);
            },
            |a| emit_calldata_arg(a, 0),
        );
        emit_calldata_arg(&mut asm, 1);
        asm.op(0x90).op(0x55);
        // packed slot_0 field read then written to a namespaced 256-bit slot.
        sload_static(&mut asm, 0);
        asm.push_u8(0xff);
        asm.op(0x16);
        asm.push_topic(ns_slot);
        asm.op(0x55);
        asm.push_topic(ns_slot);
        asm.op(0x54);
        emit_return_value(&mut asm, |_| {});
        let mut sigs = SignatureMap::default();
        sigs.insert_function(
            &selector_hex("mix(address,uint256,uint256)"),
            &["mix(address,uint256,uint256)"],
        );
        (asm.finish(), sigs)
    }

    fn mutability_matrix_fixture() -> (Vec<u8>, SignatureMap) {
        let stamp = selector("stamp()");
        let who = selector("who()");
        let math = selector("math()");
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[("fn_stamp", stamp), ("fn_who", who), ("fn_math", math)],
            "revert_entry",
        );

        asm.label("fn_stamp");
        emit_guard(&mut asm, "st_ok");
        asm.op(0x42); // TIMESTAMP
        emit_return_value(&mut asm, |_| {});

        asm.label("fn_who");
        emit_guard(&mut asm, "who_ok");
        asm.op(0x33); // CALLER
        emit_return_value(&mut asm, |_| {});

        asm.label("fn_math");
        emit_guard(&mut asm, "math_ok");
        emit_return_value(&mut asm, |a| {
            a.push_u8(2);
            a.push_u8(3);
            a.op(0x01);
        });

        let mut sigs = SignatureMap::default();
        sigs.insert_function(&selector_hex("stamp()"), &["stamp()"]);
        sigs.insert_function(&selector_hex("who()"), &["who()"]);
        sigs.insert_function(&selector_hex("math()"), &["math()"]);
        (asm.finish(), sigs)
    }

    #[test]
    fn adversarial_signature_map_injection_is_contained() {
        let long_name = format!("{}()", "a".repeat(10_000));
        assert_eq!(
            sanitize_signature("transfer(address,uint256) */ contract Evil { } /*").as_deref(),
            Some("transfer(address,uint256)")
        );
        assert_eq!(sanitize_signature("foo(\n\r\t\0)"), None);
        assert_eq!(
            sanitize_signature("bar(uint256); selfdestruct(msg.sender);//").as_deref(),
            Some("bar(uint256)")
        );
        assert_eq!(sanitize_signature(&long_name), None);
        assert_eq!(sanitize_signature("bad((uint256"), None);
        assert_eq!(sanitize_signature("bad((uint256))"), None);
        assert_eq!(
            sanitize_signature("transfer(address,uint256)\u{202e} contract Evil {}").as_deref(),
            Some("transfer(address,uint256)")
        );
        assert_eq!(sanitize_signature("trans\u{202e}fer()"), None);

        let (code, _) = counter_fixture();
        let mut sigs = SignatureMap::default();
        sigs.insert_function(
            &selector_hex("increment()"),
            &["increment() */ contract Evil { } /*"],
        );
        sigs.insert_function(
            &selector_hex("count()"),
            &[
                "count()\n\r\t\u{0}\u{202e}",
                &format!("{}(\u{202e})", "z".repeat(10_000)),
                "bad((uint256",
                "bar(uint256); selfdestruct(msg.sender);//",
            ],
        );
        let first = decompile_to_solidity(&code, &sigs);
        let second = decompile_to_solidity(&code, &sigs);
        assert_balanced(&first.solidity);
        assert_eq!(first.solidity, second.solidity);
        assert_eq!(first.ast_json, second.ast_json);
        assert!(
            first
                .solidity
                .contains("function increment() external nonpayable")
        );
        assert!(first.solidity.contains("function count() external view"));
        for forbidden in [
            "/*",
            "*/",
            "Evil",
            "selfdestruct(msg.sender)",
            "\u{202e}",
            "\u{0}",
            "\u{7}",
        ] {
            assert!(
                !first.solidity.contains(forbidden),
                "forbidden fragment leaked: {forbidden:?}"
            );
        }
        assert!(
            !first.solidity.contains(&"z".repeat(64)),
            "oversized signature name leaked into output"
        );
        assert!(first.solidity.lines().all(|line| line.len() < 512));
    }

    #[test]
    fn inverted_blacklist_requirement_does_not_get_only_owner_modifier() {
        let (code, sigs) = blacklist_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert!(out.solidity.contains("require(msg.sender != slot_0);"));
        assert!(!out.solidity.contains("onlyOwner"));
        let f = out
            .functions
            .iter()
            .find(|f| f.name == "poke")
            .expect("poke function");
        assert!(!f.modifiers.iter().any(|m| m == "onlyOwner"));
        assert_eq!(f.mutability, "nonpayable");
    }

    #[test]
    fn callvalue_guard_forms_both_render_nonpayable() {
        let (code, sigs) = callvalue_guard_forms_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert_eq!(out.functions.len(), 2);
        for name in ["vyper_style", "solidity_style"] {
            let f = out
                .functions
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing function {name}"));
            assert_eq!(f.mutability, "nonpayable", "{name} mutability");
            assert!(
                out.solidity
                    .contains(&format!("function {name}() external nonpayable")),
                "missing nonpayable signature for {name}"
            );
        }
        assert!(out.solidity.matches("require(msg.value == 0);").count() >= 2);
    }

    #[test]
    fn deep_50_stage_diamond_output_is_linear_and_fast() {
        let (code, sigs) = diamond_fixture(50);
        let start = std::time::Instant::now();
        let out = decompile_to_solidity(&code, &sigs);
        let elapsed = start.elapsed();
        assert_balanced(&out.solidity);
        assert!(
            elapsed.as_secs_f64() < 0.150,
            "50-stage diamond took {elapsed:?}"
        );
        let line_count = out.solidity.lines().count();
        assert!(
            line_count < 1000,
            "non-linear diamond output: {line_count} lines"
        );
        let if_count = out
            .functions
            .iter()
            .flat_map(|f| f.statements.iter())
            .filter(|s| matches!(s, Statement::If { .. }))
            .count();
        assert_eq!(
            if_count, 50,
            "diamond stages should structure to exactly 50 flat branches, got {if_count}"
        );
        let out2 = decompile_to_solidity(&code, &sigs);
        assert_eq!(out.solidity, out2.solidity);
        assert_eq!(out.ast_json, out2.ast_json);
    }

    #[test]
    fn irreducible_loop_terminates_gracefully() {
        let (code, sigs) = irreducible_loop_fixture();
        let start = std::time::Instant::now();
        let out = decompile_to_solidity(&code, &sigs);
        let elapsed = start.elapsed();
        assert_balanced(&out.solidity);
        assert!(
            elapsed.as_secs_f64() < 0.500,
            "irreducible loop took {elapsed:?}"
        );
        assert_eq!(out.functions.len(), 1);
        assert_eq!(out.functions[0].mutability, "pure");
        assert!(
            out.solidity
                .contains("function spin(uint256 arg0) external pure")
        );
        assert!(out.solidity.len() < 200_000);
        let out2 = decompile_to_solidity(&code, &sigs);
        assert_eq!(out.solidity, out2.solidity);
        assert_eq!(out.ast_json, out2.ast_json);
    }

    #[test]
    fn nested_mapping_namespaced_packed_storage_names_are_unique() {
        let (code, sigs) = namespaced_storage_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);

        let nested = out
            .storage
            .iter()
            .find(|s| s.name == "mapping_2")
            .expect("nested mapping declaration");
        assert_eq!(nested.ty, "mapping(address => mapping(address => uint256))");

        let packed = out
            .storage
            .iter()
            .find(|s| s.name == "slot_0")
            .expect("packed scalar declaration");
        assert!(packed.packed);

        let namespaced = out
            .storage
            .iter()
            .find(|s| s.slot_hex.is_some())
            .expect("namespaced slot declaration");
        assert_eq!(namespaced.layout, "namespaced");
        assert!(namespaced.read && namespaced.write);
        assert!(out.solidity.contains("ERC-7201/namespaced 256-bit slot"));

        let unique: BTreeSet<&str> = out.storage.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            unique.len(),
            out.storage.len(),
            "duplicate state variable name"
        );
        for decl in &out.storage {
            let needle = format!(" internal {};", decl.name);
            assert_eq!(
                out.solidity.matches(&needle).count(),
                1,
                "state declaration emitted more than once: {needle}"
            );
        }
    }

    #[test]
    fn duplicate_and_state_colliding_function_names_are_disambiguated() {
        let (code, _) = counter_fixture();
        let mut sigs = SignatureMap::default();
        let inc_sel = selector_hex("increment()");
        let cnt_sel = selector_hex("count()");
        sigs.insert_function(&inc_sel, &["slot_0()"]);
        sigs.insert_function(&cnt_sel, &["slot_0()"]);
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        assert_eq!(out.functions.len(), 2);
        let names: BTreeSet<String> = out.functions.iter().map(|f| f.name.clone()).collect();
        assert_eq!(names.len(), 2, "duplicate function names emitted");
        let storage_names: BTreeSet<&str> = out.storage.iter().map(|s| s.name.as_str()).collect();
        for f in &out.functions {
            assert_ne!(f.name, "slot_0");
            assert!(!storage_names.contains(f.name.as_str()));
            assert!(out.solidity.contains(&format!("function {}(", f.name)));
        }
        let out2 = decompile_to_solidity(&code, &sigs);
        assert_eq!(out.solidity, out2.solidity);
        assert_eq!(out.ast_json, out2.ast_json);
    }

    #[test]
    fn mutability_distinguishes_view_reads_and_pure_math() {
        let (code, sigs) = mutability_matrix_fixture();
        let out = decompile_to_solidity(&code, &sigs);
        assert_balanced(&out.solidity);
        let by_name = |name: &str| {
            out.functions
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        assert_eq!(by_name("stamp").mutability, "view");
        assert_eq!(by_name("who").mutability, "view");
        assert_eq!(by_name("math").mutability, "pure");
        assert!(out.solidity.contains("function stamp() external view"));
        assert!(out.solidity.contains("function who() external view"));
        assert!(out.solidity.contains("function math() external pure"));
        for line in out.solidity.lines() {
            assert!(!line.contains("Some("), "debug leak: {line}");
            assert!(!line.contains("None"), "debug leak: {line}");
            assert!(!line.contains("0x0x"), "double 0x leak: {line}");
        }
    }
}
