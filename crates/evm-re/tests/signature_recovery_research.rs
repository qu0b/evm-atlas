//! Stage-3 research prototype: bytecode evidence extraction, 4-byte selector
//! collision disambiguation, and standard Ethereum ABI JSON synthesis.
//!
//! This integration test is intentionally self-contained and only uses `evm_re`
//! public APIs (`analyze_bytecode`, `cfg`, `selector`, `disasm`) so it can be
//! compared and lifted into a real module later without touching shared source.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::selector::{FunctionEntry, Mutability};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// ABI types & canonical signature parser (nested tuples, arrays, primitives)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AbiType {
    Address,
    Bool,
    Uint(usize),
    Int(usize),
    BytesN(usize),
    Bytes,
    String,
    Array {
        element: Box<AbiType>,
        len: Option<usize>,
    },
    Tuple(Vec<AbiType>),
}

impl AbiType {
    fn is_dynamic(&self) -> bool {
        match self {
            AbiType::Bytes | AbiType::String => true,
            AbiType::Array { element, len } => len.is_none() || element.is_dynamic(),
            AbiType::Tuple(parts) => parts.iter().any(AbiType::is_dynamic),
            _ => false,
        }
    }

    fn canonical(&self) -> String {
        match self {
            AbiType::Address => "address".to_string(),
            AbiType::Bool => "bool".to_string(),
            AbiType::Uint(n) => format!("uint{n}"),
            AbiType::Int(n) => format!("int{n}"),
            AbiType::BytesN(n) => format!("bytes{n}"),
            AbiType::Bytes => "bytes".to_string(),
            AbiType::String => "string".to_string(),
            AbiType::Array { element, len } => {
                let suffix = match len {
                    Some(n) => format!("[{n}]"),
                    None => "[]".to_string(),
                };
                format!("{}{}", element.canonical(), suffix)
            }
            AbiType::Tuple(parts) => {
                let inner = parts
                    .iter()
                    .map(AbiType::canonical)
                    .collect::<Vec<_>>()
                    .join(",");
                format!("({inner})")
            }
        }
    }

    /// Standard ABI `"type"` string plus optional tuple `components`.
    fn abi_repr(&self) -> (String, Option<Vec<AbiParam>>) {
        match self {
            AbiType::Tuple(_) => (
                "tuple".to_string(),
                self.tuple_components()
                    .map(|parts| parts.iter().map(|p| abi_param(p, None)).collect()),
            ),
            AbiType::Array { element, len } => {
                let base = match element.as_ref() {
                    AbiType::Tuple(_) => "tuple".to_string(),
                    other => other.abi_repr().0,
                };
                let suffix = match len {
                    Some(n) => format!("[{n}]"),
                    None => "[]".to_string(),
                };
                let components = self
                    .tuple_components()
                    .map(|parts| parts.iter().map(|p| abi_param(p, None)).collect());
                (format!("{base}{suffix}"), components)
            }
            _ => (self.canonical(), None),
        }
    }

    fn tuple_components(&self) -> Option<&[AbiType]> {
        match self {
            AbiType::Tuple(parts) => Some(parts),
            AbiType::Array { element, .. } => element.tuple_components(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AbiParam {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    indexed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    components: Option<Vec<AbiParam>>,
}

fn abi_param(ty: &AbiType, indexed: Option<bool>) -> AbiParam {
    let (abi_ty, components) = ty.abi_repr();
    AbiParam {
        name: String::new(),
        ty: abi_ty,
        indexed,
        components,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AbiEntry {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    inputs: Vec<AbiParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outputs: Option<Vec<AbiParam>>,
    #[serde(
        rename = "stateMutability",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    state_mutability: Option<Mutability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anonymous: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSignature {
    name: String,
    inputs: Vec<AbiType>,
}

const MAX_SIGNATURE_LEN: usize = 4096;
const MAX_TYPE_DEPTH: usize = 64;

impl ParsedSignature {
    fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.len() > MAX_SIGNATURE_LEN {
            return Err("signature too long".to_string());
        }
        let bytes = trimmed.as_bytes();
        let open = bytes
            .iter()
            .position(|&b| b == b'(')
            .ok_or_else(|| "missing '(' in signature".to_string())?;
        if open == 0 {
            return Err("empty function name".to_string());
        }
        let name = trimmed[..open].trim_end();
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
            || !name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        {
            return Err(format!("invalid function name `{name}`"));
        }
        let mut parser = TypeParser { bytes, pos: open };
        if parser.next() != Some(b'(') {
            return Err("missing '('".to_string());
        }
        parser.skip_ws();
        let mut inputs = Vec::new();
        if parser.peek() == Some(b')') {
            parser.pos += 1;
        } else {
            loop {
                inputs.push(parser.parse_type(0)?);
                parser.skip_ws();
                match parser.next() {
                    Some(b',') => {
                        parser.skip_ws();
                        continue;
                    }
                    Some(b')') => break,
                    Some(other) => {
                        return Err(format!("unexpected byte 0x{other:02x} in signature"));
                    }
                    None => return Err("unterminated signature".to_string()),
                }
            }
        }
        parser.skip_ws();
        if parser.pos != bytes.len() {
            return Err("trailing bytes after signature".to_string());
        }
        Ok(Self {
            name: name.to_string(),
            inputs,
        })
    }

    fn canonical(&self) -> String {
        let inputs = self
            .inputs
            .iter()
            .map(AbiType::canonical)
            .collect::<Vec<_>>()
            .join(",");
        format!("{}({inputs})", self.name)
    }

    fn selector(&self) -> [u8; 4] {
        selector_of(&self.canonical())
    }

    fn selector_hex(&self) -> String {
        format!("0x{}", hex::encode(self.selector()))
    }
}

struct TypeParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl TypeParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn parse_type(&mut self, depth: usize) -> Result<AbiType, String> {
        if depth > MAX_TYPE_DEPTH {
            return Err("ABI type nesting too deep".to_string());
        }
        self.skip_ws();
        let mut ty = if self.peek() == Some(b'(') {
            self.pos += 1;
            self.skip_ws();
            if self.peek() == Some(b')') {
                return Err("empty tuple type".to_string());
            }
            let mut parts = Vec::new();
            loop {
                parts.push(self.parse_type(depth + 1)?);
                self.skip_ws();
                match self.next() {
                    Some(b',') => {
                        self.skip_ws();
                        continue;
                    }
                    Some(b')') => break,
                    Some(other) => {
                        return Err(format!("unexpected byte 0x{other:02x} in tuple"));
                    }
                    None => return Err("unterminated tuple type".to_string()),
                }
            }
            AbiType::Tuple(parts)
        } else {
            self.parse_primitive()?
        };

        loop {
            self.skip_ws();
            if self.peek() != Some(b'[') {
                break;
            }
            self.pos += 1;
            self.skip_ws();
            let len = if self.peek() == Some(b']') {
                self.pos += 1;
                None
            } else {
                let start = self.pos;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err("invalid array length".to_string());
                }
                let digits = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid array length".to_string())?;
                if digits.len() > 1 && digits.starts_with('0') {
                    return Err("invalid array length".to_string());
                }
                let n: usize = digits
                    .parse()
                    .map_err(|_| "invalid array length".to_string())?;
                if n == 0 {
                    return Err("zero-length fixed array".to_string());
                }
                self.skip_ws();
                if self.next() != Some(b']') {
                    return Err("missing ']' in array type".to_string());
                }
                Some(n)
            };
            ty = AbiType::Array {
                element: Box::new(ty),
                len,
            };
        }
        Ok(ty)
    }

    fn parse_primitive(&mut self) -> Result<AbiType, String> {
        self.skip_ws();
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err("expected ABI type".to_string());
        }
        let ident = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid type identifier".to_string())?;
        match ident {
            "address" => Ok(AbiType::Address),
            "bool" => Ok(AbiType::Bool),
            "bytes" => Ok(AbiType::Bytes),
            "string" => Ok(AbiType::String),
            "byte" => Ok(AbiType::BytesN(1)),
            "uint" => Ok(AbiType::Uint(256)),
            "int" => Ok(AbiType::Int(256)),
            "function" => Ok(AbiType::BytesN(24)),
            other => {
                if let Some(rest) = other.strip_prefix("uint") {
                    let n = parse_width(rest)?;
                    Ok(AbiType::Uint(n))
                } else if let Some(rest) = other.strip_prefix("int") {
                    let n = parse_width(rest)?;
                    Ok(AbiType::Int(n))
                } else if let Some(rest) = other.strip_prefix("bytes") {
                    let n: usize = rest
                        .parse()
                        .map_err(|_| format!("invalid bytes width `{other}`"))?;
                    if !(1..=32).contains(&n) {
                        return Err(format!("bytes width out of range `{other}`"));
                    }
                    Ok(AbiType::BytesN(n))
                } else {
                    Err(format!("unknown ABI type `{other}`"))
                }
            }
        }
    }
}

fn parse_width(rest: &str) -> Result<usize, String> {
    let n: usize = rest
        .parse()
        .map_err(|_| format!("invalid integer width `{rest}`"))?;
    if !(8..=256).contains(&n) || !n.is_multiple_of(8) {
        return Err(format!("integer width out of range `{rest}`"));
    }
    Ok(n)
}

fn keccak_word(input: &str) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(input.as_bytes());
    hasher.finalize(&mut out);
    out
}

fn selector_of(canonical_signature: &str) -> [u8; 4] {
    let hash = keccak_word(canonical_signature);
    [hash[0], hash[1], hash[2], hash[3]]
}

fn topic0_of(canonical_signature: &str) -> [u8; 32] {
    keccak_word(canonical_signature)
}

fn topic0_hex(canonical_signature: &str) -> String {
    format!("0x{}", hex::encode(topic0_of(canonical_signature)))
}

// ---------------------------------------------------------------------------
// Candidate signatures & deterministic scoring
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SignatureCandidate {
    parsed: ParsedSignature,
    mutability_hint: Option<Mutability>,
}

impl SignatureCandidate {
    fn parse(signature: &str) -> Result<Self, String> {
        Ok(Self {
            parsed: ParsedSignature::parse(signature)?,
            mutability_hint: None,
        })
    }

    fn with_mutability(mut self, mutability: Mutability) -> Self {
        self.mutability_hint = Some(mutability);
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
struct ScoreBreakdown {
    arity: f64,
    types: f64,
    dynamic_alignment: f64,
    mutability: f64,
    name_quality: f64,
}

#[derive(Debug, Clone, PartialEq)]
struct ScoredCandidate {
    signature: String,
    parsed: ParsedSignature,
    score: f64,
    breakdown: ScoreBreakdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ContractEvidence {
    functions: Vec<FunctionEvidence>,
    events: Vec<EventEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FunctionEvidence {
    selector: String,
    entry_pc: usize,
    mutability: Mutability,
    has_nonpayable_guard: bool,
    params: Vec<AbiType>,
    outputs: Vec<AbiType>,
}

impl FunctionEvidence {
    fn param_is_dynamic(&self, index: usize) -> bool {
        self.params.get(index).is_some_and(AbiType::is_dynamic)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventEvidence {
    topic0: String,
    log_arity: u8,
    indexed_count: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventSpec {
    parsed: ParsedSignature,
    indexed_positions: Vec<usize>,
}

impl EventSpec {
    fn parse(signature: &str, indexed_positions: &[usize]) -> Result<Self, String> {
        Ok(Self {
            parsed: ParsedSignature::parse(signature)?,
            indexed_positions: indexed_positions.to_vec(),
        })
    }

    fn topic0_hex(&self) -> String {
        topic0_hex(&self.parsed.canonical())
    }
}

fn score_type_pair(evidence: &AbiType, candidate: &AbiType) -> f64 {
    match (evidence, candidate) {
        (AbiType::Address, AbiType::Address) => 1.0,
        (AbiType::Address, AbiType::Uint(n)) if *n >= 160 => 0.35,
        (AbiType::Address, AbiType::BytesN(20)) => 0.35,
        (AbiType::Bool, AbiType::Bool) => 1.0,
        (AbiType::Bool, AbiType::Uint(8 | 256)) => 0.25,
        (AbiType::Uint(w), AbiType::Uint(m)) => {
            if w == m {
                1.0
            } else if m > w {
                0.60
            } else if *w == 256 {
                0.35
            } else {
                0.25
            }
        }
        (AbiType::Uint(w), AbiType::Address) if *w == 160 => 0.50,
        (AbiType::Uint(w), AbiType::BytesN(n)) if w == &(n * 8) => 0.35,
        (AbiType::Int(w), AbiType::Int(m)) => {
            if w == m {
                1.0
            } else if m > w {
                0.60
            } else {
                0.25
            }
        }
        (AbiType::BytesN(n), AbiType::BytesN(m)) => {
            if n == m {
                1.0
            } else {
                0.30
            }
        }
        (AbiType::BytesN(20), AbiType::Address) => 0.30,
        (AbiType::Bytes, AbiType::Bytes) => 1.0,
        (AbiType::Bytes, AbiType::String) => 0.90,
        (AbiType::Bytes, AbiType::Array { len, .. }) => {
            if len.is_none() {
                0.55
            } else {
                0.0
            }
        }
        (AbiType::String, AbiType::String | AbiType::Bytes) => 1.0,
        (AbiType::String, AbiType::Array { len: None, .. }) => 0.55,
        (AbiType::Tuple(ev), AbiType::Tuple(cand)) => {
            if ev.len() != cand.len() {
                0.0
            } else if ev.is_empty() {
                1.0
            } else {
                let sum: f64 = ev
                    .iter()
                    .zip(cand)
                    .map(|(e, c)| score_type_pair(e, c))
                    .sum();
                0.85 * (sum / ev.len() as f64)
            }
        }
        (
            AbiType::Array {
                element: ev_e,
                len: ev_len,
            },
            AbiType::Array {
                element: cand_e,
                len: cand_len,
            },
        ) => {
            if ev_len != cand_len {
                0.0
            } else {
                0.90 * score_type_pair(ev_e, cand_e)
            }
        }
        _ => 0.0,
    }
}

fn predicted_mutability(candidate: &SignatureCandidate) -> Option<Mutability> {
    if candidate.mutability_hint.is_some() {
        return candidate.mutability_hint;
    }
    let lower = candidate.parsed.name.to_ascii_lowercase();
    const VIEW_PREFIXES: &[&str] = &[
        "get",
        "is",
        "has",
        "can",
        "total",
        "balance",
        "allowance",
        "owner",
        "name",
        "symbol",
        "decimals",
        "supports",
        "check",
        "preview",
    ];
    const WRITE_PREFIXES: &[&str] = &[
        "set",
        "transfer",
        "approve",
        "mint",
        "burn",
        "deposit",
        "withdraw",
        "update",
        "initialize",
        "claim",
        "swap",
        "add",
        "remove",
        "pause",
        "unpause",
        "execute",
    ];
    if VIEW_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        Some(Mutability::View)
    } else if WRITE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        Some(Mutability::Nonpayable)
    } else {
        None
    }
}

fn mutability_score(candidate: &SignatureCandidate, evidence: Mutability) -> f64 {
    match predicted_mutability(candidate) {
        None => 0.75,
        Some(predicted) if predicted == evidence => 1.0,
        Some(Mutability::View | Mutability::Pure)
            if matches!(evidence, Mutability::View | Mutability::Pure) =>
        {
            0.80
        }
        Some(Mutability::Nonpayable | Mutability::Payable)
            if matches!(evidence, Mutability::Nonpayable | Mutability::Payable) =>
        {
            0.40
        }
        _ => 0.0,
    }
}

fn name_quality(name: &str) -> f64 {
    if name.is_empty() {
        return 0.0;
    }
    let mut score = 1.0_f64;
    let bytes = name.as_bytes();
    if bytes.iter().any(|b| b.is_ascii_digit()) {
        score -= 0.25;
        let mut run = 0usize;
        let mut max_run = 0usize;
        for &b in bytes {
            if b.is_ascii_digit() {
                run += 1;
                max_run = max_run.max(run);
            } else {
                run = 0;
            }
        }
        if max_run >= 3 {
            score -= 0.15;
        }
        if bytes.last().is_some_and(|b| b.is_ascii_digit()) {
            score -= 0.10;
        }
    }
    let underscores = bytes.iter().filter(|&&b| b == b'_').count();
    if underscores > 0 {
        score -= (0.12 * underscores as f64).min(0.40);
    }
    if name.starts_with('_') || name.ends_with('_') {
        score -= 0.10;
    }
    for segment in name.split('_').filter(|s| !s.is_empty()) {
        let letters: Vec<char> = segment
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .collect();
        if letters.len() >= 3 {
            let vowels = letters
                .iter()
                .filter(|c| matches!(c.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o' | 'u' | 'y'))
                .count();
            let ratio = vowels as f64 / letters.len() as f64;
            if ratio < 0.15 {
                score -= 0.20;
            } else if ratio < 0.25 {
                score -= 0.08;
            }
        }
        let lower = segment.to_ascii_lowercase();
        if ["xxx", "zzz", "qq", "xyz"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            score -= 0.20;
        }
        // Mined collision signatures commonly append a random hex token such as
        // `_2f69f1` or `_deadbeef`; penalize long all-hex segments while leaving
        // ordinary words (and short DeFi suffixes like `v2`/`erc20`) alone.
        if lower.len() >= 6
            && lower.bytes().all(|b| b.is_ascii_hexdigit())
            && (lower.bytes().any(|b| b.is_ascii_digit()) || lower.len() >= 8)
        {
            score -= 0.40;
        }
    }
    if name.len() > 32 {
        score -= 0.15;
    }
    score.clamp(0.0, 1.0)
}

fn score_candidate(evidence: &FunctionEvidence, candidate: &SignatureCandidate) -> ScoredCandidate {
    let parsed = candidate.parsed.clone();
    let expected_arity = evidence.params.len();
    let actual_arity = parsed.inputs.len();
    let arity_score = if expected_arity == actual_arity {
        1.0
    } else {
        0.0
    };

    let (types_score, dynamic_score) = if expected_arity == actual_arity {
        if expected_arity == 0 {
            (1.0, 1.0)
        } else {
            let mut type_sum = 0.0_f64;
            let mut dynamic_sum = 0.0_f64;
            for (index, (ev_ty, cand_ty)) in evidence.params.iter().zip(&parsed.inputs).enumerate()
            {
                type_sum += score_type_pair(ev_ty, cand_ty);
                let ev_dyn = evidence.param_is_dynamic(index);
                dynamic_sum += if ev_dyn == cand_ty.is_dynamic() {
                    1.0
                } else {
                    0.0
                };
            }
            let n = expected_arity as f64;
            (type_sum / n, dynamic_sum / n)
        }
    } else {
        (0.0, 0.0)
    };

    let mutability = mutability_score(candidate, evidence.mutability);
    let name = name_quality(&parsed.name);
    let raw = 0.35 * arity_score
        + 0.30 * types_score
        + 0.10 * dynamic_score
        + 0.10 * mutability
        + 0.15 * name;
    let expected_selector = evidence
        .selector
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    let selector_matches = hex::encode(parsed.selector()) == expected_selector;
    let score = if selector_matches && raw.is_finite() {
        raw.clamp(0.0, 1.0)
    } else {
        0.0
    };
    ScoredCandidate {
        signature: parsed.canonical(),
        parsed,
        score,
        breakdown: ScoreBreakdown {
            arity: arity_score,
            types: types_score,
            dynamic_alignment: dynamic_score,
            mutability,
            name_quality: name,
        },
    }
}

/// Score all candidates supplied for one selector bucket (modeling a 4-byte
/// signature database bucket) and pick the deterministic winner.
fn disambiguate_collision(
    evidence: &FunctionEvidence,
    candidates: &[SignatureCandidate],
) -> Option<ScoredCandidate> {
    let mut scored: Vec<ScoredCandidate> = candidates
        .iter()
        .map(|candidate| score_candidate(evidence, candidate))
        .collect();
    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.signature.cmp(&b.signature))
    });
    scored.into_iter().next().filter(|best| best.score > 0.0)
}

/// Match only candidates whose keccak selector equals the recovered selector.
fn best_database_match(
    evidence: &FunctionEvidence,
    database: &[SignatureCandidate],
) -> Option<ScoredCandidate> {
    let bucket: Vec<SignatureCandidate> = database
        .iter()
        .filter(|candidate| {
            format!("0x{}", hex::encode(candidate.parsed.selector())) == evidence.selector
        })
        .cloned()
        .collect();
    disambiguate_collision(evidence, &bucket)
}

const MATCH_CONFIDENCE_THRESHOLD: f64 = 0.55;

// ---------------------------------------------------------------------------
// Bytecode evidence extractor (mutability from evm_re, arity/types from CFG)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BlockObservations {
    slots_seen: BTreeSet<usize>,
    dynamic_slots: BTreeSet<usize>,
    slot_types: BTreeMap<usize, AbiType>,
    return_outputs: Option<Vec<AbiType>>,
    saw_sload: bool,
}

#[derive(Debug, Clone)]
enum Val {
    Word([u8; 32]),
    Typed(AbiType),
    CalldataWord { slot: Option<usize> },
    DynamicOffset { slot: usize },
    DynamicData { slot: usize },
    Unknown,
}

impl Val {
    fn as_word(&self) -> Option<&[u8; 32]> {
        match self {
            Val::Word(w) => Some(w),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        let w = self.as_word()?;
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&w[24..]);
        Some(u64::from_be_bytes(tail))
    }
}

/// Mask shapes recognizable from Solidity calldata decoding:
/// * `0x...01` -> bool
/// * low 20 bytes `0xff` -> address
/// * low `8*N` bits -> uintN
/// * high `8*N` bits -> bytesN (ABI left-aligned fixed bytes)
fn detect_mask_type(mask: &[u8; 32]) -> Option<AbiType> {
    if mask[..31].iter().all(|&b| b == 0) && mask[31] == 1 {
        return Some(AbiType::Bool);
    }
    let leading_zeros = mask.iter().take_while(|&&b| b == 0).count();
    if leading_zeros > 0 && leading_zeros < 32 {
        let width = 32 - leading_zeros;
        if mask[leading_zeros..].iter().all(|&b| b == 0xff) {
            if width == 20 {
                return Some(AbiType::Address);
            }
            return Some(AbiType::Uint(width * 8));
        }
    }
    let trailing_zeros = mask.iter().rev().take_while(|&&b| b == 0).count();
    if trailing_zeros > 0 && trailing_zeros < 32 {
        let width = 32 - trailing_zeros;
        if mask[..width].iter().all(|&b| b == 0xff) {
            if width == 20 {
                return Some(AbiType::Address);
            }
            return Some(AbiType::BytesN(width));
        }
    }
    None
}

fn word_and(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for ((dst, x), y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *dst = x & y;
    }
    out
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for ((dst, x), y) in out.iter_mut().rev().zip(a.iter().rev()).zip(b.iter().rev()) {
        let sum = u16::from(*x) + u16::from(*y) + carry;
        *dst = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn word_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn process_block(insns: &[Instruction], obs: &mut BlockObservations) {
    let mut stack: Vec<Val> = Vec::with_capacity(32);
    let mut mem_types: BTreeMap<u64, AbiType> = BTreeMap::new();

    let pop = |stack: &mut Vec<Val>| stack.pop().unwrap_or(Val::Unknown);
    let record_slot = |obs: &mut BlockObservations, slot: usize| {
        obs.slots_seen.insert(slot);
    };
    let record_type = |obs: &mut BlockObservations, slot: usize, ty: AbiType| {
        obs.slots_seen.insert(slot);
        obs.slot_types.entry(slot).or_insert(ty);
    };

    for insn in insns {
        let b = insn.opcode.byte;
        match b {
            0x5f..=0x7f => {
                if let Some(word) = insn.imm_as_word32() {
                    stack.push(Val::Word(word));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                pop(&mut stack);
            }
            0x34 => stack.push(Val::Typed(AbiType::Uint(256))),
            0x30 | 0x32 | 0x33 => stack.push(Val::Typed(AbiType::Address)),
            0x36 | 0x3a | 0x42..=0x4a => stack.push(Val::Typed(AbiType::Uint(256))),
            0x38 => stack.push(Val::Typed(AbiType::Uint(256))),
            0x35 => {
                let off = pop(&mut stack);
                match off {
                    Val::Word(word) => {
                        if let Some(off_u64) = Val::Word(word).as_u64()
                            && off_u64 >= 4
                            && (off_u64 - 4).is_multiple_of(32)
                        {
                            let slot = ((off_u64 - 4) / 32) as usize;
                            record_slot(obs, slot);
                            stack.push(Val::CalldataWord { slot: Some(slot) });
                        } else {
                            stack.push(Val::Unknown);
                        }
                    }
                    Val::DynamicOffset { slot } => {
                        obs.slots_seen.insert(slot);
                        obs.dynamic_slots.insert(slot);
                        obs.slot_types.remove(&slot);
                        stack.push(Val::DynamicData { slot });
                    }
                    Val::DynamicData { slot } => {
                        obs.slots_seen.insert(slot);
                        obs.dynamic_slots.insert(slot);
                        stack.push(Val::DynamicData { slot });
                    }
                    _ => stack.push(Val::Unknown),
                }
            }
            0x16 => {
                // AND
                let a = pop(&mut stack);
                let c = pop(&mut stack);
                let mask_then_source = if let Some(mask) = a.as_word() {
                    Some((mask, &c))
                } else {
                    c.as_word().map(|mask| (mask, &a))
                };
                if let Some((mask_word, source)) = mask_then_source
                    && let Some(ty) = detect_mask_type(mask_word)
                {
                    if let Val::CalldataWord { slot: Some(slot) } = source {
                        record_type(obs, *slot, ty.clone());
                    }
                    stack.push(Val::Typed(ty));
                } else if let (Some(x), Some(y)) = (a.as_word(), c.as_word()) {
                    stack.push(Val::Word(word_and(x, y)));
                } else {
                    if let Val::CalldataWord { slot: Some(slot) } = &a {
                        record_slot(obs, *slot);
                    }
                    if let Val::CalldataWord { slot: Some(slot) } = &c {
                        record_slot(obs, *slot);
                    }
                    stack.push(Val::Unknown);
                }
            }
            0x15 => {
                // ISZERO (also the common bool ABI decoder shape)
                let a = pop(&mut stack);
                if let Val::CalldataWord { slot: Some(slot) } = &a {
                    record_type(obs, *slot, AbiType::Bool);
                }
                stack.push(Val::Typed(AbiType::Bool));
            }
            0x14 => {
                // EQ
                let a = pop(&mut stack);
                let c = pop(&mut stack);
                if let Val::CalldataWord { slot: Some(slot) } = &a {
                    record_type(obs, *slot, AbiType::Bool);
                }
                if let Val::CalldataWord { slot: Some(slot) } = &c {
                    record_type(obs, *slot, AbiType::Bool);
                }
                if let (Some(x), Some(y)) = (a.as_word(), c.as_word()) {
                    let eq = if x == y { 1 } else { 0 };
                    stack.push(Val::Word(word_u64(eq)));
                } else {
                    stack.push(Val::Typed(AbiType::Bool));
                }
            }
            0x0b => {
                // SIGNEXTEND(k, x): k+1 bytes preserved => int(8*(k+1))
                let a = pop(&mut stack);
                let c = pop(&mut stack);
                let k = a.as_u64().or_else(|| c.as_u64());
                if let Some(k) = k
                    && k <= 31
                {
                    let ty = AbiType::Int(((k + 1) * 8) as usize);
                    let source = if a.as_u64().is_some() { c } else { a };
                    if let Val::CalldataWord { slot: Some(slot) } = &source {
                        record_type(obs, *slot, ty.clone());
                    }
                    stack.push(Val::Typed(ty));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x01 => {
                // ADD (fold constants; detect dynamic calldata pointer + const)
                let a = pop(&mut stack);
                let c = pop(&mut stack);
                match (&a, &c) {
                    (Val::Word(x), Val::Word(y)) => stack.push(Val::Word(word_add(x, y))),
                    (Val::CalldataWord { slot: Some(slot) }, Val::Word(_))
                    | (Val::Word(_), Val::CalldataWord { slot: Some(slot) }) => {
                        stack.push(Val::DynamicOffset { slot: *slot });
                    }
                    _ => stack.push(Val::Unknown),
                }
            }
            0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x12 | 0x13 | 0x17 | 0x18 | 0x1b..=0x1d => {
                let a = pop(&mut stack);
                let c = pop(&mut stack);
                let folded = match (a.as_u64(), c.as_u64()) {
                    (Some(x), Some(y)) => match b {
                        0x02 => Some(x.wrapping_mul(y)),
                        0x03 => Some(x.wrapping_sub(y)),
                        0x04 if y != 0 => Some(x / y),
                        0x06 if y != 0 => Some(x % y),
                        0x10 => Some(u64::from(x < y)),
                        0x11 => Some(u64::from(x > y)),
                        0x12 => Some(u64::from((x as i64) < (y as i64))),
                        0x13 => Some(u64::from((x as i64) > (y as i64))),
                        0x17 => Some(x | y),
                        0x18 => Some(x ^ y),
                        0x1b if y < 64 => Some(x.wrapping_shl(y as u32)),
                        0x1c if y < 64 => Some(x.wrapping_shr(y as u32)),
                        0x1d if y < 64 => Some(((x as i64) >> y) as u64),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(out) = folded {
                    stack.push(Val::Word(word_u64(out)));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x54 => {
                // SLOAD
                pop(&mut stack);
                obs.saw_sload = true;
                stack.push(Val::Typed(AbiType::Uint(256)));
            }
            0x55 => {
                pop(&mut stack);
                pop(&mut stack);
            }
            0x52 => {
                // MSTORE(offset, value)
                let off = pop(&mut stack);
                let val = pop(&mut stack);
                if let Some(offset) = off.as_u64()
                    && offset <= 0x4000
                {
                    let ty = match val {
                        Val::Typed(ty) => ty,
                        Val::CalldataWord { slot: Some(0) } => AbiType::Address,
                        _ => AbiType::Uint(256),
                    };
                    mem_types.insert(offset, ty);
                }
            }
            0x53 => {
                let off = pop(&mut stack);
                let _val = pop(&mut stack);
                if let Some(offset) = off.as_u64()
                    && offset <= 0x4000
                {
                    mem_types.insert(offset, AbiType::BytesN(1));
                }
            }
            0x51 => {
                let off = pop(&mut stack);
                if let Some(offset) = off.as_u64()
                    && let Some(ty) = mem_types.get(&offset)
                {
                    stack.push(Val::Typed(ty.clone()));
                } else {
                    stack.push(Val::Typed(AbiType::Uint(256)));
                }
            }
            0xf3 => {
                // RETURN(offset, size)
                let off = pop(&mut stack);
                let size = pop(&mut stack);
                let outputs = match size {
                    Val::Word(word) => {
                        let size_u64 = Val::Word(word).as_u64().unwrap_or(0) as usize;
                        if size_u64 == 0 {
                            Some(Vec::new())
                        } else if size_u64.is_multiple_of(32) {
                            let base = off.as_u64().unwrap_or(0);
                            let mut out = Vec::new();
                            for index in 0..(size_u64 / 32) {
                                let mem_off = base + (index as u64) * 32;
                                out.push(
                                    mem_types
                                        .get(&mem_off)
                                        .cloned()
                                        .unwrap_or(AbiType::Uint(256)),
                                );
                            }
                            Some(out)
                        } else {
                            Some(vec![AbiType::Bytes])
                        }
                    }
                    _ => {
                        let ty = if obs.saw_sload {
                            AbiType::String
                        } else {
                            AbiType::Bytes
                        };
                        Some(vec![ty])
                    }
                };
                if let Some(out) = outputs {
                    let replace = match &obs.return_outputs {
                        None => true,
                        Some(prev) => out.len() > prev.len(),
                    };
                    if replace {
                        obs.return_outputs = Some(out);
                    }
                }
            }
            _ => {
                // Generic stack effect using the shared opcode table.
                for _ in 0..insn.opcode.inputs {
                    pop(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Val::Unknown);
                }
            }
        }
        if stack.len() > 128 {
            let drop_n = stack.len() - 128;
            stack.drain(0..drop_n);
        }
    }
}

fn extract_function_evidence(
    entry: &FunctionEntry,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> FunctionEvidence {
    let reachable = cfg.reachable_from(entry.entry_pc, 512);
    let mut merged = BlockObservations {
        slots_seen: BTreeSet::new(),
        dynamic_slots: BTreeSet::new(),
        slot_types: BTreeMap::new(),
        return_outputs: None,
        saw_sload: false,
    };
    let mut instruction_budget = 8192usize;
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if instruction_budget == 0 {
            break;
        }
        let slice = &insns[block.insn_start..block.insn_end];
        let take = slice.len().min(instruction_budget);
        instruction_budget -= take;
        let mut obs = BlockObservations {
            slots_seen: BTreeSet::new(),
            dynamic_slots: BTreeSet::new(),
            slot_types: BTreeMap::new(),
            return_outputs: None,
            saw_sload: false,
        };
        process_block(&slice[..take], &mut obs);
        merged.slots_seen.extend(obs.slots_seen);
        merged.dynamic_slots.extend(obs.dynamic_slots);
        for (slot, ty) in obs.slot_types {
            merged.slot_types.entry(slot).or_insert(ty);
        }
        merged.saw_sload |= obs.saw_sload;
        if let Some(out) = obs.return_outputs {
            let replace = match &merged.return_outputs {
                None => true,
                Some(prev) => out.len() > prev.len(),
            };
            if replace {
                merged.return_outputs = Some(out);
            }
        }
    }

    let arity = merged
        .slots_seen
        .iter()
        .chain(merged.dynamic_slots.iter())
        .max()
        .map(|slot| slot + 1)
        .unwrap_or(0);
    let mut params = Vec::with_capacity(arity);
    for slot in 0..arity {
        if merged.dynamic_slots.contains(&slot) {
            params.push(AbiType::Bytes);
        } else {
            params.push(
                merged
                    .slot_types
                    .get(&slot)
                    .cloned()
                    .unwrap_or(AbiType::Uint(256)),
            );
        }
    }
    let outputs = merged.return_outputs.unwrap_or_default();
    FunctionEvidence {
        selector: entry.selector.clone(),
        entry_pc: entry.entry_pc,
        mutability: entry.mutability,
        has_nonpayable_guard: entry.has_nonpayable_guard,
        params,
        outputs,
    }
}

fn extract_contract_evidence(raw_bytecode: &[u8]) -> ContractEvidence {
    if raw_bytecode.is_empty() {
        return ContractEvidence::default();
    }
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let mut functions: Vec<FunctionEvidence> = analysis
        .dispatch
        .functions
        .iter()
        .map(|entry| extract_function_evidence(entry, &insns, &cfg))
        .collect();
    functions.sort_by(|a, b| a.selector.cmp(&b.selector));

    let mut events: Vec<EventEvidence> = analysis
        .dispatch
        .events
        .iter()
        .map(|event| EventEvidence {
            topic0: event.topic0.clone(),
            log_arity: event.log_arity,
            indexed_count: event.log_arity.saturating_sub(1),
        })
        .collect();
    events.sort_by(|a, b| {
        a.topic0
            .cmp(&b.topic0)
            .then_with(|| a.log_arity.cmp(&b.log_arity))
    });
    events.dedup_by(|a, b| a.topic0 == b.topic0 && a.log_arity == b.log_arity);

    ContractEvidence { functions, events }
}

// ---------------------------------------------------------------------------
// Standard Ethereum ABI JSON synthesis
// ---------------------------------------------------------------------------

fn synthesize_abi(
    evidence: &ContractEvidence,
    candidates: &[SignatureCandidate],
    event_specs: &[EventSpec],
) -> Vec<AbiEntry> {
    let event_index: BTreeMap<String, &EventSpec> = event_specs
        .iter()
        .map(|spec| (spec.topic0_hex(), spec))
        .collect();
    let mut entries = Vec::new();

    for func in &evidence.functions {
        let best = best_database_match(func, candidates)
            .filter(|best| best.score >= MATCH_CONFIDENCE_THRESHOLD && best.breakdown.arity >= 1.0);
        let outputs: Vec<AbiParam> = func.outputs.iter().map(|ty| abi_param(ty, None)).collect();
        let (name, inputs) = if let Some(best) = best {
            let inputs = best
                .parsed
                .inputs
                .iter()
                .map(|ty| abi_param(ty, None))
                .collect();
            (best.parsed.name.clone(), inputs)
        } else {
            let selector_body = func.selector.trim_start_matches("0x").to_ascii_lowercase();
            let inputs = func.params.iter().map(|ty| abi_param(ty, None)).collect();
            (format!("func_{selector_body}"), inputs)
        };
        entries.push(AbiEntry {
            kind: "function".to_string(),
            name,
            inputs,
            outputs: Some(outputs),
            state_mutability: Some(func.mutability),
            anonymous: None,
        });
    }

    for event in &evidence.events {
        if let Some(spec) = event_index.get(&event.topic0) {
            let inputs = spec
                .parsed
                .inputs
                .iter()
                .enumerate()
                .map(|(i, ty)| {
                    let indexed = spec.indexed_positions.contains(&i);
                    abi_param(ty, Some(indexed))
                })
                .collect();
            entries.push(AbiEntry {
                kind: "event".to_string(),
                name: spec.parsed.name.clone(),
                inputs,
                outputs: None,
                state_mutability: None,
                anonymous: Some(false),
            });
        } else {
            let topic = event.topic0.trim_start_matches("0x").to_ascii_lowercase();
            let short: String = topic.chars().take(8).collect();
            entries.push(AbiEntry {
                kind: "event".to_string(),
                name: format!("event_{short}"),
                inputs: Vec::new(),
                outputs: None,
                state_mutability: None,
                anonymous: Some(false),
            });
        }
    }

    entries.sort_by(|a, b| {
        abi_kind_rank(&a.kind)
            .cmp(&abi_kind_rank(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| inputs_key(&a.inputs).cmp(&inputs_key(&b.inputs)))
    });
    entries
}

fn abi_kind_rank(kind: &str) -> u8 {
    match kind {
        "function" => 0,
        "event" => 1,
        "error" => 2,
        "constructor" | "fallback" | "receive" => 3,
        _ => 4,
    }
}

fn inputs_key(params: &[AbiParam]) -> String {
    params
        .iter()
        .map(|p| {
            let comps = p.components.as_deref().map(inputs_key).unwrap_or_default();
            format!("{}:{comps}", p.ty)
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn synthesize_abi_json(
    evidence: &ContractEvidence,
    candidates: &[SignatureCandidate],
    event_specs: &[EventSpec],
) -> serde_json::Value {
    let entries = synthesize_abi(evidence, candidates, event_specs);
    serde_json::to_value(entries).expect("ABI entries are serializable")
}

// ---------------------------------------------------------------------------
// Test assembler & handcrafted runtime bytecode fixtures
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            self.code.push(0x5f);
        } else {
            assert!(data.len() <= 32, "PUSH data too long");
            self.code.push(0x5f + data.len() as u8);
            self.code.extend_from_slice(data);
        }
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.push_bytes(&[]);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes(&bytes[first..]);
    }

    fn push_word(&mut self, word: &[u8; 32]) {
        let first = word.iter().position(|&b| b != 0).unwrap_or(32);
        if first == 32 {
            self.push_bytes(&[]);
        } else {
            self.push_bytes(&word[first..]);
        }
    }

    fn push_word_full(&mut self, word: &[u8; 32]) {
        self.push_bytes(word);
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn jumpdest(&mut self, label: &str) {
        let pc = self.code.len();
        self.code.push(0x5b);
        self.labels.insert(label.to_string(), pc);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unbound test label `{label}`"));
            assert!(target <= 0xffff, "test label target exceeds PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        self.code
    }
}

fn low_ff_mask(bytes: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    for b in w.iter_mut().skip(32 - bytes) {
        *b = 0xff;
    }
    w
}

fn high_ff_mask(bytes: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    for b in w.iter_mut().take(bytes) {
        *b = 0xff;
    }
    w
}

fn addr_mask() -> [u8; 32] {
    low_ff_mask(20)
}

fn emit_nonpayable_guard(asm: &mut Asm, work_label: &str) {
    asm.op(0x34); // CALLVALUE
    asm.op(0x15); // ISZERO
    asm.push_label(work_label);
    asm.op(0x57); // JUMPI
    asm.op(0x5f); // PUSH0
    asm.op(0x5f); // PUSH0
    asm.op(0xfd); // REVERT
    asm.jumpdest(work_label);
}

fn emit_store_and_return_word(asm: &mut Asm) {
    // Stack has [value] on top.
    asm.op(0x5f); // offset 0
    asm.op(0x52); // MSTORE
    asm.push_u64(0x20); // size
    asm.op(0x5f); // offset
    asm.op(0xf3); // RETURN
}

fn emit_calldata_load(asm: &mut Asm, slot: usize) {
    asm.push_u64(4 + (slot as u64) * 32);
    asm.op(0x35); // CALLDATALOAD
}

fn emit_param_load_masked(asm: &mut Asm, slot: usize, mask: Option<&[u8; 32]>, keep: bool) {
    emit_calldata_load(asm, slot);
    if let Some(mask) = mask {
        asm.push_word(mask);
        asm.op(0x16); // AND
    }
    if !keep {
        asm.op(0x50); // POP
    }
}

fn emit_event_log(asm: &mut Asm, arity: u8, topic0: &[u8; 32]) {
    assert!((1..=4).contains(&arity));
    for _ in 1..arity {
        asm.push_u64(0); // dummy indexed topic
    }
    asm.push_word_full(topic0);
    asm.push_u64(0); // size
    asm.push_u64(0); // offset
    asm.op(0xa0 + arity);
}

fn emit_dispatcher(asm: &mut Asm, selectors: &[([u8; 4], &str)]) {
    // Preamble: calldatasize < 4 -> revert.
    asm.op(0x36); // CALLDATASIZE
    asm.push_u64(4);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57); // JUMPI

    // Selector extraction: calldataload(0) >> 224.
    asm.op(0x5f); // PUSH0
    asm.op(0x35); // CALLDATALOAD
    asm.push_u64(0xe0);
    asm.op(0x1c); // SHR

    for (selector, body_label) in selectors {
        asm.op(0x80); // DUP1
        asm.push_selector(*selector);
        asm.op(0x14); // EQ
        asm.push_label(body_label);
        asm.op(0x57); // JUMPI
    }

    asm.jumpdest("revert");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd); // REVERT
}

fn candidate(signature: &str) -> SignatureCandidate {
    SignatureCandidate::parse(signature).expect("valid test signature")
}

fn parse_sig(signature: &str) -> ParsedSignature {
    ParsedSignature::parse(signature).expect("valid test signature")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn parse_canonical_selectors_and_known_hashes() {
    assert_eq!(
        parse_sig("transfer(address,uint256)").selector_hex(),
        "0xa9059cbb"
    );
    assert_eq!(parse_sig("balanceOf(address)").selector_hex(), "0x70a08231");
    assert_eq!(parse_sig("totalSupply()").selector_hex(), "0x18160ddd");
    assert_eq!(
        parse_sig("approve(address,uint256)").selector_hex(),
        "0x095ea7b3"
    );
    assert_eq!(
        parse_sig("allowance(address,address)").selector_hex(),
        "0xdd62ed3e"
    );
    assert_eq!(
        parse_sig("transferFrom(address,address,uint256)").selector_hex(),
        "0x23b872dd"
    );
    assert_eq!(parse_sig("decimals()").selector_hex(), "0x313ce567");
}

#[test]
fn parse_nested_tuples_and_arrays_roundtrip() {
    let signature = "complex(((address,uint256)[],bytes),uint8[2])";
    let parsed = parse_sig(signature);
    assert_eq!(parsed.name, "complex");
    assert_eq!(parsed.canonical(), signature);
    assert_eq!(parsed.inputs.len(), 2);
    assert!(parsed.inputs[0].is_dynamic());
    assert!(!parsed.inputs[1].is_dynamic());

    let AbiType::Tuple(outer) = &parsed.inputs[0] else {
        panic!("expected outer tuple");
    };
    assert_eq!(outer.len(), 2);
    assert!(matches!(
        &outer[0],
        AbiType::Array { element, len: None } if matches!(element.as_ref(), AbiType::Tuple(_))
    ));
    assert_eq!(outer[1], AbiType::Bytes);
    assert_eq!(
        parsed.inputs[1],
        AbiType::Array {
            element: Box::new(AbiType::Uint(8)),
            len: Some(2)
        }
    );

    // Aliases canonicalize.
    let alias = parse_sig("foo(uint,bytes4[3],address)");
    assert_eq!(alias.canonical(), "foo(uint256,bytes4[3],address)");
}

#[test]
fn signature_parser_rejects_malformed_inputs_without_panic() {
    for bad in [
        "",
        "foo",
        "foo(",
        "foo(uint257)",
        "foo(uint7)",
        "foo(bytes33)",
        "foo((uint256)",
        "foo((()))",
        "foo(uint256,)",
        "foo(,uint256)",
        "foo(uint256[0])",
        "foo(uint256[01])",
        "foo(uint256[2)",
        "foo(uint256)extra",
        "1foo(uint256)",
    ] {
        assert!(
            ParsedSignature::parse(bad).is_err(),
            "should reject `{bad}`"
        );
    }
}

#[test]
fn disambiguates_arity_collisions_for_transfer() {
    let evidence = FunctionEvidence {
        selector: "0xa9059cbb".to_string(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: vec![AbiType::Address, AbiType::Uint(256)],
        outputs: vec![AbiType::Bool],
    };
    let candidates = vec![
        candidate("collide_xyz(uint256)"),
        candidate("transfer(address,uint256)"),
        candidate("collide_abc(bytes,bytes,uint256)"),
    ];
    let best = disambiguate_collision(&evidence, &candidates).expect("winner");
    assert_eq!(best.signature, "transfer(address,uint256)");
    assert!(best.score > 0.9);
    assert_eq!(best.breakdown.arity, 1.0);
    let one_arg = score_candidate(&evidence, &candidate("collide_xyz(uint256)"));
    let three_arg = score_candidate(&evidence, &candidate("collide_abc(bytes,bytes,uint256)"));
    assert_eq!(one_arg.breakdown.arity, 0.0);
    assert_eq!(three_arg.breakdown.arity, 0.0);
    assert!(best.score > one_arg.score);
    assert!(best.score > three_arg.score);
}

#[test]
fn disambiguates_static_vs_dynamic_collisions() {
    let evidence = FunctionEvidence {
        selector: parse_sig("setData(uint256,bytes)").selector_hex(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: vec![AbiType::Uint(256), AbiType::Bytes],
        outputs: vec![],
    };
    let static_candidate = score_candidate(&evidence, &candidate("setData(uint256,uint256)"));
    let dynamic_candidate = score_candidate(&evidence, &candidate("setData(uint256,bytes)"));
    let array_candidate = score_candidate(&evidence, &candidate("setData(uint256,bytes[])"));
    assert_eq!(dynamic_candidate.breakdown.dynamic_alignment, 1.0);
    assert_eq!(static_candidate.breakdown.dynamic_alignment, 0.5);
    assert_eq!(array_candidate.breakdown.dynamic_alignment, 1.0);
    assert!(dynamic_candidate.score > static_candidate.score);
    assert!(dynamic_candidate.score > array_candidate.score);

    let best = disambiguate_collision(
        &evidence,
        &[
            candidate("setData(uint256,uint256)"),
            candidate("setData(uint256,bytes)"),
            candidate("setData(uint256,bytes[])"),
        ],
    )
    .expect("winner");
    assert_eq!(best.signature, "setData(uint256,bytes)");
}

#[test]
fn disambiguates_address_bool_uint256_mask_evidence() {
    let evidence = FunctionEvidence {
        selector: parse_sig("mix(address,bool,uint256)").selector_hex(),
        entry_pc: 0,
        mutability: Mutability::View,
        has_nonpayable_guard: true,
        params: vec![AbiType::Address, AbiType::Bool, AbiType::Uint(256)],
        outputs: vec![AbiType::Uint(256)],
    };
    let candidates = vec![
        candidate("mix(bool,address,uint256)"),
        candidate("mix(address,bool,uint256)"),
        candidate("mix(uint256,address,bool)"),
        candidate("mix(address,uint256,bool)"),
    ];
    let best = disambiguate_collision(&evidence, &candidates).expect("winner");
    assert_eq!(best.signature, "mix(address,bool,uint256)");
    assert!(best.breakdown.types > 0.99);
}

#[test]
fn penalizes_mined_gibberish_names() {
    let evidence = FunctionEvidence {
        selector: "0xa9059cbb".to_string(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: vec![AbiType::Address, AbiType::Uint(256)],
        outputs: vec![AbiType::Bool],
    };
    let real = score_candidate(&evidence, &candidate("transfer(address,uint256)"));
    let gibberish = score_candidate(&evidence, &candidate("xyz_123456(address,uint256)"));
    assert!(real.breakdown.name_quality > gibberish.breakdown.name_quality);
    assert!(real.breakdown.name_quality >= 0.8);
    assert!(gibberish.breakdown.name_quality <= 0.4);
    assert!(real.score > gibberish.score);

    let best = disambiguate_collision(
        &evidence,
        &[
            candidate("xyz_123456(address,uint256)"),
            candidate("transfer(address,uint256)"),
        ],
    )
    .expect("winner");
    assert_eq!(best.signature, "transfer(address,uint256)");
    assert!((0.0..=1.0).contains(&best.score));
}

#[test]
fn mutability_hint_consistency_changes_score() {
    let evidence = FunctionEvidence {
        selector: parse_sig("alpha(uint256)").selector_hex(),
        entry_pc: 0,
        mutability: Mutability::View,
        has_nonpayable_guard: true,
        params: vec![AbiType::Uint(256)],
        outputs: vec![AbiType::Uint(256)],
    };
    let view_candidate = candidate("alpha(uint256)").with_mutability(Mutability::View);
    let write_candidate = candidate("beta(uint256)").with_mutability(Mutability::Nonpayable);
    let scored_view = score_candidate(&evidence, &view_candidate);
    let scored_write = score_candidate(&evidence, &write_candidate);
    assert_eq!(scored_view.breakdown.mutability, 1.0);
    assert_eq!(scored_write.breakdown.mutability, 0.0);
    assert!(scored_view.score > scored_write.score);
    let best =
        disambiguate_collision(&evidence, &[write_candidate, view_candidate]).expect("winner");
    assert_eq!(best.signature, "alpha(uint256)");
}

#[test]
fn tie_breaking_is_deterministic() {
    // `figamocab(uint256)` and `fixegubab(uint256)` are a genuine 4-byte
    // keccak collision (both hash to 0x49ee5ff5) with identical arity, types,
    // and name quality, so only the deterministic tie-breaker decides.
    let sig_a = "figamocab(uint256)";
    let sig_b = "fixegubab(uint256)";
    let parsed_a = parse_sig(sig_a);
    let parsed_b = parse_sig(sig_b);
    assert_eq!(parsed_a.selector(), parsed_b.selector());
    assert_eq!(parsed_a.selector_hex(), "0x49ee5ff5");
    assert_eq!(name_quality("figamocab"), name_quality("fixegubab"));

    let evidence = FunctionEvidence {
        selector: parsed_a.selector_hex(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: vec![AbiType::Uint(256)],
        outputs: vec![],
    };
    let forward =
        disambiguate_collision(&evidence, &[candidate(sig_a), candidate(sig_b)]).expect("winner");
    let reversed =
        disambiguate_collision(&evidence, &[candidate(sig_b), candidate(sig_a)]).expect("winner");
    assert_eq!(forward.signature, "figamocab(uint256)");
    assert_eq!(reversed.signature, "figamocab(uint256)");
    assert!(forward.score > 0.0);
    assert!((forward.score - reversed.score).abs() < 1e-12);

    // Equal signature bucket order must also be deterministic.
    let repeated = disambiguate_collision(
        &evidence,
        &[candidate(sig_b), candidate(sig_a), candidate(sig_a)],
    )
    .expect("winner");
    assert_eq!(repeated.signature, "figamocab(uint256)");
}

#[test]
fn classifies_pure_view_nonpayable_payable_mutability() {
    let mut asm = Asm::new();
    let specs: &[(&str, &str)] = &[
        ("pureFn()", "pure_body"),
        ("viewFn()", "view_body"),
        ("writeFn()", "write_body"),
        ("payableFn()", "payable_body"),
        ("staticViewFn()", "static_view_body"),
        ("envViewFn()", "env_view_body"),
        ("logFn()", "log_body"),
        ("callFn()", "call_body"),
    ];
    let selectors: Vec<([u8; 4], &str)> = specs
        .iter()
        .map(|(sig, body)| (selector_of(&parse_sig(sig).canonical()), *body))
        .collect();
    emit_dispatcher(&mut asm, &selectors);

    // pure: constant return, no state/environment reads.
    asm.jumpdest("pure_body");
    emit_nonpayable_guard(&mut asm, "pure_work");
    asm.push_u64(42);
    emit_store_and_return_word(&mut asm);

    // view: SLOAD read.
    asm.jumpdest("view_body");
    emit_nonpayable_guard(&mut asm, "view_work");
    asm.op(0x5f);
    asm.op(0x54); // SLOAD
    emit_store_and_return_word(&mut asm);

    // nonpayable: guarded SSTORE write.
    asm.jumpdest("write_body");
    emit_nonpayable_guard(&mut asm, "write_work");
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE
    asm.op(0x00); // STOP

    // payable: no CALLVALUE revert guard, CALLVALUE used directly.
    asm.jumpdest("payable_body");
    asm.op(0x34); // CALLVALUE
    emit_store_and_return_word(&mut asm);

    // view via STATICCALL only.
    asm.jumpdest("static_view_body");
    emit_nonpayable_guard(&mut asm, "static_view_work");
    for _ in 0..6 {
        asm.op(0x5f);
    }
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP
    asm.op(0x00); // STOP

    // view via block environment read (TIMESTAMP).
    asm.jumpdest("env_view_body");
    emit_nonpayable_guard(&mut asm, "env_view_work");
    asm.op(0x42); // TIMESTAMP
    emit_store_and_return_word(&mut asm);

    // nonpayable via LOG only.
    asm.jumpdest("log_body");
    emit_nonpayable_guard(&mut asm, "log_work");
    let log_topic = topic0_of("Logged(uint256)");
    emit_event_log(&mut asm, 1, &log_topic);
    asm.op(0x00);

    // nonpayable via CALL.
    asm.jumpdest("call_body");
    emit_nonpayable_guard(&mut asm, "call_work");
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP
    asm.op(0x00);

    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), specs.len());
    let by_selector: BTreeMap<&str, &FunctionEvidence> = evidence
        .functions
        .iter()
        .map(|f| (f.selector.as_str(), f))
        .collect();
    let find = |sig: &str| -> &FunctionEvidence {
        let selector = parse_sig(sig).selector_hex();
        by_selector
            .get(selector.as_str())
            .copied()
            .unwrap_or_else(|| panic!("missing function {sig}"))
    };
    assert_eq!(find("pureFn()").mutability, Mutability::Pure);
    assert_eq!(find("viewFn()").mutability, Mutability::View);
    assert_eq!(find("writeFn()").mutability, Mutability::Nonpayable);
    assert_eq!(find("payableFn()").mutability, Mutability::Payable);
    assert_eq!(find("staticViewFn()").mutability, Mutability::View);
    assert_eq!(find("envViewFn()").mutability, Mutability::View);
    assert_eq!(find("logFn()").mutability, Mutability::Nonpayable);
    assert_eq!(find("callFn()").mutability, Mutability::Nonpayable);
    assert!(find("writeFn()").has_nonpayable_guard);
    assert!(!find("payableFn()").has_nonpayable_guard);
    assert!(find("pureFn()").entry_pc > 0);
}

#[test]
fn extracts_dynamic_bytes_param_and_resolves_collision() {
    let mut asm = Asm::new();
    let sel = parse_sig("setData(uint256,bytes)").selector();
    emit_dispatcher(&mut asm, &[(sel, "set_body")]);
    asm.jumpdest("set_body");
    emit_nonpayable_guard(&mut asm, "set_work");
    // Slot 0: static uint256 (unmasked).
    emit_param_load_masked(&mut asm, 0, None, false);
    // Slot 1: dynamic offset word, then runtime pointer = offset + 4, then length word.
    emit_calldata_load(&mut asm, 1);
    asm.push_u64(4);
    asm.op(0x01); // ADD -> DynamicOffset(slot 1)
    asm.op(0x35); // CALLDATALOAD -> marks slot 1 dynamic
    asm.op(0x50); // POP length
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE -> nonpayable
    asm.op(0x00);

    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), 1);
    let func = &evidence.functions[0];
    assert_eq!(func.params, vec![AbiType::Uint(256), AbiType::Bytes]);
    assert_eq!(func.mutability, Mutability::Nonpayable);
    assert_eq!(func.outputs, Vec::<AbiType>::new());

    let best = disambiguate_collision(
        func,
        &[
            candidate("setData(uint256,uint256)"),
            candidate("setData(uint256,bytes[])"),
            candidate("setData(uint256,bytes)"),
        ],
    )
    .expect("winner");
    assert_eq!(best.signature, "setData(uint256,bytes)");
}

#[test]
fn synthesizes_erc20_abi_json_end_to_end() {
    let transfer_topic = topic0_of("Transfer(address,address,uint256)");
    let approval_topic = topic0_of("Approval(address,address,uint256)");
    let mut asm = Asm::new();
    let selectors: &[(&str, &str)] = &[
        ("transfer(address,uint256)", "transfer_body"),
        ("balanceOf(address)", "balance_body"),
        ("totalSupply()", "supply_body"),
        ("approve(address,uint256)", "approve_body"),
        ("allowance(address,address)", "allowance_body"),
        ("decimals()", "decimals_body"),
        (
            "transferFrom(address,address,uint256)",
            "transfer_from_body",
        ),
        ("name()", "name_body"),
    ];
    let dispatch: Vec<([u8; 4], &str)> = selectors
        .iter()
        .map(|(sig, body)| (parse_sig(sig).selector(), *body))
        .collect();
    emit_dispatcher(&mut asm, &dispatch);

    // transfer(address,uint256) -> bool, nonpayable, emits Transfer.
    asm.jumpdest("transfer_body");
    emit_nonpayable_guard(&mut asm, "transfer_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 1, None, false);
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE
    emit_event_log(&mut asm, 3, &transfer_topic);
    asm.push_u64(1);
    asm.push_u64(1);
    asm.op(0x16); // AND mask 1 -> bool
    emit_store_and_return_word(&mut asm);

    // balanceOf(address) -> uint256, view.
    asm.jumpdest("balance_body");
    emit_nonpayable_guard(&mut asm, "balance_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), true);
    asm.op(0x54); // SLOAD
    emit_store_and_return_word(&mut asm);

    // totalSupply() -> uint256, view.
    asm.jumpdest("supply_body");
    emit_nonpayable_guard(&mut asm, "supply_work");
    asm.op(0x5f);
    asm.op(0x54);
    emit_store_and_return_word(&mut asm);

    // approve(address,uint256) -> bool, nonpayable, emits Approval.
    asm.jumpdest("approve_body");
    emit_nonpayable_guard(&mut asm, "approve_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 1, None, false);
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55);
    emit_event_log(&mut asm, 3, &approval_topic);
    asm.push_u64(1);
    asm.push_u64(1);
    asm.op(0x16);
    emit_store_and_return_word(&mut asm);

    // allowance(address,address) -> uint256, view.
    asm.jumpdest("allowance_body");
    emit_nonpayable_guard(&mut asm, "allowance_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 1, Some(&addr_mask()), true);
    asm.op(0x54);
    emit_store_and_return_word(&mut asm);

    // decimals() -> uint8, pure.
    asm.jumpdest("decimals_body");
    emit_nonpayable_guard(&mut asm, "decimals_work");
    asm.push_u64(18);
    asm.push_u64(0xff);
    asm.op(0x16); // AND low 8 bits -> uint8
    emit_store_and_return_word(&mut asm);

    // transferFrom(address,address,uint256) -> bool, nonpayable.
    asm.jumpdest("transfer_from_body");
    emit_nonpayable_guard(&mut asm, "transfer_from_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 1, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 2, None, false);
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55);
    asm.push_u64(1);
    asm.push_u64(1);
    asm.op(0x16);
    emit_store_and_return_word(&mut asm);

    // name() -> dynamic string output, view.
    asm.jumpdest("name_body");
    emit_nonpayable_guard(&mut asm, "name_work");
    asm.push_u64(1);
    asm.op(0x54); // SLOAD -> unknown dynamic size
    asm.op(0x5f); // offset 0
    asm.op(0xf3); // RETURN

    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), 8);
    assert_eq!(evidence.events.len(), 2);

    let candidates: Vec<SignatureCandidate> =
        selectors.iter().map(|(sig, _)| candidate(sig)).collect();
    let event_specs = vec![
        EventSpec::parse("Transfer(address,address,uint256)", &[0, 1]).expect("event"),
        EventSpec::parse("Approval(address,address,uint256)", &[0, 1]).expect("event"),
    ];
    let abi_value = synthesize_abi_json(&evidence, &candidates, &event_specs);
    let json_text = serde_json::to_string(&abi_value).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid JSON");
    let entries = parsed.as_array().expect("ABI array");
    assert_eq!(entries.len(), 10);

    let names: Vec<&str> = entries
        .iter()
        .map(|e| e.get("name").and_then(|v| v.as_str()).expect("name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "allowance",
            "approve",
            "balanceOf",
            "decimals",
            "name",
            "totalSupply",
            "transfer",
            "transferFrom",
            "Approval",
            "Transfer",
        ]
    );

    let get_entry = |name: &str| -> &serde_json::Value {
        entries
            .iter()
            .find(|e| e.get("name").and_then(|v| v.as_str()) == Some(name))
            .unwrap_or_else(|| panic!("missing ABI entry {name}"))
    };
    let type_list = |value: &serde_json::Value, field: &str| -> Vec<String> {
        value
            .get(field)
            .and_then(|v| v.as_array())
            .expect("array field")
            .iter()
            .map(|p| {
                p.get("type")
                    .and_then(|v| v.as_str())
                    .expect("type")
                    .to_string()
            })
            .collect()
    };
    let mutability = |name: &str| -> String {
        get_entry(name)
            .get("stateMutability")
            .and_then(|v| v.as_str())
            .expect("stateMutability")
            .to_string()
    };

    assert_eq!(
        type_list(get_entry("transfer"), "inputs"),
        vec!["address", "uint256"]
    );
    assert_eq!(type_list(get_entry("transfer"), "outputs"), vec!["bool"]);
    assert_eq!(mutability("transfer"), "nonpayable");

    assert_eq!(type_list(get_entry("balanceOf"), "inputs"), vec!["address"]);
    assert_eq!(
        type_list(get_entry("balanceOf"), "outputs"),
        vec!["uint256"]
    );
    assert_eq!(mutability("balanceOf"), "view");

    assert_eq!(
        type_list(get_entry("totalSupply"), "inputs"),
        Vec::<String>::new()
    );
    assert_eq!(
        type_list(get_entry("totalSupply"), "outputs"),
        vec!["uint256"]
    );
    assert_eq!(mutability("totalSupply"), "view");

    assert_eq!(
        type_list(get_entry("approve"), "inputs"),
        vec!["address", "uint256"]
    );
    assert_eq!(type_list(get_entry("approve"), "outputs"), vec!["bool"]);
    assert_eq!(mutability("approve"), "nonpayable");

    assert_eq!(
        type_list(get_entry("allowance"), "inputs"),
        vec!["address", "address"]
    );
    assert_eq!(
        type_list(get_entry("allowance"), "outputs"),
        vec!["uint256"]
    );
    assert_eq!(mutability("allowance"), "view");

    assert_eq!(type_list(get_entry("decimals"), "outputs"), vec!["uint8"]);
    assert_eq!(mutability("decimals"), "pure");

    assert_eq!(
        type_list(get_entry("transferFrom"), "inputs"),
        vec!["address", "address", "uint256"]
    );
    assert_eq!(
        type_list(get_entry("transferFrom"), "outputs"),
        vec!["bool"]
    );
    assert_eq!(mutability("transferFrom"), "nonpayable");

    assert_eq!(type_list(get_entry("name"), "outputs"), vec!["string"]);
    assert_eq!(mutability("name"), "view");

    // Event schema & indexed flags.
    let transfer_event = get_entry("Transfer");
    assert_eq!(
        transfer_event.get("type").and_then(|v| v.as_str()),
        Some("event")
    );
    assert_eq!(
        transfer_event.get("anonymous").and_then(|v| v.as_bool()),
        Some(false)
    );
    let event_inputs = transfer_event
        .get("inputs")
        .and_then(|v| v.as_array())
        .expect("inputs");
    assert_eq!(event_inputs.len(), 3);
    assert_eq!(
        event_inputs[0].get("indexed").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        event_inputs[1].get("indexed").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        event_inputs[2].get("indexed").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Deterministic output independent of candidate ordering.
    let mut reversed = candidates.clone();
    reversed.reverse();
    let abi_again = synthesize_abi_json(&evidence, &reversed, &event_specs);
    assert_eq!(abi_value, abi_again);
    assert_eq!(
        serde_json::to_string(&abi_again).expect("serialize"),
        json_text
    );
}

#[test]
fn unmatched_selector_fallback_preserves_inferred_types_and_mutability() {
    let selector = [0xde, 0xad, 0xbe, 0xef];
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(selector, "unknown_body")]);
    asm.jumpdest("unknown_body");
    emit_nonpayable_guard(&mut asm, "unknown_work");
    emit_param_load_masked(&mut asm, 0, Some(&addr_mask()), false);
    emit_param_load_masked(&mut asm, 1, Some(&low_ff_mask(1)), false);
    asm.op(0x5f);
    asm.op(0x54); // SLOAD -> view
    emit_store_and_return_word(&mut asm);

    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), 1);
    let func = &evidence.functions[0];
    assert_eq!(func.selector, "0xdeadbeef");
    assert_eq!(func.params, vec![AbiType::Address, AbiType::Uint(8)]);
    assert_eq!(func.outputs, vec![AbiType::Uint(256)]);
    assert_eq!(func.mutability, Mutability::View);

    let unrelated = vec![candidate("transfer(address,uint256)")];
    let entries = synthesize_abi(&evidence, &unrelated, &[]);
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.kind, "function");
    assert_eq!(entry.name, "func_deadbeef");
    assert_eq!(
        entry
            .inputs
            .iter()
            .map(|p| p.ty.clone())
            .collect::<Vec<_>>(),
        vec!["address", "uint8"]
    );
    assert_eq!(
        entry
            .outputs
            .as_deref()
            .map(|o| { o.iter().map(|p| p.ty.clone()).collect::<Vec<_>>() }),
        Some(vec!["uint256".to_string()])
    );
    assert_eq!(entry.state_mutability, Some(Mutability::View));

    let json = synthesize_abi_json(&evidence, &unrelated, &[]);
    let array = json.as_array().expect("array");
    assert_eq!(array.len(), 1);
    assert_eq!(array[0]["name"], "func_deadbeef");
    assert_eq!(array[0]["inputs"][0]["type"], "address");
    assert_eq!(array[0]["inputs"][1]["type"], "uint8");
    assert_eq!(array[0]["outputs"][0]["type"], "uint256");
    assert_eq!(array[0]["stateMutability"], "view");
}

#[test]
fn zero_arg_function_and_empty_abi_edges() {
    // Zero-arg pure function returning uint256 constant.
    let sel = parse_sig("answer()").selector();
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(sel, "answer_body")]);
    asm.jumpdest("answer_body");
    emit_nonpayable_guard(&mut asm, "answer_work");
    asm.push_u64(42);
    emit_store_and_return_word(&mut asm);
    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), 1);
    let func = &evidence.functions[0];
    assert!(func.params.is_empty());
    assert_eq!(func.outputs, vec![AbiType::Uint(256)]);
    assert_eq!(func.mutability, Mutability::Pure);

    let best = disambiguate_collision(func, &[candidate("answer(uint256)"), candidate("answer()")])
        .expect("winner");
    assert_eq!(best.signature, "answer()");
    assert_eq!(best.breakdown.arity, 1.0);

    let entries = synthesize_abi(&evidence, &[candidate("answer()")], &[]);
    assert_eq!(entries[0].name, "answer");
    assert!(entries[0].inputs.is_empty());
    assert_eq!(
        entries[0].outputs.as_deref().map(|o| o[0].ty.clone()),
        Some("uint256".to_string())
    );

    // Empty bytecode -> empty evidence and empty JSON ABI.
    let empty = extract_contract_evidence(&[]);
    assert!(empty.functions.is_empty());
    assert!(empty.events.is_empty());
    let json = synthesize_abi_json(&empty, &[], &[]);
    assert_eq!(json, serde_json::json!([]));
}

#[test]
fn synthesizes_tuple_and_array_abi_components() {
    let signature = "configure((address,uint256)[],bytes32)";
    let parsed = parse_sig(signature);
    let evidence = FunctionEvidence {
        selector: parsed.selector_hex(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: parsed.inputs.clone(),
        outputs: vec![],
    };
    let contract = ContractEvidence {
        functions: vec![evidence],
        events: vec![],
    };
    let entries = synthesize_abi(&contract, &[candidate(signature)], &[]);
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.name, "configure");
    assert_eq!(entry.inputs.len(), 2);
    assert_eq!(entry.inputs[0].ty, "tuple[]");
    let components = entry.inputs[0].components.as_ref().expect("components");
    assert_eq!(
        components.iter().map(|c| c.ty.as_str()).collect::<Vec<_>>(),
        vec!["address", "uint256"]
    );
    assert_eq!(entry.inputs[1].ty, "bytes32");
    assert_eq!(entry.state_mutability, Some(Mutability::Nonpayable));
}

#[test]
fn extracts_signed_int_and_fixed_bytes_mask_types() {
    let mut asm = Asm::new();
    let sel = parse_sig("bounds(int16,bytes4)").selector();
    emit_dispatcher(&mut asm, &[(sel, "bounds_body")]);
    asm.jumpdest("bounds_body");
    emit_nonpayable_guard(&mut asm, "bounds_work");
    // Slot 0: SIGNEXTEND(1, calldata[4]) -> int16.
    emit_calldata_load(&mut asm, 0);
    asm.push_u64(1);
    asm.op(0x0b); // SIGNEXTEND
    asm.op(0x50); // POP
    // Slot 1: high 4-byte mask -> bytes4 (ABI left-aligned fixed bytes).
    emit_param_load_masked(&mut asm, 1, Some(&high_ff_mask(4)), false);
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE -> nonpayable
    asm.op(0x00);

    let code = asm.finish();
    let evidence = extract_contract_evidence(&code);
    assert_eq!(evidence.functions.len(), 1);
    let func = &evidence.functions[0];
    assert_eq!(func.params, vec![AbiType::Int(16), AbiType::BytesN(4)]);
    assert_eq!(func.mutability, Mutability::Nonpayable);

    let best = disambiguate_collision(
        func,
        &[
            candidate("bounds(uint16,bytes4)"),
            candidate("bounds(int16,bytes4)"),
            candidate("bounds(int16,uint32)"),
        ],
    )
    .expect("winner");
    assert_eq!(best.signature, "bounds(int16,bytes4)");
}

#[test]
fn empty_and_truncated_bytecode_have_no_panics() {
    // Empty.
    let empty = extract_contract_evidence(&[]);
    assert!(empty.functions.is_empty());

    // Truncated PUSH32 at EOF must be zero-padded by the disassembler, not panic.
    for code in [
        vec![0x7f],
        vec![0x7f, 0x11, 0x22],
        vec![0x63, 0xaa],
        vec![0x5b, 0x35, 0x5f, 0xfd],
        vec![0xff; 23],
    ] {
        let evidence = extract_contract_evidence(&code);
        let _ = synthesize_abi_json(&evidence, &[], &[]);
    }
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_and_panic_free() {
    let mut code = vec![0u8; 24 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in &mut code {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *byte = (state >> 33) as u8;
    }
    // Make sure the final byte is a truncated PUSH32.
    let last = code.len() - 1;
    code[last] = 0x7f;
    let expected_len = code.len();

    let start = Instant::now();
    let evidence = extract_contract_evidence(&code);
    let candidates = [
        candidate("transfer(address,uint256)"),
        candidate("balanceOf(address)"),
        candidate("totalSupply()"),
    ];
    let abi = synthesize_abi_json(&evidence, &candidates, &[]);
    let elapsed = start.elapsed();

    assert_eq!(code.len(), expected_len);
    assert!(
        elapsed < Duration::from_secs(10),
        "adversarial analysis exceeded bound: {elapsed:?}"
    );
    assert!(abi.is_array());
}

#[test]
fn mismatched_keccak_candidate_is_rejected_with_zero_score() {
    let evidence = FunctionEvidence {
        selector: parse_sig("transfer(address,uint256)").selector_hex(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: vec![AbiType::Address, AbiType::Uint(256)],
        outputs: vec![AbiType::Bool],
    };
    let good = candidate("transfer(address,uint256)");
    let bogus = candidate("perfect(address,uint256)");
    assert_ne!(good.parsed.selector(), bogus.parsed.selector());

    // Even though its shape fits perfectly, a candidate whose keccak selector
    // does not match the recovered selector must be rejected with score 0.
    let bogus_scored = score_candidate(&evidence, &bogus);
    assert_eq!(bogus_scored.breakdown.arity, 1.0);
    assert_eq!(bogus_scored.breakdown.types, 1.0);
    assert_eq!(bogus_scored.score, 0.0);
    assert!(best_database_match(&evidence, std::slice::from_ref(&bogus)).is_none());
    assert!(disambiguate_collision(&evidence, std::slice::from_ref(&bogus)).is_none());

    let best = disambiguate_collision(&evidence, &[bogus.clone(), good.clone()]).expect("winner");
    assert_eq!(best.signature, "transfer(address,uint256)");
    assert!(best.score > 0.9);
    assert!(best.score.is_finite());
    assert!((0.0..=1.0).contains(&best.score));

    // A mismatched candidate must not leak its name into synthesized ABI JSON.
    let contract = ContractEvidence {
        functions: vec![evidence],
        events: vec![],
    };
    let entries = synthesize_abi(&contract, &[bogus], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "func_a9059cbb");
    assert_eq!(entries[0].inputs[0].ty, "address");
    assert_eq!(entries[0].inputs[1].ty, "uint256");
}

#[test]
fn synthesizes_nested_tuple_and_fixed_array_abi_json() {
    let signature = "swap((address,uint256)[],(bytes32,(uint128,uint128)))";
    let parsed = parse_sig(signature);
    assert_eq!(parsed.canonical(), signature);
    assert_eq!(parsed.inputs.len(), 2);
    assert!(parsed.inputs[0].is_dynamic());
    // `(bytes32,(uint128,uint128))` is a static tuple; only nested dynamic
    // members make a tuple dynamic per the ABI spec.
    assert!(!parsed.inputs[1].is_dynamic());

    // Canonical aliases, whitespace trimming, and multi-dimensional arrays.
    let normalized = parse_sig("  swap ( address , uint , bytes32[2][] )  ");
    assert_eq!(normalized.name, "swap");
    assert_eq!(normalized.canonical(), "swap(address,uint256,bytes32[2][])");
    assert_eq!(
        normalized.selector(),
        parse_sig("swap(address,uint256,bytes32[2][])").selector()
    );

    let evidence = FunctionEvidence {
        selector: parsed.selector_hex(),
        entry_pc: 0,
        mutability: Mutability::Nonpayable,
        has_nonpayable_guard: true,
        params: parsed.inputs.clone(),
        outputs: vec![],
    };
    let contract = ContractEvidence {
        functions: vec![evidence],
        events: vec![],
    };
    let entries = synthesize_abi(&contract, &[candidate(signature)], &[]);
    let json = serde_json::to_value(&entries).expect("serialize ABI");
    let entry = &json[0];
    assert_eq!(entry["name"], "swap");
    assert_eq!(entry["type"], "function");

    // Standard ABI JSON: tuple arrays use "tuple[]" + components, never
    // "(address,uint256)[]"-style canonical type strings.
    let in0 = &entry["inputs"][0];
    assert_eq!(in0["type"], "tuple[]");
    let comps0 = in0["components"].as_array().expect("tuple[] components");
    assert_eq!(
        comps0
            .iter()
            .map(|c| c["type"].as_str().expect("component type"))
            .collect::<Vec<_>>(),
        vec!["address", "uint256"]
    );

    let in1 = &entry["inputs"][1];
    assert_eq!(in1["type"], "tuple");
    let comps1 = in1["components"].as_array().expect("tuple components");
    assert_eq!(comps1.len(), 2);
    assert_eq!(comps1[0]["type"], "bytes32");
    assert_eq!(comps1[1]["type"], "tuple");
    let inner = comps1[1]["components"]
        .as_array()
        .expect("inner components");
    assert_eq!(
        inner
            .iter()
            .map(|c| c["type"].as_str().expect("inner type"))
            .collect::<Vec<_>>(),
        vec!["uint128", "uint128"]
    );

    fn assert_no_canonical_tuple_type(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(ty) = map.get("type").and_then(|v| v.as_str()) {
                    assert!(
                        !ty.contains('('),
                        "canonical tuple type leaked into ABI JSON: {ty}"
                    );
                }
                for child in map.values() {
                    assert_no_canonical_tuple_type(child);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_canonical_tuple_type(item);
                }
            }
            _ => {}
        }
    }
    assert_no_canonical_tuple_type(&json);

    // Fixed arrays keep their dimensions in canonical and ABI form.
    let fixed = parse_sig("foo(uint256[3],bytes32[2][])");
    assert_eq!(fixed.canonical(), "foo(uint256[3],bytes32[2][])");
    assert!(!fixed.inputs[0].is_dynamic());
    assert!(fixed.inputs[1].is_dynamic());
    assert_eq!(abi_param(&fixed.inputs[0], None).ty, "uint256[3]");
    assert_eq!(abi_param(&fixed.inputs[1], None).ty, "bytes32[2][]");
}

#[test]
fn deeply_nested_signatures_are_rejected_without_stack_overflow() {
    let deep = format!("foo({}uint256{})", "(".repeat(1000), ")".repeat(1000));
    assert!(ParsedSignature::parse(&deep).is_err());
    let deeper = format!("foo({}uint256{})", "(".repeat(10_000), ")".repeat(10_000));
    assert!(ParsedSignature::parse(&deeper).is_err());
    let unbalanced = format!("foo({}uint256", "(".repeat(500));
    assert!(ParsedSignature::parse(&unbalanced).is_err());

    // A reasonable nesting depth still parses and canonicalizes.
    let ok_depth = format!("foo({}uint256{})", "(".repeat(16), ")".repeat(16));
    let parsed = ParsedSignature::parse(&ok_depth).expect("moderately nested tuple");
    assert_eq!(parsed.inputs.len(), 1);

    // Oversized signatures are bounded and rejected cleanly.
    let huge = format!("foo({})", vec!["uint256,"; 1000].join(""));
    assert!(ParsedSignature::parse(&huge).is_err());
}

#[test]
fn pure_rejects_environment_and_transient_reads_as_view() {
    const CASES: &[(&str, &str, u8, usize)] = &[
        ("timestampFn()", "timestamp_body", 0x42, 0),
        ("callerFn()", "caller_body", 0x33, 0),
        ("tloadFn()", "tload_body", 0x5c, 1),
        ("originFn()", "origin_body", 0x32, 0),
        ("gaspriceFn()", "gasprice_body", 0x3a, 0),
        ("blockhashFn()", "blockhash_body", 0x40, 1),
        ("coinbaseFn()", "coinbase_body", 0x41, 0),
        ("numberFn()", "number_body", 0x43, 0),
        ("prevrandaoFn()", "prevrandao_body", 0x44, 0),
        ("gaslimitFn()", "gaslimit_body", 0x45, 0),
        ("chainidFn()", "chainid_body", 0x46, 0),
        ("selfbalanceFn()", "selfbalance_body", 0x47, 0),
        ("basefeeFn()", "basefee_body", 0x48, 0),
        ("blobhashFn()", "blobhash_body", 0x49, 1),
        ("blobbasefeeFn()", "blobbasefee_body", 0x4a, 0),
        ("balanceFn()", "balance_body", 0x31, 1),
        ("extcodesizeFn()", "extcodesize_body", 0x3b, 1),
        ("extcodecopyFn()", "extcodecopy_body", 0x3c, 4),
        ("extcodehashFn()", "extcodehash_body", 0x3f, 1),
        ("sloadFn()", "sload_body", 0x54, 1),
        ("staticcallFn()", "staticcall_body", 0xfa, 6),
    ];

    let mut asm = Asm::new();
    let selectors: Vec<([u8; 4], &str)> = CASES
        .iter()
        .map(|(sig, label, _, _)| (parse_sig(sig).selector(), *label))
        .collect();
    emit_dispatcher(&mut asm, &selectors);

    for (_, label, opcode, inputs) in CASES {
        asm.jumpdest(label);
        emit_nonpayable_guard(&mut asm, &format!("{label}_work"));
        for _ in 0..*inputs {
            asm.op(0x5f);
        }
        asm.op(*opcode);
        asm.op(0x00); // STOP
    }

    let evidence = extract_contract_evidence(&asm.finish());
    assert_eq!(evidence.functions.len(), CASES.len());
    let by_selector: BTreeMap<&str, &FunctionEvidence> = evidence
        .functions
        .iter()
        .map(|f| (f.selector.as_str(), f))
        .collect();
    for (sig, _, _, _) in CASES {
        let selector = parse_sig(sig).selector_hex();
        let func = by_selector
            .get(selector.as_str())
            .copied()
            .unwrap_or_else(|| panic!("missing function {sig}"));
        assert_eq!(
            func.mutability,
            Mutability::View,
            "{sig} must be at least view, not pure"
        );
        assert!(func.has_nonpayable_guard);
    }
}

#[test]
fn state_modifying_opcodes_are_nonpayable() {
    const CASES: &[(&str, &str, u8, usize)] = &[
        ("sstoreFn()", "sstore_body", 0x55, 2),
        ("tstoreFn()", "tstore_body", 0x5d, 2),
        ("log0Fn()", "log0_body", 0xa0, 2),
        ("log1Fn()", "log1_body", 0xa1, 3),
        ("log2Fn()", "log2_body", 0xa2, 4),
        ("log3Fn()", "log3_body", 0xa3, 5),
        ("log4Fn()", "log4_body", 0xa4, 6),
        ("callFn()", "call_body", 0xf1, 7),
        ("callcodeFn()", "callcode_body", 0xf2, 7),
        ("delegatecallFn()", "delegatecall_body", 0xf4, 6),
        ("createFn()", "create_body", 0xf0, 3),
        ("create2Fn()", "create2_body", 0xf5, 4),
        ("selfdestructFn()", "selfdestruct_body", 0xff, 1),
    ];

    let mut asm = Asm::new();
    let selectors: Vec<([u8; 4], &str)> = CASES
        .iter()
        .map(|(sig, label, _, _)| (parse_sig(sig).selector(), *label))
        .collect();
    emit_dispatcher(&mut asm, &selectors);

    for (_, label, opcode, inputs) in CASES {
        asm.jumpdest(label);
        emit_nonpayable_guard(&mut asm, &format!("{label}_work"));
        for _ in 0..*inputs {
            asm.op(0x5f);
        }
        asm.op(*opcode);
        asm.op(0x00); // STOP (unreachable after SELFDESTRUCT)
    }

    let evidence = extract_contract_evidence(&asm.finish());
    assert_eq!(evidence.functions.len(), CASES.len());
    let by_selector: BTreeMap<&str, &FunctionEvidence> = evidence
        .functions
        .iter()
        .map(|f| (f.selector.as_str(), f))
        .collect();
    for (sig, _, _, _) in CASES {
        let selector = parse_sig(sig).selector_hex();
        let func = by_selector
            .get(selector.as_str())
            .copied()
            .unwrap_or_else(|| panic!("missing function {sig}"));
        assert_eq!(
            func.mutability,
            Mutability::Nonpayable,
            "{sig} must be nonpayable"
        );
        assert!(func.has_nonpayable_guard);
    }
}

#[test]
fn shared_dispatcher_and_vyper_callvalue_guards_are_nonpayable() {
    // `--via-ir` style shared CALLVALUE guard placed once before the dispatcher.
    let mut asm = Asm::new();
    emit_nonpayable_guard(&mut asm, "shared_dispatch_ok");
    let specs: &[(&str, &str)] = &[
        ("sharedPure()", "shared_pure_body"),
        ("sharedView()", "shared_view_body"),
        ("sharedWrite()", "shared_write_body"),
    ];
    let selectors: Vec<([u8; 4], &str)> = specs
        .iter()
        .map(|(sig, body)| (parse_sig(sig).selector(), *body))
        .collect();
    emit_dispatcher(&mut asm, &selectors);

    asm.jumpdest("shared_pure_body");
    asm.push_u64(7);
    emit_store_and_return_word(&mut asm);

    asm.jumpdest("shared_view_body");
    asm.op(0x5f);
    asm.op(0x54); // SLOAD
    emit_store_and_return_word(&mut asm);

    asm.jumpdest("shared_write_body");
    asm.push_u64(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE
    asm.op(0x00);

    let evidence = extract_contract_evidence(&asm.finish());
    assert_eq!(evidence.functions.len(), 3);
    let by_selector: BTreeMap<&str, &FunctionEvidence> = evidence
        .functions
        .iter()
        .map(|f| (f.selector.as_str(), f))
        .collect();
    let find = |sig: &str| -> &FunctionEvidence {
        let selector = parse_sig(sig).selector_hex();
        by_selector
            .get(selector.as_str())
            .copied()
            .unwrap_or_else(|| panic!("missing function {sig}"))
    };
    for sig in ["sharedPure()", "sharedView()", "sharedWrite()"] {
        let func = find(sig);
        assert!(func.has_nonpayable_guard, "{sig} should see shared guard");
        assert_ne!(
            func.mutability,
            Mutability::Payable,
            "{sig} must not be misclassified as payable"
        );
    }
    assert_eq!(find("sharedPure()").mutability, Mutability::Pure);
    assert_eq!(find("sharedView()").mutability, Mutability::View);
    assert_eq!(find("sharedWrite()").mutability, Mutability::Nonpayable);

    // Vyper-style `CALLVALUE; PUSH revert; JUMPI` (fallthrough is msg.value == 0).
    let mut asm = Asm::new();
    let vyper_sel = parse_sig("vyperView()").selector();
    emit_dispatcher(&mut asm, &[(vyper_sel, "vyper_body")]);
    asm.jumpdest("vyper_body");
    asm.op(0x34); // CALLVALUE
    asm.push_label("vyper_revert");
    asm.op(0x57); // JUMPI -> revert when msg.value != 0
    asm.op(0x5f);
    asm.op(0x54); // SLOAD (view)
    emit_store_and_return_word(&mut asm);
    asm.jumpdest("vyper_revert");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);

    let evidence = extract_contract_evidence(&asm.finish());
    assert_eq!(evidence.functions.len(), 1);
    assert!(evidence.functions[0].has_nonpayable_guard);
    assert_eq!(evidence.functions[0].mutability, Mutability::View);
}

#[test]
fn legitimate_defi_names_outscore_mined_gibberish() {
    let legit = [
        "swapExactTokensForETH",
        "getAmountOut",
        "erc20_transfer",
        "v2Swap",
        "permit2",
    ];
    let gibberish = [
        "watch_tg_invmru_2f69f1",
        "func_91827364_x",
        "foo_1a2b3c4d",
        "selector_deadbeef",
    ];
    for name in legit {
        let q = name_quality(name);
        assert!(q >= 0.60, "legitimate name `{name}` over-penalized: {q}");
        assert!(q.is_finite());
    }
    for name in gibberish {
        let q = name_quality(name);
        assert!(q <= 0.50, "mined name `{name}` not penalized enough: {q}");
        assert!(q.is_finite());
    }
    let min_legit = legit
        .iter()
        .map(|name| name_quality(name))
        .fold(f64::INFINITY, f64::min);
    let max_gibberish = gibberish
        .iter()
        .map(|name| name_quality(name))
        .fold(f64::NEG_INFINITY, f64::max);
    assert!(min_legit > max_gibberish);

    // Full candidate scoring (with the selector matching each candidate) must
    // preserve the same ordering with all confidence values in [0, 1].
    let score_named = |name: &str| -> f64 {
        let signature = format!("{name}(address,uint256)");
        let cand = candidate(&signature).with_mutability(Mutability::Nonpayable);
        let evidence = FunctionEvidence {
            selector: cand.parsed.selector_hex(),
            entry_pc: 0,
            mutability: Mutability::Nonpayable,
            has_nonpayable_guard: true,
            params: vec![AbiType::Address, AbiType::Uint(256)],
            outputs: vec![AbiType::Bool],
        };
        let scored = score_candidate(&evidence, &cand);
        assert!(scored.score.is_finite());
        assert!((0.0..=1.0).contains(&scored.score));
        scored.score
    };
    for name in legit {
        for spam in gibberish {
            let legit_score = score_named(name);
            let spam_score = score_named(spam);
            assert!(
                legit_score > spam_score,
                "`{name}` ({legit_score}) should outscore `{spam}` ({spam_score})"
            );
        }
    }
}
