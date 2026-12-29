//! Solidity skeleton emission for reverse-engineered contracts.
//!
//! The public entrypoint [`emit_solidity_skeleton`] is split across focused submodules:
//! - [`header`]: SPDX + NatSpec metadata/proxy header and contract name
//! - [`storage`]: storage declarations laid out at the recovered slots
//! - [`storage_types`]: types of the storage variables, read from how the code accesses them
//! - [`structs`]: structs synthesized for ABI tuples
//! - [`events`]: resolved and unresolved event topic declarations
//! - [`errors`]: resolved and unresolved custom error declarations
//! - [`functions`]: resolved and unresolved external function stubs + fallback
//! - [`bodies`] and [`follow`]: bodies of functions that return, write, emit, or fail
//! - [`layout`] and [`lengths`]: what the caller chooses besides the values: where data lies, and sizes
//! - [`returns`]: return types, read from how the code encodes its results
//! - [`vyper`]: types of results and storage variables for Vyper, which cleans neither
//! - [`types`] and [`abicoder`]: the ABI type tree and the parameter decoding plan
//!
//! The output is meant to compile. Solidity puts functions, events, errors, structs, and state
//! variables in one namespace, so names are planned first (functions, then events, then errors) and
//! rendered afterwards. Whatever cannot be declared is kept as a comment.

mod abicoder;
mod bodies;
mod errors;
mod events;
mod follow;
mod functions;
mod header;
mod immutables;
mod layout;
mod lengths;
mod returns;
mod solar;
mod standards;
mod storage;
mod storage_types;
mod structs;
mod types;
mod vyper;

use crate::ContractAnalysis;
use crate::ir::parameter_types;
use crate::selector::{dispatcher::UnmatchedCalls, unmatched_calls};
use abicoder::AbiCoder;
use bodies::Bodies;
use returns::Results;
pub use returns::return_types;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use storage_types::{StorageTypes, storage_types};
use structs::StructRegistry;
use types::{AbiType, TypeBase, canonical_list};

/// Emit a Solidity-like reverse-engineered interface & storage skeleton for a contract.
/// `fn_names` maps `0x12345678` -> candidate signature (e.g. `transfer(address,uint256)`), for
/// function selectors and for the custom error selectors in `analysis.symbolic.revert_selectors`.
/// `ev_names` maps `0x<64-hex>` -> candidate event signature (e.g. `Transfer(address,address,uint256)`).
///
/// Candidate signatures may come from untrusted external 4-byte/event databases, so they are
/// parsed and re-rendered as canonical Solidity declarations instead of being interpolated raw.
///
/// Functions are declared without return types, and storage variables as whole words: the analysis
/// does not hold these types. Use [`emit_solidity_skeleton_with_code`] if the bytecode is at hand.
pub fn emit_solidity_skeleton(
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
    ev_names: &BTreeMap<String, Vec<String>>,
) -> String {
    emit(None, analysis, &Shown::default(), None, fn_names, ev_names)
}

/// The types that the code shows.
#[derive(Default)]
struct Shown {
    /// Without the code, nothing is known about any type.
    has_code: bool,
    returns: Results,
    storage: StorageTypes,
    is_vyper: bool,
}

/// Like [`emit_solidity_skeleton`], with the types of results and storage variables that the bytecode
/// shows, and with the bodies of functions that are understood. `code` is the runtime that
/// `analysis` describes.
pub fn emit_solidity_skeleton_with_code(
    code: &[u8],
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
    ev_names: &BTreeMap<String, Vec<String>>,
) -> String {
    let shown = match vyper::types(code, analysis) {
        Some(found) => Shown {
            has_code: true,
            returns: found.returns,
            storage: found.storage,
            is_vyper: true,
        },
        None => Shown {
            has_code: true,
            returns: returns::results(code, analysis),
            storage: storage_types(code, analysis),
            is_vyper: false,
        },
    };
    let runtime = code.get(..analysis.exec_len).unwrap_or(code);
    let unmatched = unmatched_calls(runtime, &analysis.dispatch.functions);
    emit(Some(code), analysis, &shown, unmatched, fn_names, ev_names)
}

fn emit(
    code: Option<&[u8]>,
    analysis: &ContractAnalysis,
    shown: &Shown,
    unmatched: Option<UnmatchedCalls>,
    fn_names: &BTreeMap<String, Vec<String>>,
    ev_names: &BTreeMap<String, Vec<String>>,
) -> String {
    let contract_name = format!(
        "Contract_{}",
        header::contract_short_hash(&analysis.codehash)
    );
    // Only asked for if a function has no known signature.
    let parameters =
        LazyCell::new(|| code.map_or_else(BTreeMap::new, |code| parameter_types(code, analysis)));
    let functions = functions::plan(analysis, fn_names, parameters, &contract_name);
    let mut taken: BTreeSet<String> = functions.iter().map(|f| f.name.clone()).collect();
    taken.insert(contract_name.clone());
    let events = events::plan(analysis, ev_names, &mut taken);
    let errors = errors::plan(analysis, fn_names, &mut taken);

    let fn_params: Vec<&[AbiType]> = functions
        .iter()
        .filter_map(|f| f.sig.as_ref())
        .map(|sig| sig.params.as_slice())
        .collect();
    let error_sigs = errors.iter().filter_map(|(_, decl)| decl.declared());
    let other_params: Vec<&[AbiType]> = events
        .iter()
        .filter_map(|(_, decl)| match decl {
            events::EventDecl::Declared(sig, _) => Some(sig),
            _ => None,
        })
        .chain(error_sigs.clone())
        .map(|sig| sig.params.as_slice())
        .collect();
    let coder = AbiCoder::select(&fn_params, &other_params);

    let mut structs = StructRegistry::new(&taken);
    let mut body = String::new();
    events::write_events(&mut body, &events, &mut structs);
    errors::write_errors(&mut body, &errors, &mut structs);
    let mut slots = String::new();
    let variables = storage::write_storage(&mut slots, analysis, &shown.storage, &taken);
    let bodies = code.map(|code| {
        Bodies::new(
            code,
            analysis,
            &variables,
            error_sigs.clone(),
            events::declared(&events),
            &taken,
            fn_names,
        )
    });
    functions::write_functions(&mut body, &functions, shown, coder, &mut structs, bodies);
    functions::write_fallbacks(&mut body, analysis, unmatched);

    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: UNLICENSED");
    // `error` declarations were added in 0.8.4.
    let min_patch = if error_sigs.count() > 0 { 4 } else { 0 };
    // 0.9 compiles all of it, except for the older coder.
    let is_newer = coder != AbiCoder::V1 && returns::is_from_solc_since(analysis, [0, 9, 0]);
    let range = if is_newer { ">=" } else { "^" };
    let _ = writeln!(out, "pragma solidity {range}0.8.{min_patch};");
    match coder {
        AbiCoder::V2 => {}
        AbiCoder::V1 => {
            let _ = writeln!(out, "pragma abicoder v1;");
        }
        AbiCoder::ViaIr => {
            let _ = writeln!(
                out,
                "// Compile with `solc --via-ir`: a signature is too wide for the legacy code generator."
            );
        }
    }
    let _ = writeln!(out);
    header::write_header(&mut out, analysis);
    let _ = writeln!(out, "contract {contract_name} {{");
    out.push_str(&slots);
    structs.write(&mut out);
    out.push_str(&body);
    let _ = writeln!(out, "}}");
    out
}

/// Flatten control characters (including newlines and Unicode line separators) so untrusted text
/// cannot escape a `//` or `///` line comment.
pub(crate) fn sanitize_line_comment(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{0085}' | '\u{2028}' | '\u{2029}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Flatten control characters and neutralize `*/` so untrusted text cannot terminate a
/// `/* ... */` block comment early.
pub(crate) fn sanitize_block_comment(text: &str) -> String {
    let mut out = sanitize_line_comment(text);
    while out.contains("*/") {
        out = out.replace("*/", "* /");
    }
    out
}

/// Lowercase identifier fragment for a selector, safe for malformed or hostile input.
pub(crate) fn selector_identifier(selector: &str) -> String {
    let ident: String = selector
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if ident.is_empty() {
        "unknown".to_string()
    } else {
        ident
    }
}

/// Parse a candidate function/event/error signature into a canonical name and ABI type list.
///
/// Accepts canonical ABI type lists, optional `tuple(...)` prefixes, optional parameter names,
/// data-location/indexed annotations (which are stripped), and arbitrary ASCII whitespace. Anything
/// that solc would not accept as a declaration of `kind` is rejected (`None`) rather than
/// interpolated into the emitted source.
pub(crate) fn parse_signature(raw: &str, kind: SigKind) -> Option<ParsedSig> {
    // Bound parser work and recursion so hostile signature-database entries cannot cause
    // pathological allocations or stack exhaustion.
    if raw.len() > 8192 {
        return None;
    }
    let mut parser = Parser::new(raw);
    parser.skip_ws();
    let mut name = parser.parse_ident()?;
    if name == kind.keyword()
        && let Some((ident, end)) = parser.peek_ident()
    {
        name = ident;
        parser.pos = end;
    }
    if is_reserved_keyword(&name) || kind.forbids_name(&name) {
        return None;
    }
    parser.expect_char('(')?;
    let (params, indexed) = parser.parse_params(kind)?;
    parser.expect_char(')')?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() || !params.iter().all(AbiType::fits_solc_size_limit) {
        return None;
    }
    Some(ParsedSig {
        canonical: format!("{name}({})", canonical_list(&params)),
        name,
        params,
        indexed,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigKind {
    Function,
    Event,
    Error,
}

impl SigKind {
    fn keyword(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Event => "event",
            Self::Error => "error",
        }
    }

    /// Names that are valid identifiers in general but that solc rejects for this declaration kind.
    fn forbids_name(self, name: &str) -> bool {
        match self {
            Self::Function => false,
            Self::Event => matches!(name, "fallback" | "receive"),
            Self::Error => matches!(
                name,
                "fallback" | "receive" | "this" | "super" | "_" | "Error" | "Panic"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSig {
    pub(crate) name: String,
    pub(crate) params: Vec<AbiType>,
    /// Which parameters the source text marked `indexed` (events only).
    pub(crate) indexed: Vec<bool>,
    /// Canonical ABI signature (`name(type,type)`, no data locations).
    pub(crate) canonical: String,
}

impl ParsedSig {
    /// Declaration-like text with inline tuples and data locations, for use in comments only.
    fn inline_declaration(&self) -> String {
        let params: Vec<String> = self
            .params
            .iter()
            .map(|ty| {
                let location = if ty.is_reference() { " calldata" } else { "" };
                ty.canonical() + location
            })
            .collect();
        format!("{}({})", self.name, params.join(","))
    }
}

const MAX_TYPE_DEPTH: usize = 32;

struct Parser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(src: &str) -> Self {
        Self {
            chars: src.chars().collect(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && is_ascii_ws(self.chars[self.pos]) {
            self.pos += 1;
        }
    }

    fn peek_ident(&self) -> Option<(String, usize)> {
        let mut i = self.pos;
        while i < self.chars.len() && is_ascii_ws(self.chars[i]) {
            i += 1;
        }
        let first = *self.chars.get(i)?;
        if !is_ident_start(first) {
            return None;
        }
        let start = i;
        i += 1;
        while i < self.chars.len() && is_ident_continue(self.chars[i]) {
            i += 1;
        }
        Some((self.chars[start..i].iter().collect(), i))
    }

    fn parse_ident(&mut self) -> Option<String> {
        let (ident, end) = self.peek_ident()?;
        self.pos = end;
        Some(ident)
    }

    fn expect_char(&mut self, expected: char) -> Option<()> {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    /// Parameter types, and for each whether it was marked `indexed`.
    fn parse_params(&mut self, kind: SigKind) -> Option<(Vec<AbiType>, Vec<bool>)> {
        let mut params = Vec::new();
        let mut indexed = Vec::new();
        self.skip_ws();
        if self.peek() == Some(')') {
            return Some((params, indexed));
        }
        loop {
            self.skip_ws();
            let ty = self.parse_type()?;
            let mut is_indexed = false;

            // Strip accepted data-location/indexed annotations and an optional parameter name.
            while let Some((tok, end)) = self.peek_ident() {
                match tok.as_str() {
                    "memory" | "calldata" | "storage" => {
                        self.pos = end;
                    }
                    "indexed" if kind == SigKind::Event => {
                        is_indexed = true;
                        self.pos = end;
                    }
                    _ if !is_reserved_keyword(&tok) => {
                        self.pos = end;
                        break;
                    }
                    _ => break,
                }
            }

            params.push(ty);
            indexed.push(is_indexed);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(')') {
                        return None;
                    }
                }
                Some(')') => return Some((params, indexed)),
                _ => return None,
            }
        }
    }

    fn parse_type(&mut self) -> Option<AbiType> {
        self.skip_ws();
        let base = if self.peek() == Some('(') {
            self.parse_tuple()?
        } else {
            let save = self.pos;
            if let Some((tok, end)) = self.peek_ident()
                && tok == "tuple"
            {
                self.pos = end;
                self.skip_ws();
                if self.peek() == Some('(') {
                    self.parse_tuple()?
                } else {
                    self.pos = save;
                    self.parse_named_base()?
                }
            } else {
                self.parse_named_base()?
            }
        };

        let mut dims = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() != Some('[') {
                break;
            }
            self.pos += 1;
            self.skip_ws();
            let mut digits = String::new();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    digits.push(c);
                    self.pos += 1;
                } else {
                    break;
                }
            }
            self.skip_ws();
            if self.peek() != Some(']') {
                return None;
            }
            self.pos += 1;
            if digits.is_empty() {
                dims.push(None);
            } else if digits.starts_with('0') {
                return None;
            } else {
                dims.push(Some(digits.parse().ok()?));
            }
        }

        Some(AbiType { base, dims })
    }

    fn parse_tuple(&mut self) -> Option<TypeBase> {
        if self.peek() != Some('(') || self.depth >= MAX_TYPE_DEPTH {
            return None;
        }
        self.pos += 1;
        self.depth += 1;
        let mut components = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(')') {
                self.pos += 1;
                break;
            }
            let component = self.parse_type()?;
            components.push(component);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(')') {
                        return None;
                    }
                }
                Some(')') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.depth -= 1;
        if components.is_empty() {
            return None;
        }
        Some(TypeBase::Tuple(components))
    }

    fn parse_named_base(&mut self) -> Option<TypeBase> {
        let base = self.parse_ident()?;
        if base == "address"
            && let Some((tok, end)) = self.peek_ident()
            && tok == "payable"
        {
            self.pos = end;
        }
        canonical_elementary_type(&base).map(TypeBase::Elementary)
    }
}

fn is_ascii_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn is_decimal(rest: &str) -> bool {
    !rest.is_empty() && !rest.starts_with('0') && rest.chars().all(|c| c.is_ascii_digit())
}

fn is_valid_int_width(rest: &str) -> bool {
    is_decimal(rest)
        && rest
            .parse::<u32>()
            .is_ok_and(|n| (8..=256).contains(&n) && n % 8 == 0)
}

fn is_valid_bytes_width(rest: &str) -> bool {
    is_decimal(rest) && rest.parse::<u32>().is_ok_and(|n| (1..=32).contains(&n))
}

/// Canonical name of an elementary type that solc can encode. User-defined names are rejected: they
/// never appear in a canonical signature and could not be declared faithfully. So are fixed-point
/// types, which solc does not implement.
fn canonical_elementary_type(base: &str) -> Option<String> {
    let canonical = match base {
        "uint" => "uint256",
        "int" => "int256",
        "address" | "bool" | "string" | "bytes" => base,
        _ if is_sized_elementary_type(base) => base,
        _ => return None,
    };
    Some(canonical.to_string())
}

fn is_sized_elementary_type(base: &str) -> bool {
    if let Some(width) = base.strip_prefix("bytes") {
        return is_valid_bytes_width(width);
    }
    base.strip_prefix("uint")
        .or_else(|| base.strip_prefix("int"))
        .is_some_and(is_valid_int_width)
}

fn is_fixed_point_type(word: &str) -> bool {
    word.strip_prefix("ufixed")
        .or_else(|| word.strip_prefix("fixed"))
        .and_then(|rest| rest.split_once('x'))
        .is_some_and(|(m, n)| {
            !m.is_empty()
                && !n.is_empty()
                && (m.chars().chain(n.chars())).all(|c| c.is_ascii_digit())
        })
}

/// Whether solc 0.8 tokenizes `word` as a keyword, so it can never be an identifier.
fn is_reserved_keyword(word: &str) -> bool {
    const RESERVED: &[&str] = &[
        "abstract",
        "address",
        "after",
        "alias",
        "anonymous",
        "apply",
        "as",
        "assembly",
        "auto",
        "bool",
        "break",
        "byte",
        "bytes",
        "calldata",
        "case",
        "catch",
        "constant",
        "constructor",
        "continue",
        "contract",
        "copyof",
        "days",
        "default",
        "define",
        "delete",
        "do",
        "else",
        "emit",
        "enum",
        "ether",
        "event",
        "external",
        "false",
        "final",
        "fixed",
        "for",
        "function",
        "gwei",
        "hex",
        "hours",
        "if",
        "immutable",
        "implements",
        "import",
        "in",
        "indexed",
        "inline",
        "int",
        "interface",
        "internal",
        "is",
        "let",
        "library",
        "macro",
        "mapping",
        "match",
        "memory",
        "minutes",
        "modifier",
        "mutable",
        "new",
        "null",
        "of",
        "override",
        "partial",
        "payable",
        "pragma",
        "private",
        "promise",
        "public",
        "pure",
        "reference",
        "relocatable",
        "return",
        "returns",
        "sealed",
        "seconds",
        "sizeof",
        "static",
        "storage",
        "string",
        "struct",
        "supports",
        "switch",
        "throw",
        "true",
        "try",
        "type",
        "typedef",
        "typeof",
        "ufixed",
        "uint",
        "unchecked",
        "unicode",
        "using",
        "var",
        "view",
        "virtual",
        "weeks",
        "wei",
        "while",
        "years",
    ];
    RESERVED.contains(&word) || is_sized_elementary_type(word) || is_fixed_point_type(word)
}
