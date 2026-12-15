//! Solidity skeleton emission for reverse-engineered contracts.
//!
//! The public entrypoint [`emit_solidity_skeleton`] is split across focused submodules:
//! - [`header`]: SPDX + NatSpec metadata/proxy header and contract name
//! - [`storage`]: flat and mapping storage slot declarations
//! - [`events`]: resolved and unresolved event topic declarations
//! - [`functions`]: resolved and unresolved external function stubs + fallback

mod events;
mod functions;
mod header;
mod storage;

use crate::ContractAnalysis;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Emit a Solidity-like reverse-engineered interface & storage skeleton for a contract.
/// `fn_names` maps `0x12345678` -> candidate signature (e.g. `transfer(address,uint256)`).
/// `ev_names` maps `0x<64-hex>` -> candidate event signature (e.g. `Transfer(address,address,uint256)`).
///
/// Candidate signatures may come from untrusted external 4-byte/event databases, so they are
/// parsed and re-rendered as canonical Solidity declarations instead of being interpolated raw.
pub fn emit_solidity_skeleton(
    analysis: &ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
    ev_names: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// SPDX-License-Identifier: UNLICENSED");
    let _ = writeln!(out, "pragma solidity ^0.8.0;");
    let _ = writeln!(out);
    header::write_header(&mut out, analysis);
    let _ = writeln!(
        out,
        "contract Contract_{} {{",
        header::contract_short_hash(&analysis.codehash)
    );

    storage::write_storage(&mut out, analysis);
    events::write_events(&mut out, analysis, ev_names);
    functions::write_functions(&mut out, analysis, fn_names);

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

/// Parse a candidate function/event signature and re-render it as a canonical Solidity declaration.
///
/// Accepts canonical ABI type lists, optional `tuple(...)` prefixes, optional parameter names,
/// data-location/indexed annotations (which are stripped and re-added according to `kind`), and
/// arbitrary ASCII whitespace. Anything that is not a well-formed Solidity type list is rejected
/// (`None`) rather than interpolated into the emitted source.
pub(crate) fn parse_signature(raw: &str, kind: SigKind) -> Option<ParsedSig> {
    // Bound parser work and recursion so hostile signature-database entries cannot cause
    // pathological allocations or stack exhaustion.
    if raw.len() > 8192 {
        return None;
    }
    let mut parser = Parser::new(raw);
    parser.skip_ws();
    let first = parser.parse_ident()?;
    let name = if (kind == SigKind::Function && first == "function")
        || (kind == SigKind::Event && first == "event")
    {
        parser.parse_ident()?
    } else {
        first
    };
    if is_reserved_keyword(&name) {
        return None;
    }
    parser.expect_char('(')?;
    let params = parser.parse_params(kind)?;
    parser.expect_char(')')?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return None;
    }

    let mut canonical_types = Vec::with_capacity(params.len());
    let mut rendered_params = Vec::with_capacity(params.len());
    for param in params {
        if kind == SigKind::Function && param.needs_location {
            rendered_params.push(format!("{} calldata", param.ty));
        } else {
            rendered_params.push(param.ty.clone());
        }
        canonical_types.push(param.ty);
    }
    let canonical_args = canonical_types.join(",");
    let rendered_args = rendered_params.join(",");
    Some(ParsedSig {
        canonical: format!("{name}({canonical_args})"),
        declaration: format!("{name}({rendered_args})"),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigKind {
    Function,
    Event,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSig {
    /// Canonical ABI signature (`name(type,type)`, no data locations).
    pub(crate) canonical: String,
    /// Solidity declaration name+params (`name(type calldata,type)` for functions).
    pub(crate) declaration: String,
}

struct ParsedType {
    ty: String,
    needs_location: bool,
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

    fn parse_params(&mut self, kind: SigKind) -> Option<Vec<ParsedType>> {
        let mut params = Vec::new();
        self.skip_ws();
        if self.peek() == Some(')') {
            return Some(params);
        }
        loop {
            self.skip_ws();
            let ty = self.parse_type()?;

            // Strip accepted data-location/indexed annotations and an optional parameter name.
            while let Some((tok, end)) = self.peek_ident() {
                match tok.as_str() {
                    "memory" | "calldata" | "storage" => {
                        self.pos = end;
                    }
                    "indexed" if kind == SigKind::Event => {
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
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(')') {
                        return None;
                    }
                }
                Some(')') => return Some(params),
                _ => return None,
            }
        }
    }

    fn parse_type(&mut self) -> Option<ParsedType> {
        self.skip_ws();
        let ParsedType {
            mut ty,
            mut needs_location,
        } = if self.peek() == Some('(') {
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
            if !digits.is_empty() && (digits.len() > 78 || digits.starts_with('0')) {
                return None;
            }
            ty.push('[');
            ty.push_str(&digits);
            ty.push(']');
            needs_location = true;
        }

        Some(ParsedType { ty, needs_location })
    }

    fn parse_tuple(&mut self) -> Option<ParsedType> {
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
            components.push(component.ty);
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
        Some(ParsedType {
            ty: format!("({})", components.join(",")),
            needs_location: true,
        })
    }

    fn parse_named_base(&mut self) -> Option<ParsedType> {
        let base = self.parse_ident()?;
        if base == "address" {
            let save = self.pos;
            self.skip_ws();
            if let Some((tok, end)) = self.peek_ident()
                && tok == "payable"
            {
                self.pos = end;
            } else {
                self.pos = save;
            }
        } else if is_reserved_keyword(&base) && !is_elementary_type(&base) {
            return None;
        }
        let needs_location = base_type_needs_location(&base)?;
        Some(ParsedType {
            ty: base,
            needs_location,
        })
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

fn is_elementary_type(base: &str) -> bool {
    matches!(
        base,
        "address" | "bool" | "string" | "bytes" | "byte" | "uint" | "int" | "fixed" | "ufixed"
    ) || base
        .strip_prefix("uint")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        || base
            .strip_prefix("int")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        || base
            .strip_prefix("bytes")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn base_type_needs_location(base: &str) -> Option<bool> {
    if matches!(
        base,
        "address" | "bool" | "byte" | "uint" | "int" | "fixed" | "ufixed"
    ) {
        return Some(false);
    }
    if matches!(base, "string" | "bytes") {
        return Some(true);
    }
    if let Some(rest) = base.strip_prefix("bytes")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return is_valid_bytes_width(rest).then_some(false);
    }
    if let Some(rest) = base.strip_prefix("uint")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return is_valid_int_width(rest).then_some(false);
    }
    if let Some(rest) = base.strip_prefix("int")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return is_valid_int_width(rest).then_some(false);
    }
    if is_reserved_keyword(base) {
        return None;
    }
    // Custom struct/contract/enum/UDVT type name; keep bare (data location depends on the
    // concrete definition, which is not available in a skeleton).
    Some(false)
}

fn is_reserved_keyword(word: &str) -> bool {
    const RESERVED: &[&str] = &[
        "abstract",
        "address",
        "anonymous",
        "as",
        "assembly",
        "bool",
        "break",
        "byte",
        "bytes",
        "calldata",
        "catch",
        "constant",
        "constructor",
        "continue",
        "contract",
        "delete",
        "do",
        "else",
        "emit",
        "enum",
        "error",
        "event",
        "external",
        "fallback",
        "false",
        "fixed",
        "for",
        "function",
        "hex",
        "if",
        "immutable",
        "import",
        "indexed",
        "interface",
        "internal",
        "int",
        "is",
        "library",
        "mapping",
        "memory",
        "modifier",
        "new",
        "override",
        "payable",
        "pragma",
        "private",
        "public",
        "pure",
        "receive",
        "return",
        "returns",
        "revert",
        "storage",
        "string",
        "struct",
        "true",
        "try",
        "tuple",
        "type",
        "ufixed",
        "uint",
        "unchecked",
        "using",
        "view",
        "virtual",
        "while",
    ];
    RESERVED.contains(&word)
}
