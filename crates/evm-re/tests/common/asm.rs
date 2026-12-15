//! A small label-resolving EVM assembler for test fixtures.
//!
//! One instruction per line; `;` starts a comment. Mnemonics come from
//! `evm_re::opcode::decode_opcode`, so they always match the disassembler (case-insensitive).
//!
//! ```text
//! start:                 ; defines `start` at the current offset (emits nothing)
//! loop: JUMPDEST         ; a label may prefix an instruction
//! PUSH @loop             ; PUSH2 <offset of loop>
//! PUSH4 @loop            ; PUSHn <offset>, n bytes wide
//! PUSH1 0x04             ; PUSHn <hex>, left-padded to n bytes
//! PUSH 0x18160ddd        ; smallest PUSHn that holds the hex digits as written
//! .bytes 0xa264 6970     ; raw bytes
//! ```

use evm_re::opcode::decode_opcode;
use std::collections::HashMap;

enum Item {
    Bytes(Vec<u8>),
    PushLabel {
        width: usize,
        label: String,
        line: usize,
    },
}

/// Assemble `src` into bytecode, or return an error naming the offending line.
pub fn assemble(src: &str) -> Result<Vec<u8>, String> {
    let mnemonics: HashMap<&'static str, u8> = (0..=255u8)
        .map(decode_opcode)
        .filter(|op| op.name != "UNKNOWN")
        .map(|op| (op.name, op.byte))
        .collect();
    let mut items = Vec::new();
    let mut labels: HashMap<String, usize> = HashMap::new();
    let mut offset = 0usize;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let err = |msg: String| format!("asm line {line_no}: {msg}");
        let mut rest = raw_line.split(';').next().unwrap_or("").trim();
        while let Some((head, tail)) = rest.split_once(':') {
            let name = head.trim();
            if !is_label(name) {
                return Err(err(format!("invalid label name `{name}`")));
            }
            if labels.insert(name.to_string(), offset).is_some() {
                return Err(err(format!("duplicate label `{name}`")));
            }
            rest = tail.trim();
        }
        let mut tokens = rest.split_whitespace();
        let Some(word) = tokens.next() else {
            continue;
        };
        let args: Vec<&str> = tokens.collect();
        let upper = word.to_ascii_uppercase();

        let item = if upper == ".BYTES" {
            if args.is_empty() {
                return Err(err(".bytes needs at least one hex argument".into()));
            }
            let mut bytes = Vec::new();
            for a in &args {
                bytes.extend(parse_hex(a).map_err(err)?);
            }
            Item::Bytes(bytes)
        } else if let Some(width) = upper.strip_prefix("PUSH").filter(|_| upper != "PUSH0") {
            let [arg] = args[..] else {
                return Err(err(format!("{word} takes exactly one argument")));
            };
            let width = if width.is_empty() {
                None
            } else {
                match width.parse::<usize>() {
                    Ok(n @ 1..=32) => Some(n),
                    _ => return Err(err(format!("unknown mnemonic `{word}`"))),
                }
            };
            if let Some(label) = arg.strip_prefix('@') {
                Item::PushLabel {
                    width: width.unwrap_or(2),
                    label: label.to_string(),
                    line: line_no,
                }
            } else {
                let value = parse_hex(arg).map_err(err)?;
                let width = width.unwrap_or(value.len());
                if width > 32 {
                    return Err(err(format!(
                        "{arg} is {width} bytes; PUSH takes at most 32"
                    )));
                }
                let significant = &value[value.iter().take_while(|&&b| b == 0).count()..];
                if significant.len() > width {
                    return Err(err(format!("{arg} does not fit in PUSH{width}")));
                }
                let mut bytes = vec![0x5f + width as u8];
                bytes.resize(1 + width - significant.len(), 0);
                bytes.extend_from_slice(significant);
                Item::Bytes(bytes)
            }
        } else {
            let Some(&byte) = mnemonics.get(upper.as_str()) else {
                return Err(err(format!("unknown mnemonic `{word}`")));
            };
            if !args.is_empty() {
                return Err(err(format!("{word} takes no arguments")));
            }
            Item::Bytes(vec![byte])
        };
        offset += match &item {
            Item::Bytes(b) => b.len(),
            Item::PushLabel { width, .. } => 1 + width,
        };
        items.push(item);
    }

    let mut out = Vec::with_capacity(offset);
    for item in items {
        match item {
            Item::Bytes(b) => out.extend(b),
            Item::PushLabel { width, label, line } => {
                let Some(&target) = labels.get(&label) else {
                    return Err(format!("asm line {line}: undefined label `{label}`"));
                };
                let be = (target as u64).to_be_bytes();
                if width < 8 && target >> (8 * width) != 0 {
                    return Err(format!(
                        "asm line {line}: label `{label}` ({target}) does not fit in PUSH{width}"
                    ));
                }
                out.push(0x5f + width as u8);
                out.extend(std::iter::repeat_n(0, width.saturating_sub(8)));
                out.extend_from_slice(&be[8 - width.min(8)..]);
            }
        }
    }
    Ok(out)
}

fn is_label(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn parse_hex(token: &str) -> Result<Vec<u8>, String> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .ok_or_else(|| format!("expected 0x-prefixed hex, got `{token}`"))?;
    if digits.is_empty() {
        return Err(format!("empty hex literal `{token}`"));
    }
    let padded = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits.to_string()
    };
    hex::decode(&padded).map_err(|e| format!("bad hex `{token}`: {e}"))
}
