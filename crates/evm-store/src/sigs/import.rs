//! Bulk import of signature texts, one per line, into `sigs.redb`.
//!
//! Only the text is taken from the input. Its hash is computed here, so a wrong or hostile source
//! cannot put a name under a selector that the name does not have.

use super::{
    FN_TABLE, Placement, entry_count, has_other_spellings, merge_entry, replace::replace,
    table_key_candidates,
};
use anyhow::{Context, Result, bail};
use std::io::{BufRead, Read};
use std::path::Path;
use std::time::Duration;
use tiny_keccak::{Hasher, Keccak};

/// A good `lock_wait` for [`import_signatures`]. Importing a public collection takes up to a minute,
/// so an import that finds others at work has to wait much longer than a reader.
pub const IMPORT_LOCK_WAIT: Duration = Duration::from_secs(600);
/// Longest signature that is imported. The skeleton emitter ignores longer ones.
pub const MAX_SIGNATURE_LEN: usize = 8192;
/// Deepest tuple nesting that is imported, the same limit as in the skeleton emitter.
const MAX_TUPLE_DEPTH: usize = 32;
const MAX_REJECTED_EXAMPLES: usize = 5;
const MAX_EXAMPLE_CHARS: usize = 80;

/// What [`import_signatures`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Non-empty input lines.
    pub lines: u64,
    /// Lines that are not a canonical signature.
    pub rejected: u64,
    /// The beginning of the first few rejected lines.
    pub rejected_examples: Vec<String>,
    /// Signatures that the database did not have before.
    pub added: u64,
    /// Selectors with at least one signature after the import.
    pub selectors: usize,
}

/// Add the signatures in `input`, one per line, to the database at `path`, creating it if needed.
///
/// Functions, custom errors, and events can be mixed: all are stored under the first 4 bytes of
/// their hash, where [`super::SigLookup`] finds them. Lines that [`is_canonical_signature`] refuses
/// are counted and skipped. Input order is the order of the candidates for one selector.
///
/// The input is read completely before the database is opened. Processes that read the database are
/// not disturbed: the import changes a copy, which then takes the place of the file. If another
/// process is writing, this waits for it, up to `lock_wait` for each kind of writer. If another
/// process creates the database during the import, this fails and leaves that database alone.
pub fn import_signatures(
    path: &Path,
    input: impl BufRead,
    placement: Placement,
    lock_wait: Duration,
) -> Result<ImportReport> {
    let (staged, mut report) = Staged::read(input)?;
    if staged.entries.is_empty() {
        let examples = match &report.rejected_examples[..] {
            [] => String::new(),
            lines => format!(
                ", such as {lines:?}. A signature has no spaces, no names of parameters, and no \
                 short types: \"transfer(address,uint256)\""
            ),
        };
        bail!(
            "no signatures to import: {} lines, {} rejected{examples}",
            report.lines,
            report.rejected
        );
    }
    let (added, selectors) = replace(path, lock_wait, |db| {
        let transaction = db.begin_write()?;
        let mut added = 0;
        {
            let mut table = transaction.open_table(FN_TABLE)?;
            // Trying every spelling of every key would take most of the time.
            let other_spellings = has_other_spellings(&table)?;
            for group in staged.entries.chunk_by(|a, b| a.selector == b.selector) {
                let texts = group.iter().map(|entry| staged.text(entry));
                let mut keys = vec![format!("{:08x}", group[0].selector)];
                if other_spellings {
                    keys = table_key_candidates(&keys[0]);
                }
                added += merge_entry(&mut table, &keys, texts, placement)? as u64;
            }
        }
        transaction.commit()?;
        Ok((added, entry_count(&db.begin_read()?, FN_TABLE)?))
    })?;
    report.added = added;
    report.selectors = selectors;
    Ok(report)
}

/// Accepted signatures in memory. Public collections have more than 10 million, so the texts share
/// one buffer.
#[derive(Default)]
struct Staged {
    texts: String,
    /// Sorted by selector, then by input order.
    entries: Vec<Entry>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    selector: u32,
    start: usize,
    len: u16,
}

impl Staged {
    fn read(mut input: impl BufRead) -> Result<(Self, ImportReport)> {
        let mut staged = Self::default();
        let mut report = ImportReport::default();
        let mut line = Vec::new();
        while read_line(&mut input, &mut line).context("failed to read signatures")? {
            let raw = line.trim_ascii();
            if raw.is_empty() {
                continue;
            }
            report.lines += 1;
            match std::str::from_utf8(raw) {
                Ok(text) if is_canonical_signature(text) => staged.push(text),
                _ => {
                    report.rejected += 1;
                    if report.rejected_examples.len() < MAX_REJECTED_EXAMPLES {
                        let text = String::from_utf8_lossy(raw);
                        let start = text.chars().take(MAX_EXAMPLE_CHARS).collect();
                        report.rejected_examples.push(start);
                    }
                }
            }
        }
        staged.entries.sort_unstable();
        Ok((staged, report))
    }

    /// `text` must be a canonical signature, which also bounds its length.
    fn push(&mut self, text: &str) {
        let mut hasher = Keccak::v256();
        hasher.update(text.as_bytes());
        let mut hash = [0; 32];
        hasher.finalize(&mut hash);
        self.entries.push(Entry {
            selector: u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]),
            start: self.texts.len(),
            len: text.len() as u16,
        });
        self.texts.push_str(text);
    }

    fn text(&self, entry: &Entry) -> &str {
        &self.texts[entry.start..entry.start + usize::from(entry.len)]
    }
}

/// Read the next line into `line`. Only the beginning of an overlong line is kept, enough to show
/// that it is too long. Returns `false` at the end of the input.
fn read_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> std::io::Result<bool> {
    const LIMIT: usize = 2 * MAX_SIGNATURE_LEN;
    line.clear();
    let read = input.by_ref().take(LIMIT as u64).read_until(b'\n', line)?;
    if read == LIMIT && line.last() != Some(&b'\n') {
        input.skip_until(b'\n')?;
    }
    Ok(read > 0)
}

/// Whether `text` is exactly what a compiler hashes for a selector or an event topic: a name and
/// canonical ABI types, without spaces, parameter names, or aliases such as `uint`.
///
/// Library functions that take storage pointers, enums, or structs by name are not covered.
pub fn is_canonical_signature(text: &str) -> bool {
    let Some(open) = text.find('(').filter(|_| text.len() <= MAX_SIGNATURE_LEN) else {
        return false;
    };
    let (name, parameters) = text.split_at(open);
    is_identifier(name) && (parameters == "()" || after_tuple(parameters, 0) == Some(""))
}

fn is_identifier(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Parse `(type,type,...)` with at least one type at the start of `text` and return what follows.
fn after_tuple(text: &str, depth: usize) -> Option<&str> {
    if depth > MAX_TUPLE_DEPTH {
        return None;
    }
    let mut rest = text.strip_prefix('(')?;
    loop {
        rest = after_type(rest, depth)?;
        match rest.strip_prefix(',') {
            Some(next) => rest = next,
            None => return rest.strip_prefix(')'),
        }
    }
}

fn after_type(text: &str, depth: usize) -> Option<&str> {
    let mut rest = if text.starts_with('(') {
        after_tuple(text, depth + 1)?
    } else {
        let end = text.find(|c: char| !c.is_ascii_alphanumeric())?;
        let (word, rest) = text.split_at(end);
        is_elementary_type(word).then_some(rest)?
    };
    while let Some(dimension) = rest.strip_prefix('[') {
        let (len, next) = dimension.split_once(']')?;
        if !len.is_empty() && decimal(len).is_none_or(|len| len == 0) {
            return None;
        }
        rest = next;
    }
    Some(rest)
}

fn is_elementary_type(word: &str) -> bool {
    let bits = |digits| decimal(digits).is_some_and(|n| (8..=256).contains(&n) && n % 8 == 0);
    if matches!(word, "address" | "bool" | "string" | "bytes" | "function") {
        return true;
    }
    if let Some(size) = word.strip_prefix("bytes") {
        return decimal(size).is_some_and(|n| (1..=32).contains(&n));
    }
    let signed = word.strip_prefix('u').unwrap_or(word);
    if let Some(size) = signed.strip_prefix("fixed") {
        return size
            .split_once('x')
            .is_some_and(|(m, n)| bits(m) && decimal(n).is_some_and(|n| n <= 80));
    }
    signed.strip_prefix("int").is_some_and(bits)
}

/// A decimal number without sign or leading zeros. Array lengths can be as large as 2^256, but no
/// function with more than 2^128 elements in a parameter can be called.
fn decimal(digits: &str) -> Option<u128> {
    let canonical = digits == "0" || !digits.starts_with(['0', '+']);
    canonical.then(|| digits.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_signatures_are_accepted() {
        for text in [
            "a()",
            "_()",
            "$pay_2(address)",
            "transfer(address,uint256)",
            "f(int8,uint8,int256,bytes1,bytes32,bytes,string,bool,function)",
            "f(fixed168x10,ufixed128x18,fixed8x0,ufixed256x80)",
            "f(uint256[],uint256[3],uint256[][2][],uint256[340282366920938463463374607431768211455])",
            "f((address,(uint256,bytes)[])[4],string)",
            "f(((((bool)))))",
        ] {
            assert!(is_canonical_signature(text), "{text}");
        }
    }

    #[test]
    fn anything_a_compiler_would_not_hash_is_refused() {
        for text in [
            "",
            "(",
            ")",
            "()",
            "(address)",
            "f",
            "f(",
            "f)",
            "f(address",
            "f(address))",
            "f(address)(bool)",
            "f(address);",
            "f(address) ",
            " f(address)",
            "f (address)",
            "f(address, uint256)",
            "f(address\r)",
            "f(address\ta)",
            "f(address a)",
            "f(address,)",
            "f(,address)",
            "f(,)",
            "f(())",
            "f((),bool)",
            "f(tuple(bool))",
            "2f(address)",
            "f-g(address)",
            "f\u{e9}(address)",
            "f(\u{e9})",
            "f(uint)",
            "f(int[])",
            "f(byte)",
            "f(uint7)",
            "f(uint0)",
            "f(uint08)",
            "f(uint264)",
            "f(uint+8)",
            "f(uuint8)",
            "f(ubool)",
            "f(bytes0)",
            "f(bytes33)",
            "f(bytes01)",
            "f(fixed)",
            "f(fixed128)",
            "f(fixed128x)",
            "f(fixed128x81)",
            "f(fixed12x8)",
            "f(address payable)",
            "f(Lib.Data storage)",
            "f(uint256[0])",
            "f(uint256[01])",
            "f(uint256[-1])",
            "f(uint256[+1])",
            "f(uint256[1)",
            "f(uint256])",
            "f([])",
            "f(a)\n    function injected() external {}\n//",
            "f()*/; function injected() external {}",
        ] {
            assert!(!is_canonical_signature(text), "{text:?}");
        }
    }

    /// Cutting a valid signature anywhere, or changing one byte, must never panic, and a cut one is
    /// never valid because the closing parenthesis is missing.
    #[test]
    fn damaged_signatures_do_not_panic() {
        let text = "f((address,(uint256,bytes)[])[4],fixed168x10,string)";
        for at in 0..text.len() {
            assert!(!is_canonical_signature(&text[..at]));
            for byte in 0..128 {
                let mut damaged = text.as_bytes().to_vec();
                damaged[at] = byte;
                is_canonical_signature(std::str::from_utf8(&damaged).unwrap());
            }
        }
    }

    #[test]
    fn length_and_nesting_are_limited() {
        let nested = |depth: usize| format!("f({}bool{})", "(".repeat(depth), ")".repeat(depth));
        assert!(is_canonical_signature(&nested(MAX_TUPLE_DEPTH)));
        assert!(!is_canonical_signature(&nested(MAX_TUPLE_DEPTH + 1)));
        assert!(!is_canonical_signature(&nested(MAX_SIGNATURE_LEN / 2 - 4)));

        let sized = |len: usize| format!("{}()", "a".repeat(len - 2));
        assert!(is_canonical_signature(&sized(MAX_SIGNATURE_LEN)));
        assert!(!is_canonical_signature(&sized(MAX_SIGNATURE_LEN + 1)));
    }

    #[test]
    fn overlong_lines_do_not_affect_their_neighbours() {
        for len in [
            2 * MAX_SIGNATURE_LEN - 1,
            2 * MAX_SIGNATURE_LEN,
            2 * MAX_SIGNATURE_LEN + 1,
            1_000_000,
        ] {
            let input = format!("first()\n{}\nlast()\n", "x".repeat(len));
            let (staged, report) = Staged::read(input.as_bytes()).unwrap();
            let mut texts: Vec<&str> = staged.entries.iter().map(|e| staged.text(e)).collect();
            texts.sort_unstable();
            assert_eq!(texts, ["first()", "last()"], "{len}");
            assert_eq!((report.lines, report.rejected), (3, 1), "{len}");
            assert_eq!(report.rejected_examples, ["x".repeat(MAX_EXAMPLE_CHARS)]);
        }
    }
}
