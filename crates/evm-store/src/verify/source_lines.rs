//! Which line of the sources an instruction comes from, as solc says it.
//!
//! Like the rest of a comparison, this is only shown to the author of a source. No tier depends on it.

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

/// Most characters of a line that a [`SourceLine`] shows. A file can be a single line.
const MAX_SHOWN: usize = 120;

/// A place in one of the sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLine {
    pub file: String,
    /// Both start at 1, as in the messages of compilers. The column counts characters.
    pub line: usize,
    pub column: usize,
    /// The line without the white space around it. If it is long, what is at the column.
    pub text: String,
}

/// Where the compiler says that each instruction comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SourceMap {
    files: Vec<String>,
    /// For each instruction the file, as a position in `files`, and the bytes of it. None for code that
    /// the compiler adds, such as the one that reads arguments.
    instructions: Vec<Option<(usize, Range<usize>)>>,
}

impl SourceMap {
    /// Read `s:l:f:j:m;..`, one entry for each instruction: start, length, and the number of the file. A
    /// field that is empty or missing is the same as in the entry before.
    pub(super) fn read(map: &Value, sources: &Value) -> Option<Self> {
        let (mut files, mut by_id) = (Vec::new(), HashMap::new());
        for (name, source) in sources.as_object()? {
            by_id.insert(source["id"].as_u64()?, files.len());
            files.push(name.clone());
        }
        // Before the first entry, nothing is known. Later, -1 stands for that.
        let mut last: [Option<u64>; 3] = [None; 3];
        let entries = map.as_str().filter(|map| !map.is_empty())?.split(';');
        let instructions = entries.map(|entry| {
            for (field, last) in entry.split(':').zip(&mut last) {
                if !field.is_empty() {
                    *last = field.parse().ok();
                }
            }
            let [start, len, id] = last;
            let start = usize::try_from(start?).ok()?;
            let end = start.checked_add(usize::try_from(len?).ok()?)?;
            Some((*by_id.get(&id?)?, start..end))
        });
        Some(Self {
            instructions: instructions.collect(),
            files,
        })
    }

    /// Where these instructions come from: the first one from within a line, or else the first one that
    /// comes from a source at all. What belongs to a whole function or contract says less.
    pub(super) fn line(
        &self,
        instructions: Range<usize>,
        sources: &BTreeMap<String, String>,
    ) -> Option<SourceLine> {
        let end = instructions.end.min(self.instructions.len());
        let instructions = self.instructions.get(instructions.start..end)?;
        let known = |(file, range): &(usize, Range<usize>)| {
            let file = &self.files[*file];
            let text = sources.get(file)?;
            // The compiler counts bytes. A range that is not in the file is none.
            let part = text.get(range.clone())?;
            Some((file, range.start, text, part))
        };
        let mut first = None;
        for (file, start, text, part) in instructions.iter().flatten().filter_map(known) {
            let is_within_line = !part.contains('\n');
            if first.is_none() || is_within_line {
                first = Some((file, start, text));
            }
            if is_within_line {
                break;
            }
        }
        let (file, start, text) = first?;
        let before = &text[..start];
        let line_start = before.rfind('\n').map_or(0, |end| end + 1);
        let line = &text[line_start..];
        let line = line.split('\n').next().unwrap_or(line);
        let is_long = line.trim().chars().nth(MAX_SHOWN).is_some();
        let shown = if is_long { &text[start..] } else { line.trim() };
        let shown = shown.split('\n').next().unwrap_or(shown);
        Some(SourceLine {
            file: file.clone(),
            line: before.matches('\n').count() + 1,
            column: text[line_start..start].chars().count() + 1,
            text: shown.chars().take(MAX_SHOWN).collect(),
        })
    }
}

#[cfg(test)]
#[path = "source_lines_tests.rs"]
mod tests;
