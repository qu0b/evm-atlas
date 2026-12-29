//! Reads the types of storage variables from the text of a skeleton, which is all that its reader sees.

use crate::abi::{AbiParam, words_of};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

/// The encoding of each value in a slot, by its place.
///
/// `.16` is byte 16 of the slot. A mapping has a `/key` and a `/value`, and a list an `/element`, whose
/// own words are counted from zero, as in `/value/element+2.16`. Whoever leaves out the types of a
/// layout writes the same with `value_places` in `py/evm_atlas/skeleton_storage.py`.
pub type Places = BTreeMap<String, String>;

const HEADING: &str = "    // --- Recovered Storage Slots ---";
const WORD: u64 = 32;
/// Values listed for one variable. Only an array of fixed length can have more, and its first ones say
/// what the others are.
const MAX_VALUES: usize = 1 << 14;

/// A value and where it is: the word, the place behind it, and the encoding.
type Value = (u64, String, String);

struct Member {
    word: u64,
    byte: u64,
    ty: String,
}

/// The structs that a skeleton declares, by name.
#[derive(Default)]
struct Structs(BTreeMap<String, Vec<Member>>);

/// The types that `skeleton` declares for the slots of the contract, by slot.
///
/// Anything in its list of variables that is not understood is an error. Otherwise a new way to declare
/// one would look like a type that nobody knows.
pub fn declared_types(skeleton: &str) -> Result<BTreeMap<String, Places>> {
    let mut declared: BTreeMap<String, Places> = BTreeMap::new();
    let mut structs = Structs::default();
    let mut open: Option<String> = None;
    let lines = skeleton.lines().skip_while(|line| *line != HEADING);
    for line in lines.take_while(|line| !line.is_empty()) {
        let code = line.split("//").next().unwrap_or_default().trim();
        // Slots that no layout reaches are constants.
        if code.is_empty() || code.starts_with("bytes32 internal constant ") {
            continue;
        }
        if code == "}" {
            open = None;
            continue;
        }
        if let Some(name) = code
            .strip_prefix("struct ")
            .and_then(|code| code.strip_suffix(" {"))
        {
            structs.0.insert(name.into(), Vec::new());
            open = Some(name.into());
            continue;
        }
        let unknown = || format!("no declaration of a variable: `{line}`");
        let (ty, name) = code
            .strip_suffix(';')
            .and_then(|code| code.rsplit_once(' '))
            .with_context(unknown)?;
        if name.starts_with("__gap_") {
            continue;
        }
        let (word, byte) = place_of(name).with_context(unknown)?;
        if let Some(members) = open.as_ref().and_then(|name| structs.0.get_mut(name)) {
            let ty = ty.to_string();
            members.push(Member { word, byte, ty });
            continue;
        }
        let ty = ty.strip_suffix(" internal").with_context(unknown)?;
        let mut values = Vec::new();
        structs
            .list(ty, word, byte, &mut values)
            .with_context(unknown)?;
        for (word, place, encoding) in values {
            let slot = declared.entry(format!("{word:#x}")).or_default();
            slot.insert(place, encoding);
        }
    }
    Ok(declared)
}

/// The word and the byte in a name such as `slot_1f_byte_20`, `mapping_slot_3`, or `word_2`.
fn place_of(name: &str) -> Option<(u64, u64)> {
    let name = name.strip_prefix("mapping_").unwrap_or(name);
    let place = name
        .strip_prefix("slot_")
        .or_else(|| name.strip_prefix("word_"))?;
    let (word, byte) = place.split_once("_byte_").unwrap_or((place, "0"));
    Some((u64::from_str_radix(word, 16).ok()?, byte.parse().ok()?))
}

/// The element type and the length of an array of fixed length.
fn fixed_array(ty: &str) -> Option<(&str, u64)> {
    let (element, length) = ty.strip_suffix(']')?.rsplit_once('[')?;
    Some((element, length.parse().ok()?))
}

/// How many elements of `size` bytes share a word, and the words of one that needs more.
fn packing(size: u64) -> (u64, u64) {
    ((WORD / size.max(1)).max(1), size.div_ceil(WORD))
}

impl Structs {
    /// The bytes of a variable. Those of a struct and of an array are whole words.
    fn size(&self, ty: &str) -> Result<u64> {
        if let Some((element, length)) = fixed_array(ty) {
            let (shared, words) = packing(self.size(element)?);
            let words = length.div_ceil(shared).saturating_mul(words);
            return Ok(words.saturating_mul(WORD));
        }
        if let Some(members) = self.0.get(ty) {
            let mut words = 1;
            for Member { word, ty, .. } in members {
                words = words.max(word.saturating_add(self.size(ty)?.div_ceil(WORD)));
            }
            return Ok(words.saturating_mul(WORD));
        }
        let digits = ty.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        Ok(match ty.strip_suffix(digits).unwrap_or(ty) {
            _ if ty.ends_with(')') || ty.ends_with("[]") => WORD,
            "string" | "bytes" if digits.is_empty() => WORD,
            "bool" => 1,
            "address" => 20,
            "bytes" => digits.parse()?,
            "uint" | "int" => digits.parse::<u64>()? / 8,
            _ => bail!("the size of `{ty}` is not known"),
        })
    }

    /// List each value inside of a variable of type `ty` that starts at `byte` of `word`.
    fn list(&self, ty: &str, word: u64, byte: u64, values: &mut Vec<Value>) -> Result<()> {
        if values.len() >= MAX_VALUES {
            return Ok(());
        }
        if let Some(element) = ty.strip_suffix("[]") {
            return self.list_behind(element, word, "/element", values);
        }
        if let Some((element, length)) = fixed_array(ty) {
            let size = self.size(element)?;
            let (shared, words) = packing(size);
            for n in 0..length.min(MAX_VALUES as u64) {
                let word = word.saturating_add((n / shared).saturating_mul(words));
                self.list(element, word, n % shared * size, values)?;
            }
            return Ok(());
        }
        if let Some(types) = ty.strip_prefix("mapping(") {
            let types = types.strip_suffix(')').and_then(|t| t.split_once(" => "));
            let (key, value) = types.with_context(|| format!("no mapping: `{ty}`"))?;
            values.push((word, "/key".into(), encoding(key)));
            return self.list_behind(value, word, "/value", values);
        }
        if let Some(members) = self.0.get(ty) {
            for member in members {
                let word = word.saturating_add(member.word);
                self.list(&member.ty, word, member.byte, values)?;
            }
            return Ok(());
        }
        self.size(ty)?;
        let place = if byte > 0 {
            format!(".{byte}")
        } else {
            String::new()
        };
        values.push((word, place, encoding(ty)));
        Ok(())
    }

    /// List the values of type `ty` that `step` leads to from `word`.
    fn list_behind(&self, ty: &str, word: u64, step: &str, values: &mut Vec<Value>) -> Result<()> {
        let mut behind = Vec::new();
        self.list(ty, 0, 0, &mut behind)?;
        for (at, place, encoding) in behind {
            let at = if at > 0 {
                format!("+{at}")
            } else {
                String::new()
            };
            values.push((word, format!("{step}{at}{place}"), encoding));
        }
        Ok(())
    }
}

fn encoding(ty: &str) -> String {
    words_of(&[AbiParam {
        abi_type: ty.into(),
        components: Vec::new(),
    }])
    .concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    /// Declarations as a skeleton has them, and what is where according to solc's layout of them.
    #[derive(Deserialize)]
    struct Table {
        declarations: Vec<String>,
        places: BTreeMap<String, Places>,
    }

    fn declared(lines: &[impl AsRef<str>]) -> Result<BTreeMap<String, Places>> {
        let lines: Vec<_> = lines.iter().map(AsRef::as_ref).collect();
        let before = "contract C {\n    uint256 internal slot_ff;";
        let behind = "    function f() external {}\n}";
        declared_types(&format!(
            "{before}\n{HEADING}\n{}\n\n{behind}",
            lines.join("\n")
        ))
    }

    /// The Python tests compare the same places with the layout.
    #[test]
    fn values_are_where_solc_puts_them() {
        let table: Table =
            serde_json::from_str(include_str!("../tests/declared_types.json")).unwrap();
        assert_eq!(declared(&table.declarations).unwrap(), table.places);
    }

    #[test]
    fn a_skeleton_without_variables_declares_nothing() {
        assert!(declared_types("contract C {\n}").unwrap().is_empty());
        assert!(declared(&[""; 0]).unwrap().is_empty());
    }

    #[test]
    fn what_is_not_understood_is_an_error() {
        for line in [
            "    uint256 internal total;",
            "    uint256 public slot_1;",
            "    uint256 internal slot_1",
            "    uint256 internal slot_xyz;",
            "    uint256 internal slot_1_byte_;",
            "    Unknown internal slot_1;",
            "    uint internal slot_1;",
            "    Unknown[2] internal slot_1;",
            "    mapping(address) internal mapping_slot_1;",
            "    mapping(address => Unknown) internal mapping_slot_1;",
            "    enum Phase { A }",
        ] {
            let error = declared(&[line]).expect_err(line);
            assert!(format!("{error:#}").contains(line), "{line}: {error:#}");
        }
    }

    /// Lengths come from the bytecode.
    #[test]
    fn long_arrays_end() {
        let long = u64::MAX;
        for line in [
            format!("    uint8[{long}][{long}][] internal slot_1;"),
            format!("    uint256[{long}][{long}] internal slot_ffffffffffffffff;"),
            format!("    mapping(bool => bool[{long}][{long}])[{long}] internal mapping_slot_0;"),
        ] {
            let found = declared(&[&line]).unwrap();
            let count: usize = found.values().map(BTreeMap::len).sum();
            assert!((1..=2 * MAX_VALUES).contains(&count), "{line}: {count}");
        }
    }

    /// The place behind a long array is still a number, whatever contains the array.
    #[test]
    fn sizes_of_long_arrays_end_as_well() {
        let long = u64::MAX;
        for ty in [
            format!("bool[{long}]"),
            format!("uint256[{long}]"),
            format!("bool[{long}][{long}]"),
        ] {
            let record = format!("    struct Record {{\n        {ty} word_1;\n    }}");
            let lines = [record, "    Record[2] internal slot_1;".into()];
            let found = declared(&lines).unwrap();
            assert_eq!(
                found["0x2"].len(),
                if ty.starts_with("bool") { 32 } else { 1 }
            );
            let nested = format!("    {ty}[2][2] internal slot_1;");
            assert!(declared(&[nested]).unwrap().contains_key("0x1"), "{ty}");
        }
    }
}
