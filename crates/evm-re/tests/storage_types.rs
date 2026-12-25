//! Types of storage variables read from the code that accesses them.
//!
//! `fixtures/storage_types/matrix.txt` holds runtimes compiled from the sources next to it. Types that
//! have the same accesses share one name: `uint256` for `int256` and `bytes32`, `string` for `bytes`.

use evm_re::analyze_bytecode;
use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code};
use evm_re::ir::{StorageAccessKind, StorageSlotSummary};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/storage_types/matrix.txt");

/// Contract, compiler, and runtime.
fn rows() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#')))
        .map(|line| {
            let fields: Vec<&str> = line.split('|').collect();
            let [contract, compiler, runtime] = fields[..] else {
                panic!("malformed row: {line:.80}");
            };
            (
                contract,
                compiler,
                hex::decode(runtime).expect("hex runtime"),
            )
        })
        .collect()
}

fn skeleton(code: &[u8]) -> String {
    let none = BTreeMap::new();
    emit_solidity_skeleton_with_code(code, &analyze_bytecode(code).0, &none, &none)
}

/// The declarations of the storage section without comments, one per line and struct member.
fn declared(code: &[u8]) -> Vec<String> {
    declarations(&skeleton(code))
}

fn declarations(skeleton: &str) -> Vec<String> {
    (skeleton.lines().map(str::trim))
        .skip_while(|line| *line != "// --- Recovered Storage Slots ---")
        .take_while(|line| !line.is_empty())
        .map(|line| line.split("//").next().unwrap().trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

const VARIABLES: &[&str] = &[
    "struct Slot_a_Value {",
    "address word_0;",
    "uint96 word_0_byte_20;",
    "uint256 word_1;",
    "bool word_2;",
    "}",
    "struct Slot_b_Value {",
    "address word_0;",
    "uint96 word_0_byte_20;",
    "uint256 word_1;",
    "bool word_2;",
    "}",
    "address internal slot_0;",
    "bool internal slot_0_byte_20;",
    "uint64 internal slot_0_byte_21;",
    "string internal slot_1;",
    "string internal slot_2;",
    "uint256 internal slot_3;",
    "int24 internal slot_4;",
    "bytes4 internal slot_4_byte_3;",
    "address[] internal slot_5;",
    "mapping(address => uint256) internal mapping_slot_6;",
    "mapping(address => mapping(address => uint256)) internal mapping_slot_7;",
    "mapping(address => bool) internal mapping_slot_8;",
    "mapping(string => address) internal mapping_slot_9;",
    "mapping(uint256 => Slot_a_Value) internal mapping_slot_a;",
    "Slot_b_Value[] internal slot_b;",
    "uint16[] internal slot_c;",
    "mapping(int24 => mapping(bytes4 => uint8)) internal mapping_slot_d;",
    "mapping(bool => address[]) internal mapping_slot_e;",
];

/// Whole words that are masked, tested, and shifted like something narrower.
const LOOKALIKES: &[&str] = &[
    "uint256 internal slot_0;",
    "uint256 internal slot_1;",
    "uint256 internal slot_2;",
    "uint256 internal slot_3;",
    "uint256 internal slot_4;",
    "uint256 internal slot_5;",
    "mapping(uint256 => uint256) internal mapping_slot_6;",
    "mapping(uint256 => uint256) internal mapping_slot_7;",
    "uint256[] internal slot_8;",
    // The first element of a fixed array looks like a variable of its own.
    "uint256 internal slot_9;",
];

/// The declarations if the analysis finds exactly the slots in `expected`, whose names tell them. How
/// many it finds in fact is not the subject here.
fn declared_for(code: &[u8], expected: &[&str]) -> Vec<String> {
    let mut analysis = analyze_bytecode(code).0;
    let names = expected
        .iter()
        .filter_map(|line| line.split_once(" internal "));
    let slots: BTreeMap<&str, bool> = names
        .filter(|(_, name)| !name.contains("_byte_"))
        .map(|(_, name)| {
            let digits = name.rsplit('_').next().unwrap().trim_end_matches(';');
            (digits, name.starts_with("mapping_"))
        })
        .collect();
    analysis.symbolic.storage_slots = (slots.into_iter())
        .map(|(digits, is_mapping)| StorageSlotSummary {
            slot: format!("0x{digits}"),
            access: StorageAccessKind::ReadWrite,
            is_mapping,
        })
        .collect();
    let none = BTreeMap::new();
    declarations(&emit_solidity_skeleton_with_code(
        code, &analysis, &none, &none,
    ))
}

#[test]
fn compiled_variables_have_their_declared_types() {
    let rows = rows();
    assert_eq!(rows.len(), 24);
    for (contract, compiler, code) in rows {
        let expected = match contract {
            "Variables" => VARIABLES,
            _ => LOOKALIKES,
        };
        let found = declared_for(&code, expected);
        assert_eq!(found, expected, "{contract} ({compiler})");
    }
}

/// Hex and `@name` (pushes the address of a label) and `name:` (a `JUMPDEST`).
fn asm(source: &str) -> Vec<u8> {
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut uses = Vec::new();
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len() as u16);
            code.push(0x5b);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&labels[name].to_be_bytes());
    }
    code
}

/// The declarations for a contract in the manner of solc, without metadata, whose only function runs
/// `body`.
fn storage(body: &str) -> String {
    let code = asm(&format!(
        "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 @f 57 5f5ffd f: {body} 00"
    ));
    declared(&code).join(" ")
}

/// `2**160 - 1`, and using a value as a number.
const ADDRESS: &str = "6001 6001 60a0 1b 03";
const USE: &str = "33 14 5f 52";

#[test]
fn a_mask_shows_place_and_size() {
    for (body, expected) in [
        (
            format!("5f54 {ADDRESS} 16 {USE}"),
            "address internal slot_0;",
        ),
        // The unread bytes in front keep the variable at its place.
        (
            format!("5f54 6008 1c 63ffffffff 16 {USE}"),
            "uint8 private __gap_0_0; uint32 internal slot_0_byte_1;",
        ),
        // Truth is a `bool` only if the byte is never a number.
        (
            "5f54 60ff 16 15 @g 57 00 g:".to_string(),
            "bool internal slot_0;",
        ),
        (
            format!("5f54 60ff 16 80 {USE} 15 @g 57 00 g:"),
            "uint8 internal slot_0;",
        ),
        // Kept apart from the rest of the slot by a write.
        (
            format!("5f54 {ADDRESS} 19 16 33 17 5f55"),
            "address internal slot_0;",
        ),
        // Not masks of a type.
        (format!("5f54 600f 16 {USE}"), "uint256 internal slot_0;"),
        (format!("5f54 {USE}"), "uint256 internal slot_0;"),
    ] {
        assert_eq!(storage(&body), expected, "{body}");
    }
}

/// One access may cut a part out of a number, so a write of the whole word outweighs it.
#[test]
fn a_write_of_the_whole_word_outweighs_a_mask() {
    let read = format!("5f54 {ADDRESS} 16 {USE}");
    assert_eq!(storage(&read), "address internal slot_0;");
    let both = format!("{read} 6004 35 5f55");
    assert_eq!(storage(&both), "uint256 internal slot_0;");
    // Zero clears whatever is there.
    let cleared = format!("{read} 5f 5f55");
    assert_eq!(storage(&cleared), "address internal slot_0;");
}

/// Two variables that overlap cannot both be there.
#[test]
fn overlapping_places_are_one_word() {
    let read = |shift: &str| format!("5f54 {shift} 63ffffffff 16 {USE}");
    let next = format!("{} {}", read(""), read("6020 1c"));
    assert_eq!(
        storage(&next),
        "uint32 internal slot_0; uint32 internal slot_0_byte_4;"
    );
    let overlapping = format!("{} {}", read(""), read("6010 1c"));
    assert_eq!(storage(&overlapping), "uint256 internal slot_0;");
}

/// `keccak256(key . slot)`, with the slot in the second word.
fn mapping(key: &str) -> String {
    format!("{key} 5f52 6003 6020 52 6040 5f 20 54 {USE}")
}

#[test]
fn the_cleanup_of_a_key_is_its_type() {
    let input = "6004 35";
    for (key, expected) in [
        ("33".to_string(), "address"),
        (format!("{input} {ADDRESS} 16"), "address"),
        (format!("{input} 60ff 16"), "uint8"),
        (format!("{input} 6002 0b"), "int24"),
        (format!("{input} 15 15"), "bool"),
        (input.to_string(), "uint256"),
        // The word of a bitmap, not a `uint248`.
        (format!("{input} 6008 1c"), "uint256"),
    ] {
        let found = storage(&mapping(&key));
        let expected = format!("mapping({expected} => uint256) internal mapping_slot_3;");
        assert!(found.ends_with(&expected), "{key}: {found}");
    }
    // A key of one type may be cleaned less where it is known to be small.
    let both = format!("{} {}", mapping(input), mapping("33"));
    let found = storage(&both);
    assert!(found.contains("mapping(uint256 =>"), "{found}");
}

/// Since 0.8, solc compares an argument with its cleaned value, reverts if they differ, and then uses it
/// as it is.
#[test]
fn a_checked_argument_has_the_type_of_the_check() {
    let checked = |mask: &str| {
        let key = format!("6004 35 80 {mask} 16 81 14 @k 57 5f5ffd k:");
        storage(&mapping(&key))
    };
    assert!(checked(ADDRESS).ends_with("mapping(address => uint256) internal mapping_slot_3;"));
    assert!(checked("60ff").ends_with("mapping(uint8 => uint256) internal mapping_slot_3;"));
    // Comparing with another number is no check.
    let other = "6004 35 80 60ff 6024 35 16 14 @k 57 5f5ffd k:";
    let found = storage(&mapping(other));
    assert!(found.contains("mapping(uint256 =>"), "{found}");
}

/// Elements that share a slot are at a place that depends on the index.
#[test]
fn packed_elements_are_cleared_before_they_are_set() {
    let (slot, by) = ("5f5f52 6020 5f20 6004 35 01", "6024 35");
    let element = format!("60ff 6044 35 16 {by} 1b");
    let kept = format!("60ff {by} 1b 19 {slot} 54 16");
    assert_eq!(
        storage(&format!("5f54 50 {element} {kept} 17 {slot} 55")),
        "uint8[] internal slot_0;"
    );
    // This adds bits to a number.
    assert_eq!(
        storage(&format!("5f54 50 {element} {slot} 54 17 {slot} 55")),
        "uint256[] internal slot_0;"
    );
}

/// Only solc is known to clean values like this, and without code there is nothing to read.
#[test]
fn nothing_is_claimed_without_solc_or_code() {
    let body = format!("5f54 {ADDRESS} 16 {USE} 00");
    assert_eq!(declared(&asm(&body)), ["uint256 internal slot_0;"]);

    for (contract, compiler, code) in rows().iter().step_by(5) {
        let none = BTreeMap::new();
        let out = emit_solidity_skeleton(&analyze_bytecode(code).0, &none, &none);
        let label = format!("{contract} ({compiler})");
        assert!(!out.contains("Types are read from"), "{label}");
        for line in out.lines().filter(|line| line.contains(" internal ")) {
            let line = line.trim();
            let is_word = line.starts_with("uint256 ")
                || line.starts_with("mapping(uint256 => uint256) ")
                || line.starts_with("bytes32 internal constant ");
            assert!(is_word, "{label}: {line}");
        }
    }
}

fn size(ty: &str) -> u32 {
    match ty {
        "address" => 20,
        "bool" => 1,
        _ => {
            let digits = ty.trim_start_matches(|c: char| !c.is_ascii_digit());
            let number: u32 = digits.parse().unwrap_or(256);
            if ty.starts_with("bytes") {
                number
            } else {
                number / 8
            }
        }
    }
}

/// Slot and byte that solc gives each variable: a value shares the slot of the one before if it fits,
/// everything else starts a slot.
fn solc_layout(declarations: &[String]) -> BTreeMap<String, (u64, u32)> {
    let (mut slot, mut byte) = (0, 0);
    let mut layout = BTreeMap::new();
    for line in declarations {
        let Some((ty, name)) = (line.split_once(" internal ")).or(line.split_once(" private "))
        else {
            continue;
        };
        let words = (ty.strip_prefix("uint256["))
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|count| count.parse::<u64>().ok());
        let is_value = words.is_none()
            && !ty.ends_with(']')
            && !ty.starts_with("mapping")
            && !ty.starts_with("Slot_")
            && ty != "string";
        let bytes = if is_value { size(ty) } else { 32 };
        if byte + bytes > 32 {
            (slot, byte) = (slot + 1, 0);
        }
        layout.insert(name.trim_end_matches(';').to_string(), (slot, byte));
        byte += bytes;
        if let Some(words) = words {
            (slot, byte) = (slot + words, 0);
        }
    }
    layout
}

/// The slot and byte in the name of each variable are those where solc puts it.
#[test]
fn variables_are_laid_out_at_their_recovered_bytes() {
    let mut checked = 0;
    let mut check = |declarations: &[String]| {
        for (name, place) in solc_layout(declarations) {
            let Some(rest) = name.trim_start_matches("mapping_").strip_prefix("slot_") else {
                continue;
            };
            let (slot, byte) = rest.split_once("_byte_").unwrap_or((rest, "0"));
            let expected = (
                u64::from_str_radix(slot, 16).unwrap(),
                byte.parse().unwrap(),
            );
            assert_eq!(place, expected, "{name} in {declarations:#?}");
            checked += 1;
        }
    };
    for (contract, _, code) in rows() {
        let expected = match contract {
            "Variables" => VARIABLES,
            _ => LOOKALIKES,
        };
        check(&declared_for(&code, expected));
        // Whatever the analysis finds by itself.
        check(&declared(&code));
    }
    // Gaps of bytes at the start, between, and at the end of slots, and of whole slots after each.
    let read =
        |slot: &str, shift: &str, mask: &str| format!("60{slot} 54 60{shift} 1c {mask} 16 {USE} ");
    let body = [
        read("02", "08", "60ff"),
        read("02", "40", "63ffffffff"),
        read("03", "f8", "60ff"),
        read("07", "20", ADDRESS),
        read("08", "00", ADDRESS),
        read("08", "a0", "6bffffffffffffffffffffffff"),
        read("09", "60", ADDRESS),
    ];
    let code = asm(&format!(
        "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 @f 57 5f5ffd f: {} 00",
        body.concat()
    ));
    let declarations = declared(&code);
    check(&declarations);
    let named = |line: &&String| line.contains(" internal ");
    assert_eq!(
        declarations.iter().filter(named).count(),
        7,
        "{declarations:#?}"
    );
    assert!(checked > 12 * (18 + 10), "{checked}");
}

/// solc starts a new slot by itself for what does not fit into the last one.
#[test]
fn no_gap_is_declared_where_solc_leaves_one() {
    let read = |slot: &str| format!("60{slot} 54 {ADDRESS} 16 {USE}");
    assert_eq!(
        storage(&format!("{} {}", read("00"), read("01"))),
        "address internal slot_0; address internal slot_1;"
    );
}

#[test]
fn truncated_runtimes_never_panic() {
    let none = BTreeMap::new();
    for (_, _, code) in rows().iter().step_by(5) {
        let whole = analyze_bytecode(code).0;
        for len in (0..code.len()).step_by(293) {
            skeleton(&code[..len]);
            // The analysis of other code.
            emit_solidity_skeleton_with_code(&code[..len], &whole, &none, &none);
        }
    }
}

#[test]
fn corrupted_runtimes_never_panic() {
    for (_, _, code) in rows().iter().skip(1).step_by(5) {
        for at in (0..code.len()).step_by(211) {
            let mut code = code.clone();
            code[at] ^= 0xff;
            skeleton(&code);
        }
    }
}

/// Hostile slots, shifts, and nesting, and loops that never settle.
#[test]
fn extreme_operands_never_panic() {
    let max = format!("7f{}", "ff".repeat(32));
    for body in [
        format!("{max} 54 {max} 55"),
        format!("{max} 5f54 1c {max} 5f54 1b 01 5f55"),
        format!("5f54 {max} 0b 5f54 {max} 0a 5f55"),
        format!("{max} 5f52 {max} 6020 52 6040 5f 20 {max} 01 54 5f55"),
        format!("6040 5f 20 {max} 01 80 54 90 55"),
        format!("{max} {max} 20 54 {max} {max} 52 {max} {max} 53"),
        // `a = a[a]`, `x = x + 1` as a slot, and a mapping in a mapping without end.
        "5f l: 5f52 6020 5f 20 80 54 01 80 5f55 @l 56".to_string(),
        "5f l: 6001 01 80 54 81 55 @l 56".to_string(),
        "5f l: 6020 52 33 5f52 6040 5f 20 80 54 50 @l 56".to_string(),
        // Texts of texts.
        "5f54 80 6001 16 15 610100 02 6001 90 03 16 6002 90 04 5f55".to_string(),
    ] {
        storage(&body);
    }
}
