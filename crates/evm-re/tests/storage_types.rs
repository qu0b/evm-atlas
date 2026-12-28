//! Types of storage variables read from the code that accesses them.
//!
//! `fixtures/storage_types/matrix.txt` holds runtimes compiled from the sources next to it. Types that
//! have the same accesses share one name: `uint256` for `int256` and `bytes32`, `string` for `bytes`.

use evm_re::analyze_bytecode;
use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code, return_types};
use evm_re::ir::{StorageAccessKind, StorageSlotSummary};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/storage_types/matrix.txt");

/// Contract, compiler, and runtime.
fn rows() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    parse(MATRIX)
}

fn parse(matrix: &'static str) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    (matrix.lines().filter(|line| !line.starts_with('#')))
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
    "uint256[3] internal slot_9;",
];

const ARRAYS: &[&str] = &[
    "struct Slot_f_Value {",
    "uint256[3] word_0;",
    "}",
    "struct Slot_15_Value {",
    "address word_0;",
    "uint96 word_0_byte_20;",
    "uint256 word_1;",
    "bool word_2;",
    "}",
    "struct Slot_1f_Value {",
    "uint256 word_0;",
    "uint256[3] word_1;",
    "address word_4;",
    "}",
    "uint256[4] internal slot_0;",
    "address internal slot_4;",
    "address[5] internal slot_5;",
    "uint64[6] internal slot_a;",
    "int24[4] internal slot_c;",
    "bool[40] internal slot_d;",
    "Slot_f_Value[2] internal slot_f;",
    "Slot_15_Value[3] internal slot_15;",
    "mapping(address => uint256[2]) internal mapping_slot_1e;",
    "mapping(uint256 => Slot_1f_Value) internal mapping_slot_1f;",
    "mapping(address => uint256)[2] internal slot_20;",
    "uint128[2][] internal slot_22;",
    "uint256 internal slot_23;",
];

fn expected(contract: &str) -> &'static [&'static str] {
    match contract {
        "Variables" => VARIABLES,
        "Arrays" => ARRAYS,
        _ => LOOKALIKES,
    }
}

/// Contracts with random variables and random uses of them. These are the ones that notice broken rules
/// which the contracts written by hand do not.
#[test]
fn random_contracts_are_declared_as_solc_lays_them_out() {
    let rows = include_str!("fixtures/storage_types/generated.txt").lines();
    let mut count = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let fields: Vec<&str> = row.split('|').collect();
        let [compiler, source, expected, runtime] = fields[..] else {
            panic!("malformed row: {row:.80}");
        };
        let code = hex::decode(runtime).expect("hex runtime");
        assert_eq!(declared(&code).join(" "), expected, "{compiler}: {source}");
        count += 1;
    }
    assert!(count > 0);
}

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
    assert_eq!(rows.len(), 36);
    for (contract, compiler, code) in rows {
        let expected = expected(contract);
        let found = declared_for(&code, expected);
        assert_eq!(found, expected, "{contract} ({compiler})");
    }
}

/// Up to solc 0.4.6, the getter of a public mapping uses its argument as it is, whatever its type. So that is no
/// evidence for a number, as it is in every other function and in all later releases.
#[test]
fn getters_of_old_releases_do_not_show_the_type_of_a_key() {
    let rows = parse(include_str!("fixtures/old_getters/matrix.txt"));
    assert_eq!(rows.len(), 115);
    let (mut old, mut new) = (0, 0);
    for (contract, compiler, code) in rows {
        let release = compiler.split(' ').nth(1).expect("a version");
        let is_old = matches!(release, "0.1.7" | "0.2.2" | "0.3.6" | "0.4.4" | "0.4.6");
        let expected = match contract {
            "Sender" => "mapping(address => uint256)",
            "Allowance" => "mapping(address => mapping(address => uint256))",
            // Up to 0.2.2, nothing shows a `bool` either.
            "Flags" if matches!(release, "0.1.7" | "0.2.2") => "mapping(address => uint8)",
            "Flags" => "mapping(address => bool)",
            "Owners" => "mapping(uint256 => address)",
            "Mixed" => "mapping(uint256 => mapping(address => uint256))",
            // `mapping(uint => uint) public m`, used as `m[uint(msg.sender)]`. In the old releases this is the code
            // of `Sender`, except for the selector of the getter.
            "Converted" if is_old => "mapping(address => uint256)",
            // Also with a `uint8` as the key, which turns into a number by itself, and with the getter alone.
            _ => "mapping(uint256 => uint256)",
        };
        let expected = [format!("{expected} internal mapping_slot_0;")];
        let found = declared_for(&code, &expected.each_ref().map(String::as_str));
        if contract == "OnlyTheGetter" {
            assert!(!found.concat().contains("address") || !is_old, "{compiler}");
            continue;
        }
        assert_eq!(found, expected, "{contract} ({compiler})");
        *(if is_old { &mut old } else { &mut new }) += 1;
        if is_old && contract == "Sender" {
            // A release that knows any of these cleans the arguments of its getters. (After the code, so nothing
            // else changes.)
            for newer in [
                0x1b, 0x1d, 0x3d, 0x3f, 0x46, 0x4a, 0x5c, 0x5f, 0xf5, 0xfa, 0xfd,
            ] {
                let code = [&code[..], &[0x00, newer]].concat();
                let found = declared_for(&code, &expected.each_ref().map(String::as_str));
                let number = "mapping(uint256 => uint256) internal mapping_slot_0;";
                assert_eq!(found, [number], "{newer:#x} ({compiler})");
            }
        }
    }
    assert!(old > 50 && new > 40, "{old} {new}");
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

/// As [`storage`], if the analysis finds exactly these slots. Those with an `m` are mappings.
fn storage_at(slots: &str, body: &str) -> String {
    let code = asm(&format!(
        "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 @f 57 5f5ffd f: {body} 00"
    ));
    let mut analysis = analyze_bytecode(&code).0;
    analysis.symbolic.storage_slots = (slots.split_whitespace())
        .map(|slot| StorageSlotSummary {
            slot: format!("0x{}", slot.trim_start_matches('m')),
            access: StorageAccessKind::Write,
            is_mapping: slot.starts_with('m'),
        })
        .collect();
    let none = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    let lines = declarations(&skeleton).into_iter();
    let lines = lines.filter(|line| !line.contains(" private "));
    lines.collect::<Vec<_>>().join(" ")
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

/// Functions share the code that writes one part of a slot and keeps the rest. Neither the slot nor what was loaded
/// from it is known there, but both belong together.
#[test]
fn shared_code_that_keeps_a_part_of_a_slot_does_not_write_all_of_it() {
    const SLOTS: usize = 8;
    let low = format!("7e{}", "ff".repeat(31));
    let mut code = String::new();
    for slot in 0..SLOTS {
        code += &format!("5f35 60{slot:02x} 14 @f{slot} 57 ");
    }
    code += "00 ";
    for slot in 0..SLOTS {
        // Both variables are used as numbers, then: word, slot, a value of the calldata.
        let (load, at) = (format!("60{slot:02x} 54"), 4 + 32 * slot);
        code += &format!("f{slot}: {load} {low} 16 6001 01 50 {load} 60f8 1c 6001 01 50 ");
        code += &format!("{load} 60{slot:02x} 61{at:04x} 35 @write 56 ");
    }
    // sstore(slot, value | (word & (255 << 248)))
    code += &format!("write: 91 7fff{} 16 90 91 17 90 55 00", "00".repeat(31));
    let declared = storage(&code);
    for slot in 0..SLOTS {
        let both = format!("uint248 internal slot_{slot}; uint8 internal slot_{slot}_byte_31;");
        assert!(declared.contains(&both), "{slot}: {declared}");
    }
}

/// solc only tests a divisor for zero. That looks like a flag, but nobody divides by one.
#[test]
fn a_divisor_is_a_number() {
    let level = "5f54 60ff 16";
    let tested = format!("{level} 15 @f2 57");
    // Tested alone, it could be a flag. `f2` stops.
    let alone = |body: &str| storage(&format!("{tested} {body} 00 f2: 00"));
    assert_eq!(alone(""), "bool internal slot_0;");
    // `DIV`, `SDIV`, `MOD`, and `SMOD` of an argument.
    for op in ["04", "05", "06", "07"] {
        let found = alone(&format!("{level} 6004 35 {op} 5f 52"));
        assert_eq!(found, "uint8 internal slot_0;", "{op}");
    }
    // Moving a byte: divided by a power of 256 that depends on an index, it is still tested only.
    let moved = alone(&format!("6004 35 610100 0a {level} 04 5f 52"));
    assert_eq!(moved, "bool internal slot_0;");
}

/// The same for `a << n` and `a * n` behind `if (n == 0)`: nobody shifts or multiplies by a flag.
#[test]
fn a_shift_amount_and_a_factor_are_numbers() {
    let level = "5f54 60ff 16";
    let argument = "6004 35";
    let used = |body: &str| storage(&format!("{level} 15 @f2 57 {body} 5f 52 00 f2: 00"));
    for (what, body) in [
        ("argument << level", format!("{argument} {level} 1b")),
        ("argument >> level", format!("{argument} {level} 1c")),
        ("argument * level", format!("{level} {argument} 02")),
        ("level * argument", format!("{argument} {level} 02")),
    ] {
        assert_eq!(used(&body), "uint8 internal slot_0;", "{what}");
    }
    // Here the variable is moved to a place that depends on an index, which says nothing about it.
    for (what, body) in [
        ("level << argument", format!("{level} {argument} 1b")),
        (
            "level * 256 ** argument",
            format!("{argument} 610100 0a {level} 02"),
        ),
        (
            "level * (1 << argument)",
            format!("6001 {argument} 1b {level} 02"),
        ),
        ("level << 16", format!("{level} 6010 1b")),
        ("level * 65536", format!("{level} 62010000 02")),
    ] {
        assert_eq!(used(&body), "bool internal slot_0;", "{what}");
    }
}

/// An immutable that fills its word looks like a literal here, but another deployment has another value and may
/// take the other path, so what that one does with the variable counts too.
#[test]
fn a_condition_on_an_immutable_hides_no_path() {
    // Without the jump, the variable is an address. The other path stores a whole word.
    let paths = |condition: &str| {
        storage(&format!(
            "{condition} @g 57 5f54 {ADDRESS} 16 {USE} 00 g: 6004 35 5f55"
        ))
    };
    let hash = format!("7f{}", "a7".repeat(32));
    for condition in [
        hash.clone(),
        format!("{hash} 15"),
        format!("{hash} {hash} 14"),
        // What is left of it says no more: the length in a short text of OpenZeppelin, and its first byte.
        format!("60ff {hash} 16 601f 10"),
        format!("{hash} 60f8 1c 60a7 14"),
    ] {
        assert_eq!(paths(&condition), "uint256 internal slot_0;", "{condition}");
    }
    // A literal is the same in every deployment. Those that fill the word and begin with ones are masks and
    // negative numbers.
    let ones = format!("7f{}", "ff".repeat(32));
    for (condition, expected) in [
        ("5f", "address internal slot_0;"),
        ("6001", "uint256 internal slot_0;"),
        (&format!("{ones} 15"), "address internal slot_0;"),
        (&format!("{ones} {ones} 14"), "uint256 internal slot_0;"),
        // `1 << 248` begins like an immutable, but the code computes it.
        ("6001 60f8 1b", "uint256 internal slot_0;"),
        ("6001 60f8 1b 15", "address internal slot_0;"),
        ("6001 6001 60f8 1b 03", "uint256 internal slot_0;"),
        // Also if it is a constant as well, which solc pushes in full for many runs.
        (
            &format!("7f01{} 50 6001 6001 60f8 1b 03", "00".repeat(31)),
            "uint256 internal slot_0;",
        ),
    ] {
        assert_eq!(paths(condition), expected, "{condition}");
    }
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

/// An address is hashed at the low end of the word and `bytes20` at the high end. In storage both are at
/// the same place, and code moves addresses to the high end too, so there only the sign tells.
#[test]
fn twenty_bytes_are_not_always_an_address() {
    let key = format!("{ADDRESS} 6060 1b 6004 35 16");
    assert!(storage(&mapping(&key)).contains("mapping(bytes20 => uint256)"));
    for (body, expected) in [
        (format!("5f54 6013 0b {USE}"), "int160 internal slot_0;"),
        (
            format!("5f54 {ADDRESS} 16 6060 1b {USE}"),
            "address internal slot_0;",
        ),
    ] {
        assert_eq!(storage(&body), expected, "{body}");
    }
}

/// Leaves the first argument on the stack, and goes to `failure` unless it is lower than `len`.
fn checked(len: &str, failure: &str) -> String {
    format!("6004 35 {len} 81 10 @ok 57 {failure} ok:")
}

/// `Panic(0x32)`
const PANIC: &str = "634e487b71 60e0 1b 5f52 6032 6004 52 6024 5f fd";

/// Writes the second argument to the slot 3 plus the index on the stack.
const STORE: &str = "6003 01 6024 35 90 55";

#[test]
fn a_checked_index_shows_the_length_of_an_array() {
    for failure in [PANIC, "fe", "5f5ffd", "5f80fd"] {
        let body = format!("{} {STORE}", checked("6005", failure));
        assert_eq!(storage_at("3", &body), "uint256[5] internal slot_3;");
    }
    // The same check, spelled the other way around.
    let swapped = format!("6004 35 80 6005 11 15 @bad 57 {STORE} 00 bad: {PANIC}");
    assert_eq!(storage_at("3", &swapped), "uint256[5] internal slot_3;");
    // Four elements to a word, whose accesses do not show the type.
    let packed = format!("{} 6004 90 04 6003 01 54 {USE}", checked("6006", PANIC));
    assert_eq!(storage_at("3", &packed), "uint64[6] internal slot_3;");
    // Nothing is added for slot 0.
    let first = format!("{} 6024 35 90 55", checked("6005", PANIC));
    assert_eq!(storage_at("0", &first), "uint256[5] internal slot_0;");
}

/// Without the check of solc, a slot with something added to it is no array of known length.
#[test]
fn other_comparisons_are_no_lengths() {
    let huge = format!("7f{}", "ff".repeat(32));
    for body in [
        format!("6004 35 {STORE}"),
        // Does not fail, fails if the index is lower, or fails with a reason.
        format!("{} {STORE}", checked("6005", "00")),
        format!("6004 35 6005 81 10 15 @ok 57 {PANIC} ok: {STORE}"),
        format!("{} {STORE}", checked("6005", "6001 5f52 6020 5f fd")),
        // Another panic.
        format!(
            "{} {STORE}",
            checked("6005", &PANIC.replace("6032", "6011"))
        ),
        // Another index, or a length that is not known, zero, or more than there are slots.
        format!("6004 35 6005 6044 35 10 @ok 57 {PANIC} ok: {STORE}"),
        format!("{} {STORE}", checked("6044 35", PANIC)),
        format!("{} {STORE}", checked("5f", PANIC)),
        format!("{} {STORE}", checked(&huge, PANIC)),
    ] {
        let found = storage_at("3", &body);
        assert_eq!(found, "uint256 internal slot_3;", "{body}");
    }
}

/// `require(i < 5)` before an access to a dynamic array, whose own check follows.
#[test]
fn the_last_check_of_an_index_counts() {
    // The second word of an element of two.
    let element = "6002 02 5f5f52 6020 5f 20 01 6001 01";
    let access = format!("5f54 81 10 @in 57 {PANIC} in: {element} 6024 35 90 55");
    let dynamic = format!("6004 35 {access}");
    let required = format!("{} {access}", checked("6005", "5f5ffd"));
    for body in [dynamic, required] {
        let found = storage_at("0", &body);
        assert!(
            found.ends_with("Slot_0_Value[] internal slot_0;"),
            "{found}"
        );
    }
}

/// Another variable between the elements shows that there is no array, whatever the check says.
#[test]
fn an_array_does_not_cover_other_variables() {
    let store = format!("{} {STORE}", checked("6005", PANIC));
    let own = "33 5f52 6007 6020 52 6040 5f 20 54 33 14 5f 52";
    let both = format!("{store} {own}");
    assert_eq!(
        storage_at("3 m7", &both),
        "uint256 internal slot_3; mapping(address => uint256) internal mapping_slot_7;"
    );
    // The slot behind it is free, and elements at a known index are no variables.
    let behind = both.replace("6007", "6008");
    assert_eq!(
        storage_at("3 m8", &behind),
        "uint256[5] internal slot_3; mapping(address => uint256) internal mapping_slot_8;"
    );
    let element = format!("{store} 6024 35 6005 55");
    assert_eq!(storage_at("3 5", &element), "uint256[5] internal slot_3;");
}

/// A pointer that is not known plus the place of a member is not a slot with a low number.
#[test]
fn a_member_behind_an_unknown_pointer_is_no_array() {
    // `sload(p + 3 + i)`, with all orders of adding up. `p` is a return value, or a hash of something.
    let check = checked("6005", PANIC);
    for pointer in ["5f5f5f5f5f 33 5a f1 50 5f 51", "6060 6080 20"] {
        for sum in ["90 6003 01 01", "6003 01 01"] {
            let found = storage_at("3", &format!("{check} {pointer} {sum} 54 50"));
            assert_eq!(found, "uint256 internal slot_3;", "{pointer} {sum}");
        }
    }
}

/// The optimizer may add the place in the struct to the index, and the hash of the mapping much later.
#[test]
fn an_array_in_a_struct_is_found_in_any_order() {
    let hash = "33 5f52 6007 6020 52 6040 5f 20";
    let check = checked("6005", PANIC);
    for sum in [
        format!("6003 01 @n 56 n: {hash} 01"),
        format!("{hash} 6003 01 01"),
        format!("{hash} 01 6003 01"),
    ] {
        let found = storage_at("m7", &format!("{check} {sum} 6024 35 90 55"));
        assert_eq!(
            found,
            "struct Slot_7_Value { uint256[3] __gap_0; uint256[5] word_3; } \
             mapping(address => Slot_7_Value) internal mapping_slot_7;",
            "{sum}"
        );
    }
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

/// `storage`, for code that Solar built.
fn storage_of_solar(body: &str) -> String {
    let metadata = format!(
        "fe a2 646970667358221220 {} 65736f6c617243000301 0034",
        "11".repeat(32)
    );
    let code = asm(&format!(
        "6080 6040 52 5f35 60e0 1c 63aabbccdd 14 @f 57 5f5ffd f: {body} 00 {metadata}"
    ));
    let name = analyze_bytecode(&code).0.metadata.and_then(|m| m.compiler);
    assert_eq!(name.as_deref(), Some("solar"));
    declared(&code).join(" ")
}

const ALONE: &[&str] = &[
    "address internal slot_0;",
    "uint256 internal slot_1;",
    "bool internal slot_2;",
    "uint256 internal slot_3;",
    "uint8 internal slot_4;",
    "uint256 internal slot_5;",
    "uint64 internal slot_6;",
    "uint256 internal slot_7;",
    "mapping(address => bool) internal mapping_slot_8;",
    "mapping(uint256 => address) internal mapping_slot_9;",
    "mapping(address => mapping(address => uint256)) internal mapping_slot_a;",
    "mapping(uint8 => uint64) internal mapping_slot_b;",
];

#[test]
fn variables_that_are_alone_in_their_slot_are_narrow_for_solar_too() {
    let rows = parse(include_str!("fixtures/storage_types/alone.txt"));
    assert_eq!(rows.len(), 8);
    for (contract, compiler, code) in rows {
        let mut expected = if contract == "Alone" {
            ALONE
        } else {
            LOOKALIKES
        }
        .to_vec();
        if contract == "Lookalikes" {
            // A number that only ever holds an address, and is only read as one.
            expected[2] = "address internal slot_2;";
            // Solar computes the addresses of its elements in a way that is not recognized.
            expected.retain(|line| !line.starts_with("uint256[3]"));
        }
        // Which slots are found is not the question here, but what is said about them.
        let found = declared(&code);
        let is_right = |line: &&String| expected.contains(&line.as_str());
        let right = found.iter().filter(is_right).count();
        let least = if compiler.starts_with("solar") {
            expected.len()
        } else {
            10
        };
        assert!(right >= least, "{contract} {compiler} {found:?}");
        let wrong = found.iter().filter(|line| {
            let name = line.split(' ').next_back().unwrap_or_default();
            !is_right(line) && expected.iter().any(|line| line.ends_with(name))
        });
        assert_eq!(wrong.count(), 0, "{contract} {compiler} {found:?}");
    }
}

/// solx has the frontend of solc, but LLVM drops or moves what shows a type. The rules for solc find a `bool` in place
/// of `uint8 level` there, and a `uint32` in the middle of `uint256 number`. So nothing is said about types.
#[test]
fn nothing_is_said_about_the_types_of_solx() {
    let rows = parse(include_str!("fixtures/storage_types/solx.txt"));
    assert_eq!(rows.len(), 4);
    for (contract, compiler, code) in rows {
        let report = analyze_bytecode(&code).0;
        let metadata = report.metadata.as_ref().expect("metadata");
        assert_eq!(metadata.compiler.as_deref(), Some("solx"));
        assert!(report.symbolic.storage_slots.len() >= 7, "{compiler}");
        assert!(return_types(&code, &report).is_empty(), "{compiler}");
        let found = declared(&code);
        let variables = found.iter().filter(|line| !line.contains(" constant "));
        let types = variables.filter_map(|line| line.split_once(" internal "));
        for (ty, name) in types {
            let mut words = ty.split(|c: char| !c.is_alphanumeric());
            let is_open = words.all(|word| ["", "mapping", "uint256"].contains(&word));
            assert!(is_open, "{contract} {compiler}: {ty} {name}");
        }
    }
}

/// Most contracts of Solar on mainnet have no metadata, and then its code shows who built it.
#[test]
fn solar_is_recognized_without_metadata() {
    let alone = parse(include_str!("fixtures/storage_types/alone.txt"));
    let texts = parse(include_str!("fixtures/storage_types/texts.txt"));
    let rows = alone.iter().chain(&texts);
    let mut solar = rows
        .filter(|(_, compiler, _)| compiler.starts_with("solar"))
        .peekable();
    assert!(solar.peek().is_some());
    for (contract, compiler, code) in solar {
        let end = analyze_bytecode(code).0.exec_len;
        assert!(end < code.len());
        let found = declared(&code[..end]);
        assert_eq!(found, declared(code), "{contract} {compiler}");
    }
}

/// The same code means different things: solc always keeps the other bytes of a slot.
#[test]
fn a_write_that_clears_the_slot_is_a_wide_one_for_solc_only() {
    let write = |mask: &str| format!("6004 35 {mask} 5f 55");
    let read = |mask: &str| format!("5f54 {mask} 6040 52");
    let (narrow, byte) = ("5f19 6060 1c 16", "60ff 16");
    for (body, solar, solc) in [
        (write(narrow) + &read(narrow), "address", "uint256"),
        (write(byte) + &read(byte), "uint8", "uint256"),
        // Of two sizes, the wider one counts.
        (
            write(byte) + &write(narrow) + &read(narrow),
            "address",
            "uint256",
        ),
        // Nothing is read, or less than was written, or all of it.
        (write(narrow), "uint256", "uint256"),
        (write(narrow) + &read(byte), "uint256", "uint256"),
        (
            write(narrow) + &read(narrow) + "5f54 6001 01 6040 52",
            "uint256",
            "uint256",
        ),
        // A word is written elsewhere.
        (
            write(narrow) + &read(narrow) + &write(""),
            "uint256",
            "uint256",
        ),
    ] {
        assert_eq!(
            storage_of_solar(&body),
            format!("{solar} internal slot_0;"),
            "{body}"
        );
        assert_eq!(storage(&body), format!("{solc} internal slot_0;"), "{body}");
    }
}

/// Solar checks an argument by its high bytes or its largest value, several at once, and then uses it as it
/// is, here from the calldata again. In code of solc, such a limit is one of the source.
#[test]
fn an_argument_that_passed_the_check_of_solar_is_narrow() {
    let body = |check: &str| format!("{check} {}", mapping("6004 35"));
    for (check, key) in [
        ("6004 35 60a0 1c @r 57 @k 56 r: 5f5ffd k:", "address"),
        (
            "6004 35 60a0 1c 6024 36 10 17 @r 57 @k 56 r: 5f5ffd k:",
            "address",
        ),
        (
            "6024 35 60a0 1c 6004 35 60a0 1c 17 6044 36 10 17 @r 57 @k 56 r: 5f5ffd k:",
            "address",
        ),
        (
            "5f19 6060 1c 6004 35 11 @r 57 @k 56 r: 5f5ffd k:",
            "address",
        ),
        ("60ff 6004 35 11 @r 57 @k 56 r: 5f5ffd k:", "uint8"),
        (
            "6001 6004 35 11 6024 36 10 17 @r 57 @k 56 r: 5f5ffd k:",
            "bool",
        ),
        // `bytesN` by its low bytes. Both versions of Solar write this for every N.
        ("6004 35 6020 1b @r 57 @k 56 r: 5f5ffd k:", "bytes4"),
        // With the check of the length, which has no byte in common with the shifted word.
        (
            "6004 35 6020 1b 6024 36 10 17 @r 57 @k 56 r: 5f5ffd k:",
            "bytes4",
        ),
        ("6004 35 60a0 1b @r 57 @k 56 r: 5f5ffd k:", "bytes20"),
        ("6004 35 60f8 1b @r 57 @k 56 r: 5f5ffd k:", "bytes31"),
        (
            "6024 35 60a0 1c 6004 35 6020 1b 17 6044 36 10 17 @r 57 @k 56 r: 5f5ffd k:",
            "bytes4",
        ),
        // The same where it goes on if they are not zero, of another argument, and of a part of a byte.
        ("6004 35 6020 1b @k 57 5f5ffd k:", "uint256"),
        ("6024 35 6020 1b @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("6004 35 601f 1b @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        // Conditions of the source: a number that is zero, a multiple of 256, one below 256, and one byte of it.
        ("6004 35 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("6004 35 60ff 16 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("6004 35 60ff 19 16 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        (
            "6004 35 6008 1c 60ff 16 @r 57 @k 56 r: 5f5ffd k:",
            "uint256",
        ),
        // The lowest and the highest four bytes are not tested.
        (
            "6004 35 6020 1c 6040 1b @r 57 @k 56 r: 5f5ffd k:",
            "uint256",
        ),
        // It goes on where the high bytes are not zero.
        ("6004 35 60a0 1c @k 57 5f5ffd k:", "uint256"),
        ("60ff 6004 35 11 @k 57 5f5ffd k:", "uint256"),
        // Of another argument, and below the limit instead of above.
        ("6024 35 60a0 1c @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("6004 35 60ff 11 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("60ff 6004 35 10 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        // No type ends there.
        ("60fe 6004 35 11 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        ("61feff 6004 35 11 @r 57 @k 56 r: 5f5ffd k:", "uint256"),
        // One of two is zero, not both.
        (
            "6004 35 60a0 1c 6024 35 16 @r 57 @k 56 r: 5f5ffd k:",
            "uint256",
        ),
        // Only one of the ways to the use has the check.
        (
            "33 31 @k 57 6004 35 60a0 1c @r 57 @k 56 r: 5f5ffd k:",
            "uint256",
        ),
    ] {
        let found = storage_of_solar(&body(check));
        assert!(
            found.contains(&format!("mapping({key} =>")),
            "{check}: {found}"
        );
        let found = storage(&body(check));
        assert!(found.contains("mapping(uint256 =>"), "{check}: {found}");
    }
}

/// What a call returned is checked like an argument, and may be any word until then.
#[test]
fn what_a_call_returned_is_narrow_behind_the_check_of_solar() {
    // `len` bytes at 0 in memory, from two calls that differ in their address in the code only.
    let call = |len: &str| format!("{len} 5f 6004 5f 33 5a fa 50");
    let check = |condition: &str| format!("{condition} @r 57 @k 56 r: 5f5ffd k:");
    let (word, words) = (call("6020"), call("6040"));
    let address = check("5f 51 60a0 1c");
    let limit = check("5f19 6060 1c 5f 51 11");
    for (body, from, key) in [
        (format!("{word} {address}"), "5f 51", "address"),
        (format!("{word} {limit}"), "5f 51", "address"),
        (format!("{words} {address}"), "5f 51", "address"),
        (
            format!("{word} {}", check("6001 5f 51 11")),
            "5f 51",
            "bool",
        ),
        (
            format!("{word} {}", check("5f 51 6020 1b")),
            "5f 51",
            "bytes4",
        ),
        // Not checked, or another word of the same call.
        (word.clone(), "5f 51", "uint256"),
        (
            format!("{words} {}", check("6020 51 60a0 1c")),
            "5f 51",
            "uint256",
        ),
        // Behind the check, another call or a store changes the word.
        (format!("{word} {address} {word}"), "5f 51", "uint256"),
        (format!("{word} {address} 6001 5f 53"), "5f 51", "uint256"),
        // The call writes less than the word, or nothing.
        (format!("{} {address}", call("601f")), "5f 51", "uint256"),
        (format!("{} {address}", call("5f")), "5f 51", "uint256"),
        (
            format!("{words} {}", check("6020 51 60a0 1c")),
            "6020 51",
            "address",
        ),
        // solc compares the word with the cleaned one. Solar does not, so here the source does.
        (
            format!("{word} 5f 51 60ff 16 5f 51 14 @k 57 5f5ffd k:"),
            "5f 51",
            "uint256",
        ),
        // The word of an earlier call waits on the stack.
        (format!("{word} 5f 51 {word} {address}"), "", "uint256"),
    ] {
        let program = format!("{body} {}", mapping(from));
        let found = storage_of_solar(&program);
        assert!(
            found.contains(&format!("mapping({key} =>")),
            "{body}: {found}"
        );
        let found = storage(&program);
        assert!(found.contains("mapping(uint256 =>"), "{body}: {found}");
    }
    // Assembly may store the word as it is, which says nothing about the variable.
    let read = format!("5f54 {ADDRESS} 16 {USE}");
    let unchecked = format!("{word} 5f 51 5f 55 {read}");
    assert_eq!(storage_of_solar(&unchecked), "address internal slot_0;");
}

/// More ways than are kept apart lead to the use, and one of them has no check.
#[test]
fn a_way_without_the_check_counts_among_many_with_it() {
    for unchecked in 0..6 {
        // Each way stores another number, so that no two states are the same.
        let ways: String = (0..6)
            .map(|way| {
                let check = if way == unchecked { "" } else { "6004 35 60a0 1c @r 57" };
                format!("60{way:02x} 34 14 @w{way} 57 @n{way} 56 w{way}: 60{way:02x} 6040 52 {check} @k 56 n{way}: ")
            })
            .collect();
        let found = storage_of_solar(&format!("{ways} r: 5f5ffd k: {}", mapping("6004 35")));
        assert!(found.contains("mapping(uint256 =>"), "{unchecked}: {found}");
    }
}

/// With many `runs`, Solar jumps to functions through a table, and the walk from the start ends there.
#[test]
fn functions_behind_a_jump_table_are_looked_at() {
    let rows = parse(include_str!("fixtures/storage_types/alone.txt"));
    let row = rows
        .iter()
        .find(|(_, compiler, _)| compiler.ends_with("table"));
    let (_, _, code) = row.expect("a runtime with a table");
    assert_eq!(declared(code), ALONE);
}

/// `RETURNDATASIZE` is zero as long as no other contract was called.
#[test]
fn the_size_of_returned_data_can_be_a_slot() {
    let read = format!("3d 54 {ADDRESS} 16 {USE}");
    let found = storage(&format!("5f54 50 {read}"));
    assert_eq!(found, "address internal slot_0;");
    for call in ["f1", "f4", "fa", "f0", "f5"] {
        let found = storage(&format!("5f54 50 5f 5f 5f 5f 5f 33 5a {call} 50 {read}"));
        assert_eq!(found, "uint256 internal slot_0;", "{call}");
        // One of two ways has no call, and there it is the slot.
        let found = storage(&format!(
            "5f54 50 34 @k 57 5f 5f 5f 5f 5f 33 5a {call} 50 k: {read}"
        ));
        assert_eq!(found, "address internal slot_0;", "{call}");
    }
}

/// A function that is only known from the report runs after the code in front of the jump table, so
/// `RETURNDATASIZE` is zero there unless that code makes a call. This holds for Solar, which jumps from its
/// dispatcher to each function. In other code, something may run in between.
#[test]
fn a_call_before_a_jump_table_counts_for_the_functions_behind_it() {
    let metadata = format!(
        "fe a2 646970667358221220 {} 65736f6c617243000301 0034",
        "11".repeat(32)
    );
    let found = |before: &str, zero: &str, metadata: &str| {
        let code = |test: &str| {
            asm(&format!(
                "6080 6040 52 5f54 50 {before} 5f35 60e0 1c 63aabbccdd {test} 5f5ffd f: {zero} 54 {ADDRESS} 16 {USE} 00 {metadata}"
            ))
        };
        let analysis = analyze_bytecode(&code("14 @f 57")).0;
        assert_eq!(analysis.dispatch.functions.len(), 1);
        // The same function, but behind a jump that cannot be followed.
        let code = code("50 56 000000");
        let none = BTreeMap::new();
        declarations(&emit_solidity_skeleton_with_code(
            &code, &analysis, &none, &none,
        ))
        .join(" ")
    };
    let call = "5f 5f 5f 5f 5f 33 5a f1 50";
    let no_call = "5f 5f 5f 5f 5f 33 5a 50 50 50 50 50 50 50";
    for (before, zero, expected) in [
        ("", "5f", "address"),
        ("", "3d", "address"),
        (no_call, "3d", "address"),
        (call, "5f", "address"),
        (call, "3d", "uint256"),
    ] {
        let expected = format!("{expected} internal slot_0;");
        assert_eq!(
            found(before, zero, &metadata),
            expected,
            "{before} | {zero}"
        );
    }
    for (zero, expected) in [("5f", "address"), ("3d", "uint256")] {
        assert_eq!(found("", zero, ""), format!("{expected} internal slot_0;"));
    }
}

/// Solar moves an element with `sstore(b, and(sload(a), mask))`, which looks like clearing what is above the
/// value in the same element.
#[test]
fn a_moved_element_of_solar_has_nothing_above_it() {
    let element = |from: &str| format!("6004 35 {from}5f5f52 6020 5f 20 01");
    let (a, b) = (element(""), element("6001 03 "));
    let clean = format!("54 {ADDRESS} 16");
    // The length is read first, as every access to an array does.
    let moved = format!("5f54 50 {b} {clean} {a} 55 00");
    assert_eq!(storage_of_solar(&moved), "address[] internal slot_0;");

    // The same slot, and a variable above it that something else reads.
    let above = format!("{a} 54 60a0 1c 5f52 6020 5f f3");
    for body in [
        format!("5f54 50 {a} {clean} {a} 55 {above}"),
        format!("5f54 50 {b} {clean} {a} 55 {above}"),
    ] {
        let found = storage_of_solar(&body);
        for member in ["address word_0;", "uint96 word_0_byte_20;"] {
            assert!(found.contains(member), "{body}: {found}");
        }
    }

    // Byte 20 is cleared and the bytes above it are kept, so this is no move. They may be unused.
    let mask = "60ff 60a0 1b 19";
    let flag = storage_of_solar(&format!(
        "5f54 50 {a} 54 {mask} 16 {a} 55 {a} 54 60a0 1c 60ff 16 5f52 6020 5f f3"
    ));
    assert!(flag.contains("word_0_byte_20;"), "{flag}");
    assert!(!flag.contains("word_0_byte_21"), "{flag}");

    // A new value above the address is a variable. So is what solc clears, which keeps the rest of a slot.
    let set = storage_of_solar(&format!("5f54 50 {a} {clean} 6024 35 60a0 1b 17 {a} 55 00"));
    assert!(set.contains("uint96 word_0_byte_20;"), "{set}");
    let of_solc = storage(&moved);
    assert!(of_solc.contains("uint96 word_0_byte_20;"), "{of_solc}");

    // A fixed slot is only one place, so there it does clear a variable.
    let cleared = storage_of_solar(&format!("5f {clean} 5f 55 00"));
    assert!(
        cleared.contains("uint96 internal slot_0_byte_20;"),
        "{cleared}"
    );
}

/// `lt(0, x)` is how Solar loads a `bool`. For solc it compares a number. `byte(11, w)` is byte 20 from the
/// low end for both.
#[test]
fn a_flag_can_be_tested_and_cut_out_in_other_ways() {
    let returned = |body: &str| format!("{body} 5f 52 6020 5f f3");
    let flag = returned("5f54 60ff 16 5f 10");
    assert_eq!(storage_of_solar(&flag), "bool internal slot_0;");
    assert_eq!(storage(&flag), "uint8 internal slot_0;");
    let number = returned("5f54 60ff 16 6001 10");
    assert_eq!(storage_of_solar(&number), "uint8 internal slot_0;");
    let packed = returned("5f54 6060 1b 6060 1c 5f 52 5f54 600b 1a 6003 10");
    for found in [storage_of_solar(&packed), storage(&packed)] {
        assert_eq!(
            found,
            "address internal slot_0; uint8 internal slot_0_byte_20;"
        );
    }
    // There is no such byte.
    let nothing = returned("5f54 6060 1b 6060 1c 5f 52 5f54 6020 1a 6003 10");
    assert_eq!(storage(&nothing), "address internal slot_0;");
}

/// Solar masks the halved word with `0x7f | (0 - (word & 1))`, which is all of it for a long text.
#[test]
fn texts_of_solar_are_told_from_arrays() {
    let expected = [
        "string internal slot_0;",
        "string internal slot_1;",
        "mapping(uint256 => string) internal mapping_slot_2;",
        "uint256[] internal slot_3;",
        "string internal slot_4;",
        "string[] internal slot_5;",
    ];
    let rows = parse(include_str!("fixtures/storage_types/texts.txt"));
    assert_eq!(rows.len(), 9);
    for (_, compiler, code) in rows {
        // Which slots are found is not the question here, but what is said about them. The hash of slot 3
        // is a constant for the optimizer.
        let mut found = declared(&code);
        found.retain(|line| !line.contains(" private __gap_") && !line.contains(" constant "));
        assert!(found.len() >= 3, "{compiler} {found:?}");
        for line in &found {
            assert!(expected.contains(&line.as_str()), "{compiler} {found:?}");
        }
    }
}

/// Each step has to be there, and all of them for one word.
#[test]
fn the_length_of_a_text_is_taken_with_a_mask_from_the_same_word() {
    let with = |flag: &str, negated: &str, mask: &str, half: &str| {
        format!("5f54 5f54 {flag} {negated} {mask} 90 {half} 16 6040 52")
    };
    let (flag, negated, mask, half) = ("6001 16", "5f 03", "607f 17", "6001 1c");
    let is_text = |body: &str| {
        let found = [storage(body), storage_of_solar(body)];
        assert_eq!(found[0], found[1], "{body}");
        // The other slot is declared as well, if there is one.
        found[0].contains("string internal")
    };
    let halved = |mask: &str| format!("5f54 80 6001 16 60a0 52 6001 1c {mask} 16 6080 52");
    assert!(is_text(&halved("607f")));
    assert!(is_text(&with(flag, negated, mask, half)));
    assert!(is_text(&with(flag, negated, mask, "6002 90 04")));
    for other in [
        with("6002 16", negated, mask, half),
        with("6001 17", negated, mask, half),
        with(flag, "6001 03", mask, half),
        with(flag, "5f 90 03", mask, half),
        with(flag, "5f 01", mask, half),
        with(flag, negated, "60ff 17", half),
        with(flag, negated, "607f 18", half),
        with(flag, negated, mask, "6002 1c"),
        with(flag, negated, mask, "6001 1b"),
        // The lowest bit of another slot, although that of this one is looked at too.
        with("50 5f54 6001 16 50 6001 54 6001 16", negated, mask, half),
        // The other way around: half of the other slot.
        with(flag, negated, mask, "50 6001 54 6001 1c"),
        // A literal mask, which is that of the length only if it has 7 bits.
        halved("603f"),
        halved("60ff"),
    ] {
        assert!(!is_text(&other), "{other}");
    }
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

/// Slots of a variable that is not a value type alone, by solc's rules.
fn slots(ty: &str, structs: &BTreeMap<String, u64>) -> u64 {
    let array = (ty.strip_suffix(']')).and_then(|rest| rest.rsplit_once('['));
    match array.map(|(element, len)| (element, len.parse::<u64>())) {
        Some((element, Ok(len))) if is_value(element) => {
            len.div_ceil(32 / u64::from(size(element)))
        }
        Some((element, Ok(len))) => len * slots(element, structs),
        _ => structs.get(ty).copied().unwrap_or(1),
    }
}

fn is_value(ty: &str) -> bool {
    !ty.ends_with(']') && !ty.starts_with("mapping") && !ty.starts_with("Slot_") && ty != "string"
}

/// Slot and byte that solc gives each variable: a value shares the slot of the one before if it fits,
/// everything else starts a slot, and so does what follows an array or struct.
fn solc_layout(declarations: &[String]) -> BTreeMap<String, (u64, u32)> {
    let (mut slot, mut byte) = (0, 0);
    let mut layout = BTreeMap::new();
    let mut structs = BTreeMap::new();
    let mut inside = None;
    for line in declarations {
        if let Some(name) = line.strip_prefix("struct ") {
            inside = name.strip_suffix(" {");
            continue;
        }
        if line == "}" {
            let name = inside.take().expect("a struct that ends");
            structs.insert(name.to_string(), slot + u64::from(byte > 0));
            (slot, byte) = (0, 0);
            continue;
        }
        let split = (line.split_once(" internal ")).or(line.split_once(" private "));
        let member = || inside.and(line.rsplit_once(' '));
        let Some((ty, name)) = split.or_else(member) else {
            continue;
        };
        let bytes = if is_value(ty) { size(ty) } else { 32 };
        if byte + bytes > 32 {
            (slot, byte) = (slot + 1, 0);
        }
        if inside.is_none() {
            layout.insert(name.trim_end_matches(';').to_string(), (slot, byte));
        }
        if is_value(ty) {
            byte += bytes;
        } else {
            (slot, byte) = (slot + slots(ty, &structs), 0);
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
        let expected = expected(contract);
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
        // Arrays of arrays without end, and strides and lengths of any size.
        format!("{} 5f l: 81 01 80 54 50 @l 56", checked("6005", PANIC)),
        format!("{} {max} 02 6001 01 54 50", checked("6005", PANIC)),
        format!("{} 5f 02 6001 01 54 50", checked("6005", PANIC)),
        format!("{} 5f 90 04 6001 01 54 50", checked("63ffffffff", PANIC)),
        // Texts of texts.
        "5f54 80 6001 16 15 610100 02 6001 90 03 16 6002 90 04 5f55".to_string(),
    ] {
        storage(&body);
        storage_at("0 1 m2 3", &body);
    }
    // At the end of the slots that are declared.
    let last = format!("{} 67{} 01 54 50", checked("6005", PANIC), "ff".repeat(8));
    let found = storage_at("ffffffffffffffff", &last);
    assert_eq!(found, "uint256[5] internal slot_ffffffffffffffff;");
}
