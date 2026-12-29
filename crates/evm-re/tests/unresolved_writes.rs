//! A write to a slot that is not known can change any variable, so a report that calls one of them `read` has to count
//! such writes. If the code limits how far the slot can be, the report calls the variables within reach written instead.
//! Random programs run in an interpreter, and no run may write what is only `read` without such a count.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};
use oracle::generate::{Rng, interesting_words};
use oracle::{Input, Machine, U256, keccak};

const MATRIX: &str = include_str!("fixtures/unresolved_writes/matrix.txt");
/// `next` of the struct at a hash in `far-index`.
const BEHIND_THE_FAR_ARRAY: &str =
    "0x4b9772919676af69ab640b3a5f6d1993faff059cd0e2f6591fa747fb63514204";
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;

fn analyze(code: &[u8]) -> SymbolicSummary {
    let insns = disassemble(code);
    analyze_symbolic(&insns, &ControlFlowGraph::build(&insns))
}

fn access_to(summary: &SymbolicSummary, slot: &str) -> Option<StorageAccessKind> {
    let mut slots = summary.storage_slots.iter();
    let found = slots.find(|s| s.slot == slot && !s.is_mapping);
    found.map(|slot| slot.access.clone())
}

/// How many writes have an unknown slot, and how `slot` is accessed.
fn writes_and_access(code: &str, slot: &str) -> (usize, Option<StorageAccessKind>) {
    let summary = analyze(&hex::decode(code.replace(' ', "")).unwrap());
    (summary.unresolved_storage_writes, access_to(&summary, slot))
}

/// The same for slot 9.
fn summary(code: &str) -> (usize, Option<StorageAccessKind>) {
    writes_and_access(code, "0x9")
}

/// `sload(9)`
const READ_NINE: &str = "600954 50";

#[test]
fn a_write_to_a_computed_slot_is_counted() {
    for (what, write) in [
        ("the caller chooses it", "6007 600435 55"),
        ("the caller chooses it, moved", "6007 600435 6007 90 03 55"),
        ("the caller stored it in memory", "600435 5f52 6007 5f51 55"),
        ("the address of the caller", "6007 33 55"),
        ("the sum of two hashes", "6007 6001 5f52 60205f20 80 01 55"),
        (
            "the hash of something, moved",
            "6007 600435 5f52 60205f20 6001 90 03 55",
        ),
        (
            "an array in place, without a bound",
            "6007 600435 6004 01 55",
        ),
        (
            "nine bytes are added to slot 4",
            "6007 600435 68ffffffffffffffffff 16 6004 01 55",
        ),
    ] {
        let expected = (1, Some(StorageAccessKind::Read));
        assert_eq!(
            summary(&format!("{READ_NINE} {write} 00")),
            expected,
            "{what}"
        );
    }
    // Nothing else is known about the storage of this one.
    assert_eq!(summary("6007 600435 55 00"), (1, None));
}

#[test]
fn a_write_to_a_known_slot_is_not() {
    use StorageAccessKind::{Read, ReadWrite};
    for (what, write, access) in [
        ("a variable", "6007 6009 55", ReadWrite),
        ("only a load from anywhere", "600435 54 50", Read),
        ("a sum of constants", "6007 6005 6004 01 55", ReadWrite),
        (
            "a slot that was in memory",
            "6009 5f52 6007 5f51 55",
            ReadWrite,
        ),
        ("a mapping", "33 5f52 6003 6020 52 6007 60405f20 55", Read),
        (
            "three bits are added to slot 1",
            "6007 600435 6007 16 6001 01 55",
            Read,
        ),
        (
            "three bits are added to slot 2",
            "6007 600435 6007 16 6002 01 55",
            ReadWrite,
        ),
        (
            "three bits are added to slot 9",
            "6007 600435 6007 16 6009 01 55",
            ReadWrite,
        ),
        (
            "a byte is added to slot 4",
            "6007 600435 60ff 16 6004 01 55",
            ReadWrite,
        ),
        (
            "a byte is added to slot 10",
            "6007 600435 60ff 16 600a 01 55",
            Read,
        ),
        (
            "eight bytes are added to slot 4",
            "6007 600435 67ffffffffffffffff 16 6004 01 55",
            ReadWrite,
        ),
    ] {
        let expected = (0, Some(access));
        assert_eq!(
            summary(&format!("{READ_NINE} {write} 00")),
            expected,
            "{what}"
        );
    }
}

/// The sum of a hash of constants and a large number is a constant, and not an element of the array at slot 1.
#[test]
fn a_large_offset_leads_from_a_hash_to_any_slot() {
    // -keccak256(1)
    let back = "4ef1d2ad89edf8c4d91132028e8195cdf30bb4b5053d4f8cd260341d4805f30a";
    let hash = "6001 5f52 60205f20";
    let write = |offset: &str| format!("{READ_NINE} 6007 {hash} {offset} 01 55 00");
    let variables = |code: &str| {
        let code = hex::decode(code.replace(' ', "")).unwrap();
        let slots = analyze(&code).storage_slots.into_iter();
        slots.map(|s| (s.slot, s.access)).collect::<Vec<_>>()
    };
    use StorageAccessKind::{Read, ReadWrite, Write};
    let slot = |slot: &str, access| (slot.to_string(), access);
    let far = variables(&write(&format!("7f{back} 6009 01")));
    assert_eq!(far, [slot("0x9", ReadWrite)]);
    let near = variables(&write("6009"));
    assert_eq!(near, [slot("0x1", Write), slot("0x9", Read)]);
}

/// Two ways lead to one `SSTORE`, and only one of them knows the slot.
#[test]
fn a_shared_write_counts_if_one_way_does_not_know_the_slot() {
    let shared = |slot: &str| format!("34 6009 57 6009 6010 56 5b {slot} 6010 56 5b 6007 90 55 00");
    for (slot, writes) in [("600435", 1), ("600a 5b", 0), ("6009 5b", 0)] {
        let expected = (writes, Some(StorageAccessKind::Write));
        assert_eq!(summary(&shared(slot)), expected, "{slot}");
    }
}

/// Data behind the code and functions that nothing calls cannot write.
#[test]
fn code_that_cannot_run_is_not_counted() {
    let writes = "6007 600435 55 00";
    assert_eq!(summary(&format!("{READ_NINE} 00 5b {writes}")).0, 0);
    assert_eq!(summary(&format!("{READ_NINE} 00 {writes}")).0, 0);
    // The same code behind a jump to it.
    assert_eq!(summary(&format!("{READ_NINE} 6007 56 5b {writes}")).0, 1);
}

/// `jump(calldataload(4))` can lead to any block with what is on the stack then, also to blocks that other ways reach with
/// a slot that is known. A block that pushes the slot itself does not depend on that.
#[test]
fn behind_a_jump_that_nobody_can_follow_only_the_block_itself_counts() {
    let program = |leave: &str, slot: &str, write: &str| {
        // if (msg.value > 0) { leave } else { goto write, with `slot` on the stack }
        format!("{READ_NINE} 34 600d 57 {slot} 6012 56 5b {leave} 5b {write} 00")
    };
    let jump = "600435 56";
    let stop = "600435 00";
    for (leave, slot, write, writes) in [
        (jump, "6009", "6007 90 55", 1),
        (stop, "6009", "6007 90 55", 0),
        (jump, "5f50", "6007 6009 55", 0),
        (stop, "5f50", "6007 6009 55", 0),
    ] {
        let code = program(leave, slot, write);
        let expected = (writes, Some(StorageAccessKind::ReadWrite));
        assert_eq!(summary(&code), expected, "{code}");
    }
}

/// An array in place whose index can be larger than the array, at slot 5 and at a hash. The variable behind it is written
/// then, and the report says so. Elements of `size` slots only reach a variable whose distance is a multiple of it.
#[test]
fn an_index_in_place_may_reach_another_variable() {
    use StorageAccessKind::{Read, ReadWrite};
    let hash = "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e5";
    // Where the array starts, and the variable four slots behind that, in the code and in the report.
    for (start, behind, slot) in [
        ("6005".to_string(), "6009".to_string(), "0x9".to_string()),
        (
            format!("7f{hash}63"),
            format!("7f{hash}67"),
            format!("0x{hash}67"),
        ),
    ] {
        let element = |slot: &str, last: u8, size: u8| {
            format!("600435 60{last:02x} 16 60{size:02x} 02 {slot} 01")
        };
        let report = |index: &str, read: &str| {
            let code = format!("{read} 54 50 6007 {index} 55 00");
            writes_and_access(&code, &slot)
        };
        for (last, size, access) in [
            (3, 1, Read),
            (7, 1, ReadWrite),
            (1, 4, ReadWrite),
            (1, 3, Read),
            (3, 2, ReadWrite),
            (3, 3, Read),
            (3, 5, Read),
            (7, 0, Read),
        ] {
            let found = report(&element(&start, last, size), &behind);
            assert_eq!(found, (0, Some(access)), "{start}: {last} * {size}");
        }
        // Another array starts four slots behind the first one. In structs of three and five slots, both are members.
        for (size, other_size, access) in [
            (3, 3, Read),
            (5, 5, Read),
            (1, 1, ReadWrite),
            (2, 2, ReadWrite),
            (4, 4, ReadWrite),
            (3, 1, ReadWrite),
            (6, 4, ReadWrite),
        ] {
            let found = report(&element(&start, 7, size), &element(&behind, 3, other_size));
            let expected = (0, Some(access));
            assert_eq!(found, expected, "{start}: {size} and {other_size}");
        }
        // An index of nine bytes is no limit worth the name.
        let far = format!("600435 68{} 16 {start} 01", "ff".repeat(9));
        assert_eq!(report(&far, &behind), (1, Some(Read)), "{start}");
        let load = format!("{behind} 54 50 {} 54 50 00", element(&start, 7, 1));
        let expected = (0, Some(Read));
        assert_eq!(
            writes_and_access(&load, &slot),
            expected,
            "a load changes nothing"
        );
    }
    // Slot 9 is in the array, or in front of it.
    for (slot, access) in [(9, ReadWrite), (10, Read), (2, ReadWrite)] {
        let write = format!("6007 600435 6007 16 60{slot:02x} 01 55");
        assert_eq!(
            summary(&format!("{READ_NINE} {write} 00")),
            (0, Some(access)),
            "{slot}"
        );
    }
}

/// `n <= list.length` bounds nothing if a caller can store any length, and then a mask is the only limit of the index: the
/// array reaches slot 9 with it, and not without such a store.
#[test]
fn an_index_reaches_more_if_the_length_is_broken() {
    use StorageAccessKind::{Read, ReadWrite};
    // calldata[4] <= sload(0), or it ends at the last JUMPDEST. Then sstore(5 + (calldata[4] >> 95 & 15), 7).
    let write = "600435 6000 54 8111 60END 57 605f 1c 600f 16 6007 90 6005 01 55 5b 00";
    let code = |store: &str, start: usize| {
        let write = write.replace("END", &format!("{:02x}", start + 24));
        format!("{READ_NINE} {store} {write}")
    };
    let head = READ_NINE.replace(' ', "").len() / 2;
    let fixed = summary(&code("", head));
    assert_eq!(fixed, (0, Some(Read)));
    // Another way stores what the caller sends at slot 0, behind the first one.
    let start = head + 6;
    let store = format!("602435 60{:02x} 57", start + 26);
    let code = format!("{} 5b 600435 6000 55 00", code(&store, start));
    assert_eq!(summary(&code), (0, Some(ReadWrite)));
}

/// A jump to an address of the caller can enter a block with any stack. Its write is known on the other way, and has only the
/// limit of its mask on this one.
#[test]
fn a_block_that_can_be_entered_with_any_stack_reaches_more() {
    use StorageAccessKind::{Read, ReadWrite};
    let head = READ_NINE.replace(' ', "").len() / 2;
    let block = "5b 6007 16 6005 01 55 00";
    let (free, at) = (head + 22, head + 13);
    let known = format!("{READ_NINE} 602435 60{free:02x} 57 6007 6001 60{at:02x} 56 {block}");
    assert_eq!(summary(&format!("{known} 5b 00")), (0, Some(Read)));
    let open = format!("{known} 5b 6007 600435 604435 56");
    assert_eq!(summary(&open), (0, Some(ReadWrite)));
}

/// The code begins like solc's dispatcher, so the word at 0x80 is private and survives a store to an address of the caller. Only
/// the exploration that assumes this knows that slot 9 is read, and only the one without limits for stored lengths knows how
/// far the index goes.
#[test]
fn what_one_exploration_finds_is_in_reach_of_another_one() {
    use StorageAccessKind::{Read, ReadWrite};
    let fixed = "60a0604052 60043610603457 6009608052 600160443552 6080515450 6004356000548111 603457 605f1c600f16 6007906005 0155 5b00";
    assert_eq!(summary(fixed), (0, Some(Read)));
    // Another way stores what the caller sends at slot 0.
    let broken = "60a0604052 60043610603a57 6009608052 600160443552 6080515450 602435603c57 6004356000548111 603a57 605f1c600f16 6007906005 0155 5b00 5b6004356000 5500";
    assert_eq!(summary(broken), (0, Some(ReadWrite)));
}

/// The optimizer writes `keccak256(8)` as a literal, behind which a list at slot 8 has its elements. `list[k]` and `list[1]`
/// are the same variable then, but not if there is no list, and not what is farther away than any element.
#[test]
fn an_index_into_a_list_stays_in_the_list() {
    let hash = "f3f7a9fe364faab93b216da50a3214154f22a0a2b415b2";
    let [first, second, far] = [
        "3a84c8169e8b636ee3",
        "3a84c8169e8b636ee4",
        "3b84c8169e8b636ee3",
    ];
    use StorageAccessKind::{Read, ReadWrite};
    let length = "6008 54 50";
    let bits = |n: usize| format!("{:02x} {} 16", 0x5f + n, "ff".repeat(n));
    // How many writes are unknown, and what the report says about `other` if it is a variable of its own.
    for (length, other, mask, expected) in [
        (length, second, bits(1), (0, None)),
        ("", second, bits(1), (0, Some(ReadWrite))),
        (length, far, bits(1), (0, Some(Read))),
        (length, far, bits(12), (1, Some(Read))),
    ] {
        let write = format!("6007 600435 {mask} 7f{hash}{first} 01 55");
        let code = format!("{READ_NINE} {length} 7f{hash}{other} 54 50 {write} 00");
        let found = writes_and_access(&code, &format!("0x{hash}{other}"));
        assert_eq!(found, expected, "{length} {other} {mask}");
    }
}

/// Whoever writes the contract can choose a key and then the distance from its element to `owner`. That is as long as a
/// hash, and members and elements of real variables are not that far away.
#[test]
fn a_long_literal_leads_from_an_element_to_any_slot() {
    let element = "600435 5f52 6001 6020 52 60405f20";
    let nested = "33 5f52 6001 6020 52 60405f20 6020 52 600435 5f52 60405f20";
    let word = |first: &str, last: &str| format!("7f{first:0<62}{last}");
    let zeros = |bytes: usize| "00".repeat(bytes);
    let ones = |bytes: usize| "ff".repeat(bytes);
    // 9 - keccak256(0x1234 . 1), as in the matrix, and halves of such a number.
    let far = word("3c1f9ab4e80277d1", "09");
    let index = "600435 60ff 16 01";
    for (what, moves, writes) in [
        ("nowhere", String::new(), 0),
        ("a member", "6003 01".into(), 0),
        ("an element", index.into(), 0),
        (
            "behind a huge array",
            format!("{} 01", word(&(zeros(16) + "80"), "00")),
            0,
        ),
        (
            "the one before",
            format!("{index} {} 01", word(&ones(31), "ff")),
            0,
        ),
        ("one literal", format!("{far} 01"), 1),
        ("two literals", format!("{far} 01 {far} 01"), 1),
        ("a literal and a member", format!("{far} 01 6003 01"), 1),
        ("an index and a literal", format!("{index} {far} 01"), 1),
        ("subtracted", format!("{far} 90 03"), 1),
        (
            "2^128",
            format!("{} 01", word(&(zeros(15) + "01"), "00")),
            1,
        ),
        (
            "an index and -2^128",
            format!("{index} {} 01", word(&ones(16), "00")),
            0,
        ),
        (
            "an index and less",
            format!("{index} {} 01", word(&(ones(15) + "fe"), "00")),
            1,
        ),
    ] {
        for start in [element, nested] {
            let code = format!("{READ_NINE} 6007 {start} {moves} 55 00");
            let expected = (writes, Some(StorageAccessKind::Read));
            assert_eq!(summary(&code), expected, "{what}");
        }
    }
}

/// Each row is `<program> <kind> <compiler/setting> <code>`. In every program, `owner` is at slot 0 and has a getter, and
/// one function writes. `open` ones write to a slot that is computed, and in all but `caller`, whoever calls the function
/// can overwrite `owner` or another variable with a getter. `known` ones look alike and write their own variable only. So
/// do `length` ones, but nothing in the code bounds the length that is stored, and the count may include them.
#[test]
fn compiled_writes_that_reach_another_variable_are_not_silent() {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let mut seen = std::collections::BTreeMap::new();
    for row in rows {
        let cols: Vec<&str> = row.split(' ').collect();
        let &[name, kind, build, code] = cols.as_slice() else {
            panic!("four columns in {row}");
        };
        let summary = analyze(&hex::decode(code).unwrap());
        let owner = access_to(&summary, "0x0").expect("the getter reads it");
        let writes = summary.unresolved_storage_writes;
        // The slot of one program is computed from constants, and two add a byte to it. So the report can name the variable
        // that they overwrite: `owner`, or the one behind the array.
        let named = match name {
            "constant-offset" => Some("0x0"),
            "fixed-masked" => Some("0x5"),
            "far-index" => Some(BEHIND_THE_FAR_ARRAY),
            _ => None,
        };
        let is_named = owner == StorageAccessKind::ReadWrite;
        assert_eq!(is_named, name == "constant-offset", "{name} {build}");
        match (kind, named) {
            ("open", Some(slot)) => {
                let found = (writes, access_to(&summary, slot));
                let expected = (0, Some(StorageAccessKind::ReadWrite));
                assert_eq!(found, expected, "{name} {build}: {slot}");
            }
            ("open", None) => assert_eq!(writes, 1, "{name} {build}"),
            ("known", _) => assert_eq!(writes, 0, "{name} {build}"),
            _ => assert_eq!(kind, "length"),
        }
        *seen.entry(kind).or_insert(0) += 1;
    }
    assert!(
        seen.len() == 3 && seen.values().all(|&n| n > 15),
        "{seen:?}"
    );
}

fn push32(code: &mut Vec<u8>, word: U256) {
    code.push(0x7f);
    code.extend(word.to_be());
}

/// A number to add to an address that is `from` in some run: it leads to one of the first slots, or not far away.
fn distance(rng: &mut Rng, from: U256) -> U256 {
    let small = U256::from(rng.below(12) as u64);
    match rng.below(6) {
        0..=2 => small.sub(from),
        3 => small,
        4 => small.neg(),
        _ => small.add(U256::from(1).shl(rng.pick(&[64, 127, 128, 191, 192, 255]))),
    }
}

/// Code that pushes one word: a constant, something the caller chooses, or what is computed from two such words, on the
/// stack, through memory, by a hash, or on one of two ways that meet again.
fn word(rng: &mut Rng, code: &mut Vec<u8>, depth: usize) {
    let kind = if depth == 0 {
        rng.below(5)
    } else {
        rng.below(16)
    };
    match kind {
        0..=2 => code.extend([0x60, rng.below(8) as u8]),
        3 => code.extend([0x60, rng.pick(&[0, 4, 0x24]), 0x35]),
        4 => code.push(rng.pick(&[0x33, 0x34, 0x36])),
        5..=7 => {
            word(rng, code, depth - 1);
            word(rng, code, depth - 1);
            // ADD, MUL, SUB, AND, OR, XOR, SHL, SHR
            code.push(rng.pick(&[0x01, 0x01, 0x02, 0x03, 0x16, 0x17, 0x18, 0x1b, 0x1c]));
        }
        8 | 9 => {
            // An index with a bound.
            word(rng, code, depth - 1);
            code.extend([0x60, rng.pick(&[1, 3, 7, 0xff]), 0x16]);
            code.extend([0x60, rng.below(8) as u8, 0x01]);
        }
        10 => {
            let at = rng.pick(&[0, 0x20, 0x40]);
            word(rng, code, depth - 1);
            code.extend([0x60, at, 0x52, 0x60, at, 0x51]);
        }
        11 => {
            word(rng, code, depth - 1);
            code.extend([0x5f, 0x52, 0x60, rng.pick(&[0x20, 0x20, 0x40]), 0x5f, 0x20]);
        }
        12 => {
            // (hash + word) - hash
            word(rng, code, depth - 1);
            code.extend([0x60, 0x20, 0x5f, 0x20, 0x80, 0x91, 0x01, 0x03]);
        }
        13 => {
            // An element of the mapping at `slot`, and a literal that was chosen for the key in one of the runs.
            let slot = U256::from(rng.below(8) as u64);
            let key = rng.pick(&interesting_words());
            code.extend([0x60, rng.pick(&[4, 0x24]), 0x35, 0x5f, 0x52]);
            code.extend([0x60, slot.0[0] as u8, 0x60, 0x20, 0x52]);
            code.extend([0x60, 0x40, 0x5f, 0x20]);
            let hash = keccak(&[key.to_be(), slot.to_be()].concat());
            push32(code, distance(rng, hash));
            code.push(0x01);
        }
        14 => {
            // An index into structs at a hash, moved like that.
            let first = keccak(&[rng.below(4) as u8]);
            code.extend([0x60, rng.pick(&[4, 0x24]), 0x35]);
            code.extend([0x60, rng.pick(&[1, 3, 7]), 0x16]);
            code.extend([0x60, rng.pick(&[1, 2, 3]), 0x02]);
            push32(code, first);
            code.push(0x01);
            push32(code, distance(rng, first));
            code.push(0x01);
        }
        _ => {
            // msg.value ? word : word
            let label = |code: &mut Vec<u8>, jump: u8| {
                code.extend([0x61, 0, 0, jump]);
                code.len() - 3
            };
            code.push(0x34);
            let other = label(code, 0x57);
            word(rng, code, depth - 1);
            let end = label(code, 0x56);
            for (hole, is_last) in [(other, false), (end, true)] {
                let pc = u16::try_from(code.len()).unwrap().to_be_bytes();
                code[hole..hole + 2].copy_from_slice(&pc);
                code.push(0x5b);
                if !is_last {
                    word(rng, code, depth - 1);
                }
            }
        }
    }
}

/// Reads slots 0 to 11, sometimes as the first ones of arrays, and writes one or two that are computed.
fn program(rng: &mut Rng) -> Vec<u8> {
    let mut code = Vec::new();
    for slot in 0..12 {
        if rng.below(4) == 0 {
            code.extend([0x60, 4, 0x35, 0x60, rng.pick(&[1, 3, 7]), 0x16]);
            code.extend([0x60, rng.pick(&[1, 2, 3]), 0x02]);
            code.extend([0x60, slot, 0x01, SLOAD, 0x50]);
        } else {
            code.extend([0x60, slot, SLOAD, 0x50]);
        }
    }
    for _ in 0..1 + rng.below(2) {
        code.extend([0x60, 7]);
        word(rng, &mut code, 3);
        code.push(SSTORE);
    }
    code.push(0x00);
    code
}

#[derive(Default)]
struct Count {
    /// Programs of which a run writes.
    writing: usize,
    /// Those that report a slot for every write.
    known: usize,
    /// Those where a run writes a slot that is only `read` in the report, which counts the write.
    counted: usize,
}

fn check(seed: u64, count: &mut Count) {
    let mut rng = Rng(seed);
    let code = program(&mut rng);
    let summary = analyze(&code);
    let pool = interesting_words();
    let mut written = Vec::new();
    for _ in 0..12 {
        let input = Input::random(&mut rng, &[], &pool);
        let mut machine = Machine::new(&code, &input);
        loop {
            if machine.opcode() == SSTORE && machine.stack.len() > 1 {
                written.extend(machine.peek(0));
            }
            if machine.step().is_some() {
                break;
            }
        }
    }
    if written.is_empty() {
        return;
    }
    // The first slots are the variables of the program, and whatever is behind a hash belongs to a list or a mapping.
    let is_only_read = |slot: &U256| {
        let digits = hex::encode(slot.to_be());
        let short = format!("0x{}", digits.trim_start_matches('0'));
        let short = if short == "0x" { "0x0" } else { &short };
        access_to(&summary, short) == Some(StorageAccessKind::Read)
    };
    let mut slots = summary.storage_slots.iter();
    let is_silent = slots.all(|slot| slot.access == StorageAccessKind::Read);
    let is_wrong = is_silent || written.iter().any(is_only_read);
    count.writing += 1;
    if summary.unresolved_storage_writes == 0 {
        let code = hex::encode(&code);
        assert!(
            !is_wrong,
            "seed {seed}: {written:x?} {:?}\n{code}",
            summary.storage_slots
        );
        count.known += 1;
    } else if is_wrong {
        count.counted += 1;
    }
}

fn check_all(seeds: std::ops::Range<u64>) -> [usize; 3] {
    const THREADS: usize = 4;
    let run = &|shard: usize| {
        let mut count = Count::default();
        let seeds = seeds.clone().skip(shard).step_by(THREADS);
        seeds.for_each(|seed| check(seed, &mut count));
        [count.writing, count.known, count.counted]
    };
    let counts = std::thread::scope(|scope| {
        let shards = (0..THREADS).map(|i| scope.spawn(move || run(i)));
        let shards: Vec<_> = shards.collect();
        let counts = shards.into_iter().map(|shard| shard.join().unwrap());
        counts.fold([0; 3], |sum, count| {
            std::array::from_fn(|i| sum[i] + count[i])
        })
    });
    println!("programs that write, know each slot, and are saved by the count: {counts:?}");
    counts
}

#[test]
fn no_run_writes_a_slot_that_is_only_read_unless_a_write_is_counted() {
    let [_, known, counted] = check_all(0..6_000);
    assert!(known > 1_000 && counted > 300, "{known} {counted}");
}

/// `STORAGE_SEEDS=200000 cargo test --release -p evm-re --test unresolved_writes -- --ignored --nocapture`
#[test]
#[ignore = "takes as long as it is asked to"]
fn more_programs() {
    let seeds = std::env::var("STORAGE_SEEDS").map_or(100_000, |n| n.parse().unwrap());
    check_all(6_000..6_000 + seeds);
}

/// Programs that are cut off anywhere or have a wrong byte are analyzed without a panic.
#[test]
fn broken_programs_are_analyzed() {
    let mut rng = Rng(7);
    let mut rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let codes = rows.by_ref().step_by(9).map(|row| row.rsplit(' ').next());
    for code in codes.map(|code| hex::decode(code.unwrap()).unwrap()) {
        for _ in 0..40 {
            let mut broken = code[..1 + rng.below(code.len())].to_vec();
            let at = rng.below(broken.len());
            broken[at] = rng.next() as u8;
            analyze_bytecode(&broken);
        }
    }
}
