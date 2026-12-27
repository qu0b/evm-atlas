//! A write to a slot that is not known can change any variable, so a report that calls one of them `read` has to count
//! such writes. Random programs run in an interpreter, and no run may write what is only `read` without such a count.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};
use oracle::generate::{Rng, interesting_words};
use oracle::{Input, Machine, U256};

const MATRIX: &str = include_str!("fixtures/unresolved_writes/matrix.txt");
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

/// How many writes have an unknown slot, and how slot 9 is accessed.
fn summary(code: &str) -> (usize, Option<StorageAccessKind>) {
    let summary = analyze(&hex::decode(code.replace(' ', "")).unwrap());
    (
        summary.unresolved_storage_writes,
        access_to(&summary, "0x9"),
    )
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
            "a byte is added to slot 4",
            "6007 600435 60ff 16 6004 01 55",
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
            "three bits are added to slot 9",
            "6007 600435 6007 16 6009 01 55",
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

/// An array in place whose index can be larger than the array, and structs in place, whose members lie between each other.
#[test]
fn an_index_in_place_may_reach_another_variable() {
    let element = |slot: u8, last: u8| format!("600435 60{last:02x} 16 60{slot:02x} 01");
    let write = |slot, last| format!("6007 {} 55", element(slot, last));
    let read = |slot, last| format!("{} 54 50", element(slot, last));
    // Slot 9 is behind an array of 4 at slot 5 or of 8 at slot 2, and in an array of 8.
    for (slot, last, writes) in [(5, 3, 0), (2, 7, 1), (5, 7, 1), (9, 7, 0), (10, 7, 0)] {
        let code = format!("{READ_NINE} {} 00", write(slot, last));
        assert_eq!(summary(&code).0, writes, "{slot} to {}", slot + last);
    }
    let load = format!("{READ_NINE} {} 00", read(2, 7));
    assert_eq!(summary(&load).0, 0, "a load changes nothing");
    // The members at slots 5 and 9 of structs in one array.
    let structs = format!("{} {} 00", write(5, 7), read(9, 7));
    assert_eq!(summary(&structs), (0, Some(StorageAccessKind::Read)));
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
        // The slot of one program is computed from constants, so the report can name `owner`.
        let is_named = owner == StorageAccessKind::ReadWrite;
        assert_eq!(is_named, name == "constant-offset", "{name} {build}");
        match kind {
            "open" => assert!(is_named || writes == 1, "{name} {build}: {writes}"),
            "known" => assert_eq!(writes, 0, "{name} {build}"),
            _ => assert_eq!(kind, "length"),
        }
        *seen.entry(kind).or_insert(0) += 1;
    }
    assert!(
        seen.len() == 3 && seen.values().all(|&n| n > 15),
        "{seen:?}"
    );
}

/// Code that pushes one word: a constant, something the caller chooses, or what is computed from two such words, on the
/// stack, through memory, by a hash, or on one of two ways that meet again.
fn word(rng: &mut Rng, code: &mut Vec<u8>, depth: usize) {
    let kind = if depth == 0 {
        rng.below(5)
    } else {
        rng.below(14)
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

/// Reads slots 0 to 11, and writes one or two that are computed.
fn program(rng: &mut Rng) -> Vec<u8> {
    let mut code: Vec<u8> = (0..12).flat_map(|slot| [0x60, slot, SLOAD, 0x50]).collect();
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
