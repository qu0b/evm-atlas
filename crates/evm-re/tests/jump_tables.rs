//! Code that looks up in a table where to jump: the walk from PC 0 must get to each entry, and to nothing else.
//!
//! What it misses is taken for data, and then no finding comes from there. So everything that runs in an execution has to
//! be in the runnable blocks. What it adds is data that is read as code.

#[path = "common/evm.rs"]
#[allow(dead_code)]
mod evm;
mod timing;

use evm::{Call, Rng, Word, run};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::runnable_cfg;
use std::collections::BTreeSet;
use std::time::Duration;
use timing::timed;

/// The addresses of the blocks that the walk gets to.
fn runnable(code: &[u8]) -> BTreeSet<usize> {
    let insns = disassemble(code);
    let runnable = runnable_cfg(&insns, &ControlFlowGraph::build(&insns));
    runnable.blocks.into_keys().collect()
}

fn hex(code: &str) -> Vec<u8> {
    hex::decode(code.replace(' ', "")).unwrap()
}

/// Rows of `fixtures/jump_tables/dense.txt`: the name of the build, and the code without the immutable that deployment
/// appends.
fn builds() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let rows = include_str!("fixtures/jump_tables/dense.txt").lines();
    let rows = rows.filter(|row| !row.starts_with('#'));
    rows.map(|row| row.rsplit_once(' ').unwrap())
        .map(|(name, code)| (name, hex(code)))
}

/// The positions of the entries of the second table: a selector, two bytes with an address, and one or two more.
fn entries(name: &str, code: &[u8]) -> Vec<usize> {
    let mut signatures: Vec<String> = if name.starts_with("Single") {
        ["a(uint256)", "b()", "c()", "d(uint256)", "e()"]
            .map(String::from)
            .into()
    } else {
        (1..=20).map(|i| format!("f{i:02}()")).collect()
    };
    if name.starts_with("Dense") {
        signatures.extend(["key()", "wide(uint256[9])"].map(String::from));
    }
    let position = |signature: String| {
        let selector = hex(&evm_re::keccak256_hex(signature.as_bytes())[2..10]);
        let mut found = code
            .windows(4)
            .enumerate()
            .filter(|(_, at)| *at == selector);
        let (at, _) = found
            .next()
            .unwrap_or_else(|| panic!("{name}: {signature}"));
        assert_eq!(found.next(), None, "{name}: {signature}");
        at
    };
    signatures.into_iter().map(position).collect()
}

/// To save code, Vyper looks up where a second table is, and there where to jump. Both lie behind the code.
#[test]
fn a_jump_through_two_tables_lands_only_at_the_entries_of_the_second_one() {
    let mut count = 0;
    for (name, code) in builds() {
        // The immutable is a word with JUMPDEST; CALLER; SELFDESTRUCT.
        let tail = code.len() + 29;
        let is_kept =
            |code: &[u8], word: [u8; 32]| runnable(&[code, &word].concat()).contains(&tail);
        let mut word = [0x00; 32];
        word[29..].copy_from_slice(&[0x5b, 0x33, 0xff]);
        assert!(!is_kept(&code, word), "{name}");

        for entry in entries(name, &code) {
            let mut code = code.clone();
            code[entry + 4..entry + 6].copy_from_slice(&(tail as u16).to_be_bytes());
            assert!(is_kept(&code, word), "{name}: the entry at {entry}");
            // Next to the `JUMPDEST`: the jump fails.
            code[entry + 5] -= 1;
            assert!(!is_kept(&code, word), "{name}: the entry at {entry}");
            count += 1;
        }
    }
    assert_eq!(count, 7 * (22 + 5));
}

/// The first table says how many entries the second one has. What follows the last one is data.
#[test]
fn an_entry_behind_the_second_table_counts_only_if_the_first_one_says_so() {
    let mut count = 0;
    for (name, code) in builds().filter(|(name, _)| name.starts_with("Single")) {
        // The immutable begins like one more entry, with the address of its last `JUMPDEST`.
        let tail = code.len() + 29;
        let mut word = [0x00; 32];
        word[4..6].copy_from_slice(&(tail as u16).to_be_bytes());
        word[29..].copy_from_slice(&[0x5b, 0x33, 0xff]);
        assert!(
            !runnable(&[&code[..], &word].concat()).contains(&tail),
            "{name}"
        );

        // The only entry of the first table lies in front of the second one, and ends with the number of entries.
        let mut code = code;
        let size = entries(name, &code).into_iter().min().unwrap() - 1;
        assert_eq!(code[size], 5, "{name}");
        code[size] += 1;
        assert!(
            runnable(&[&code[..], &word].concat()).contains(&tail),
            "{name}"
        );
        count += 1;
    }
    assert_eq!(count, 7);
}

/// If the tables are missing, an entry can have any value. The first one is enough to see that the target is not known.
#[test]
fn tables_that_are_cut_off_cost_little() {
    let mut count = 0;
    let (_, spent) = timed(|| {
        for (_, code) in builds() {
            for len in (0..code.len()).step_by(20) {
                runnable(&code[..len]);
                count += 1;
            }
        }
    });
    assert!(count > 200, "{count}");
    // About 0.1 s in a debug build. Looking at all values takes more than 16 s.
    assert!(spent < Duration::from_secs(2), "{spent:?}");
}

const BLOCKS: usize = 0xa0;
const TABLES: usize = BLOCKS + 2 * 16;

fn push(n: usize) -> Vec<u8> {
    vec![0x61, (n >> 8) as u8, n as u8]
}

/// A program that looks up in one or two tables where to jump, and the places that it can jump to. At [`BLOCKS`] there are 16
/// times `JUMPDEST; STOP`, and at [`TABLES`] the tables and other data.
fn program(rng: &mut Rng) -> (Vec<u8>, BTreeSet<usize>) {
    let mut code: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    let noise = |rng: &mut Rng, len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| rng.pick(&[0x00, 0x5b, 0x60, 0x11, 0xff, 0x7f]))
            .collect()
    };
    let gap = rng.below(9);
    data.extend(noise(rng, gap));

    // Where to jump: `(entry >> shift) & 0xffff`.
    let size = 2 + rng.pick(&[0, 1, 2, 5, 6, 7, 30]);
    let shift = rng.below((size - 1).min(8));
    let mut lands = BTreeSet::new();
    let mut table = |rng: &mut Rng, data: &mut Vec<u8>, entries: usize| {
        let start = TABLES + data.len();
        for _ in 0..entries {
            let to = match rng.below(8) {
                0 => rng.below(0x180),
                _ => BLOCKS + 2 * rng.below(16),
            };
            let mut entry = noise(rng, size);
            entry[size - shift - 2..size - shift].copy_from_slice(&(to as u16).to_be_bytes());
            data.extend(entry);
            lands.insert(to);
        }
        start
    };

    // An index below `n` that the caller chooses. With `n` on the stack, it takes that one.
    let index = |rng: &mut Rng, n: Option<usize>| {
        let chosen = rng.pick(&["5f35", "5f3560e01c", "6004356103e702", "5f35600a1c"]);
        let chosen = hex(chosen);
        match n {
            None => [&chosen[..], &[0x06]].concat(),
            Some(n) if n.is_power_of_two() && rng.below(2) == 0 => match rng.below(2) {
                0 => [chosen, push(n - 1), vec![0x16]].concat(),
                _ => [push(n - 1), chosen, vec![0x16]].concat(),
            },
            Some(n) => [push(n), chosen, vec![0x06]].concat(),
        }
    };
    let times = |rng: &mut Rng, size: usize| match rng.below(3) {
        0 if size.is_power_of_two() => vec![0x60, size.trailing_zeros() as u8, 0x1b],
        1 => [push(size), vec![0x90, 0x02]].concat(),
        _ => [push(size), vec![0x02]].concat(),
    };
    // PUSH2 size; `address`; PUSH2 to; CODECOPY; PUSH2 from; MLOAD
    let load = |rng: &mut Rng, size: usize| {
        let from = rng.pick(&[0, 32, 7]);
        [push(from + 32 - size), vec![0x39], push(from), vec![0x51]].concat()
    };

    let n = 1 + rng.below(6);
    if rng.below(2) == 0 {
        let start = table(rng, &mut data, n);
        code.extend(push(size));
        code.extend(index(rng, Some(n)));
        code.extend(times(rng, size));
        code.extend(push(start));
        code.push(0x01);
        code.extend(load(rng, size));
    } else {
        // An entry of the first table: noise, the address of a second table, noise, and how many entries that has.
        let seconds: Vec<(usize, usize)> = (0..n)
            .map(|_| {
                let entries = rng.below(4);
                // `MOD` by 0 gives 0.
                (table(rng, &mut data, entries.max(1)), entries)
            })
            .collect();
        let gap = rng.below(9);
        data.extend(noise(rng, gap));
        let first = TABLES + data.len();
        for (start, entries) in seconds {
            data.extend(noise(rng, 2));
            data.extend((start as u16).to_be_bytes());
            data.extend(noise(rng, 1));
            data.push(entries as u8);
        }
        code.extend(push(6));
        code.extend(index(rng, Some(n)));
        code.extend(times(rng, 6));
        code.extend(push(first));
        code.push(0x01);
        code.extend(load(rng, 6));
        // PUSH2 size; DUP2; PUSH1 0xff; AND; index; times; DUP3; PUSH1 16; SHR; PUSH2 0xffff; AND; ADD
        code.extend(push(size));
        code.extend(hex("8160ff16"));
        code.extend(index(rng, None));
        code.extend(times(rng, size));
        code.extend(hex("8260101c61ffff1601"));
        code.extend(load(rng, size));
    }
    // The address can be computed in this block or in the next one.
    let compute = [vec![0x60, 8 * shift as u8, 0x1c], hex("61ffff16")].concat();
    let branch = |code: &Vec<u8>| [vec![0x34], push(code.len() + 5), vec![0x57, 0x5b]].concat();
    match rng.below(3) {
        0 => code.extend(compute),
        1 => {
            code.extend(branch(&code));
            code.extend(compute);
        }
        _ => {
            code.extend(compute);
            code.extend(branch(&code));
        }
    }
    code.push(0x56);
    assert!(code.len() <= BLOCKS, "{}", code.len());
    code.resize(BLOCKS, 0xfe);
    code.extend([0x5b, 0x00].repeat(16));
    code.extend(data);
    let end = noise(rng, 40);
    code.extend(end);
    (code, lands)
}

/// Runs `code` with many inputs, and returns where the first jump out of the dispatcher landed.
fn entered(code: &[u8], rng: &mut Rng) -> BTreeSet<usize> {
    let mut entered = BTreeSet::new();
    for _ in 0..40 {
        let input: Vec<u8> = (0..36).map(|_| rng.next() as u8).collect();
        let call = Call {
            code,
            input: &input,
            value: (rng.below(2) as u64).into(),
            caller: Word::MAX,
            pool: &[Word::MAX],
        };
        let ran = run(&call, rng, 1_000);
        entered.extend(ran.into_iter().find(|&pc| pc >= BLOCKS));
    }
    entered
}

/// The walk gets to every block that an execution enters, and to no other one.
#[test]
fn random_tables_are_read_completely() {
    let mut rng = Rng::new(1);
    let (mut lands_seen, mut hidden) = (0, 0);
    for seed in 0..1_000 {
        let (code, lands) = program(&mut Rng::new(seed));
        let insns = disassemble(&code);
        let jumpdests = ControlFlowGraph::build(&insns).valid_jumpdests;
        let jumpdests: BTreeSet<usize> = jumpdests.into_iter().filter(|&pc| pc >= BLOCKS).collect();
        let lands: BTreeSet<usize> = lands.intersection(&jumpdests).copied().collect();
        let entered = entered(&code, &mut rng);
        assert!(entered.is_subset(&lands), "{seed}: the test is wrong");

        let kept: BTreeSet<usize> = runnable(&code).intersection(&jumpdests).copied().collect();
        assert!(
            kept.is_superset(&entered),
            "{seed}: {} misses {entered:?}",
            hex::encode(&code)
        );
        assert!(kept.is_superset(&lands), "{seed}: {}", hex::encode(&code));
        // Behind a `JUMPDEST` in the data, the walk goes on.
        if lands.iter().all(|&to| to < TABLES) {
            assert_eq!(kept, lands, "{seed}: {}", hex::encode(&code));
            hidden += jumpdests.len() - kept.len();
        }
        lands_seen += entered.len();
    }
    assert!(
        lands_seen > 2_000 && hidden > 5_000,
        "{lands_seen} {hidden}"
    );
}

/// Where the caller can make up a part of the address, the jump may land anywhere. Each of these programs has a twin that
/// looks almost the same and gets only to its entries.
#[test]
fn an_address_that_a_table_gives_only_in_part_is_not_known() {
    const HIDDEN: usize = 0x110;
    // From 0x120 on: the tables.
    let program = |code: &str, tables: &str| {
        let mut code = hex(code);
        assert!(code.len() < HIDDEN);
        code.resize(0x100, 0xfe);
        code.extend([0x5b, 0x00].repeat(16));
        [code, hex(tables), vec![0x00; 40]].concat()
    };
    // MSTORE(0, CALLDATALOAD(4)): old memory, which the caller has chosen.
    let old = "6004355f52";
    // CODECOPY(32 - n, 0x120 + n * (CALLDATALOAD(0) & 1), n)
    let copy = |n: usize| format!("60{n:02x}5f3560011660{n:02x}0261012001 60{:02x}39", 32 - n);
    // MSTORE8(at, CALLDATALOAD(4))
    let write = |at: usize| format!("60043560{at:02x}53");
    // The first table has the address of a second one, and the caller chooses how many entries that has.
    let second = |size: &str| {
        let load = "601e395f51";
        format!("{old} 6002610120{load} 6002 {size} 5f3506600202 8261ffff1601 {load} 61ffff1656")
    };
    let programs = [
        (
            "more bits than the entry has",
            [
                format!("{old}{}5f5161ffff1656", copy(1)),
                format!("{old}{}5f5160ff1656", copy(1)),
            ],
            "1010",
            (34, 0x01),
        ),
        (
            "bits next to the entry",
            [
                format!("{old}{}5f5160041c6101ff1656", copy(1)),
                format!("{old}{}5f5160041c600f1656", copy(1)),
            ],
            "0505",
            (34, 0x11),
        ),
        (
            "a byte written over the entry",
            [
                format!("{}{}5f5161ffff1656", copy(2), write(30)),
                format!("{}{}5f5161ffff1656", write(30), copy(2)),
            ],
            "00100010",
            (35, 0x01),
        ),
        (
            "a word that ends behind the entry",
            [
                format!("{}{}600151 61ffff1656", write(32), copy(2)),
                format!("{}{}5f51 61ffff1656", write(32), copy(2)),
            ],
            "00010001",
            (35, 0x10),
        ),
        (
            "a second table without an end",
            [second("8160101c60ff16"), second("6003")],
            "0122 0104 0104 0104 0110",
            (33, 0x04),
        ),
    ];
    for (name, [open, closed], tables, (at, byte)) in programs {
        let mut input = [0; 36];
        (input[at], input[31]) = (byte, 0x04);
        if name.starts_with("a second") {
            input[31] = 0x03;
        }
        for (is_open, code) in [
            (true, program(&open, tables)),
            (false, program(&closed, tables)),
        ] {
            let call = Call {
                code: &code,
                input: &input,
                value: Word::default(),
                caller: Word::MAX,
                pool: &[Word::MAX],
            };
            let ran = run(&call, &mut Rng::new(1), 1_000);
            assert_eq!(ran.contains(&HIDDEN), is_open, "{name}: the test is wrong");
            assert_eq!(
                runnable(&code).contains(&HIDDEN),
                is_open,
                "{name}: {is_open}"
            );
        }
    }
}

/// If a branch shows that the entry is zero, no jump goes to the other entries behind it.
#[test]
fn an_entry_that_a_branch_found_to_be_zero_is_zero() {
    const ENTRY: usize = 0x30;
    for (test, is_entered) in [("80", false), ("8015", true)] {
        // CODECOPY(31, 0x40 + (CALLDATALOAD(0) & 1), 1); MLOAD(0) & 255; DUP1, and ISZERO in one of them; PUSH1 0x20;
        // JUMPI; JUMP
        let code = format!("60015f356001166040 01601f39 5f5160ff16 {test} 602057 56");
        let mut code = hex(&code);
        code.resize(0x42, 0x00);
        code[0x20] = 0x5b;
        code[ENTRY] = 0x5b;
        code[0x40] = ENTRY as u8;
        let entered = (0..2).any(|index| {
            let mut input = [0; 32];
            input[31] = index;
            let call = Call {
                code: &code,
                input: &input,
                value: Word::default(),
                caller: Word::MAX,
                pool: &[Word::MAX],
            };
            run(&call, &mut Rng::new(1), 100).contains(&ENTRY)
        });
        assert_eq!(entered, is_entered, "{test}: the test is wrong");
        assert_eq!(runnable(&code).contains(&ENTRY), is_entered, "{test}");
    }
}
