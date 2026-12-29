//! The contracts are those of the tests for `verify::comparison`: a dispatcher as solc writes it, and the
//! blocks of the functions behind it.

use super::*;
use crate::verify::comparison::tests::Part::{Hex, Place};
use crate::verify::comparison::tests::{Block, TIME_LIMIT, contract, timed};

/// Both `set` and `other` store a number, through a block that they share. `alone` has no code in common
/// with them.
fn blocks(number: &'static str, store: &'static str) -> Vec<Block> {
    vec![
        (
            "set",
            vec![Hex(number), Place("end"), Place("store"), Hex("56")],
        ),
        (
            "other",
            vec![Hex("6007"), Place("end"), Place("store"), Hex("56")],
        ),
        ("alone", vec![Hex("60015f5500")]),
        ("store", vec![Hex("90"), Hex(store), Hex("56")]),
        ("end", vec![Hex("00")]),
    ]
}

const FUNCTIONS: [(&str, &str); 3] = [
    ("11111111", "set"),
    ("22222222", "other"),
    ("33333333", "alone"),
];

fn target() -> Vec<u8> {
    contract(&FUNCTIONS, &blocks("6005", "55"))
}

/// A contract as the catalog has it: with the functions that the engine finds.
fn known(codehash: &str, runtime: Vec<u8>) -> KnownCode {
    let functions = evm_re::analyze_bytecode(&runtime).0.dispatch.functions;
    KnownCode {
        codehash: codehash.into(),
        entries: functions.iter().map(|function| function.entry_pc).collect(),
        runtime,
        has_immutables: false,
    }
}

fn search(target: &[u8], others: Vec<KnownCode>) -> SimilarContracts {
    let mut search = SimilarSearch::new(target);
    for other in others {
        if let Some(shared) = search.compare(&other.functions()) {
            search.add(other.codehash, shared);
        }
    }
    search.best(5)
}

/// The functions with the same instructions, those that are the same but for numbers, and how many others
/// there are, if only one contract has any.
fn compared(target: &[u8], other: Vec<u8>) -> (Vec<String>, Vec<String>, usize) {
    let result = search(target, vec![known("0x1", other)]);
    let mut contracts = result.contracts.into_iter();
    let found = contracts.next().map(|similar| {
        let numbers = similar.same_but_for_numbers;
        (similar.same_functions, numbers, similar.other_functions)
    });
    assert_eq!(contracts.next(), None);
    found.unwrap_or_default()
}

#[test]
fn a_function_is_found_under_another_name_and_in_another_place() {
    let mut moved = blocks("6005", "55");
    moved.push(("new", vec![Hex("60095f5260205ff3")]));
    moved.reverse();
    let functions = [
        ("0a0a0a0a", "new"),
        ("aaaaaaaa", "alone"),
        ("bbbbbbbb", "set"),
        ("cccccccc", "other"),
    ];
    let other = contract(&functions, &moved);
    let same = ["0x11111111", "0x22222222", "0x33333333"].map(String::from);
    assert_eq!(compared(&target(), other), (same.to_vec(), vec![], 1));
}

#[test]
fn other_numbers_are_told_from_the_same_ones() {
    // The last one is a wider push, which also moves everything behind it.
    for number in ["6006", "61ffff"] {
        let other = contract(&FUNCTIONS, &blocks(number, "55"));
        let same = ["0x22222222", "0x33333333"].map(String::from).to_vec();
        let numbers = vec!["0x11111111".to_string()];
        assert_eq!(compared(&target(), other), (same, numbers, 0), "{number}");
    }
}

/// The contract has the function twice, once with another number. Which one comes first must not matter.
#[test]
fn the_better_one_of_two_functions_counts() {
    let store = |number: &'static str| ("f", vec![Hex(number), Hex("5f5500")]);
    let target = contract(&[("11111111", "f")], &[store("6005")]);
    for numbers in [["6005", "6006"], ["6006", "6005"]] {
        let [first, second] = numbers.map(|number| vec![Hex(number), Hex("5f5500")]);
        let blocks = [("first", first), ("second", second)];
        let other = contract(&[("22222222", "first"), ("33333333", "second")], &blocks);
        let same = vec!["0x11111111".to_string()];
        assert_eq!(compared(&target, other), (same, vec![], 0), "{numbers:?}");
    }
}

/// Compilers put texts and constants behind the code, where a function copies them from. They are at another
/// place as soon as any function is longer, and that is no other number.
#[test]
fn data_behind_the_code_counts_and_not_its_place() {
    let with_data = |front: &'static str, data: &[u8]| {
        let code = |place: usize| {
            let copies = format!("61{:04x}61{place:04x}5f3960205ff3", data.len());
            contract(
                &[("11111111", "front"), ("22222222", "copies")],
                &[
                    ("front", vec![Hex(front)]),
                    ("copies", vec![Hex(copies.leak())]),
                ],
            )
        };
        [code(code(0).len()), data.to_vec()].concat()
    };
    let target = with_data("60016002550000", b"exceeds allowance");
    let front = || vec!["0x11111111".to_string()];
    let copies = || vec!["0x22222222".to_string()];
    let none = Vec::new;
    let moved = with_data("6001600255346003550000", b"exceeds allowance");
    assert_eq!(compared(&target, moved), (copies(), none(), 1));
    let other = with_data("60016002550000", b"exceeds balance..");
    assert_eq!(compared(&target, other), (front(), copies(), 0));
    // The size is a number, and it is not the same.
    let less = with_data("60016002550000", b"exceeds");
    assert_eq!(compared(&target, less), (front(), copies(), 0));
    // Too much to look at, so it is a number like any other.
    let more = with_data("60016002550000", &[b'e'; 5_000]);
    assert_eq!(compared(&target, more), (front(), copies(), 0));
}

/// `TSTORE` in place of `SSTORE`, in a block that two of the functions only get to by a jump.
#[test]
fn another_instruction_makes_another_function() {
    let other = contract(&FUNCTIONS, &blocks("6005", "5d"));
    let same = vec!["0x33333333".to_string()];
    assert_eq!(compared(&target(), other), (same, vec![], 2));
}

/// The first blocks have the same instructions, only which of two blocks each jump goes to is exchanged.
#[test]
fn the_same_blocks_behind_other_jumps_make_another_function() {
    let code = |first: &'static str, second: &'static str| {
        let blocks = [
            (
                "f",
                vec![Hex("34"), Place(first), Hex("57"), Place(second), Hex("56")],
            ),
            ("write", vec![Hex("60015f5500")]),
            ("stop", vec![Hex("00")]),
        ];
        contract(&[("11111111", "f")], &blocks)
    };
    let target = code("write", "stop");
    let same = vec!["0x11111111".to_string()];
    assert_eq!(compared(&target, target.clone()), (same, vec![], 0));
    for (first, second) in [("stop", "write"), ("write", "write"), ("stop", "stop")] {
        assert_eq!(compared(&target, code(first, second)), Default::default());
    }
}

/// Both blocks are known from the jumps in front of it, and only the last jump goes to the other one. The first
/// form pushes the place for a `JUMPI`, the second one goes on there.
#[test]
fn a_jump_to_another_known_block_makes_another_function() {
    for jump in ["57", "56"] {
        let code = |to: &'static str| {
            let f = [
                Hex("34"),
                Place("write"),
                Hex("5734"),
                Place("stop"),
                Hex("5734"),
            ];
            let end = [Place(to), Hex(jump), Hex("00")];
            let blocks = [
                ("f", f.into_iter().chain(end).collect()),
                ("write", vec![Hex("60015f5500")]),
                ("stop", vec![Hex("00")]),
            ];
            contract(&[("11111111", "f")], &blocks)
        };
        let same = vec!["0x11111111".to_string()];
        assert_eq!(compared(&code("write"), code("write")), (same, vec![], 0));
        assert_eq!(
            compared(&code("write"), code("stop")),
            Default::default(),
            "{jump}"
        );
    }
}

/// Of two functions with the same end, one has it and the other one jumps there.
#[test]
fn running_into_a_block_is_the_same_as_a_jump_there() {
    let jumps = vec![
        ("f", vec![Hex("5f50"), Place("end"), Hex("56")]),
        ("g", vec![Hex("5f5f01"), Place("end"), Hex("56")]),
        ("end", vec![Hex("60015f5500")]),
    ];
    let runs = vec![
        ("g", vec![Hex("5f5f01"), Place("end"), Hex("56")]),
        ("f", vec![Hex("5f50")]),
        ("end", vec![Hex("60015f5500")]),
    ];
    let functions = [("11111111", "f"), ("22222222", "g")];
    let (jumps, runs) = (contract(&functions, &jumps), contract(&functions, &runs));
    let same = ["0x11111111", "0x22222222"].map(String::from).to_vec();
    assert_eq!(compared(&jumps, runs.clone()), (same.clone(), vec![], 0));
    assert_eq!(compared(&runs, jumps), (same, vec![], 0));
}

#[test]
fn each_contract_adds_functions_and_copies_are_listed_once() {
    let two = |more: &[(&'static str, &'static str)]| {
        let functions = [&[("44444444", "set"), ("55555555", "other")], more].concat();
        contract(&functions, &blocks("6005", "55"))
    };
    let one = contract(&[("66666666", "alone")], &blocks("6005", "55"));
    // The same functions as `two`, and one that the target does not have.
    let mut larger = blocks("6005", "55");
    larger.push(("new", vec![Hex("60095f5260205ff3")]));
    let functions = [
        ("44444444", "set"),
        ("55555555", "other"),
        ("77777777", "new"),
    ];
    let mut others = vec![
        known("0x1", contract(&functions, &larger)),
        known("0x4", two(&[])),
        known("0x3", two(&[])),
        known("0x2", one),
    ];
    let expected = search(&target(), others.clone());
    let list: Vec<_> = expected
        .contracts
        .iter()
        .map(|similar| {
            let functions = similar.same_functions.join(" ");
            (
                similar.contract.codehash.as_str(),
                functions,
                similar.known_instructions,
            )
        })
        .collect();
    // `set` and `other` have five instructions each and share `store` with five and `end` with two.
    assert_eq!(
        list,
        [
            ("0x3", "0x11111111 0x22222222".to_string(), 16),
            ("0x2", "0x33333333".to_string(), 21)
        ]
    );
    assert_eq!((expected.functions, expected.instructions), (3, 21));
    others.reverse();
    assert_eq!(search(&target(), others.clone()), expected);
    others.rotate_left(1);
    assert_eq!(search(&target(), others), expected);
}

#[test]
fn functions_that_nobody_has_are_named() {
    let one = contract(&[("66666666", "alone")], &blocks("6005", "55"));
    let result = search(&target(), vec![known("0x1", one)]);
    assert_eq!(result.unknown_functions, ["0x11111111", "0x22222222"]);
    let nobody = search(&target(), Vec::new());
    assert_eq!(nobody.contracts, []);
    assert_eq!(nobody.unknown_functions.len(), 3);
}

/// The last function stores a number of 32 bytes. Only a compiler with immutables can have made both codes
/// from one source.
#[test]
fn a_contract_with_the_same_code_is_named() {
    const ONES: &str = "7f01010101010101010101010101010101010101010101010101010101010101015f5500";
    const TWOS: &str = "7f02020202020202020202020202020202020202020202020202020202020202025f5500";
    const CALL: &str = "7f5c60da1b000000000000000000000000000000000000000000000000000000005f5500";
    let code = |store| contract(&[("11111111", "f")], &[("f", vec![Hex(store)])]);
    let mut search = SimilarSearch::new(&code(ONES));
    for (codehash, store, has_immutables, expected) in [
        ("0x4", TWOS, false, false),
        ("0x3", TWOS, true, true),
        ("0x2", ONES, false, true),
        ("0x5", ONES, true, true),
        // The selector of `implementation()`, which is a constant for each compiler.
        ("0x1", CALL, true, false),
    ] {
        let other = KnownCode {
            has_immutables,
            ..known(codehash, code(store))
        };
        assert_eq!(search.is_same_code(&other), expected, "{codehash}");
        if expected {
            search.add_same_code(other.codehash);
        }
    }
    let same = search.best(5).same_code.unwrap();
    assert_eq!(same.codehash, "0x2");
    let mut code = code(ONES);
    code.extend(b"\xa1\x64solc\x43\x00\x08\x1c\x00\x0a");
    let version = SimilarSearch::new(&code).best(5).compiler_version;
    assert_eq!(version.as_deref(), Some("0.8.28"));
    // No code is not the same code.
    let empty = SimilarSearch::new(&[]);
    assert!(!empty.is_same_code(&known("0x1", Vec::new())));
}

/// Each of 24,000 blocks runs into the next one, and there is a function for each of them.
#[test]
fn code_that_is_made_to_be_slow_ends_the_reading_of_it() {
    let code = Code::new(&[0x5b; 24_000], std::iter::empty());
    let mut steps = 0;
    let read = (0..24_000).map_while(|entry| read_function(&code, entry, &mut steps));
    assert!(read.count() < 100);
    assert!(steps <= MAX_STEPS + 2, "{steps}");
}

/// Each of 5,000 copies reads 4,096 bytes, so the instructions alone are not what it costs.
#[test]
fn what_code_copies_counts_as_reading() {
    let copies = |count: usize| {
        let copies = "61100060015f39".repeat(count) + "00";
        let filler = "00".repeat(5_000);
        contract(
            &[("11111111", "copies")],
            &[
                ("copies", vec![Hex(copies.leak())]),
                ("filler", vec![Hex(filler.leak())]),
            ],
        )
    };
    let read = |count| SimilarSearch::new(&copies(count));
    assert!(!read(3_000).is_cut_off);
    assert!(read(5_000).is_cut_off);
}

/// The first function is one of the target, the others are too many to read.
/// A contract can have thousands of functions that differ only in a number, and so can another one.
#[test]
fn many_functions_with_the_same_shape_are_not_compared_one_by_one() {
    let functions = 30_000;
    let mut search = SimilarSearch::new(&[]);
    for number in 0..functions {
        search.selectors.push(format!("{number:#010x}"));
        search.functions.push(Function {
            exact: number,
            shape: 7,
            pieces: Vec::new(),
        });
    }
    search
        .by_shape
        .insert(7, (0..search.functions.len()).collect());
    // The other one has every third number, and one function of another shape.
    let other = (0..functions).map(|number| (number * 3, 7));
    let other = KnownFunctions(other.chain([(1, 8)]).collect());
    let (found, spent) = timed(|| search.compare(&other));
    let expected = (0..search.functions.len()).map(|number| (number, number % 3 == 0));
    assert_eq!(found, Some((expected.collect(), 1)));
    assert!(spent < TIME_LIMIT, "{spent:?}");
}

#[test]
fn what_was_read_of_a_contract_that_is_too_large_counts() {
    let target = contract(&[("11111111", "f")], &[("f", vec![Hex("60015f5500")])]);
    let mut runtime = hex::decode("5b60015f5500").unwrap();
    runtime.resize(MAX_STEPS + 100, 0x5b);
    let large = KnownCode {
        codehash: "0x1".into(),
        runtime,
        entries: vec![0, 6, 7],
        has_immutables: false,
    };
    let shared = SimilarSearch::new(&target).compare(&large.functions());
    assert_eq!(shared, Some((vec![(0, true)], 0)));
}

#[test]
fn code_that_breaks_off_is_no_error() {
    let whole = target();
    for len in 0..=whole.len() {
        let result = search(&whole[..len], vec![known("0x1", whole.clone())]);
        assert!(result.contracts.len() <= 1, "{len}");
        let cut = search(&whole, vec![known("0x1", whole[..len].to_vec())]);
        assert!(cut.contracts.len() <= 1, "{len}");
    }
    // Entries that an older engine stored, in the middle of a push and behind the end.
    let odd = KnownCode {
        codehash: "0x1".into(),
        entries: vec![1, 7, usize::MAX],
        runtime: whole.clone(),
        has_immutables: false,
    };
    assert_eq!(SimilarSearch::new(&whole).compare(&odd.functions()), None);
}

#[test]
fn only_contracts_with_a_source_are_read_page_by_page() {
    let mut store = AtlasStore::open_in_memory().unwrap();
    let mut codes = Vec::new();
    for (i, number) in ["6001", "6002", "6003", "6004"].into_iter().enumerate() {
        let runtime = contract(&FUNCTIONS, &blocks(number, "55"));
        let address = format!("0x{:040x}", i + 1);
        store
            .upsert_bytecode(&runtime, Some(&address), None, "test", None)
            .unwrap();
        codes.push(known(&evm_re::keccak256_hex(&runtime), runtime));
    }
    // The last one has no source.
    for (i, code) in codes[..3].iter().enumerate() {
        let sql = "INSERT INTO verified_ground_truth (codehash, source_provider, contract_name, compiler, \
                   compiler_version, abi_json) VALUES (?1, 'test', ?2, 'solc', '0.8.28', '[]')";
        store
            .conn
            .execute(sql, params![code.codehash, format!("C{i}")])
            .unwrap();
    }
    let without = codes.pop().unwrap();
    let mut expected = codes.clone();
    expected.sort_by(|a, b| a.codehash.cmp(&b.codehash));
    for size in [1, 2, 3, 10] {
        let (mut read, mut after) = (Vec::new(), String::new());
        loop {
            let page = store.known_codes(&after, size).unwrap();
            assert!(page.len() <= size);
            let Some(last) = page.last() else { break };
            after.clone_from(&last.codehash);
            read.extend(page);
        }
        let sorted = |codes: &[KnownCode]| -> Vec<_> {
            let codes = codes.iter().map(|code| {
                let entries: BTreeSet<usize> = code.entries.iter().copied().collect();
                (code.codehash.clone(), code.runtime.clone(), entries)
            });
            codes.collect()
        };
        assert_eq!(sorted(&read), sorted(&expected), "{size}");
    }
    let contract = store.known_contract(&codes[1].codehash).unwrap().unwrap();
    let expected = KnownContract {
        codehash: codes[1].codehash.clone(),
        address: Some(format!("0x{:040x}", 2)),
        contract_name: Some("C1".into()),
        compiler: Some("solc".into()),
        compiler_version: Some("0.8.28".into()),
    };
    assert_eq!(contract, expected);
    assert_eq!(store.known_contract(&without.codehash).unwrap(), None);
}
