//! Solidity hashes the key of a mapping and then its slot, Vyper the slot and then the key. The words alone do not always
//! tell which one it was.

use evm_re::analyze_bytecode;
use evm_re::ir::SymbolicSummary;

const MATRIX: &str = include_str!("fixtures/order_of_hashes/matrix.txt");

fn symbolic(code: &[u8]) -> SymbolicSummary {
    analyze_bytecode(code).0.symbolic
}

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let (label, runtime) = row.rsplit_once(' ').expect("label and runtime");
        (label, hex::decode(runtime).expect("hex"))
    })
}

/// Vyper's table of jumps in front of functions that write to a mapping each: the two words that a function hashes, as
/// code that pushes them.
fn behind_a_table(functions: &[[&[u8]; 2]]) -> Vec<u8> {
    const STOP: u8 = 0x00;
    const ADD: u8 = 0x01;
    const MOD: u8 = 0x06;
    const SHL: u8 = 0x1b;
    const SHR: u8 = 0x1c;
    const SHA3: u8 = 0x20;
    const CODECOPY: u8 = 0x39;
    const MLOAD: u8 = 0x51;
    const MSTORE: u8 = 0x52;
    const SSTORE: u8 = 0x55;
    const JUMP: u8 = 0x56;
    const JUMPDEST: u8 = 0x5b;
    const PUSH0: u8 = 0x5f;
    const PUSH2: u8 = 0x61;
    const SWAP1: u8 = 0x90;
    let dispatcher = |table: usize| {
        let [high, low] = (table as u16).to_be_bytes();
        let count = functions.len() as u8;
        let mut code = vec![PUSH1, count, PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, MOD];
        code.extend([PUSH1, 1, SHL, PUSH2, high, low, ADD]);
        code.extend([PUSH1, 2, SWAP1, PUSH1, 0x1e, CODECOPY, PUSH0, MLOAD, JUMP]);
        code
    };
    let mut code = dispatcher(0);
    let mut entries = Vec::new();
    for [first, second] in functions {
        entries.push(code.len() as u16);
        code.extend([JUMPDEST, PUSH1, 1]);
        code.extend_from_slice(second);
        code.extend([PUSH1, 0x20, MSTORE]);
        code.extend_from_slice(first);
        code.extend([PUSH0, MSTORE, PUSH1, 0x40, PUSH0, SHA3, SSTORE, STOP]);
    }
    let table = code.len();
    code.splice(..dispatcher(0).len(), dispatcher(table));
    code.extend(entries.iter().flat_map(|entry| entry.to_be_bytes()));
    code
}

const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const PUSH1: u8 = 0x60;

/// The mappings of a contract without other variables, and how many writes have a slot that is not known.
fn mappings(code: &[u8]) -> (Vec<String>, usize) {
    let summary = symbolic(code);
    let slots = summary.storage_slots.into_iter();
    let slots = slots.inspect(|slot| assert!(slot.is_mapping, "{}", slot.slot));
    let slots = slots.map(|slot| slot.slot).collect();
    (slots, summary.unresolved_storage_writes)
}

/// Huff has such tables as well, and authors who hash like Solidity. So the table alone does not show the order.
#[test]
fn an_address_shows_the_order_behind_a_table_of_jumps() {
    let argument: &[u8] = &[PUSH1, 4, CALLDATALOAD];
    let functions: [[&[u8]; 2]; 3] = [
        [&[CALLER], &[PUSH1, 20]],
        [argument, &[PUSH1, 21]],
        [&[PUSH1, 7], &[PUSH1, 22]],
    ];
    let expected = (["0x14", "0x15", "0x16"].map(String::from).to_vec(), 0);
    assert_eq!(mappings(&behind_a_table(&functions)), expected, "Solidity");
    let swapped = functions.map(|[key, slot]| [slot, key]);
    assert_eq!(mappings(&behind_a_table(&swapped)), expected, "Vyper");
}

/// The same words without an unknown key fit both orders, and then the table decides.
#[test]
fn constant_keys_behind_a_table_of_jumps_are_those_of_vyper() {
    let code = behind_a_table(&[[&[PUSH1, 20], &[PUSH1, 7]], [&[PUSH1, 21], &[PUSH1, 5]]]);
    assert_eq!(mappings(&code), (vec!["0x14".into(), "0x15".into()], 0));
}

/// `m[a][5]` of Vyper looks like Solidity's mapping at slot 5 if the hash with `a` is not known, and Solidity's order has
/// no slot that is not known. So behind a table, one address in Vyper's order counts more.
#[test]
fn an_unknown_word_in_front_of_a_constant_does_not_outvote_vypers_order() {
    let argument: &[u8] = &[PUSH1, 4, CALLDATALOAD];
    let code = behind_a_table(&[[&[PUSH1, 20], &[CALLER]], [argument, &[PUSH1, 5]]]);
    assert_eq!(mappings(&code), (vec!["0x14".into()], 1));
}

/// `keccak256(20 . keccak256(x . 5))` is the place of `m[x][20]` for a mapping of Solidity at slot 5, and that of
/// `d[keccak256(_abi_encode(x, 5))]` for one of Vyper at slot 20. So it says nothing about the other mappings: the ones of
/// the Vyper contract were all read in Solidity's order because of it.
///
/// In a loop of up to three rounds, each key is a constant of its own, and such a hash fits both orders as well. If it is
/// the one inside of `d[i][who]`, the other one had no address at all.
#[test]
fn a_key_that_is_a_hash_or_a_constant_does_not_show_the_order() {
    let mut builds = [0, 0];
    for (label, code) in rows() {
        let (language, expected) = match label.split(' ').next() {
            Some("twin") => (0, &["0x5", "0x6"][..]),
            Some(_) => (1, &["0x14", "0x15", "0x16", "0x17"][..]),
            None => panic!("a row without a label"),
        };
        let summary = symbolic(&code);
        let slots = summary.storage_slots.iter();
        assert!(slots.clone().all(|slot| slot.is_mapping), "{label}");
        let slots: Vec<_> = slots.map(|slot| &slot.slot[..]).collect();
        assert_eq!(slots, expected, "{label}");
        assert_eq!(summary.unresolved_storage_writes, 0, "{label}");
        builds[language] += 1;
    }
    assert_eq!(builds, [8, 15]);
}

#[test]
fn cut_off_contracts_do_not_panic() {
    for (_, code) in rows() {
        for len in (0..code.len()).step_by(29) {
            symbolic(&code[..len]);
        }
    }
}
