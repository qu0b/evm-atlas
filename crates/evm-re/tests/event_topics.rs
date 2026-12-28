//! Which constants are reported as event topics.
//!
//! `fixtures/event_topics/matrix.txt` holds runtimes compiled from the sources next to it. The
//! expected events are the ones each contract emits outside its constructor.

mod timing;

use evm_re::analyze_bytecode;
use evm_re::keccak256_hex;
use evm_re::selector::EventTopic;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use timing::timed;

const MATRIX: &str = include_str!("fixtures/event_topics/matrix.txt");

struct Row {
    label: String,
    topics: BTreeSet<String>,
    runtime: Vec<u8>,
}

fn rows() -> Vec<Row> {
    MATRIX
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('|').collect();
            let [name, compiler, events, runtime] = fields[..] else {
                panic!("malformed row: {line:.80}");
            };
            Row {
                label: format!("{name} ({compiler})"),
                topics: events
                    .split_inclusive(')')
                    .map(|event| keccak256_hex(event.trim_start_matches(',').as_bytes()))
                    .collect(),
                runtime: hex::decode(runtime).expect("hex runtime"),
            }
        })
        .collect()
}

fn events(code: &[u8]) -> Vec<EventTopic> {
    analyze_bytecode(code).0.dispatch.events
}

fn topics(code: &[u8]) -> BTreeSet<String> {
    events(code).into_iter().map(|event| event.topic0).collect()
}

/// Assemble hex, `@name` (pushes the address of a label), `name:` (a `JUMPDEST`), and `name=` (a
/// label without one).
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
        } else if let Some(name) = token.strip_suffix('=') {
            labels.insert(name, code.len() as u16);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&labels[name].to_be_bytes());
    }
    code
}

/// A 32-byte constant that does not look like a mask.
fn word(seed: u8) -> String {
    (0..32)
        .map(|i| format!("{:02x}", seed.wrapping_add(i * 7) | 1))
        .collect()
}

fn topic(seed: u8) -> String {
    format!("0x{}", word(seed))
}

#[test]
fn compiled_matrix_matches_the_source() {
    let rows = rows();
    let mut failures = Vec::new();
    for row in &rows {
        let found = topics(&row.runtime);
        if found != row.topics {
            failures.push(format!("{}: {found:?} != {:?}", row.label, row.topics));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(rows.len() >= 45, "{} rows", rows.len());
}

/// Only the third operand of a `LOG` is its topic0, however close other constants are.
#[test]
fn constants_next_to_a_log_are_not_topics() {
    let (text, event, extra) = (word(1), word(2), word(3));
    for (name, code) in [
        ("data", format!("7f{text} 5f 52 7f{event} 6020 5f a1 00")),
        (
            "data stored last",
            format!("7f{event} 6020 5f 7f{text} 60a0 52 a1 00"),
        ),
        ("second topic", format!("7f{extra} 7f{event} 5f 5f a2 00")),
        ("discarded", format!("7f{event} 7f{text} 50 5f 5f a1 00")),
        (
            "far away",
            format!("7f{event} {} 7f{text} 50 5f 5f a1 00", "5f50".repeat(40)),
        ),
    ] {
        assert_eq!(topics(&asm(&code)), [topic(2)].into(), "{name}");
    }

    // topic0 comes from calldata, so no constant is one.
    let unknown = asm(&format!("7f{text} 5f 52 5f35 6020 5f a1 00"));
    assert!(events(&unknown).is_empty());
}

/// `log1(0, 0, topic)`
fn log(seed: u8) -> String {
    format!("7f{} 5f 5f a1", word(seed))
}

#[test]
fn creation_code_logs_elsewhere() {
    // create(0, 0, size) of code that logs in its first block and behind a jump of its own.
    let child = format!("{} 602f 56 fe 5b {} 00", log(2), log(3));
    for copy in [
        "6080 @data 5f 39",
        "36 @data 5f 39",
        "@data 6080 90 5f 39",
        // solc's IR optimizer moves the address in front of a loop.
        "@data @copy 56 copy: 6080 90 5f 39",
        // Another copy, with a known source, does not hide that one.
        "@data 6004 5f 5f 39 @copy 56 copy: 6080 90 5f 39",
    ] {
        let code = asm(&format!(
            "{copy} 6080 5f 5f f0 50 {} 00 fe data= {child}",
            log(1)
        ));
        assert_eq!(topics(&code), [topic(1)].into(), "{copy}");
    }
}

/// A size or an amount can equal the address of a `JUMPDEST` in the creation code by chance.
#[test]
fn a_number_that_names_a_block_of_the_creation_code_is_no_mention() {
    let factory = |number: &str, end: &str| {
        asm(&format!(
            "{number} 5f 55 6080 @data 5f 39 6080 5f 5f f0 50 {} 00 {end} child: {} 00",
            log(1),
            log(2)
        ))
    };
    assert_eq!(
        topics(&factory("@child", "fe data= 602f 56 fe")),
        [topic(1)].into()
    );
    // Without data in between, the same number is a function pointer, which a later call runs.
    assert_eq!(
        topics(&factory("5f35 @run 57 @child", "data: 00 run: 5f 54 56")),
        [topic(1), topic(2)].into()
    );
}

/// Code in the data has addresses of its own. One that names a gap in the contract's code does not
/// move the start of the data there: compilers put data behind the code that uses it.
#[test]
fn addresses_inside_the_creation_code_do_not_move_the_start_of_the_data() {
    // `gap` follows a `STOP` and is no JUMPDEST. The code behind it is never mentioned, as if a
    // constructor had stored its address.
    let code = asm(&format!(
        "@child 15 50 6080 @data 5f 39 6080 5f 5f f0 50 5f 54 go: 56 gap= fe 5b {} 00
         fe data= 602f 56 fe child: @gap 5f 52 {} 00",
        log(1),
        log(2)
    ));
    assert_eq!(topics(&code), [topic(1)].into());
}

/// Hand-written code can have gaps where nothing runs. An amount that equals the address of one does
/// not end the code: the only way to read data from the code is to copy it, and at least one byte of it.
#[test]
fn a_number_that_names_a_gap_does_not_end_the_code() {
    for amount in [
        "@gap 50",
        "@gap 5f 52",
        "@gap 5f 5f 39",
        "@gap 5f 5f 39 @gap 50",
        "5f @gap 5f 39",
        "5f 5f35 5f 39 @gap 50",
    ] {
        let code = asm(&format!(
            "5f35 @set 57 {amount} 5f 54 56 set: @hook 5f 55 00 gap= 5f 50 00 hook: {} 00",
            log(1)
        ));
        assert_eq!(topics(&code), [topic(1)].into(), "{amount}");
    }
}

/// Vyper reads the entry of a jump table from `table + 2 * index`. That shows where the data begins, so
/// other numbers that equal the address of a gap do not matter.
#[test]
fn a_jump_table_starts_the_data_and_not_a_number_that_names_a_gap() {
    // PUSH1 2, 2 * calldata[0], PUSH2 table, ADD, PUSH1 30, CODECOPY, JUMP(MLOAD(0))
    let code = |table: &str| {
        asm(&format!(
            "@gap 50 6002 5f35 6001 1b {table} 601e 39 5f 51 56 gap= 5f 50 00 body: {} 00
             table= fe 5b {} 00",
            log(1),
            log(2)
        ))
    };
    assert_eq!(topics(&code("@table 01")), [topic(1)].into());
    // An unknown address could be the one in front, so nothing behind the gap counts.
    assert_eq!(topics(&code("50 5f 54")), [].into());
}

/// Copying code does not make it foreign: this contract deploys a clone of itself.
#[test]
fn code_that_is_copied_and_run_still_counts() {
    let code = asm(&format!(
        "5f35 @log 57 6100ff 5f 5f 39 6100ff 5f 5f f0 00 log: {} 00",
        log(1)
    ));
    assert_eq!(topics(&code), [topic(1)].into());
}

/// RC-CFA does not know the target of a jump through storage, but the code that sets it does.
#[test]
fn code_behind_a_stored_pointer_counts() {
    // The topic crosses a block boundary, as in legacy code from solc 0.8.
    let code = asm(&format!(
        "5f35 @set 57 5f 54 56 set: @hook 5f 55 00 hook: 7f{} 5f 5f @end 56 end: a1 00",
        word(1)
    ));
    assert_eq!(topics(&code), [topic(1)].into());
}

/// If the constructor stored the address of an internal function, the runtime never mentions it. The
/// creation code of another contract is not mentioned either, but lies behind the start of the data.
#[test]
fn code_that_only_the_constructor_knew_counts() {
    let code = asm(&format!(
        "5f 54 56 5b 7f{} 5f 5f @end 56 end: a1 00",
        word(1)
    ));
    assert_eq!(topics(&code), [topic(1)].into());

    let factory = asm(&format!(
        "6080 @data 5f 39 6080 5f 5f f0 50 5f 54 56 5b {} 00 fe data= {} 00",
        log(1),
        log(2)
    ));
    assert_eq!(topics(&factory), [topic(1)].into());
}

/// Creation code jumps to addresses of its own. This contract has other code at such an address, so that is not where
/// the jump leads. The stored function pointer makes the engine read all code, also behind the start of the data.
#[test]
fn creation_code_does_not_log_through_the_code_of_its_creator() {
    let code = |copy: &str| {
        asm(&format!(
            "5f35 80 6001 14 @own 57 6002 14 @pointer 57 {copy} 6080 5f 5f f0 00
             log: 5f 5f a1 56 own: @done 7f{} @log 56 done: 00 pointer: 5f 54 56
             fe data= 6003 56 5b 7f{} @log 56",
            word(1),
            word(2)
        ))
    };
    assert_eq!(topics(&code("6080 @data 5f 39")), [topic(1)].into());
    // If nothing copies it, it is a function that the stored pointer may lead to.
    assert_eq!(topics(&code("")), [topic(1), topic(2)].into());
}

/// Nine three-way branches that each leave a different code address on the stack use up the states of
/// RC-CFA, so it never starts at the function behind the pointer.
#[test]
fn a_log_beyond_the_state_budget_is_read_from_its_block() {
    let branches: String = (0..9)
        .map(|i| {
            let next = i + 1;
            format!(
                "n{i}: 42 @a{i} 57 42 @b{i} 57 c{i}: @c{i} @n{next} 56
                 a{i}: @a{i} @n{next} 56 b{i}: @b{i} @n{next} 56 "
            )
        })
        .collect();
    let code = asm(&format!(
        "{branches} n9: 5f35 @set 57 5f 54 56 set: @hook 5f 55 00
         hook: 7f{} 5f 52 {} 00",
        word(1),
        log(2)
    ));
    assert_eq!(topics(&code), [topic(2)].into());
}

/// Vyper before 0.3 pushes return addresses as `n + PC`.
#[test]
fn relative_addresses_are_mentions() {
    // PUSH1 8, PC, ADD: PC is 2, so this names the JUMPDEST at 10. The jump goes elsewhere.
    let code = asm(&format!("6008 58 01 5f35 56 fefefe 5b {} 00", log(1)));
    assert_eq!(topics(&code), [topic(1)].into());
}

#[test]
fn truncated_and_corrupted_runtimes_never_panic() {
    for row in rows().iter().step_by(4) {
        for len in (0..row.runtime.len()).step_by(13) {
            events(&row.runtime[..len]);
        }
        for at in (0..row.runtime.len()).step_by(17) {
            let mut code = row.runtime.clone();
            code[at] ^= 0xff;
            events(&code);
        }
    }
}

/// Every block is a possible start, and all of them mention each other.
#[test]
fn work_is_bounded_when_everything_is_reachable() {
    let blocks: String = (0..1_800)
        .map(|i| format!("b{i}: @b{} @b{} 5f35 57 5f35 56 ", (i * 7) % 1_800, i / 2))
        .collect();
    let logs: String = (0..450).map(|i| format!("5b {} ", log(i as u8))).collect();
    let ((), spent) = timed(|| {
        for source in [format!("5f35 56 {blocks} 00"), format!("5f35 56 {logs} 00")] {
            events(&asm(&source));
        }
    });
    assert!(spent < Duration::from_secs(5), "{spent:?}");
}
