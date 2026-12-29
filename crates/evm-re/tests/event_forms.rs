//! One event hash can be logged with different numbers of topics. ERC-404 tokens log `Transfer` with the amount as
//! data, as ERC-20 does, and with the id as a topic, as ERC-721 does. A report lists both forms.
//!
//! `fixtures/event_forms/matrix.txt` holds runtimes compiled from the source next to it.

use evm_re::emit::emit_solidity_skeleton;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/event_forms/matrix.txt");
const TRANSFER: &str = "Transfer(address,address,uint256)";
const TOPIC: &str = "5ac31d8f27e6b04915fd72a83c6e90b1d74f2a8856c3e01b9d63f5274ae8106d";

/// Numbers of topics with which `hash` is logged, in ascending order. Nothing else may be in the list.
fn forms(code: &[u8], hash: &str) -> Vec<u8> {
    let events = analyze_bytecode(code).0.dispatch.events;
    let others: Vec<_> = events.iter().filter(|e| e.topic0 != hash).collect();
    assert!(others.is_empty(), "{others:?}");
    let mut forms: Vec<u8> = events.iter().map(|e| e.log_arity).collect();
    forms.sort_unstable();
    forms
}

/// Hex, `@name` (pushes the address of a label), `name:` (a `JUMPDEST`), and `name=` (a label without one).
fn asm(source: &str) -> Vec<u8> {
    let (mut code, mut labels, mut uses) = (Vec::new(), BTreeMap::new(), Vec::new());
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len());
            code.push(0x5b);
        } else if let Some(name) = token.strip_suffix('=') {
            labels.insert(name, code.len());
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        let pc = u16::try_from(labels[name]).unwrap();
        code[at..at + 2].copy_from_slice(&pc.to_be_bytes());
    }
    code
}

/// `log(0, 0, TOPIC, 7, ..)` with this many topics.
fn log(topics: usize) -> String {
    let rest = "6007 ".repeat(topics - 1);
    format!("{rest} 7f{TOPIC} 5f 5f a{topics}")
}

fn forms_of(source: &str) -> Vec<u8> {
    forms(&asm(source), &format!("0x{TOPIC}"))
}

#[test]
fn compiled_tokens_have_the_forms_of_their_source() {
    let hash = keccak256_hex(TRANSFER.as_bytes());
    let names = BTreeMap::from([(hash.clone(), vec![TRANSFER.to_owned()])]);
    let mut rows = 0;
    for line in MATRIX.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('|').collect();
        let [contract, compiler, expected, runtime] = fields[..] else {
            panic!("malformed row: {line:.80}");
        };
        let code = hex::decode(runtime).unwrap();
        let found: Vec<String> = forms(&code, &hash).iter().map(u8::to_string).collect();
        assert_eq!(found.join(","), expected, "{contract} ({compiler})");

        // Solidity has no way to declare both, so the second one is a comment.
        let skeleton = emit_solidity_skeleton(&analyze_bytecode(&code).0, &BTreeMap::new(), &names);
        let declared = skeleton.matches("\n    event Transfer(").count();
        assert_eq!(declared, 1, "{contract} ({compiler}):\n{skeleton}");
        for form in &found {
            let mentions = skeleton.matches(&format!("log_arity={form}")).count();
            assert_eq!(mentions, 1, "{contract} ({compiler}):\n{skeleton}");
        }
        rows += 1;
    }
    assert_eq!(rows, 20);
}

#[test]
fn the_order_and_the_number_of_places_do_not_matter() {
    for (places, expected) in [
        (&[3, 4][..], &[3, 4][..]),
        (&[4, 3], &[3, 4]),
        (&[1, 2, 3, 4], &[1, 2, 3, 4]),
        (&[3, 3], &[3]),
        (&[4, 3, 4, 3, 3], &[3, 4]),
    ] {
        let logs: Vec<String> = places.iter().map(|&topics| log(topics)).collect();
        assert_eq!(forms_of(&(logs.join(" ") + " 00")), expected, "{places:?}");
    }
}

/// The exploration for the dispatcher ends at 24,000 states, a later one goes on.
#[test]
fn a_form_behind_the_first_limit_is_listed() {
    // A function of 100 blocks, called from many places, and then a log whose topic another block pushes.
    let program = |calls: usize| {
        let calls: String = (0..calls)
            .map(|i| format!("@r{i} @long 56 r{i}: "))
            .collect();
        let long = "5b ".repeat(100);
        asm(&format!(
            "{} {calls} 6007 6007 6007 7f{TOPIC} @emit 56 long: {long} 56 emit: 5f 5f a4 00",
            log(3)
        ))
    };
    for (calls, reaches_limit) in [(30, false), (300, true)] {
        let code = program(calls);
        let states = analyze_bytecode(&code).0.dispatch.cfa_states_explored;
        assert_eq!(states == 24_000, reaches_limit, "{calls}: {states} states");
        assert_eq!(forms(&code, &format!("0x{TOPIC}")), [3, 4], "{calls}");
    }
}

#[test]
fn a_log_that_is_no_other_form_is_not_listed() {
    for (name, second) in [
        ("behind the end", format!("00 {}", log(4))),
        (
            "topic from the caller",
            "00 6007 6007 6007 5f35 5f 5f a4".to_owned(),
        ),
    ] {
        assert_eq!(forms_of(&format!("{} {second} 00", log(3))), [3], "{name}");
    }
    // The caller chooses the event here, and the constant is its second topic.
    let chosen = format!("{} 6007 6007 7f{TOPIC} 5f35 5f 5f a4 00", log(3));
    assert_eq!(forms_of(&chosen), [3]);
    let unlisted = analyze_bytecode(&asm(&chosen)).0.symbolic.unlisted_logs;
    assert_eq!(unlisted, 1);
}

/// A factory of ERC-721 tokens can be an ERC-20 token itself. What it deploys logs in its own name.
#[test]
fn the_form_of_a_contract_to_deploy_is_not_listed() {
    // jump(sload(0)) may lead to every JUMPDEST, so all code is entered.
    let program = |create: &str| {
        format!(
            "{create} {} 5f 54 56 fe data= 602f 56 fe child: {} 00",
            log(3),
            log(4)
        )
    };
    let create = "6080 @data 5f 39 6080 5f 5f f0 50";
    assert_eq!(forms_of(&program(create)), [3]);
    // Nothing is deployed here, so the stored address can be that of the last block.
    assert_eq!(forms_of(&program("")), [3, 4]);
}

#[test]
fn truncated_programs_do_not_panic() {
    for line in MATRIX.lines().filter(|line| line.starts_with("Hybrid")) {
        let code = hex::decode(line.rsplit('|').next().unwrap()).unwrap();
        for len in (0..code.len()).step_by(13) {
            analyze_bytecode(&code[..len]);
        }
    }
    let code = asm(&format!("{} {} 00", log(3), log(4)));
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
}
