//! One event hash can be logged with different numbers of topics. ERC-404 tokens have the `Transfer` of ERC-20, whose
//! amount is data, and that of ERC-721, whose id is a topic.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton;
use std::collections::BTreeMap;

const TRANSFER: [u8; 32] = [0xdd; 32];
const APPROVAL: [u8; 32] = [0x8c; 32];

/// Logs each of `events`, a hash and a number of topics, on a way of its own.
fn program(events: &[([u8; 32], u8)]) -> Vec<u8> {
    let mut code = Vec::new();
    for &(hash, topics) in events {
        let next = code.len() + 6 + usize::from(topics - 1) * 2 + 33 + 5;
        code.extend([0x60, 0x04, 0x35, 0x60, u8::try_from(next).unwrap(), 0x57]); // if (calldataload(4)) goto next
        code.extend([0x60, 0x07].repeat(usize::from(topics - 1)));
        code.push(0x7f);
        code.extend(hash);
        code.extend([0x60, 0x00, 0x80, 0xa0 + topics, 0x00]); // log(0, 0, hash, 7, ..); stop
        assert_eq!(code.len(), next);
        code.push(0x5b);
    }
    code.push(0x00);
    code
}

fn events(code: &[u8]) -> Vec<(String, u8)> {
    let events = analyze_bytecode(code).0.dispatch.events;
    let mut events: Vec<_> = events
        .into_iter()
        .map(|e| (e.topic0, e.log_arity))
        .collect();
    events.sort();
    events
}

#[test]
fn both_forms_of_an_event_are_listed() {
    let name = |hash: [u8; 32]| format!("0x{}", hex::encode(hash));
    let both = [(TRANSFER, 3), (TRANSFER, 4)];
    let found = vec![(name(TRANSFER), 3), (name(TRANSFER), 4)];
    assert_eq!(events(&program(&both)), found);
    assert_eq!(
        events(&program(&[both[1], both[0]])),
        found,
        "in the other order"
    );
    // The same form from two places is one event.
    let again = [(TRANSFER, 3), (APPROVAL, 3), (TRANSFER, 3)];
    let once = vec![(name(APPROVAL), 3), (name(TRANSFER), 3)];
    assert_eq!(events(&program(&again)), once);
}

/// Solidity takes two events with the same types for one, whatever is `indexed`. So a contract can declare one form only, and
/// the other one stays a comment. Which one it is does not depend on the order of the code.
#[test]
fn a_skeleton_declares_one_form_and_mentions_the_other() {
    let topic = format!("0x{}", hex::encode(TRANSFER));
    let signature = "Transfer(address,address,uint256)".to_string();
    let names = BTreeMap::from([(topic, vec![signature])]);
    for order in [[3, 4], [4, 3]] {
        let code = program(&order.map(|topics| (TRANSFER, topics)));
        let source = emit_solidity_skeleton(&analyze_bytecode(&code).0, &BTreeMap::new(), &names);
        assert_eq!(source.matches("    event ").count(), 1, "{source}");
        for line in [
            "    event Transfer(address indexed,address indexed,uint256); // topic0=",
            "    // duplicate event declaration Transfer(address,address,uint256) (topic0=",
        ] {
            assert!(source.contains(line), "{source}");
        }
    }
}

#[test]
fn truncated_programs_do_not_panic() {
    let code = program(&[(TRANSFER, 3), (TRANSFER, 4)]);
    for len in 0..code.len() {
        events(&code[..len]);
    }
}
