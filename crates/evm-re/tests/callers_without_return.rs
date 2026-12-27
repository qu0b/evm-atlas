//! Values of a caller that are needed behind a call whose return address was lost.

use evm_re::analyze_bytecode;

const CALLERS: usize = 8;
/// More return addresses than a context keeps.
const NESTED: usize = 14;

fn push2(code: &mut Vec<u8>, pc: usize) {
    code.push(0x61);
    code.extend(u16::try_from(pc).unwrap().to_be_bytes());
}

fn topic(caller: usize) -> [u8; 32] {
    let mut word = [0x5a; 32];
    word[0] = 0xa0 + caller as u8;
    word
}

/// Each caller puts the topic of its event on the stack, and two more words that are the same for all. Then it calls
/// a function that has `nested` return addresses of its own on the stack when it calls a helper, so the
/// callers cannot be told apart there. The event is emitted behind the call.
fn program(nested: usize, known: bool, emits: bool) -> Vec<u8> {
    let branches = CALLERS * 7;
    let topic_len = if known { 33 } else { 3 };
    let caller_len = 1 + topic_len + 2 * 33 + 7 + 7;
    let function = branches + 1 + CALLERS * caller_len;
    let helper = function + 1 + nested * 3 + 4;
    let mut code = Vec::new();
    for i in 0..CALLERS {
        code.extend([0x60, i as u8, 0x35]); // calldataload(i)
        push2(&mut code, branches + 1 + i * caller_len);
        code.push(0x57);
    }
    code.push(0x00);
    for i in 0..CALLERS {
        let start = code.len();
        code.push(0x5b);
        if known {
            code.push(0x7f);
            code.extend(topic(i));
        } else {
            code.extend([0x60, 0x40 + i as u8, 0x35]);
        }
        for _ in 0..2 {
            code.push(0x7f);
            code.extend([0x77; 32]);
        }
        push2(&mut code, start + caller_len - 7);
        push2(&mut code, function);
        code.push(0x56);
        assert_eq!(code.len(), start + caller_len - 7);
        let log = if emits { 0xa1 } else { 0x20 };
        code.extend([0x5b, 0x50, 0x50, 0x5f, 0x5f, log, 0x00]); // log1(0, 0, topic)
    }
    assert_eq!(code.len(), function);
    code.push(0x5b);
    for i in 0..nested {
        push2(&mut code, helper + 2 * (i + 1));
    }
    push2(&mut code, helper);
    code.push(0x56);
    assert_eq!(code.len(), helper);
    for _ in 0..=nested {
        code.extend([0x5b, 0x56]);
    }
    code
}

fn events(code: &[u8]) -> Vec<String> {
    let events = analyze_bytecode(code).0.dispatch.events;
    let mut topics: Vec<_> = events.into_iter().map(|event| event.topic0).collect();
    topics.sort();
    topics
}

#[test]
fn the_topic_of_each_caller_is_found_behind_the_call() {
    let all: Vec<_> = (0..CALLERS)
        .map(|i| format!("0x{}", hex::encode(topic(i))))
        .collect();
    // With few return addresses the callers are told apart anyway.
    assert_eq!(events(&program(2, true, true)), all);
    assert_eq!(events(&program(NESTED, true, true)), all);
}

#[test]
fn nothing_is_made_up_for_callers() {
    assert!(events(&program(NESTED, false, true)).is_empty());
    assert!(events(&program(NESTED, true, false)).is_empty());
}

#[test]
fn truncated_programs_do_not_panic() {
    let code = program(NESTED, true, true);
    for len in 0..code.len() {
        events(&code[..len]);
    }
}
