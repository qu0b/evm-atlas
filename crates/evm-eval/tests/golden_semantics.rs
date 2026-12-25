//! Hand-assembled golden bytecode must behave the way its declared ABI says.
//!
//! `eval-gate` only compares what `evm-re` recovers with the ABI. A fixture with, say, a reversed
//! `CALLVALUE` check still scores 1.0 against an engine that ignores branch polarity, and then
//! fails the gate as soon as the engine gets polarity right. Executing the fixtures prevents that.

use evm_eval::abi::{AbiItem, abi_signature, keccak256_hex, normalize_abi_mutability};
use evm_eval::{GoldenContract, load_corpus};
use evm_re::disasm::disassemble;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

type Word = [u8; 32];

const ZERO: Word = [0; 32];

fn word(value: u8) -> Word {
    let mut out = ZERO;
    out[31] = value;
    out
}

/// `value >> (8 * bytes)`; zero once everything is shifted out.
fn shift_right(value: &Word, bytes: usize) -> Word {
    let mut out = ZERO;
    if bytes < 32 {
        out[bytes..].copy_from_slice(&value[..32 - bytes]);
    }
    out
}

fn small(value: &Word) -> usize {
    assert!(value[..30].iter().all(|&b| b == 0), "operand too large");
    usize::from(value[30]) << 8 | usize::from(value[31])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Stop(usize),
    Revert,
    Delegate,
}

/// Execute `code` on empty storage. Supports only what the hand-assembled fixtures use and panics
/// on anything else, so a new fixture cannot be skipped silently.
fn execute(code: &[u8], calldata: &[u8], callvalue: u8) -> End {
    let insns = disassemble(code);
    let index_of: BTreeMap<usize, usize> =
        insns.iter().enumerate().map(|(i, x)| (x.pc, i)).collect();
    let jump = |target: Word| -> usize {
        let index = index_of[&small(&target)];
        assert_eq!(insns[index].opcode.byte, 0x5b, "jump to non-JUMPDEST");
        index
    };
    let mut stack: Vec<Word> = Vec::new();
    let mut memory: BTreeMap<Word, Word> = BTreeMap::new();
    let mut next = 0;

    for _ in 0..10_000 {
        let Some(insn) = insns.get(next) else {
            return End::Stop(code.len());
        };
        next += 1;
        let mut pop = || stack.pop().expect("stack underflow");
        let result = match insn.opcode.byte {
            0x00 => return End::Stop(insn.pc),
            0xfd => return End::Revert,
            0xf4 => return End::Delegate,
            0x5b => None,
            0x5f..=0x7f => insn.imm_as_word32().or(Some(ZERO)),
            byte @ 0x80..=0x8f => Some(stack[stack.len() - 1 - usize::from(byte - 0x80)]),
            byte @ 0x90..=0x9f => {
                let top = stack.len() - 1;
                stack.swap(top, top - 1 - usize::from(byte - 0x90));
                None
            }
            0x10 => Some(word(u8::from(pop() < pop()))),
            0x11 => Some(word(u8::from(pop() > pop()))),
            0x14 => Some(word(u8::from(pop() == pop()))),
            0x15 => Some(word(u8::from(pop() == ZERO))),
            0x16 => {
                let (a, b) = (pop(), pop());
                Some(std::array::from_fn(|i| a[i] & b[i]))
            }
            0x1c => {
                let bits = small(&pop());
                assert_eq!(bits % 8, 0, "unsupported SHR");
                Some(shift_right(&pop(), bits / 8))
            }
            0x04 => {
                let (value, divisor) = (pop(), pop());
                let position = divisor.iter().position(|&b| b != 0);
                let bytes = 31 - position.expect("division by zero");
                let mut power = ZERO;
                power[31 - bytes] = 1;
                assert_eq!(divisor, power, "unsupported DIV");
                Some(shift_right(&value, bytes))
            }
            0x33 => Some(word(0xaa)),
            0x34 => Some(word(callvalue)),
            0x35 => {
                let offset = small(&pop());
                Some(std::array::from_fn(|i| {
                    calldata.get(offset + i).copied().unwrap_or(0)
                }))
            }
            0x36 => {
                let len = u16::try_from(calldata.len()).unwrap().to_be_bytes();
                let mut out = ZERO;
                out[30..].copy_from_slice(&len);
                Some(out)
            }
            0x51 => Some(memory.get(&pop()).copied().unwrap_or(ZERO)),
            0x52 => {
                memory.insert(pop(), pop());
                None
            }
            0x54 => {
                pop();
                Some(ZERO)
            }
            0x56 => {
                next = jump(pop());
                None
            }
            0x57 => {
                let (target, condition) = (pop(), pop());
                if condition != ZERO {
                    next = jump(target);
                }
                None
            }
            0x5a => Some(word(0xff)),
            // POP, CALLDATACOPY, SSTORE, LOGn: no effect these fixtures can observe.
            0x50 | 0x37 | 0x55 | 0xa0..=0xa4 => {
                for _ in 0..insn.opcode.inputs {
                    pop();
                }
                None
            }
            byte => panic!("unsupported opcode {byte:#04x} at pc {}", insn.pc),
        };
        stack.extend(result);
    }
    panic!("fixture does not terminate");
}

/// Every way `code` contradicts `abi`; empty when the two agree.
fn abi_violations(code: &[u8], abi: &[AbiItem]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut bodies = BTreeSet::new();
    let call = |selector: &str, value: u8| {
        let mut calldata = hex::decode(&selector[2..10]).unwrap();
        calldata.resize(4 + 10 * 32, 0);
        execute(code, &calldata, value)
    };
    for item in abi.iter().filter(|item| item.item_type == "function") {
        let signature = abi_signature(item);
        let selector = keccak256_hex(&signature);
        match call(&selector, 0) {
            End::Stop(pc) if bodies.insert(pc) => {}
            end => violations.push(format!("{signature} without value: {end:?}")),
        }
        let payable = normalize_abi_mutability(item) == "payable";
        let end = call(&selector, 1);
        if matches!(end, End::Stop(_)) != payable || end == End::Delegate {
            violations.push(format!("{signature} with value: {end:?}"));
        }
    }
    let unknown = call("0xdeadbeef", 0);
    if matches!(unknown, End::Stop(_)) {
        violations.push(format!("undeclared selector: {unknown:?}"));
    }
    violations
}

#[test]
fn hand_assembled_fixtures_behave_as_their_abi_declares() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/golden");
    let corpus = load_corpus(&dir).expect("load golden corpus");
    let mut functions = 0;
    let hand_assembled = |c: &&GoldenContract| c.entry.provenance == "synthetic";
    for contract in corpus.contracts.iter().filter(hand_assembled) {
        // Delegation designators and minimal clones carry no dispatcher and declare no functions.
        let declared = contract.abi.iter().filter(|i| i.item_type == "function");
        let declared = declared.count();
        if declared == 0 {
            continue;
        }
        functions += declared;
        assert_eq!(
            abi_violations(&contract.bytecode, &contract.abi),
            Vec::<String>::new(),
            "{}",
            contract.entry.id
        );
    }
    assert!(functions >= 60, "only {functions} functions executed");
}

/// One nonpayable `f()` behind the given calldata-size check and `CALLVALUE` guard.
fn single_function(size_check: &str, guard: &str) -> Vec<u8> {
    let dispatch = "6000 35 60e0 1c 80 63 26121ff0 14 61001f 57";
    let revert_at_25 = "5b 6000 6000 fd";
    let body_at_31 = format!("5b {guard} 610019 57 00");
    let code = format!("{size_check} 610019 57 {dispatch} {revert_at_25} {body_at_31}");
    hex::decode(code.replace(' ', "")).unwrap()
}

#[test]
fn reversed_branches_are_reported() {
    let abi: Vec<AbiItem> = serde_json::from_str(
        r#"[{"type":"function","name":"f","inputs":[],"stateMutability":"nonpayable"}]"#,
    )
    .unwrap();
    let good = single_function("6004 36 10", "34");
    assert_eq!(abi_violations(&good, &abi), Vec::<String>::new());

    let reversed_guard = single_function("6004 36 10", "34 15");
    assert_eq!(
        abi_violations(&reversed_guard, &abi),
        ["f() without value: Revert", "f() with value: Stop(38)"]
    );

    let reversed_size_check = single_function("36 6004 10", "34");
    assert_eq!(
        abi_violations(&reversed_size_check, &abi),
        ["f() without value: Revert"]
    );
}
