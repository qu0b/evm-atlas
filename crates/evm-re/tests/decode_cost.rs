//! Decoding must match the EVM for every opcode and truncation, and its cost must not depend on what
//! the code contains. Allocations are counted instead of timed, so the limits hold on a busy machine.

use evm_re::analyze_bytecode;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::opcode::decode_opcode;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingAllocator;

thread_local! {
    /// Per thread, because the tests of this file run in parallel.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn count() {
    // The allocator also runs while a thread shuts down, when the counter is gone.
    let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: every call is forwarded unchanged to `System`; counting does not allocate.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations<T>(run: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCATIONS.get();
    let out = run();
    (ALLOCATIONS.get() - before, out)
}

/// Deterministic pseudo-random bytes (xorshift64).
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    };
    (0..len).map(|_| next()).collect()
}

/// The value a `PUSH` at `pc` leaves on the stack, computed byte by byte from the Yellow Paper: the
/// code is followed by infinitely many zero bytes.
fn pushed_word(code: &[u8], pc: usize) -> Option<[u8; 32]> {
    let width = match code[pc] {
        byte @ 0x5f..=0x7f => usize::from(byte - 0x5f),
        _ => return None,
    };
    let mut word = [0u8; 32];
    for i in 1..=width {
        word.rotate_left(1);
        word[31] = code.get(pc + i).copied().unwrap_or(0);
    }
    Some(word)
}

fn check_against_reference(code: &[u8], insn: &Instruction) {
    let word = pushed_word(code, insn.pc);
    assert_eq!(insn.imm_as_word32(), word, "{insn} in {code:02x?}");

    // EIP-8024: DUPN, SWAPN, and EXCHANGE have an operand if it is one of the allowed ones.
    let next = code.get(insn.pc + 1).copied().unwrap_or(0);
    let stated = match code[insn.pc] {
        0xe6 | 0xe7 if !(91..128).contains(&next) => Some(next),
        0xe8 if !(82..128).contains(&next) => Some(next),
        _ => None,
    };
    let width = word.map_or(0, |_| usize::from(code[insn.pc] - 0x5f));
    let word = word.unwrap_or_default();
    match stated {
        Some(operand) => assert_eq!(insn.immediate, [operand]),
        None => assert_eq!(insn.immediate, word[32 - width..]),
    }
    assert_eq!(insn.byte_len(), 1 + insn.immediate.len());

    let fits = insn.opcode.is_push() && word[..24].iter().all(|&b| b == 0);
    let low = word[24..].iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    assert_eq!(insn.imm_as_u64(), fits.then_some(low), "{insn}");

    let selector = (1..=4).contains(&width).then(|| word[28..].to_vec());
    assert_eq!(insn.imm_as_selector4().map(Vec::from), selector, "{insn}");
}

#[test]
fn every_opcode_and_truncation_decodes_like_the_evm() {
    for byte in 0..=u8::MAX {
        for operand in [vec![0xa5; 33], vec![0; 33], noise(u64::from(byte), 33)] {
            // Leading zeros must survive in the operand and not change its value.
            for zeros in [0, 1, 3, 24, 31] {
                let mut full = vec![byte];
                full.extend(&operand);
                full[1..=zeros].fill(0);
                for len in 1..=full.len() {
                    let code = &full[..len];
                    let insns = disassemble(code);
                    assert_eq!(insns[0].opcode.byte, byte);
                    if !(0xe6..=0xe8).contains(&byte) {
                        assert_eq!(insns[0].opcode, decode_opcode(byte));
                    }
                    check_against_reference(code, &insns[0]);
                }
            }
        }
    }
}

#[test]
fn arbitrary_code_decodes_without_gaps_or_overlaps() {
    for seed in 0..256 {
        let code = noise(seed * 0x9e37_79b9 + 1, 1 + seed as usize * 3);
        let mut pc = 0;
        for insn in disassemble(&code) {
            assert_eq!(insn.pc, pc);
            assert_eq!(insn.opcode.byte, code[pc]);
            check_against_reference(&code, &insn);
            pc += insn.byte_len();
        }
        assert!(pc >= code.len(), "decoding stopped early");
    }
}

#[test]
fn operands_serialize_print_and_compare_as_their_bytes() {
    let insns = disassemble(&[0x61, 0x00, 0xff, 0x62, 0xff, 0x5f]);
    let json = serde_json::to_value(&insns).unwrap();
    assert_eq!(json[0]["immediate"], serde_json::json!([0, 255]));
    assert_eq!(json[1]["immediate"], serde_json::json!([255, 95, 0]));
    assert_eq!(insns[0].to_string(), "0x0000: PUSH2 0x00ff");
    assert_eq!(format!("{:?}", insns[0].immediate), "[0, 255]");
    // `PUSH2 0x00ff` and `PUSH1 0xff` push the same value, but they are different instructions.
    let narrow = disassemble(&[0x60, 0xff]);
    assert_eq!(insns[0].imm_as_word32(), narrow[0].imm_as_word32());
    assert_ne!(insns[0].immediate, narrow[0].immediate);
}

#[test]
fn decoding_allocates_once_whatever_the_code_contains() {
    const LEN: usize = 24_576;
    let push_heavy = [&[0x7f][..], &[0x11; 32]].concat().repeat(LEN / 33);
    let shapes = [
        ("JUMPDEST only", vec![0x5b; LEN]),
        ("PUSH1 only", vec![0x60; LEN]),
        ("PUSH32 only", push_heavy),
        ("truncated PUSH32", vec![0x7f]),
        ("noise", noise(7, LEN)),
    ];
    for (name, code) in shapes {
        let (count, insns) = allocations(|| disassemble(&code));
        assert_eq!(count, 1, "{name}: {} instructions", insns.len());
        assert_eq!(insns.capacity(), insns.len(), "{name}: memory was wasted");
    }
    assert_eq!(allocations(|| disassemble(&[])).0, 0);
}

/// `functions` external functions, each of which writes storage in an internal helper of its own.
fn contract(functions: u16) -> Vec<u8> {
    const HEAD: u16 = 5;
    const ENTRY: u16 = 11;
    const BODY: u16 = 21;
    let bodies = HEAD + functions * ENTRY + 3;
    // PUSH0 CALLDATALOAD PUSH1 224 SHR
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    for i in 0..functions {
        // DUP1 PUSH4 <selector> EQ PUSH2 <body> JUMPI
        code.extend([0x80, 0x63]);
        code.extend((0x1234_5678 + u32::from(i) * 0x0001_0003).to_be_bytes());
        code.extend([0x14, 0x61]);
        code.extend((bodies + i * BODY).to_be_bytes());
        code.push(0x57);
    }
    code.extend([0x5f, 0x5f, 0xfd]); // PUSH0 PUSH0 REVERT
    for i in 0..functions {
        let at = bodies + i * BODY;
        let [ret, helper] = [at + 8, at + 10].map(u16::to_be_bytes);
        // JUMPDEST PUSH2 <ret> PUSH2 <helper> JUMP | ret: JUMPDEST STOP
        code.extend([0x5b, 0x61, ret[0], ret[1], 0x61, helper[0], helper[1], 0x56]);
        code.extend([0x5b, 0x00]);
        // helper: JUMPDEST PUSH0 SLOAD PUSH1 1 ADD PUSH0 SSTORE JUMP INVALID INVALID
        code.extend([0x5b, 0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x56]);
        code.extend([0xfe, 0xfe]);
    }
    code
}

#[test]
fn analysis_cost_grows_linearly_with_the_number_of_functions() {
    let cost = |functions: u16| {
        let code = contract(functions);
        let (count, (analysis, ..)) = allocations(|| analyze_bytecode(&code));
        let found = &analysis.dispatch.functions;
        assert_eq!(found.len(), usize::from(functions));
        assert!(found.iter().all(|f| !f.has_dynamic_jumps));
        count
    };
    let costs = [50, 100, 200, 400].map(cost);
    for pair in costs.windows(2) {
        // Twice the work takes twice the allocations. Quadratic work would take four times as many.
        assert!(pair[1] * 2 <= pair[0] * 5, "superlinear: {costs:?}");
    }
}
