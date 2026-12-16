//! Deterministic adversarial and property-based stress tests for the evm-re pipeline.
//!
//! These tests deliberately feed malformed, truncated, oversized, and pseudo-random
//! bytecode through every public analysis entrypoint and assert panic-freedom,
//! determinism, and structural invariants without depending on any golden contract.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::emit;
use evm_re::ir::analyze_symbolic;
use evm_re::metadata::strip_metadata;
use evm_re::proxy::{ProxyKind, detect_proxy};
use evm_re::selector::analyze_dispatch_and_events;
use evm_re::{ContractAnalysis, analyze_bytecode};
use std::collections::{BTreeMap, BTreeSet};

/// Small deterministic xorshift64 PRNG so the corpus is reproducible across platforms.
struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 state must be non-zero");
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    /// Uniform-ish deterministic value in `0..upper` (returns 0 when `upper == 0`).
    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() % upper as u64) as usize
    }
}

/// Exercise every public entrypoint directly; panics fail the test.
fn exercise_entrypoints(code: &[u8]) {
    let (exec_slice, _metadata) = strip_metadata(code);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let _proxy = detect_proxy(code, &insns);
    let _dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let _symbolic = analyze_symbolic(&insns, &cfg);
    let (analysis, full_insns, full_cfg) = analyze_bytecode(code);
    let emitted = emit::emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert!(!emitted.is_empty());
    assert_eq!(analysis.instruction_count, full_insns.len());
    assert_eq!(analysis.block_count, full_cfg.blocks.len());
}

/// Assert all structural and determinism invariants for a single bytecode input.
fn assert_invariants(code: &[u8]) -> ContractAnalysis {
    exercise_entrypoints(code);

    let (analysis, insns, cfg) = analyze_bytecode(code);

    assert_eq!(analysis.raw_len, code.len());
    assert!(analysis.exec_len <= analysis.raw_len);
    assert_eq!(analysis.codehash.len(), 66);
    assert!(analysis.codehash.starts_with("0x"));
    assert!(
        analysis.codehash[2..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "codehash must be lowercase hex: {}",
        analysis.codehash
    );
    assert_eq!(analysis.instruction_count, insns.len());
    assert_eq!(analysis.block_count, cfg.blocks.len());
    assert_eq!(analysis.valid_jumpdest_count, cfg.valid_jumpdests.len());
    assert_eq!(
        analysis.dynamic_jump_block_count,
        cfg.dynamic_jump_blocks.len()
    );

    // Instruction PCs are strictly increasing and stay inside executable bytecode.
    let mut prev_pc: Option<usize> = None;
    for insn in &insns {
        if analysis.exec_len > 0 {
            assert!(
                insn.pc < analysis.exec_len,
                "instruction pc 0x{:x} outside exec_len {}",
                insn.pc,
                analysis.exec_len
            );
        } else {
            assert!(insns.is_empty());
        }
        if let Some(prev) = prev_pc {
            assert!(insn.pc > prev, "instruction PCs not strictly increasing");
        }
        prev_pc = Some(insn.pc);
    }

    // Every valid jump destination is a real JUMPDEST instruction, never a PUSH payload byte.
    let real_jumpdests: BTreeSet<usize> = insns
        .iter()
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| insn.pc)
        .collect();
    for &jumpdest in &cfg.valid_jumpdests {
        assert!(
            real_jumpdests.contains(&jumpdest),
            "valid jumpdest 0x{jumpdest:x} is not a decoded JUMPDEST"
        );
    }

    // Basic block slices are non-empty, in-bounds, and have a positive PC span.
    for (&start_pc, block) in &cfg.blocks {
        assert_eq!(start_pc, block.start_pc);
        assert!(
            block.insn_start < block.insn_end,
            "empty basic block at 0x{start_pc:x}"
        );
        assert!(
            block.insn_end <= insns.len(),
            "basic block slice out of bounds at 0x{start_pc:x}"
        );
        assert!(
            block.start_pc < block.end_pc,
            "basic block has non-positive PC span at 0x{start_pc:x}"
        );
    }

    // Emitter always produces a valid, non-empty Solidity skeleton.
    let emitted = emit::emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
    assert!(!emitted.is_empty());
    assert!(
        emitted.starts_with("//")
            || emitted.starts_with("pragma")
            || emitted.starts_with("contract"),
        "unexpected emitter prefix: {:?}",
        emitted.lines().next()
    );
    assert!(std::str::from_utf8(emitted.as_bytes()).is_ok());

    // Full pipeline is deterministic across repeated runs.
    let (analysis_again, _, _) = analyze_bytecode(code);
    let first_json = serde_json::to_string(&analysis).expect("analysis serializes");
    let second_json = serde_json::to_string(&analysis_again).expect("analysis serializes");
    assert_eq!(first_json, second_json);

    analysis
}

#[test]
fn boundary_and_single_opcode_matrix_never_panic() {
    let mut cases: Vec<Vec<u8>> = Vec::new();

    // Empty bytecode.
    cases.push(Vec::new());

    // Every possible single-byte opcode value.
    for byte in 0u8..=0xff {
        cases.push(vec![byte]);
    }

    // Every truncated 2-byte PUSH2..PUSH32 prefix (opcode + one immediate byte).
    for opcode in 0x61u8..=0x7f {
        cases.push(vec![opcode, 0xaa]);
    }

    // Repeated single-opcode floods.
    cases.push(vec![0x00; 1024]); // STOP flood
    cases.push(vec![0xff; 1024]); // SELFDESTRUCT/INVALID flood
    cases.push(vec![0x5b; 1024]); // JUMPDEST flood
    cases.push(vec![0x56; 1024]); // JUMP flood
    cases.push(vec![0x57; 1024]); // JUMPI flood
    cases.push(vec![0x7f; 1024]); // PUSH32 flood (truncated at end)

    for code in &cases {
        assert_invariants(code);
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&[0x61, (value >> 8) as u8, value as u8]);
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&[
        0x63,
        (value >> 24) as u8,
        (value >> 16) as u8,
        (value >> 8) as u8,
        value as u8,
    ]);
}

fn append_cbor_tail(rng: &mut XorShift64, code: &mut Vec<u8>) {
    match rng.range(4) {
        0 => {
            // Valid-looking Solidity CBOR map: {"ipfs": <34-byte digest>, "solc": 0x000836}
            let mut tail = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20];
            for _ in 0..32 {
                tail.push(rng.next_u8());
            }
            tail.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x36]);
            let len = tail.len() as u16;
            code.extend_from_slice(&tail);
            code.extend_from_slice(&len.to_be_bytes());
        }
        1 => {
            // Vyper-style CBOR array [0, 2, 4] + length.
            code.extend_from_slice(&[0x83, 0x00, 0x02, 0x04, 0x00, 0x04]);
        }
        2 => {
            // Arbitrary CBOR-like bytes with a matching trailing length field.
            let len = 4 + rng.range(60);
            let tail_start = code.len();
            for _ in 0..len {
                code.push(rng.next_u8());
            }
            let len16 = (code.len() - tail_start) as u16;
            code.extend_from_slice(&len16.to_be_bytes());
        }
        _ => {
            // Deliberately inconsistent trailing length field.
            let bogus = 0xffffu16;
            code.extend_from_slice(&[0xa1, 0x61, b'x', 0x00]);
            code.extend_from_slice(&bogus.to_be_bytes());
        }
    }
}

fn grammar_snippet(rng: &mut XorShift64) -> Vec<u8> {
    let mut code = Vec::new();
    match rng.range(8) {
        0 => {
            // Minimal Solidity-style dispatcher header with selector extraction.
            code.extend_from_slice(&[
                0x36, 0x60, 0x04, 0x10, 0x61, 0x00, 0x40, 0x57, // calldatasize < 4 -> revert
                0x5f, 0x35, 0x60, 0xe0, 0x1c, // selector = calldataload(0) >> 0xe0
            ]);
            let selector = rng.next_u32();
            code.push(0x80);
            push_u32(&mut code, selector);
            code.extend_from_slice(&[0x14, 0x61, 0x00, 0x2a, 0x57]);
            code.extend_from_slice(&[0x5b, 0x5f, 0x54, 0x00]);
            code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xfd]);
        }
        1 => {
            // PUSH4 <sel> EQ PUSH2 <dst> JUMPI blocks.
            let branches = 1 + rng.range(6);
            for _ in 0..branches {
                let selector = rng.next_u32();
                if rng.range(2) == 0 {
                    code.push(0x80);
                } else {
                    code.extend_from_slice(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]);
                }
                push_u32(&mut code, selector);
                code.push(0x14);
                let target = 0x0010 + (rng.range(0x60) as u16);
                push_u16(&mut code, target);
                code.push(0x57);
            }
            code.extend_from_slice(&[0x5b, 0x00]);
        }
        2 => {
            // SLOAD / SSTORE / KECCAK256 / arithmetic chain.
            code.extend_from_slice(&[0x5f, 0x54]);
            let ops = 1 + rng.range(8);
            for _ in 0..ops {
                let slot = rng.range(256) as u8;
                match rng.range(4) {
                    0 => code.extend_from_slice(&[0x60, slot, 0x54, 0x01]),
                    1 => code.extend_from_slice(&[0x60, slot, 0x02, 0x60, slot, 0x55]),
                    2 => code.extend_from_slice(&[
                        0x60, 0x00, 0x60, 0x20, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x54,
                    ]),
                    _ => code.extend_from_slice(&[0x60, slot, 0x60, 0x00, 0x20, 0x50]),
                }
            }
            code.push(0x00);
        }
        3 => {
            // DELEGATECALL forwarding skeleton.
            code.extend_from_slice(&[
                0x36, 0x60, 0x00, 0x37, // CALLDATACOPY(0, 0, calldatasize)
                0x36, 0x60, 0x00, 0x60, 0x00, 0x33, 0x5a, 0xf4, // DELEGATECALL
                0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x00, 0x57, 0xfd,
            ]);
            if rng.range(2) == 0 {
                code.push(0x5b);
                code.push(0xf3);
            }
        }
        4 => {
            // LOG0..LOG4 emission with PUSH32 topics.
            let arity = rng.range(5) as u8;
            let topics = arity.min(4);
            for _ in 0..topics {
                let mut word = [0u8; 33];
                word[0] = 0x7f;
                for byte in &mut word[1..] {
                    *byte = rng.next_u8();
                }
                code.extend_from_slice(&word);
            }
            code.extend_from_slice(&[0x5f, 0x5f, 0xa0 | arity, 0x00]);
        }
        5 => {
            // REVERT / RETURN / INVALID endings.
            match rng.range(3) {
                0 => code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]),
                1 => code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xf3]),
                _ => code.extend_from_slice(&[0xfe, 0x00]),
            }
        }
        6 => {
            // Small code body with crafted CBOR-like trailing metadata.
            code.extend_from_slice(&[0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x00]);
            append_cbor_tail(rng, &mut code);
        }
        _ => {
            // Mixed control flow: JUMPDEST, JUMPI, JUMP, and calls.
            code.extend_from_slice(&[0x5b, 0x36, 0x60, 0x08, 0x57, 0x5f, 0x5f, 0x5b]);
            code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, 0x50]);
            code.extend_from_slice(&[0x60, 0x00, 0x56]);
        }
    }
    code
}

fn mutate_snippet(rng: &mut XorShift64, code: &mut Vec<u8>) {
    match rng.range(5) {
        0 => {
            // Flip 1..=4 bytes.
            let flips = 1 + rng.range(4);
            for _ in 0..flips {
                if !code.is_empty() {
                    let idx = rng.range(code.len());
                    code[idx] ^= rng.next_u8() | 1;
                }
            }
        }
        1 => {
            // Truncate to a random prefix.
            let cut = rng.range(code.len() + 1);
            code.truncate(cut);
        }
        2 => {
            // Insert 1..=8 random bytes.
            let at = rng.range(code.len() + 1);
            let count = 1 + rng.range(8);
            for offset in 0..count {
                code.insert(at + offset, rng.next_u8());
            }
        }
        3 => {
            // Extend with random bytes.
            let count = 1 + rng.range(16);
            for _ in 0..count {
                code.push(rng.next_u8());
            }
        }
        _ => {
            // Overwrite a short chunk.
            if !code.is_empty() {
                let at = rng.range(code.len());
                let count = (1 + rng.range(4)).min(code.len() - at);
                for byte in &mut code[at..at + count] {
                    *byte = rng.next_u8();
                }
            }
        }
    }
}

#[test]
fn seeded_random_and_grammar_corpus_invariants() {
    let mut rng = XorShift64::new(0x9e37_79b9_7f4a_7c15);
    let cases = 420usize;

    for case in 0..cases {
        let code = if case % 3 == 0 {
            // Pure pseudo-random bytecode with lengths spanning 0..=4096.
            let len = rng.range(4097);
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                bytes.push(rng.next_u8());
            }
            bytes
        } else {
            // Grammar-guided EVM snippet followed by 1..=3 mutations.
            let mut bytes = grammar_snippet(&mut rng);
            let mutations = 1 + rng.range(3);
            for _ in 0..mutations {
                mutate_snippet(&mut rng, &mut bytes);
            }
            bytes
        };
        assert_invariants(&code);
    }
}

fn shared_entry_dispatcher_code(target_len: usize) -> Vec<u8> {
    // Preamble: jump to dispatcher at pc 6; small STOP body at pc 4.
    let mut code = vec![
        0x61, 0x00, 0x06, 0x56, // PUSH2 0x0006; JUMP
        0x5b, 0x00, // 0x4: JUMPDEST; STOP (shared function body)
        0x5b, // 0x6: dispatcher JUMPDEST
    ];
    let mut index = 0u16;
    while code.len() + 10 <= target_len {
        let selector = (index as u32).to_be_bytes();
        code.extend_from_slice(&[
            0x63,
            selector[0],
            selector[1],
            selector[2],
            selector[3],
            0x14,
            0x61,
            0x00,
            0x04, // PUSH2 0x0004 (body target)
            0x57, // JUMPI
        ]);
        index = index.wrapping_add(1);
    }
    while code.len() < target_len {
        code.push(0x5b);
    }
    assert_eq!(code.len(), target_len);
    assert!(index > 100, "expected hundreds of dispatcher entries");
    code
}

#[test]
fn pathological_dispatcher_stress() {
    const TARGET_LEN: usize = 24_576;
    let code = shared_entry_dispatcher_code(TARGET_LEN);
    let analysis = assert_invariants(&code);
    assert_eq!(analysis.raw_len, TARGET_LEN);
}

// BUG: A dispatcher whose selector branches all jump to pc 0 (a JUMPDEST at the entry
// block) makes `analyze_dispatch_and_events` run per-selector RC-CFA reachability from
// the same entry over the entire 24 KB dispatch chain (~2,400 selectors x 2,048 states),
// taking ~70 s in debug on the current implementation. Guarded as an ignored reproducer
// until per-entry CFA results are memoized in src/selector.rs.
#[test]
#[ignore = "BUG: quadratic per-selector CFA reachability when all dispatcher branches share pc 0"]
fn pathological_dispatcher_shared_pc0_quadratic_reproducer() {
    const TARGET_LEN: usize = 24_576;
    let mut code = vec![0x5b]; // JUMPDEST at pc 0
    let mut index = 0u16;
    while code.len() + 10 <= TARGET_LEN {
        let selector = (index as u32).to_be_bytes();
        code.extend_from_slice(&[
            0x63,
            selector[0],
            selector[1],
            selector[2],
            selector[3],
            0x14,
            0x61,
            0x00,
            0x00, // PUSH2 0x0000 (shared entry at pc 0)
            0x57, // JUMPI
        ]);
        index = index.wrapping_add(1);
    }
    while code.len() < TARGET_LEN {
        code.push(0x5b);
    }
    assert_eq!(code.len(), TARGET_LEN);
    let _ = assert_invariants(&code);
}

#[test]
fn pathological_deep_symbolic_chain_stress() {
    const TARGET_LEN: usize = 24_576;
    let mut code = vec![0x60, 0x00, 0x54]; // PUSH1 0, SLOAD -> seed expression
    // Each repetition: SLOAD; ADD; PUSH1 2; MUL; PUSH1 0; PUSH1 0x20; KECCAK256; PUSH1 7; SSTORE.
    // The auxiliary SLOAD/KECCAK256/SSTORE values are consumed while the main ADD/MUL chain stays on
    // the stack, growing the symbolic expression depth by two every repetition.
    let chain = [
        0x60, 0x05, 0x54, 0x01, // PUSH1 5; SLOAD; ADD
        0x60, 0x02, 0x02, // PUSH1 2; MUL
        0x60, 0x00, 0x60, 0x20, 0x20, // PUSH1 0; PUSH1 0x20; KECCAK256
        0x60, 0x07, 0x55, // PUSH1 7; SSTORE
    ];
    while code.len() + chain.len() <= TARGET_LEN {
        code.extend_from_slice(&chain);
    }
    while code.len() < TARGET_LEN {
        code.push(0x00);
    }
    assert_eq!(code.len(), TARGET_LEN);

    let analysis = assert_invariants(&code);
    assert_eq!(analysis.raw_len, TARGET_LEN);
}

#[test]
fn cancun_and_osaka_opcode_floods_never_panic() {
    for opcode in [0x5f, 0x5c, 0x5d, 0x5e, 0x49, 0x4a, 0x1e] {
        for len in [1usize, 64, 1024] {
            assert_invariants(&vec![opcode; len]);
        }
    }

    // Mixed Cancun/Osaka sequence across full EIP-170-sized bytecode.
    let ops = [0x5f, 0x5c, 0x5d, 0x5e, 0x49, 0x4a, 0x1e];
    let mut code = Vec::with_capacity(24_576);
    let mut index = 0usize;
    while code.len() + 4 <= 24_576 {
        code.extend_from_slice(&[0x5f, 0x5f, 0x5f, ops[index % ops.len()]]);
        index += 1;
    }
    while code.len() < 24_576 {
        code.push(0x5f);
    }
    assert_eq!(code.len(), 24_576);
    let analysis = assert_invariants(&code);
    assert_eq!(analysis.raw_len, 24_576);
}

fn code_with_cbor_length(tail: &[u8]) -> Vec<u8> {
    assert!((4..=1024).contains(&tail.len()));
    let mut code = vec![0x60, 0x00, 0x00]; // PUSH1 0; STOP
    code.extend_from_slice(tail);
    code.extend_from_slice(&(tail.len() as u16).to_be_bytes());
    code
}

#[test]
fn adversarial_cbor_metadata_tails_never_panic() {
    let mut tails: Vec<Vec<u8>> = Vec::new();

    // Top-level u64::MAX CBOR map/array lengths.
    let mut huge_map = vec![0xbb];
    huge_map.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(huge_map);
    let mut huge_array = vec![0x9b];
    huge_array.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(huge_array);

    // u64::MAX lengths nested behind Vyper top-level array/map shapes.
    let mut vyper_huge_map = vec![0x81, 0xbb];
    vyper_huge_map.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(vyper_huge_map);
    let mut vyper_nested_map = vec![0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0xbb];
    vyper_nested_map.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(vyper_nested_map);
    let mut vyper_nested_array = vec![0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x9b];
    vyper_nested_array.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(vyper_nested_array);

    // 80-level nested CBOR tags and single-element arrays.
    let mut deep_tags = vec![0xa1, 0x61, b'x'];
    deep_tags.resize(deep_tags.len() + 80, 0xc0);
    deep_tags.push(0x00);
    tails.push(deep_tags);
    let mut deep_arrays = vec![0xa1, 0x61, b'y'];
    deep_arrays.resize(deep_arrays.len() + 80, 0x81);
    deep_arrays.push(0x00);
    tails.push(deep_arrays);

    // Truncated byte strings for known keys.
    tails.push(vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x58]);
    tails.push(vec![
        0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20,
    ]);
    let mut huge_byte_string = vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x5b];
    huge_byte_string.extend_from_slice(&u64::MAX.to_be_bytes());
    tails.push(huge_byte_string);
    tails.push(vec![0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08]);

    // Invalid/truncated UTF-8 keys and values.
    tails.push(vec![0xa1, 0x63, 0xff, 0xfe, 0xfd, 0x00]);
    tails.push(vec![0xa1, 0x64, 0x80, 0x81, 0x82, 0x83, 0x00]);
    tails.push(vec![
        0xa1, 0x64, b's', b'o', b'l', b'c', 0x63, 0xff, 0xfe, 0xfd,
    ]);
    tails.push(vec![0xa1, 0x78, 0xff, 0xff, 0xff]);

    for tail in &tails {
        assert_invariants(&code_with_cbor_length(tail));
    }

    // Deterministic pseudo-random CBOR tail corpus with lengths up to 259 bytes.
    let mut rng = XorShift64::new(0xc0b7_5eed_1234_5678);
    for _ in 0..96 {
        let len = 4 + rng.range(256);
        let mut tail = Vec::with_capacity(len);
        for _ in 0..len {
            tail.push(rng.next_u8());
        }
        // Bias half the cases toward well-formed CBOR map/array headers so the parser
        // descends into keys, byte strings, and skip_value rather than bailing early.
        if rng.range(2) == 0 {
            tail[0] = 0xa0 | (rng.range(16) as u8);
        } else {
            tail[0] = 0x80 | (rng.range(8) as u8);
        }
        assert_invariants(&code_with_cbor_length(&tail));
    }

    // Vyper >=0.3.10 post-CBOR 32-byte immutable trailers (zeros and arbitrary bytes).
    let vyper_array_tail = [0x83, 0x00, 0x02, 0x04];
    let vyper_map_tail = [
        0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83, 0x00, 0x03, 0x0a,
    ];
    for tail in [&vyper_array_tail[..], &vyper_map_tail[..]] {
        for trailer_len in [32usize, 64] {
            for fill in [0x00u8, 0xaa] {
                let mut code = vec![0x60, 0x00, 0x00];
                code.extend_from_slice(tail);
                code.extend_from_slice(&(tail.len() as u16).to_be_bytes());
                code.resize(code.len() + trailer_len, fill);

                let analysis = assert_invariants(&code);
                if fill == 0x00 {
                    // Hardened metadata parser (#41) rejects all-zero trailing padding.
                    assert!(analysis.metadata.is_none());
                } else {
                    let metadata = analysis
                        .metadata
                        .expect("Vyper CBOR tail before non-zero immutable trailer should parse");
                    assert_eq!(metadata.compiler.as_deref(), Some("vyper"));
                    assert_eq!(metadata.offset, 3);
                    assert_eq!(metadata.tail_len, tail.len() + 2 + trailer_len);
                    assert_eq!(analysis.exec_len, 3);
                }
            }
        }
    }
}

#[test]
fn pathological_proxy_and_delegatecall_bytecodes_never_panic() {
    let mut standard = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    standard.extend_from_slice(&[0xab; 20]);
    standard.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    assert_eq!(standard.len(), 45);
    for len in 0..=standard.len() {
        let analysis = assert_invariants(&standard[..len]);
        if len == standard.len() {
            assert_eq!(analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
        }
    }

    // Relaxed EIP-1167 variants across every boundary length and PUSH width.
    let relaxed_prefix = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d];
    for push_op in [0x5f, 0x60, 0x61, 0x70, 0x72, 0x73, 0x74, 0x7f] {
        for len in [35usize, 36, 40, 45, 46] {
            let mut code = relaxed_prefix.to_vec();
            code.push(push_op);
            let fill_len = len - code.len() - 3;
            code.resize(code.len() + fill_len, 0xbb);
            code.extend_from_slice(&[0xfd, 0x5b, 0xf3]);
            assert_eq!(code.len(), len);
            assert_invariants(&code);
        }
    }

    // EIP-7702 delegation designator: exact 23 bytes, 24-byte prefix, truncations.
    let mut eip7702 = vec![0xef, 0x01, 0x00];
    eip7702.extend_from_slice(&[0x22; 20]);
    assert_eq!(eip7702.len(), 23);
    let analysis = assert_invariants(&eip7702);
    assert_eq!(analysis.proxy.kind, ProxyKind::Eip7702Delegation);

    for extra in [vec![], vec![0x00], vec![0x5b], vec![0xff; 4]] {
        let mut code = eip7702.clone();
        code.extend_from_slice(&extra);
        assert_invariants(&code);
    }
    assert_invariants(&eip7702[..22]);
    assert_invariants(&eip7702[..3]);
    let mut wrong_prefix = eip7702.clone();
    wrong_prefix[2] = 0x01;
    assert_invariants(&wrong_prefix);

    // Repeated DELEGATECALL floods and a 24 KB forwarding-loop pattern.
    for len in [1usize, 64, 1024] {
        let analysis = assert_invariants(&vec![0xf4; len]);
        assert!(analysis.proxy.has_delegatecall);
    }
    let pattern = [
        0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0x5f, 0x33, 0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90,
        0x3d, 0x91, 0x60, 0x00, 0x57, 0xfd,
    ];
    let mut forwarding = Vec::with_capacity(24_576);
    while forwarding.len() + pattern.len() <= 24_576 {
        forwarding.extend_from_slice(&pattern);
    }
    while forwarding.len() < 24_576 {
        forwarding.push(0xf4);
    }
    let analysis = assert_invariants(&forwarding);
    assert!(analysis.proxy.has_delegatecall);
    assert_eq!(analysis.raw_len, 24_576);
}

#[test]
fn pathological_symbolic_memory_storage_chain_stress() {
    const TARGET_LEN: usize = 24_576;
    let mut code = vec![0x34]; // CALLVALUE seeds a non-constant expression.
    // Exercises MSTORE/MLOAD/KECCAK256/SLOAD/SSTORE/ADD/SHL/AND/OR/XOR while keeping a
    // single growing linear chain on the stack (never duplicating the whole expression).
    let chunk = [
        0x60, 0x05, 0x5f, 0x52, // PUSH1 5; PUSH0; MSTORE (leaves chain on stack)
        0x5f, 0x51, 0x01, // PUSH0; MLOAD; ADD
        0x60, 0x07, 0x54, 0x18, // PUSH1 7; SLOAD; XOR
        0x60, 0x03, 0x1b, // PUSH1 3; SHL
        0x60, 0x0f, 0x16, // PUSH1 0x0f; AND
        0x60, 0x01, 0x17, // PUSH1 1; OR
        0x60, 0x40, 0x5f, 0x20, 0x60, 0x09, 0x55, // KECCAK256; PUSH1 9; SSTORE
        0x60, 0x02, 0x01, // PUSH1 2; ADD
        0x60, 0x08, 0x54, 0x01, // PUSH1 8; SLOAD; ADD
    ];
    while code.len() + chunk.len() <= TARGET_LEN {
        code.extend_from_slice(&chunk);
    }
    while code.len() < TARGET_LEN {
        code.push(0x5f);
    }
    assert_eq!(code.len(), TARGET_LEN);
    let analysis = assert_invariants(&code);
    assert_eq!(analysis.raw_len, TARGET_LEN);
}

// BUG: `analyze_symbolic` clones the entire symbolic expression tree on every DUP
// (`crates/evm-re/src/ir.rs`) with no expression size/node cap. The 52-byte bytecode
// `CALLVALUE (DUP1 ADD) x 25 STOP` doubles the tree on each iteration to ~2^26 - 1
// `SymExpr` nodes (multi-GB allocations), causing an OOM/hang on current main.
// Guarded as an ignored reproducer until expressions are shared/capped.
#[test]
#[ignore = "BUG: exponential SymExpr tree growth via repeated DUP1+ADD causes OOM"]
fn pathological_symbolic_dup_add_exponential_reproducer() {
    let mut code = vec![0x34]; // CALLVALUE -> non-constant leaf
    for _ in 0..25 {
        code.extend_from_slice(&[0x80, 0x01]); // DUP1; ADD
    }
    code.push(0x00); // STOP
    assert_eq!(code.len(), 52);
    let _ = assert_invariants(&code);
}

#[test]
fn pathological_diamond_cfg_stress() {
    const TARGET_LEN: usize = 24_576;
    const LAYER_LEN: usize = 11; // 6-byte branch block + 5-byte trampoline block
    let layers = (TARGET_LEN - 2) / LAYER_LEN;
    let mut code = Vec::with_capacity(TARGET_LEN);

    for layer in 0..layers {
        let next_pc = (layer * LAYER_LEN + LAYER_LEN) as u16;
        // Branch block: JUMPDEST; CALLDATASIZE; PUSH2 next; JUMPI
        code.push(0x5b);
        code.push(0x36);
        push_u16(&mut code, next_pc);
        code.push(0x57);
        // False branch: JUMPDEST; PUSH2 next; JUMP
        code.push(0x5b);
        push_u16(&mut code, next_pc);
        code.push(0x56);
    }
    // Final convergence point.
    code.push(0x5b);
    code.push(0x00);
    assert_eq!(code.len(), TARGET_LEN);

    let analysis = assert_invariants(&code);
    assert_eq!(analysis.raw_len, TARGET_LEN);
}

// BUG: `analyze_symbolic` keeps `mem: BTreeMap<u64, SymExpr>` by value and clones the
// full symbolic expression tree on every MLOAD (`crates/evm-re/src/ir.rs`). The bytecode
// `CALLVALUE; PUSH0; MSTORE; (PUSH0; MLOAD; PUSH1 1; ADD; PUSH0; MSTORE) x N; STOP`
// grows a linear chain but copies all prior nodes each iteration, giving O(N^2) work.
// Measured single `analyze_bytecode` debug times: 2 KB=7 ms, 4 KB=25 ms, 8 KB=95 ms,
// 16 KB=392 ms, 24 KB=1.0 s (~4x per doubling). Guarded as an ignored reproducer until
// symbolic expressions are shared (Rc/Arc) or size-capped.
#[test]
#[ignore = "BUG: quadratic SymExpr cloning on repeated MLOAD/MSTORE chains"]
fn pathological_symbolic_mload_quadratic_reproducer() {
    const TARGET_LEN: usize = 24_576;
    let mut code = vec![0x34, 0x5f, 0x52]; // CALLVALUE; PUSH0; MSTORE
    let chunk = [
        0x5f, 0x51, // PUSH0; MLOAD (clones growing expression)
        0x60, 0x01, 0x01, // PUSH1 1; ADD
        0x5f, 0x52, // PUSH0; MSTORE
    ];
    while code.len() + chunk.len() <= TARGET_LEN {
        code.extend_from_slice(&chunk);
    }
    while code.len() < TARGET_LEN {
        code.push(0x5f);
    }
    assert_eq!(code.len(), TARGET_LEN);
    let _ = assert_invariants(&code);
}

// BUG: `run_rc_cfa` clones the entire `AbsState` (including its `const_mem` BTreeMap)
// on every CFG edge (`crates/evm-re/src/cfa.rs`). A 24,576-byte input that executes
// ~1,000 distinct `PUSH0; PUSH2 <slot>; MSTORE` writes and then a long conditional
// diamond chain takes ~5.0 s in debug for a single `analyze_bytecode` (vs ~0.09 s with
// no MSTORE setup and ~2.8 s with 500 stores); cost is O(const_mem entries x edges).
// Guarded as an ignored reproducer until const_mem is shared or bounded.
#[test]
#[ignore = "BUG: quadratic AbsState/const_mem BTreeMap cloning in RC-CFA over diamonds"]
fn pathological_cfa_const_mem_clone_quadratic_reproducer() {
    const TARGET_LEN: usize = 24_576;
    let mut code = Vec::new();
    for i in 0..1000u16 {
        code.extend_from_slice(&[0x5f, 0x61, (i >> 8) as u8, i as u8, 0x52]);
    }
    let layers = (TARGET_LEN - code.len() - 2) / 11;
    let diamond_start = code.len();
    for layer in 0..layers {
        let next_pc = (diamond_start + (layer + 1) * 11) as u16;
        code.push(0x5b);
        code.push(0x36);
        push_u16(&mut code, next_pc);
        code.push(0x57);
        code.push(0x5b);
        push_u16(&mut code, next_pc);
        code.push(0x56);
    }
    code.push(0x5b);
    code.push(0x00);
    while code.len() < TARGET_LEN {
        code.push(0x00);
    }
    assert_eq!(code.len(), TARGET_LEN);
    let _ = assert_invariants(&code);
}
