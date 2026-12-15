use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::metadata::strip_metadata;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const VYPER_CBOR: [u8; 11] = [
    0xA1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83, 0x00, 0x03, 0x0A,
];

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn code_len(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn ops(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.code.extend_from_slice(&[0x60, value]);
    }

    fn push4(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn push32(&mut self, word: [u8; 32]) {
        self.code.push(0x7F);
        self.code.extend_from_slice(&word);
    }

    fn push2_label(&mut self, name: &str) {
        self.code.push(0x61);
        let offset = self.code.len();
        self.fixups.push((offset, name.to_string()));
        self.code.extend_from_slice(&[0x00, 0x00]);
    }

    fn label(&mut self, name: &str) {
        assert!(
            self.labels
                .insert(name.to_string(), self.code.len())
                .is_none(),
            "duplicate label {name}"
        );
    }

    fn finish(mut self) -> Vec<u8> {
        for (offset, name) in self.fixups {
            let address = *self.labels.get(&name).expect("defined label");
            let bytes = u16::try_from(address)
                .expect("label fits in PUSH2")
                .to_be_bytes();
            self.code[offset] = bytes[0];
            self.code[offset + 1] = bytes[1];
        }
        self.code
    }
}

fn selector_for(index: usize) -> [u8; 4] {
    let mixed = (index as u32).wrapping_mul(0x9E37_79B1).rotate_left(7) ^ 0xA5A5_5A5A;
    mixed.to_be_bytes()
}

fn topic_for(index: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    let mut state = (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    for chunk in word.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    word
}

fn emit_guard(a: &mut Asm, tag: &str) {
    let ok = format!("{tag}_ok");
    a.op(0x5B); // JUMPDEST
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push2_label(&ok);
    a.op(0x57); // JUMPI
    a.ops(&[0x5F, 0x5F, 0xFD]); // PUSH0 PUSH0 REVERT
    a.label(&ok);
    a.op(0x5B); // JUMPDEST
}

fn emit_log3(a: &mut Asm, topic: [u8; 32]) {
    // topic3, topic2 = 0; topic1 = signature; size, offset = 0.
    a.ops(&[0x5F, 0x5F]);
    a.push32(topic);
    a.ops(&[0x5F, 0x5F, 0xA3]); // LOG3
}

fn emit_body(a: &mut Asm, index: usize, rich: bool) {
    let storage_ops = if rich { 8 } else { 2 };
    for step in 0..storage_ops {
        let slot = (index * 17 + step * 13 + 1) & 0xFF;
        a.push1(slot as u8);
        a.op(0x54); // SLOAD
        a.push1((step * 3 + 1) as u8);
        a.op(0x01); // ADD
        a.push1(slot.wrapping_add(1) as u8);
        a.op(0x55); // SSTORE
    }
    if rich {
        a.ops(&[0x5F, 0x35]); // PUSH0 CALLDATALOAD
        a.push1(((index + 7) & 0xFF) as u8);
        a.ops(&[0x52, 0x60, 0x20, 0x60, 0x00, 0x20]); // MSTORE; PUSH1 32/0; KECCAK256
        a.op(0x54); // SLOAD
        a.op(0x50); // POP
    }
    emit_log3(a, topic_for(index));
    a.ops(&[0x5F, 0x5F, 0xF3]); // PUSH0 PUSH0 RETURN
}

fn build_solidity_dispatcher(function_count: usize, rich: bool, min_len: usize) -> Vec<u8> {
    let mut a = Asm::new();
    a.ops(&[0x60, 0x04, 0x36, 0x10]); // PUSH1 4 CALLDATASIZE LT: calldatasize < 4
    a.push2_label("fallback");
    a.op(0x57); // JUMPI
    a.ops(&[0x5F, 0x35, 0x60, 0xE0, 0x1C]); // PUSH0 CALLDATALOAD PUSH1 224 SHR
    for index in 0..function_count {
        a.op(0x80); // DUP1
        a.push4(selector_for(index));
        a.op(0x14); // EQ
        a.push2_label(&format!("fn{index}"));
        a.op(0x57); // JUMPI
    }
    a.push2_label("fallback");
    a.op(0x56); // JUMP
    a.label("fallback");
    a.ops(&[0x5B, 0x5F, 0x5F, 0xFD]);
    for index in 0..function_count {
        a.label(&format!("fn{index}"));
        emit_guard(&mut a, &format!("fn{index}"));
        emit_body(&mut a, index, rich);
    }
    pad_to(&mut a, min_len);
    a.ops(&[0x00, 0x00]); // STOP STOP: non-metadata tail
    a.finish()
}

fn build_vyper_contract(function_count: usize, min_len: usize) -> Vec<u8> {
    let mut a = Asm::new();
    a.ops(&[0x60, 0x04, 0x36, 0x10]); // PUSH1 4 CALLDATASIZE LT
    a.push2_label("fallback");
    a.op(0x57); // JUMPI
    a.ops(&[0x60, 0x00, 0x35, 0x60, 0xE0, 0x1C, 0x60, 0x00, 0x52]);
    for index in 0..function_count {
        a.ops(&[0x60, 0x00, 0x51]); // PUSH1 0 MLOAD
        a.push4(selector_for(index));
        a.op(0x14); // EQ
        a.push2_label(&format!("fn{index}"));
        a.op(0x57); // JUMPI
    }
    a.push2_label("fallback");
    a.op(0x56); // JUMP
    a.label("fallback");
    a.ops(&[0x5B, 0x5F, 0x5F, 0xFD]);
    for index in 0..function_count {
        a.label(&format!("fn{index}"));
        emit_guard(&mut a, &format!("fn{index}"));
        emit_body(&mut a, index, true);
    }
    // Leave room for CBOR + 64 bytes of Vyper constructor immutables.
    let metadata_len = VYPER_CBOR.len() + 2 + 64;
    pad_to(&mut a, min_len.saturating_sub(metadata_len));
    let mut raw = a.finish();
    raw.extend_from_slice(&VYPER_CBOR);
    raw.extend_from_slice(&(VYPER_CBOR.len() as u16).to_be_bytes());
    raw.extend_from_slice(&[0x11; 32]);
    raw.extend_from_slice(&[0x22; 32]);
    raw
}

fn pad_to(a: &mut Asm, min_len: usize) {
    let mut block = 0usize;
    while a.code_len() < min_len {
        a.op(0x5B); // JUMPDEST
        a.push1((block & 0xFF) as u8);
        a.op(0x54); // SLOAD
        a.push1(((block * 7 + 3) & 0xFF) as u8);
        a.op(0x01); // ADD
        a.push1(((block + 9) & 0x7F) as u8);
        a.op(0x55); // SSTORE
        a.push1(((block * 5) & 0xFF) as u8);
        a.op(0x51); // MLOAD
        a.op(0x50); // POP
        if block.is_multiple_of(32) {
            emit_log3(a, topic_for(block + 1));
        }
        block += 1;
    }
}

#[test]
fn dispatcher_scaling_is_linear_and_bounded() {
    let sizes = [8usize, 32, 64];
    let mut block_counts = Vec::new();
    let mut instruction_counts = Vec::new();
    for size in sizes {
        let raw = build_solidity_dispatcher(size, false, 0);
        let started = Instant::now();
        let (analysis, insns, cfg) = analyze_bytecode(&raw);
        let elapsed = started.elapsed();

        assert_eq!(analysis.dispatch.functions.len(), size);
        let recovered: BTreeSet<String> = analysis
            .dispatch
            .functions
            .iter()
            .map(|func| func.selector.clone())
            .collect();
        let expected: BTreeSet<String> = (0..size)
            .map(|index| {
                let hex: String = selector_for(index)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                format!("0x{hex}")
            })
            .collect();
        assert_eq!(recovered, expected);
        assert_eq!(analysis.block_count, cfg.blocks.len());
        assert_eq!(analysis.instruction_count, insns.len());
        assert!(analysis.instruction_count <= analysis.exec_len);
        assert!(analysis.block_count <= analysis.instruction_count);
        // Generous wall-clock bound: catches super-linear blowups without flaking on loaded CI.
        assert!(
            elapsed < Duration::from_secs(2),
            "{size}-selector dispatcher took {elapsed:?}, expected well under 2s"
        );
        block_counts.push(analysis.block_count);
        instruction_counts.push(analysis.instruction_count);
    }

    // Work should grow proportionally with the number of selector bodies, not super-linearly.
    let smallest_blocks = block_counts[0];
    let largest_blocks = block_counts[2];
    assert!(largest_blocks >= 4 * smallest_blocks);
    assert!(largest_blocks <= 16 * smallest_blocks);

    let smallest_insns = instruction_counts[0];
    let largest_insns = instruction_counts[2];
    assert!(largest_insns >= 4 * smallest_insns);
    assert!(largest_insns <= 16 * smallest_insns);
}

#[test]
fn large_contract_pipeline_stays_bounded() {
    let min_bytes = 16 * 1024;
    let contracts = [
        (stride_contract(80, min_bytes), 80usize),
        (build_vyper_contract(48, min_bytes), 48usize),
    ];

    for (raw, expected_functions) in contracts {
        assert!(raw.len() >= min_bytes);
        let (exec_slice, metadata) = strip_metadata(&raw);
        assert!(!exec_slice.is_empty());
        assert!(exec_slice.len() <= raw.len());
        if raw.ends_with(&[0x22; 32]) {
            let meta = metadata.expect("vyper metadata should parse");
            assert_eq!(meta.compiler.as_deref(), Some("vyper"));
            assert_eq!(meta.compiler_version.as_deref(), Some("0.3.10"));
        }

        let insns = disassemble(exec_slice);
        assert!(!insns.is_empty());
        assert!(insns.len() <= exec_slice.len());
        let cfg = ControlFlowGraph::build(&insns);
        assert!(cfg.blocks.len() <= insns.len());

        let started = Instant::now();
        let (analysis, analyzed_insns, analyzed_cfg) = analyze_bytecode(&raw);
        let elapsed = started.elapsed();
        // Generous wall-clock bound: catches catastrophic regressions without CI flakiness.
        assert!(
            elapsed < Duration::from_secs(5),
            "16KB+ contract took {elapsed:?} in debug mode"
        );
        assert_eq!(analysis.dispatch.functions.len(), expected_functions);
        assert_eq!(analysis.raw_len, raw.len());
        assert_eq!(analysis.exec_len, exec_slice.len());
        assert_eq!(analysis.instruction_count, insns.len());
        assert_eq!(analyzed_insns.len(), insns.len());
        assert_eq!(analysis.block_count, cfg.blocks.len());
        assert_eq!(analyzed_cfg.blocks.len(), cfg.blocks.len());
        assert!(analysis.instruction_count <= analysis.raw_len);
        assert!(analysis.block_count <= analysis.instruction_count);
    }
}

fn stride_contract(function_count: usize, min_bytes: usize) -> Vec<u8> {
    build_solidity_dispatcher(function_count, true, min_bytes)
}

#[test]
fn analysis_is_deterministic_across_repeated_iterations() {
    let contracts = [
        build_solidity_dispatcher(64, true, 16 * 1024),
        build_vyper_contract(48, 16 * 1024),
    ];

    for raw in contracts {
        let (baseline, baseline_insns, baseline_cfg) = analyze_bytecode(&raw);
        for _ in 0..4 {
            let (analysis, insns, cfg) = analyze_bytecode(&raw);
            assert_eq!(analysis.codehash, baseline.codehash);
            assert_eq!(analysis.raw_len, baseline.raw_len);
            assert_eq!(analysis.exec_len, baseline.exec_len);
            assert_eq!(analysis.instruction_count, baseline.instruction_count);
            assert_eq!(analysis.block_count, baseline.block_count);
            assert_eq!(analysis.valid_jumpdest_count, baseline.valid_jumpdest_count);
            assert_eq!(
                analysis.dynamic_jump_block_count,
                baseline.dynamic_jump_block_count
            );
            assert_eq!(analysis.metadata, baseline.metadata);
            assert_eq!(analysis.proxy, baseline.proxy);
            assert_eq!(analysis.dispatch, baseline.dispatch);
            assert_eq!(analysis.symbolic, baseline.symbolic);
            assert_eq!(insns, baseline_insns);
            assert_eq!(cfg.blocks, baseline_cfg.blocks);
            assert_eq!(cfg.valid_jumpdests, baseline_cfg.valid_jumpdests);
            assert_eq!(cfg.dynamic_jump_blocks, baseline_cfg.dynamic_jump_blocks);
        }
    }
}
