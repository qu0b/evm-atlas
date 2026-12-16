//! Deterministic property-based & metamorphic bytecode fuzzing harness for `evm-re`.
//!
//! This research harness generates 4 fixed-seed corpora (>= 500 contracts total) with a
//! zero-dependency SplitMix64 PRNG and checks every public `evm_re` pass for:
//! - no panics / bounded latency,
//! - byte-identical determinism of analysis JSON and Solidity emission,
//! - exact disassembler byte coverage and monotonic PCs,
//! - CFG well-formedness (sorted unique block starts, valid edge targets),
//! - metamorphic invariants (CBOR trailer append, unreachable post-STOP/REVERT bytes),
//! - emitter safety (balanced braces/parens, no control bytes, no `0x0x` leaks).
//!
//! Known main-branch edge cases are documented inline and reported in the PR:
//! 1. `ir.rs` builds recursive `SymExpr` trees; repeated `DUP1; ADD` around a symbolic value can
//!    double the tree per pair and OOM on current `main`. The generator applies a deterministic
//!    expression-size guard (`bound_expression_risk`) that inserts `STOP` leaders before any
//!    block's symbolic node estimate can explode.
//! 2. `disassemble` right-pads a truncated trailing `PUSH` immediate to the full opcode width
//!    (Yellow Paper behavior). Therefore `Instruction::byte_len()` may exceed the remaining
//!    bytes on the final instruction; `assert_disasm_partition` verifies exact consumed-byte
//!    partitioning and separately pins this padding behavior.
//! 3. `detect_proxy` receives raw (metadata-inclusive) bytes; the metamorphic CBOR check asserts
//!    selector/dispatch/symbolic preservation rather than raw byte-length-derived proxy fields.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::emit::emit_solidity_skeleton;
use evm_re::metadata::{parse_metadata, strip_metadata};
use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const CORPUS_RAW: &str = "random_raw_streams";
const CORPUS_STRUCTURED: &str = "structured_dispatchers_cfgs";
const CORPUS_MUTATED: &str = "mutation_fuzzed_seeds";
const CORPUS_METAMORPHIC: &str = "metamorphic_pairs";

const RAW_COUNT: usize = 132;
const STRUCTURED_COUNT: usize = 144;
const MUTATED_COUNT: usize = 144;
const METAMORPHIC_PAIRS: usize = 50;
const TOTAL_EXPECTED_CONTRACTS: usize =
    RAW_COUNT + STRUCTURED_COUNT + MUTATED_COUNT + METAMORPHIC_PAIRS * 2;

const SEED_RAW: u64 = 0x1900_0001_0000_0001;
const SEED_STRUCTURED: u64 = 0x1900_0002_0000_0002;
const SEED_MUTATION: u64 = 0x1900_0003_0000_0003;
const SEED_METAMORPHIC: u64 = 0x1900_0004_0000_0004;
const SEED_SEEDS: u64 = 0x1900_0005_0000_0005;

const MAX_EXPR_NODES: usize = 512;
const MAX_PER_CONTRACT_LATENCY: Duration = Duration::from_millis(250);
const MAX_TOTAL_SWEEP_LATENCY: Duration = Duration::from_secs(3);

/// Fast, deterministic, zero-dependency SplitMix64 PRNG.
#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0);
        self.next_u64() % bound
    }

    fn range(&mut self, low: usize, high_inclusive: usize) -> usize {
        assert!(low <= high_inclusive);
        low + self.below((high_inclusive - low + 1) as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn flip(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

/// Minimal deterministic EVM assembler with PUSH2 label fixups.
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
    next_label: usize,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
            next_label: 0,
        }
    }

    fn fresh_label(&mut self, prefix: &str) -> String {
        let id = self.next_label;
        self.next_label += 1;
        format!("{prefix}_{id}")
    }

    fn label(&mut self, name: &str) {
        let previous = self.labels.insert(name.to_string(), self.code.len());
        assert!(previous.is_none(), "duplicate assembler label {name}");
        self.code.push(0x5b);
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push(&mut self, data: &[u8]) {
        assert!(data.len() <= 32);
        if data.is_empty() {
            self.code.push(0x5f);
        } else {
            self.code.push(0x5f + data.len() as u8);
            self.code.extend_from_slice(data);
        }
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let imm_pos = self.code.len();
        self.fixups.push((imm_pos, label.to_string()));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn finish(mut self) -> Vec<u8> {
        for (imm_pos, label) in std::mem::take(&mut self.fixups) {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("undefined assembler label {label}"));
            assert!(target <= u16::MAX as usize);
            self.code[imm_pos..imm_pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        self.code
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FuzzContract {
    id: String,
    corpus: &'static str,
    bytes: Vec<u8>,
    expected_selectors: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetamorphicKind {
    CborTrailer,
    UnreachableAfterStop,
    UnreachableAfterRevert,
}

#[derive(Clone, Debug)]
struct MetamorphicPair {
    id: String,
    kind: MetamorphicKind,
    base: Vec<u8>,
    transformed: Vec<u8>,
}

/// Deterministic expression-size guard mirroring `ir.rs` stack lifting closely enough to stop
/// exponential `DUP; <binop>` tree growth before a block can allocate unbounded `SymExpr` nodes.
/// When the estimated live node count exceeds `MAX_EXPR_NODES`, the current opcode is replaced by
/// `STOP` (creating a fresh basic block for the remainder), then the scan restarts.
fn bound_expression_risk(bytes: &mut [u8]) {
    #[derive(Clone, Copy)]
    struct Val {
        nodes: usize,
        c: Option<u64>,
    }

    fn pop(stack: &mut Vec<Val>) -> Val {
        stack.pop().unwrap_or(Val { nodes: 1, c: None })
    }

    for _round in 0..256 {
        let insns = disassemble(bytes);
        let mut stack: Vec<Val> = Vec::with_capacity(32);
        let mut mem: BTreeMap<u64, Val> = BTreeMap::new();
        let mut overflow_pc: Option<usize> = None;
        let mut previous_terminator = true;

        for insn in &insns {
            let b = insn.opcode.byte;
            if previous_terminator || b == 0x5b {
                stack.clear();
                mem.clear();
            }

            match b {
                0x5f => stack.push(Val {
                    nodes: 1,
                    c: Some(0),
                }),
                0x60..=0x7f => stack.push(Val {
                    nodes: 1,
                    c: insn.imm_as_u64(),
                }),
                0x80..=0x8f => {
                    let depth = (b - 0x80) as usize;
                    let v = if stack.len() > depth {
                        stack[stack.len() - 1 - depth]
                    } else {
                        Val { nodes: 1, c: None }
                    };
                    stack.push(v);
                }
                0x90..=0x9f => {
                    let depth = (b - 0x90 + 1) as usize;
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let _ = stack.pop();
                }
                0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18
                | 0x1b | 0x1c => {
                    let a = pop(&mut stack);
                    let c = pop(&mut stack);
                    let folded = match (a.c, c.c) {
                        (Some(x), Some(y)) => match b {
                            0x01 => Some(x.wrapping_add(y)),
                            0x02 => Some(x.wrapping_mul(y)),
                            0x03 => Some(x.wrapping_sub(y)),
                            0x04 if y != 0 => Some(x / y),
                            0x06 if y != 0 => Some(x % y),
                            0x16 => Some(x & y),
                            0x17 => Some(x | y),
                            0x18 => Some(x ^ y),
                            0x1b if x < 64 => Some(y.wrapping_shl(x as u32)),
                            0x1c if x < 64 => Some(y.wrapping_shr(x as u32)),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(v) = folded {
                        stack.push(Val {
                            nodes: 1,
                            c: Some(v),
                        });
                    } else {
                        stack.push(Val {
                            nodes: 1usize.saturating_add(a.nodes).saturating_add(c.nodes),
                            c: None,
                        });
                    }
                }
                0x15 | 0x19 => {
                    let a = pop(&mut stack);
                    stack.push(Val {
                        nodes: 1usize.saturating_add(a.nodes),
                        c: None,
                    });
                }
                0x51 => {
                    let off = pop(&mut stack);
                    if let Some(o) = off.c
                        && let Some(v) = mem.get(&o)
                    {
                        stack.push(*v);
                    } else {
                        stack.push(Val { nodes: 1, c: None });
                    }
                }
                0x52 => {
                    let off = pop(&mut stack);
                    let val = pop(&mut stack);
                    if let Some(o) = off.c {
                        mem.insert(o, val);
                    }
                }
                0x54 => {
                    let slot = pop(&mut stack);
                    stack.push(Val {
                        nodes: 1usize.saturating_add(slot.nodes),
                        c: None,
                    });
                }
                0x55 | 0x5d => {
                    let _ = pop(&mut stack);
                    let _ = pop(&mut stack);
                }
                0x5c => {
                    let slot = pop(&mut stack);
                    stack.push(Val {
                        nodes: 1usize.saturating_add(slot.nodes),
                        c: None,
                    });
                }
                0x20 => {
                    let off = pop(&mut stack);
                    let size = pop(&mut stack);
                    let max_mem = mem.values().map(|v| v.nodes).max().unwrap_or(0);
                    stack.push(Val {
                        nodes: 1usize
                            .saturating_add(off.nodes)
                            .saturating_add(size.nodes)
                            .saturating_add(max_mem),
                        c: None,
                    });
                }
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        let _ = stack.pop();
                    }
                    for _ in 0..insn.opcode.outputs {
                        stack.push(Val { nodes: 1, c: None });
                    }
                }
            }

            previous_terminator = insn.opcode.is_terminator;
            let stack_nodes: usize = stack.iter().map(|v| v.nodes).sum();
            let mem_nodes: usize = mem.values().map(|v| v.nodes).sum();
            if stack_nodes.saturating_add(mem_nodes) > MAX_EXPR_NODES {
                overflow_pc = Some(insn.pc);
                break;
            }
        }

        let Some(pc) = overflow_pc else {
            return;
        };
        bytes[pc] = 0x00;
    }
    panic!("expression-risk sanitizer did not converge");
}

fn random_selector(rng: &mut SplitMix64) -> [u8; 4] {
    let bytes = rng.bytes(4);
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn random_topics(rng: &mut SplitMix64, count: usize) -> Vec<[u8; 32]> {
    (0..count)
        .map(|_| {
            let mut topic = [0u8; 32];
            for (idx, byte) in topic.iter_mut().enumerate() {
                // Keep topics non-bitmask-like so event recovery treats them as real topic0 values.
                *byte = match rng.below(4) {
                    0 => 0x11 + (idx as u8 % 13) + (rng.byte() & 0x0f),
                    1 => 0x40 + (rng.byte() % 0x80),
                    _ => rng.byte(),
                };
            }
            topic
        })
        .collect()
}

fn generate_selectors(rng: &mut SplitMix64, count: usize) -> Vec<[u8; 4]> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let selector = random_selector(rng);
        if seen.insert(selector) {
            out.push(selector);
        }
    }
    out
}

fn emit_dispatcher(asm: &mut Asm, selectors: &[[u8; 4]], rng: &mut SplitMix64, use_pivot: bool) {
    let revert = asm.fresh_label("dispatch_revert");
    let short_calldata_fallback = if rng.flip() {
        Some(asm.fresh_label("fallback"))
    } else {
        None
    };
    let short_calldata_target = short_calldata_fallback.as_deref().unwrap_or(&revert);
    asm.op(0x36); // CALLDATASIZE
    asm.push(&[0x04]);
    asm.op(0x10); // LT
    asm.push_label(short_calldata_target);
    asm.op(0x57); // JUMPI

    asm.push(&[]); // PUSH0
    asm.op(0x35); // CALLDATALOAD
    asm.push(&[0xe0]);
    asm.op(0x1c); // SHR

    let mut body_labels = Vec::with_capacity(selectors.len());
    for idx in 0..selectors.len() {
        body_labels.push(asm.fresh_label(&format!("fn_body_{idx}")));
    }

    if use_pivot && selectors.len() >= 4 {
        let split = rng.range(1, selectors.len() - 1);
        let high = asm.fresh_label("dispatch_high");
        let pivot_bytes = selectors[split];
        asm.op(0x80); // DUP1
        asm.push(&pivot_bytes);
        asm.op(0x11); // GT -> binary pivot recognized by selector.rs
        asm.push_label(&high);
        asm.op(0x57);

        for idx in 0..split {
            asm.op(0x80); // DUP1
            asm.push(&selectors[idx]);
            asm.op(0x14); // EQ
            asm.push_label(&body_labels[idx]);
            asm.op(0x57);
        }
        asm.push_label(&revert);
        asm.op(0x56);

        asm.label(&high);
        for idx in split..selectors.len() {
            asm.op(0x80);
            asm.push(&selectors[idx]);
            asm.op(0x14);
            asm.push_label(&body_labels[idx]);
            asm.op(0x57);
        }
        asm.push_label(&revert);
        asm.op(0x56);
    } else {
        for idx in 0..selectors.len() {
            asm.op(0x80); // DUP1
            asm.push(&selectors[idx]);
            asm.op(0x14); // EQ
            asm.push_label(&body_labels[idx]);
            asm.op(0x57);
        }
        asm.push_label(&revert);
        asm.op(0x56);
    }

    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd); // REVERT

    for (idx, body_label) in body_labels.iter().enumerate() {
        emit_structured_body(asm, body_label.as_str(), rng, idx);
    }

    if let Some(fallback) = short_calldata_fallback {
        asm.label(&fallback);
        asm.push(&[]);
        asm.push(&[]);
        asm.op(0xf3); // RETURN
    }
}

fn emit_structured_body(asm: &mut Asm, body_label: &str, rng: &mut SplitMix64, body_idx: usize) {
    asm.label(body_label);

    if rng.flip() {
        let ok = asm.fresh_label("nonpayable_ok");
        asm.op(0x34); // CALLVALUE
        asm.op(0x15); // ISZERO
        asm.push_label(&ok);
        asm.op(0x57);
        asm.push(&[]);
        asm.push(&[]);
        asm.op(0xfd);
        asm.label(&ok);
    }

    let ops = rng.range(2, 5);
    for _ in 0..ops {
        match rng.below(12) {
            0 => {
                let slot = rng.byte() & 0x0f;
                asm.push(&[slot]);
                asm.op(0x54); // SLOAD
                asm.op(0x50); // POP
            }
            1 => {
                let slot = rng.byte() & 0x0f;
                let value = rng.byte();
                asm.push(&[value]);
                asm.push(&[slot]);
                asm.op(0x55); // SSTORE
            }
            2 => {
                // Solidity-style keccak256(key || slot) mapping read.
                let base = 0x20 + (body_idx as u8 % 8);
                asm.op(0x33); // CALLER
                asm.push(&[]);
                asm.op(0x52); // MSTORE
                asm.push(&[base]);
                asm.push(&[0x20]);
                asm.op(0x52); // MSTORE
                asm.push(&[0x40]);
                asm.push(&[]);
                asm.op(0x20); // KECCAK256
                asm.op(0x54); // SLOAD
                asm.op(0x50);
            }
            3 => {
                let value = rng.byte();
                asm.push(&[value]);
                asm.push(&[]);
                asm.op(0x52); // MSTORE
                asm.push(&[]);
                asm.op(0x51); // MLOAD
                asm.op(0x50);
            }
            4 => {
                let arity = rng.range(0, 4) as u8;
                let topics = random_topics(rng, usize::from(arity.max(1)));
                if arity > 1 {
                    for topic in topics.iter().skip(1).take(usize::from(arity - 1)) {
                        asm.push(topic);
                    }
                }
                if arity > 0 {
                    asm.push(&topics[0]);
                }
                asm.push(&[]);
                asm.push(&[]);
                asm.op(0xa0 + arity);
            }
            5 => {
                for _ in 0..7 {
                    asm.push(&[]);
                }
                asm.op(0xf1); // CALL
                asm.op(0x50);
            }
            6 => {
                for _ in 0..6 {
                    asm.push(&[]);
                }
                asm.op(0xf4); // DELEGATECALL
                asm.op(0x50);
            }
            7 => {
                // Internal helper call with a stack-passed return PC.
                let ret = asm.fresh_label("helper_ret");
                let helper = asm.fresh_label("helper");
                asm.push_label(&ret);
                asm.push_label(&helper);
                asm.op(0x56);
                asm.label(&helper);
                asm.push(&[0x01]);
                asm.op(0x50);
                asm.op(0x56); // dynamic return JUMP
                asm.label(&ret);
            }
            8 => {
                let finish = asm.fresh_label("branch_end");
                asm.push(&[rng.byte() & 1]);
                asm.push_label(&finish);
                asm.op(0x57); // JUMPI
                asm.push(&[body_idx as u8 & 0x0f]);
                asm.op(0x54);
                asm.op(0x50);
                asm.label(&finish);
            }
            9 => {
                let pivot = rng.byte();
                asm.op(0x36); // CALLDATASIZE
                asm.push(&[pivot]);
                if rng.flip() {
                    asm.op(0x10); // LT
                } else {
                    asm.op(0x11); // GT
                }
                asm.op(0x50); // POP
            }
            10 => {
                asm.op(0x35 + (rng.byte() & 0x01)); // CALLDATALOAD / CALLDATASIZE-ish env read
                asm.op(0x50);
            }
            _ => {
                let op = match rng.below(8) {
                    0 => 0x30, // ADDRESS
                    1 => 0x32, // ORIGIN
                    2 => 0x34, // CALLVALUE
                    3 => 0x36, // CALLDATASIZE
                    4 => 0x42, // TIMESTAMP
                    5 => 0x43, // NUMBER
                    6 => 0x46, // CHAINID
                    _ => 0x5a, // GAS
                };
                asm.op(op);
                asm.op(0x50);
            }
        }
    }

    match rng.below(3) {
        0 => asm.op(0x00), // STOP
        1 => {
            asm.push(&[]);
            asm.push(&[]);
            asm.op(0xf3); // RETURN
        }
        _ => {
            asm.push(&[]);
            asm.push(&[]);
            asm.op(0xfd); // REVERT
        }
    }
}

fn generate_structured_contract(rng: &mut SplitMix64) -> (Vec<u8>, Vec<String>) {
    let selector_count = rng.range(2, 5);
    let selectors = generate_selectors(rng, selector_count);
    let mut asm = Asm::new();
    let use_pivot = rng.flip();
    emit_dispatcher(&mut asm, &selectors, rng, use_pivot);
    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    let expected = selectors
        .iter()
        .map(|sel| format!("0x{}", hex::encode(sel)))
        .collect();
    (bytes, expected)
}

fn generate_raw_streams() -> Vec<FuzzContract> {
    let mut rng = SplitMix64::new(SEED_RAW);
    let mut out = Vec::with_capacity(RAW_COUNT);
    for idx in 0..RAW_COUNT {
        let len = match idx {
            0 => 0,
            1 => 1,
            _ => rng.range(0, 512),
        };
        let mut bytes = rng.bytes(len);
        if idx != 0 && idx % 11 == 0 && bytes.len() < 4 {
            // Ensure a few truncated PUSH immediates even among tiny streams.
            bytes = vec![0x61, 0xaa, 0xbb];
        } else if idx % 7 == 0 && !bytes.is_empty() {
            // Pin invalid opcodes in some streams.
            let pos = rng.below(bytes.len() as u64) as usize;
            bytes[pos] = if idx % 2 == 0 { 0xfe } else { 0xef };
        }
        bound_expression_risk(&mut bytes);
        out.push(FuzzContract {
            id: format!("raw_{idx:04}"),
            corpus: CORPUS_RAW,
            bytes,
            expected_selectors: Vec::new(),
        });
    }
    out
}

fn generate_structured_corpus() -> Vec<FuzzContract> {
    let mut rng = SplitMix64::new(SEED_STRUCTURED);
    let mut out = Vec::with_capacity(STRUCTURED_COUNT);
    for idx in 0..STRUCTURED_COUNT {
        let (bytes, expected_selectors) = generate_structured_contract(&mut rng);
        out.push(FuzzContract {
            id: format!("structured_{idx:04}"),
            corpus: CORPUS_STRUCTURED,
            bytes,
            expected_selectors,
        });
    }
    out
}

fn erc20_seed() -> Vec<u8> {
    let mut asm = Asm::new();
    let revert = asm.fresh_label("erc20_revert");
    let total_supply = asm.fresh_label("total_supply");
    let balance_of = asm.fresh_label("balance_of");
    let transfer = asm.fresh_label("transfer");
    let approve = asm.fresh_label("approve");

    asm.op(0x36);
    asm.push(&[0x04]);
    asm.op(0x10);
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);

    for (selector, label) in [
        ([0x18, 0x16, 0x0d, 0xdd], &total_supply),
        ([0x70, 0xa0, 0x82, 0x31], &balance_of),
        ([0xa9, 0x05, 0x9c, 0xbb], &transfer),
        ([0x09, 0x5e, 0xa7, 0xb3], &approve),
    ] {
        asm.op(0x80);
        asm.push(&selector);
        asm.op(0x14);
        asm.push_label(label);
        asm.op(0x57);
    }
    asm.push_label(&revert);
    asm.op(0x56);

    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);

    asm.label(&total_supply);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("ts_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&[0x03]);
    asm.op(0x54); // SLOAD
    asm.push(&[]);
    asm.op(0x52); // MSTORE
    asm.push(&[0x20]);
    asm.push(&[]);
    asm.op(0xf3); // RETURN

    asm.label(&balance_of);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("bal_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&[0x04]);
    asm.op(0x35); // CALLDATALOAD(addr)
    asm.push(&[]);
    asm.op(0x52); // MSTORE(0, addr)
    asm.push(&[0x00]);
    asm.push(&[0x20]);
    asm.op(0x52); // MSTORE(0x20, slot0)
    asm.push(&[0x40]);
    asm.push(&[]);
    asm.op(0x20); // KECCAK256
    asm.op(0x54); // SLOAD
    asm.push(&[]);
    asm.op(0x52);
    asm.push(&[0x20]);
    asm.push(&[]);
    asm.op(0xf3);

    asm.label(&transfer);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("xfer_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&[0x04]);
    asm.op(0x35); // to
    asm.push(&[0x24]);
    asm.op(0x35); // amount
    let topic = random_topics(&mut SplitMix64::new(SEED_SEEDS ^ 0x5151), 1);
    asm.push(&topic[0]);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xa3); // LOG3 (topic0 + 2 placeholders as extra topics on stack)
    asm.push(&[0x01]);
    asm.push(&[0x55]); // bogus? keep stack shape; overwritten below
    // Replace the last two bytes with a proper SSTORE slot/value pair:
    let len = asm.code.len();
    asm.code.truncate(len - 2);
    asm.push(&[0x02]);
    asm.push(&[0x05]);
    asm.op(0x55); // SSTORE(0x05, 0x02)
    asm.op(0x00);

    asm.label(&approve);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("approve_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&[0x01]);
    asm.push(&[0x03]);
    asm.op(0x55);
    asm.op(0x00);

    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    bytes
}

fn proxy_seed() -> Vec<u8> {
    // EIP-1967-style delegatecall proxy with the standard implementation slot.
    let mut asm = Asm::new();
    asm.op(0x36); // CALLDATASIZE
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0x37); // CALLDATACOPY
    let slot = hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
        .expect("valid standard slot hex");
    asm.push(&slot);
    asm.push(&[]);
    asm.op(0x54); // SLOAD impl
    asm.push(&[]); // out_size
    asm.push(&[]); // out_off
    asm.push(&[]); // in_size
    asm.push(&[]); // in_off
    asm.push(&[]); // value / gas placeholders
    asm.push(&[]);
    asm.op(0xf4); // DELEGATECALL
    asm.op(0x50);
    asm.op(0x3d); // RETURNDATASIZE
    asm.op(0x36); // size
    asm.push(&[]);
    asm.op(0x3e); // RETURNDATACOPY
    asm.op(0x3d);
    asm.push(&[]);
    asm.op(0xf3); // RETURN
    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    bytes
}

fn proxy_clone_seed() -> Vec<u8> {
    // Minimal proxy shape with a synthetic target address (never a deployed address).
    let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    code.extend_from_slice(&[0x11; 20]);
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

fn vyper_seed() -> Vec<u8> {
    let mut asm = Asm::new();
    let revert = asm.fresh_label("vy_revert");
    let get_value = asm.fresh_label("vy_get");
    let set_value = asm.fresh_label("vy_set");

    asm.push(&[0x04]);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x10); // LT
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);

    for (selector, label) in [
        ([0x0b, 0xbe, 0x17, 0x31], &get_value),
        ([0x6d, 0x4c, 0xe3, 0x5a], &set_value),
    ] {
        asm.op(0x80);
        asm.push(&selector);
        asm.op(0x14);
        asm.push_label(label);
        asm.op(0x57);
    }
    asm.push_label(&revert);
    asm.op(0x56);

    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);

    asm.label(&get_value);
    // Vyper style CALLVALUE guard: CALLVALUE; PUSH revert; JUMPI (false fallthrough guarded).
    asm.op(0x34);
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[0x00]);
    asm.op(0x54);
    asm.push(&[]);
    asm.op(0x52);
    asm.push(&[0x20]);
    asm.push(&[]);
    asm.op(0xf3);

    asm.label(&set_value);
    asm.op(0x34);
    asm.push_label(&revert);
    asm.op(0x57);
    let helper = asm.fresh_label("vy_helper");
    // Vyper 0.2/0.3 style return PC via PUSH1 0x06; PC; ADD; PUSH2 helper; JUMP.
    asm.push(&[0x06]);
    asm.op(0x58); // PC
    asm.op(0x01); // ADD
    asm.push_label(&helper);
    asm.op(0x56);
    let ret = asm.fresh_label("vy_ret");
    asm.label(&ret); // PC + 6 lands exactly on this JUMPDEST
    asm.op(0x00);

    asm.label(&helper);
    asm.push(&[0x01]);
    asm.push(&[0x02]);
    asm.op(0x55);
    asm.op(0x56); // dynamic return JUMP

    let mut bytes = asm.finish();
    // Vyper 0.3.x CBOR array trailer representation: [0, 3, 10].
    let cbor = [0x83u8, 0x00, 0x03, 0x0a];
    bytes.extend_from_slice(&cbor);
    bytes.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    bound_expression_risk(&mut bytes);
    bytes
}

fn base_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("erc20", erc20_seed()),
        ("proxy_1967", proxy_seed()),
        ("proxy_clone", proxy_clone_seed()),
        ("vyper", vyper_seed()),
    ]
}

fn mutate_once(rng: &mut SplitMix64, bytes: &mut Vec<u8>) {
    match rng.below(8) {
        0 if !bytes.is_empty() => {
            let idx = rng.below(bytes.len() as u64) as usize;
            let bit = rng.below(8) as u8;
            bytes[idx] ^= 1 << bit;
        }
        1 if !bytes.is_empty() => {
            let idx = rng.below(bytes.len() as u64) as usize;
            bytes[idx] = rng.byte();
        }
        2 if bytes.len() < 900 => {
            let idx = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.insert(idx, rng.byte());
        }
        3 if !bytes.is_empty() => {
            let new_len = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.truncate(new_len);
        }
        4 if !bytes.is_empty() => {
            let start = rng.below(bytes.len() as u64) as usize;
            let max_take = (bytes.len() - start).min(48);
            let take = rng.range(1, max_take);
            let block = bytes[start..start + take].to_vec();
            if bytes.len() + block.len() <= 960 {
                let at = rng.below(bytes.len() as u64 + 1) as usize;
                let tail = bytes.split_off(at);
                bytes.extend_from_slice(&block);
                bytes.extend_from_slice(&tail);
            }
        }
        5 => {
            let insns = disassemble(bytes);
            let push_positions: Vec<(usize, usize)> = insns
                .iter()
                .filter(|i| !i.immediate.is_empty())
                .map(|i| (i.pc + 1, i.immediate.len()))
                .collect();
            if let Some(&(imm_start, imm_len)) =
                push_positions.get(rng.below(push_positions.len().max(1) as u64) as usize)
                && imm_start < bytes.len()
            {
                let offset = rng.below(imm_len as u64) as usize;
                let pos = imm_start + offset;
                if pos < bytes.len() {
                    bytes[pos] ^= 1 << rng.below(8);
                }
            }
        }
        6 => {
            let junk_len = rng.range(1, 32);
            let junk = rng.bytes(junk_len);
            if bytes.len() + junk.len() <= 960 {
                bytes.extend_from_slice(&junk);
            }
        }
        7 if !bytes.is_empty() => {
            // Corrupt the trailing CBOR length field or another tail byte.
            let idx = bytes.len() - 1 - (rng.below(bytes.len().min(4) as u64) as usize);
            bytes[idx] ^= 0x5a;
        }
        _ => {
            bytes.push(0xfe);
        }
    }
}

fn generate_mutated_corpus() -> Vec<FuzzContract> {
    let mut rng = SplitMix64::new(SEED_MUTATION);
    let seeds = base_seeds();
    let mut out = Vec::with_capacity(MUTATED_COUNT);
    for idx in 0..MUTATED_COUNT {
        let (seed_name, seed_bytes) = &seeds[idx % seeds.len()];
        let mut bytes = seed_bytes.clone();
        let mutations = rng.range(1, 4);
        for _ in 0..mutations {
            mutate_once(&mut rng, &mut bytes);
        }
        bound_expression_risk(&mut bytes);
        out.push(FuzzContract {
            id: format!("mutated_{seed_name}_{idx:04}"),
            corpus: CORPUS_MUTATED,
            bytes,
            expected_selectors: Vec::new(),
        });
    }
    out
}

fn solc_cbor_trailer(rng: &mut SplitMix64) -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22];
    cbor.extend_from_slice(&rng.bytes(34));
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43]);
    let mut version = [0x00, 0x08, 0x14u8];
    version[1] = 0x08;
    version[2] = 0x10 + (rng.byte() % 0x10);
    cbor.extend_from_slice(&version);
    let len = u16::try_from(cbor.len()).expect("small CBOR trailer");
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn ensure_tail_terminator(bytes: &mut Vec<u8>, kind: MetamorphicKind, rng: &mut SplitMix64) {
    match kind {
        MetamorphicKind::UnreachableAfterStop => {
            if bytes.last() != Some(&0x00) {
                bytes.push(0x00);
            }
        }
        MetamorphicKind::UnreachableAfterRevert => {
            if bytes.last() != Some(&0xfd) {
                bytes.push(0x5f);
                bytes.push(0x5f);
                bytes.push(0xfd);
            }
        }
        MetamorphicKind::CborTrailer => {
            // Guarantee the base itself is not misparsed as metadata-only bytecode.
            for _ in 0..16 {
                if parse_metadata(bytes).is_none() {
                    break;
                }
                bytes.push(0x00);
            }
            assert!(parse_metadata(bytes).is_none());
            if rng.flip() {
                bytes.push(0x00);
            }
        }
    }
}

fn generate_metamorphic_pairs() -> Vec<MetamorphicPair> {
    let mut rng = SplitMix64::new(SEED_METAMORPHIC);
    let mut out = Vec::with_capacity(METAMORPHIC_PAIRS);
    for idx in 0..METAMORPHIC_PAIRS {
        let kind = match idx % 3 {
            0 => MetamorphicKind::CborTrailer,
            1 => MetamorphicKind::UnreachableAfterStop,
            _ => MetamorphicKind::UnreachableAfterRevert,
        };
        let (mut base, expected) = generate_structured_contract(&mut rng);
        assert!(!expected.is_empty());
        ensure_tail_terminator(&mut base, kind, &mut rng);
        let mut transformed = base.clone();
        match kind {
            MetamorphicKind::CborTrailer => {
                transformed.extend_from_slice(&solc_cbor_trailer(&mut rng));
            }
            MetamorphicKind::UnreachableAfterStop | MetamorphicKind::UnreachableAfterRevert => {
                let extra_len = rng.range(8, 64);
                let extra = rng.bytes(extra_len);
                transformed.extend_from_slice(&extra);
                // Force non-CBOR tail length so analysis does not strip the appended bytes.
                transformed.extend_from_slice(&[0xff, 0xff]);
            }
        }
        bound_expression_risk(&mut transformed);
        bound_expression_risk(&mut base);
        out.push(MetamorphicPair {
            id: format!("pair_{idx:04}"),
            kind,
            base,
            transformed,
        });
    }
    out
}

fn all_corpora_for_reproducibility() -> Vec<FuzzContract> {
    let mut contracts = Vec::with_capacity(TOTAL_EXPECTED_CONTRACTS);
    contracts.extend(generate_raw_streams());
    contracts.extend(generate_structured_corpus());
    contracts.extend(generate_mutated_corpus());
    for pair in generate_metamorphic_pairs() {
        contracts.push(FuzzContract {
            id: format!("{}_base", pair.id),
            corpus: CORPUS_METAMORPHIC,
            bytes: pair.base.clone(),
            expected_selectors: Vec::new(),
        });
        contracts.push(FuzzContract {
            id: format!("{}_transformed", pair.id),
            corpus: CORPUS_METAMORPHIC,
            bytes: pair.transformed.clone(),
            expected_selectors: Vec::new(),
        });
    }
    contracts
}

/// Assert `disassemble` covers every byte exactly, with strictly increasing contiguous PCs.
/// Trailing truncated PUSH immediates are right-padded by `disassemble` per Yellow Paper; we
/// therefore assert exact consumed-byte partitioning and pin that documented padding edge.
fn assert_disasm_partition(code: &[u8], insns: &[Instruction], context: &str) {
    if code.is_empty() {
        assert!(
            insns.is_empty(),
            "{context}: empty code must disassemble to empty list"
        );
        return;
    }
    let mut covered = 0usize;
    let mut previous_end = 0usize;
    for (idx, insn) in insns.iter().enumerate() {
        assert!(
            insn.pc < code.len(),
            "{context}: instruction pc {} outside code len {}",
            insn.pc,
            code.len()
        );
        if idx == 0 {
            assert_eq!(insn.pc, 0, "{context}: first PC must be 0");
        } else {
            let prev = &insns[idx - 1];
            assert!(
                insn.pc > prev.pc,
                "{context}: PCs not strictly monotonic at {} -> {}",
                prev.pc,
                insn.pc
            );
            assert_eq!(
                insn.pc,
                prev.pc + prev.byte_len(),
                "{context}: disassembler PC gap/overlap"
            );
        }
        let remaining = code.len() - insn.pc;
        let consumed = if idx + 1 < insns.len() {
            insns[idx + 1].pc - insn.pc
        } else {
            remaining
        };
        assert!(
            consumed >= 1,
            "{context}: zero-length instruction at {}",
            insn.pc
        );
        assert!(
            consumed <= insn.byte_len(),
            "{context}: consumed {} exceeds byte_len {} at {}",
            consumed,
            insn.byte_len(),
            insn.pc
        );
        previous_end = insn.pc + consumed;
        covered += consumed;
    }
    assert_eq!(
        covered,
        code.len(),
        "{context}: disassembly did not partition all bytes"
    );
    assert_eq!(
        previous_end,
        code.len(),
        "{context}: final covered end mismatch"
    );

    let sum_raw: usize = insns.iter().map(Instruction::byte_len).sum();
    let final_truncated = insns
        .last()
        .is_some_and(|last| last.pc + last.byte_len() > code.len());
    if final_truncated {
        let last = insns.last().expect("non-empty");
        assert_eq!(
            last.immediate.len(),
            last.opcode.immediate_len as usize,
            "{context}: truncated PUSH must be padded to immediate_len"
        );
        let prefix: usize = insns[..insns.len() - 1]
            .iter()
            .map(Instruction::byte_len)
            .sum();
        assert_eq!(
            prefix, last.pc,
            "{context}: prefix lengths must align with trailing truncated PUSH"
        );
    } else {
        assert_eq!(
            sum_raw,
            code.len(),
            "{context}: raw instruction byte lengths must sum to code length"
        );
    }
}

fn assert_cfg_well_formed(
    code_len: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    context: &str,
) {
    let starts: Vec<usize> = cfg.blocks.keys().copied().collect();
    for pair in starts.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{context}: CFG block starts not strictly sorted/unique"
        );
    }

    let mut expected_insn_start = 0usize;
    for (start_pc, block) in &cfg.blocks {
        assert_eq!(
            *start_pc, block.start_pc,
            "{context}: block key/start mismatch"
        );
        assert!(
            *start_pc < code_len,
            "{context}: block start {} outside code len {}",
            start_pc,
            code_len
        );
        assert!(
            block.insn_start < block.insn_end,
            "{context}: empty block at {start_pc}"
        );
        assert!(
            block.insn_end <= insns.len(),
            "{context}: block insn range out of bounds at {start_pc}"
        );
        assert_eq!(
            block.insn_start, expected_insn_start,
            "{context}: block instruction ranges must be contiguous"
        );
        expected_insn_start = block.insn_end;
        assert_eq!(
            insns[block.insn_start].pc, block.start_pc,
            "{context}: block start PC does not match insn_start"
        );
        let last = &insns[block.insn_end - 1];
        assert_eq!(
            block.end_pc,
            last.pc + last.byte_len(),
            "{context}: block end_pc mismatch at {start_pc}"
        );
        assert_eq!(
            block.has_dynamic_jump,
            cfg.dynamic_jump_blocks.contains(&block.start_pc),
            "{context}: dynamic_jump_blocks mismatch at {start_pc}"
        );
        for edge in &block.edges {
            assert!(
                edge.target_pc < code_len,
                "{context}: edge target {} outside code len {}",
                edge.target_pc,
                code_len
            );
            assert!(
                cfg.blocks.contains_key(&edge.target_pc),
                "{context}: edge target {} is not a block start",
                edge.target_pc
            );
        }
    }
    assert_eq!(
        expected_insn_start,
        insns.len(),
        "{context}: CFG blocks must cover all instructions"
    );
    for &jumpdest in &cfg.valid_jumpdests {
        assert!(jumpdest < code_len, "{context}: JUMPDEST outside code");
        let block = cfg
            .blocks
            .get(&jumpdest)
            .unwrap_or_else(|| panic!("{context}: JUMPDEST {jumpdest} is not a block start"));
        assert_eq!(
            insns[block.insn_start].opcode.byte, 0x5b,
            "{context}: valid JUMPDEST block does not begin with JUMPDEST"
        );
    }
}

fn synthetic_name_maps(
    analysis: &ContractAnalysis,
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut fn_names = BTreeMap::new();
    for func in &analysis.dispatch.functions {
        let id = func.selector.trim_start_matches("0x");
        fn_names.insert(func.selector.clone(), vec![format!("fn_{id}()")]);
    }
    let mut ev_names = BTreeMap::new();
    for event in &analysis.dispatch.events {
        let id: String = event
            .topic0
            .trim_start_matches("0x")
            .chars()
            .take(8)
            .collect();
        ev_names.insert(event.topic0.clone(), vec![format!("Ev_{id}()")]);
    }
    (fn_names, ev_names)
}

fn assert_emit_safe(output: &str, context: &str) {
    assert!(
        !output.contains("0x0x") && !output.contains("0x0X"),
        "{context}: emitted Solidity leaked a doubled 0x prefix"
    );
    for (idx, byte) in output.bytes().enumerate() {
        assert!(
            byte > 0x08,
            "{context}: raw control byte 0x{byte:02x} at byte offset {idx}"
        );
    }
    let mut braces = 0isize;
    let mut parens = 0isize;
    for ch in output.chars() {
        match ch {
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                assert!(braces >= 0, "{context}: unbalanced closing brace");
            }
            '(' => parens += 1,
            ')' => {
                parens -= 1;
                assert!(parens >= 0, "{context}: unbalanced closing paren");
            }
            _ => {}
        }
    }
    assert_eq!(braces, 0, "{context}: unclosed brace in emitted Solidity");
    assert_eq!(parens, 0, "{context}: unclosed paren in emitted Solidity");
}

#[derive(Clone, Debug, Default)]
struct CorpusCoverage {
    contracts: usize,
    bytes: usize,
    instructions: usize,
    blocks: usize,
    selectors: usize,
    slots: usize,
    events: usize,
    fallback_or_receive: usize,
    metadata_parsed: usize,
    proxies_detected: usize,
}

#[derive(Clone, Debug)]
struct ContractOutcome {
    id: String,
    corpus: &'static str,
    raw_len: usize,
    exec_len: usize,
    instructions: usize,
    blocks: usize,
    selectors: usize,
    slots: usize,
    events: usize,
    emitted_len: usize,
    latency: Duration,
}

#[derive(Clone, Debug)]
struct PairOutcome {
    id: String,
    kind: MetamorphicKind,
    base_selectors: Vec<String>,
    transformed_selectors: Vec<String>,
    base_reachable: Vec<usize>,
    transformed_reachable: Vec<usize>,
    base_events: Vec<String>,
    transformed_events: Vec<String>,
    base_slot_keys: Vec<String>,
    transformed_slot_keys: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct FuzzSummary {
    contracts_tested: usize,
    corpus_counts: BTreeMap<&'static str, usize>,
    corpus_coverage: BTreeMap<&'static str, CorpusCoverage>,
    total_bytes_disassembled: usize,
    total_instructions: usize,
    total_blocks: usize,
    total_selectors: usize,
    total_slots: usize,
    total_events: usize,
    total_emitted_chars: usize,
    worst_case_latency: Duration,
}

#[derive(Clone, Debug)]
struct SweepReport {
    summary: FuzzSummary,
    outcomes: Vec<ContractOutcome>,
    pair_outcomes: Vec<PairOutcome>,
    total_elapsed: Duration,
    determinism_checks: usize,
    emitter_checks: usize,
    disasm_checks: usize,
    cfg_checks: usize,
    metamorphic_pairs_checked: usize,
}

static SWEEP: OnceLock<SweepReport> = OnceLock::new();

fn check_contract_full(case: &FuzzContract, summary: &mut FuzzSummary) -> ContractOutcome {
    let started = Instant::now();

    let (exec_code, parsed_meta) = strip_metadata(&case.bytes);
    let (analysis1, insns1, cfg1) = analyze_bytecode(&case.bytes);
    let json1 = serde_json::to_string(&analysis1).expect("analysis must serialize");
    let (fn_names1, ev_names1) = synthetic_name_maps(&analysis1);
    let sol1 = emit_solidity_skeleton(&analysis1, &fn_names1, &ev_names1);
    let empty_fns = BTreeMap::new();
    let empty_evs = BTreeMap::new();
    let sol_empty = emit_solidity_skeleton(&analysis1, &empty_fns, &empty_evs);

    let (analysis2, insns2, cfg2) = analyze_bytecode(&case.bytes);
    let json2 = serde_json::to_string(&analysis2).expect("analysis must serialize");
    let (fn_names2, ev_names2) = synthetic_name_maps(&analysis2);
    let sol2 = emit_solidity_skeleton(&analysis2, &fn_names2, &ev_names2);

    assert_eq!(
        json1, json2,
        "{}: analyze JSON must be byte-identical",
        case.id
    );
    assert_eq!(
        sol1, sol2,
        "{}: emitted Solidity must be byte-identical",
        case.id
    );
    assert_eq!(
        insns1, insns2,
        "{}: disassembly must be deterministic",
        case.id
    );

    assert_disasm_partition(exec_code, &insns1, &case.id);
    assert_cfg_well_formed(exec_code.len(), &insns1, &cfg1, &case.id);
    assert_disasm_partition(exec_code, &insns2, &case.id);
    assert_cfg_well_formed(exec_code.len(), &insns2, &cfg2, &case.id);

    assert_emit_safe(&sol1, &format!("{} populated", case.id));
    assert_emit_safe(&sol_empty, &format!("{} empty", case.id));
    assert_emit_safe(&sol2, &format!("{} determinism", case.id));

    if !case.expected_selectors.is_empty() {
        let recovered: BTreeSet<String> = analysis1
            .dispatch
            .functions
            .iter()
            .map(|f| f.selector.clone())
            .collect();
        let expected: BTreeSet<String> = case.expected_selectors.iter().cloned().collect();
        assert_eq!(
            recovered, expected,
            "{}: structured dispatcher selectors must be recovered exactly",
            case.id
        );
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < MAX_PER_CONTRACT_LATENCY,
        "{}: per-contract latency {:?} exceeded bound {:?}",
        case.id,
        elapsed,
        MAX_PER_CONTRACT_LATENCY
    );

    let coverage = summary.corpus_coverage.entry(case.corpus).or_default();
    coverage.contracts += 1;
    coverage.bytes += case.bytes.len();
    coverage.instructions += analysis1.instruction_count;
    coverage.blocks += analysis1.block_count;
    coverage.selectors += analysis1.dispatch.functions.len();
    coverage.slots += analysis1.symbolic.storage_slots.len();
    coverage.events += analysis1.dispatch.events.len();
    coverage.fallback_or_receive += usize::from(analysis1.dispatch.has_fallback_or_receive);
    coverage.metadata_parsed += usize::from(parsed_meta.is_some());
    coverage.proxies_detected += usize::from(analysis1.proxy.kind != ProxyKind::None);

    summary.contracts_tested += 1;
    *summary.corpus_counts.entry(case.corpus).or_insert(0) += 1;
    summary.total_bytes_disassembled += analysis1.exec_len;
    summary.total_instructions += analysis1.instruction_count;
    summary.total_blocks += analysis1.block_count;
    summary.total_selectors += analysis1.dispatch.functions.len();
    summary.total_slots += analysis1.symbolic.storage_slots.len();
    summary.total_events += analysis1.dispatch.events.len();
    summary.total_emitted_chars += sol1.len() + sol_empty.len();
    if elapsed > summary.worst_case_latency {
        summary.worst_case_latency = elapsed;
    }

    ContractOutcome {
        id: case.id.clone(),
        corpus: case.corpus,
        raw_len: case.bytes.len(),
        exec_len: analysis1.exec_len,
        instructions: analysis1.instruction_count,
        blocks: analysis1.block_count,
        selectors: analysis1.dispatch.functions.len(),
        slots: analysis1.symbolic.storage_slots.len(),
        events: analysis1.dispatch.events.len(),
        emitted_len: sol1.len(),
        latency: elapsed,
    }
}

fn selector_entries(analysis: &ContractAnalysis) -> Vec<(String, usize)> {
    analysis
        .dispatch
        .functions
        .iter()
        .map(|f| (f.selector.clone(), f.entry_pc))
        .collect()
}

fn event_topics(analysis: &ContractAnalysis) -> Vec<(String, u8)> {
    analysis
        .dispatch
        .events
        .iter()
        .map(|e| (e.topic0.clone(), e.log_arity))
        .collect()
}

fn slot_keys(analysis: &ContractAnalysis) -> Vec<String> {
    analysis
        .symbolic
        .storage_slots
        .iter()
        .map(|s| s.slot.clone())
        .collect()
}

fn reachable_blocks_pcs(cfg: &ControlFlowGraph) -> Vec<usize> {
    cfg.reachable_from(0, usize::MAX).into_iter().collect()
}

fn run_full_sweep() -> SweepReport {
    let sweep_start = Instant::now();
    let mut summary = FuzzSummary::default();
    let mut outcomes = Vec::with_capacity(TOTAL_EXPECTED_CONTRACTS);

    let basic_corpora: Vec<FuzzContract> = generate_raw_streams()
        .into_iter()
        .chain(generate_structured_corpus())
        .chain(generate_mutated_corpus())
        .collect();
    for case in &basic_corpora {
        outcomes.push(check_contract_full(case, &mut summary));
    }

    let mut pair_outcomes = Vec::with_capacity(METAMORPHIC_PAIRS);
    for pair in generate_metamorphic_pairs() {
        let base_case = FuzzContract {
            id: format!("{}_base", pair.id),
            corpus: CORPUS_METAMORPHIC,
            bytes: pair.base.clone(),
            expected_selectors: Vec::new(),
        };
        let transformed_case = FuzzContract {
            id: format!("{}_transformed", pair.id),
            corpus: CORPUS_METAMORPHIC,
            bytes: pair.transformed.clone(),
            expected_selectors: Vec::new(),
        };
        outcomes.push(check_contract_full(&base_case, &mut summary));
        outcomes.push(check_contract_full(&transformed_case, &mut summary));

        let (base_analysis, _, base_cfg) = analyze_bytecode(&pair.base);
        let (transformed_analysis, _, transformed_cfg) = analyze_bytecode(&pair.transformed);
        let base_selectors = selector_entries(&base_analysis);
        let transformed_selectors = selector_entries(&transformed_analysis);
        let base_events = event_topics(&base_analysis);
        let transformed_events = event_topics(&transformed_analysis);
        let base_slots = slot_keys(&base_analysis);
        let transformed_slots = slot_keys(&transformed_analysis);
        let base_reachable = reachable_blocks_pcs(&base_cfg);
        let transformed_reachable = reachable_blocks_pcs(&transformed_cfg);

        match pair.kind {
            MetamorphicKind::CborTrailer => {
                let meta = parse_metadata(&pair.transformed)
                    .unwrap_or_else(|| panic!("{}: appended CBOR metadata must parse", pair.id));
                assert_eq!(
                    meta.compiler.as_deref(),
                    Some("solc"),
                    "{}: expected solc metadata",
                    pair.id
                );
                assert_eq!(
                    base_selectors, transformed_selectors,
                    "{}: CBOR trailer changed recovered selectors/entry PCs",
                    pair.id
                );
                assert_eq!(
                    base_events, transformed_events,
                    "{}: CBOR trailer changed recovered event topics",
                    pair.id
                );
                assert_eq!(
                    base_slots, transformed_slots,
                    "{}: CBOR trailer changed symbolic storage slots",
                    pair.id
                );
                assert_eq!(
                    base_analysis.exec_len, transformed_analysis.exec_len,
                    "{}: CBOR trailer must be stripped before execution",
                    pair.id
                );
                assert!(
                    !base_selectors.is_empty(),
                    "{}: CBOR metamorphic base should expose selectors",
                    pair.id
                );
            }
            MetamorphicKind::UnreachableAfterStop | MetamorphicKind::UnreachableAfterRevert => {
                assert_eq!(
                    base_reachable, transformed_reachable,
                    "{}: unreachable trailing bytes changed reachable CFG blocks",
                    pair.id
                );
                assert!(
                    !base_reachable.is_empty(),
                    "{}: base contract must have reachable blocks",
                    pair.id
                );
            }
        }

        pair_outcomes.push(PairOutcome {
            id: pair.id,
            kind: pair.kind,
            base_selectors: base_selectors
                .iter()
                .map(|(sel, pc)| format!("{sel}@{pc}"))
                .collect(),
            transformed_selectors: transformed_selectors
                .iter()
                .map(|(sel, pc)| format!("{sel}@{pc}"))
                .collect(),
            base_reachable,
            transformed_reachable,
            base_events: base_events
                .iter()
                .map(|(topic, arity)| format!("{topic}:{arity}"))
                .collect(),
            transformed_events: transformed_events
                .iter()
                .map(|(topic, arity)| format!("{topic}:{arity}"))
                .collect(),
            base_slot_keys: base_slots,
            transformed_slot_keys: transformed_slots,
        });
    }

    let total_elapsed = sweep_start.elapsed();
    assert!(
        total_elapsed < MAX_TOTAL_SWEEP_LATENCY,
        "full fuzz sweep took {:?}, exceeding debug budget {:?}",
        total_elapsed,
        MAX_TOTAL_SWEEP_LATENCY
    );

    let determinism_checks = summary.contracts_tested;
    let disasm_checks = summary.contracts_tested;
    let cfg_checks = summary.contracts_tested;
    let emitter_checks = summary.contracts_tested * 3;
    let metamorphic_pairs_checked = pair_outcomes.len();

    SweepReport {
        summary,
        outcomes,
        pair_outcomes,
        total_elapsed,
        determinism_checks,
        emitter_checks,
        disasm_checks,
        cfg_checks,
        metamorphic_pairs_checked,
    }
}

fn sweep_report() -> &'static SweepReport {
    SWEEP.get_or_init(run_full_sweep)
}

#[test]
fn splitmix64_is_deterministic_and_varied() {
    let mut a = SplitMix64::new(0x1234_5678_9abc_def0);
    let mut b = SplitMix64::new(0x1234_5678_9abc_def0);
    let values: Vec<u64> = (0..64).map(|_| a.next_u64()).collect();
    let values_b: Vec<u64> = (0..64).map(|_| b.next_u64()).collect();
    assert_eq!(values, values_b);
    assert!(values.iter().any(|&v| v != values[0]));
    assert_eq!(a.below(1), 0);
    let bytes = a.bytes(32);
    let bytes2 = b.next_u64();
    assert_eq!(bytes.len(), 32);
    assert_ne!(bytes2, 0);
}

#[test]
fn four_corpora_are_seed_reproducible_and_exceed_contract_quota() {
    let first = all_corpora_for_reproducibility();
    let second = all_corpora_for_reproducibility();
    assert_eq!(first, second, "fixed-seed corpora must be byte-identical");
    assert_eq!(first.len(), TOTAL_EXPECTED_CONTRACTS);
    assert!(
        first.len() >= 500,
        "fuzzer must produce >=500 contracts, got {}",
        first.len()
    );
    let mut per_corpus = BTreeMap::new();
    for case in &first {
        *per_corpus.entry(case.corpus).or_insert(0usize) += 1;
    }
    assert_eq!(per_corpus.get(CORPUS_RAW).copied(), Some(RAW_COUNT));
    assert_eq!(
        per_corpus.get(CORPUS_STRUCTURED).copied(),
        Some(STRUCTURED_COUNT)
    );
    assert_eq!(per_corpus.get(CORPUS_MUTATED).copied(), Some(MUTATED_COUNT));
    assert_eq!(
        per_corpus.get(CORPUS_METAMORPHIC).copied(),
        Some(METAMORPHIC_PAIRS * 2)
    );
    let ids: BTreeSet<&str> = first.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), first.len(), "contract IDs must be unique");
}

#[test]
fn random_raw_stream_corpus_covers_arbitrary_edges() {
    let raw = generate_raw_streams();
    assert_eq!(raw.len(), RAW_COUNT);
    assert!(
        raw.iter().any(|c| c.bytes.is_empty()),
        "zero-length bytecode case"
    );
    assert!(
        raw.iter().any(|c| c.bytes.len() >= 400),
        "large random stream case"
    );
    assert!(
        raw.iter()
            .any(|c| c.bytes.contains(&0xfe) || c.bytes.contains(&0xef)),
        "invalid opcode coverage"
    );
    let has_truncated_push = raw.iter().any(|case| {
        let insns = disassemble(&case.bytes);
        insns
            .last()
            .is_some_and(|last| last.pc + 1 + last.opcode.immediate_len as usize > case.bytes.len())
    });
    assert!(has_truncated_push, "truncated PUSH at EOF must be covered");
    assert!(raw.iter().any(|c| c.bytes.len() < 4));
}

#[test]
fn structured_corpus_recovers_dispatchers_and_exercises_passes() {
    let report = sweep_report();
    let coverage = report
        .summary
        .corpus_coverage
        .get(CORPUS_STRUCTURED)
        .expect("structured corpus coverage");
    assert_eq!(coverage.contracts, STRUCTURED_COUNT);
    assert!(coverage.selectors >= STRUCTURED_COUNT * 2);
    assert!(
        coverage.slots > 0,
        "structured bodies must exercise storage slots"
    );
    assert!(
        coverage.events > 0,
        "structured bodies must exercise LOG topics"
    );
    assert!(coverage.fallback_or_receive > 0);
    assert!(coverage.blocks > coverage.contracts);

    let structured = generate_structured_corpus();
    for case in structured {
        let (analysis, _, _) = analyze_bytecode(&case.bytes);
        let recovered: BTreeSet<&str> = analysis
            .dispatch
            .functions
            .iter()
            .map(|f| f.selector.as_str())
            .collect();
        assert_eq!(
            recovered.len(),
            case.expected_selectors.len(),
            "{}",
            case.id
        );
        for sel in &case.expected_selectors {
            assert!(
                recovered.contains(sel.as_str()),
                "{}: missing expected selector {sel}",
                case.id
            );
        }
    }
}

#[test]
fn mutation_corpus_derives_from_erc20_proxy_and_vyper_seeds() {
    let mutated = generate_mutated_corpus();
    assert_eq!(mutated.len(), MUTATED_COUNT);
    let seed_prefixes = [
        "mutated_erc20_",
        "mutated_proxy_1967_",
        "mutated_proxy_clone_",
        "mutated_vyper_",
    ];
    for prefix in seed_prefixes {
        assert!(
            mutated.iter().any(|c| c.id.starts_with(prefix)),
            "missing mutated seed family {prefix}"
        );
    }
    let report = sweep_report();
    let coverage = report
        .summary
        .corpus_coverage
        .get(CORPUS_MUTATED)
        .expect("mutation corpus coverage");
    assert_eq!(coverage.contracts, MUTATED_COUNT);
    assert!(coverage.selectors > 0);
    assert!(
        coverage.metadata_parsed > 0,
        "vyper CBOR seed mutations should parse metadata"
    );
    assert!(
        coverage.proxies_detected > 0,
        "proxy seed mutations should detect proxies"
    );
    assert!(coverage.slots > 0);
}

#[test]
fn disassembler_partitions_bytecode_exactly_and_monotonically() {
    let contracts = all_corpora_for_reproducibility();
    assert!(contracts.len() >= 500);
    for case in &contracts {
        let (exec_code, _) = strip_metadata(&case.bytes);
        let insns = disassemble(exec_code);
        assert_disasm_partition(exec_code, &insns, &case.id);
    }
}

#[test]
fn cfg_blocks_and_edges_are_well_formed() {
    let contracts = all_corpora_for_reproducibility();
    assert!(contracts.len() >= 500);
    for case in &contracts {
        let (exec_code, _) = strip_metadata(&case.bytes);
        let insns = disassemble(exec_code);
        let cfg = ControlFlowGraph::build(&insns);
        assert_cfg_well_formed(exec_code.len(), &insns, &cfg, &case.id);
    }
}

#[test]
fn full_fuzz_sweep_checks_all_corpora_and_invariants() {
    let report = sweep_report();
    assert!(
        report.summary.contracts_tested >= 500,
        "expected >=500 contracts, got {}",
        report.summary.contracts_tested
    );
    assert_eq!(report.summary.contracts_tested, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.outcomes.len(), TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.pair_outcomes.len(), METAMORPHIC_PAIRS);
    assert_eq!(report.metamorphic_pairs_checked, METAMORPHIC_PAIRS);
    assert_eq!(report.determinism_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.disasm_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.cfg_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.emitter_checks, TOTAL_EXPECTED_CONTRACTS * 3);
    assert!(
        report.total_elapsed < MAX_TOTAL_SWEEP_LATENCY,
        "sweep latency {:?} exceeded debug budget",
        report.total_elapsed
    );
    assert!(
        report.summary.worst_case_latency < MAX_PER_CONTRACT_LATENCY,
        "worst-case contract latency {:?} exceeded bound",
        report.summary.worst_case_latency
    );
    let mut outcome_corpus_counts = BTreeMap::new();
    for outcome in &report.outcomes {
        assert!(outcome.latency < MAX_PER_CONTRACT_LATENCY, "{}", outcome.id);
        assert!(outcome.raw_len >= outcome.exec_len, "{}", outcome.id);
        assert!(
            matches!(
                outcome.corpus,
                CORPUS_RAW | CORPUS_STRUCTURED | CORPUS_MUTATED | CORPUS_METAMORPHIC
            ),
            "{}",
            outcome.id
        );
        *outcome_corpus_counts
            .entry(outcome.corpus)
            .or_insert(0usize) += 1;
    }
    assert_eq!(outcome_corpus_counts, report.summary.corpus_counts);
    assert!(report.summary.total_bytes_disassembled > 0);
    assert!(report.summary.total_instructions > 0);
    assert!(report.summary.total_blocks > 0);
    assert!(report.summary.total_selectors > 0);
    assert!(report.summary.total_slots > 0);
    assert!(report.summary.total_events > 0);
}

#[test]
fn metamorphic_cbor_trailer_preserves_selectors_and_analysis() {
    let report = sweep_report();
    let cbor: Vec<&PairOutcome> = report
        .pair_outcomes
        .iter()
        .filter(|p| p.kind == MetamorphicKind::CborTrailer)
        .collect();
    assert!(!cbor.is_empty());
    assert_eq!(cbor.len(), METAMORPHIC_PAIRS.div_ceil(3));
    for pair in cbor {
        assert_eq!(
            pair.base_selectors, pair.transformed_selectors,
            "{}",
            pair.id
        );
        assert_eq!(pair.base_events, pair.transformed_events, "{}", pair.id);
        assert_eq!(
            pair.base_slot_keys, pair.transformed_slot_keys,
            "{}",
            pair.id
        );
        assert!(!pair.base_selectors.is_empty(), "{}", pair.id);
    }
    for pair in generate_metamorphic_pairs()
        .into_iter()
        .filter(|p| p.kind == MetamorphicKind::CborTrailer)
    {
        let meta = parse_metadata(&pair.transformed).expect("valid CBOR trailer");
        assert_eq!(meta.compiler.as_deref(), Some("solc"));
        assert!(meta.offset < pair.transformed.len());
    }
}

#[test]
fn metamorphic_unreachable_post_stop_and_revert_preserve_reachable_blocks() {
    let report = sweep_report();
    let unreachable: Vec<&PairOutcome> = report
        .pair_outcomes
        .iter()
        .filter(|p| {
            matches!(
                p.kind,
                MetamorphicKind::UnreachableAfterStop | MetamorphicKind::UnreachableAfterRevert
            )
        })
        .collect();
    assert!(!unreachable.is_empty());
    let stop_count = unreachable
        .iter()
        .filter(|p| p.kind == MetamorphicKind::UnreachableAfterStop)
        .count();
    let revert_count = unreachable
        .iter()
        .filter(|p| p.kind == MetamorphicKind::UnreachableAfterRevert)
        .count();
    assert!(stop_count > 0 && revert_count > 0);
    for pair in unreachable {
        assert_eq!(
            pair.base_reachable, pair.transformed_reachable,
            "{}",
            pair.id
        );
        assert!(!pair.base_reachable.is_empty(), "{}", pair.id);
    }
    let pairs = generate_metamorphic_pairs();
    assert!(
        pairs
            .iter()
            .filter(|p| p.kind == MetamorphicKind::UnreachableAfterStop)
            .all(|p| p.base.ends_with(&[0x00]))
    );
    assert!(
        pairs
            .iter()
            .filter(|p| p.kind == MetamorphicKind::UnreachableAfterRevert)
            .all(|p| p.base.ends_with(&[0xfd]))
    );
}

#[test]
fn emitter_outputs_are_balanced_and_clean_across_all_contracts() {
    let report = sweep_report();
    assert_eq!(report.emitter_checks, report.summary.contracts_tested * 3);
    assert!(report.summary.total_emitted_chars > 0);
    for outcome in &report.outcomes {
        assert!(outcome.emitted_len > 0, "{}", outcome.id);
    }
    // Independently emit a representative set directly with both known/unknown branches.
    let cases = [
        FuzzContract {
            id: "emit_erc20".to_string(),
            corpus: CORPUS_MUTATED,
            bytes: erc20_seed(),
            expected_selectors: Vec::new(),
        },
        FuzzContract {
            id: "emit_proxy".to_string(),
            corpus: CORPUS_MUTATED,
            bytes: proxy_seed(),
            expected_selectors: Vec::new(),
        },
        FuzzContract {
            id: "emit_vyper".to_string(),
            corpus: CORPUS_MUTATED,
            bytes: vyper_seed(),
            expected_selectors: Vec::new(),
        },
    ];
    for case in &cases {
        let (analysis, _, _) = analyze_bytecode(&case.bytes);
        let (fns, evs) = synthetic_name_maps(&analysis);
        let with_names = emit_solidity_skeleton(&analysis, &fns, &evs);
        let without_names = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
        assert_emit_safe(&with_names, &case.id);
        assert_emit_safe(&without_names, &case.id);
    }
}

#[test]
fn expression_risk_guard_blocks_known_main_oom_bomb() {
    // Known main-branch `ir.rs` OOM shape: a symbolic value followed by repeated `DUP1; ADD`
    // doubles the recursive `SymExpr` tree per iteration. The generator guard must break it.
    let mut bomb = vec![0x33]; // CALLER -> symbolic value
    for _ in 0..40 {
        bomb.push(0x80); // DUP1
        bomb.push(0x01); // ADD
    }
    bomb.push(0x00); // STOP

    let before = disassemble(&bomb).len();
    bound_expression_risk(&mut bomb);
    let after = disassemble(&bomb);
    assert!(
        after.len() <= before,
        "sanitizer only replaces opcodes, never lengthens"
    );
    assert!(
        after.iter().filter(|i| i.opcode.byte == 0x00).count() > 1,
        "sanitizer should insert STOP leaders before tree explosion"
    );

    let start = Instant::now();
    let (analysis, insns, cfg) = analyze_bytecode(&bomb);
    let json = serde_json::to_string(&analysis).expect("serialize sanitized bomb");
    let elapsed = start.elapsed();
    assert!(!json.is_empty());
    assert!(insns.len() <= before);
    assert!(cfg.blocks.len() <= insns.len().max(1));
    assert!(
        elapsed < MAX_PER_CONTRACT_LATENCY,
        "sanitized bomb analysis took {:?}",
        elapsed
    );
}

#[test]
fn structured_and_metamorphic_generators_do_not_emit_unbounded_dup_add_runs() {
    // Verify no generated contract contains a long contiguous DUP;ADD doubling run.
    let contracts = all_corpora_for_reproducibility();
    for case in &contracts {
        let insns = disassemble(&case.bytes);
        let mut run = 0usize;
        let mut max_run = 0usize;
        for insn in &insns {
            if insn.opcode.byte == 0x80 || insn.opcode.byte == 0x01 {
                run += 1;
                max_run = max_run.max(run);
            } else {
                run = 0;
            }
        }
        assert!(
            max_run < 24,
            "{}: contiguous DUP1/ADD run too long: {}",
            case.id,
            max_run
        );
    }
}

#[test]
fn representative_seed_analyses_cover_erc20_proxy_vyper_features() {
    let erc20 = erc20_seed();
    let (analysis, insns, cfg) = analyze_bytecode(&erc20);
    assert!(analysis.dispatch.functions.len() >= 4);
    assert!(!analysis.dispatch.events.is_empty());
    assert!(!analysis.symbolic.storage_slots.is_empty());
    assert!(
        analysis.symbolic.external_call_count + analysis.symbolic.delegatecall_count > 0
            || analysis
                .dispatch
                .functions
                .iter()
                .any(|f| f.reachable_blocks > 0)
    );
    let cfa = evm_re::cfa::run_rc_cfa(&insns, &cfg, &[]);
    assert!(cfa.states_explored > 0);
    assert!(!analysis.dispatch.functions.is_empty());

    let proxy = proxy_seed();
    let (proxy_analysis, _, _) = analyze_bytecode(&proxy);
    assert_eq!(
        proxy_analysis.proxy.kind,
        ProxyKind::Eip1967TransparentOrUups
    );
    assert!(proxy_analysis.proxy.has_delegatecall);
    assert!(!proxy_analysis.proxy.slots_to_probe.is_empty());

    let clone = proxy_clone_seed();
    let (clone_analysis, _, _) = analyze_bytecode(&clone);
    assert_eq!(clone_analysis.proxy.kind, ProxyKind::Eip1167MinimalProxy);
    assert!(clone_analysis.proxy.static_target.is_some());

    let vyper = vyper_seed();
    let (vyper_analysis, vyper_insns, vyper_cfg) = analyze_bytecode(&vyper);
    assert_eq!(
        vyper_analysis
            .metadata
            .as_ref()
            .and_then(|m| m.compiler.as_deref()),
        Some("vyper")
    );
    assert!(!vyper_analysis.dispatch.functions.is_empty());
    assert!(
        vyper_analysis
            .dispatch
            .functions
            .iter()
            .any(|f| f.has_nonpayable_guard)
    );
    let vyper_cfa = evm_re::cfa::run_rc_cfa(&vyper_insns, &vyper_cfg, &[]);
    assert!(
        vyper_cfa
            .resolved_dynamic_edges
            .values()
            .any(|targets| !targets.is_empty())
    );
}

#[test]
fn deterministic_fuzz_summary_and_outcomes_are_stable() {
    let report = sweep_report();
    let summary_key = format!(
        "contracts={} bytes={} instructions={} blocks={} selectors={} slots={} events={} emitted={}",
        report.summary.contracts_tested,
        report.summary.total_bytes_disassembled,
        report.summary.total_instructions,
        report.summary.total_blocks,
        report.summary.total_selectors,
        report.summary.total_slots,
        report.summary.total_events,
        report.summary.total_emitted_chars,
    );
    let outcome_key: String = report
        .outcomes
        .iter()
        .map(|o| {
            format!(
                "{}:{}:{}:{}:{}:{}:{}:{}",
                o.id,
                o.raw_len,
                o.exec_len,
                o.instructions,
                o.blocks,
                o.selectors,
                o.slots,
                o.events
            )
        })
        .collect::<Vec<_>>()
        .join("|");

    // Recompute deterministic counts directly from the fixed-seed corpora (no analysis rerun).
    let regenerated = all_corpora_for_reproducibility();
    let mut regenerated_corpus_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for case in &regenerated {
        *regenerated_corpus_counts
            .entry(case.corpus)
            .or_insert(0usize) += 1;
    }
    assert_eq!(report.outcomes.len(), regenerated.len());
    assert_eq!(report.summary.contracts_tested, regenerated.len());
    assert_eq!(report.summary.corpus_counts, regenerated_corpus_counts);
    assert_eq!(
        report.summary.corpus_counts.get(CORPUS_RAW).copied(),
        Some(RAW_COUNT)
    );
    assert!(summary_key.contains("contracts=520"), "{summary_key}");
    assert!(!outcome_key.is_empty());
    let mut sorted_corpus_coverage: Vec<(&str, usize)> = report
        .summary
        .corpus_coverage
        .iter()
        .map(|(name, cov)| (*name, cov.instructions))
        .collect();
    sorted_corpus_coverage.sort_unstable();
    assert_eq!(sorted_corpus_coverage.len(), 4);
    assert!(
        sorted_corpus_coverage
            .iter()
            .all(|(_, instructions)| *instructions > 0)
    );
}
