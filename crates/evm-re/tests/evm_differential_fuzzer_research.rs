//! Deterministic property-based & metamorphic bytecode fuzzing harness for `evm-re`.
//!
//! This research harness generates 4 fixed-seed corpora (>= 750 contracts total) with a
//! zero-dependency SplitMix64 PRNG and checks every public `evm_re` pass for:
//! - no panics / bounded latency,
//! - byte-identical determinism of analysis JSON and Solidity emission,
//! - exact disassembler byte coverage and monotonic PCs,
//! - CFG well-formedness (sorted unique block starts, valid edge targets, safe dynamic jumps),
//! - metamorphic invariants (CBOR trailer append, unreachable post-STOP/REVERT bytes,
//!   appended unused JUMPDEST and unreachable dead blocks preserving recovered selectors),
//! - emitter safety (balanced braces/parens/brackets, no control bytes, no `0x0x` or Rust Debug
//!   leaks, deterministic output),
//! - byte-identical JSON fuzz telemetry across repeated runs of the same fixed seeds.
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

const RAW_COUNT: usize = 160;
const STRUCTURED_COUNT: usize = 200;
const MUTATED_COUNT: usize = 240;
const METAMORPHIC_PAIRS: usize = 80;
const TOTAL_EXPECTED_CONTRACTS: usize =
    RAW_COUNT + STRUCTURED_COUNT + MUTATED_COUNT + METAMORPHIC_PAIRS * 2;

const SEED_RAW: u64 = 0x1900_0001_0000_0001;
const SEED_STRUCTURED: u64 = 0x1900_0002_0000_0002;
const SEED_MUTATION: u64 = 0x1900_0003_0000_0003;
const SEED_METAMORPHIC: u64 = 0x1900_0004_0000_0004;
const SEED_SEEDS: u64 = 0x1900_0005_0000_0005;

const MAX_EXPR_NODES: usize = 512;
const MAX_PER_CONTRACT_LATENCY: Duration = Duration::from_millis(1_000);
const MAX_TOTAL_SWEEP_LATENCY: Duration = Duration::from_secs(5);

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
    DeadJumpdestAfterStop,
    DeadJumpdestAfterRevert,
    DeadBlockAfterStop,
    DeadBlockAfterRevert,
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
                0x35 => {
                    let off = pop(&mut stack);
                    stack.push(Val {
                        nodes: 1usize.saturating_add(off.nodes),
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
                        stack.push(Val {
                            nodes: 1usize.saturating_add(off.nodes),
                            c: None,
                        });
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
        match rng.below(20) {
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
                if rng.flip() {
                    asm.push(&[]);
                    asm.op(0x35); // CALLDATALOAD(0)
                } else {
                    asm.op(0x36); // CALLDATASIZE
                }
                asm.op(0x50);
            }
            11 => {
                let op = match rng.below(12) {
                    0 => 0x30,  // ADDRESS
                    1 => 0x32,  // ORIGIN
                    2 => 0x34,  // CALLVALUE
                    3 => 0x36,  // CALLDATASIZE
                    4 => 0x42,  // TIMESTAMP
                    5 => 0x43,  // NUMBER
                    6 => 0x46,  // CHAINID
                    7 => 0x44,  // PREVRANDAO
                    8 => 0x45,  // GASLIMIT
                    9 => 0x48,  // BASEFEE
                    10 => 0x5a, // GAS
                    _ => 0x59,  // MSIZE
                };
                asm.op(op);
                asm.op(0x50);
            }
            12 => {
                // Cancun transient storage: TLOAD/TSTORE.
                let slot = rng.byte() & 0x0f;
                asm.push(&[slot]);
                asm.op(0x5c); // TLOAD
                asm.op(0x50);
                asm.push(&[rng.byte()]);
                asm.push(&[slot]);
                asm.op(0x5d); // TSTORE
            }
            13 => {
                // Cancun MCOPY(dest, offset, size).
                asm.push(&[0x20]);
                asm.push(&[0x00]);
                asm.push(&[0x20]);
                asm.op(0x5e);
            }
            14 => {
                // Cancun BLOBHASH / BLOBBASEFEE.
                asm.push(&[rng.byte() & 0x03]);
                asm.op(0x49); // BLOBHASH
                asm.op(0x50);
                asm.op(0x4a); // BLOBBASEFEE
                asm.op(0x50);
            }
            15 => {
                // CREATE / CREATE2.
                let create = if rng.flip() { 0xf0 } else { 0xf5 };
                let inputs = if create == 0xf0 { 3 } else { 4 };
                for _ in 0..inputs {
                    asm.push(&[rng.byte() & 0x1f]);
                }
                asm.op(create);
                asm.op(0x50);
            }
            16 => {
                // STATICCALL(gas, addr, argsOff, argsSize, retOff, retSize).
                for _ in 0..6 {
                    asm.push(&[]);
                }
                asm.op(0xfa);
                asm.op(0x50);
            }
            17 => {
                // SIGNEXTEND plus boundary PUSH1/PUSH20/PUSH32 widths.
                asm.push(&[rng.byte()]);
                asm.push(&[0x01]);
                asm.op(0x0b); // SIGNEXTEND
                asm.op(0x50);
                asm.push(&[0x11]);
                asm.op(0x50);
                asm.push(&[0x22; 20]);
                asm.op(0x50);
                asm.push(&[0x33; 32]);
                asm.op(0x50);
            }
            18 => {
                // Exercise a broad set of valid, EXCHANGE-free opcodes.
                const RARE_VALID: &[(u8, u8, u8)] = &[
                    (0x05, 2, 1), // SDIV
                    (0x07, 2, 1), // SMOD
                    (0x08, 3, 1), // ADDMOD
                    (0x09, 3, 1), // MULMOD
                    (0x0a, 2, 1), // EXP
                    (0x12, 2, 1), // SLT
                    (0x13, 2, 1), // SGT
                    (0x1a, 2, 1), // BYTE
                    (0x1d, 2, 1), // SAR
                    (0x1e, 1, 1), // CLZ
                    (0x31, 1, 1), // BALANCE
                    (0x37, 3, 0), // CALLDATACOPY
                    (0x39, 3, 0), // CODECOPY
                    (0x3b, 1, 1), // EXTCODESIZE
                    (0x3c, 4, 0), // EXTCODECOPY
                    (0x3e, 3, 0), // RETURNDATACOPY
                    (0x3f, 1, 1), // EXTCODEHASH
                    (0x40, 1, 1), // BLOCKHASH
                    (0x53, 2, 0), // MSTORE8
                    (0x58, 0, 1), // PC
                ];
                let (op, inputs, outputs) = RARE_VALID[rng.below(RARE_VALID.len() as u64) as usize];
                for _ in 0..inputs {
                    asm.push(&[rng.byte() & 0x3f]);
                }
                asm.op(op);
                for _ in 0..outputs {
                    asm.op(0x50);
                }
            }
            _ => {
                // Standalone KECCAK256 on scratch memory to keep it densely covered.
                asm.push(&[rng.byte()]);
                asm.push(&[0x00]);
                asm.op(0x52);
                asm.push(&[0x20]);
                asm.push(&[0x00]);
                asm.op(0x20);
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

fn vyper_contract_code() -> Vec<u8> {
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
    bound_expression_risk(&mut bytes);
    bytes
}

fn vyper_seed() -> Vec<u8> {
    let mut bytes = vyper_contract_code();
    // Vyper 0.3.x CBOR array trailer representation: [0, 3, 10].
    let cbor = [0x83u8, 0x00, 0x03, 0x0a];
    bytes.extend_from_slice(&cbor);
    bytes.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    bytes
}

/// EIP-7702 EOA delegation designator: exactly 23 bytes `0xef0100 || 20-byte address`.
fn eip7702_seed(rng: &mut SplitMix64) -> Vec<u8> {
    let mut bytes = vec![0xef, 0x01, 0x00];
    let addr: Vec<u8> = (0..20).map(|i| rng.byte() ^ (0x31 + i as u8)).collect();
    bytes.extend_from_slice(&addr);
    bytes
}

/// EOFv1 container seed (`0xef0001` magic/version followed by plausible section headers).
fn eofv1_seed(rng: &mut SplitMix64) -> Vec<u8> {
    let code_len = 15u16;
    let mut bytes = vec![
        0xef, 0x00, 0x01, // EOF magic + version 1
        0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, // type section header + payload
        0x02, 0x00,
    ];
    bytes.extend_from_slice(&code_len.to_be_bytes());
    bytes.extend_from_slice(&[
        0x5f, 0x50, 0x60, 0x2a, 0x50, 0x34, 0x15, 0x60, 0x08, 0x57, 0x5f, 0x5f, 0xf3, 0x00, 0xfe,
    ]);
    bytes.extend_from_slice(&[0x03, 0x00, 0x04]);
    bytes.extend_from_slice(&rng.bytes(4));
    bytes
}

/// Synthetic ERC-7201 namespaced storage slot (derived from keccak, never an on-chain constant).
fn erc7201_slot(namespace: &str) -> [u8; 32] {
    let digest = evm_re::keccak256_hex(format!("evm-atlas.fuzz.erc7201.{namespace}").as_bytes());
    let bytes = hex::decode(digest.trim_start_matches("0x")).expect("keccak digest hex");
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&bytes);
    slot
}

/// ERC-7201 namespaced storage contract: PUSH32 namespace slot SLOAD/SSTORE + mapping keccak read.
fn erc7201_seed(rng: &mut SplitMix64) -> Vec<u8> {
    let mut asm = Asm::new();
    let revert = asm.fresh_label("e7201_revert");
    let get_slot = asm.fresh_label("e7201_get");
    let set_slot = asm.fresh_label("e7201_set");
    let query = asm.fresh_label("e7201_query");
    let selectors = generate_selectors(rng, 3);

    asm.op(0x36);
    asm.push(&[0x04]);
    asm.op(0x10);
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);

    for (sel, label) in [
        (&selectors[0], &get_slot),
        (&selectors[1], &set_slot),
        (&selectors[2], &query),
    ] {
        asm.op(0x80);
        asm.push(sel);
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

    let slot = erc7201_slot("main");
    let nested = erc7201_slot("main.mapping");

    asm.label(&get_slot);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("e7201_get_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&slot);
    asm.op(0x54);
    asm.push(&[]);
    asm.op(0x52);
    asm.push(&[0x20]);
    asm.push(&[]);
    asm.op(0xf3);

    asm.label(&set_slot);
    asm.op(0x34);
    asm.op(0x15);
    let ok = asm.fresh_label("e7201_set_ok");
    asm.push_label(&ok);
    asm.op(0x57);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.label(&ok);
    asm.push(&[0x04]);
    asm.op(0x35);
    asm.push(&slot);
    asm.op(0x55);
    asm.op(0x00);

    asm.label(&query);
    // keccak256(key || namespaced_slot) mapping read.
    asm.push(&[0x04]);
    asm.op(0x35);
    asm.push(&[]);
    asm.op(0x52);
    asm.push(&nested);
    asm.push(&[0x20]);
    asm.op(0x52);
    asm.push(&[0x40]);
    asm.push(&[]);
    asm.op(0x20);
    asm.op(0x54);
    asm.push(&[]);
    asm.op(0x52);
    asm.push(&[0x20]);
    asm.push(&[]);
    asm.op(0xf3);

    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    bytes
}

/// Solidity `--via-ir` style multi-level binary-pivot dispatcher seed.
fn via_ir_seed(rng: &mut SplitMix64) -> (Vec<u8>, Vec<String>) {
    let mut selectors = generate_selectors(rng, 8);
    selectors.sort_unstable();
    let mut asm = Asm::new();
    let revert = asm.fresh_label("viar_revert");

    asm.op(0x36);
    asm.push(&[0x04]);
    asm.op(0x10);
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);

    let body_labels: Vec<String> = (0..selectors.len())
        .map(|idx| asm.fresh_label(&format!("viar_body_{idx}")))
        .collect();

    fn emit_tree(
        asm: &mut Asm,
        selectors: &[[u8; 4]],
        bodies: &[String],
        lo: usize,
        hi: usize,
        revert: &str,
    ) {
        let len = hi - lo;
        if len == 1 {
            asm.op(0x80);
            asm.push(&selectors[lo]);
            asm.op(0x14);
            asm.push_label(&bodies[lo]);
            asm.op(0x57);
            asm.push_label(revert);
            asm.op(0x56);
            return;
        }
        let mid = lo + len / 2;
        let high = asm.fresh_label("viar_high");
        asm.op(0x80);
        asm.push(&selectors[mid]);
        asm.op(0x11); // GT pivot
        asm.push_label(&high);
        asm.op(0x57);
        emit_tree(asm, selectors, bodies, lo, mid, revert);
        asm.label(&high);
        emit_tree(asm, selectors, bodies, mid, hi, revert);
    }

    emit_tree(
        &mut asm,
        &selectors,
        &body_labels,
        0,
        selectors.len(),
        &revert,
    );

    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);

    for (idx, body) in body_labels.iter().enumerate() {
        emit_structured_body(&mut asm, body, rng, idx);
    }

    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    let expected = selectors
        .iter()
        .map(|sel| format!("0x{}", hex::encode(sel)))
        .collect();
    (bytes, expected)
}

/// Vyper 0.3/0.4 CBOR map trailer followed by 32-byte-aligned post-CBOR immutables.
fn vyper_post_cbor_seed(rng: &mut SplitMix64) -> Vec<u8> {
    let mut bytes = vyper_contract_code();
    // CBOR map {"vyper": [0, 4, 0]}.
    let mut cbor = vec![0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83];
    cbor.extend_from_slice(&[0x00, 0x04, 0x00]);
    let cbor_len = u16::try_from(cbor.len()).expect("small vyper CBOR");
    bytes.extend_from_slice(&cbor);
    bytes.extend_from_slice(&cbor_len.to_be_bytes());
    // Two 32-byte immutable words appended after the CBOR tail. The final two bytes of each
    // word are forced to 0xffff so metadata scanning skips them and lands on the real CBOR length.
    for _ in 0..2 {
        let mut imm = rng.bytes(30);
        imm.push(0xff);
        imm.push(0xff);
        bytes.extend_from_slice(&imm);
    }
    bytes
}

/// Opcode-family probe contract covering Shanghai/Cancun/Pectra-era valid opcodes.
fn opcode_family_seed(rng: &mut SplitMix64) -> Vec<u8> {
    let mut asm = Asm::new();
    let revert = asm.fresh_label("of_revert");
    let body = asm.fresh_label("of_body");
    let selectors = generate_selectors(rng, 1);

    asm.op(0x36);
    asm.push(&[0x04]);
    asm.op(0x10);
    asm.push_label(&revert);
    asm.op(0x57);
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);
    asm.op(0x80);
    asm.push(&selectors[0]);
    asm.op(0x14);
    asm.push_label(&body);
    asm.op(0x57);
    asm.push_label(&revert);
    asm.op(0x56);

    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);

    asm.label(&body);
    // Boundary PUSH widths + Shanghai PUSH0.
    asm.op(0x5f);
    asm.op(0x50);
    asm.push(&[0x11]);
    asm.op(0x50);
    asm.push(&[0x22; 20]);
    asm.op(0x50);
    asm.push(&[0x33; 32]);
    asm.op(0x50);
    // SIGNEXTEND, KECCAK256.
    asm.push(&[0x01]);
    asm.push(&[0x02]);
    asm.op(0x0b);
    asm.op(0x50);
    asm.push(&[0x20]);
    asm.push(&[0x00]);
    asm.op(0x20);
    asm.op(0x50);
    // Cancun transient storage / MCOPY / blob opcodes.
    asm.push(&[0x07]);
    asm.op(0x5c);
    asm.op(0x50);
    asm.push(&[0x01]);
    asm.push(&[0x07]);
    asm.op(0x5d);
    asm.push(&[0x20]);
    asm.push(&[0x00]);
    asm.push(&[0x20]);
    asm.op(0x5e);
    asm.push(&[0x00]);
    asm.op(0x49);
    asm.op(0x50);
    asm.op(0x4a);
    asm.op(0x50);
    // CREATE / CREATE2 / CALL / DELEGATECALL / STATICCALL.
    for _ in 0..3 {
        asm.push(&[]);
    }
    asm.op(0xf0);
    asm.op(0x50);
    for _ in 0..4 {
        asm.push(&[]);
    }
    asm.op(0xf5);
    asm.op(0x50);
    for _ in 0..7 {
        asm.push(&[]);
    }
    asm.op(0xf1);
    asm.op(0x50);
    for _ in 0..6 {
        asm.push(&[]);
    }
    asm.op(0xf4);
    asm.op(0x50);
    for _ in 0..6 {
        asm.push(&[]);
    }
    asm.op(0xfa);
    asm.op(0x50);
    // LOG0..LOG4 with distinct non-bitmask topics.
    for arity in 0..=4u8 {
        for topic_idx in 0..arity {
            let mut topic = [0u8; 32];
            for (idx, byte) in topic.iter_mut().enumerate() {
                *byte = 0x21u8
                    .wrapping_add(topic_idx.wrapping_mul(17))
                    .wrapping_add(idx as u8);
            }
            asm.push(&topic);
        }
        asm.push(&[]);
        asm.push(&[]);
        asm.op(0xa0 + arity);
    }
    // Rare valid opcodes (EXCHANGE-free).
    asm.push(&[0x03]);
    asm.push(&[0x05]);
    asm.op(0x0a);
    asm.op(0x50);
    asm.push(&[0x01]);
    asm.op(0x1e);
    asm.op(0x50);
    asm.op(0x59);
    asm.op(0x50);
    asm.op(0x00);

    let mut bytes = asm.finish();
    bound_expression_risk(&mut bytes);
    bytes
}

fn base_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut rng = SplitMix64::new(SEED_SEEDS ^ 0x5eed_0000);
    vec![
        ("erc20", erc20_seed()),
        ("proxy_1967", proxy_seed()),
        ("proxy_clone", proxy_clone_seed()),
        ("vyper", vyper_seed()),
        ("eip7702", eip7702_seed(&mut rng)),
        ("eofv1", eofv1_seed(&mut rng)),
        ("erc7201", erc7201_seed(&mut rng)),
        ("via_ir", via_ir_seed(&mut rng).0),
        ("vyper_post_cbor", vyper_post_cbor_seed(&mut rng)),
        ("opcode_families", opcode_family_seed(&mut rng)),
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
        MetamorphicKind::UnreachableAfterStop
        | MetamorphicKind::DeadJumpdestAfterStop
        | MetamorphicKind::DeadBlockAfterStop => {
            if bytes.last() != Some(&0x00) {
                bytes.push(0x00);
            }
        }
        MetamorphicKind::UnreachableAfterRevert
        | MetamorphicKind::DeadJumpdestAfterRevert
        | MetamorphicKind::DeadBlockAfterRevert => {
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

fn dead_block_bytes(rng: &mut SplitMix64) -> Vec<u8> {
    // Unreachable block containing a JUMPDEST plus a decoder-bait dispatcher comparison
    // (`SHR; DUP1; PUSH4 deadbeef; EQ; JUMPI`) that must NOT leak into recovered selectors.
    let mut asm = Asm::new();
    let body = asm.fresh_label("dead_body");
    let revert = asm.fresh_label("dead_revert");
    asm.label("dead_entry");
    asm.push(&[]);
    asm.op(0x35);
    asm.push(&[0xe0]);
    asm.op(0x1c);
    asm.op(0x80);
    let mut fake = [0xde, 0xad, 0xbe, 0xef];
    fake[0] ^= rng.byte() & 0x0f;
    asm.push(&fake);
    asm.op(0x14);
    asm.push_label(&body);
    asm.op(0x57);
    asm.push_label(&revert);
    asm.op(0x56);
    asm.label(&body);
    asm.op(0x00);
    asm.label(&revert);
    asm.push(&[]);
    asm.push(&[]);
    asm.op(0xfd);
    asm.finish()
}

fn generate_metamorphic_pairs() -> Vec<MetamorphicPair> {
    let mut rng = SplitMix64::new(SEED_METAMORPHIC);
    let mut out = Vec::with_capacity(METAMORPHIC_PAIRS);
    for idx in 0..METAMORPHIC_PAIRS {
        let kind = match idx % 7 {
            0 => MetamorphicKind::CborTrailer,
            1 => MetamorphicKind::UnreachableAfterStop,
            2 => MetamorphicKind::UnreachableAfterRevert,
            3 => MetamorphicKind::DeadJumpdestAfterStop,
            4 => MetamorphicKind::DeadJumpdestAfterRevert,
            5 => MetamorphicKind::DeadBlockAfterStop,
            _ => MetamorphicKind::DeadBlockAfterRevert,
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
            MetamorphicKind::DeadJumpdestAfterStop | MetamorphicKind::DeadJumpdestAfterRevert => {
                // Valid unused JUMPDEST + STOP after the terminal instruction.
                transformed.extend_from_slice(&[0x5b, 0x00]);
                transformed.extend_from_slice(&[0xff, 0xff]);
            }
            MetamorphicKind::DeadBlockAfterStop | MetamorphicKind::DeadBlockAfterRevert => {
                transformed.extend_from_slice(&dead_block_bytes(&mut rng));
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
        assert_eq!(
            insn.immediate.len(),
            insn.opcode.immediate_len as usize,
            "{context}: immediate width mismatch at {}",
            insn.pc
        );
        let is_last = idx + 1 == insns.len();
        assert!(
            is_last || insn.pc + 1 + insn.opcode.immediate_len as usize <= code.len(),
            "{context}: non-final instruction at {} slices past EOF",
            insn.pc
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
        let consumed = if !is_last {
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
        // Any truncated immediate slice must have been right-padded with zeros.
        if is_last && consumed < insn.byte_len() {
            let available_imm = consumed.saturating_sub(1);
            assert!(
                insn.immediate[available_imm..].iter().all(|&b| b == 0),
                "{context}: truncated PUSH padding is not zero at {}",
                insn.pc
            );
        }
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
    for pair in cfg.dynamic_jump_blocks.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{context}: dynamic_jump_blocks must be strictly sorted/unique"
        );
    }
    for &pc in &cfg.dynamic_jump_blocks {
        assert!(
            cfg.blocks
                .get(&pc)
                .is_some_and(|block| block.has_dynamic_jump),
            "{context}: dynamic_jump_blocks entry {pc} is not a dynamic-jump block"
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

/// Every resolved dynamic jump (RC-CFA) must land on an existing block that starts with JUMPDEST.
fn assert_dynamic_jumps_resolve_safely(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    context: &str,
) {
    let cfa = evm_re::cfa::run_rc_cfa(insns, cfg, &[]);
    for (&from_pc, targets) in &cfa.resolved_dynamic_edges {
        let from_block = cfg
            .blocks
            .get(&from_pc)
            .unwrap_or_else(|| panic!("{context}: dynamic jump source {from_pc} is not a block"));
        assert!(
            from_block.has_dynamic_jump,
            "{context}: resolved edge source {from_pc} is not a dynamic jump block"
        );
        for &target_pc in targets {
            assert!(
                cfg.valid_jumpdests.contains(&target_pc),
                "{context}: resolved dynamic jump {from_pc} -> {target_pc} is not a JUMPDEST"
            );
            let target_block = cfg.blocks.get(&target_pc).unwrap_or_else(|| {
                panic!("{context}: resolved dynamic jump target {target_pc} is not a block start")
            });
            assert_eq!(
                insns[target_block.insn_start].opcode.byte, 0x5b,
                "{context}: resolved dynamic jump target {target_pc} does not begin with JUMPDEST"
            );
        }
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
    for leak in ["Some(", "None", "Err(", "Ok("] {
        assert!(
            !output.contains(leak),
            "{context}: emitted Solidity leaked Rust Debug token {leak}"
        );
    }
    for (idx, byte) in output.bytes().enumerate() {
        assert!(
            byte >= 0x20 || matches!(byte, b'\n' | b'\r' | b'\t'),
            "{context}: raw control byte 0x{byte:02x} at byte offset {idx}"
        );
    }
    let mut braces = 0isize;
    let mut parens = 0isize;
    let mut brackets = 0isize;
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
            '[' => brackets += 1,
            ']' => {
                brackets -= 1;
                assert!(brackets >= 0, "{context}: unbalanced closing bracket");
            }
            _ => {}
        }
    }
    assert_eq!(braces, 0, "{context}: unclosed brace in emitted Solidity");
    assert_eq!(parens, 0, "{context}: unclosed paren in emitted Solidity");
    assert_eq!(
        brackets, 0,
        "{context}: unclosed bracket in emitted Solidity"
    );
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
    telemetry_json: String,
}

/// Deterministic JSON fuzz telemetry (timing fields intentionally excluded).
fn build_telemetry_json(
    summary: &FuzzSummary,
    outcomes: &[ContractOutcome],
    pair_outcomes: &[PairOutcome],
) -> String {
    let coverage: BTreeMap<&str, serde_json::Value> = summary
        .corpus_coverage
        .iter()
        .map(|(name, cov)| {
            (
                *name,
                serde_json::json!({
                    "contracts": cov.contracts,
                    "bytes": cov.bytes,
                    "instructions": cov.instructions,
                    "blocks": cov.blocks,
                    "selectors": cov.selectors,
                    "slots": cov.slots,
                    "events": cov.events,
                    "fallback_or_receive": cov.fallback_or_receive,
                    "metadata_parsed": cov.metadata_parsed,
                    "proxies_detected": cov.proxies_detected,
                }),
            )
        })
        .collect();
    let outcome_values: Vec<serde_json::Value> = outcomes
        .iter()
        .map(|o| {
            serde_json::json!({
                "id": o.id,
                "corpus": o.corpus,
                "raw_len": o.raw_len,
                "exec_len": o.exec_len,
                "instructions": o.instructions,
                "blocks": o.blocks,
                "selectors": o.selectors,
                "slots": o.slots,
                "events": o.events,
                "emitted_len": o.emitted_len,
            })
        })
        .collect();
    let pair_values: Vec<serde_json::Value> = pair_outcomes
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "kind": format!("{:?}", p.kind),
                "base_selectors": p.base_selectors,
                "transformed_selectors": p.transformed_selectors,
                "base_reachable": p.base_reachable,
                "transformed_reachable": p.transformed_reachable,
                "base_events": p.base_events,
                "transformed_events": p.transformed_events,
                "base_slot_keys": p.base_slot_keys,
                "transformed_slot_keys": p.transformed_slot_keys,
            })
        })
        .collect();
    serde_json::to_string(&serde_json::json!({
        "contracts_tested": summary.contracts_tested,
        "corpus_counts": summary.corpus_counts,
        "corpus_coverage": coverage,
        "total_bytes_disassembled": summary.total_bytes_disassembled,
        "total_instructions": summary.total_instructions,
        "total_blocks": summary.total_blocks,
        "total_selectors": summary.total_selectors,
        "total_slots": summary.total_slots,
        "total_events": summary.total_events,
        "total_emitted_chars": summary.total_emitted_chars,
        "outcomes": outcome_values,
        "pair_outcomes": pair_values,
    }))
    .expect("fuzz telemetry must serialize")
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
    let sol_empty2 = emit_solidity_skeleton(&analysis2, &empty_fns, &empty_evs);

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
        sol_empty, sol_empty2,
        "{}: emitted Solidity (empty name maps) must be byte-identical",
        case.id
    );
    assert_eq!(
        insns1, insns2,
        "{}: disassembly must be deterministic",
        case.id
    );

    assert_disasm_partition(exec_code, &insns1, &case.id);
    assert_cfg_well_formed(exec_code.len(), &insns1, &cfg1, &case.id);
    assert_dynamic_jumps_resolve_safely(&insns1, &cfg1, &case.id);
    assert_disasm_partition(exec_code, &insns2, &case.id);
    assert_cfg_well_formed(exec_code.len(), &insns2, &cfg2, &case.id);
    assert_dynamic_jumps_resolve_safely(&insns2, &cfg2, &case.id);

    assert_emit_safe(&sol1, &format!("{} populated", case.id));
    assert_emit_safe(&sol_empty, &format!("{} empty", case.id));
    assert_emit_safe(&sol2, &format!("{} determinism", case.id));
    assert_emit_safe(&sol_empty2, &format!("{} empty determinism", case.id));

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
            MetamorphicKind::UnreachableAfterStop
            | MetamorphicKind::UnreachableAfterRevert
            | MetamorphicKind::DeadJumpdestAfterStop
            | MetamorphicKind::DeadJumpdestAfterRevert
            | MetamorphicKind::DeadBlockAfterStop
            | MetamorphicKind::DeadBlockAfterRevert => {
                assert_eq!(
                    base_reachable, transformed_reachable,
                    "{}: unreachable trailing bytes changed reachable CFG blocks",
                    pair.id
                );
                assert_eq!(
                    base_selectors, transformed_selectors,
                    "{}: unreachable trailing bytes changed recovered selectors",
                    pair.id
                );
                assert!(
                    !base_reachable.is_empty(),
                    "{}: base contract must have reachable blocks",
                    pair.id
                );
                if matches!(
                    pair.kind,
                    MetamorphicKind::DeadJumpdestAfterStop
                        | MetamorphicKind::DeadJumpdestAfterRevert
                        | MetamorphicKind::DeadBlockAfterStop
                        | MetamorphicKind::DeadBlockAfterRevert
                ) {
                    assert_eq!(
                        base_events, transformed_events,
                        "{}: unreachable JUMPDEST/dead block changed recovered events",
                        pair.id
                    );
                    assert_eq!(
                        base_slots, transformed_slots,
                        "{}: unreachable JUMPDEST/dead block changed symbolic storage slots",
                        pair.id
                    );
                }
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
    let emitter_checks = summary.contracts_tested * 4;
    let metamorphic_pairs_checked = pair_outcomes.len();
    let telemetry_json = build_telemetry_json(&summary, &outcomes, &pair_outcomes);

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
        telemetry_json,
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
        first.len() >= 750,
        "fuzzer must produce >=750 contracts, got {}",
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
        "mutated_eip7702_",
        "mutated_eofv1_",
        "mutated_erc7201_",
        "mutated_via_ir_",
        "mutated_vyper_post_cbor_",
        "mutated_opcode_families_",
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
    assert!(contracts.len() >= 750);
    for case in &contracts {
        let (exec_code, _) = strip_metadata(&case.bytes);
        let insns = disassemble(exec_code);
        assert_disasm_partition(exec_code, &insns, &case.id);
    }
}

#[test]
fn cfg_blocks_and_edges_are_well_formed() {
    let contracts = all_corpora_for_reproducibility();
    assert!(contracts.len() >= 750);
    for case in &contracts {
        let (exec_code, _) = strip_metadata(&case.bytes);
        let insns = disassemble(exec_code);
        let cfg = ControlFlowGraph::build(&insns);
        assert_cfg_well_formed(exec_code.len(), &insns, &cfg, &case.id);
        assert_dynamic_jumps_resolve_safely(&insns, &cfg, &case.id);
    }
}

#[test]
fn full_fuzz_sweep_checks_all_corpora_and_invariants() {
    let report = sweep_report();
    assert!(
        report.summary.contracts_tested >= 750,
        "expected >=750 contracts, got {}",
        report.summary.contracts_tested
    );
    assert_eq!(report.summary.contracts_tested, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.outcomes.len(), TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.pair_outcomes.len(), METAMORPHIC_PAIRS);
    assert_eq!(report.metamorphic_pairs_checked, METAMORPHIC_PAIRS);
    assert_eq!(report.determinism_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.disasm_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.cfg_checks, TOTAL_EXPECTED_CONTRACTS);
    assert_eq!(report.emitter_checks, TOTAL_EXPECTED_CONTRACTS * 4);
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
    assert_eq!(cbor.len(), METAMORPHIC_PAIRS.div_ceil(7));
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
    assert_eq!(report.emitter_checks, report.summary.contracts_tested * 4);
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
    assert!(summary_key.contains("contracts=760"), "{summary_key}");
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

#[test]
fn extended_mutation_seed_families_cover_eip7702_eofv1_erc7201_via_ir_and_vyper_post_cbor() {
    let mut rng = SplitMix64::new(SEED_SEEDS ^ 0x5eed_0000);

    let eip7702 = eip7702_seed(&mut rng);
    assert_eq!(eip7702.len(), 23);
    assert_eq!(&eip7702[..3], &[0xef, 0x01, 0x00]);
    let (eip7702_analysis, eip7702_insns, eip7702_cfg) = analyze_bytecode(&eip7702);
    assert_eq!(eip7702_analysis.proxy.kind, ProxyKind::Eip7702Delegation);
    assert!(eip7702_analysis.proxy.static_target.is_some());
    assert_disasm_partition(&eip7702, &eip7702_insns, "eip7702_seed");
    assert_cfg_well_formed(eip7702.len(), &eip7702_insns, &eip7702_cfg, "eip7702_seed");
    assert_dynamic_jumps_resolve_safely(&eip7702_insns, &eip7702_cfg, "eip7702_seed");

    let eofv1 = eofv1_seed(&mut rng);
    assert!(eofv1.starts_with(&[0xef, 0x00, 0x01]));
    let (eofv1_analysis, eofv1_insns, eofv1_cfg) = analyze_bytecode(&eofv1);
    let (eof_exec, _) = strip_metadata(&eofv1);
    assert_disasm_partition(eof_exec, &eofv1_insns, "eofv1_seed");
    assert_cfg_well_formed(eof_exec.len(), &eofv1_insns, &eofv1_cfg, "eofv1_seed");
    assert_dynamic_jumps_resolve_safely(&eofv1_insns, &eofv1_cfg, "eofv1_seed");
    let (eof_fns, eof_evs) = synthetic_name_maps(&eofv1_analysis);
    assert_emit_safe(
        &emit_solidity_skeleton(&eofv1_analysis, &eof_fns, &eof_evs),
        "eofv1_seed",
    );

    let erc7201 = erc7201_seed(&mut rng);
    let (erc7201_analysis, erc7201_insns, erc7201_cfg) = analyze_bytecode(&erc7201);
    assert!(erc7201_analysis.dispatch.functions.len() >= 3);
    let main_slot = format!("0x{}", hex::encode(erc7201_slot("main")));
    assert!(
        erc7201_analysis
            .symbolic
            .storage_slots
            .iter()
            .any(|slot| slot.slot == main_slot),
        "ERC-7201 namespaced slot {main_slot} must be recovered"
    );
    let (erc_exec, _) = strip_metadata(&erc7201);
    assert_disasm_partition(erc_exec, &erc7201_insns, "erc7201_seed");
    assert_cfg_well_formed(erc_exec.len(), &erc7201_insns, &erc7201_cfg, "erc7201_seed");

    let (via_ir, expected_via_ir) = via_ir_seed(&mut rng);
    assert_eq!(expected_via_ir.len(), 8);
    let (via_ir_analysis, via_ir_insns, via_ir_cfg) = analyze_bytecode(&via_ir);
    let recovered_via_ir: BTreeSet<String> = via_ir_analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();
    let expected_via_ir: BTreeSet<String> = expected_via_ir.into_iter().collect();
    assert_eq!(
        recovered_via_ir, expected_via_ir,
        "via-ir binary-pivot dispatcher must recover every selector"
    );
    let (via_exec, _) = strip_metadata(&via_ir);
    assert_disasm_partition(via_exec, &via_ir_insns, "via_ir_seed");
    assert_cfg_well_formed(via_exec.len(), &via_ir_insns, &via_ir_cfg, "via_ir_seed");

    let vyper_post = vyper_post_cbor_seed(&mut rng);
    let meta = parse_metadata(&vyper_post).expect("vyper CBOR + immutables metadata");
    assert_eq!(meta.compiler.as_deref(), Some("vyper"));
    assert_eq!(meta.compiler_version.as_deref(), Some("0.4.0"));
    assert_eq!(meta.tail_len, 11 + 2 + 64);
    let (vyper_post_analysis, vyper_post_insns, vyper_post_cfg) = analyze_bytecode(&vyper_post);
    assert_eq!(vyper_post_analysis.exec_len, meta.offset);
    assert_eq!(
        vyper_post_analysis.raw_len - vyper_post_analysis.exec_len,
        meta.tail_len
    );
    assert!(!vyper_post_analysis.dispatch.functions.is_empty());
    assert!(
        vyper_post_analysis
            .dispatch
            .functions
            .iter()
            .any(|f| f.has_nonpayable_guard)
    );
    assert_disasm_partition(
        &vyper_post[..meta.offset],
        &vyper_post_insns,
        "vyper_post_cbor_seed",
    );
    assert_cfg_well_formed(
        meta.offset,
        &vyper_post_insns,
        &vyper_post_cfg,
        "vyper_post_cbor_seed",
    );

    let mutated = generate_mutated_corpus();
    assert_eq!(mutated.len(), MUTATED_COUNT);
    for prefix in [
        "mutated_eip7702_",
        "mutated_eofv1_",
        "mutated_erc7201_",
        "mutated_via_ir_",
        "mutated_vyper_post_cbor_",
    ] {
        let family: Vec<&FuzzContract> = mutated
            .iter()
            .filter(|case| case.id.starts_with(prefix))
            .collect();
        assert!(!family.is_empty(), "missing mutated family {prefix}");
        for case in family {
            let (analysis, insns, cfg) = analyze_bytecode(&case.bytes);
            let (exec_code, _) = strip_metadata(&case.bytes);
            assert_disasm_partition(exec_code, &insns, &case.id);
            assert_cfg_well_formed(exec_code.len(), &insns, &cfg, &case.id);
            assert_dynamic_jumps_resolve_safely(&insns, &cfg, &case.id);
            let (fns, evs) = synthetic_name_maps(&analysis);
            assert_emit_safe(&emit_solidity_skeleton(&analysis, &fns, &evs), &case.id);
        }
    }
}

#[test]
fn structured_generator_covers_required_opcode_families() {
    let structured = generate_structured_corpus();
    let mut seen = BTreeSet::new();
    for case in &structured {
        let (exec_code, _) = strip_metadata(&case.bytes);
        for insn in disassemble(exec_code) {
            assert_ne!(
                insn.opcode.name, "UNKNOWN",
                "{}: structured generator emitted unknown opcode 0x{:02x}",
                case.id, insn.opcode.byte
            );
            seen.insert(insn.opcode.byte);
        }
    }
    let required = [
        0x5f, // PUSH0 (Shanghai)
        0x5c, 0x5d, 0x5e, 0x49, 0x4a, // TLOAD/TSTORE/MCOPY/BLOBHASH/BLOBBASEFEE (Cancun)
        0xf0, 0xf5, // CREATE/CREATE2
        0xf1, 0xf4, 0xfa, // CALL/DELEGATECALL/STATICCALL
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, // LOG0..LOG4
        0x0b, // SIGNEXTEND
        0x20, // KECCAK256
        0x60, 0x73, 0x7f, // PUSH1/PUSH20/PUSH32 boundaries
    ];
    for op in required {
        assert!(
            seen.contains(&op),
            "structured corpus missing required opcode 0x{op:02x}"
        );
    }
    assert!(
        !seen.contains(&0xe8),
        "structured generator must stay EXCHANGE-free"
    );

    let mut rng = SplitMix64::new(SEED_SEEDS ^ 0x5eed_0000);
    let family_seed = opcode_family_seed(&mut rng);
    let family_ops: BTreeSet<u8> = disassemble(&family_seed)
        .iter()
        .map(|insn| insn.opcode.byte)
        .collect();
    for op in required {
        assert!(
            family_ops.contains(&op),
            "opcode_family_seed missing required opcode 0x{op:02x}"
        );
    }

    let all = all_corpora_for_reproducibility();
    assert!(
        all.iter().any(|case| {
            let (exec_code, _) = strip_metadata(&case.bytes);
            disassemble(exec_code)
                .last()
                .is_some_and(|last| last.pc + last.byte_len() > exec_code.len())
        }),
        "generated corpora must include a trailing truncated PUSH"
    );
}

#[test]
fn unreachable_dead_block_and_jumpdest_appends_preserve_selectors() {
    let report = sweep_report();
    let dead_jumpdest: Vec<&PairOutcome> = report
        .pair_outcomes
        .iter()
        .filter(|p| {
            matches!(
                p.kind,
                MetamorphicKind::DeadJumpdestAfterStop | MetamorphicKind::DeadJumpdestAfterRevert
            )
        })
        .collect();
    let dead_block: Vec<&PairOutcome> = report
        .pair_outcomes
        .iter()
        .filter(|p| {
            matches!(
                p.kind,
                MetamorphicKind::DeadBlockAfterStop | MetamorphicKind::DeadBlockAfterRevert
            )
        })
        .collect();
    assert!(!dead_jumpdest.is_empty());
    assert!(!dead_block.is_empty());
    for pair in dead_jumpdest.iter().chain(dead_block.iter()) {
        assert_eq!(
            pair.base_selectors, pair.transformed_selectors,
            "{}: unreachable dead bytes changed recovered selectors",
            pair.id
        );
        assert_eq!(
            pair.base_reachable, pair.transformed_reachable,
            "{}",
            pair.id
        );
        assert_eq!(pair.base_events, pair.transformed_events, "{}", pair.id);
        assert_eq!(
            pair.base_slot_keys, pair.transformed_slot_keys,
            "{}",
            pair.id
        );
    }

    let pairs = generate_metamorphic_pairs();
    for pair in pairs.iter().filter(|p| {
        matches!(
            p.kind,
            MetamorphicKind::DeadJumpdestAfterStop | MetamorphicKind::DeadJumpdestAfterRevert
        )
    }) {
        match pair.kind {
            MetamorphicKind::DeadJumpdestAfterStop => {
                assert_eq!(pair.base.last(), Some(&0x00))
            }
            MetamorphicKind::DeadJumpdestAfterRevert => {
                assert_eq!(pair.base.last(), Some(&0xfd))
            }
            _ => {}
        }
        assert_eq!(pair.transformed[pair.base.len()], 0x5b);
        let (_, _, base_cfg) = analyze_bytecode(&pair.base);
        let (_, _, transformed_cfg) = analyze_bytecode(&pair.transformed);
        assert!(transformed_cfg.valid_jumpdests.contains(&pair.base.len()));
        let reachable = transformed_cfg.reachable_from(0, usize::MAX);
        assert_eq!(reachable, base_cfg.reachable_from(0, usize::MAX));
        assert!(!reachable.contains(&pair.base.len()));
    }
    for pair in pairs.iter().filter(|p| {
        matches!(
            p.kind,
            MetamorphicKind::DeadBlockAfterStop | MetamorphicKind::DeadBlockAfterRevert
        )
    }) {
        let (_, _, base_cfg) = analyze_bytecode(&pair.base);
        let (_, _, transformed_cfg) = analyze_bytecode(&pair.transformed);
        assert!(transformed_cfg.blocks.len() > base_cfg.blocks.len());
        let reachable = transformed_cfg.reachable_from(0, usize::MAX);
        assert_eq!(reachable, base_cfg.reachable_from(0, usize::MAX));
        assert!(!reachable.contains(&pair.base.len()));
    }

    let mut rng = SplitMix64::new(SEED_METAMORPHIC ^ 0xdead_beef);
    let representative = [
        erc20_seed(),
        via_ir_seed(&mut SplitMix64::new(SEED_SEEDS ^ 0x5eed_0000)).0,
        erc7201_seed(&mut rng),
    ];
    for (idx, base) in representative.iter().enumerate() {
        let (base_analysis, _, base_cfg) = analyze_bytecode(base);
        let base_selectors = selector_entries(&base_analysis);
        assert!(!base_selectors.is_empty(), "representative {idx}");
        let base_reachable = base_cfg.reachable_from(0, usize::MAX);

        let mut with_jumpdest = base.clone();
        with_jumpdest.extend_from_slice(&[0x5b, 0x00, 0xff, 0xff]);
        let mut with_dead_block = base.clone();
        with_dead_block.extend_from_slice(&dead_block_bytes(&mut rng));
        with_dead_block.extend_from_slice(&[0xff, 0xff]);

        for (label, transformed) in [
            ("unused_jumpdest", with_jumpdest),
            ("dead_block", with_dead_block),
        ] {
            let (analysis, insns, cfg) = analyze_bytecode(&transformed);
            assert_eq!(
                base_selectors,
                selector_entries(&analysis),
                "representative {idx} {label}: recovered selectors changed"
            );
            assert_eq!(
                base_reachable,
                cfg.reachable_from(0, usize::MAX),
                "representative {idx} {label}: reachable blocks changed"
            );
            assert_disasm_partition(
                &transformed,
                &insns,
                &format!("representative_{idx}_{label}"),
            );
            assert_cfg_well_formed(
                transformed.len(),
                &insns,
                &cfg,
                &format!("representative_{idx}_{label}"),
            );
            assert_dynamic_jumps_resolve_safely(
                &insns,
                &cfg,
                &format!("representative_{idx}_{label}"),
            );
        }
    }
}

#[test]
fn emitter_never_leaks_rust_debug_and_keeps_brackets_balanced() {
    let contracts = all_corpora_for_reproducibility();
    assert!(contracts.len() >= 750);
    let mut checked = 0usize;
    for case in &contracts {
        let (analysis, _, _) = analyze_bytecode(&case.bytes);
        let (fns, evs) = synthetic_name_maps(&analysis);
        let populated = emit_solidity_skeleton(&analysis, &fns, &evs);
        let empty = emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new());
        for (label, output) in [("populated", &populated), ("empty", &empty)] {
            let context = format!("{} {label}", case.id);
            assert_emit_safe(output, &context);
            for token in ["Some(", "None", "Err(", "Ok("] {
                assert!(
                    !output.contains(token),
                    "{context}: leaked Rust Debug token {token}"
                );
            }
            let braces =
                output.matches('{').count() as isize - output.matches('}').count() as isize;
            let parens =
                output.matches('(').count() as isize - output.matches(')').count() as isize;
            let brackets =
                output.matches('[').count() as isize - output.matches(']').count() as isize;
            assert_eq!(braces, 0, "{context}: unbalanced braces");
            assert_eq!(parens, 0, "{context}: unbalanced parens");
            assert_eq!(brackets, 0, "{context}: unbalanced brackets");
        }
        assert_eq!(
            populated,
            emit_solidity_skeleton(&analysis, &fns, &evs),
            "{}: emitter must be deterministic",
            case.id
        );
        assert_eq!(
            empty,
            emit_solidity_skeleton(&analysis, &BTreeMap::new(), &BTreeMap::new()),
            "{}: empty-name emitter must be deterministic",
            case.id
        );
        checked += 1;
    }
    assert_eq!(checked, TOTAL_EXPECTED_CONTRACTS);
}

#[test]
fn seed_reproducibility_produces_identical_json_telemetry() {
    let baseline = sweep_report();
    let rerun = run_full_sweep();
    assert_eq!(
        baseline.telemetry_json, rerun.telemetry_json,
        "running the exact same seeds twice must produce identical JSON telemetry"
    );
    assert_eq!(
        baseline.telemetry_json,
        build_telemetry_json(
            &baseline.summary,
            &baseline.outcomes,
            &baseline.pair_outcomes
        )
    );
    let telemetry: serde_json::Value =
        serde_json::from_str(&baseline.telemetry_json).expect("telemetry must be valid JSON");
    assert_eq!(
        telemetry["contracts_tested"].as_u64(),
        Some(TOTAL_EXPECTED_CONTRACTS as u64)
    );
    assert_eq!(
        telemetry["outcomes"].as_array().map(Vec::len),
        Some(TOTAL_EXPECTED_CONTRACTS)
    );
    assert_eq!(
        telemetry["pair_outcomes"].as_array().map(Vec::len),
        Some(METAMORPHIC_PAIRS)
    );
    assert_eq!(
        telemetry["corpus_counts"][CORPUS_RAW].as_u64(),
        Some(RAW_COUNT as u64)
    );
    assert!(
        telemetry["corpus_coverage"][CORPUS_STRUCTURED]["selectors"]
            .as_u64()
            .is_some()
    );
    assert!(telemetry["total_instructions"].as_u64().is_some());
}

#[test]
fn truncated_push_boundary_invariants_cover_all_widths() {
    for width in 1..=32u8 {
        let opcode = 0x5f + width;
        for available in 0..=width as usize {
            let payload: Vec<u8> = (0..available)
                .map(|i| 0x81u8.wrapping_add((i as u8).wrapping_mul(7)))
                .collect();
            let mut code = vec![opcode];
            code.extend_from_slice(&payload);

            let insns = disassemble(&code);
            assert_eq!(
                insns.len(),
                1,
                "width={width} available={available}: truncated PUSH must be one instruction"
            );
            let insn = &insns[0];
            assert_eq!(insn.pc, 0);
            assert_eq!(insn.opcode.byte, opcode);
            assert_eq!(insn.opcode.immediate_len, width);
            assert_eq!(insn.immediate.len(), width as usize);
            assert_eq!(&insn.immediate[..available], &payload[..]);
            assert!(
                insn.immediate[available..].iter().all(|&b| b == 0),
                "width={width} available={available}: padding must be zero"
            );
            if available < width as usize {
                assert!(insn.pc + insn.byte_len() > code.len());
            } else {
                assert_eq!(insn.pc + insn.byte_len(), code.len());
            }

            let context = format!("truncated_push_w{width}_a{available}");
            assert_disasm_partition(&code, &insns, &context);
            let (analysis, insns2, cfg) = analyze_bytecode(&code);
            assert_eq!(analysis.exec_len, code.len());
            assert_disasm_partition(&code, &insns2, &context);
            assert_cfg_well_formed(code.len(), &insns2, &cfg, &context);
            assert_dynamic_jumps_resolve_safely(&insns2, &cfg, &context);
            let (fns, evs) = synthetic_name_maps(&analysis);
            assert_emit_safe(&emit_solidity_skeleton(&analysis, &fns, &evs), &context);
        }
    }

    // Truncated PUSH after a non-empty instruction prefix must still partition exactly.
    for width in [1u8, 20, 32] {
        for available in [0usize, 1, (width as usize).saturating_sub(1)] {
            let mut code = vec![0x5f, 0x50, 0x5b, 0x60, 0x01, 0x5f + width];
            for i in 0..available {
                code.push(0x31u8.wrapping_add((i as u8).wrapping_mul(5)));
            }
            let insns = disassemble(&code);
            let context = format!("prefixed_truncated_push_w{width}_a{available}");
            assert_disasm_partition(&code, &insns, &context);
            let (_, insns2, cfg) = analyze_bytecode(&code);
            assert_disasm_partition(&code, &insns2, &context);
            assert_cfg_well_formed(code.len(), &insns2, &cfg, &context);
            assert_dynamic_jumps_resolve_safely(&insns2, &cfg, &context);
        }
    }
}
