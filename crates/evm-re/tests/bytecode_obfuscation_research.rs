//! Stage-3 research prototype for obfuscated, anti-disassembly, and metamorphic EVM bytecode.
//!
//! This module is intentionally self-contained inside the test target so it can land without
//! touching `crates/evm-re/src/` and without creating merge conflicts with Wave-1 work. It reuses
//! the crate's public disassembler, CFG, and metadata stripping APIs.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Severity assigned to an individual finding or jump site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Overall heuristic classification of the analyzed runtime bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Normal,
    LightlyObfuscated,
    HeavilyObfuscated,
    AdversarialOrMetamorphic,
}

/// Kind of opaque conditional jump predicate detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpaquePredicateKind {
    ConstAlwaysTaken,
    ConstNeverTaken,
    SelfXorIsZero,
}

/// One opaque `JUMPI` predicate finding at `pc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpaquePredicateHit {
    pub pc: usize,
    pub condition_pc: usize,
    pub kind: OpaquePredicateKind,
    pub always_taken: bool,
}

/// Kind of stack-neutral junk / NOP sled sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NopSledKind {
    PushPop,
    NotNot,
    SwapSelf,
}

/// One detected NOP / junk sled sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NopSledHit {
    pub pc: usize,
    pub kind: NopSledKind,
    pub bytes: usize,
}

/// Classification of a `JUMP` / `JUMPI` target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JumpKind {
    ConstantTarget,
    ReturnContinuation,
    ComputedJumpTable,
    CalldataControlledJump,
    UnresolvedDynamicJump,
}

/// One `JUMP` / `JUMPI` site with its classified target provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JumpSite {
    pub pc: usize,
    pub conditional: bool,
    pub kind: JumpKind,
    pub risk: RiskLevel,
    pub resolved_target_pc: Option<usize>,
}

/// Counts of each jump-target classification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JumpBreakdown {
    pub total_sites: usize,
    pub constant_target: usize,
    pub return_continuation: usize,
    pub computed_jump_table: usize,
    pub calldata_controlled: usize,
    pub unresolved_dynamic: usize,
}

/// Metamorphic / self-destruct risk bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetamorphicRisk {
    None,
    Medium,
    High,
}

/// Metamorphic deployment / self-destruct indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetamorphicReport {
    pub risk: MetamorphicRisk,
    pub has_selfdestruct: bool,
    pub has_create2: bool,
    pub embedded_selfdestruct_initcode: bool,
    pub selfdestruct_pcs: Vec<usize>,
    pub create2_pcs: Vec<usize>,
}

/// Kind of anti-contract / EOA caller check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiContractKind {
    ExtcodesizeCallerZero,
    OriginEqualsCaller,
}

/// An EOA-vs-contract caller gate (informational; bypassable from constructors).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AntiContractEoaCheck {
    pub pc: usize,
    pub kind: AntiContractKind,
    pub risk: RiskLevel,
    pub bypassable_in_constructor: bool,
}

/// Kind of self-code introspection primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfCodeKind {
    Codesize,
    Codecopy,
    ExtcodehashAddress,
}

/// Self-hashing / self-inspection finding (informational).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelfCodeIntrospectionHit {
    pub pc: usize,
    pub kind: SelfCodeKind,
    pub risk: RiskLevel,
}

/// Deterministic JSON-serializable obfuscation report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ObfuscationReport {
    pub raw_len: usize,
    pub exec_len: usize,
    pub metadata_bytes: usize,
    pub instruction_count: usize,
    pub dead_code_bytes: usize,
    pub dead_code_ratio: f64,
    pub opaque_predicates: Vec<OpaquePredicateHit>,
    pub nop_sleds: Vec<NopSledHit>,
    pub jumps: JumpBreakdown,
    pub jump_sites: Vec<JumpSite>,
    pub metamorphic: MetamorphicReport,
    pub anti_contract_eoa_checks: Vec<AntiContractEoaCheck>,
    pub self_code_introspection: Vec<SelfCodeIntrospectionHit>,
    pub score: f64,
    pub verdict: Verdict,
}

/// Analyze raw runtime bytecode (including an optional trailing CBOR metadata auxdata block).
pub fn analyze_obfuscation(raw_bytecode: &[u8]) -> ObfuscationReport {
    let (exec, metadata) = strip_metadata(raw_bytecode);
    let metadata_bytes = metadata.as_ref().map_or(0, |m| m.tail_len);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);

    let opaque_predicates = detect_opaque_predicates(&insns, &cfg);
    let opaque_map: BTreeMap<usize, bool> = opaque_predicates
        .iter()
        .map(|hit| (hit.pc, hit.always_taken))
        .collect();
    let nop_sleds = detect_nop_sleds(&insns, exec.len());
    let jump_sites = classify_jumps(&insns, &cfg);
    let mut jumps = JumpBreakdown {
        total_sites: jump_sites.len(),
        ..JumpBreakdown::default()
    };
    for site in &jump_sites {
        match site.kind {
            JumpKind::ConstantTarget => jumps.constant_target += 1,
            JumpKind::ReturnContinuation => jumps.return_continuation += 1,
            JumpKind::ComputedJumpTable => jumps.computed_jump_table += 1,
            JumpKind::CalldataControlledJump => jumps.calldata_controlled += 1,
            JumpKind::UnresolvedDynamicJump => jumps.unresolved_dynamic += 1,
        }
    }
    let dead_code_bytes = compute_dead_code_bytes(&insns, exec.len(), &opaque_map, &jump_sites);
    let dead_code_ratio = if exec.is_empty() {
        0.0
    } else {
        dead_code_bytes as f64 / exec.len() as f64
    };
    let metamorphic = detect_metamorphic(&insns);
    let anti_contract_eoa_checks = detect_anti_contract_eoa_checks(&insns);
    let self_code_introspection = detect_self_code_introspection(&insns);

    let nop_sled_bytes: usize = nop_sleds.iter().map(|hit| hit.bytes).sum();
    let nop_ratio = if exec.is_empty() {
        0.0
    } else {
        nop_sled_bytes as f64 / exec.len() as f64
    };

    let mut score = 0.0_f64;
    score += 0.35 * dead_code_ratio;
    score += (0.15 * opaque_predicates.len() as f64).min(0.35);
    score += 0.35 * nop_ratio;
    score += (0.03 * nop_sleds.len() as f64).min(0.10);
    score += (0.35 * jumps.calldata_controlled as f64).min(0.35);
    score += (0.04 * jumps.computed_jump_table as f64).min(0.08);
    score += (0.03 * jumps.unresolved_dynamic as f64).min(0.15);
    score += match metamorphic.risk {
        MetamorphicRisk::None => 0.0,
        MetamorphicRisk::Medium => 0.20,
        MetamorphicRisk::High => 0.45,
    };
    score += (0.015 * anti_contract_eoa_checks.len() as f64).min(0.03);
    score += (0.015 * self_code_introspection.len() as f64).min(0.03);
    let score = (score.clamp(0.0, 1.0) * 1_000_000.0).round() / 1_000_000.0;

    let verdict = if metamorphic.risk == MetamorphicRisk::High
        || jumps.calldata_controlled > 0
        || score >= 0.75
    {
        Verdict::AdversarialOrMetamorphic
    } else if score >= 0.50 {
        Verdict::HeavilyObfuscated
    } else if score >= 0.20 {
        Verdict::LightlyObfuscated
    } else {
        Verdict::Normal
    };

    ObfuscationReport {
        raw_len: raw_bytecode.len(),
        exec_len: exec.len(),
        metadata_bytes,
        instruction_count: insns.len(),
        dead_code_bytes,
        dead_code_ratio,
        opaque_predicates,
        nop_sleds,
        jumps,
        jump_sites,
        metamorphic,
        anti_contract_eoa_checks,
        self_code_introspection,
        score,
        verdict,
    }
}

/// Serialize an obfuscation report to deterministic JSON.
pub fn report_to_json(report: &ObfuscationReport) -> String {
    serde_json::to_string(report).expect("obfuscation report contains only JSON-safe values")
}

// ---------------------------------------------------------------------------
// Opaque predicates & NOP sleds
// ---------------------------------------------------------------------------

fn detect_opaque_predicates(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<OpaquePredicateHit> {
    let mut hits: BTreeMap<usize, OpaquePredicateHit> = BTreeMap::new();

    // Syntactic anti-disassembly patterns.
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x57 {
            continue;
        }
        let pc = insn.pc;

        // `DUP1; XOR; ISZERO; JUMPI` (optionally with a target PUSH before JUMPI).
        if idx >= 3
            && insns[idx - 3].opcode.byte == 0x80
            && insns[idx - 2].opcode.byte == 0x18
            && insns[idx - 1].opcode.byte == 0x15
        {
            hits.insert(
                pc,
                OpaquePredicateHit {
                    pc,
                    condition_pc: insns[idx - 3].pc,
                    kind: OpaquePredicateKind::SelfXorIsZero,
                    always_taken: true,
                },
            );
            continue;
        }
        if idx >= 4
            && insns[idx - 4].opcode.byte == 0x80
            && insns[idx - 3].opcode.byte == 0x18
            && insns[idx - 2].opcode.byte == 0x15
            && insns[idx - 1].opcode.is_push()
        {
            hits.insert(
                pc,
                OpaquePredicateHit {
                    pc,
                    condition_pc: insns[idx - 4].pc,
                    kind: OpaquePredicateKind::SelfXorIsZero,
                    always_taken: true,
                },
            );
            continue;
        }

        // Literal `PUSH0/PUSH1 0; JUMPI` or `PUSH1 1; JUMPI` condition push adjacent to JUMPI.
        if let Some(prev) = idx.checked_sub(1).map(|i| &insns[i])
            && prev.opcode.is_push()
            && matches!(prev.imm_as_u64(), Some(0) | Some(1))
        {
            let cond = prev.imm_as_u64().unwrap_or(0);
            let always_taken = cond == 1;
            hits.insert(
                pc,
                OpaquePredicateHit {
                    pc,
                    condition_pc: prev.pc,
                    kind: if always_taken {
                        OpaquePredicateKind::ConstAlwaysTaken
                    } else {
                        OpaquePredicateKind::ConstNeverTaken
                    },
                    always_taken,
                },
            );
        }
    }

    // Semantic block simulation catches `PUSH1 1; PUSH <target>; JUMPI` and similar layouts.
    for block in cfg.blocks.values() {
        let b_insns = &insns[block.insn_start..block.insn_end];
        let Some(last) = b_insns.last() else {
            continue;
        };
        if last.opcode.byte != 0x57 {
            continue;
        }
        let sim = simulate_block(b_insns);
        if let Some(cond) = sim.jump_cond_const
            && (cond == 0 || cond == 1)
        {
            let always_taken = cond == 1;
            hits.entry(last.pc).or_insert(OpaquePredicateHit {
                pc: last.pc,
                condition_pc: sim.jump_cond_pc.unwrap_or(last.pc),
                kind: if always_taken {
                    OpaquePredicateKind::ConstAlwaysTaken
                } else {
                    OpaquePredicateKind::ConstNeverTaken
                },
                always_taken,
            });
        }
    }

    hits.into_values().collect()
}

fn detect_nop_sleds(insns: &[Instruction], exec_len: usize) -> Vec<NopSledHit> {
    let mut hits = Vec::new();
    let mut idx = 0usize;
    while idx < insns.len() {
        let cur = &insns[idx];
        let next = insns.get(idx + 1);
        if cur.opcode.is_push()
            && let Some(n) = next
            && n.opcode.byte == 0x50
        {
            hits.push(NopSledHit {
                pc: cur.pc,
                kind: NopSledKind::PushPop,
                bytes: span_between(insns, idx, idx + 2, exec_len),
            });
            idx += 2;
            continue;
        }
        if cur.opcode.byte == 0x19
            && let Some(n) = next
            && n.opcode.byte == 0x19
        {
            hits.push(NopSledHit {
                pc: cur.pc,
                kind: NopSledKind::NotNot,
                bytes: span_between(insns, idx, idx + 2, exec_len),
            });
            idx += 2;
            continue;
        }
        if (0x90..=0x9f).contains(&cur.opcode.byte)
            && let Some(n) = next
            && n.opcode.byte == cur.opcode.byte
        {
            hits.push(NopSledHit {
                pc: cur.pc,
                kind: NopSledKind::SwapSelf,
                bytes: span_between(insns, idx, idx + 2, exec_len),
            });
            idx += 2;
            continue;
        }
        idx += 1;
    }
    hits
}

fn span_between(insns: &[Instruction], start_idx: usize, end_idx: usize, exec_len: usize) -> usize {
    let start_pc = insns[start_idx].pc;
    let end_pc = insns
        .get(end_idx)
        .map(|i| i.pc)
        .unwrap_or(exec_len.min(insns[insns.len() - 1].pc + insns[insns.len() - 1].byte_len()));
    end_pc.saturating_sub(start_pc)
}

// ---------------------------------------------------------------------------
// Jump target provenance simulation & classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prov {
    Const(u64),
    Calldata,
    Computed,
    Unknown,
}

#[derive(Debug, Clone, Default)]
struct BlockSim {
    jump_target: Option<Prov>,
    jump_cond: Option<Prov>,
    jump_cond_const: Option<u64>,
    jump_cond_pc: Option<usize>,
    target_pc: Option<usize>,
}

fn pop_prov(stack: &mut Vec<Prov>) -> Prov {
    stack.pop().unwrap_or(Prov::Unknown)
}

fn combine_binary(a: Prov, b: Prov) -> Prov {
    match (a, b) {
        (Prov::Const(x), Prov::Const(y)) => Prov::Const(x.wrapping_add(y)),
        (Prov::Calldata, Prov::Const(_)) | (Prov::Const(_), Prov::Calldata) => Prov::Computed,
        (Prov::Calldata, _) | (_, Prov::Calldata) => Prov::Computed,
        (Prov::Computed, _) | (_, Prov::Computed) => Prov::Computed,
        _ => Prov::Unknown,
    }
}

fn simulate_block(b_insns: &[Instruction]) -> BlockSim {
    let mut stack: Vec<Prov> = Vec::new();
    let mut mem: BTreeMap<u64, Prov> = BTreeMap::new();
    let mut sim = BlockSim::default();
    let mut last_cond_pc: Option<usize> = None;

    for insn in b_insns {
        let b = insn.opcode.byte;
        match b {
            // PUSH0 / PUSH1..PUSH32
            0x5f => {
                stack.push(Prov::Const(0));
                last_cond_pc = Some(insn.pc);
            }
            0x60..=0x7f => {
                let value = insn.imm_as_u64().unwrap_or(0);
                stack.push(Prov::Const(value));
                last_cond_pc = Some(insn.pc);
            }
            // DUP1..DUP16
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    Prov::Unknown
                };
                stack.push(value);
            }
            // SWAP1..SWAP16
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                pop_prov(&mut stack);
            }
            0x35 => {
                // CALLDATALOAD
                pop_prov(&mut stack);
                stack.push(Prov::Calldata);
                last_cond_pc = Some(insn.pc);
            }
            0x36 => {
                stack.push(Prov::Calldata);
                last_cond_pc = Some(insn.pc);
            }
            0x37 => {
                // CALLDATACOPY
                for _ in 0..3 {
                    pop_prov(&mut stack);
                }
            }
            0x51 => {
                // MLOAD
                let off = pop_prov(&mut stack);
                match off {
                    Prov::Const(o) => {
                        if let Some(v) = mem.get(&o) {
                            stack.push(*v);
                        } else {
                            stack.push(Prov::Computed);
                        }
                    }
                    _ => stack.push(Prov::Computed),
                }
                last_cond_pc = Some(insn.pc);
            }
            0x52 | 0x53 => {
                // MSTORE / MSTORE8: offset is top of stack, value second.
                let off = pop_prov(&mut stack);
                let val = pop_prov(&mut stack);
                if let Prov::Const(o) = off {
                    mem.insert(o, val);
                }
            }
            0x15 => {
                // ISZERO
                let a = pop_prov(&mut stack);
                stack.push(match a {
                    Prov::Const(x) => Prov::Const(u64::from(x == 0)),
                    Prov::Calldata => Prov::Calldata,
                    Prov::Computed => Prov::Computed,
                    Prov::Unknown => Prov::Unknown,
                });
                last_cond_pc = Some(insn.pc);
            }
            0x19 => {
                // NOT
                let a = pop_prov(&mut stack);
                stack.push(match a {
                    Prov::Const(x) => Prov::Const(!x),
                    Prov::Calldata => Prov::Calldata,
                    Prov::Computed => Prov::Computed,
                    Prov::Unknown => Prov::Unknown,
                });
            }
            0x01 => {
                // ADD
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                stack.push(combine_binary(a, c));
                last_cond_pc = Some(insn.pc);
            }
            0x02 => {
                // MUL
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                let out = match (a, c) {
                    (Prov::Const(x), Prov::Const(y)) => Prov::Const(x.wrapping_mul(y)),
                    (Prov::Calldata, Prov::Const(_)) | (Prov::Const(_), Prov::Calldata) => {
                        Prov::Calldata
                    }
                    (Prov::Calldata, _) | (_, Prov::Calldata) => Prov::Computed,
                    (Prov::Computed, _) | (_, Prov::Computed) => Prov::Computed,
                    _ => Prov::Unknown,
                };
                stack.push(out);
                last_cond_pc = Some(insn.pc);
            }
            0x03 => {
                // SUB
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                let out = match (a, c) {
                    (Prov::Const(x), Prov::Const(y)) => Prov::Const(x.wrapping_sub(y)),
                    (Prov::Unknown, Prov::Unknown) => Prov::Unknown,
                    _ => Prov::Computed,
                };
                stack.push(out);
                last_cond_pc = Some(insn.pc);
            }
            0x04 | 0x05 | 0x06 | 0x07 | 0x0a => {
                // DIV/SDIV/MOD/SMOD/EXP
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                let out = match (a, c) {
                    (Prov::Const(x), Prov::Const(y)) => {
                        let v = match b {
                            0x04 | 0x05 => x.checked_div(y).unwrap_or(0),
                            0x06 | 0x07 => x.checked_rem(y).unwrap_or(0),
                            _ => x.wrapping_pow(y as u32),
                        };
                        Prov::Const(v)
                    }
                    (Prov::Unknown, Prov::Unknown) => Prov::Unknown,
                    _ => Prov::Computed,
                };
                stack.push(out);
            }
            0x10..=0x14 => {
                // LT/GT/SLT/SGT/EQ
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                let out = match (a, c) {
                    (Prov::Const(x), Prov::Const(y)) => {
                        let v = match b {
                            0x10 => x < y,
                            0x11 => x > y,
                            0x12 => (x as i64) < (y as i64),
                            0x13 => (x as i64) > (y as i64),
                            _ => x == y,
                        };
                        Prov::Const(u64::from(v))
                    }
                    _ => Prov::Unknown,
                };
                stack.push(out);
                last_cond_pc = Some(insn.pc);
            }
            0x16..=0x18 => {
                // AND / OR / XOR
                let a = pop_prov(&mut stack);
                let c = pop_prov(&mut stack);
                let out = match (a, c) {
                    (Prov::Const(x), Prov::Const(y)) => ProvenanceOps::bitwise(b, x, y),
                    (Prov::Calldata, _) | (_, Prov::Calldata) => Prov::Calldata,
                    (Prov::Computed, _) | (_, Prov::Computed) => Prov::Computed,
                    _ => Prov::Unknown,
                };
                stack.push(out);
                last_cond_pc = Some(insn.pc);
            }
            0x1b..=0x1d => {
                // SHL / SHR / SAR
                let shift = pop_prov(&mut stack);
                let value = pop_prov(&mut stack);
                let out = match (shift, value) {
                    (Prov::Const(s), Prov::Const(v)) => {
                        let v = if s >= 64 {
                            0
                        } else {
                            match b {
                                0x1b => v.wrapping_shl(s as u32),
                                0x1c => v.wrapping_shr(s as u32),
                                _ => ((v as i64).wrapping_shr(s as u32)) as u64,
                            }
                        };
                        Prov::Const(v)
                    }
                    (_, Prov::Calldata) => Prov::Calldata,
                    (_, Prov::Computed) => Prov::Computed,
                    _ => Prov::Unknown,
                };
                stack.push(out);
                last_cond_pc = Some(insn.pc);
            }
            0x56 | 0x57 => {
                let target = pop_prov(&mut stack);
                sim.jump_target = Some(target);
                sim.target_pc = match target {
                    Prov::Const(v) => usize::try_from(v).ok(),
                    _ => None,
                };
                if b == 0x56 {
                    sim.jump_cond_const = None;
                    sim.jump_cond_pc = None;
                } else {
                    let cond = pop_prov(&mut stack);
                    sim.jump_cond = Some(cond);
                    sim.jump_cond_const = match cond {
                        Prov::Const(v) => Some(v),
                        _ => None,
                    };
                    sim.jump_cond_pc = last_cond_pc;
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    pop_prov(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Prov::Unknown);
                }
            }
        }
        if stack.len() > 256 {
            let drain = stack.len() - 256;
            stack.drain(0..drain);
        }
    }
    sim
}

struct ProvenanceOps;

impl ProvenanceOps {
    fn bitwise(opcode: u8, x: u64, y: u64) -> Prov {
        let value = match opcode {
            0x16 => x & y,
            0x17 => x | y,
            _ => x ^ y,
        };
        Prov::Const(value)
    }
}

fn classify_jumps(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<JumpSite> {
    let call_continuations = detect_call_continuations(insns, &cfg.valid_jumpdests);
    let mut sites = Vec::new();

    for block in cfg.blocks.values() {
        let b_insns = &insns[block.insn_start..block.insn_end];
        let Some(last) = b_insns.last() else {
            continue;
        };
        if last.opcode.byte != 0x56 && last.opcode.byte != 0x57 {
            continue;
        }
        let conditional = last.opcode.byte == 0x57;
        let sim = simulate_block(b_insns);
        let target_prov = sim.jump_target.unwrap_or(Prov::Unknown);
        let resolved_target_pc = sim.target_pc.filter(|pc| cfg.valid_jumpdests.contains(pc));

        let kind = match target_prov {
            Prov::Const(_) => JumpKind::ConstantTarget,
            Prov::Calldata => JumpKind::CalldataControlledJump,
            Prov::Computed => JumpKind::ComputedJumpTable,
            Prov::Unknown => {
                if !conditional && is_return_continuation_block(b_insns, &call_continuations) {
                    JumpKind::ReturnContinuation
                } else {
                    JumpKind::UnresolvedDynamicJump
                }
            }
        };
        let risk = match kind {
            JumpKind::ConstantTarget => RiskLevel::Info,
            JumpKind::ReturnContinuation => RiskLevel::Info,
            JumpKind::ComputedJumpTable => RiskLevel::Low,
            JumpKind::UnresolvedDynamicJump => RiskLevel::Medium,
            JumpKind::CalldataControlledJump => RiskLevel::Critical,
        };
        sites.push(JumpSite {
            pc: last.pc,
            conditional,
            kind,
            risk,
            resolved_target_pc,
        });
    }

    sites.sort_by_key(|s| s.pc);
    sites
}

fn detect_call_continuations(
    insns: &[Instruction],
    valid_jumpdests: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for window in insns.windows(3) {
        if window[2].opcode.byte != 0x56
            || !window[0].opcode.is_push()
            || !window[1].opcode.is_push()
        {
            continue;
        }
        if let (Some(ret), Some(callee)) = (window[0].imm_as_u64(), window[1].imm_as_u64()) {
            let ret = usize::try_from(ret).ok();
            let callee = usize::try_from(callee).ok();
            if let (Some(ret), Some(callee)) = (ret, callee)
                && valid_jumpdests.contains(&callee)
                && valid_jumpdests.contains(&ret)
            {
                out.insert(ret);
            }
        }
    }
    out
}

fn is_return_continuation_block(
    b_insns: &[Instruction],
    call_continuations: &BTreeSet<usize>,
) -> bool {
    let Some(last_idx) = b_insns.len().checked_sub(1) else {
        return false;
    };
    // Classic `...; SWAPn; JUMP` epilogue convention.
    if last_idx > 0 && (0x90..=0x9f).contains(&b_insns[last_idx - 1].opcode.byte) {
        return true;
    }
    // A JUMPDEST-rooted block ending in a dynamic JUMP in a contract with call/return sites.
    !call_continuations.is_empty() && b_insns.first().is_some_and(|i| i.opcode.byte == 0x5b)
}

// ---------------------------------------------------------------------------
// Dead-code ratio
// ---------------------------------------------------------------------------

fn compute_dead_code_bytes(
    insns: &[Instruction],
    exec_len: usize,
    opaque_map: &BTreeMap<usize, bool>,
    jump_sites: &[JumpSite],
) -> usize {
    if insns.is_empty() {
        return 0;
    }
    let pc_to_idx: BTreeMap<usize, usize> = insns
        .iter()
        .enumerate()
        .map(|(idx, insn)| (insn.pc, idx))
        .collect();
    let site_by_pc: BTreeMap<usize, &JumpSite> = jump_sites.iter().map(|s| (s.pc, s)).collect();
    let all_jumpdest_idxs: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(_, insn)| insn.opcode.byte == 0x5b)
        .map(|(idx, _)| idx)
        .collect();

    let mut reachable = vec![false; insns.len()];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut all_jumpdest_enqueued = false;
    reachable[0] = true;
    queue.push_back(0);

    while let Some(idx) = queue.pop_front() {
        let insn = &insns[idx];
        let b = insn.opcode.byte;
        let fallthrough = idx + 1;

        match b {
            0x56 => {
                // JUMP
                let site = site_by_pc.get(&insn.pc).copied();
                match site {
                    Some(site) if site.kind == JumpKind::ConstantTarget => {
                        if let Some(target) =
                            site.resolved_target_pc.and_then(|pc| pc_to_idx.get(&pc))
                            && !reachable[*target]
                        {
                            reachable[*target] = true;
                            queue.push_back(*target);
                        }
                    }
                    Some(site) if site.kind == JumpKind::ReturnContinuation => {
                        if !all_jumpdest_enqueued {
                            all_jumpdest_enqueued = true;
                            for &jd in &all_jumpdest_idxs {
                                if !reachable[jd] {
                                    reachable[jd] = true;
                                    queue.push_back(jd);
                                }
                            }
                        }
                    }
                    _ => {
                        if !all_jumpdest_enqueued {
                            all_jumpdest_enqueued = true;
                            for &jd in &all_jumpdest_idxs {
                                if !reachable[jd] {
                                    reachable[jd] = true;
                                    queue.push_back(jd);
                                }
                            }
                        }
                    }
                }
            }
            0x57 => {
                // JUMPI
                if let Some(&always_taken) = opaque_map.get(&insn.pc) {
                    if always_taken {
                        if let Some(site) = site_by_pc.get(&insn.pc)
                            && let Some(target) =
                                site.resolved_target_pc.and_then(|pc| pc_to_idx.get(&pc))
                            && !reachable[*target]
                        {
                            reachable[*target] = true;
                            queue.push_back(*target);
                        }
                    } else if fallthrough < insns.len() && !reachable[fallthrough] {
                        reachable[fallthrough] = true;
                        queue.push_back(fallthrough);
                    }
                    continue;
                }
                if let Some(site) = site_by_pc.get(&insn.pc) {
                    match site.kind {
                        JumpKind::ConstantTarget => {
                            if let Some(target) =
                                site.resolved_target_pc.and_then(|pc| pc_to_idx.get(&pc))
                                && !reachable[*target]
                            {
                                reachable[*target] = true;
                                queue.push_back(*target);
                            }
                        }
                        JumpKind::ReturnContinuation => {
                            if !all_jumpdest_enqueued {
                                all_jumpdest_enqueued = true;
                                for &jd in &all_jumpdest_idxs {
                                    if !reachable[jd] {
                                        reachable[jd] = true;
                                        queue.push_back(jd);
                                    }
                                }
                            }
                        }
                        _ => {
                            if !all_jumpdest_enqueued {
                                all_jumpdest_enqueued = true;
                                for &jd in &all_jumpdest_idxs {
                                    if !reachable[jd] {
                                        reachable[jd] = true;
                                        queue.push_back(jd);
                                    }
                                }
                            }
                        }
                    }
                }
                if fallthrough < insns.len() && !reachable[fallthrough] {
                    reachable[fallthrough] = true;
                    queue.push_back(fallthrough);
                }
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ if insn.opcode.is_terminator => {}
            _ => {
                if fallthrough < insns.len() && !reachable[fallthrough] {
                    reachable[fallthrough] = true;
                    queue.push_back(fallthrough);
                }
            }
        }
    }

    let mut dead = 0usize;
    for (idx, insn) in insns.iter().enumerate() {
        if reachable[idx] {
            continue;
        }
        let start = insn.pc;
        let end = insns.get(idx + 1).map(|i| i.pc).unwrap_or(exec_len);
        dead += end.saturating_sub(start);
    }
    dead
}

// ---------------------------------------------------------------------------
// Metamorphic / anti-contract / self-introspection detectors
// ---------------------------------------------------------------------------

fn detect_metamorphic(insns: &[Instruction]) -> MetamorphicReport {
    let selfdestruct_pcs: Vec<usize> = insns
        .iter()
        .filter(|i| i.opcode.byte == 0xff)
        .map(|i| i.pc)
        .collect();
    let create2_pcs: Vec<usize> = insns
        .iter()
        .filter(|i| i.opcode.byte == 0xf5)
        .map(|i| i.pc)
        .collect();

    let mut embedded_selfdestruct_initcode = false;
    for insn in insns {
        if !insn.opcode.is_push() || insn.immediate.len() < 4 {
            continue;
        }
        let child = disassemble(&insn.immediate);
        if child.iter().any(|ci| ci.opcode.byte == 0xff) {
            embedded_selfdestruct_initcode = true;
            break;
        }
    }

    let has_selfdestruct = !selfdestruct_pcs.is_empty();
    let has_create2 = !create2_pcs.is_empty();
    let risk = if has_create2 && (has_selfdestruct || embedded_selfdestruct_initcode) {
        MetamorphicRisk::High
    } else if has_selfdestruct || embedded_selfdestruct_initcode {
        MetamorphicRisk::Medium
    } else {
        MetamorphicRisk::None
    };

    MetamorphicReport {
        risk,
        has_selfdestruct,
        has_create2,
        embedded_selfdestruct_initcode,
        selfdestruct_pcs,
        create2_pcs,
    }
}

fn detect_anti_contract_eoa_checks(insns: &[Instruction]) -> Vec<AntiContractEoaCheck> {
    let mut hits = Vec::new();
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte == 0x3b {
            // EXTCODESIZE
            let caller_nearby = insns[idx.saturating_sub(4)..idx]
                .iter()
                .any(|i| i.opcode.byte == 0x33);
            let zero_compare_after = insns.get(idx + 1).is_some_and(|i| i.opcode.byte == 0x15)
                || (insns
                    .get(idx + 1)
                    .is_some_and(|i| i.opcode.is_push() && i.imm_as_u64() == Some(0))
                    && insns.get(idx + 2).is_some_and(|i| i.opcode.byte == 0x14));
            if caller_nearby && zero_compare_after {
                hits.push(AntiContractEoaCheck {
                    pc: insn.pc,
                    kind: AntiContractKind::ExtcodesizeCallerZero,
                    risk: RiskLevel::Info,
                    bypassable_in_constructor: true,
                });
            }
        } else if insn.opcode.byte == 0x14 {
            // EQ comparing ORIGIN and CALLER within a short window.
            let window = &insns[idx.saturating_sub(4)..idx];
            let has_origin = window.iter().any(|i| i.opcode.byte == 0x32);
            let has_caller = window.iter().any(|i| i.opcode.byte == 0x33);
            if has_origin && has_caller {
                hits.push(AntiContractEoaCheck {
                    pc: insn.pc,
                    kind: AntiContractKind::OriginEqualsCaller,
                    risk: RiskLevel::Info,
                    bypassable_in_constructor: true,
                });
            }
        }
    }
    hits
}

fn detect_self_code_introspection(insns: &[Instruction]) -> Vec<SelfCodeIntrospectionHit> {
    let mut hits = Vec::new();
    for (idx, insn) in insns.iter().enumerate() {
        match insn.opcode.byte {
            0x38 => hits.push(SelfCodeIntrospectionHit {
                pc: insn.pc,
                kind: SelfCodeKind::Codesize,
                risk: RiskLevel::Info,
            }),
            0x39 => hits.push(SelfCodeIntrospectionHit {
                pc: insn.pc,
                kind: SelfCodeKind::Codecopy,
                risk: RiskLevel::Info,
            }),
            0x3f => {
                let address_nearby = insns[idx.saturating_sub(4)..idx]
                    .iter()
                    .any(|i| i.opcode.byte == 0x30);
                if address_nearby {
                    hits.push(SelfCodeIntrospectionHit {
                        pc: insn.pc,
                        kind: SelfCodeKind::ExtcodehashAddress,
                        risk: RiskLevel::Info,
                    });
                }
            }
            _ => {}
        }
    }
    hits
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn metadata_trailer() -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22];
    cbor.extend_from_slice(&[0x12; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn clean_erc20_runtime() -> Vec<u8> {
    // Hand-assembled minimal dispatcher: totalSupply() + transfer(address,uint256) + revert fallback.
    let mut code = Vec::new();
    code.extend_from_slice(&[0x36, 0x60, 0x04, 0x10]); // CALLDATASIZE PUSH1 4 LT
    let revert_push_idx = code.len();
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <revert> JUMPI
    code.extend_from_slice(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]); // PUSH0 CALLDATALOAD PUSH1 0xe0 SHR
    code.extend_from_slice(&[0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14]); // DUP1 PUSH4 totalSupply EQ
    let total_push_idx = code.len();
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <totalSupply> JUMPI
    code.extend_from_slice(&[0x80, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14]); // DUP1 PUSH4 transfer EQ
    let transfer_push_idx = code.len();
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <transfer> JUMPI
    let default_revert_idx = code.len();
    code.extend_from_slice(&[0x60, 0x00, 0x56]); // PUSH1 <revert> JUMP

    let total_supply_pc = code.len();
    code.extend_from_slice(&[0x5b, 0x5f, 0x54, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    let transfer_pc = code.len();
    code.extend_from_slice(&[0x5b, 0x33, 0x5f, 0x55, 0x00]);
    let revert_pc = code.len();
    code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xfd]);

    code[revert_push_idx + 1] = revert_pc as u8;
    code[total_push_idx + 1] = total_supply_pc as u8;
    code[transfer_push_idx + 1] = transfer_pc as u8;
    code[default_revert_idx + 1] = revert_pc as u8;
    code
}

#[test]
fn detects_const_true_opaque_predicate_and_dead_decoys() {
    let mut code = vec![0x60, 0x01]; // PUSH1 1 (always-true condition)
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <target> JUMPI
    code.push(0xfe); // junk INVALID
    code.push(0x7f); // truncated/garbage PUSH32 decoy
    code.extend_from_slice(&[0xaa; 32]);
    let target = code.len();
    code[3] = target as u8;
    code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST STOP

    let report = analyze_obfuscation(&code);
    assert_eq!(report.opaque_predicates.len(), 1);
    let hit = &report.opaque_predicates[0];
    assert_eq!(hit.kind, OpaquePredicateKind::ConstAlwaysTaken);
    assert!(hit.always_taken);
    assert!(report.dead_code_bytes >= 34);
    assert!(report.dead_code_ratio > 0.5);
    assert!(report.jumps.constant_target >= 1);
}

#[test]
fn detects_literal_push1_cond_and_never_taken_opaque_predicates() {
    let always = [0x60, 0x01, 0x57, 0x00];
    let never = [0x60, 0x00, 0x57, 0x00];

    let always_report = analyze_obfuscation(&always);
    assert!(
        always_report
            .opaque_predicates
            .iter()
            .any(|h| h.kind == OpaquePredicateKind::ConstAlwaysTaken && h.always_taken)
    );

    let never_report = analyze_obfuscation(&never);
    assert!(
        never_report
            .opaque_predicates
            .iter()
            .any(|h| { h.kind == OpaquePredicateKind::ConstNeverTaken && !h.always_taken })
    );
    assert!(never_report.dead_code_bytes <= never_report.exec_len);
}

#[test]
fn detects_dup_xor_iszero_opaque_predicate_and_decoy_bytes() {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x42]); // PUSH1 0x42
    code.extend_from_slice(&[0x80, 0x18, 0x15]); // DUP1 XOR ISZERO
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <target> JUMPI
    code.push(0xfe);
    code.push(0x7f);
    code.extend_from_slice(&[0xff; 32]);
    let target = code.len();
    code[8] = target as u8;
    code.extend_from_slice(&[0x5b, 0x00]);

    let report = analyze_obfuscation(&code);
    let hit = report
        .opaque_predicates
        .iter()
        .find(|h| h.kind == OpaquePredicateKind::SelfXorIsZero)
        .expect("DUP1 XOR ISZERO should be detected");
    assert!(hit.always_taken);
    assert!(report.dead_code_bytes >= 34);
}

#[test]
fn detects_nop_sled_variants() {
    let mut code = Vec::new();
    // Three PUSH+POP pairs of different widths.
    code.extend_from_slice(&[0x60, 0x00, 0x50]);
    code.extend_from_slice(&[0x61, 0x12, 0x34, 0x50]);
    code.extend_from_slice(&[0x5f, 0x50]);
    // NOT NOT and SWAP1 SWAP1 and SWAP2 SWAP2.
    code.extend_from_slice(&[0x19, 0x19]);
    code.extend_from_slice(&[0x90, 0x90]);
    code.extend_from_slice(&[0x91, 0x91]);

    let report = analyze_obfuscation(&code);
    let count_kind = |kind: NopSledKind| report.nop_sleds.iter().filter(|h| h.kind == kind).count();
    assert_eq!(count_kind(NopSledKind::PushPop), 3);
    assert_eq!(count_kind(NopSledKind::NotNot), 1);
    assert_eq!(count_kind(NopSledKind::SwapSelf), 2);
    assert_eq!(report.nop_sleds.len(), 6);
    assert!(report.score >= 0.20);
    assert_ne!(report.verdict, Verdict::Normal);
}

#[test]
fn classifies_constant_target_jump() {
    let code = [0x60, 0x03, 0x56, 0x5b, 0x00];
    let report = analyze_obfuscation(&code);
    assert_eq!(report.jump_sites.len(), 1);
    let site = &report.jump_sites[0];
    assert_eq!(site.kind, JumpKind::ConstantTarget);
    assert_eq!(site.risk, RiskLevel::Info);
    assert_eq!(site.resolved_target_pc, Some(3));
    assert_eq!(report.jumps.constant_target, 1);
}

#[test]
fn classifies_return_continuation_jump() {
    // 0x00 PUSH1 0x08; 0x02 PUSH1 0x05; 0x04 JUMP;
    // 0x05 JUMPDEST; 0x06 SWAP1; 0x07 JUMP; 0x08 JUMPDEST; 0x09 STOP
    let code = [0x60, 0x08, 0x60, 0x05, 0x56, 0x5b, 0x90, 0x56, 0x5b, 0x00];
    let report = analyze_obfuscation(&code);
    let call = report
        .jump_sites
        .iter()
        .find(|s| s.pc == 4)
        .expect("call-site jump");
    assert_eq!(call.kind, JumpKind::ConstantTarget);
    assert_eq!(call.resolved_target_pc, Some(5));
    let ret = report
        .jump_sites
        .iter()
        .find(|s| s.pc == 7)
        .expect("return jump");
    assert_eq!(ret.kind, JumpKind::ReturnContinuation);
    assert_eq!(report.jumps.return_continuation, 1);
}

#[test]
fn classifies_computed_jump_table() {
    // CALLDATALOAD index * 32 + base table
    let mut code = vec![0x5f, 0x35, 0x60, 0x20, 0x02, 0x60, 0x20, 0x01, 0x56];
    let target = code.len();
    code.extend_from_slice(&[0x5b, 0x00]);
    let _ = target;
    let report = analyze_obfuscation(&code);
    let site = report
        .jump_sites
        .iter()
        .find(|s| s.pc == 8)
        .expect("computed jump site");
    assert_eq!(site.kind, JumpKind::ComputedJumpTable);
    assert_eq!(site.risk, RiskLevel::Low);

    // MLOAD-based jump table
    let mload_code = [0x5f, 0x51, 0x56, 0x5b, 0x00];
    let mload_report = analyze_obfuscation(&mload_code);
    assert_eq!(mload_report.jump_sites[0].kind, JumpKind::ComputedJumpTable);
    assert_eq!(mload_report.jumps.computed_jump_table, 1);
}

#[test]
fn classifies_calldata_controlled_jump_as_critical() {
    let code = [0x5f, 0x35, 0x56, 0x5b, 0x00];
    let report = analyze_obfuscation(&code);
    let site = &report.jump_sites[0];
    assert_eq!(site.kind, JumpKind::CalldataControlledJump);
    assert_eq!(site.risk, RiskLevel::Critical);
    assert_eq!(report.jumps.calldata_controlled, 1);
    assert_eq!(report.verdict, Verdict::AdversarialOrMetamorphic);
    assert!(report.score >= 0.35);
}

#[test]
fn classifies_unresolved_dynamic_jump() {
    // TIMESTAMP produces an untainted unknown stack word, then JUMP.
    let code = [0x42, 0x56, 0x00];
    let report = analyze_obfuscation(&code);
    let site = &report.jump_sites[0];
    assert_eq!(site.kind, JumpKind::UnresolvedDynamicJump);
    assert_eq!(site.risk, RiskLevel::Medium);
    assert_eq!(report.jumps.unresolved_dynamic, 1);
    assert_eq!(site.resolved_target_pc, None);
}

#[test]
fn detects_create2_selfdestruct_factory_metamorphic_risk() {
    let mut code = Vec::new();
    code.push(0x7f); // PUSH32 embedded child initcode
    let mut initcode = vec![0x33, 0xff]; // CALLER; SELFDESTRUCT
    initcode.resize(32, 0x00);
    code.extend_from_slice(&initcode);
    code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0xf5, 0x00]); // CREATE2; STOP

    let report = analyze_obfuscation(&code);
    assert_eq!(report.metamorphic.risk, MetamorphicRisk::High);
    assert!(report.metamorphic.has_create2);
    assert!(report.metamorphic.embedded_selfdestruct_initcode);
    assert_eq!(report.metamorphic.create2_pcs.len(), 1);
    assert_eq!(report.verdict, Verdict::AdversarialOrMetamorphic);
}

#[test]
fn detects_standalone_selfdestruct_contract() {
    let code = [0x33, 0xff]; // CALLER; SELFDESTRUCT
    let report = analyze_obfuscation(&code);
    assert!(report.metamorphic.has_selfdestruct);
    assert!(!report.metamorphic.has_create2);
    assert_eq!(report.metamorphic.selfdestruct_pcs, vec![1]);
    assert_eq!(report.metamorphic.risk, MetamorphicRisk::Medium);
    assert!(report.score > 0.0);
}

#[test]
fn detects_extcodesize_caller_zero_and_origin_caller_checks() {
    let mut code = Vec::new();
    // EXTCODESIZE(CALLER) == 0
    code.extend_from_slice(&[0x33, 0x3b, 0x15, 0x00]);
    // ORIGIN == CALLER
    code.extend_from_slice(&[0x32, 0x33, 0x14, 0x00]);

    let report = analyze_obfuscation(&code);
    let ext = report
        .anti_contract_eoa_checks
        .iter()
        .find(|h| h.kind == AntiContractKind::ExtcodesizeCallerZero)
        .expect("EXTCODESIZE(CALLER)==0 check");
    assert!(ext.bypassable_in_constructor);
    assert_eq!(ext.risk, RiskLevel::Info);
    let origin = report
        .anti_contract_eoa_checks
        .iter()
        .find(|h| h.kind == AntiContractKind::OriginEqualsCaller)
        .expect("ORIGIN==CALLER check");
    assert!(origin.bypassable_in_constructor);
    assert_eq!(origin.risk, RiskLevel::Info);
    assert_eq!(report.anti_contract_eoa_checks.len(), 2);
}

#[test]
fn detects_self_code_introspection_patterns() {
    let mut code = Vec::new();
    code.push(0x38); // CODESIZE
    code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x39]); // CODECOPY
    code.extend_from_slice(&[0x30, 0x3f]); // ADDRESS EXTCODEHASH
    code.push(0x00);

    let report = analyze_obfuscation(&code);
    let kinds: Vec<SelfCodeKind> = report
        .self_code_introspection
        .iter()
        .map(|h| h.kind)
        .collect();
    assert!(kinds.contains(&SelfCodeKind::Codesize));
    assert!(kinds.contains(&SelfCodeKind::Codecopy));
    assert!(kinds.contains(&SelfCodeKind::ExtcodehashAddress));
    assert!(
        report
            .self_code_introspection
            .iter()
            .all(|h| h.risk == RiskLevel::Info)
    );
}

#[test]
fn clean_erc20_with_cbor_metadata_is_normal_and_excludes_metadata() {
    let mut raw = clean_erc20_runtime();
    let exec_len = raw.len();
    let trailer = metadata_trailer();
    let trailer_len = trailer.len();
    raw.extend_from_slice(&trailer);

    let report = analyze_obfuscation(&raw);
    assert_eq!(report.raw_len, raw.len());
    assert_eq!(report.exec_len, exec_len);
    assert_eq!(report.metadata_bytes, trailer_len);
    assert_eq!(report.dead_code_bytes, 0);
    assert_eq!(report.dead_code_ratio, 0.0);
    assert!(report.opaque_predicates.is_empty());
    assert!(report.nop_sleds.is_empty());
    assert!(report.anti_contract_eoa_checks.is_empty());
    assert!(report.self_code_introspection.is_empty());
    assert_eq!(report.metamorphic.risk, MetamorphicRisk::None);
    assert_eq!(report.verdict, Verdict::Normal);
    assert!(report.score < 0.2);
    assert_eq!(report.score, 0.0);
}

#[test]
fn empty_bytecode_is_normal_and_zeroed() {
    let report = analyze_obfuscation(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.exec_len, 0);
    assert_eq!(report.instruction_count, 0);
    assert_eq!(report.dead_code_bytes, 0);
    assert_eq!(report.dead_code_ratio, 0.0);
    assert_eq!(report.score, 0.0);
    assert_eq!(report.verdict, Verdict::Normal);
    assert_eq!(report.jumps.total_sites, 0);
    let json = report_to_json(&report);
    assert!(json.contains("\"verdict\":\"normal\""));
}

#[test]
fn handles_truncated_push_and_malformed_bytecode_without_panic() {
    let truncated_push = [0x7f, 0xaa, 0xbb]; // PUSH32 with only 2 immediate bytes
    let report = analyze_obfuscation(&truncated_push);
    assert_eq!(report.exec_len, 3);
    assert_eq!(report.dead_code_bytes, 0);
    assert!(report.score.is_finite());
    assert!((0.0..=1.0).contains(&report.score));

    let randomish = [0xfe, 0x5b, 0x60, 0x99, 0x56, 0x57, 0x15];
    let r2 = analyze_obfuscation(&randomish);
    assert!((0.0..=1.0).contains(&r2.score));
}

#[test]
fn handles_24kib_adversarial_bytecode_bounded() {
    let mut code = Vec::with_capacity(24 * 1024);
    let chunk: [u8; 14] = [
        0x5f, 0x35, 0x56, // calldata-controlled jump
        0x60, 0x00, 0x50, // PUSH1 0 POP
        0x19, 0x19, // NOT NOT
        0x90, 0x90, // SWAP1 SWAP1
        0x60, 0x01, 0x57, // PUSH1 1 JUMPI
        0xfe, // junk
    ];
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&chunk);
    }
    code.truncate(24 * 1024);

    let start = std::time::Instant::now();
    let report = analyze_obfuscation(&code);
    let elapsed = start.elapsed();

    assert_eq!(report.raw_len, 24 * 1024);
    assert_eq!(report.exec_len, 24 * 1024);
    assert!(report.jumps.calldata_controlled > 100);
    assert!(report.opaque_predicates.len() > 100);
    assert!(report.nop_sleds.len() > 100);
    assert!(report.dead_code_ratio > 0.0);
    assert!((0.0..=1.0).contains(&report.score));
    assert!(report.score == report.score); // finite, not NaN
    assert_eq!(report.verdict, Verdict::AdversarialOrMetamorphic);
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "analysis should stay bounded, took {elapsed:?}"
    );
}

#[test]
fn json_report_is_deterministic() {
    let mut code = clean_erc20_runtime();
    code.extend_from_slice(&[0x5f, 0x35, 0x56]); // appended critical jump
    code.extend_from_slice(&metadata_trailer());

    let a = analyze_obfuscation(&code);
    let b = analyze_obfuscation(&code);
    assert_eq!(a, b);
    let json_a = report_to_json(&a);
    let json_b = report_to_json(&b);
    assert_eq!(json_a, json_b);

    let value: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON");
    assert_eq!(value["raw_len"].as_u64(), Some(code.len() as u64));
    assert!(value["score"].is_number());
    assert!(value["verdict"].is_string());
    assert!(value["jumps"]["total_sites"].is_number());
    assert!(value["jump_sites"].is_array());
    assert!(value["opaque_predicates"].is_array());
    // Same report has stable key order when serialized repeatedly.
    assert_eq!(report_to_json(&a), report_to_json(&b));
}

#[test]
fn combined_obfuscation_scores_heavy_or_adversarial() {
    let mut code = Vec::new();
    // Opaque predicate hiding dead junk.
    code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x57]);
    code.push(0xfe);
    code.push(0x7f);
    code.extend_from_slice(&[0xaa; 32]);
    let target = code.len();
    code[3] = target as u8;
    code.extend_from_slice(&[0x5b]);
    // Many NOP sleds.
    for _ in 0..20 {
        code.extend_from_slice(&[0x60, 0x00, 0x50, 0x19, 0x19, 0x90, 0x90]);
    }
    code.push(0x00);

    let report = analyze_obfuscation(&code);
    assert!(!report.opaque_predicates.is_empty());
    assert!(report.nop_sleds.len() >= 40);
    assert!(report.dead_code_bytes >= 34);
    assert!((0.0..=1.0).contains(&report.score));
    assert!(report.score >= 0.50);
    assert!(matches!(
        report.verdict,
        Verdict::HeavilyObfuscated | Verdict::AdversarialOrMetamorphic
    ));
}
