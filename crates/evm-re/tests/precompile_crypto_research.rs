//! Stage-3 research prototype: EVM precompile, ZK-verifier and precompile-call
//! security analyzer.
//!
//! The module is deliberately self-contained in the integration-test target so it
//! does not collide with library work in other streams. It reuses the public
//! disassembler, CFG and keccak helpers from `evm-re`.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_CONTINUATION_BLOCKS: usize = 48;
const MAX_CONTINUATION_DEPTH: usize = 24;

const BN254_R_HEX: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
const BN254_Q_HEX: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";

/// Candidate verifier signatures used to recognise `verifyProof` / `verify`
/// selectors in dispatcher or constant pushes.
const VERIFY_SIGNATURES: &[&str] = &[
    "verify(bytes)",
    "verify(bytes,uint256[])",
    "verify(uint256[2],uint256[3][2],uint256[2][2],uint256[3][2])",
    "verifyProof(bytes)",
    "verifyProof(bytes,uint256[])",
    "verifyProof(uint256[])",
    "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[])",
    "verifyProof(uint256[2],uint256[3][2],uint256[2][2],uint256[3][2])",
    "verifyProof(uint256[8],uint256[4])",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrecompileSpec {
    address: u64,
    name: &'static str,
    high_risk: bool,
    pairing: bool,
}

const PRECOMPILES: &[PrecompileSpec] = &[
    PrecompileSpec {
        address: 0x01,
        name: "ecrecover",
        high_risk: false,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x02,
        name: "sha256",
        high_risk: false,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x03,
        name: "ripemd160",
        high_risk: false,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x04,
        name: "identity",
        high_risk: false,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x05,
        name: "modexp",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x06,
        name: "ecAdd",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x07,
        name: "ecMul",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x08,
        name: "ecPairing",
        high_risk: true,
        pairing: true,
    },
    PrecompileSpec {
        address: 0x09,
        name: "blake2f",
        high_risk: false,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0a,
        name: "pointEvaluation",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0b,
        name: "bls12G1Add",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0c,
        name: "bls12G1Msm",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0d,
        name: "bls12G2Add",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0e,
        name: "bls12G2Msm",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0f,
        name: "bls12PairingCheck",
        high_risk: true,
        pairing: true,
    },
    PrecompileSpec {
        address: 0x10,
        name: "bls12MapFpToG1",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x11,
        name: "bls12MapFp2ToG2",
        high_risk: true,
        pairing: false,
    },
    PrecompileSpec {
        address: 0x0100,
        name: "p256verify",
        high_risk: true,
        pairing: false,
    },
];

fn lookup_precompile(address: u64) -> Option<&'static PrecompileSpec> {
    PRECOMPILES.iter().find(|spec| spec.address == address)
}

fn selector_hex(address: u64) -> String {
    if address <= 0xff {
        format!("0x{address:02x}")
    } else {
        format!("0x{address:04x}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecompileCallSite {
    pub pc: usize,
    pub selector: String,
    pub precompile: String,
    pub call_kind: String,
    pub return_status_checked: bool,
    pub output_word_checked: bool,
    pub ret_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityFinding {
    pub rule: String,
    pub severity: Severity,
    pub pc: usize,
    pub selector: String,
    pub precompile: String,
    pub call_kind: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProfile {
    pub profiles: Vec<String>,
    pub zk_snark_bn254: bool,
    pub bn254_ec_add: bool,
    pub bn254_ec_mul: bool,
    pub bn254_ec_pairing: bool,
    pub bn254_scalar_field_r: bool,
    pub bn254_base_field_q: bool,
    pub verify_selectors: Vec<String>,
    pub eip4844_kzg: bool,
    pub blobhash: bool,
    pub bls12_381: bool,
    pub p256_verifier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecompileCryptoReport {
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub precompile_calls: Vec<PrecompileCallSite>,
    pub profile: CryptoProfile,
    pub findings: Vec<SecurityFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const(u64),
    Unknown,
    Status {
        call_pc: usize,
        negated: bool,
    },
    OutputWord {
        mload_pc: usize,
        offset: Option<u64>,
    },
}

impl Val {
    fn as_const(&self) -> Option<u64> {
        match self {
            Val::Const(v) => Some(*v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct RawCall {
    block_start_pc: usize,
    pc: usize,
    address: u64,
    kind: &'static str,
    ret_offset: Option<u64>,
    status_checked: bool,
}

#[derive(Debug, Clone)]
struct MloadEvent {
    pc: usize,
    offset: Option<u64>,
    checked: bool,
}

#[derive(Debug, Clone, Default)]
struct BlockEffects {
    calls: Vec<RawCall>,
    mloads: Vec<MloadEvent>,
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn mark_mload_checked(mloads: &mut [MloadEvent], mload_pc: usize) {
    if let Some(ev) = mloads.iter_mut().find(|ev| ev.pc == mload_pc) {
        ev.checked = true;
    }
}

fn fold_binop(op: u8, a: Val, b: Val) -> Val {
    let (Val::Const(x), Val::Const(y)) = (a, b) else {
        return Val::Unknown;
    };
    let out = match op {
        0x01 => x.wrapping_add(y),
        0x02 => x.wrapping_mul(y),
        0x03 => x.wrapping_sub(y),
        0x04 => x.checked_div(y).unwrap_or(0),
        0x06 => x.checked_rem(y).unwrap_or(0),
        0x10 => u64::from(x < y),
        0x11 => u64::from(x > y),
        0x14 => u64::from(x == y),
        0x16 => x & y,
        0x17 => x | y,
        0x18 => x ^ y,
        0x1b => {
            if x < 64 {
                y.wrapping_shl(x as u32)
            } else {
                0
            }
        }
        0x1c => {
            if x < 64 {
                y.wrapping_shr(x as u32)
            } else {
                0
            }
        }
        _ => return Val::Unknown,
    };
    Val::Const(out)
}

fn simulate_block(
    insns: &[Instruction],
    start_idx: usize,
    end_idx: usize,
    block_start_pc: usize,
) -> BlockEffects {
    let mut stack: Vec<Val> = Vec::new();
    let mut calls: Vec<RawCall> = Vec::new();
    let mut mloads: Vec<MloadEvent> = Vec::new();

    for insn in &insns[start_idx..end_idx] {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Val::Const(0)),
            0x60..=0x7f => match insn.imm_as_u64() {
                Some(v) => stack.push(Val::Const(v)),
                None => stack.push(Val::Unknown),
            },
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut stack);
            }
            0x15 => {
                let v = pop_val(&mut stack);
                let out = match v {
                    Val::Status { call_pc, negated } => Val::Status {
                        call_pc,
                        negated: !negated,
                    },
                    Val::OutputWord { mload_pc, offset } => Val::OutputWord { mload_pc, offset },
                    Val::Const(c) => Val::Const(u64::from(c == 0)),
                    Val::Unknown => Val::Unknown,
                };
                stack.push(out);
            }
            0x14 => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                let out = match (&a, &b_val) {
                    (
                        Val::OutputWord {
                            mload_pc, offset, ..
                        },
                        _,
                    )
                    | (
                        _,
                        Val::OutputWord {
                            mload_pc, offset, ..
                        },
                    ) => {
                        mark_mload_checked(&mut mloads, *mload_pc);
                        Val::OutputWord {
                            mload_pc: *mload_pc,
                            offset: *offset,
                        }
                    }
                    (Val::Status { call_pc, negated }, Val::Const(_))
                    | (Val::Const(_), Val::Status { call_pc, negated }) => Val::Status {
                        call_pc: *call_pc,
                        negated: *negated,
                    },
                    (Val::Const(x), Val::Const(y)) => Val::Const(u64::from(x == y)),
                    _ => Val::Unknown,
                };
                stack.push(out);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                stack.push(fold_binop(b, a, b_val));
            }
            0x08 | 0x09 => {
                let _ = pop_val(&mut stack);
                let _ = pop_val(&mut stack);
                let _ = pop_val(&mut stack);
                stack.push(Val::Unknown);
            }
            0x19 => {
                let v = pop_val(&mut stack);
                match v {
                    Val::Const(c) => stack.push(Val::Const(!c)),
                    _ => stack.push(Val::Unknown),
                }
            }
            0x51 => {
                let off = pop_val(&mut stack);
                let off_const = off.as_const();
                mloads.push(MloadEvent {
                    pc: insn.pc,
                    offset: off_const,
                    checked: false,
                });
                stack.push(Val::OutputWord {
                    mload_pc: insn.pc,
                    offset: off_const,
                });
            }
            0x52 => {
                // MSTORE(offset, value): returning the loaded pairing word from a
                // view function (MSTORE(0, MLOAD(retOffset)); RETURN(0, 32)) uses
                // the output even without an explicit EQ/JUMPI comparison.
                let _offset = pop_val(&mut stack);
                let value = pop_val(&mut stack);
                if let Val::OutputWord { mload_pc, .. } = value {
                    mark_mload_checked(&mut mloads, mload_pc);
                }
            }
            0x56 => {
                let _ = pop_val(&mut stack);
            }
            0x57 => {
                let _dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                match cond {
                    Val::Status { call_pc, negated } => {
                        // A status check must branch on ISZERO(status) (failure)
                        // rather than on the raw success flag. Branching directly
                        // on status inverts the check and must not be certified.
                        if negated && let Some(call) = calls.iter_mut().find(|c| c.pc == call_pc) {
                            call.status_checked = true;
                        }
                    }
                    Val::OutputWord { mload_pc, .. } => {
                        mark_mload_checked(&mut mloads, mload_pc);
                    }
                    _ => {}
                }
            }
            0xf1 | 0xfa => {
                let kind = if b == 0xf1 { "CALL" } else { "STATICCALL" };
                let _gas = pop_val(&mut stack);
                let addr_val = pop_val(&mut stack);
                if b == 0xf1 {
                    let _value = pop_val(&mut stack);
                }
                let _args_offset = pop_val(&mut stack);
                let _args_size = pop_val(&mut stack);
                let ret_offset = pop_val(&mut stack);
                let _ret_size = pop_val(&mut stack);

                let mut known_precompile = false;
                if let Some(address) = addr_val.as_const()
                    && lookup_precompile(address).is_some()
                {
                    known_precompile = true;
                    calls.push(RawCall {
                        block_start_pc,
                        pc: insn.pc,
                        address,
                        kind,
                        ret_offset: ret_offset.as_const(),
                        status_checked: false,
                    });
                }
                if known_precompile {
                    stack.push(Val::Status {
                        call_pc: insn.pc,
                        negated: false,
                    });
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0xf2 | 0xf4 => {
                // CALLCODE/DELEGATECALL to a precompile are not CALL/STATICCALL
                // call-sites and must not be misclassified as static precompile
                // calls.
                for _ in 0..insn.opcode.inputs {
                    let _ = stack.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Val::Unknown);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = stack.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Val::Unknown);
                }
            }
        }
    }

    BlockEffects { calls, mloads }
}

fn offset_matches(found: Option<u64>, wanted: Option<u64>) -> bool {
    match (found, wanted) {
        (Some(a), Some(b)) => a == b,
        (_, None) => found.is_some(),
        _ => false,
    }
}

fn check_output_word(
    cfg: &ControlFlowGraph,
    effects: &BTreeMap<usize, BlockEffects>,
    call: &RawCall,
) -> bool {
    if let Some(eff) = effects.get(&call.block_start_pc)
        && eff
            .mloads
            .iter()
            .any(|ev| ev.pc > call.pc && ev.checked && offset_matches(ev.offset, call.ret_offset))
    {
        return true;
    }

    let Some(block) = cfg.blocks.get(&call.block_start_pc) else {
        return false;
    };
    let mut visited = BTreeSet::new();
    visited.insert(call.block_start_pc);
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    for edge in &block.edges {
        queue.push_back((edge.target_pc, 0));
    }

    while let Some((pc, depth)) = queue.pop_front() {
        if visited.len() >= MAX_CONTINUATION_BLOCKS {
            break;
        }
        if !visited.insert(pc) {
            continue;
        }
        if let Some(eff) = effects.get(&pc)
            && eff
                .mloads
                .iter()
                .any(|ev| ev.checked && offset_matches(ev.offset, call.ret_offset))
        {
            return true;
        }
        if depth < MAX_CONTINUATION_DEPTH
            && let Some(next_block) = cfg.blocks.get(&pc)
        {
            for edge in &next_block.edges {
                queue.push_back((edge.target_pc, depth + 1));
            }
        }
    }
    false
}

fn word32_from_hex(hex_str: &str) -> [u8; 32] {
    let bytes = evm_re::decode_hex_bytecode(hex_str).expect("valid constant hex");
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256_hex(signature.as_bytes());
    let bytes = evm_re::decode_hex_bytecode(&hash[..10]).expect("valid selector hex");
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn selector_to_hex(selector: [u8; 4]) -> String {
    format!(
        "0x{:02x}{:02x}{:02x}{:02x}",
        selector[0], selector[1], selector[2], selector[3]
    )
}

fn call_site_for_report(
    raw: &RawCall,
    spec: &PrecompileSpec,
    output_checked: bool,
) -> PrecompileCallSite {
    PrecompileCallSite {
        pc: raw.pc,
        selector: selector_hex(raw.address),
        precompile: spec.name.to_string(),
        call_kind: raw.kind.to_string(),
        return_status_checked: raw.status_checked,
        output_word_checked: output_checked,
        ret_offset: raw.ret_offset,
    }
}

fn finding(
    rule: &str,
    severity: Severity,
    raw: &RawCall,
    spec: &PrecompileSpec,
    message: String,
) -> SecurityFinding {
    SecurityFinding {
        rule: rule.to_string(),
        severity,
        pc: raw.pc,
        selector: selector_hex(raw.address),
        precompile: spec.name.to_string(),
        call_kind: raw.kind.to_string(),
        message,
    }
}

/// Analyze raw runtime bytecode and return a deterministic precompile/ZK report.
pub fn analyze_precompile_crypto(raw_bytecode: &[u8]) -> PrecompileCryptoReport {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let exec_len = exec_slice.len();
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);

    let bn254_r = word32_from_hex(BN254_R_HEX);
    let bn254_q = word32_from_hex(BN254_Q_HEX);
    let candidate_selectors: BTreeSet<[u8; 4]> = VERIFY_SIGNATURES
        .iter()
        .map(|sig| selector_of(sig))
        .collect();

    let mut effects: BTreeMap<usize, BlockEffects> = BTreeMap::new();
    let mut has_blobhash = false;
    let mut has_bn254_r = false;
    let mut has_bn254_q = false;
    let mut verify_selectors: BTreeSet<String> = BTreeSet::new();

    for &block_pc in &reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.byte == 0x49 {
                has_blobhash = true;
            }
            if insn.opcode.is_push()
                && let Some(word) = insn.imm_as_word32()
            {
                if word == bn254_r {
                    has_bn254_r = true;
                }
                if word == bn254_q {
                    has_bn254_q = true;
                }
            }
            if (0x60..=0x63).contains(&insn.opcode.byte)
                && let Some(sel) = insn.imm_as_selector4()
                && candidate_selectors.contains(&sel)
            {
                verify_selectors.insert(selector_to_hex(sel));
            }
        }
        effects.insert(
            block_pc,
            simulate_block(&insns, block.insn_start, block.insn_end, block_pc),
        );
    }

    let mut precompile_calls = Vec::new();
    let mut findings = Vec::new();
    let mut matched_precompiles: BTreeSet<u64> = BTreeSet::new();

    for eff in effects.values() {
        for raw in &eff.calls {
            let Some(spec) = lookup_precompile(raw.address) else {
                continue;
            };
            matched_precompiles.insert(raw.address);
            let output_checked = check_output_word(&cfg, &effects, raw);
            precompile_calls.push(call_site_for_report(raw, spec, output_checked));

            if raw.kind == "CALL" {
                findings.push(finding(
                    "LegacyCallToPrecompile",
                    Severity::Info,
                    raw,
                    spec,
                    format!(
                        "{} uses CALL instead of STATICCALL for pure precompile {}",
                        raw.kind, spec.name
                    ),
                ));
            }
            if spec.high_risk && !raw.status_checked {
                findings.push(finding(
                    "UncheckedPrecompileReturn",
                    Severity::Critical,
                    raw,
                    spec,
                    format!(
                        "{} return status from {} ({}) is not checked before use",
                        raw.kind,
                        spec.name,
                        selector_hex(raw.address)
                    ),
                ));
            }
            if spec.pairing && raw.status_checked && !output_checked {
                findings.push(finding(
                    "MissingPairingOutputCheck",
                    Severity::High,
                    raw,
                    spec,
                    format!(
                        "{} to pairing precompile {} checks status but never checks MLOAD(retOffset) == 1",
                        raw.kind, spec.name
                    ),
                ));
            }
        }
    }

    precompile_calls.sort_by_key(|site| (site.pc, site.selector.clone()));
    findings.sort_by(|a, b| {
        (a.severity, a.pc, a.rule.as_str(), a.selector.as_str()).cmp(&(
            b.severity,
            b.pc,
            b.rule.as_str(),
            b.selector.as_str(),
        ))
    });

    let bn254_ec_add = matched_precompiles.contains(&0x06);
    let bn254_ec_mul = matched_precompiles.contains(&0x07);
    let bn254_ec_pairing = matched_precompiles.contains(&0x08);
    let bn254_precompile_any = bn254_ec_add || bn254_ec_mul || bn254_ec_pairing;
    let bn254_primes = has_bn254_r || has_bn254_q;
    let selectors_present = !verify_selectors.is_empty();
    let all_three_bn254 = bn254_ec_add && bn254_ec_mul && bn254_ec_pairing;
    let zk_snark_bn254 = all_three_bn254
        || (bn254_precompile_any && (bn254_primes || selectors_present))
        || (bn254_primes && selectors_present);
    let eip4844_kzg = matched_precompiles.contains(&0x0a);
    let bls12_381 = matched_precompiles
        .iter()
        .any(|address| (0x0b..=0x11).contains(address));
    let p256_verifier = matched_precompiles.contains(&0x0100);

    let mut profiles = Vec::new();
    if bls12_381 {
        profiles.push("bls12-381".to_string());
    }
    if eip4844_kzg {
        profiles.push("eip4844-kzg".to_string());
    }
    if p256_verifier {
        profiles.push("p256".to_string());
    }
    if zk_snark_bn254 {
        profiles.push("zk-snark-bn254".to_string());
    }
    profiles.sort();

    let profile = CryptoProfile {
        profiles,
        zk_snark_bn254,
        bn254_ec_add,
        bn254_ec_mul,
        bn254_ec_pairing,
        bn254_scalar_field_r: has_bn254_r,
        bn254_base_field_q: has_bn254_q,
        verify_selectors: verify_selectors.into_iter().collect(),
        eip4844_kzg,
        blobhash: has_blobhash,
        bls12_381,
        p256_verifier,
    };

    PrecompileCryptoReport {
        raw_len: raw_bytecode.len(),
        exec_len,
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        precompile_calls,
        profile,
        findings,
    }
}

fn report_json(report: &PrecompileCryptoReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize report")
}

// ---------------------------------------------------------------------------
// Tiny deterministic assembler for offline research fixtures
// ---------------------------------------------------------------------------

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

    fn op(&mut self, opcode: u8) {
        self.code.push(opcode);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.push1(0);
        } else if value <= 0xff {
            self.push1(value as u8);
        } else if value <= 0xffff {
            self.code.push(0x61);
            self.code.extend_from_slice(&(value as u16).to_be_bytes());
        } else {
            let bytes = value.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let width = 8 - first;
            self.code.push(0x5f + width as u8);
            self.code.extend_from_slice(&bytes[first..]);
        }
    }

    fn push32(&mut self, word: &[u8; 32]) {
        self.code.push(0x7f);
        self.code.extend_from_slice(word);
    }

    fn push4(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jumpdest(&mut self, label: &str) {
        let pc = self.code.len();
        self.labels.insert(label.to_string(), pc);
        self.code.push(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let be = (target as u16).to_be_bytes();
            self.code[pos] = be[0];
            self.code[pos + 1] = be[1];
        }
        self.code
    }
}

fn emit_call(
    asm: &mut Asm,
    legacy_call: bool,
    addr: u64,
    args_offset: u64,
    args_size: u64,
    ret_offset: u64,
    ret_size: u64,
) {
    asm.push_u64(ret_size);
    asm.push_u64(ret_offset);
    asm.push_u64(args_size);
    asm.push_u64(args_offset);
    if legacy_call {
        asm.push_u64(0);
    }
    asm.push_u64(addr);
    asm.op(0x5a); // GAS
    asm.op(if legacy_call { 0xf1 } else { 0xfa });
}

fn emit_staticcall(
    asm: &mut Asm,
    addr: u64,
    args_offset: u64,
    args_size: u64,
    ret_offset: u64,
    ret_size: u64,
) {
    emit_call(
        asm,
        false,
        addr,
        args_offset,
        args_size,
        ret_offset,
        ret_size,
    );
}

fn add_status_check(asm: &mut Asm, revert_label: &str) {
    asm.op(0x15); // ISZERO
    asm.push_label(revert_label);
    asm.op(0x57); // JUMPI
}

fn add_output_check(asm: &mut Asm, ret_offset: u64, revert_label: &str) {
    asm.push_u64(ret_offset);
    asm.op(0x51); // MLOAD
    asm.push1(1);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label(revert_label);
    asm.op(0x57); // JUMPI
}

fn finish_checked_call_fixture(asm: &mut Asm, revert_label: &str) {
    asm.push1(0);
    asm.push1(0);
    asm.op(0xf3); // RETURN
    asm.jumpdest(revert_label);
    asm.push1(0);
    asm.push1(0);
    asm.op(0xfd); // REVERT
}

fn checked_precompile_call(
    asm: &mut Asm,
    addr: u64,
    ret_offset: u64,
    ret_size: u64,
    check_output: bool,
    revert_label: &str,
) {
    emit_staticcall(asm, addr, 0x00, 0x20, ret_offset, ret_size);
    add_status_check(asm, revert_label);
    if check_output {
        add_output_check(asm, ret_offset, revert_label);
    }
}

fn sound_groth16_fixture() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push32(&word32_from_hex(BN254_Q_HEX));
    asm.op(0x50);
    asm.push32(&word32_from_hex(BN254_R_HEX));
    asm.op(0x50);
    asm.push4(selector_of("verifyProof(bytes)"));
    asm.op(0x50);

    checked_precompile_call(&mut asm, 0x06, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x07, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x08, 0x00, 0x20, true, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    asm.finish()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn detects_all_precompiles_homestead_through_pectra_and_rip7212() {
    let mut asm = Asm::new();
    for spec in PRECOMPILES {
        checked_precompile_call(&mut asm, spec.address, 0x00, 0x20, spec.pairing, "revert");
    }
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), PRECOMPILES.len());
    let found: BTreeSet<(String, String)> = report
        .precompile_calls
        .iter()
        .map(|c| (c.selector.clone(), c.precompile.clone()))
        .collect();
    for spec in PRECOMPILES {
        assert!(
            found.contains(&(selector_hex(spec.address), spec.name.to_string())),
            "missing precompile {} {}",
            selector_hex(spec.address),
            spec.name
        );
    }
    assert!(report.findings.is_empty(), "fixture should be clean");
    assert!(report.profile.bls12_381);
    assert!(report.profile.p256_verifier);
    assert!(report.profile.eip4844_kzg);
    assert!(report.profile.zk_snark_bn254);
    assert!(report.profile.profiles.contains(&"bls12-381".to_string()));
    assert!(report.profile.profiles.contains(&"p256".to_string()));
    assert!(report.profile.profiles.contains(&"eip4844-kzg".to_string()));
    assert!(
        report
            .profile
            .profiles
            .contains(&"zk-snark-bn254".to_string())
    );
}

#[test]
fn sound_groth16_verifier_is_classified_and_safe() {
    let code = sound_groth16_fixture();
    let report = analyze_precompile_crypto(&code);

    assert_eq!(report.precompile_calls.len(), 3);
    assert!(report.findings.is_empty());
    assert!(report.profile.zk_snark_bn254);
    assert!(report.profile.bn254_ec_add);
    assert!(report.profile.bn254_ec_mul);
    assert!(report.profile.bn254_ec_pairing);
    assert!(report.profile.bn254_scalar_field_r);
    assert!(report.profile.bn254_base_field_q);
    assert_eq!(
        report.profile.verify_selectors,
        vec![selector_to_hex(selector_of("verifyProof(bytes)"))]
    );
    assert!(
        report
            .profile
            .profiles
            .contains(&"zk-snark-bn254".to_string())
    );

    let pairing = report
        .precompile_calls
        .iter()
        .find(|c| c.precompile == "ecPairing")
        .expect("ecPairing call");
    assert_eq!(pairing.selector, "0x08");
    assert_eq!(pairing.call_kind, "STATICCALL");
    assert!(pairing.return_status_checked);
    assert!(pairing.output_word_checked);
}

#[test]
fn vulnerable_groth16_with_unchecked_pairing_status_is_critical() {
    let mut asm = Asm::new();
    asm.push32(&word32_from_hex(BN254_Q_HEX));
    asm.op(0x50);
    checked_precompile_call(&mut asm, 0x06, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x07, 0x00, 0x20, false, "revert");
    emit_staticcall(&mut asm, 0x08, 0x00, 0x20, 0x00, 0x20);
    asm.op(0x50); // POP ignored status
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let pairing = report
        .precompile_calls
        .iter()
        .find(|c| c.precompile == "ecPairing")
        .unwrap();
    assert!(!pairing.return_status_checked);

    let critical: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "UncheckedPrecompileReturn")
        .collect();
    assert_eq!(critical.len(), 1);
    assert_eq!(critical[0].severity, Severity::Critical);
    assert_eq!(critical[0].precompile, "ecPairing");
    assert_eq!(critical[0].selector, "0x08");
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "MissingPairingOutputCheck")
    );
}

#[test]
fn vulnerable_groth16_missing_pairing_output_check_is_high() {
    let mut asm = Asm::new();
    checked_precompile_call(&mut asm, 0x06, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x07, 0x00, 0x20, false, "revert");
    emit_staticcall(&mut asm, 0x08, 0x00, 0xc0, 0x40, 0x20);
    add_status_check(&mut asm, "revert");
    // Status is checked, but the returned pairing word at 0x40 is never read.
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let pairing = report
        .precompile_calls
        .iter()
        .find(|c| c.precompile == "ecPairing")
        .unwrap();
    assert!(pairing.return_status_checked);
    assert!(!pairing.output_word_checked);
    assert_eq!(pairing.ret_offset, Some(0x40));

    let high: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "MissingPairingOutputCheck")
        .collect();
    assert_eq!(high.len(), 1);
    assert_eq!(high[0].severity, Severity::High);
    assert_eq!(high[0].precompile, "ecPairing");
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "UncheckedPrecompileReturn")
    );
}

#[test]
fn kzg_point_evaluation_and_blobhash_classified() {
    let mut asm = Asm::new();
    asm.push1(0);
    asm.op(0x49); // BLOBHASH
    asm.op(0x50);
    checked_precompile_call(&mut asm, 0x0a, 0x00, 0x40, false, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    assert_eq!(report.precompile_calls[0].selector, "0x0a");
    assert_eq!(report.precompile_calls[0].precompile, "pointEvaluation");
    assert!(report.findings.is_empty());
    assert!(report.profile.eip4844_kzg);
    assert!(report.profile.blobhash);
    assert!(report.profile.profiles.contains(&"eip4844-kzg".to_string()));
}

#[test]
fn bls12_381_pectra_precompiles_detected() {
    let mut asm = Asm::new();
    checked_precompile_call(&mut asm, 0x0b, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x0c, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x0f, 0x00, 0x20, true, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let names: BTreeSet<&str> = report
        .precompile_calls
        .iter()
        .map(|c| c.precompile.as_str())
        .collect();
    assert!(names.contains("bls12G1Add"));
    assert!(names.contains("bls12G1Msm"));
    assert!(names.contains("bls12PairingCheck"));
    assert!(report.findings.is_empty());
    assert!(report.profile.bls12_381);
    assert!(report.profile.profiles.contains(&"bls12-381".to_string()));
}

#[test]
fn bls_pairing_missing_output_check_is_high() {
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x0f, 0x00, 0x20, 0x20, 0x20);
    add_status_check(&mut asm, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let finding = report
        .findings
        .iter()
        .find(|f| f.rule == "MissingPairingOutputCheck")
        .expect("missing output finding");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.precompile, "bls12PairingCheck");
    assert_eq!(finding.selector, "0x0f");
}

#[test]
fn p256verify_rip7212_detected() {
    let mut asm = Asm::new();
    checked_precompile_call(&mut asm, 0x0100, 0x00, 0x20, false, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    assert_eq!(report.precompile_calls[0].selector, "0x0100");
    assert_eq!(report.precompile_calls[0].precompile, "p256verify");
    assert!(report.findings.is_empty());
    assert!(report.profile.p256_verifier);
    assert!(report.profile.profiles.contains(&"p256".to_string()));
}

#[test]
fn modexp_sha256_and_blake2f_detected() {
    let mut asm = Asm::new();
    checked_precompile_call(&mut asm, 0x05, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x02, 0x00, 0x20, false, "revert");
    checked_precompile_call(&mut asm, 0x09, 0x00, 0x20, false, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let got: BTreeSet<&str> = report
        .precompile_calls
        .iter()
        .map(|c| c.precompile.as_str())
        .collect();
    assert_eq!(got, BTreeSet::from(["modexp", "sha256", "blake2f"]));
    assert!(report.findings.is_empty());
}

#[test]
fn unchecked_modexp_and_p256_are_critical() {
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x05, 0x00, 0x20, 0x00, 0x20);
    asm.op(0x50);
    emit_staticcall(&mut asm, 0x0100, 0x00, 0x20, 0x00, 0x20);
    asm.op(0x50);
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    let critical: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "UncheckedPrecompileReturn")
        .collect();
    assert_eq!(critical.len(), 2);
    assert!(critical.iter().all(|f| f.severity == Severity::Critical));
    let names: BTreeSet<&str> = critical.iter().map(|f| f.precompile.as_str()).collect();
    assert_eq!(names, BTreeSet::from(["modexp", "p256verify"]));
}

#[test]
fn legacy_call_to_precompile_is_info() {
    let mut asm = Asm::new();
    emit_call(&mut asm, true, 0x02, 0x00, 0x20, 0x00, 0x20);
    add_status_check(&mut asm, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    assert_eq!(report.precompile_calls[0].call_kind, "CALL");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule, "LegacyCallToPrecompile");
    assert_eq!(report.findings[0].severity, Severity::Info);
}

#[test]
fn plain_erc20_negative_control_has_zero_precompiles() {
    let mut asm = Asm::new();
    asm.push1(0x04);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x33); // CALLER
    asm.op(0x54); // SLOAD
    asm.push1(0x01);
    asm.op(0x01); // ADD
    asm.push1(0x02);
    asm.op(0x02); // MUL
    asm.push1(0x08);
    asm.op(0x03); // SUB
    asm.push1(0x03);
    asm.op(0x04); // DIV
    asm.push1(0x05);
    asm.op(0x06); // MOD
    asm.push1(0x00);
    asm.op(0x52); // MSTORE
    asm.op(0x00); // STOP
    let report = analyze_precompile_crypto(&asm.finish());

    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.profile.profiles.is_empty());
    assert!(!report.profile.zk_snark_bn254);
    assert!(!report.profile.eip4844_kzg);
    assert!(!report.profile.bls12_381);
    assert!(!report.profile.p256_verifier);
}

#[test]
fn arithmetic_push1_to_0x0a_negative_control() {
    let mut asm = Asm::new();
    for value in 1u8..=10 {
        asm.push1(value);
        asm.push1(1);
        asm.op(0x01); // ADD
        asm.op(0x02); // MUL with previous accumulator
        asm.push1(0x00);
        asm.op(0x52); // MSTORE
        asm.op(0x50); // POP stack residue
    }
    asm.op(0x00);
    let report = analyze_precompile_crypto(&asm.finish());

    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn precompile_target_operand_strictness() {
    let mut asm = Asm::new();
    // Non-precompile target 0x42 with precompile-looking argument values.
    emit_staticcall(&mut asm, 0x42, 0x06, 0x07, 0x08, 0x09);
    asm.op(0x50);
    // Target computed by constant folding: 0x03 + 0x01 = 0x04 (identity).
    asm.push_u64(0x20);
    asm.push_u64(0x00);
    asm.push_u64(0x20);
    asm.push_u64(0x00);
    asm.push1(0x03);
    asm.push1(0x01);
    asm.op(0x01); // ADD -> 0x04
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
    asm.op(0x50);
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    assert_eq!(report.precompile_calls[0].selector, "0x04");
    assert_eq!(report.precompile_calls[0].precompile, "identity");
}

#[test]
fn data_section_bytes_negative_control() {
    let mut word = [0u8; 32];
    word[..5].copy_from_slice(&[0x60, 0x08, 0x5a, 0xfa, 0x50]);
    let mut asm = Asm::new();
    asm.push32(&word);
    asm.op(0x50);
    asm.op(0x00); // STOP before trailing data section
    asm.bytes(&[0x60, 0x08, 0x5a, 0xfa, 0x50, 0x00]);
    let report = analyze_precompile_crypto(&asm.finish());

    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_safe() {
    let report = analyze_precompile_crypto(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.exec_len, 0);
    assert_eq!(report.instruction_count, 0);
    assert_eq!(report.block_count, 0);
    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.profile.profiles.is_empty());
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_and_deterministic() {
    let mut random_like = Vec::with_capacity(24 * 1024);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..(24 * 1024) {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        random_like.push((x >> 24) as u8);
    }
    let jumpdest_heavy = vec![0x5b; 24 * 1024];

    for corpus in [random_like, jumpdest_heavy] {
        let started = std::time::Instant::now();
        let first = analyze_precompile_crypto(&corpus);
        let elapsed = started.elapsed();
        assert_eq!(first.raw_len, 24 * 1024);
        assert!(elapsed < std::time::Duration::from_secs(10));
        assert!(first.precompile_calls.len() <= first.instruction_count);
        let second = analyze_precompile_crypto(&corpus);
        assert_eq!(report_json(&first), report_json(&second));
    }
}

#[test]
fn deterministic_json_report_and_ordering() {
    let code = sound_groth16_fixture();
    let first = analyze_precompile_crypto(&code);
    let second = analyze_precompile_crypto(&code);
    assert_eq!(first, second);
    assert_eq!(report_json(&first), report_json(&second));
    assert!(
        first
            .precompile_calls
            .windows(2)
            .all(|pair| pair[0].pc <= pair[1].pc)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&report_json(&first)).expect("valid JSON report");
    assert!(parsed["precompileCalls"].is_array());
    assert!(parsed["profile"]["zkSnarkBn254"].is_boolean());
    assert!(parsed["findings"].is_array());
}

#[test]
fn bn254_primes_and_verify_selector_classifier() {
    let mut asm = Asm::new();
    asm.push32(&word32_from_hex(BN254_R_HEX));
    asm.op(0x50);
    asm.push32(&word32_from_hex(BN254_Q_HEX));
    asm.op(0x50);
    let selector = selector_of("verifyProof(bytes,uint256[])");
    asm.push4(selector);
    asm.op(0x50);
    asm.push1(0);
    asm.push1(0);
    asm.op(0xfd);
    let report = analyze_precompile_crypto(&asm.finish());

    assert!(report.precompile_calls.is_empty());
    assert!(report.profile.bn254_scalar_field_r);
    assert!(report.profile.bn254_base_field_q);
    assert_eq!(
        report.profile.verify_selectors,
        vec![selector_to_hex(selector)]
    );
    assert!(report.profile.zk_snark_bn254);
    assert!(
        report
            .profile
            .profiles
            .contains(&"zk-snark-bn254".to_string())
    );
}

#[test]
fn pectra_eip2537_exact_address_numbering_and_removed_legacy_slots() {
    let expected = [
        (0x0bu64, "bls12G1Add"),
        (0x0c, "bls12G1Msm"),
        (0x0d, "bls12G2Add"),
        (0x0e, "bls12G2Msm"),
        (0x0f, "bls12PairingCheck"),
        (0x10, "bls12MapFpToG1"),
        (0x11, "bls12MapFp2ToG2"),
    ];
    for (address, name) in expected {
        let spec = lookup_precompile(address).expect("Pectra EIP-2537 precompile");
        assert_eq!(spec.address, address);
        assert_eq!(spec.name, name);
        assert!(spec.high_risk);

        let mut asm = Asm::new();
        checked_precompile_call(&mut asm, address, 0x00, 0x20, spec.pairing, "revert");
        finish_checked_call_fixture(&mut asm, "revert");
        let report = analyze_precompile_crypto(&asm.finish());
        assert_eq!(report.precompile_calls.len(), 1);
        let call = &report.precompile_calls[0];
        assert_eq!(call.selector, selector_hex(address));
        assert_eq!(call.precompile, name);
        assert_eq!(call.call_kind, "STATICCALL");
        assert!(call.return_status_checked);
        assert!(report.findings.is_empty(), "{name} fixture should be clean");
        assert!(report.profile.bls12_381);
    }

    // Pectra removed G1Mul/G2Mul: legacy pre-Pectra slots 0x12/0x13 must not resolve.
    assert!(lookup_precompile(0x12).is_none());
    assert!(lookup_precompile(0x13).is_none());
    let pairing = lookup_precompile(0x0f).expect("PairingCheck slot");
    assert_eq!(pairing.name, "bls12PairingCheck");
    assert!(pairing.pairing);
    assert_eq!(
        lookup_precompile(0x11).expect("MapFp2ToG2 slot").name,
        "bls12MapFp2ToG2"
    );

    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x12, 0x00, 0x20, 0x00, 0x20);
    asm.op(0x50);
    emit_staticcall(&mut asm, 0x13, 0x00, 0x20, 0x00, 0x20);
    asm.op(0x50);
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());
    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
    assert!(!report.profile.bls12_381);
}

#[test]
fn call_and_staticcall_ret_offset_alignment_is_exact() {
    // STATICCALL operands: gas, addr, argsOffset, argsSize, retOffset, retSize.
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x08, 0x11, 0x22, 0x33, 0x20);
    add_status_check(&mut asm, "revert");
    add_output_check(&mut asm, 0x33, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());
    assert_eq!(report.precompile_calls.len(), 1);
    let call = &report.precompile_calls[0];
    assert_eq!(call.call_kind, "STATICCALL");
    assert_eq!(call.ret_offset, Some(0x33));
    assert!(call.return_status_checked);
    assert!(call.output_word_checked);
    assert!(report.findings.is_empty());

    // CALL adds the value operand after addr, shifting retOffset to operand index 5.
    let mut asm = Asm::new();
    emit_call(&mut asm, true, 0x08, 0x11, 0x22, 0x44, 0x20);
    add_status_check(&mut asm, "revert");
    add_output_check(&mut asm, 0x44, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());
    assert_eq!(report.precompile_calls.len(), 1);
    let call = &report.precompile_calls[0];
    assert_eq!(call.call_kind, "CALL");
    assert_eq!(call.ret_offset, Some(0x44));
    assert!(call.return_status_checked);
    assert!(call.output_word_checked);
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert_eq!(rules, vec!["LegacyCallToPrecompile"]);
}

#[test]
fn view_verify_proof_returning_pairing_output_is_not_flagged() {
    let mut asm = Asm::new();
    asm.push4(selector_of("verifyProof(bytes)"));
    asm.op(0x50);
    emit_staticcall(&mut asm, 0x08, 0x00, 0x20, 0x80, 0x20);
    add_status_check(&mut asm, "revert");
    // return bool: mstore(0x00, mload(0x80)); return(0x00, 0x20)
    asm.push_u64(0x80);
    asm.op(0x51); // MLOAD(retOffset)
    asm.push1(0x00);
    asm.op(0x52); // MSTORE(0x00, value)
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(0xf3); // RETURN(0x00, 0x20)
    asm.jumpdest("revert");
    asm.push1(0);
    asm.push1(0);
    asm.op(0xfd);
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    let call = &report.precompile_calls[0];
    assert_eq!(call.precompile, "ecPairing");
    assert_eq!(call.ret_offset, Some(0x80));
    assert!(call.return_status_checked);
    assert!(call.output_word_checked);
    assert!(
        report.findings.is_empty(),
        "view return of pairing output must not be flagged: {:?}",
        report.findings
    );
    assert_eq!(
        report.profile.verify_selectors,
        vec![selector_to_hex(selector_of("verifyProof(bytes)"))]
    );
    assert!(report.profile.bn254_ec_pairing);
}

#[test]
fn pairing_hardcoded_true_or_ignored_mload_is_flagged() {
    // Hardcoded true without ever reading retOffset.
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x08, 0x00, 0x20, 0x80, 0x20);
    add_status_check(&mut asm, "revert");
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x52); // MSTORE(0x00, 1)
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(0xf3); // RETURN hardcoded true
    asm.jumpdest("revert");
    asm.push1(0);
    asm.push1(0);
    asm.op(0xfd);
    let report = analyze_precompile_crypto(&asm.finish());
    assert_eq!(report.precompile_calls.len(), 1);
    let call = &report.precompile_calls[0];
    assert!(call.return_status_checked);
    assert!(!call.output_word_checked);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule, "MissingPairingOutputCheck");
    assert_eq!(report.findings[0].severity, Severity::High);

    // MLOAD(retOffset) immediately discarded still does not check the output.
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x08, 0x00, 0x20, 0x80, 0x20);
    add_status_check(&mut asm, "revert");
    asm.push_u64(0x80);
    asm.op(0x51); // MLOAD(retOffset)
    asm.op(0x50); // POP (ignored)
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x52);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(0xf3);
    asm.jumpdest("revert");
    asm.push1(0);
    asm.push1(0);
    asm.op(0xfd);
    let report = analyze_precompile_crypto(&asm.finish());
    let call = &report.precompile_calls[0];
    assert!(call.return_status_checked);
    assert!(!call.output_word_checked);
    let high: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "MissingPairingOutputCheck")
        .collect();
    assert_eq!(high.len(), 1);
    assert_eq!(high[0].severity, Severity::High);
}

#[test]
fn inverted_status_check_is_not_certified_as_checked() {
    let mut asm = Asm::new();
    emit_staticcall(&mut asm, 0x05, 0x00, 0x20, 0x00, 0x20);
    // Inverted: pushes the revert label and jumps on raw success instead of ISZERO.
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert_eq!(report.precompile_calls.len(), 1);
    assert_eq!(report.precompile_calls[0].precompile, "modexp");
    assert!(!report.precompile_calls[0].return_status_checked);
    let critical: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "UncheckedPrecompileReturn")
        .collect();
    assert_eq!(critical.len(), 1);
    assert_eq!(critical[0].severity, Severity::Critical);
    assert_eq!(critical[0].precompile, "modexp");
}

#[test]
fn bn254_prime_constants_are_exact_and_off_by_one_not_detected() {
    assert_eq!(
        BN254_R_HEX,
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
    );
    assert_eq!(
        BN254_Q_HEX,
        "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47"
    );
    let r = word32_from_hex(BN254_R_HEX);
    let q = word32_from_hex(BN254_Q_HEX);
    assert!(r < q, "BN254 scalar field r must be less than base field q");
    assert_eq!(
        &r[..16],
        &[
            0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81,
            0x58, 0x5d
        ]
    );
    assert_eq!(
        &q[..16],
        &[
            0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81,
            0x58, 0x5d
        ]
    );
    assert_eq!(r[31], 0x01);
    assert_eq!(q[31], 0x47);

    let mut asm = Asm::new();
    asm.push32(&r);
    asm.op(0x50);
    asm.push32(&q);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_precompile_crypto(&asm.finish());
    assert!(report.profile.bn254_scalar_field_r);
    assert!(report.profile.bn254_base_field_q);

    let mut bad_r = r;
    bad_r[31] = 0x02;
    let mut bad_q = q;
    bad_q[31] = 0x48;
    let mut asm = Asm::new();
    asm.push32(&bad_r);
    asm.op(0x50);
    asm.push32(&bad_q);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_precompile_crypto(&asm.finish());
    assert!(!report.profile.bn254_scalar_field_r);
    assert!(!report.profile.bn254_base_field_q);
    assert!(!report.profile.zk_snark_bn254);
}

#[test]
fn delegatecall_to_precompile_is_not_misclassified_as_staticcall() {
    let mut asm = Asm::new();
    asm.push_u64(0x20);
    asm.push_u64(0x40);
    asm.push_u64(0x20);
    asm.push_u64(0x00);
    asm.push_u64(0x08);
    asm.op(0x5a); // GAS
    asm.op(0xf4); // DELEGATECALL
    add_status_check(&mut asm, "revert");
    finish_checked_call_fixture(&mut asm, "revert");
    let report = analyze_precompile_crypto(&asm.finish());

    assert!(report.precompile_calls.is_empty());
    assert!(report.findings.is_empty());
    assert!(!report.profile.bn254_ec_pairing);
    assert!(report.profile.profiles.is_empty());
}
