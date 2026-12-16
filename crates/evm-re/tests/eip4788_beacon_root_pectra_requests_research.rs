//! Stage-3 research prototype: consensus-layer system-contract security analyzer.
//!
//! Audits EVM runtime bytecode for unsafe interactions with the canonical
//! Dencun/Pectra consensus-layer system contracts:
//! - EIP-4788 beacon block root contract (`0x000F3df6...ac02`)
//! - EIP-7002 execution-layer triggered withdrawals (`0x00000961...7002`)
//! - EIP-7251 execution-layer consolidations (`0x0000BBdD...7251`)
//! - SHA-256 precompile (`0x02`) used by SSZ Merkle-branch verifiers
//!
//! The implementation is intentionally standalone and bounded: only reachable
//! basic blocks are analyzed, metadata/data tails are stripped, all expression
//! depths and work queues are capped, and findings are emitted in a
//! deterministic order.

use evm_re::cfg::EdgeKind;
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const EIP4788_ADDR: [u8; 20] = [
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85, 0x22,
    0xd0, 0xbe, 0xac, 0x02,
];
const EIP7002_ADDR: [u8; 20] = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6,
    0x4c, 0x00, 0x70, 0x02,
];
const EIP7251_ADDR: [u8; 20] = [
    0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5,
    0x90, 0x00, 0x72, 0x51,
];

const MAX_REACHABLE_BLOCKS: usize = 2048;
const MAX_DATAFLOW_STEPS: usize = 20_000;
const MAX_BLOCK_PASSES: usize = 8;
const MAX_STACK: usize = 192;
const MAX_MEM_SLOTS: usize = 96;
const MAX_CONST_STORAGE: usize = 64;
const MAX_EXPR_DEPTH: usize = 24;
const MAX_PATH_STATES: usize = 20_000;
const MAX_TOTAL_ANALYSIS_WORK: usize = 250_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detector {
    UncheckedEip4788BeaconRootOrStatus,
    UnprotectedEip7002Or7251ValidatorAction,
    UncheckedPectraRequestFeeOrCallStatus,
    BeaconRootConsumedWithoutSszSha256Proof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    pub detector: Detector,
    pub severity: Severity,
    pub pc: usize,
    pub contract: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub schema_version: u32,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub reachable_block_count: usize,
    pub findings: Vec<Finding>,
    pub counts: BTreeMap<String, usize>,
}

/// Analyze runtime bytecode and return deterministic findings.
pub fn analyze_contract(bytecode: &[u8]) -> SecurityReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(bytecode);
    let reachable = compute_reachable(&cfg);
    let summaries = build_block_summaries(&insns, &cfg, &reachable);
    let calls = collect_calls(&summaries);
    let doms = compute_dominators(&cfg, &reachable);
    let mut revert_cache = RevertCache::default();
    let mut work = 0usize;
    let mut findings: BTreeSet<Finding> = BTreeSet::new();

    // Detector 1: unchecked EIP-4788 beacon root / call status.
    for call in calls.values() {
        if call.target != SystemTarget::Eip4788 {
            continue;
        }
        let check = verify_post_checks(
            call.pc,
            call.block_pc,
            true,
            true,
            &cfg,
            &summaries,
            &mut revert_cache,
            &mut work,
        );
        if !check.ok {
            let mut missing = Vec::new();
            if check.missing_status {
                missing.push("call status");
            }
            if check.missing_root {
                missing.push("non-zero beacon root");
            }
            if missing.is_empty() {
                missing.push("valid post-call checks");
            }
            findings.insert(Finding {
                detector: Detector::UncheckedEip4788BeaconRootOrStatus,
                severity: Severity::Critical,
                pc: call.pc,
                contract: "EIP-4788".to_string(),
                message: format!(
                    "EIP-4788 beacon-root call lacks dominating check(s): {}",
                    missing.join(", ")
                ),
            });
        }
    }

    // Detectors 2 + 3: Pectra validator requests.
    for call in calls.values() {
        if !matches!(call.target, SystemTarget::Eip7002 | SystemTarget::Eip7251) {
            continue;
        }
        let is_request_call =
            call.kind == CallKind::Call && call.args_size.is_some_and(|size| size > 0);
        if !is_request_call {
            // Read-only getFee() STATICCALL (argsSize == 0) is not a validator action.
            continue;
        }
        let contract_name = if call.target == SystemTarget::Eip7002 {
            "EIP-7002"
        } else {
            "EIP-7251"
        };

        // Detector 2: dominating polarity-checked CALLER authorization guard.
        if !has_dominating_auth_guard(call, &doms, &summaries, &cfg, &mut revert_cache) {
            findings.insert(Finding {
                detector: Detector::UnprotectedEip7002Or7251ValidatorAction,
                severity: Severity::Critical,
                pc: call.pc,
                contract: contract_name.to_string(),
                message: format!(
                    "{contract_name} validator request call is not dominated by a polarity-checked CALLER guard"
                ),
            });
        }

        // Detector 3: call status + dynamic fee.
        let check = verify_post_checks(
            call.pc,
            call.block_pc,
            true,
            false,
            &cfg,
            &summaries,
            &mut revert_cache,
            &mut work,
        );
        let dynamic_fee = call
            .value
            .as_ref()
            .is_some_and(|value| is_dynamic_fee(value, &calls));
        if !check.ok || !dynamic_fee {
            let mut missing = Vec::new();
            if !check.ok {
                missing.push("CALL status check");
            }
            if !dynamic_fee {
                missing.push("dynamic fee value");
            }
            findings.insert(Finding {
                detector: Detector::UncheckedPectraRequestFeeOrCallStatus,
                severity: Severity::High,
                pc: call.pc,
                contract: contract_name.to_string(),
                message: format!(
                    "{contract_name} request submission lacks {}",
                    missing.join(" and ")
                ),
            });
        }
    }

    // Detector 4: state mutation after EIP-4788 read without SHA-256 precompile.
    let beacon_mutations =
        find_beacon_root_mutations_without_sha256(&cfg, &reachable, &summaries, &mut work);
    for (mutation_pc, query_pc) in beacon_mutations {
        findings.insert(Finding {
            detector: Detector::BeaconRootConsumedWithoutSszSha256Proof,
            severity: Severity::High,
            pc: mutation_pc,
            contract: "EIP-4788".to_string(),
            message: format!(
                "state update at pc {mutation_pc} consumes EIP-4788 root from pc {query_pc} without SHA-256 precompile (0x02) SSZ proof verification"
            ),
        });
    }

    let mut findings: Vec<Finding> = findings.into_iter().collect();
    findings.sort_by(|a, b| {
        a.pc.cmp(&b.pc)
            .then(a.detector.cmp(&b.detector))
            .then(a.message.cmp(&b.message))
    });

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for finding in &findings {
        let key = format!("{:?}", finding.detector);
        *counts.entry(key).or_insert(0) += 1;
    }

    SecurityReport {
        schema_version: 1,
        exec_len: analysis.exec_len,
        instruction_count: analysis.instruction_count,
        reachable_block_count: reachable.len(),
        findings,
        counts,
    }
}

/// Serialize a report to deterministic compact JSON.
pub fn report_json(bytecode: &[u8]) -> String {
    let report = analyze_contract(bytecode);
    serde_json::to_string(&report).expect("security report is serializable")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemTarget {
    Eip4788,
    Eip7002,
    Eip7251,
    Sha256,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
}

impl CallKind {
    fn is_call_like(self) -> bool {
        matches!(
            self,
            Self::Call | Self::StaticCall | Self::DelegateCall | Self::CallCode
        )
    }
}

type Word = [u8; 32];

fn word_zero() -> Word {
    [0u8; 32]
}

fn word_from_u64(v: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_from_be(bytes: &[u8]) -> Word {
    let mut w = [0u8; 32];
    let take = bytes.len().min(32);
    w[32 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
    w
}

fn word_to_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(buf))
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_eq_u64(w: &Word, v: u64) -> bool {
    word_to_u64(w) == Some(v)
}

fn word_matches_addr(w: &Word, addr: &[u8; 20]) -> bool {
    w[..12].iter().all(|&b| b == 0) && w[12..] == addr[..]
}

fn limbs_from_word(w: &Word) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let start = 32 - (i + 1) * 8;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&w[start..start + 8]);
        *limb = u64::from_be_bytes(buf);
    }
    out
}

fn word_from_limbs(limbs: [u64; 4]) -> Word {
    let mut w = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        let start = 32 - (i + 1) * 8;
        w[start..start + 8].copy_from_slice(&limb.to_be_bytes());
    }
    w
}

fn word_add(a: &Word, b: &Word) -> Word {
    let al = limbs_from_word(a);
    let bl = limbs_from_word(b);
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = al[i] as u128 + bl[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    word_from_limbs(out)
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let al = limbs_from_word(a);
    let bl = limbs_from_word(b);
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = al[i] as u128;
        let bi = bl[i] as u128 + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    word_from_limbs(out)
}

fn word_mul(a: &Word, b: &Word) -> Word {
    let al = limbs_from_word(a);
    let bl = limbs_from_word(b);
    let mut out = [0u64; 4];
    for (i, &ai) in al.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &bj) in bl.iter().take(4 - i).enumerate() {
            let idx = i + j;
            let cur = out[idx] as u128 + ai as u128 * bj as u128 + carry;
            out[idx] = cur as u64;
            carry = cur >> 64;
        }
    }
    word_from_limbs(out)
}

fn word_shl_word(shift: &Word, value: &Word) -> Option<Word> {
    let s = word_to_u64(shift)?;
    if s >= 256 {
        return Some(word_zero());
    }
    let s = s as usize;
    let mut out = [0u8; 32];
    let byte_shift = s / 8;
    let bit_shift = s % 8;
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src >= 32 {
            break;
        }
        let mut v = value[src] as u16;
        if bit_shift > 0 {
            v <<= bit_shift;
            if src + 1 < 32 {
                v |= (value[src + 1] as u16) >> (8 - bit_shift);
            }
        }
        *slot = v as u8;
    }
    Some(out)
}

fn word_shr_word(shift: &Word, value: &Word) -> Option<Word> {
    let s = word_to_u64(shift)?;
    if s >= 256 {
        return Some(word_zero());
    }
    let s = s as usize;
    let mut out = [0u8; 32];
    for bit in 0..256 {
        if bit < s {
            continue;
        }
        let src_bit = bit - s;
        let byte_idx = 31 - src_bit / 8;
        let bit_in_byte = src_bit % 8;
        if (value[byte_idx] >> bit_in_byte) & 1 == 1 {
            let dst_bit = 255 - bit;
            let dst_byte = 31 - dst_bit / 8;
            out[dst_byte] |= 1 << (dst_bit % 8);
        }
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const(Word),
    Caller,
    Origin,
    CallValue,
    CallDataLoad,
    Timestamp,
    Address,
    SLoad(Box<Val>),
    MappingKey {
        key_is_caller: bool,
        key: Box<Val>,
        slot: Box<Val>,
    },
    Keccak(Box<Val>),
    MemLoad(u64),
    ReturnData(usize),
    ReturnDataSize(usize),
    CallStatus(usize),
    Bin {
        op: u8,
        lhs: Box<Val>,
        rhs: Box<Val>,
    },
    Unary {
        op: u8,
        arg: Box<Val>,
    },
    Unknown,
}

fn val_depth(v: &Val) -> usize {
    match v {
        Val::SLoad(inner) | Val::Keccak(inner) => 1 + val_depth(inner),
        Val::MappingKey { key, slot, .. } => 1 + val_depth(key).max(val_depth(slot)),
        Val::Bin { lhs, rhs, .. } => 1 + val_depth(lhs).max(val_depth(rhs)),
        Val::Unary { arg, .. } => 1 + val_depth(arg),
        _ => 0,
    }
}

fn mk_bin(op: u8, lhs: Val, rhs: Val) -> Val {
    if let (Val::Const(a), Val::Const(b)) = (&lhs, &rhs) {
        let folded = match op {
            0x01 => Some(word_add(a, b)),
            0x02 => Some(word_mul(a, b)),
            0x03 => Some(word_sub(a, b)),
            0x04 => word_to_u64(b)
                .zip(word_to_u64(a))
                .map(|(bv, av)| word_from_u64(av.checked_div(bv).unwrap_or(0)))
                .or(Some(word_zero())),
            0x06 => word_to_u64(b)
                .zip(word_to_u64(a))
                .map(|(bv, av)| word_from_u64(av.checked_rem(bv).unwrap_or(0)))
                .or(Some(word_zero())),
            0x10 => Some(word_from_u64(u64::from(a < b))),
            0x11 => Some(word_from_u64(u64::from(a > b))),
            0x14 => Some(word_from_u64(u64::from(a == b))),
            0x16 => Some(std::array::from_fn(|i| a[i] & b[i])),
            0x17 => Some(std::array::from_fn(|i| a[i] | b[i])),
            0x18 => Some(std::array::from_fn(|i| a[i] ^ b[i])),
            0x1b => word_shl_word(a, b),
            0x1c => word_shr_word(a, b),
            _ => None,
        };
        if let Some(w) = folded {
            return Val::Const(w);
        }
    }
    if val_depth(&lhs).max(val_depth(&rhs)) >= MAX_EXPR_DEPTH {
        return Val::Unknown;
    }
    Val::Bin {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn mk_unary(op: u8, arg: Val) -> Val {
    if let Val::Const(a) = &arg {
        match op {
            0x15 => return Val::Const(word_from_u64(u64::from(word_is_zero(a)))),
            0x19 => {
                return Val::Const(std::array::from_fn(|i| !a[i]));
            }
            _ => {}
        }
    }
    if val_depth(&arg) >= MAX_EXPR_DEPTH {
        return Val::Unknown;
    }
    Val::Unary {
        op,
        arg: Box::new(arg),
    }
}

fn const_zero(v: &Val) -> bool {
    matches!(v, Val::Const(w) if word_is_zero(w))
}

fn const_u64(v: &Val) -> Option<u64> {
    match v {
        Val::Const(w) => word_to_u64(w),
        _ => None,
    }
}

fn classify_target(v: &Val) -> SystemTarget {
    let Val::Const(w) = v else {
        return SystemTarget::Other;
    };
    if word_matches_addr(w, &EIP4788_ADDR) {
        SystemTarget::Eip4788
    } else if word_matches_addr(w, &EIP7002_ADDR) {
        SystemTarget::Eip7002
    } else if word_matches_addr(w, &EIP7251_ADDR) {
        SystemTarget::Eip7251
    } else if word_eq_u64(w, 0x02) {
        SystemTarget::Sha256
    } else {
        SystemTarget::Other
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    const_storage: BTreeMap<u64, Val>,
    last_call: Option<usize>,
}

fn merge_state(a: &State, b: &State) -> State {
    let stack = if a.stack.len() == b.stack.len() {
        a.stack
            .iter()
            .zip(&b.stack)
            .map(|(x, y)| if x == y { x.clone() } else { Val::Unknown })
            .collect()
    } else {
        let len = a.stack.len().max(b.stack.len());
        vec![Val::Unknown; len]
    };
    let mem = merge_map(&a.mem, &b.mem);
    let const_storage = merge_map(&a.const_storage, &b.const_storage);
    let last_call = if a.last_call == b.last_call {
        a.last_call
    } else {
        None
    };
    State {
        stack,
        mem,
        const_storage,
        last_call,
    }
}

fn merge_map(a: &BTreeMap<u64, Val>, b: &BTreeMap<u64, Val>) -> BTreeMap<u64, Val> {
    let mut out = BTreeMap::new();
    for (k, v) in a {
        if let Some(other) = b.get(k) {
            out.insert(*k, if v == other { v.clone() } else { Val::Unknown });
        } else {
            out.insert(*k, v.clone());
        }
    }
    for (k, v) in b {
        out.entry(*k).or_insert_with(|| v.clone());
    }
    out
}

#[derive(Debug, Clone)]
struct CallEvent {
    pc: usize,
    block_pc: usize,
    kind: CallKind,
    target: SystemTarget,
    args_size: Option<u64>,
    value: Option<Val>,
}

#[derive(Debug, Clone)]
struct CheckEvent {
    pc: usize,
    cond: Val,
    true_target: Option<usize>,
    false_target: Option<usize>,
}

#[derive(Debug, Clone)]
enum Event {
    Call(CallEvent),
    Check(CheckEvent),
    Mutation { pc: usize },
}

#[derive(Debug, Clone, Default)]
struct BlockSummary {
    events: Vec<Event>,
}

fn compute_reachable(cfg: &evm_re::cfg::ControlFlowGraph) -> BTreeSet<usize> {
    let mut reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
    // A reachable dynamic jump has unknown static destinations; widen
    // conservatively to all valid blocks up to the cap.
    if reachable
        .iter()
        .any(|pc| cfg.blocks.get(pc).is_some_and(|b| b.has_dynamic_jump))
    {
        for &pc in cfg.blocks.keys() {
            if reachable.len() >= MAX_REACHABLE_BLOCKS {
                break;
            }
            reachable.insert(pc);
        }
    }
    reachable
}

fn successor_blocks(cfg: &evm_re::cfg::ControlFlowGraph, block_pc: usize) -> Vec<usize> {
    let Some(block) = cfg.blocks.get(&block_pc) else {
        return Vec::new();
    };
    block
        .edges
        .iter()
        .map(|edge| edge.target_pc)
        .filter(|target| cfg.blocks.contains_key(target))
        .collect()
}

fn build_block_summaries(
    insns: &[Instruction],
    cfg: &evm_re::cfg::ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> BTreeMap<usize, BlockSummary> {
    let mut entry_states: BTreeMap<usize, State> = BTreeMap::new();
    entry_states.insert(0, State::default());
    let mut summaries: BTreeMap<usize, BlockSummary> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut in_queue: BTreeSet<usize> = BTreeSet::new();
    let mut passes: BTreeMap<usize, usize> = BTreeMap::new();

    if reachable.contains(&0) {
        queue.push_back(0);
        in_queue.insert(0);
    }
    let mut steps = 0usize;
    while let Some(block_pc) = queue.pop_front() {
        in_queue.remove(&block_pc);
        if !reachable.contains(&block_pc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(entry) = entry_states.get(&block_pc).cloned() else {
            continue;
        };
        let count = passes.entry(block_pc).or_insert(0);
        if *count >= MAX_BLOCK_PASSES {
            continue;
        }
        *count += 1;
        steps += 1;
        if steps > MAX_DATAFLOW_STEPS {
            break;
        }

        let true_target = block
            .edges
            .iter()
            .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpTrue))
            .map(|e| e.target_pc);
        let false_target = block
            .edges
            .iter()
            .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpFalse))
            .map(|e| e.target_pc);

        let (out_state, summary) = analyze_block(
            &insns[block.insn_start..block.insn_end],
            block_pc,
            entry,
            true_target,
            false_target,
        );
        summaries.insert(block_pc, summary);

        for succ in successor_blocks(cfg, block_pc) {
            if !reachable.contains(&succ) {
                continue;
            }
            let changed = match entry_states.get(&succ) {
                None => {
                    entry_states.insert(succ, out_state.clone());
                    true
                }
                Some(old) => {
                    let merged = merge_state(old, &out_state);
                    if merged != *old {
                        entry_states.insert(succ, merged);
                        true
                    } else {
                        false
                    }
                }
            };
            if changed && !in_queue.contains(&succ) {
                in_queue.insert(succ);
                queue.push_back(succ);
            }
        }
    }
    summaries
}

fn pop_stack(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn push_stack(stack: &mut Vec<Val>, val: Val) {
    if stack.len() >= MAX_STACK {
        stack.remove(0);
    }
    stack.push(val);
}

fn mem_insert(mem: &mut BTreeMap<u64, Val>, offset: u64, val: Val) {
    if !mem.contains_key(&offset) && mem.len() >= MAX_MEM_SLOTS {
        return;
    }
    mem.insert(offset, val);
}

fn analyze_block(
    block_insns: &[Instruction],
    block_pc: usize,
    mut state: State,
    true_target: Option<usize>,
    false_target: Option<usize>,
) -> (State, BlockSummary) {
    let mut events = Vec::new();
    for insn in block_insns {
        let b = insn.opcode.byte;
        match b {
            0x5f => push_stack(&mut state.stack, Val::Const(word_zero())),
            0x60..=0x7f => push_stack(&mut state.stack, Val::Const(word_from_be(&insn.immediate))),
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let val = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                push_stack(&mut state.stack, val);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_stack(&mut state.stack);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
            | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c | 0x1d => {
                let lhs = pop_stack(&mut state.stack);
                let rhs = pop_stack(&mut state.stack);
                push_stack(&mut state.stack, mk_bin(b, lhs, rhs));
            }
            0x08 | 0x09 => {
                let _ = pop_stack(&mut state.stack);
                let _ = pop_stack(&mut state.stack);
                let _ = pop_stack(&mut state.stack);
                push_stack(&mut state.stack, Val::Unknown);
            }
            0x15 | 0x19 => {
                let arg = pop_stack(&mut state.stack);
                push_stack(&mut state.stack, mk_unary(b, arg));
            }
            0x20 => {
                let off = pop_stack(&mut state.stack);
                let size = pop_stack(&mut state.stack);
                let key = if const_u64(&off) == Some(0) && const_u64(&size) == Some(0x40) {
                    match (state.mem.get(&0), state.mem.get(&32)) {
                        (Some(Val::Caller), Some(slot)) if matches!(slot, Val::Const(_)) => {
                            Some(Val::MappingKey {
                                key_is_caller: true,
                                key: Box::new(Val::Caller),
                                slot: Box::new(slot.clone()),
                            })
                        }
                        (Some(slot), Some(Val::Caller)) if matches!(slot, Val::Const(_)) => {
                            Some(Val::MappingKey {
                                key_is_caller: true,
                                key: Box::new(Val::Caller),
                                slot: Box::new(slot.clone()),
                            })
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let result = key.unwrap_or_else(|| {
                    if val_depth(&off) >= MAX_EXPR_DEPTH {
                        Val::Unknown
                    } else {
                        Val::Keccak(Box::new(off))
                    }
                });
                push_stack(&mut state.stack, result);
            }
            0x30 => push_stack(&mut state.stack, Val::Address),
            0x32 => push_stack(&mut state.stack, Val::Origin),
            0x33 => push_stack(&mut state.stack, Val::Caller),
            0x34 => push_stack(&mut state.stack, Val::CallValue),
            0x35 => {
                let _off = pop_stack(&mut state.stack);
                push_stack(&mut state.stack, Val::CallDataLoad);
            }
            0x36 => push_stack(&mut state.stack, Val::Unknown),
            0x3d => {
                let val = state
                    .last_call
                    .map(Val::ReturnDataSize)
                    .unwrap_or(Val::Unknown);
                push_stack(&mut state.stack, val);
            }
            0x3e => {
                let dest = pop_stack(&mut state.stack);
                let _ret_off = pop_stack(&mut state.stack);
                let _size = pop_stack(&mut state.stack);
                if let Some(dest_off) = const_u64(&dest)
                    && let Some(call_pc) = state.last_call
                {
                    mem_insert(&mut state.mem, dest_off, Val::ReturnData(call_pc));
                }
            }
            0x42 => push_stack(&mut state.stack, Val::Timestamp),
            0x40 | 0x41 | 0x43..=0x4a => push_stack(&mut state.stack, Val::Unknown),
            0x51 => {
                let off = pop_stack(&mut state.stack);
                if let Some(off_u64) = const_u64(&off) {
                    if let Some(val) = state.mem.get(&off_u64).cloned() {
                        push_stack(&mut state.stack, val);
                    } else {
                        push_stack(&mut state.stack, Val::MemLoad(off_u64));
                    }
                } else {
                    push_stack(&mut state.stack, Val::Unknown);
                }
            }
            0x52 => {
                let off = pop_stack(&mut state.stack);
                let val = pop_stack(&mut state.stack);
                if let Some(off_u64) = const_u64(&off) {
                    mem_insert(&mut state.mem, off_u64, val);
                }
            }
            0x53 => {
                let _ = pop_stack(&mut state.stack);
                let _ = pop_stack(&mut state.stack);
            }
            0x54 => {
                let slot = pop_stack(&mut state.stack);
                let val = if let Some(slot_u64) = const_u64(&slot) {
                    state
                        .const_storage
                        .get(&slot_u64)
                        .cloned()
                        .unwrap_or_else(|| {
                            Val::SLoad(Box::new(Val::Const(word_from_u64(slot_u64))))
                        })
                } else {
                    Val::SLoad(Box::new(slot))
                };
                push_stack(&mut state.stack, val);
            }
            0x55 => {
                let slot = pop_stack(&mut state.stack);
                let val = pop_stack(&mut state.stack);
                if let Some(slot_u64) = const_u64(&slot) {
                    if let Val::Const(_) = &val {
                        if state.const_storage.len() < MAX_CONST_STORAGE
                            || state.const_storage.contains_key(&slot_u64)
                        {
                            state.const_storage.insert(slot_u64, val);
                        }
                    } else {
                        state.const_storage.remove(&slot_u64);
                    }
                }
                events.push(Event::Mutation { pc: insn.pc });
            }
            0x56 => {
                let _dest = pop_stack(&mut state.stack);
            }
            0x57 => {
                let _dest = pop_stack(&mut state.stack);
                let cond = pop_stack(&mut state.stack);
                events.push(Event::Check(CheckEvent {
                    pc: insn.pc,
                    cond,
                    true_target,
                    false_target,
                }));
            }
            0x5e | 0x37 | 0x39 | 0x3c => {
                // MCOPY / CALLDATACOPY / CODECOPY / EXTCODECOPY: 3 or 4 inputs, no output.
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_stack(&mut state.stack);
                }
            }
            0xf1 => {
                // CALL: gas, addr, value, argsOffset, argsSize, retOffset, retSize.
                let _gas = pop_stack(&mut state.stack);
                let addr = pop_stack(&mut state.stack);
                let value = pop_stack(&mut state.stack);
                let _args_off = pop_stack(&mut state.stack);
                let args_size = pop_stack(&mut state.stack);
                let ret_off = pop_stack(&mut state.stack);
                let ret_size = pop_stack(&mut state.stack);
                record_call(
                    &mut events,
                    &mut state,
                    insn.pc,
                    block_pc,
                    CallKind::Call,
                    addr,
                    Some(value.clone()),
                    args_size,
                    ret_off,
                    ret_size,
                );
                if !const_zero(&value) {
                    events.push(Event::Mutation { pc: insn.pc });
                }
                push_stack(&mut state.stack, Val::CallStatus(insn.pc));
            }
            0xfa => {
                // STATICCALL: gas, addr, argsOffset, argsSize, retOffset, retSize.
                let _gas = pop_stack(&mut state.stack);
                let addr = pop_stack(&mut state.stack);
                let _args_off = pop_stack(&mut state.stack);
                let args_size = pop_stack(&mut state.stack);
                let ret_off = pop_stack(&mut state.stack);
                let ret_size = pop_stack(&mut state.stack);
                record_call(
                    &mut events,
                    &mut state,
                    insn.pc,
                    block_pc,
                    CallKind::StaticCall,
                    addr,
                    None,
                    args_size,
                    ret_off,
                    ret_size,
                );
                push_stack(&mut state.stack, Val::CallStatus(insn.pc));
            }
            0xf4 => {
                // DELEGATECALL: gas, addr, argsOffset, argsSize, retOffset, retSize.
                let _gas = pop_stack(&mut state.stack);
                let addr = pop_stack(&mut state.stack);
                let _args_off = pop_stack(&mut state.stack);
                let args_size = pop_stack(&mut state.stack);
                let ret_off = pop_stack(&mut state.stack);
                let ret_size = pop_stack(&mut state.stack);
                record_call(
                    &mut events,
                    &mut state,
                    insn.pc,
                    block_pc,
                    CallKind::DelegateCall,
                    addr,
                    None,
                    args_size,
                    ret_off,
                    ret_size,
                );
                push_stack(&mut state.stack, Val::CallStatus(insn.pc));
            }
            0xf2 => {
                // CALLCODE has the same stack shape as CALL.
                let _gas = pop_stack(&mut state.stack);
                let addr = pop_stack(&mut state.stack);
                let value = pop_stack(&mut state.stack);
                let _args_off = pop_stack(&mut state.stack);
                let args_size = pop_stack(&mut state.stack);
                let ret_off = pop_stack(&mut state.stack);
                let ret_size = pop_stack(&mut state.stack);
                record_call(
                    &mut events,
                    &mut state,
                    insn.pc,
                    block_pc,
                    CallKind::CallCode,
                    addr,
                    Some(value),
                    args_size,
                    ret_off,
                    ret_size,
                );
                push_stack(&mut state.stack, Val::CallStatus(insn.pc));
            }
            0xf0 | 0xf5 => {
                // CREATE / CREATE2: pop inputs, push unknown address.
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_stack(&mut state.stack);
                }
                push_stack(&mut state.stack, Val::Unknown);
            }
            0xff | 0x00 | 0xf3 | 0xfd | 0xfe => {
                // Terminators; no stack changes needed after halting.
            }
            _ => {
                if (0xa0..=0xa4).contains(&b) {
                    for _ in 0..insn.opcode.inputs {
                        let _ = pop_stack(&mut state.stack);
                    }
                } else if insn.opcode.byte != 0x5b {
                    // Generic stack semantics for remaining opcodes.
                    for _ in 0..insn.opcode.inputs {
                        let _ = pop_stack(&mut state.stack);
                    }
                    for _ in 0..insn.opcode.outputs {
                        push_stack(&mut state.stack, Val::Unknown);
                    }
                }
            }
        }
    }
    (state, BlockSummary { events })
}

#[allow(clippy::too_many_arguments)]
fn record_call(
    events: &mut Vec<Event>,
    state: &mut State,
    pc: usize,
    block_pc: usize,
    kind: CallKind,
    addr: Val,
    value: Option<Val>,
    args_size: Val,
    ret_off: Val,
    ret_size: Val,
) {
    if !kind.is_call_like() {
        return;
    }
    let target = classify_target(&addr);
    events.push(Event::Call(CallEvent {
        pc,
        block_pc,
        kind,
        target,
        args_size: const_u64(&args_size),
        value,
    }));
    state.last_call = Some(pc);
    if let Some(off) = const_u64(&ret_off)
        && const_u64(&ret_size) != Some(0)
    {
        mem_insert(&mut state.mem, off, Val::ReturnData(pc));
    }
}

fn collect_calls(summaries: &BTreeMap<usize, BlockSummary>) -> BTreeMap<usize, CallEvent> {
    let mut out = BTreeMap::new();
    for summary in summaries.values() {
        for event in &summary.events {
            if let Event::Call(call) = event {
                out.insert(call.pc, call.clone());
            }
        }
    }
    out
}

fn compute_dominators(
    cfg: &evm_re::cfg::ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let blocks: Vec<usize> = reachable.iter().copied().collect();
    if blocks.is_empty() {
        return BTreeMap::new();
    }
    let all: BTreeSet<usize> = reachable.iter().copied().collect();
    let mut doms: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &pc in &blocks {
        if pc == 0 {
            let mut set = BTreeSet::new();
            set.insert(0);
            doms.insert(pc, set);
        } else {
            doms.insert(pc, all.clone());
        }
    }
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in &blocks {
        for succ in successor_blocks(cfg, pc) {
            if reachable.contains(&succ) {
                preds.entry(succ).or_default().push(pc);
            }
        }
    }
    for _ in 0..32 {
        let mut changed = false;
        for &pc in &blocks {
            if pc == 0 {
                continue;
            }
            let ps = preds.get(&pc).cloned().unwrap_or_default();
            let mut new_set = if let Some(first) = ps.first() {
                doms.get(first).cloned().unwrap_or_else(|| all.clone())
            } else {
                all.clone()
            };
            for pred in ps.iter().skip(1) {
                if let Some(pred_dom) = doms.get(pred) {
                    new_set = new_set.intersection(pred_dom).copied().collect();
                }
            }
            new_set.insert(pc);
            if doms.get(&pc) != Some(&new_set) {
                doms.insert(pc, new_set);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    doms
}

#[derive(Default)]
struct RevertCache {
    memo: BTreeMap<usize, bool>,
}

fn block_always_reverts(
    cfg: &evm_re::cfg::ControlFlowGraph,
    pc: usize,
    cache: &mut RevertCache,
    visiting: &mut BTreeSet<usize>,
) -> bool {
    if let Some(&v) = cache.memo.get(&pc) {
        return v;
    }
    if visiting.contains(&pc) {
        return false;
    }
    visiting.insert(pc);
    let result = match cfg.blocks.get(&pc) {
        None => false,
        Some(block) => {
            if block.ends_with_revert {
                true
            } else if block.ends_with_return || block.ends_with_stop {
                false
            } else {
                let succs = successor_blocks(cfg, pc);
                !succs.is_empty()
                    && succs
                        .iter()
                        .all(|succ| block_always_reverts(cfg, *succ, cache, visiting))
            }
        }
    };
    visiting.remove(&pc);
    cache.memo.insert(pc, result);
    result
}

fn is_revert_target(
    cfg: &evm_re::cfg::ControlFlowGraph,
    target: Option<usize>,
    cache: &mut RevertCache,
) -> bool {
    let Some(pc) = target else {
        return false;
    };
    let mut visiting = BTreeSet::new();
    block_always_reverts(cfg, pc, cache, &mut visiting)
}

#[derive(Debug, Clone, Copy)]
struct PostCheckResult {
    ok: bool,
    missing_status: bool,
    missing_root: bool,
}

#[allow(clippy::too_many_arguments)]
fn verify_post_checks(
    call_pc: usize,
    call_block: usize,
    need_status: bool,
    need_root: bool,
    cfg: &evm_re::cfg::ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockSummary>,
    revert_cache: &mut RevertCache,
    work: &mut usize,
) -> PostCheckResult {
    let mut stack = vec![(call_block, call_pc + 1, false, false)];
    let mut visited: BTreeSet<(usize, usize, bool, bool)> = BTreeSet::new();
    let mut result = PostCheckResult {
        ok: true,
        missing_status: false,
        missing_root: false,
    };

    let mut states_seen = 0usize;
    while let Some((block_pc, start_pc, status_ok, root_ok)) = stack.pop() {
        states_seen += 1;
        *work += 1;
        if *work > MAX_TOTAL_ANALYSIS_WORK || states_seen > MAX_PATH_STATES {
            return result;
        }
        if !visited.insert((block_pc, start_pc, status_ok, root_ok)) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(summary) = summaries.get(&block_pc) else {
            continue;
        };

        let mut cur_status = status_ok;
        let mut cur_root = root_ok;
        let mut branch_handled = false;

        for event in &summary.events {
            match event {
                Event::Call(call) if call.pc >= start_pc => {
                    if call.pc == call_pc && start_pc == call_pc + 1 {
                        continue;
                    }
                }
                Event::Mutation { pc } if *pc >= start_pc => {
                    if (need_status && !cur_status) || (need_root && !cur_root) {
                        result.ok = false;
                        if need_status && !cur_status {
                            result.missing_status = true;
                        }
                        if need_root && !cur_root {
                            result.missing_root = true;
                        }
                    }
                }
                Event::Check(check) if check.pc >= start_pc => {
                    branch_handled = true;
                    if need_status
                        && !cur_status
                        && let Some(continue_target) = check_branch_for_atom(
                            check,
                            PredAtom::Status(call_pc),
                            cfg,
                            revert_cache,
                        )
                    {
                        cur_status = true;
                        if let Some(target) = continue_target
                            && let Some(next_block) = cfg.blocks.get(&target)
                        {
                            stack.push((target, insns_start_pc(next_block), cur_status, cur_root));
                        }
                        continue;
                    }
                    if need_root
                        && !cur_root
                        && let Some(continue_target) = check_branch_for_atom(
                            check,
                            PredAtom::ReturnData(call_pc),
                            cfg,
                            revert_cache,
                        )
                        .or_else(|| {
                            check_branch_for_atom(
                                check,
                                PredAtom::ReturnDataSize(call_pc),
                                cfg,
                                revert_cache,
                            )
                        })
                    {
                        cur_root = true;
                        if let Some(target) = continue_target
                            && let Some(next_block) = cfg.blocks.get(&target)
                        {
                            stack.push((target, insns_start_pc(next_block), cur_status, cur_root));
                        }
                        continue;
                    }
                    // Not a valid check for an outstanding requirement: follow both edges.
                    for target in successor_blocks(cfg, block_pc) {
                        if let Some(next_block) = cfg.blocks.get(&target) {
                            stack.push((target, insns_start_pc(next_block), cur_status, cur_root));
                        }
                    }
                }
                _ => {}
            }
        }

        if branch_handled {
            continue;
        }

        let ok_flags = (!need_status || cur_status) && (!need_root || cur_root);
        if block.ends_with_revert {
            continue;
        }
        if block.ends_with_return || block.ends_with_stop {
            if !ok_flags {
                result.ok = false;
                if need_status && !cur_status {
                    result.missing_status = true;
                }
                if need_root && !cur_root {
                    result.missing_root = true;
                }
            }
            continue;
        }
        let succs = successor_blocks(cfg, block_pc);
        if succs.is_empty() {
            if !ok_flags {
                result.ok = false;
                if need_status && !cur_status {
                    result.missing_status = true;
                }
                if need_root && !cur_root {
                    result.missing_root = true;
                }
            }
            continue;
        }
        for target in succs {
            if let Some(next_block) = cfg.blocks.get(&target) {
                stack.push((target, insns_start_pc(next_block), cur_status, cur_root));
            }
        }
    }
    result
}

fn insns_start_pc(block: &evm_re::cfg::BasicBlock) -> usize {
    // A block starts at start_pc; using start_pc as the event filter keeps all
    // events in the block (event.pc >= block.start_pc).
    block.start_pc
}

#[derive(Debug, Clone, Copy)]
enum PredAtom {
    Status(usize),
    ReturnData(usize),
    ReturnDataSize(usize),
}

fn is_pred_atom(v: &Val, atom: PredAtom) -> bool {
    match (v, atom) {
        (Val::CallStatus(pc), PredAtom::Status(target)) => *pc == target,
        (Val::ReturnData(pc), PredAtom::ReturnData(target)) => *pc == target,
        (Val::ReturnDataSize(pc), PredAtom::ReturnDataSize(target)) => *pc == target,
        _ => false,
    }
}

fn check_branch_for_atom(
    check: &CheckEvent,
    atom: PredAtom,
    cfg: &evm_re::cfg::ControlFlowGraph,
    revert_cache: &mut RevertCache,
) -> Option<Option<usize>> {
    let true_when_bad = eval_pred_nz(&check.cond, atom, true)?;
    let false_when_bad = eval_pred_nz(&check.cond, atom, false)?;
    if true_when_bad == false_when_bad {
        return None;
    }
    let cond_true_when_bad = true_when_bad;
    let true_reverts = is_revert_target(cfg, check.true_target, revert_cache);
    let false_reverts = is_revert_target(cfg, check.false_target, revert_cache);
    if cond_true_when_bad {
        if true_reverts && !false_reverts {
            Some(check.false_target)
        } else {
            None
        }
    } else if false_reverts && !true_reverts {
        Some(check.true_target)
    } else {
        None
    }
}

/// Evaluate whether `v` is non-zero given that `atom` is zero or non-zero.
fn eval_pred_nz(v: &Val, atom: PredAtom, atom_zero: bool) -> Option<bool> {
    if is_pred_atom(v, atom) {
        return Some(!atom_zero);
    }
    match v {
        Val::Const(w) => Some(!word_is_zero(w)),
        Val::Unary { op: 0x15, arg } => Some(!eval_pred_nz(arg, atom, atom_zero)?),
        Val::Unary { op: 0x19, arg } => {
            let inner_nz = eval_pred_nz(arg, atom, atom_zero)?;
            Some(!inner_nz)
        }
        Val::Bin { op: 0x14, lhs, rhs } => {
            if let Val::Const(w) = rhs.as_ref() {
                if word_is_zero(w) {
                    return eval_pred_nz(lhs, atom, atom_zero).map(|nz| !nz);
                }
                if word_eq_u64(w, 1) && matches!(atom, PredAtom::Status(_)) {
                    return eval_pred_nz(lhs, atom, atom_zero);
                }
                return None;
            }
            if let Val::Const(w) = lhs.as_ref() {
                if word_is_zero(w) {
                    return eval_pred_nz(rhs, atom, atom_zero).map(|nz| !nz);
                }
                if word_eq_u64(w, 1) && matches!(atom, PredAtom::Status(_)) {
                    return eval_pred_nz(rhs, atom, atom_zero);
                }
                return None;
            }
            None
        }
        Val::Bin { op: 0x16, lhs, rhs } => {
            let a = eval_pred_nz(lhs, atom, atom_zero)?;
            let b = eval_pred_nz(rhs, atom, atom_zero)?;
            Some(a && b)
        }
        Val::Bin { op: 0x17, lhs, rhs } => {
            let a = eval_pred_nz(lhs, atom, atom_zero)?;
            let b = eval_pred_nz(rhs, atom, atom_zero)?;
            Some(a || b)
        }
        _ => None,
    }
}

fn is_caller_test_atom(v: &Val) -> bool {
    match v {
        Val::Bin { op: 0x14, lhs, rhs } => {
            let one_caller =
                matches!(lhs.as_ref(), Val::Caller) || matches!(rhs.as_ref(), Val::Caller);
            if !one_caller {
                return false;
            }
            let other = if matches!(lhs.as_ref(), Val::Caller) {
                rhs
            } else {
                lhs
            };
            matches!(
                other.as_ref(),
                Val::SLoad(_) | Val::Const(_) | Val::MappingKey { .. }
            ) && !matches!(other.as_ref(), Val::Origin)
        }
        Val::SLoad(inner) => matches!(
            inner.as_ref(),
            Val::MappingKey {
                key_is_caller: true,
                ..
            }
        ),
        Val::MappingKey {
            key_is_caller: true,
            ..
        } => true,
        _ => false,
    }
}

/// Returns `(truth_when_authorized, truth_when_unauthorized)` for expressions
/// built from CALLER authorization atoms.
fn eval_auth_truth(v: &Val) -> Option<(bool, bool)> {
    if is_caller_test_atom(v) {
        return Some((true, false));
    }
    match v {
        Val::Const(w) => {
            let nz = !word_is_zero(w);
            Some((nz, nz))
        }
        Val::Unary { op: 0x15, arg } | Val::Unary { op: 0x19, arg } => {
            let (a, u) = eval_auth_truth(arg)?;
            Some((!a, !u))
        }
        Val::Bin { op: 0x14, lhs, rhs } => {
            if let Val::Const(w) = rhs.as_ref()
                && word_is_zero(w)
            {
                let (a, u) = eval_auth_truth(lhs)?;
                return Some((!a, !u));
            }
            if let Val::Const(w) = lhs.as_ref()
                && word_is_zero(w)
            {
                let (a, u) = eval_auth_truth(rhs)?;
                return Some((!a, !u));
            }
            None
        }
        Val::Bin { op: 0x16, lhs, rhs } => {
            let (a1, u1) = eval_auth_truth(lhs)?;
            let (a2, u2) = eval_auth_truth(rhs)?;
            Some((a1 && a2, u1 && u2))
        }
        Val::Bin { op: 0x17, lhs, rhs } => {
            let (a1, u1) = eval_auth_truth(lhs)?;
            let (a2, u2) = eval_auth_truth(rhs)?;
            Some((a1 || a2, u1 || u2))
        }
        _ => None,
    }
}

fn check_branch_for_auth(
    check: &CheckEvent,
    cfg: &evm_re::cfg::ControlFlowGraph,
    revert_cache: &mut RevertCache,
) -> bool {
    let Some((truth_auth, truth_unauth)) = eval_auth_truth(&check.cond) else {
        return false;
    };
    if truth_auth == truth_unauth {
        return false;
    }
    let true_reverts = is_revert_target(cfg, check.true_target, revert_cache);
    let false_reverts = is_revert_target(cfg, check.false_target, revert_cache);
    if truth_auth {
        // Authorized => condition true; unauthorized => false branch must revert.
        false_reverts && !true_reverts
    } else {
        // Authorized => condition false; unauthorized => true branch must revert.
        true_reverts && !false_reverts
    }
}

fn has_dominating_auth_guard(
    call: &CallEvent,
    doms: &BTreeMap<usize, BTreeSet<usize>>,
    summaries: &BTreeMap<usize, BlockSummary>,
    cfg: &evm_re::cfg::ControlFlowGraph,
    revert_cache: &mut RevertCache,
) -> bool {
    let Some(call_doms) = doms.get(&call.block_pc) else {
        return false;
    };
    for &guard_block in call_doms {
        if guard_block == call.block_pc {
            // Block-ending JUMPI cannot precede the call in the same block.
            continue;
        }
        let Some(summary) = summaries.get(&guard_block) else {
            continue;
        };
        for event in &summary.events {
            if let Event::Check(check) = event
                && check_branch_for_auth(check, cfg, revert_cache)
            {
                return true;
            }
        }
    }
    false
}

fn is_dynamic_fee(v: &Val, calls: &BTreeMap<usize, CallEvent>) -> bool {
    match v {
        Val::CallValue | Val::CallDataLoad => true,
        Val::ReturnData(call_pc) => calls.get(call_pc).is_some_and(|call| {
            matches!(call.target, SystemTarget::Eip7002 | SystemTarget::Eip7251)
                && call.kind == CallKind::StaticCall
                && call.args_size == Some(0)
        }),
        Val::Bin { lhs, rhs, .. } => is_dynamic_fee(lhs, calls) || is_dynamic_fee(rhs, calls),
        Val::Unary { arg, .. } => is_dynamic_fee(arg, calls),
        Val::SLoad(inner) | Val::Keccak(inner) => is_dynamic_fee(inner, calls),
        Val::MappingKey { key, slot, .. } => {
            is_dynamic_fee(key, calls) || is_dynamic_fee(slot, calls)
        }
        _ => false,
    }
}

fn find_beacon_root_mutations_without_sha256(
    cfg: &evm_re::cfg::ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    summaries: &BTreeMap<usize, BlockSummary>,
    work: &mut usize,
) -> BTreeSet<(usize, usize)> {
    // State bits: bit 0 = EIP-4788 queried, bit 1 = SHA-256 precompile called.
    let mut stack: Vec<(usize, usize, u8, usize)> = Vec::new();
    let mut visited: BTreeSet<(usize, usize, u8)> = BTreeSet::new();
    let mut findings: BTreeSet<(usize, usize)> = BTreeSet::new();

    if reachable.contains(&0) {
        let start = cfg.blocks.get(&0).map(insns_start_pc).unwrap_or(0);
        stack.push((0, start, 0, 0));
    }
    let mut states_seen = 0usize;
    while let Some((block_pc, start_pc, flags, query_pc)) = stack.pop() {
        states_seen += 1;
        *work += 1;
        if *work > MAX_TOTAL_ANALYSIS_WORK || states_seen > MAX_PATH_STATES {
            break;
        }
        if !visited.insert((block_pc, start_pc, flags)) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(summary) = summaries.get(&block_pc) else {
            continue;
        };
        let mut cur_flags = flags;
        let mut cur_query_pc = query_pc;
        for event in &summary.events {
            match event {
                Event::Call(call) if call.pc >= start_pc => match call.target {
                    SystemTarget::Eip4788 => {
                        cur_flags |= 1;
                        if cur_query_pc == 0 {
                            cur_query_pc = call.pc;
                        }
                    }
                    SystemTarget::Sha256 => {
                        cur_flags |= 2;
                    }
                    _ => {}
                },
                Event::Mutation { pc }
                    if *pc >= start_pc && cur_flags & 1 != 0 && cur_flags & 2 == 0 =>
                {
                    findings.insert((*pc, cur_query_pc));
                }
                _ => {}
            }
        }
        if block.ends_with_revert || block.ends_with_return || block.ends_with_stop {
            continue;
        }
        for target in successor_blocks(cfg, block_pc) {
            if !reachable.contains(&target) {
                continue;
            }
            if let Some(next) = cfg.blocks.get(&target) {
                stack.push((target, insns_start_pc(next), cur_flags, cur_query_pc));
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Tests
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn ops(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push_exact(&mut self, bytes: &[u8]) {
        assert!((1..=32).contains(&bytes.len()));
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_addr_min(&mut self, addr: &[u8; 20]) {
        let first = addr.iter().position(|&b| b != 0).unwrap_or(19);
        self.push_exact(&addr[first..]);
    }

    fn push_addr20(&mut self, addr: &[u8; 20]) {
        self.push_exact(addr);
    }

    fn push_addr32(&mut self, addr: &[u8; 20]) {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(addr);
        self.push_exact(&word);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.code.push(0x5b); // JUMPDEST
    }

    fn jumpi(&mut self, target: &str) {
        self.code.push(0x61);
        let imm_at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((imm_at, target.to_string()));
        self.code.push(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, target) in self.fixups.clone() {
            let pc = *self.labels.get(&target).expect("label must exist");
            let be = (pc as u16).to_be_bytes();
            self.code[at] = be[0];
            self.code[at + 1] = be[1];
        }
        self.code
    }

    fn revert_block(&mut self, name: &str) {
        self.label(name);
        self.push0();
        self.push0();
        self.op(0xfd);
    }

    fn staticcall(&mut self, addr: &[u8; 20], args_size: u8, ret_off: u8, ret_size: u8) {
        self.push1(ret_size);
        self.push1(ret_off);
        self.push1(args_size);
        self.push1(0);
        self.push_addr_min(addr);
        self.op(0x5a); // GAS
        self.op(0xfa); // STATICCALL
    }

    fn call_static(
        &mut self,
        addr: &[u8; 20],
        value_bytes: &[u8],
        args_size: u8,
        ret_off: u8,
        ret_size: u8,
    ) {
        self.push1(ret_size);
        self.push1(ret_off);
        self.push1(args_size);
        self.push1(0);
        self.ops(value_bytes);
        self.push_addr_min(addr);
        self.op(0x5a); // GAS
        self.op(0xf1); // CALL
    }

    fn call_value0(&mut self, addr: &[u8; 20], args_size: u8, ret_off: u8, ret_size: u8) {
        self.call_static(addr, &[0x5f], args_size, ret_off, ret_size);
    }

    fn call_value1(&mut self, addr: &[u8; 20], args_size: u8, ret_off: u8, ret_size: u8) {
        self.call_static(addr, &[0x60, 0x01], args_size, ret_off, ret_size);
    }
}

fn detectors(report: &SecurityReport) -> BTreeSet<Detector> {
    report.findings.iter().map(|f| f.detector).collect()
}

fn has_detector(report: &SecurityReport, detector: Detector) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

fn minimal_eip4788_call(asm: &mut Asm, encoding: AddrEncoding) {
    asm.push1(0x20); // retSize
    asm.push1(0x00); // retOff
    asm.push1(0x20); // argsSize
    asm.push1(0x00); // argsOff
    push_addr_encoding(asm, &EIP4788_ADDR, encoding);
    asm.op(0x5a); // GAS
    asm.op(0xfa); // STATICCALL
}

#[derive(Clone, Copy)]
enum AddrEncoding {
    Min,
    Push20,
    Push32,
}

fn push_addr_encoding(asm: &mut Asm, addr: &[u8; 20], encoding: AddrEncoding) {
    match encoding {
        AddrEncoding::Min => asm.push_addr_min(addr),
        AddrEncoding::Push20 => asm.push_addr20(addr),
        AddrEncoding::Push32 => asm.push_addr32(addr),
    }
}

fn pectra_request_call(asm: &mut Asm, addr: &[u8; 20], value_bytes: &[u8]) {
    asm.push1(0x00); // retSize
    asm.push1(0x00); // retOff
    asm.push1(0x38); // argsSize = 56-byte withdrawal request (or 96 for consolidation)
    asm.push1(0x00); // argsOff
    asm.ops(value_bytes);
    push_addr_encoding(asm, addr, AddrEncoding::Min);
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
}

fn checked_status(asm: &mut Asm) {
    asm.op(0x15); // ISZERO(status)
    asm.jumpi("revert");
}

// --- PUSH18/PUSH19/PUSH20/PUSH32 address-recognition tests -----------------

#[test]
fn push19_eip4788_is_recognized() {
    let mut asm = Asm::new();
    // canonical EIP-4788 needs PUSH19 (19 significant bytes)
    asm.push_exact(&EIP4788_ADDR[1..]); // PUSH19
    asm.op(0x50); // POP
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn push20_and_push32_right_aligned_eip4788_are_recognized() {
    for encoding in [AddrEncoding::Push20, AddrEncoding::Push32] {
        let mut asm = Asm::new();
        asm.push1(0x20);
        asm.push1(0x00);
        asm.push1(0x20);
        asm.push1(0x00);
        push_addr_encoding(&mut asm, &EIP4788_ADDR, encoding);
        asm.op(0x5a);
        asm.op(0xfa);
        asm.op(0x00);
        let report = analyze_contract(&asm.finish());
        assert!(
            has_detector(&report, Detector::UncheckedEip4788BeaconRootOrStatus),
            "encoding should be recognized"
        );
    }
}

#[test]
fn push18_eip7002_and_eip7251_are_recognized() {
    for addr in [&EIP7002_ADDR, &EIP7251_ADDR] {
        let mut asm = Asm::new();
        // Canonical Pectra addresses have two leading zero bytes => PUSH18.
        assert_eq!(&addr[..2], &[0, 0]);
        asm.push_exact(&addr[2..]);
        asm.op(0x50);
        pectra_request_call(&mut asm, addr, &[0x5f]);
        asm.op(0x00);
        let report = analyze_contract(&asm.finish());
        assert!(has_detector(
            &report,
            Detector::UnprotectedEip7002Or7251ValidatorAction
        ));
    }
}

#[test]
fn push20_and_push32_right_aligned_pectra_addresses_are_recognized() {
    for addr in [&EIP7002_ADDR, &EIP7251_ADDR] {
        for encoding in [AddrEncoding::Push20, AddrEncoding::Push32] {
            let mut asm = Asm::new();
            asm.push1(0x00);
            asm.push1(0x00);
            asm.push1(0x38);
            asm.push1(0x00);
            asm.push0();
            push_addr_encoding(&mut asm, addr, encoding);
            asm.op(0x5a);
            asm.op(0xf1);
            asm.op(0x00);
            let report = analyze_contract(&asm.finish());
            assert!(
                has_detector(&report, Detector::UnprotectedEip7002Or7251ValidatorAction),
                "right-aligned encoding should be recognized"
            );
        }
    }
}

#[test]
fn sload_address_encoding_is_recognized() {
    let mut asm = Asm::new();
    // Store canonical EIP-4788 address at storage slot 0, then SLOAD it as target.
    asm.push_addr_min(&EIP4788_ADDR);
    asm.push1(0x00);
    asm.op(0x55); // SSTORE(0, addr)
    asm.push1(0x00);
    asm.op(0x54); // SLOAD(0) -> addr
    // Build STATICCALL stack using SLOAD as address.
    asm.push1(0x20);
    asm.push1(0x00);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x54); // SLOAD target address
    asm.op(0x5a);
    asm.op(0xfa);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn wrong_left_aligned_push32_address_is_not_recognized() {
    let mut asm = Asm::new();
    asm.push1(0x20);
    asm.push1(0x00);
    asm.push1(0x20);
    asm.push1(0x00);
    let mut left_aligned = [0u8; 32];
    left_aligned[..20].copy_from_slice(&EIP4788_ADDR);
    asm.push_exact(&left_aligned);
    asm.op(0x5a);
    asm.op(0xfa);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

// --- Detector 1: EIP-4788 status / non-zero root checks --------------------

#[test]
fn eip4788_unchecked_call_flags_critical() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::UncheckedEip4788BeaconRootOrStatus)
        .expect("finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn eip4788_status_only_without_root_check_flags() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn eip4788_root_only_without_status_check_flags() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.push1(0x00);
    asm.op(0x51); // MLOAD(retOff)
    asm.op(0x15); // ISZERO(root)
    asm.jumpi("revert");
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn clean_eip4788_status_and_nonzero_root_checks_pass() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51); // MLOAD(retOff)
    asm.op(0x15); // ISZERO(root)
    asm.jumpi("revert");
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn inverted_eip4788_status_polarity_is_rejected() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    // Inverted: jump on ISZERO(status) to success; fallthrough reverts on success.
    asm.op(0x15);
    asm.jumpi("success");
    asm.push0();
    asm.push0();
    asm.op(0xfd); // revert when status != 0
    asm.label("success");
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn non_dominating_eip4788_status_check_is_rejected() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    // Save status; branch so only one path checks it.
    asm.push1(0x00);
    asm.op(0x52); // MSTORE(0, status)
    asm.push1(0x00);
    asm.op(0x35); // CALLDATALOAD(0)
    asm.op(0x15); // ISZERO
    asm.jumpi("checked");
    // Unchecked path: return root without checking status.
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x00); // STOP (simulates early return path)
    asm.label("checked");
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

// --- Detector 2: Pectra authorization guards -------------------------------

#[test]
fn unprotected_eip7002_request_flags_critical() {
    let mut asm = Asm::new();
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::UnprotectedEip7002Or7251ValidatorAction)
        .expect("finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn unprotected_eip7251_request_flags() {
    let mut asm = Asm::new();
    pectra_request_call(&mut asm, &EIP7251_ADDR, &[0x5f]);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
}

#[test]
fn clean_only_owner_sload_guard_eip7002_passes() {
    let mut asm = Asm::new();
    // if (SLOAD(0) != CALLER) revert
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi("revert");
    // fee query STATICCALL(argsSize=0)
    asm.staticcall(&EIP7002_ADDR, 0x00, 0x00, 0x20);
    checked_status(&mut asm);
    // Request CALL forwarding fee via MLOAD(0)
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(0x38);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x51); // MLOAD(0) = fee
    asm.push_addr_min(&EIP7002_ADDR);
    asm.op(0x5a);
    asm.op(0xf1);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
    assert!(!has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
}

#[test]
fn clean_only_owner_eip7251_consolidation_passes() {
    let mut asm = Asm::new();
    asm.push1(0x02);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    // Dynamic fee via CALLVALUE forwarded to consolidation request.
    pectra_request_call(&mut asm, &EIP7251_ADDR, &[0x34]);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(detectors(&report).is_empty());
}

#[test]
fn clean_operator_mapping_guard_passes() {
    let mut asm = Asm::new();
    // operators[msg.sender] = SLOAD(keccak(CALLER . slot))
    asm.op(0x33); // CALLER
    asm.push0();
    asm.op(0x52); // MSTORE(0, CALLER)
    asm.push1(0x03);
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(32, 3)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0, 64)
    asm.op(0x54); // SLOAD mapping slot
    asm.op(0x15); // ISZERO(operator)
    asm.jumpi("revert");
    // Dynamic fee query + request + status.
    asm.staticcall(&EIP7002_ADDR, 0x00, 0x00, 0x20);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(0x38);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x51);
    asm.push_addr_min(&EIP7002_ADDR);
    asm.op(0x5a);
    asm.op(0xf1);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(detectors(&report).is_empty());
}

#[test]
fn origin_guard_is_rejected() {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x32); // ORIGIN (not CALLER)
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
}

#[test]
fn inverted_caller_guard_is_rejected() {
    let mut asm = Asm::new();
    // if (SLOAD(0) == CALLER) revert  (reverts authorized callers, allows others)
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.jumpi("revert");
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
}

#[test]
fn decoy_guard_in_unrelated_branch_does_not_protect_call() {
    let mut asm = Asm::new();
    // Branch on calldata: guard branch is sibling of vulnerable branch.
    asm.push1(0x00);
    asm.op(0x35); // CALLDATALOAD(0)
    asm.op(0x15);
    asm.jumpi("vulnerable");
    // Guarded sibling function.
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    asm.op(0x00);
    asm.label("vulnerable");
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
}

// --- Detector 3: Pectra fee + call status ----------------------------------

#[test]
fn eip7002_hardcoded_zero_fee_is_flagged() {
    let mut asm = Asm::new();
    // onlyOwner guard so detector 2 is clean.
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]); // value 0
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
    assert!(!has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
}

#[test]
fn eip7251_hardcoded_one_wei_fee_is_flagged() {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    pectra_request_call(&mut asm, &EIP7251_ADDR, &[0x60, 0x01]); // value 1 wei
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::UncheckedPectraRequestFeeOrCallStatus)
        .expect("finding");
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn missing_request_call_status_check_is_flagged() {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    asm.staticcall(&EIP7002_ADDR, 0x00, 0x00, 0x20);
    // no staticcall status check
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(0x38);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x51);
    asm.push_addr_min(&EIP7002_ADDR);
    asm.op(0x5a);
    asm.op(0xf1);
    // no request status check
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
}

#[test]
fn calldata_value_is_accepted_as_dynamic_fee() {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert");
    // value = CALLDATALOAD(4)
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(0x38);
    asm.push1(0x00);
    asm.push1(0x04);
    asm.op(0x35); // CALLDATALOAD
    asm.push_addr_min(&EIP7002_ADDR);
    asm.op(0x5a);
    asm.op(0xf1);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
}

#[test]
fn staticcall_fee_query_is_not_a_validator_action() {
    let mut asm = Asm::new();
    // Read-only getFee() query: STATICCALL EIP-7002 with argsSize == 0.
    asm.staticcall(&EIP7002_ADDR, 0x00, 0x00, 0x20);
    checked_status(&mut asm);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
    assert!(!has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
}

// --- Detector 4: beacon root + SSZ SHA-256 proof ---------------------------

#[test]
fn beacon_root_mutation_without_sha256_is_flagged() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // Storage update without SHA-256 proof.
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x55); // SSTORE(0, 1)
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
}

#[test]
fn clean_beacon_root_with_sha256_ssz_proof_passes() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // SHA-256 precompile call (0x02) for SSZ Merkle-branch proof.
    asm.push1(0x20);
    asm.push1(0x40);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.push1(0x02); // PUSH1 0x02 = SHA-256 precompile
    asm.op(0x5a);
    asm.op(0xfa); // STATICCALL
    checked_status(&mut asm);
    asm.push1(0x02);
    asm.push1(0x00);
    asm.op(0x55); // SSTORE
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(
        detectors(&report).is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn read_only_beacon_root_view_getter_does_not_false_positive() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // Return root without SSTORE/value CALL.
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(0xf3); // RETURN
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
    assert!(
        detectors(&report).is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn read_only_get_fee_staticcall_does_not_false_positive() {
    let mut asm = Asm::new();
    asm.staticcall(&EIP7002_ADDR, 0x00, 0x00, 0x20);
    checked_status(&mut asm);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(0xf3);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(
        detectors(&report).is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn beacon_root_mutation_with_sha256_using_push20_precompile_addr_passes() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // SHA-256 precompile encoded as PUSH20 0x000...02.
    let mut sha_addr = [0u8; 20];
    sha_addr[19] = 0x02;
    asm.push1(0x20);
    asm.push1(0x40);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.push_addr20(&sha_addr);
    asm.op(0x5a);
    asm.op(0xfa);
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
}

// --- Anti-spoof, determinism, malformed inputs, latency --------------------

#[test]
fn metadata_cbor_and_unreachable_data_do_not_spoof_findings() {
    let mut asm = Asm::new();
    asm.op(0x00); // STOP
    // Fake vulnerable bytes after STOP (unreachable).
    asm.push_exact(&EIP4788_ADDR[1..]);
    asm.op(0x5a);
    asm.op(0xfa);
    asm.op(0x00);
    let mut code = asm.finish();
    let clean_report = analyze_contract(&[0x00]);

    // Append valid solc-style CBOR metadata whose ipfs payload embeds fake call bytes.
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    let mut payload = vec![0x72]; // PUSH19
    payload.extend_from_slice(&EIP4788_ADDR[1..]);
    payload.push(0x5a);
    payload.push(0xfa);
    payload.push(0x00);
    while payload.len() < 34 {
        payload.push(0x00);
    }
    cbor.push(0x58);
    cbor.push(0x22);
    cbor.extend_from_slice(&payload);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());

    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(detectors(&report), detectors(&clean_report));
}

#[test]
fn deterministic_json_report_is_stable() {
    let mut asm = Asm::new();
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    asm.op(0x00);
    let code = asm.finish();
    let first = report_json(&code);
    let second = report_json(&code);
    assert_eq!(first, second);
    assert!(first.contains("\"schema_version\":1"));
    assert!(first.contains("unprotected_eip7002_or7251_validator_action"));
    let parsed: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert!(parsed.get("findings").is_some());
}

#[test]
fn empty_and_truncated_bytecode_are_safe() {
    assert!(analyze_contract(&[]).findings.is_empty());
    // Truncated PUSH32 / PUSH19 immediates must not panic.
    assert!(analyze_contract(&[0x7f, 0x01, 0x02]).findings.is_empty());
    assert!(analyze_contract(&[0x72, 0x0f, 0x3d]).findings.is_empty());
    // Invalid opcodes and dangling jumps must not panic.
    assert!(analyze_contract(&[0xfe, 0x56, 0x57]).findings.is_empty());
}

#[test]
fn adversarial_24kib_latency_is_bounded() {
    // 24 KiB of dense calls/arithmetic and jumpdests.
    let mut code = Vec::with_capacity(24 * 1024);
    let mut i = 0usize;
    while code.len() < 24 * 1024 {
        match i % 7 {
            0 => {
                // PUSH19 EIP-4788 + STATICCALL pattern.
                code.push(0x72);
                code.extend_from_slice(&EIP4788_ADDR[1..]);
                code.push(0x5a);
                code.push(0xfa);
                code.push(0x50); // POP status
            }
            1 => {
                code.push(0x71);
                code.extend_from_slice(&EIP7002_ADDR[2..]);
                code.push(0x50);
            }
            2 => {
                code.push(0x71);
                code.extend_from_slice(&EIP7251_ADDR[2..]);
                code.push(0x50);
            }
            3 => {
                code.push(0x5b); // JUMPDEST
                code.push(0x60);
                code.push(0x01);
                code.push(0x60);
                code.push(0x02);
                code.push(0x01); // ADD
                code.push(0x50);
            }
            4 => {
                code.push(0x60);
                code.push(0x00);
                code.push(0x54); // SLOAD
                code.push(0x50);
            }
            5 => {
                code.push(0x60);
                code.push(0x00);
                code.push(0x35); // CALLDATALOAD
                code.push(0x15); // ISZERO
                code.push(0x50);
            }
            _ => {
                code.push(0x00); // STOP
            }
        }
        i += 1;
    }
    code.truncate(24 * 1024);
    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "analysis took {elapsed:?}, expected < 1s"
    );
    let _ = report;
}

#[test]
fn adversarial_24kib_metadata_storm_is_bounded() {
    // Huge CBOR tail with embedded fake vulnerable patterns must be stripped fast.
    let mut code = vec![0x00];
    let payload_len = 900usize; // <= 1024 CBOR sanity bound
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.push(0x59);
    cbor.extend_from_slice(&(payload_len as u16).to_be_bytes());
    for i in 0..payload_len {
        cbor.push(if i % 2 == 0 { 0x72 } else { 0x03 });
    }
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    // Pad to 24 KiB with benign STOPs; stripped metadata is only the tail.
    while code.len() < 24 * 1024 {
        code.push(0x00);
    }
    let start = Instant::now();
    let report = analyze_contract(&code);
    assert!(start.elapsed().as_secs_f64() < 1.0);
    assert!(report.findings.is_empty());
}

#[test]
fn report_counts_and_sorted_findings_are_deterministic() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.op(0x00);
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x5f]);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    let mut pcs: Vec<usize> = report.findings.iter().map(|f| f.pc).collect();
    let sorted = {
        let mut s = pcs.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(pcs, sorted);
    pcs.dedup();
    assert!(report.counts.values().sum::<usize>() == report.findings.len());
}

#[test]
fn sha256_precompile_with_call_opcode_also_counts_as_proof() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // CALL to precompile 0x02 with zero value.
    let mut sha_addr = [0u8; 20];
    sha_addr[19] = 0x02;
    asm.call_value0(&sha_addr, 0x40, 0x40, 0x20);
    checked_status(&mut asm);
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
}

#[test]
fn beacon_root_query_before_sstore_with_sha256_is_clean() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // SHA-256 loop body (one iteration).
    asm.push1(0x20);
    asm.push1(0x40);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.push1(0x02);
    asm.op(0x5a);
    asm.op(0xfa);
    checked_status(&mut asm);
    // SSTORE after proof.
    asm.push1(0x07);
    asm.push1(0x01);
    asm.op(0x55);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
}

#[test]
fn unprotected_eip7002_with_value_call_also_flags_fee_and_auth() {
    let mut asm = Asm::new();
    pectra_request_call(&mut asm, &EIP7002_ADDR, &[0x60, 0x01]);
    // no status check, no guard, hardcoded value
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::UnprotectedEip7002Or7251ValidatorAction
    ));
    assert!(has_detector(
        &report,
        Detector::UncheckedPectraRequestFeeOrCallStatus
    ));
}

#[test]
fn duplicate_eip4788_calls_emit_distinct_findings() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.op(0x50);
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    asm.op(0x00);
    let report = analyze_contract(&asm.finish());
    let count = report
        .findings
        .iter()
        .filter(|f| f.detector == Detector::UncheckedEip4788BeaconRootOrStatus)
        .count();
    assert_eq!(count, 2);
}

#[test]
fn eip4788_revert_without_checks_is_safe() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    // Ignore result and always revert (no non-reverting path consumes root).
    asm.op(0x50);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    let report = analyze_contract(&asm.finish());
    assert!(!has_detector(
        &report,
        Detector::UncheckedEip4788BeaconRootOrStatus
    ));
}

#[test]
fn value_call_mutation_after_beacon_root_without_sha256_is_flagged() {
    let mut asm = Asm::new();
    minimal_eip4788_call(&mut asm, AddrEncoding::Min);
    checked_status(&mut asm);
    asm.push1(0x00);
    asm.op(0x51);
    asm.op(0x15);
    asm.jumpi("revert");
    // value CALL to arbitrary recipient with 1 wei.
    asm.call_value1(&[1u8; 20], 0x00, 0x00, 0x00);
    asm.op(0x50);
    asm.op(0x00);
    asm.revert_block("revert");
    let report = analyze_contract(&asm.finish());
    assert!(has_detector(
        &report,
        Detector::BeaconRootConsumedWithoutSszSha256Proof
    ));
}
