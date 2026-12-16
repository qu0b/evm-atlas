//! Stage-3 research prototype: ERC-4337 paymaster callback and ERC-7562 bundler
//! validation-rule analyzer. All fixtures are synthetic, self-contained bytecode.

use evm_re::cfa::CfaResult;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// ERC-4337 v0.6 / v0.7 / v0.8 constants (selectors verified by Keccak tests)
// ---------------------------------------------------------------------------

const SIG_VALIDATE_USEROP_V06: &str = "validateUserOp((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes),bytes32,uint256)";
const SIG_VALIDATE_USEROP_V07: &str = "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)";
const SIG_VALIDATE_PAYMASTER_V06: &str = "validatePaymasterUserOp((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes),bytes32,uint256)";
const SIG_VALIDATE_PAYMASTER_V07: &str = "validatePaymasterUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)";
const SIG_POSTOP_V06: &str = "postOp(uint8,bytes,uint256)";
const SIG_POSTOP_V07: &str = "postOp(uint8,bytes,uint256,uint256)";

const SEL_VALIDATE_USEROP_V06: [u8; 4] = [0x3a, 0x87, 0x1c, 0xdd];
const SEL_VALIDATE_USEROP_V07: [u8; 4] = [0x19, 0x82, 0x2f, 0x7c];
const SEL_VALIDATE_PAYMASTER_V06: [u8; 4] = [0xf4, 0x65, 0xc7, 0x7e];
const SEL_VALIDATE_PAYMASTER_V07: [u8; 4] = [0x52, 0xb7, 0x51, 0x2c];
const SEL_POSTOP_V06: [u8; 4] = [0xa9, 0xa2, 0x34, 0x09];
const SEL_POSTOP_V07: [u8; 4] = [0x7c, 0x62, 0x7b, 0x21];

const EP_V06: [u8; 20] = [
    0x5f, 0xf1, 0x37, 0xd4, 0xb0, 0xfd, 0xcd, 0x49, 0xdc, 0xa3, 0x0c, 0x7c, 0xf5, 0x7e, 0x57, 0x8a,
    0x02, 0x6d, 0x27, 0x89,
];
const EP_V07: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6,
    0xf3, 0x7d, 0xa0, 0x32,
];
const EP_V08: [u8; 20] = [
    0x43, 0x37, 0x08, 0x4d, 0x9e, 0x25, 0x5f, 0xf0, 0x70, 0x24, 0x61, 0xcf, 0x88, 0x95, 0xce, 0x9e,
    0x3b, 0x5f, 0xf1, 0x08,
];

const MAX_DISPATCH_BLOCKS: usize = 512;
const MAX_REACHABLE_BLOCKS: usize = 12_000;
const MAX_CFA_STATES: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FunctionKind {
    UserOpValidation,
    PaymasterOpValidation,
    PostOpCallback,
}

#[derive(Clone, Copy, Debug)]
struct FunctionSpec {
    selector: [u8; 4],
    name: &'static str,
    version: &'static str,
    kind: FunctionKind,
}

const FUNCTION_SPECS: [FunctionSpec; 6] = [
    FunctionSpec {
        selector: SEL_VALIDATE_USEROP_V06,
        name: "validateUserOp",
        version: "v0.6",
        kind: FunctionKind::UserOpValidation,
    },
    FunctionSpec {
        selector: SEL_VALIDATE_USEROP_V07,
        name: "validateUserOp",
        version: "v0.7",
        kind: FunctionKind::UserOpValidation,
    },
    FunctionSpec {
        selector: SEL_VALIDATE_PAYMASTER_V06,
        name: "validatePaymasterUserOp",
        version: "v0.6",
        kind: FunctionKind::PaymasterOpValidation,
    },
    FunctionSpec {
        selector: SEL_VALIDATE_PAYMASTER_V07,
        name: "validatePaymasterUserOp",
        version: "v0.7",
        kind: FunctionKind::PaymasterOpValidation,
    },
    FunctionSpec {
        selector: SEL_POSTOP_V06,
        name: "postOp",
        version: "v0.6",
        kind: FunctionKind::PostOpCallback,
    },
    FunctionSpec {
        selector: SEL_POSTOP_V07,
        name: "postOp",
        version: "v0.7",
        kind: FunctionKind::PostOpCallback,
    },
];

#[derive(Clone, Copy, Debug)]
struct EntryPointSpec {
    version: &'static str,
    address: [u8; 20],
}

const CANONICAL_ENTRYPOINTS: [EntryPointSpec; 3] = [
    EntryPointSpec {
        version: "v0.6",
        address: EP_V06,
    },
    EntryPointSpec {
        version: "v0.7",
        address: EP_V07,
    },
    EntryPointSpec {
        version: "v0.8",
        address: EP_V08,
    },
];

// ---------------------------------------------------------------------------
// Keccak helpers and report schema
// ---------------------------------------------------------------------------

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn hex4(selector: [u8; 4]) -> String {
    format!("0x{}", hex::encode(selector))
}

fn hex20(address: [u8; 20]) -> String {
    format!("0x{}", hex::encode(address))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Detector {
    #[serde(rename = "Erc7562BannedValidationOpcode")]
    Erc7562BannedValidationOpcode,
    #[serde(rename = "UnprotectedPaymasterCallback")]
    UnprotectedPaymasterCallback,
    #[serde(rename = "UnauthenticatedOpenPaymasterSponsorship")]
    UnauthenticatedOpenPaymasterSponsorship,
    #[serde(rename = "PostOpMissingRevertModeHandling")]
    PostOpMissingRevertModeHandling,
}

impl Detector {
    fn as_str(self) -> &'static str {
        match self {
            Detector::Erc7562BannedValidationOpcode => "Erc7562BannedValidationOpcode",
            Detector::UnprotectedPaymasterCallback => "UnprotectedPaymasterCallback",
            Detector::UnauthenticatedOpenPaymasterSponsorship => {
                "UnauthenticatedOpenPaymasterSponsorship"
            }
            Detector::PostOpMissingRevertModeHandling => "PostOpMissingRevertModeHandling",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    detector: Detector,
    severity: Severity,
    function: String,
    erc4337_version: String,
    selector: String,
    pc: usize,
    opcode: String,
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EntryPointDetection {
    version: String,
    address: String,
    push_opcode: String,
    pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FunctionReport {
    selector: String,
    name: String,
    erc4337_version: String,
    entry_pc: usize,
    reachable_blocks: usize,
    dynamic_jumps: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReportSummary {
    critical: usize,
    high: usize,
    medium: usize,
    total: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PaymasterBundlerReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    detected_entrypoints: Vec<EntryPointDetection>,
    functions: Vec<FunctionReport>,
    findings: Vec<Finding>,
    summary: ReportSummary,
}

impl Finding {
    fn new(
        detector: Detector,
        severity: Severity,
        spec: FunctionSpec,
        pc: usize,
        opcode: &str,
        message: String,
    ) -> Self {
        Self {
            detector,
            severity,
            function: spec.name.to_string(),
            erc4337_version: spec.version.to_string(),
            selector: hex4(spec.selector),
            pc,
            opcode: opcode.to_string(),
            message,
        }
    }
}

// ---------------------------------------------------------------------------
// Opcode / push utilities
// ---------------------------------------------------------------------------

fn banned_validation_opcode(byte: u8) -> Option<&'static str> {
    match byte {
        0x31 => Some("BALANCE"),
        0x32 => Some("ORIGIN"),
        0x3a => Some("GASPRICE"),
        0x40 => Some("BLOCKHASH"),
        0x41 => Some("COINBASE"),
        0x42 => Some("TIMESTAMP"),
        0x43 => Some("NUMBER"),
        0x44 => Some("PREVRANDAO"),
        0x45 => Some("GASLIMIT"),
        0x47 => Some("SELFBALANCE"),
        0x48 => Some("BASEFEE"),
        0x49 => Some("BLOBHASH"),
        0x4a => Some("BLOBBASEFEE"),
        0xf0 => Some("CREATE"),
        0xf5 => Some("CREATE2"),
        0xfe => Some("INVALID"),
        0xff => Some("SELFDESTRUCT"),
        _ => None,
    }
}

fn banned_validation_opcode_at(slice: &[Instruction], idx: usize) -> Option<&'static str> {
    let insn = &slice[idx];
    if let Some(name) = banned_validation_opcode(insn.opcode.byte) {
        return Some(name);
    }
    if insn.opcode.byte == 0x5a {
        // ERC-7562 permits GAS only when immediately followed by a call opcode.
        let followed_by_call = slice
            .get(idx + 1)
            .is_some_and(|next| matches!(next.opcode.byte, 0xf1 | 0xf4 | 0xfa));
        if !followed_by_call {
            return Some("GAS");
        }
    }
    None
}

fn push_as_address20(insn: &Instruction) -> Option<[u8; 20]> {
    if !insn.opcode.is_push() || insn.immediate.is_empty() {
        return None;
    }
    let imm = &insn.immediate;
    if imm.len() > 32 {
        return None;
    }
    if imm.len() > 20 && imm[..imm.len() - 20].iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = [0u8; 20];
    if imm.len() >= 20 {
        out.copy_from_slice(&imm[imm.len() - 20..]);
    } else {
        out[20 - imm.len()..].copy_from_slice(imm);
    }
    Some(out)
}

fn is_canonical_entrypoint(address: [u8; 20]) -> bool {
    CANONICAL_ENTRYPOINTS.iter().any(|ep| ep.address == address)
}

// ---------------------------------------------------------------------------
// Dispatcher discovery and per-function reachability
// ---------------------------------------------------------------------------

struct DispatchBranch {
    selector: [u8; 4],
    equal_target_pc: usize,
    not_equal_target_pc: Option<usize>,
}

fn classify_selector_block(slice: &[Instruction], blk: &BasicBlock) -> Option<DispatchBranch> {
    if slice.last()?.opcode.byte != 0x57 {
        return None;
    }
    let jumpi_idx = slice.len() - 1;
    let cmp_idx = (0..jumpi_idx)
        .rev()
        .find(|&i| matches!(slice[i].opcode.byte, 0x14 | 0x18 | 0x03))?;
    let cmp_byte = slice[cmp_idx].opcode.byte;
    let selector = (0..cmp_idx).rev().find_map(|i| {
        let insn = &slice[i];
        if insn.opcode.byte == 0x63 {
            insn.imm_as_selector4()
        } else {
            None
        }
    })?;
    let inversions = usize::from(cmp_byte != 0x14)
        + slice[cmp_idx + 1..jumpi_idx]
            .iter()
            .filter(|i| i.opcode.byte == 0x15)
            .count();
    let equal_is_true = inversions.is_multiple_of(2);
    let true_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    let false_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);
    let (equal_target_pc, not_equal_target_pc) = if equal_is_true {
        (true_pc?, false_pc)
    } else {
        (false_pc?, true_pc)
    };
    Some(DispatchBranch {
        selector,
        equal_target_pc,
        not_equal_target_pc,
    })
}

fn resolve_entry_trampoline(cfg: &ControlFlowGraph, mut pc: usize) -> usize {
    for _ in 0..4 {
        let Some(blk) = cfg.blocks.get(&pc) else {
            break;
        };
        if blk.insn_end.saturating_sub(blk.insn_start) <= 2
            && blk.edges.len() == 1
            && blk.edges[0].kind == EdgeKind::Jump
        {
            pc = blk.edges[0].target_pc;
        } else {
            break;
        }
    }
    pc
}

fn discover_target_entries(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<[u8; 4], usize> {
    let targets: BTreeSet<[u8; 4]> = FUNCTION_SPECS.iter().map(|s| s.selector).collect();
    let mut found = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cfg.blocks.contains_key(&0) {
        visited.insert(0usize);
        queue.push_back(0usize);
    }
    let mut processed = 0usize;
    while let Some(pc) = queue.pop_front() {
        if processed >= MAX_DISPATCH_BLOCKS {
            break;
        }
        processed += 1;
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        if let Some(branch) = classify_selector_block(slice, blk) {
            if targets.contains(&branch.selector) {
                let entry = resolve_entry_trampoline(cfg, branch.equal_target_pc);
                found.entry(branch.selector).or_insert(entry);
            }
            if let Some(next_pc) = branch.not_equal_target_pc
                && let Some(next_blk) = cfg.blocks.get(&next_pc)
                && !next_blk.ends_with_revert
                && visited.insert(next_pc)
            {
                queue.push_back(next_pc);
            }
            continue;
        }
        for edge in &blk.edges {
            if let Some(target_blk) = cfg.blocks.get(&edge.target_pc)
                && !target_blk.ends_with_revert
                && visited.insert(edge.target_pc)
            {
                queue.push_back(edge.target_pc);
            }
        }
    }
    found
}

struct FunctionContext<'a> {
    spec: FunctionSpec,
    entry_pc: usize,
    blocks: BTreeSet<usize>,
    dynamic_jumps: bool,
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
}

impl<'a> FunctionContext<'a> {
    fn new(
        spec: FunctionSpec,
        entry_pc: usize,
        insns: &'a [Instruction],
        cfg: &'a ControlFlowGraph,
    ) -> Self {
        let (blocks, dynamic_jumps) = compute_reachable_blocks(insns, cfg, entry_pc);
        Self {
            spec,
            entry_pc,
            blocks,
            dynamic_jumps,
            insns,
            cfg,
        }
    }

    fn block_slice(&self, block_pc: usize) -> Option<&'a [Instruction]> {
        let blk = self.cfg.blocks.get(&block_pc)?;
        Some(&self.insns[blk.insn_start..blk.insn_end])
    }

    fn has_reachable_opcode(&self, opcode: u8) -> bool {
        self.blocks.iter().any(|&pc| {
            self.block_slice(pc)
                .is_some_and(|slice| slice.iter().any(|i| i.opcode.byte == opcode))
        })
    }

    fn first_sponsoring_return(&self) -> Option<(usize, &'static str)> {
        for &pc in &self.blocks {
            if let Some(slice) = self.block_slice(pc)
                && let Some(insn) = slice.iter().find(|i| i.opcode.byte == 0xf3)
                && !block_returns_sig_validation_failed(slice)
            {
                return Some((insn.pc, "RETURN"));
            }
        }
        None
    }
}

fn compute_reachable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> (BTreeSet<usize>, bool) {
    let bfs = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    let has_dynamic = bfs
        .iter()
        .any(|pc| cfg.blocks.get(pc).is_some_and(|b| b.has_dynamic_jump));
    if !has_dynamic {
        return (bfs, false);
    }
    let (mut resolved, unresolved) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, MAX_CFA_STATES);
    if !resolved.contains(&entry_pc) {
        resolved.insert(entry_pc);
    }
    (resolved, unresolved)
}

// ---------------------------------------------------------------------------
// Shared must-analysis for dominating guards / mode checks
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum AuthorizedBranch {
    True,
    False,
}

#[derive(Clone, Copy, Debug)]
enum Grant {
    AllEdges,
    Branch(AuthorizedBranch),
}

fn grant_edge(grant: Grant, kind: &EdgeKind) -> bool {
    matches!(
        (grant, kind),
        (Grant::AllEdges, _)
            | (
                Grant::Branch(AuthorizedBranch::True),
                EdgeKind::ConditionalJumpTrue
            )
            | (
                Grant::Branch(AuthorizedBranch::False),
                EdgeKind::ConditionalJumpFalse
            )
    )
}

fn compute_must_protected(
    ctx: &FunctionContext<'_>,
    grants: &BTreeMap<usize, Grant>,
) -> BTreeSet<usize> {
    let reachable = &ctx.blocks;
    let entry = ctx.entry_pc;
    if reachable.is_empty() {
        return BTreeSet::new();
    }
    let mut in_state: BTreeMap<usize, bool> =
        reachable.iter().map(|&pc| (pc, pc != entry)).collect();

    let mut preds: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    for &pc in reachable {
        if let Some(blk) = ctx.cfg.blocks.get(&pc) {
            for (ei, edge) in blk.edges.iter().enumerate() {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().push((pc, ei));
                }
            }
        }
    }

    let edge_state = |pc: usize, kind: &EdgeKind, in_val: bool| -> bool {
        if in_val {
            return true;
        }
        grants
            .get(&pc)
            .is_some_and(|grant| grant_edge(*grant, kind))
    };

    let mut edge_states: BTreeMap<(usize, usize), bool> = BTreeMap::new();
    for &pc in reachable {
        if let Some(blk) = ctx.cfg.blocks.get(&pc) {
            let in_val = in_state.get(&pc).copied().unwrap_or(false);
            for (ei, edge) in blk.edges.iter().enumerate() {
                if reachable.contains(&edge.target_pc) {
                    edge_states.insert((pc, ei), edge_state(pc, &edge.kind, in_val));
                }
            }
        }
    }

    let all_preds_protected = |pc: usize, edge_states: &BTreeMap<(usize, usize), bool>| -> bool {
        match preds.get(&pc) {
            Some(ps) if !ps.is_empty() => ps
                .iter()
                .all(|key| edge_states.get(key).copied().unwrap_or(false)),
            _ => false,
        }
    };

    let mut queue = VecDeque::new();
    for &pc in reachable {
        if pc == entry {
            continue;
        }
        if in_state[&pc] && !all_preds_protected(pc, &edge_states) {
            in_state.insert(pc, false);
            queue.push_back(pc);
        }
    }

    while let Some(pc) = queue.pop_front() {
        let Some(blk) = ctx.cfg.blocks.get(&pc) else {
            continue;
        };
        let in_val = in_state.get(&pc).copied().unwrap_or(false);
        for (ei, edge) in blk.edges.iter().enumerate() {
            if !reachable.contains(&edge.target_pc) {
                continue;
            }
            let new_val = edge_state(pc, &edge.kind, in_val);
            if new_val {
                continue;
            }
            let old_val = edge_states.get(&(pc, ei)).copied().unwrap_or(true);
            if old_val {
                edge_states.insert((pc, ei), false);
                let target = edge.target_pc;
                if target == entry {
                    continue;
                }
                if in_state.get(&target).copied().unwrap_or(false)
                    && !all_preds_protected(target, &edge_states)
                {
                    in_state.insert(target, false);
                    queue.push_back(target);
                }
            }
        }
    }

    in_state
        .into_iter()
        .filter_map(|(pc, guarded)| guarded.then_some(pc))
        .collect()
}

// ---------------------------------------------------------------------------
// Detector 2: unprotected paymaster callback guard detection
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardVal {
    Caller,
    EntryPoint,
    Cond { equal_when_true: bool },
    Other,
}

fn guard_pop(stack: &mut Vec<GuardVal>) -> GuardVal {
    stack.pop().unwrap_or(GuardVal::Other)
}

fn detect_caller_entrypoint_guard(
    slice: &[Instruction],
    _blk: &BasicBlock,
) -> Option<AuthorizedBranch> {
    if slice.last()?.opcode.byte != 0x57 {
        return None;
    }
    let jumpi_idx = slice.len() - 1;
    let mut stack: Vec<GuardVal> = Vec::new();
    for insn in &slice[..jumpi_idx] {
        let byte = insn.opcode.byte;
        match byte {
            0x5f..=0x7f => {
                let val = if push_as_address20(insn).is_some_and(is_canonical_entrypoint) {
                    GuardVal::EntryPoint
                } else {
                    GuardVal::Other
                };
                stack.push(val);
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    GuardVal::Other
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = stack.pop();
            }
            0x33 => stack.push(GuardVal::Caller),
            0x54 => {
                let _ = stack.pop();
                stack.push(GuardVal::EntryPoint);
            }
            0x15 => {
                let val = guard_pop(&mut stack);
                match val {
                    GuardVal::Cond { equal_when_true } => stack.push(GuardVal::Cond {
                        equal_when_true: !equal_when_true,
                    }),
                    _ => stack.push(GuardVal::Other),
                }
            }
            0x14 | 0x18 | 0x03 => {
                let a = guard_pop(&mut stack);
                let b = guard_pop(&mut stack);
                let pair = matches!(
                    (a, b),
                    (GuardVal::Caller, GuardVal::EntryPoint)
                        | (GuardVal::EntryPoint, GuardVal::Caller)
                );
                if pair {
                    stack.push(GuardVal::Cond {
                        equal_when_true: byte == 0x14,
                    });
                } else {
                    stack.push(GuardVal::Other);
                }
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = stack.pop();
                }
                for _ in 0..outputs {
                    stack.push(GuardVal::Other);
                }
            }
        }
        if stack.len() > 128 {
            let drop_count = stack.len() - 128;
            stack.drain(0..drop_count);
        }
    }
    // JUMPI pops the destination first, then the condition.
    let _dest = guard_pop(&mut stack);
    let cond = guard_pop(&mut stack);
    let GuardVal::Cond { equal_when_true } = cond else {
        return None;
    };
    Some(if equal_when_true {
        AuthorizedBranch::True
    } else {
        AuthorizedBranch::False
    })
}

fn callback_sinks(ctx: &FunctionContext<'_>) -> Vec<(usize, usize, &'static str)> {
    let mut sinks = Vec::new();
    for &pc in &ctx.blocks {
        if let Some(slice) = ctx.block_slice(pc) {
            for insn in slice {
                match insn.opcode.byte {
                    0x55 => sinks.push((insn.pc, pc, "SSTORE")),
                    0xf1 => sinks.push((insn.pc, pc, "CALL")),
                    _ => {}
                }
            }
        }
    }
    sinks
}

fn detect_unprotected_paymaster_callbacks(ctx: &FunctionContext<'_>, out: &mut Vec<Finding>) {
    let sinks = callback_sinks(ctx);
    if sinks.is_empty() {
        return;
    }
    let mut grants = BTreeMap::new();
    for &pc in &ctx.blocks {
        if let Some(blk) = ctx.cfg.blocks.get(&pc)
            && let Some(slice) = ctx.block_slice(pc)
            && let Some(branch) = detect_caller_entrypoint_guard(slice, blk)
        {
            grants.insert(pc, Grant::Branch(branch));
        }
    }
    let protected = compute_must_protected(ctx, &grants);
    for (pc, block_pc, opcode) in sinks {
        if !protected.contains(&block_pc) {
            out.push(Finding::new(
                Detector::UnprotectedPaymasterCallback,
                Severity::Critical,
                ctx.spec,
                pc,
                opcode,
                format!(
                    "{} performs {} at pc {} without a dominating polarity-checked CALLER == EntryPoint guard",
                    ctx.spec.name, opcode, pc
                ),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Detector 1: ERC-7562 banned validation opcodes
// ---------------------------------------------------------------------------

fn detect_banned_validation_opcodes(ctx: &FunctionContext<'_>, out: &mut Vec<Finding>) {
    for &pc in &ctx.blocks {
        if let Some(slice) = ctx.block_slice(pc) {
            for (idx, insn) in slice.iter().enumerate() {
                if let Some(name) = banned_validation_opcode_at(slice, idx) {
                    out.push(Finding::new(
                        Detector::Erc7562BannedValidationOpcode,
                        Severity::High,
                        ctx.spec,
                        insn.pc,
                        name,
                        format!(
                            "ERC-7562 bans {} during validation (reachable in {} at pc {})",
                            name, ctx.spec.name, insn.pc
                        ),
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Detector 3: unauthenticated open paymaster sponsorship
// ---------------------------------------------------------------------------

fn word_is_address_one(word: &[u8; 32]) -> bool {
    word[..31].iter().all(|&b| b == 0) && word[31] == 1
}

const TAG_RECOVERED_SIGNER: u8 = 1;
const TAG_TRUSTED_SIGNER: u8 = 2;

#[derive(Clone, Copy, Debug)]
struct ProvVal {
    tags: u8,
    constant: Option<[u8; 32]>,
}

impl ProvVal {
    const fn other() -> Self {
        Self {
            tags: 0,
            constant: None,
        }
    }
}

fn prov_pop(stack: &mut Vec<ProvVal>) -> ProvVal {
    stack.pop().unwrap_or(ProvVal::other())
}

fn is_signer_address_push(insn: &Instruction) -> bool {
    if insn.opcode.byte == 0x73 {
        return insn.immediate.iter().any(|&b| b != 0);
    }
    if insn.opcode.byte == 0x7f {
        return push_as_address20(insn).is_some_and(|addr| addr.iter().any(|&b| b != 0));
    }
    false
}

fn block_has_verified_ecrecover(slice: &[Instruction]) -> (bool, bool) {
    let mut stack: Vec<ProvVal> = Vec::new();
    let mut saw_ecrecover_call = false;
    let mut saw_signer_comparison = false;
    for insn in slice {
        let byte = insn.opcode.byte;
        match byte {
            0x5f..=0x7f => {
                let constant = insn.imm_as_word32();
                let tags = if is_signer_address_push(insn) {
                    TAG_TRUSTED_SIGNER
                } else {
                    0
                };
                stack.push(ProvVal { tags, constant });
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    ProvVal::other()
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = stack.pop();
            }
            0x51 => {
                // MLOAD reads ecrecover's returned signer (or returndata copy).
                let _ = prov_pop(&mut stack);
                stack.push(ProvVal {
                    tags: TAG_RECOVERED_SIGNER,
                    constant: None,
                });
            }
            0x54 => {
                // SLOAD reads a trusted signer/owner from storage.
                let _ = prov_pop(&mut stack);
                stack.push(ProvVal {
                    tags: TAG_TRUSTED_SIGNER,
                    constant: None,
                });
            }
            0x14 | 0x18 | 0x03 => {
                let a = prov_pop(&mut stack);
                let b = prov_pop(&mut stack);
                let recovered_vs_trusted = (a.tags & TAG_RECOVERED_SIGNER != 0
                    && b.tags & TAG_TRUSTED_SIGNER != 0)
                    || (b.tags & TAG_RECOVERED_SIGNER != 0 && a.tags & TAG_TRUSTED_SIGNER != 0);
                if recovered_vs_trusted {
                    saw_signer_comparison = true;
                }
                stack.push(ProvVal {
                    tags: a.tags | b.tags,
                    constant: None,
                });
            }
            0x15 => {
                let a = prov_pop(&mut stack);
                stack.push(ProvVal {
                    tags: a.tags,
                    constant: None,
                });
            }
            0xf1 | 0xf4 | 0xfa => {
                if stack.len() >= 2
                    && let Some(word) = stack[stack.len() - 2].constant
                    && word_is_address_one(&word)
                {
                    saw_ecrecover_call = true;
                }
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = stack.pop();
                }
                for _ in 0..outputs {
                    stack.push(ProvVal::other());
                }
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                let mut combined_tags = 0u8;
                for _ in 0..inputs {
                    combined_tags |= prov_pop(&mut stack).tags;
                }
                for _ in 0..outputs {
                    stack.push(ProvVal {
                        tags: combined_tags,
                        constant: None,
                    });
                }
            }
        }
        if stack.len() > 128 {
            let drop_count = stack.len() - 128;
            stack.drain(0..drop_count);
        }
    }
    (saw_ecrecover_call, saw_signer_comparison)
}

fn has_verified_ecrecover_signature(ctx: &FunctionContext<'_>) -> bool {
    let mut saw_ecrecover = false;
    let mut saw_comparison = false;
    for &pc in &ctx.blocks {
        if let Some(slice) = ctx.block_slice(pc) {
            let (call, comparison) = block_has_verified_ecrecover(slice);
            saw_ecrecover |= call;
            saw_comparison |= comparison;
        }
    }
    saw_ecrecover && saw_comparison
}

fn has_sponsor_signature_check(ctx: &FunctionContext<'_>) -> bool {
    let has_call = ctx.has_reachable_opcode(0xfa)
        || ctx.has_reachable_opcode(0xf1)
        || ctx.has_reachable_opcode(0xf4);
    if !has_call {
        return false;
    }
    let has_is_valid_signature_selector = ctx.blocks.iter().any(|&pc| {
        ctx.block_slice(pc).is_some_and(|slice| {
            slice.iter().any(|i| {
                i.opcode.byte == 0x63 && i.imm_as_selector4() == Some([0x16, 0x26, 0xba, 0x7e])
            })
        })
    });
    if has_is_valid_signature_selector {
        return true;
    }
    has_verified_ecrecover_signature(ctx)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimpleVal {
    Const(u64),
    Unknown,
}

fn block_returns_sig_validation_failed(slice: &[Instruction]) -> bool {
    let mut stack: Vec<SimpleVal> = Vec::new();
    let mut memory: BTreeMap<u64, u64> = BTreeMap::new();
    for insn in slice {
        let byte = insn.opcode.byte;
        match byte {
            0x5f..=0x7f => {
                let val = match insn.imm_as_u64() {
                    Some(v) => SimpleVal::Const(v),
                    None => SimpleVal::Unknown,
                };
                stack.push(val);
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    SimpleVal::Unknown
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = stack.pop();
            }
            0x51 => {
                let offset = stack.pop().unwrap_or(SimpleVal::Unknown);
                let val = match offset {
                    SimpleVal::Const(o) => memory
                        .get(&o)
                        .map(|&v| SimpleVal::Const(v))
                        .unwrap_or(SimpleVal::Unknown),
                    SimpleVal::Unknown => SimpleVal::Unknown,
                };
                stack.push(val);
            }
            0x52 => {
                let offset = stack.pop().unwrap_or(SimpleVal::Unknown);
                let value = stack.pop().unwrap_or(SimpleVal::Unknown);
                if let (SimpleVal::Const(o), SimpleVal::Const(v)) = (offset, value) {
                    memory.insert(o, v);
                }
            }
            0xf3 => {
                let offset = stack.pop().unwrap_or(SimpleVal::Unknown);
                let size = stack.pop().unwrap_or(SimpleVal::Unknown);
                if let (SimpleVal::Const(o), SimpleVal::Const(s)) = (offset, size) {
                    // ERC-4337 SIG_VALIDATION_FAILED is validationData word `1`. Accept
                    // either a bare uint256 return or ABI-encoded (bytes, uint256) where
                    // validationData sits in the second word.
                    let bare_failed = s == 32 && memory.get(&o).copied() == Some(1);
                    let abi_failed = s >= 0x40
                        && o.checked_add(0x20)
                            .is_some_and(|word1| memory.get(&word1).copied() == Some(1));
                    return bare_failed || abi_failed;
                }
                return false;
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = stack.pop();
                }
                for _ in 0..outputs {
                    stack.push(SimpleVal::Unknown);
                }
            }
        }
        if stack.len() > 256 {
            let drop_count = stack.len() - 256;
            stack.drain(0..drop_count);
        }
    }
    false
}

fn has_allowlist_keccak_sload(ctx: &FunctionContext<'_>) -> bool {
    for &pc in &ctx.blocks {
        let Some(slice) = ctx.block_slice(pc) else {
            continue;
        };
        for (idx, insn) in slice.iter().enumerate() {
            if insn.opcode.byte != 0x20 {
                continue;
            }
            if slice[idx + 1..]
                .iter()
                .take(32)
                .any(|i| i.opcode.byte == 0x54)
            {
                return true;
            }
            if let Some(blk) = ctx.cfg.blocks.get(&pc) {
                let followed_by_sload = blk.edges.iter().any(|edge| {
                    ctx.blocks.contains(&edge.target_pc)
                        && ctx
                            .block_slice(edge.target_pc)
                            .is_some_and(|next| next.iter().take(8).any(|i| i.opcode.byte == 0x54))
                });
                if followed_by_sload {
                    return true;
                }
            }
        }
    }
    false
}

fn has_erc20_balance_or_allowance_check(ctx: &FunctionContext<'_>) -> bool {
    if !(ctx.has_reachable_opcode(0xfa) || ctx.has_reachable_opcode(0xf1)) {
        return false;
    }
    const ERC20_SELECTORS: [[u8; 4]; 3] = [
        [0x70, 0xa0, 0x82, 0x31], // balanceOf(address)
        [0xdd, 0x62, 0xed, 0x3e], // allowance(address,address)
        [0x23, 0xb8, 0x72, 0xdd], // transferFrom(address,address,uint256)
    ];
    ctx.blocks.iter().any(|&pc| {
        ctx.block_slice(pc).is_some_and(|slice| {
            slice.iter().any(|i| {
                i.opcode.byte == 0x63
                    && i.imm_as_selector4()
                        .is_some_and(|sel| ERC20_SELECTORS.contains(&sel))
            })
        })
    })
}

fn detect_unauthenticated_open_sponsorship(ctx: &FunctionContext<'_>, out: &mut Vec<Finding>) {
    let Some((return_pc, return_opcode)) = ctx.first_sponsoring_return() else {
        return;
    };
    if has_sponsor_signature_check(ctx)
        || has_allowlist_keccak_sload(ctx)
        || has_erc20_balance_or_allowance_check(ctx)
    {
        return;
    }
    out.push(Finding::new(
        Detector::UnauthenticatedOpenPaymasterSponsorship,
        Severity::Critical,
        ctx.spec,
        return_pc,
        return_opcode,
        format!(
            "{} returns success at pc {} without a sponsor signature, sender allowlist SLOAD(keccak256(...)), or ERC-20 balance/allowance check",
            ctx.spec.name, return_pc
        ),
    ));
}

// ---------------------------------------------------------------------------
// Detector 4: postOp revert-mode handling
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaintVal {
    Const(u64),
    Mode,
    Derived,
    Other,
}

fn block_inspects_postop_mode(slice: &[Instruction]) -> bool {
    let mut stack: Vec<TaintVal> = Vec::new();
    for insn in slice {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(TaintVal::Const(0)),
            0x60..=0x7f => {
                let val = insn
                    .imm_as_u64()
                    .map(TaintVal::Const)
                    .unwrap_or(TaintVal::Other);
                stack.push(val);
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    TaintVal::Other
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x35 => {
                let offset = stack.pop().unwrap_or(TaintVal::Other);
                if offset == TaintVal::Const(4) {
                    stack.push(TaintVal::Mode);
                } else {
                    stack.push(TaintVal::Other);
                }
            }
            0x57 => {
                let _dest = stack.pop();
                let cond = stack.pop().unwrap_or(TaintVal::Other);
                if matches!(cond, TaintVal::Mode | TaintVal::Derived) {
                    return true;
                }
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                let mut tainted = false;
                for _ in 0..inputs {
                    if let Some(v) = stack.pop()
                        && matches!(v, TaintVal::Mode | TaintVal::Derived)
                    {
                        tainted = true;
                    }
                }
                let out = if tainted {
                    TaintVal::Derived
                } else {
                    TaintVal::Other
                };
                for _ in 0..outputs {
                    stack.push(out);
                }
            }
        }
        if stack.len() > 128 {
            let drop_count = stack.len() - 128;
            stack.drain(0..drop_count);
        }
    }
    false
}

fn detect_postop_missing_mode_handling(ctx: &FunctionContext<'_>, out: &mut Vec<Finding>) {
    let sinks = callback_sinks(ctx);
    if sinks.is_empty() {
        return;
    }
    let mut grants = BTreeMap::new();
    for &pc in &ctx.blocks {
        if ctx.block_slice(pc).is_some_and(block_inspects_postop_mode) {
            grants.insert(pc, Grant::AllEdges);
        }
    }
    let protected = compute_must_protected(ctx, &grants);
    for (pc, block_pc, opcode) in sinks {
        if !protected.contains(&block_pc) {
            out.push(Finding::new(
                Detector::PostOpMissingRevertModeHandling,
                Severity::Medium,
                ctx.spec,
                pc,
                opcode,
                format!(
                    "postOp performs {} at pc {} without inspecting PostOpMode from CALLDATALOAD(4) on every path",
                    opcode, pc
                ),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Analyzer entry point
// ---------------------------------------------------------------------------

fn analyze_paymaster(raw_bytecode: &[u8]) -> PaymasterBundlerReport {
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let entries = discover_target_entries(&insns, &cfg);

    let mut findings = Vec::new();
    let mut function_reports = Vec::new();
    let mut reachable_union = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);

    for spec in FUNCTION_SPECS {
        let Some(&entry_pc) = entries.get(&spec.selector) else {
            continue;
        };
        let ctx = FunctionContext::new(spec, entry_pc, &insns, &cfg);
        reachable_union.extend(ctx.blocks.iter().copied());
        function_reports.push(FunctionReport {
            selector: hex4(spec.selector),
            name: spec.name.to_string(),
            erc4337_version: spec.version.to_string(),
            entry_pc,
            reachable_blocks: ctx.blocks.len(),
            dynamic_jumps: ctx.dynamic_jumps,
        });
        match spec.kind {
            FunctionKind::UserOpValidation => {
                detect_banned_validation_opcodes(&ctx, &mut findings);
            }
            FunctionKind::PaymasterOpValidation => {
                detect_banned_validation_opcodes(&ctx, &mut findings);
                detect_unprotected_paymaster_callbacks(&ctx, &mut findings);
                detect_unauthenticated_open_sponsorship(&ctx, &mut findings);
            }
            FunctionKind::PostOpCallback => {
                detect_unprotected_paymaster_callbacks(&ctx, &mut findings);
                detect_postop_missing_mode_handling(&ctx, &mut findings);
            }
        }
    }

    let mut detected_entrypoints = Vec::new();
    for &pc in &reachable_union {
        if let Some(blk) = cfg.blocks.get(&pc) {
            for insn in &insns[blk.insn_start..blk.insn_end] {
                if let Some(address) = push_as_address20(insn)
                    && let Some(ep) = CANONICAL_ENTRYPOINTS
                        .iter()
                        .find(|ep| ep.address == address)
                {
                    detected_entrypoints.push(EntryPointDetection {
                        version: ep.version.to_string(),
                        address: hex20(ep.address),
                        push_opcode: insn.opcode.name.to_string(),
                        pc: insn.pc,
                    });
                }
            }
        }
    }
    detected_entrypoints.sort_by(|a, b| {
        (a.pc, a.version.clone(), a.push_opcode.clone()).cmp(&(
            b.pc,
            b.version.clone(),
            b.push_opcode.clone(),
        ))
    });
    detected_entrypoints.dedup_by(|a, b| a.pc == b.pc && a.address == b.address);

    findings.sort_by(|a, b| {
        (
            a.severity.rank(),
            a.detector.as_str(),
            a.selector.clone(),
            a.pc,
            a.opcode.clone(),
        )
            .cmp(&(
                b.severity.rank(),
                b.detector.as_str(),
                b.selector.clone(),
                b.pc,
                b.opcode.clone(),
            ))
    });
    findings.dedup_by(|a, b| a.detector == b.detector && a.selector == b.selector && a.pc == b.pc);

    function_reports.sort_by(|a, b| {
        (a.selector.clone(), a.erc4337_version.clone())
            .cmp(&(b.selector.clone(), b.erc4337_version.clone()))
    });

    let mut summary = ReportSummary::default();
    for finding in &findings {
        match finding.severity {
            Severity::Critical => summary.critical += 1,
            Severity::High => summary.high += 1,
            Severity::Medium => summary.medium += 1,
        }
    }
    summary.total = findings.len();

    PaymasterBundlerReport {
        schema_version: 1,
        codehash: keccak256_hex(raw_bytecode),
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        metadata_stripped: metadata.is_some(),
        detected_entrypoints,
        functions: function_reports,
        findings,
        summary,
    }
}

// ---------------------------------------------------------------------------
// Test assembler and synthetic contract builders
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

    fn label(&mut self, name: &str) {
        let prev = self.labels.insert(name.to_string(), self.code.len());
        assert!(prev.is_none(), "duplicate label {name}");
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_exact(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= 32, "PUSH immediate too wide");
        if bytes.is_empty() {
            self.code.push(0x5f);
        } else {
            self.code.push(0x5f + bytes.len() as u8);
            self.code.extend_from_slice(bytes);
        }
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.code.push(0x5f);
        } else {
            let bytes = value.to_be_bytes();
            let first = bytes
                .iter()
                .position(|&b| b != 0)
                .expect("nonzero value has a nonzero byte");
            self.push_exact(&bytes[first..]);
        }
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.push_exact(&selector);
    }

    fn push_label(&mut self, label: &str) -> usize {
        self.code.push(0x61);
        let imm_pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((imm_pos, label.to_string()));
        imm_pos
    }

    fn jump(&mut self, label: &str) {
        let _ = self.push_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        let _ = self.push_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (imm_pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unresolved label {label}"));
            let addr = u16::try_from(target).expect("label offset fits PUSH2");
            let bytes = addr.to_be_bytes();
            self.code[imm_pos] = bytes[0];
            self.code[imm_pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], &str)]) {
    // selector = calldataload(0) >> 224
    asm.op(0x5f);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for &(selector, label) in entries {
        asm.op(0x80); // DUP1
        asm.push_selector(selector);
        asm.op(0x14); // EQ
        asm.push_label(label);
        asm.op(0x57); // JUMPI
    }
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
}

fn body_header(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.op(0x5b); // JUMPDEST
    asm.op(0x50); // POP selector left by dispatcher
}

fn single_function_contract(selector: [u8; 4], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(selector, "fn")]);
    body_header(&mut asm, "fn");
    body(&mut asm);
    asm.finish()
}

fn push_call_args_staticcall(asm: &mut Asm, target: &[u8]) {
    asm.push_u64(0x20); // retSize
    asm.push_u64(0x00); // retOffset
    asm.push_u64(0x80); // argsSize
    asm.push_u64(0x00); // argsOffset
    asm.push_exact(target);
    asm.op(0x5a); // GAS
}

fn emit_ecrecover_with_signer_check(asm: &mut Asm, revert_label: &str) {
    push_call_args_staticcall(asm, &[0x01]); // ecrecover precompile
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP call success flag
    asm.push_u64(0);
    asm.op(0x51); // MLOAD recovered signer
    asm.push_u64(0x05);
    asm.op(0x54); // SLOAD trusted signer
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(revert_label);
}

fn emit_return_success(asm: &mut Asm) {
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xf3); // RETURN
}

fn emit_guard_prefix_v07(asm: &mut Asm, revert_label: &str) {
    asm.push_exact(&EP_V07[4..]); // PUSH16 canonical v0.7 EntryPoint
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(revert_label);
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
}

fn cbor_metadata_tail(payload: &[u8]) -> Vec<u8> {
    // Valid solc-style CBOR map: {"solc": <bytes>} with arbitrary payload bytes.
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.push(0x58);
    cbor.push(payload.len() as u8);
    cbor.extend_from_slice(payload);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn findings_for(report: &PaymasterBundlerReport, detector: Detector) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect()
}

// ---------------------------------------------------------------------------
// Selector / Keccak self-checks
// ---------------------------------------------------------------------------

#[test]
fn keccak_known_empty_vector_is_self_consistent() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn keccak_validate_userop_v06_selector() {
    assert_eq!(
        selector_of(SIG_VALIDATE_USEROP_V06),
        SEL_VALIDATE_USEROP_V06
    );
    assert_eq!(hex4(selector_of(SIG_VALIDATE_USEROP_V06)), "0x3a871cdd");
}

#[test]
fn keccak_validate_userop_v07_selector() {
    assert_eq!(
        selector_of(SIG_VALIDATE_USEROP_V07),
        SEL_VALIDATE_USEROP_V07
    );
    assert_eq!(hex4(selector_of(SIG_VALIDATE_USEROP_V07)), "0x19822f7c");
}

#[test]
fn keccak_validate_paymaster_v06_selector() {
    assert_eq!(
        selector_of(SIG_VALIDATE_PAYMASTER_V06),
        SEL_VALIDATE_PAYMASTER_V06
    );
    assert_eq!(hex4(selector_of(SIG_VALIDATE_PAYMASTER_V06)), "0xf465c77e");
}

#[test]
fn keccak_validate_paymaster_v07_selector() {
    assert_eq!(
        selector_of(SIG_VALIDATE_PAYMASTER_V07),
        SEL_VALIDATE_PAYMASTER_V07
    );
    assert_eq!(hex4(selector_of(SIG_VALIDATE_PAYMASTER_V07)), "0x52b7512c");
}

#[test]
fn keccak_postop_v06_selector() {
    assert_eq!(selector_of(SIG_POSTOP_V06), SEL_POSTOP_V06);
    assert_eq!(hex4(selector_of(SIG_POSTOP_V06)), "0xa9a23409");
}

#[test]
fn keccak_postop_v07_selector() {
    assert_eq!(selector_of(SIG_POSTOP_V07), SEL_POSTOP_V07);
    assert_eq!(hex4(selector_of(SIG_POSTOP_V07)), "0x7c627b21");
}

#[test]
fn canonical_entrypoint_addresses_have_expected_forms() {
    assert_eq!(hex20(EP_V06), "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789");
    assert_eq!(hex20(EP_V07), "0x0000000071727de22e5e9d8baf0edac6f37da032");
    assert_eq!(hex20(EP_V08), "0x4337084d9e255ff0702461cf8895ce9e3b5ff108");
    assert_eq!(&EP_V07[..4], &[0, 0, 0, 0]);
    assert_eq!(EP_V07[4..].len(), 16);
}

// ---------------------------------------------------------------------------
// EntryPoint PUSH16 / PUSH20 detection
// ---------------------------------------------------------------------------

#[test]
fn entrypoint_v07_push16_left_zero_padding_detected() {
    let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    let detections: Vec<_> = report
        .detected_entrypoints
        .iter()
        .filter(|d| d.version == "v0.7")
        .collect();
    assert!(!detections.is_empty());
    assert!(detections.iter().all(|d| d.push_opcode == "PUSH16"));
    assert_eq!(detections[0].address, hex20(EP_V07));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn entrypoint_v06_and_v08_push20_detected() {
    for ep in [EP_V06, EP_V08] {
        let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
            a.push_exact(&ep);
            a.op(0x33);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("rev");
            emit_return_success(a);
            emit_revert_block(a, "rev");
        });
        let report = analyze_paymaster(&code);
        let detection = report
            .detected_entrypoints
            .iter()
            .find(|d| d.address == hex20(ep))
            .expect("canonical PUSH20 EntryPoint should be detected");
        assert_eq!(detection.push_opcode, "PUSH20");
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

// ---------------------------------------------------------------------------
// Detector 1: ERC-7562 banned validation opcodes
// ---------------------------------------------------------------------------

#[test]
fn banned_validation_opcode_table_all_flagged_with_exact_pc() {
    const BANNED: [(u8, &str); 17] = [
        (0x31, "BALANCE"),
        (0x32, "ORIGIN"),
        (0x3a, "GASPRICE"),
        (0x40, "BLOCKHASH"),
        (0x41, "COINBASE"),
        (0x42, "TIMESTAMP"),
        (0x43, "NUMBER"),
        (0x44, "PREVRANDAO"),
        (0x45, "GASLIMIT"),
        (0x47, "SELFBALANCE"),
        (0x48, "BASEFEE"),
        (0x49, "BLOBHASH"),
        (0x4a, "BLOBBASEFEE"),
        (0xf0, "CREATE"),
        (0xf5, "CREATE2"),
        (0xfe, "INVALID"),
        (0xff, "SELFDESTRUCT"),
    ];
    for (byte, name) in BANNED {
        let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
            a.op(byte);
            a.op(0x00);
        });
        let report = analyze_paymaster(&code);
        let findings = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
        assert_eq!(
            findings.len(),
            1,
            "expected exactly one finding for {name}: {:?}",
            report.findings
        );
        let finding = findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.opcode, name);
        let insns = disassemble(&code);
        let at_pc = insns
            .iter()
            .find(|i| i.pc == finding.pc)
            .expect("finding PC must point at a real instruction");
        assert_eq!(at_pc.opcode.byte, byte);
        assert_eq!(at_pc.opcode.name, name);
    }
}

#[test]
fn banned_validation_opcode_all_four_validation_selectors() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_USEROP_V06, "u6"),
            (SEL_VALIDATE_USEROP_V07, "u7"),
            (SEL_VALIDATE_PAYMASTER_V06, "p6"),
            (SEL_VALIDATE_PAYMASTER_V07, "p7"),
        ],
    );
    body_header(&mut asm, "u6");
    asm.op(0x32); // ORIGIN
    asm.op(0x00);
    body_header(&mut asm, "u7");
    asm.op(0x3a); // GASPRICE
    asm.op(0x00);
    body_header(&mut asm, "p6");
    asm.op(0x42); // TIMESTAMP
    asm.op(0x50);
    asm.op(0x00);
    body_header(&mut asm, "p7");
    asm.op(0x47); // SELFBALANCE
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_paymaster(&asm.finish());
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    let opcodes: BTreeSet<&str> = banned.iter().map(|f| f.opcode.as_str()).collect();
    assert_eq!(
        opcodes,
        BTreeSet::from(["ORIGIN", "GASPRICE", "TIMESTAMP", "SELFBALANCE"])
    );
    let selectors: BTreeSet<&str> = banned.iter().map(|f| f.selector.as_str()).collect();
    assert_eq!(
        selectors,
        BTreeSet::from(["0x3a871cdd", "0x19822f7c", "0xf465c77e", "0x52b7512c"])
    );
}

#[test]
fn timestamp_selfbalance_in_execute_and_postop_not_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_PAYMASTER_V07, "validate"),
            ([0xb6, 0x1d, 0x27, 0xf6], "execute"),
            (SEL_POSTOP_V07, "postop"),
        ],
    );
    body_header(&mut asm, "validate");
    emit_ecrecover_with_signer_check(&mut asm, "vrev");
    emit_return_success(&mut asm);
    emit_revert_block(&mut asm, "vrev");

    body_header(&mut asm, "execute");
    asm.op(0x42); // TIMESTAMP allowed outside validation
    asm.op(0x47); // SELFBALANCE allowed outside validation
    asm.op(0x50);
    asm.op(0x50);
    emit_return_success(&mut asm);

    body_header(&mut asm, "postop");
    asm.op(0x42); // TIMESTAMP allowed in postOp
    asm.op(0x50);
    emit_return_success(&mut asm);

    let report = analyze_paymaster(&asm.finish());
    assert!(
        findings_for(&report, Detector::Erc7562BannedValidationOpcode).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn banned_opcode_unreachable_after_revert_not_flagged() {
    let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0xfd); // REVERT
        a.op(0x42); // unreachable TIMESTAMP
        a.op(0x43); // unreachable NUMBER
        a.op(0xfe); // unreachable INVALID
        a.op(0x00);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::Erc7562BannedValidationOpcode).is_empty(),
        "{:?}",
        report.findings
    );
}

#[test]
fn invalid_reachable_flagged_but_unreachable_invalid_ignored() {
    let reachable = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        a.op(0xfe);
        a.op(0x00);
    });
    let report = analyze_paymaster(&reachable);
    let findings = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].opcode, "INVALID");

    let unreachable = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0xfd);
        a.op(0xfe);
    });
    let report = analyze_paymaster(&unreachable);
    assert!(
        findings_for(&report, Detector::Erc7562BannedValidationOpcode).is_empty(),
        "{:?}",
        report.findings
    );
}

#[test]
fn cbor_metadata_antispoof_strips_banned_opcodes_and_fake_selectors() {
    let mut code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        emit_ecrecover_with_signer_check(a, "vrev");
        emit_return_success(a);
        emit_revert_block(a, "vrev");
    });
    let mut payload = Vec::new();
    payload.extend_from_slice(&SEL_POSTOP_V07);
    payload.extend_from_slice(&SEL_VALIDATE_PAYMASTER_V07);
    payload.extend_from_slice(&[0x42, 0x43, 0x47, 0xfe, 0xff, 0xf1, 0x55]);
    code.extend_from_slice(&cbor_metadata_tail(&payload));

    let report = analyze_paymaster(&code);
    assert!(report.metadata_stripped);
    assert!(report.exec_len < report.raw_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.functions.len() == 1);
}

// ---------------------------------------------------------------------------
// Detector 2: unprotected paymaster callbacks
// ---------------------------------------------------------------------------

#[test]
fn unprotected_paymaster_sstore_without_guard_critical() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55); // SSTORE
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    let findings = findings_for(&report, Detector::UnprotectedPaymasterCallback);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].opcode, "SSTORE");
    assert_eq!(findings[0].function, "validatePaymasterUserOp");
}

#[test]
fn unprotected_postop_call_without_guard_critical() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1); // CALL
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_paymaster(&code);
    let findings = findings_for(&report, Detector::UnprotectedPaymasterCallback);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].opcode, "CALL");
    assert_eq!(findings[0].function, "postOp");
}

#[test]
fn caller_guard_accepts_all_canonical_entrypoints_including_push16() {
    for ep in [EP_V06, EP_V07, EP_V08] {
        let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
            if ep == EP_V07 {
                a.push_exact(&ep[4..]); // PUSH16 leading-zero EntryPoint
            } else {
                a.push_exact(&ep);
            }
            a.op(0x33); // CALLER
            a.op(0x14); // EQ
            a.op(0x15); // ISZERO
            a.jumpi("rev");
            a.push_u64(0);
            a.push_u64(0);
            a.op(0x55); // SSTORE protected
            emit_return_success(a);
            emit_revert_block(a, "rev");
        });
        let report = analyze_paymaster(&code);
        assert!(
            findings_for(&report, Detector::UnprotectedPaymasterCallback).is_empty(),
            "guard should accept {}: {:?}",
            hex20(ep),
            report.findings
        );
    }
}

#[test]
fn caller_guard_accepts_sload_entrypoint_slot() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0x10);
        a.op(0x54); // SLOAD(epSlot)
        a.op(0x33); // CALLER
        a.op(0x14); // EQ
        a.op(0x15);
        a.jumpi("rev");
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).is_empty(),
        "{:?}",
        report.findings
    );
}

#[test]
fn caller_guard_rejects_origin_as_caller_substitute() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_exact(&EP_V07[4..]);
        a.op(0x32); // ORIGIN, not CALLER
        a.op(0x14);
        a.op(0x15);
        a.jumpi("rev");
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn caller_guard_rejects_inverted_polarity() {
    let branch_reverts_when_equal = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_exact(&EP_V07[4..]);
        a.op(0x33);
        a.op(0x14); // CALLER == ep
        a.jumpi("rev"); // equal jumps to revert; non-equal falls through
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&branch_reverts_when_equal);
    assert_eq!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).len(),
        1,
        "{:?}",
        report.findings
    );

    let double_iszero_inversion = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_exact(&EP_V07[4..]);
        a.op(0x33);
        a.op(0x14);
        a.op(0x15); // ISZERO
        a.op(0x15); // ISZERO -> equal jumps to revert
        a.jumpi("rev");
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&double_iszero_inversion);
    assert_eq!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn caller_guard_rejects_non_dominating_check_at_join() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.op(0x34); // CALLVALUE condition
        a.jumpi("guard_path");
        a.jump("join"); // unguarded path

        a.label("guard_path");
        a.op(0x5b);
        a.push_exact(&EP_V07[4..]);
        a.op(0x33);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("rev");
        a.jump("join"); // guarded path

        emit_revert_block(a, "rev");

        a.label("join");
        a.op(0x5b);
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55); // sink after merge, one path skipped guard
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn caller_guard_after_sink_does_not_protect_sink() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55); // SSTORE BEFORE guard
        emit_guard_prefix_v07(a, "rev");
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    let findings = findings_for(&report, Detector::UnprotectedPaymasterCallback);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].opcode, "SSTORE");
}

// ---------------------------------------------------------------------------
// Detector 3: unauthenticated open paymaster sponsorship
// ---------------------------------------------------------------------------

#[test]
fn open_paymaster_success_return_without_auth_is_critical() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    let findings = findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].opcode, "RETURN");
}

#[test]
fn open_paymaster_always_reverting_is_not_flagged() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0xfd);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
}

#[test]
fn open_paymaster_unchecked_ecrecover_without_signer_comparison_is_flagged() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        push_call_args_staticcall(a, &[0x01]);
        a.op(0xfa);
        a.op(0x50);
        a.push_u64(0);
        a.op(0x51); // MLOAD recovered signer but never compare it
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn open_paymaster_accepts_ecrecover_with_trusted_signer_comparison() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        emit_ecrecover_with_signer_check(a, "rev");
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn open_paymaster_accepts_isvalidsignature_selector() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_selector([0x16, 0x26, 0xba, 0x7e]);
        a.push_u64(0);
        a.op(0x52); // MSTORE
        push_call_args_staticcall(a, &[0x11; 20]);
        a.op(0xfa);
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn open_paymaster_accepts_allowlist_keccak_sload() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x20); // KECCAK256
        a.op(0x54); // SLOAD(keccak256(...))
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn open_paymaster_accepts_erc20_balance_allowance_transferfrom() {
    for sel in [
        [0x70, 0xa0, 0x82, 0x31],
        [0xdd, 0x62, 0xed, 0x3e],
        [0x23, 0xb8, 0x72, 0xdd],
    ] {
        let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
            a.push_selector(sel);
            a.push_u64(0);
            a.op(0x52);
            push_call_args_staticcall(a, &[0x22; 20]);
            a.op(0xfa);
            a.op(0x50);
            emit_return_success(a);
        });
        let report = analyze_paymaster(&code);
        assert!(
            findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
            "selector {} should satisfy auth: {:?}",
            hex4(sel),
            report.findings
        );
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn open_paymaster_auth_in_unreachable_code_or_other_function_not_counted() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_PAYMASTER_V07, "validate"),
            ([0xb6, 0x1d, 0x27, 0xf6], "execute"),
        ],
    );
    body_header(&mut asm, "validate");
    emit_return_success(&mut asm);
    // Unreachable after RETURN: ecrecover-looking instructions must not count.
    push_call_args_staticcall(&mut asm, &[0x01]);
    asm.op(0xfa);
    asm.op(0x50);

    body_header(&mut asm, "execute");
    push_call_args_staticcall(&mut asm, &[0x01]);
    asm.op(0xfa);
    asm.op(0x50);
    emit_return_success(&mut asm);

    let report = analyze_paymaster(&asm.finish());
    let findings = findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].function, "validatePaymasterUserOp");
    assert_eq!(findings[0].selector, hex4(SEL_VALIDATE_PAYMASTER_V07));
}

// ---------------------------------------------------------------------------
// Detector 4: postOp revert-mode handling
// ---------------------------------------------------------------------------

fn clean_mode_checked_postop_body(asm: &mut Asm) {
    emit_guard_prefix_v07(asm, "prev");
    asm.push_u64(4);
    asm.op(0x35); // CALLDATALOAD(4) -> mode
    asm.push_u64(1);
    asm.op(0x14); // EQ
    asm.jumpi("mode1");
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1); // CALL settlement
    asm.op(0x50);
    asm.op(0x00);

    asm.label("mode1");
    asm.op(0x5b);
    emit_return_success(asm);
    emit_revert_block(asm, "prev");
}

#[test]
fn postop_missing_mode_with_call_flagged_medium() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1); // CALL without mode inspection
        a.op(0x50);
        a.op(0x00);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).is_empty(),
        "{:?}",
        report.findings
    );
    let findings = findings_for(&report, Detector::PostOpMissingRevertModeHandling);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].opcode, "CALL");
}

#[test]
fn postop_missing_mode_with_sstore_v06_flagged() {
    let code = single_function_contract(SEL_POSTOP_V06, |a| {
        a.push_exact(&EP_V06);
        a.op(0x33);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("rev");
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55); // SSTORE settlement without mode inspection
        a.op(0x00);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnprotectedPaymasterCallback).is_empty(),
        "{:?}",
        report.findings
    );
    let findings = findings_for(&report, Detector::PostOpMissingRevertModeHandling);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].opcode, "SSTORE");
    assert_eq!(findings[0].erc4337_version, "v0.6");
    assert_eq!(findings[0].selector, hex4(SEL_POSTOP_V06));
}

#[test]
fn postop_load_then_pop_is_treated_as_missing_mode() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        a.push_u64(4);
        a.op(0x35); // CALLDATALOAD(4)
        a.op(0x50); // POP: mode ignored
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1);
        a.op(0x50);
        a.op(0x00);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::PostOpMissingRevertModeHandling).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn postop_mode_checked_clean_control_has_no_findings() {
    let code = single_function_contract(SEL_POSTOP_V07, clean_mode_checked_postop_body);
    let report = analyze_paymaster(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn postop_wrong_calldata_offset_for_mode_is_flagged() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        a.push_u64(0x24); // wrong offset, second parameter not mode
        a.op(0x35);
        a.push_u64(2);
        a.op(0x14);
        a.jumpi("other");
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1);
        a.op(0x50);
        a.op(0x00);

        a.label("other");
        a.op(0x5b);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::PostOpMissingRevertModeHandling).len(),
        1,
        "{:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Clean controls, combined detector report, determinism, pipeline reuse
// ---------------------------------------------------------------------------

#[test]
fn clean_verifying_paymaster_v07_has_zero_findings() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_PAYMASTER_V07, "validate"),
            ([0xb6, 0x1d, 0x27, 0xf6], "execute"),
        ],
    );
    body_header(&mut asm, "validate");
    emit_guard_prefix_v07(&mut asm, "vrev");
    emit_ecrecover_with_signer_check(&mut asm, "vrev");
    emit_return_success(&mut asm);
    emit_revert_block(&mut asm, "vrev");

    body_header(&mut asm, "execute");
    asm.op(0x42); // TIMESTAMP allowed in execute
    asm.op(0x47); // SELFBALANCE allowed in execute
    asm.op(0x50);
    asm.op(0x50);
    emit_return_success(&mut asm);

    let report = analyze_paymaster(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let ep = report
        .detected_entrypoints
        .iter()
        .find(|d| d.version == "v0.7")
        .expect("v0.7 PUSH16 EntryPoint guard should be detected");
    assert_eq!(ep.push_opcode, "PUSH16");
    assert!(
        report
            .functions
            .iter()
            .any(|f| f.name == "validatePaymasterUserOp")
    );
}

#[test]
fn clean_erc20_token_paymaster_with_mode_checked_postop_has_zero_findings() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_PAYMASTER_V07, "validate"),
            (SEL_POSTOP_V07, "postop"),
        ],
    );
    body_header(&mut asm, "validate");
    emit_guard_prefix_v07(&mut asm, "vrev");
    asm.push_selector([0xdd, 0x62, 0xed, 0x3e]); // allowance(address,address)
    asm.push_u64(0);
    asm.op(0x52);
    push_call_args_staticcall(&mut asm, &[0x11; 20]);
    asm.op(0xfa);
    asm.op(0x50);
    emit_return_success(&mut asm);
    emit_revert_block(&mut asm, "vrev");

    body_header(&mut asm, "postop");
    clean_mode_checked_postop_body(&mut asm);

    let report = analyze_paymaster(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.functions.len(), 2);
    assert_eq!(report.summary.total, 0);
}

#[test]
fn combined_report_surfaces_all_four_detectors() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_USEROP_V07, "u7"),
            (SEL_VALIDATE_PAYMASTER_V07, "p7"),
            (SEL_POSTOP_V07, "post"),
        ],
    );
    body_header(&mut asm, "u7");
    asm.op(0x32); // ORIGIN banned
    asm.op(0x00);

    body_header(&mut asm, "p7");
    asm.op(0x42); // TIMESTAMP banned
    asm.op(0x50);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x55); // unprotected SSTORE
    emit_return_success(&mut asm); // unauthenticated success

    body_header(&mut asm, "post");
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1); // unprotected CALL without mode inspection
    asm.op(0x50);
    asm.op(0x00);

    let report = analyze_paymaster(&asm.finish());
    let detectors: BTreeSet<Detector> = report.findings.iter().map(|f| f.detector).collect();
    assert_eq!(
        detectors,
        BTreeSet::from([
            Detector::Erc7562BannedValidationOpcode,
            Detector::UnprotectedPaymasterCallback,
            Detector::UnauthenticatedOpenPaymasterSponsorship,
            Detector::PostOpMissingRevertModeHandling,
        ])
    );
    assert_eq!(report.summary.total, report.findings.len());
    assert_eq!(
        report.summary.critical + report.summary.high + report.summary.medium,
        report.summary.total
    );
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[(SEL_VALIDATE_PAYMASTER_V07, "p7"), (SEL_POSTOP_V07, "post")],
    );
    body_header(&mut asm, "p7");
    asm.op(0x42);
    asm.op(0x50);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x55);
    emit_return_success(&mut asm);

    body_header(&mut asm, "post");
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1);
    asm.op(0x50);
    asm.op(0x00);

    let code = asm.finish();
    let report_a = analyze_paymaster(&code);
    let report_b = analyze_paymaster(&code);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize report");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("Erc7562BannedValidationOpcode"));
    for pair in report_a.findings.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        let key_a = (
            a.severity.rank(),
            a.detector.as_str(),
            a.selector.as_str(),
            a.pc,
            a.opcode.as_str(),
        );
        let key_b = (
            b.severity.rank(),
            b.detector.as_str(),
            b.selector.as_str(),
            b.pc,
            b.opcode.as_str(),
        );
        assert!(key_a <= key_b, "findings must be deterministically sorted");
    }
}

#[test]
fn reuses_evm_re_analysis_pipeline_metadata_and_cfg() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        push_call_args_staticcall(a, &[0x01]);
        a.op(0xfa);
        a.op(0x50);
        emit_return_success(a);
    });
    let (analysis, insns, cfg) = analyze_bytecode(&code);
    assert_eq!(analysis.raw_len, code.len());
    assert!(!insns.is_empty());
    assert!(!cfg.blocks.is_empty());
    let report = analyze_paymaster(&code);
    assert_eq!(report.codehash, analysis.codehash);
    assert_eq!(report.raw_len, analysis.raw_len);
    assert_eq!(report.exec_len, analysis.exec_len);
}

// ---------------------------------------------------------------------------
// 24 KiB adversarial latency bounds and unreachable anti-spoof
// ---------------------------------------------------------------------------

#[test]
fn adversarial_24kib_linear_chain_latency_under_one_second() {
    const BLOCKS: usize = 5200;
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_VALIDATE_USEROP_V07, "fn")]);
    body_header(&mut asm, "fn");
    asm.jump("b0");
    for i in 0..BLOCKS {
        let name = format!("b{i}");
        asm.label(&name);
        asm.op(0x5b);
        if i + 1 < BLOCKS {
            let next = format!("b{}", i + 1);
            asm.jump(&next);
        } else {
            asm.op(0x42); // reachable TIMESTAMP at end of long chain
            asm.op(0x50);
            asm.push_u64(0);
            asm.push_u64(0);
            asm.op(0xfd);
        }
    }
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "fixture size {}", code.len());
    let started = Instant::now();
    let report = analyze_paymaster(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "24 KiB linear chain analysis took {elapsed:?}"
    );
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert!(!banned.is_empty());
    assert!(banned.iter().any(|f| f.opcode == "TIMESTAMP"));
}

#[test]
fn adversarial_24kib_branching_chain_latency_under_one_second() {
    const BLOCKS: usize = 3600;
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_VALIDATE_USEROP_V07, "fn")]);
    body_header(&mut asm, "fn");
    asm.jump("b0");
    for i in 0..BLOCKS {
        let name = format!("b{i}");
        asm.label(&name);
        asm.op(0x5b);
        if i + 1 < BLOCKS {
            let next = format!("b{}", i + 1);
            asm.op(0x34); // CALLVALUE condition
            asm.jumpi(&next);
            asm.op(0x00); // STOP fallthrough
        } else {
            asm.op(0x47); // reachable SELFBALANCE at end
            asm.op(0x50);
            asm.push_u64(0);
            asm.push_u64(0);
            asm.op(0xfd);
        }
    }
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "fixture size {}", code.len());
    let started = Instant::now();
    let report = analyze_paymaster(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "24 KiB branching chain analysis took {elapsed:?}"
    );
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert!(banned.iter().any(|f| f.opcode == "SELFBALANCE"));
}

#[test]
fn adversarial_24kib_unreachable_data_ignored_latency_under_one_second() {
    let mut code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0xfd); // REVERT
    });
    let filler = [0x42, 0x43, 0x47, 0xfe, 0x55, 0xf1, 0x32, 0x3a];
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&filler);
    }
    assert!(code.len() >= 24 * 1024);
    let started = Instant::now();
    let report = analyze_paymaster(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "24 KiB unreachable data analysis took {elapsed:?}"
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Red-team hardening regressions
// ---------------------------------------------------------------------------

#[test]
fn validation_banned_opcode_in_internal_helper_via_jump_is_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_VALIDATE_PAYMASTER_V07, "validate")]);
    body_header(&mut asm, "validate");
    asm.jump("helper");
    asm.label("helper");
    asm.op(0x5b); // JUMPDEST
    asm.op(0x42); // TIMESTAMP in internal helper
    asm.op(0x50);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);

    let report = analyze_paymaster(&asm.finish());
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert_eq!(banned.len(), 1, "{:?}", report.findings);
    assert_eq!(banned[0].opcode, "TIMESTAMP");
    assert_eq!(banned[0].function, "validatePaymasterUserOp");
    assert_eq!(banned[0].selector, hex4(SEL_VALIDATE_PAYMASTER_V07));
}

#[test]
fn banned_opcode_in_execute_helper_not_flagged_for_validation() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_USEROP_V07, "validate"),
            ([0xb6, 0x1d, 0x27, 0xf6], "execute"),
        ],
    );
    body_header(&mut asm, "validate");
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);

    body_header(&mut asm, "execute");
    asm.jump("exec_helper");
    asm.label("exec_helper");
    asm.op(0x5b);
    asm.op(0x42); // TIMESTAMP allowed in execute helper
    asm.op(0x44); // PREVRANDAO allowed in execute helper
    asm.op(0x50);
    asm.op(0x50);
    emit_return_success(&mut asm);

    let report = analyze_paymaster(&asm.finish());
    assert!(
        findings_for(&report, Detector::Erc7562BannedValidationOpcode).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc7562_gas_immediately_before_staticcall_is_not_flagged() {
    let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        push_call_args_staticcall(a, &[0x11; 20]); // emits GAS; STATICCALL
        a.op(0xfa);
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::Erc7562BannedValidationOpcode).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc7562_standalone_gas_in_validation_is_flagged() {
    let code = single_function_contract(SEL_VALIDATE_USEROP_V07, |a| {
        a.op(0x5a); // standalone GAS not followed by a call opcode
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert_eq!(banned.len(), 1, "{:?}", report.findings);
    assert_eq!(banned[0].opcode, "GAS");
    assert_eq!(banned[0].severity, Severity::High);
}

#[test]
fn caller_guard_rejects_decoy_push_and_unrelated_sload_comparison() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_exact(&EP_V07[4..]);
        a.op(0x50); // POP canonical EntryPoint push
        a.push_u64(0);
        a.op(0x54); // SLOAD unrelated value
        a.op(0x50); // POP
        a.op(0x33); // CALLER
        a.push_u64(0);
        a.op(0x14); // CALLER == 0, not EntryPoint
        a.op(0x15);
        a.jumpi("rev");
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x55); // unprotected SSTORE
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    let findings = findings_for(&report, Detector::UnprotectedPaymasterCallback);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].opcode, "SSTORE");
}

#[test]
fn caller_guard_decoy_in_validate_does_not_protect_unguarded_postop() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_VALIDATE_PAYMASTER_V07, "validate"),
            (SEL_POSTOP_V07, "postop"),
        ],
    );
    body_header(&mut asm, "validate");
    emit_guard_prefix_v07(&mut asm, "vrev");
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256 allowlist auth
    asm.op(0x54); // SLOAD(keccak256(...))
    asm.op(0x50);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x55); // guarded SSTORE
    emit_return_success(&mut asm);
    emit_revert_block(&mut asm, "vrev");

    body_header(&mut asm, "postop");
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1); // unguarded CALL in postOp
    asm.op(0x50);
    asm.op(0x00);

    let report = analyze_paymaster(&asm.finish());
    let findings = findings_for(&report, Detector::UnprotectedPaymasterCallback);
    assert_eq!(findings.len(), 1, "{:?}", report.findings);
    assert_eq!(findings[0].function, "postOp");
    assert_eq!(findings[0].opcode, "CALL");
    assert!(
        findings
            .iter()
            .all(|f| f.function != "validatePaymasterUserOp")
    );
}

#[test]
fn open_paymaster_sig_validation_failed_stub_is_not_flagged() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(1); // value
        a.push_u64(0); // offset
        a.op(0x52); // MSTORE mem[0] = 1
        a.push_u64(0x20); // return size
        a.push_u64(0); // return offset
        a.op(0xf3); // RETURN validationData = SIG_VALIDATION_FAILED
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn open_paymaster_unchecked_ecrecover_pop_only_is_flagged() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        push_call_args_staticcall(a, &[0x01]);
        a.op(0xfa);
        a.op(0x50);
        emit_return_success(a);
    });
    let report = analyze_paymaster(&code);
    assert_eq!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn open_paymaster_accepts_solidity_and_vyper_allowlist_orderings() {
    for (first, second) in [(0x01u64, 0x02u64), (0x02u64, 0x01u64)] {
        let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
            a.push_u64(first); // slot or sender depending on compiler
            a.push_u64(second);
            a.op(0x20); // KECCAK256
            a.op(0x54); // SLOAD(keccak256(...))
            a.op(0x50);
            emit_return_success(a);
        });
        let report = analyze_paymaster(&code);
        assert!(
            findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
            "order ({first:#x}, {second:#x}): {:?}",
            report.findings
        );
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn postop_noop_without_sinks_is_not_flagged() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn postop_eq_calldataload4_two_clean() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        a.push_u64(4);
        a.op(0x35); // CALLDATALOAD(4) -> PostOpMode
        a.push_u64(2);
        a.op(0x14); // EQ(..., PostOpMode.postOpReverted)
        a.jumpi("reverted");
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1); // settlement CALL
        a.op(0x50);
        a.op(0x00);

        a.label("reverted");
        a.op(0x5b);
        emit_return_success(a);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn postop_iszero_calldataload4_clean() {
    let code = single_function_contract(SEL_POSTOP_V07, |a| {
        emit_guard_prefix_v07(a, "rev");
        a.push_u64(4);
        a.op(0x35); // CALLDATALOAD(4)
        a.op(0x15); // ISZERO -> opSucceeded
        a.jumpi("succeeded");
        emit_return_success(a);

        a.label("succeeded");
        a.op(0x5b);
        for _ in 0..7 {
            a.op(0x5f);
        }
        a.op(0xf1);
        a.op(0x50);
        a.op(0x00);
        emit_revert_block(a, "rev");
    });
    let report = analyze_paymaster(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn postop_context_and_actual_gas_cost_offsets_are_flagged() {
    for offset in [0x24u64, 0x44u64] {
        let code = single_function_contract(SEL_POSTOP_V07, |a| {
            emit_guard_prefix_v07(a, "rev");
            a.push_u64(offset);
            a.op(0x35); // CALLDATALOAD(36) context or CALLDATALOAD(68) actualGasCost
            a.push_u64(1);
            a.op(0x14);
            a.jumpi("other");
            for _ in 0..7 {
                a.op(0x5f);
            }
            a.op(0xf1);
            a.op(0x50);
            a.op(0x00);

            a.label("other");
            a.op(0x5b);
            emit_return_success(a);
            emit_revert_block(a, "rev");
        });
        let report = analyze_paymaster(&code);
        assert_eq!(
            findings_for(&report, Detector::PostOpMissingRevertModeHandling).len(),
            1,
            "offset {offset:#x}: {:?}",
            report.findings
        );
    }
}

#[test]
fn unreachable_data_with_fake_selectors_and_cbor_tail_never_false_positives() {
    let mut code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        a.push_u64(0);
        a.push_u64(0);
        a.op(0x20);
        a.op(0x54);
        a.op(0x50);
        emit_return_success(a);
    });
    code.extend_from_slice(&[0x42, 0x44, 0xff, 0xf0, 0x31, 0x55, 0xf1, 0xfe]);
    code.extend_from_slice(&SEL_POSTOP_V07);
    code.extend_from_slice(&SEL_VALIDATE_PAYMASTER_V07);
    code.extend_from_slice(&[0x55, 0xf1, 0x44, 0xff]);
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0x42, 0x44, 0xff, 0x55, 0xf1, 0xfe]);
    payload.extend_from_slice(&SEL_POSTOP_V07);
    code.extend_from_slice(&cbor_metadata_tail(&payload));

    let report = analyze_paymaster(&code);
    assert!(report.metadata_stripped);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].name, "validatePaymasterUserOp");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn validation_banned_opcode_in_internal_helper_with_dynamic_return_is_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_VALIDATE_PAYMASTER_V07, "validate")]);
    body_header(&mut asm, "validate");
    let _ = asm.push_label("after"); // return PC kept on stack
    asm.jump("helper");
    asm.label("after");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);

    asm.label("helper");
    asm.op(0x5b);
    asm.op(0x42); // TIMESTAMP in helper
    asm.op(0x50);
    asm.op(0x56); // dynamic JUMP back to return PC

    let report = analyze_paymaster(&asm.finish());
    let banned = findings_for(&report, Detector::Erc7562BannedValidationOpcode);
    assert_eq!(banned.len(), 1, "{:?}", report.findings);
    assert_eq!(banned[0].opcode, "TIMESTAMP");
}

#[test]
fn open_paymaster_abi_encoded_sig_validation_failed_stub_is_not_flagged() {
    let code = single_function_contract(SEL_VALIDATE_PAYMASTER_V07, |a| {
        // ABI return (bytes(""), 1): word0=0x40 offset, word1=1 validationData,
        // word2=0 context length.
        a.push_u64(0x40);
        a.push_u64(0);
        a.op(0x52);
        a.push_u64(1);
        a.push_u64(0x20);
        a.op(0x52);
        a.push_u64(0);
        a.push_u64(0x40);
        a.op(0x52);
        a.push_u64(0x60);
        a.push_u64(0);
        a.op(0xf3);
    });
    let report = analyze_paymaster(&code);
    assert!(
        findings_for(&report, Detector::UnauthenticatedOpenPaymasterSponsorship).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
