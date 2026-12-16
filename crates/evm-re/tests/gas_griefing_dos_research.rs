//! Stage-3 research prototype: bytecode-level gas-griefing and liveness-DoS detection.
//!
//! This integration test intentionally lives entirely in `tests/` so it can be developed and
//! reviewed without touching `crates/evm-re/src/`. It reuses the public disassembler, CFG,
//! selector/dispatch, metadata, and hashing APIs from `evm-re`.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::selector::FunctionEntry;
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_FUNCTION_BLOCKS: usize = 1024;
const MAX_LOOPS: usize = 256;
const LOOP_CONST_CAP_MAX: u64 = 1_000_000;

const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

const RELAYER_SIGNATURES: &[&str] = &[
    "execute(address,bytes)",
    "execute(bytes)",
    "execute(address,uint256,bytes)",
    "execute(address,bytes,bytes)",
    "execute(bytes32)",
    "relay(address,bytes)",
    "relay(bytes)",
    "relay(address,uint256,bytes)",
    "relayCall(address,bytes)",
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes32,bytes)",
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes32,uint256,bytes)",
];

/// Deterministic JSON report of gas-griefing and liveness-DoS findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GasGriefingReport {
    schema_version: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    function_count: usize,
    findings: Vec<GasFinding>,
    counts: FindingCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GasFinding {
    anti_pattern: String,
    severity: String,
    /// Primary PC of the finding (normally the CALL or SSTORE instruction).
    pc: usize,
    call_pc: Option<usize>,
    loop_header_pc: Option<usize>,
    selector: Option<String>,
    function_entry_pc: Option<usize>,
    detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct FindingCounts {
    high: usize,
    medium: usize,
    info: usize,
    total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrackedVal {
    Const(u64),
    Gas,
    Compare {
        involves_gas: bool,
        /// Set when one side is a constant and the other side is dynamic.
        dynamic_const_operand: Option<u64>,
    },
    CallResult(usize),
    CallFailure(usize),
    CalldataLoad,
    Sload,
    CallValue,
    Caller,
    Other,
}

impl TrackedVal {
    fn as_const(&self) -> Option<u64> {
        match self {
            TrackedVal::Const(v) => Some(*v),
            _ => None,
        }
    }

    fn is_gas(&self) -> bool {
        matches!(self, TrackedVal::Gas)
    }
}

#[derive(Debug, Clone)]
struct CallSite {
    pc: usize,
    gas: TrackedVal,
    value: TrackedVal,
    failure_reverts: bool,
    erc20_transfer_selector_seen: bool,
}

#[derive(Debug, Clone, Default)]
struct BlockSim {
    calls: Vec<CallSite>,
    sstore_pcs: Vec<usize>,
    sload_pcs: Vec<usize>,
    calldataload_pcs: Vec<usize>,
    branch_cond: Option<TrackedVal>,
    branch_true_pc: Option<usize>,
    branch_false_pc: Option<usize>,
    transfer_selector_seen: bool,
    gas_check_reverts: bool,
}

#[derive(Debug, Clone)]
struct NaturalLoop {
    header_pc: usize,
    blocks: BTreeSet<usize>,
}

fn stack_pop(stack: &mut Vec<TrackedVal>) -> TrackedVal {
    stack.pop().unwrap_or(TrackedVal::Other)
}

fn apply_binary_op(op: u8, a: TrackedVal, b: TrackedVal) -> TrackedVal {
    if a.is_gas() || b.is_gas() {
        return TrackedVal::Gas;
    }
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        let folded = match op {
            0x01 => Some(x.wrapping_add(y)),
            0x02 => Some(x.wrapping_mul(y)),
            0x03 => Some(x.wrapping_sub(y)),
            0x04 if y != 0 => Some(x / y),
            0x06 if y != 0 => Some(x % y),
            0x16 => Some(x & y),
            0x17 => Some(x | y),
            0x18 => Some(x ^ y),
            _ => None,
        };
        if let Some(v) = folded {
            return TrackedVal::Const(v);
        }
    }
    TrackedVal::Other
}

fn apply_compare(a: TrackedVal, b: TrackedVal) -> TrackedVal {
    let involves_gas = a.is_gas() || b.is_gas();
    let dynamic_const_operand = match (a.as_const(), b.as_const()) {
        (Some(v), None) => Some(v),
        (None, Some(v)) => Some(v),
        _ => None,
    };
    TrackedVal::Compare {
        involves_gas,
        dynamic_const_operand,
    }
}

fn apply_iszero(arg: TrackedVal) -> TrackedVal {
    match arg {
        TrackedVal::Const(v) => TrackedVal::Const(u64::from(v == 0)),
        TrackedVal::Gas => TrackedVal::Gas,
        TrackedVal::CallResult(id) => TrackedVal::CallFailure(id),
        TrackedVal::CallFailure(id) => TrackedVal::CallResult(id),
        TrackedVal::Compare {
            involves_gas,
            dynamic_const_operand,
        } => TrackedVal::Compare {
            involves_gas,
            dynamic_const_operand,
        },
        _ => TrackedVal::Other,
    }
}

fn block_leads_to_revert(cfg: &ControlFlowGraph, start_pc: usize, max_hops: usize) -> bool {
    let mut queue = VecDeque::from([(start_pc, 0usize)]);
    let mut seen = BTreeSet::new();
    while let Some((pc, depth)) = queue.pop_front() {
        if !seen.insert(pc) {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if blk.ends_with_revert {
            return true;
        }
        if depth >= max_hops {
            continue;
        }
        for edge in &blk.edges {
            queue.push_back((edge.target_pc, depth + 1));
        }
    }
    false
}

fn simulate_block(insns: &[Instruction], cfg: &ControlFlowGraph, blk: &BasicBlock) -> BlockSim {
    let mut out = BlockSim::default();
    let mut stack: Vec<TrackedVal> = Vec::with_capacity(64);

    for insn in &insns[blk.insn_start..blk.insn_end] {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(TrackedVal::Const(0)),
            0x60..=0x7f => {
                if insn.immediate.len() == 4
                    && insn.imm_as_selector4() == Some(ERC20_TRANSFER_SELECTOR)
                {
                    out.transfer_selector_seen = true;
                }
                if let Some(v) = insn.imm_as_u64() {
                    stack.push(TrackedVal::Const(v));
                } else {
                    stack.push(TrackedVal::Other);
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(TrackedVal::Other);
                }
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = stack_pop(&mut stack);
            }
            0x15 => {
                let arg = stack_pop(&mut stack);
                stack.push(apply_iszero(arg));
            }
            0x19 => {
                let arg = stack_pop(&mut stack);
                match arg {
                    TrackedVal::Const(v) => stack.push(TrackedVal::Const(!v)),
                    TrackedVal::Gas => stack.push(TrackedVal::Gas),
                    _ => stack.push(TrackedVal::Other),
                }
            }
            0x10..=0x14 => {
                let a = stack_pop(&mut stack);
                let b = stack_pop(&mut stack);
                stack.push(apply_compare(a, b));
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0b | 0x16
            | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
                let a = stack_pop(&mut stack);
                let b = stack_pop(&mut stack);
                stack.push(apply_binary_op(byte, a, b));
            }
            0x30 => stack.push(TrackedVal::Other),
            0x32 => stack.push(TrackedVal::Other),
            0x33 => stack.push(TrackedVal::Caller),
            0x34 => stack.push(TrackedVal::CallValue),
            0x35 => {
                let _off = stack_pop(&mut stack);
                out.calldataload_pcs.push(insn.pc);
                stack.push(TrackedVal::CalldataLoad);
            }
            0x36 => stack.push(TrackedVal::Other),
            0x3d => stack.push(TrackedVal::Other),
            0x54 => {
                let _slot = stack_pop(&mut stack);
                out.sload_pcs.push(insn.pc);
                stack.push(TrackedVal::Sload);
            }
            0x55 => {
                let _slot = stack_pop(&mut stack);
                let _value = stack_pop(&mut stack);
                out.sstore_pcs.push(insn.pc);
            }
            0x5a => {
                stack.push(TrackedVal::Gas);
            }
            0x20 => {
                let _off = stack_pop(&mut stack);
                let _size = stack_pop(&mut stack);
                stack.push(TrackedVal::Other);
            }
            0x51 | 0x5c => {
                let _ = stack_pop(&mut stack);
                stack.push(TrackedVal::Other);
            }
            0x52 | 0x53 | 0x5d => {
                let _ = stack_pop(&mut stack);
                let _ = stack_pop(&mut stack);
            }
            0xf1 => {
                let gas = stack_pop(&mut stack);
                let _to = stack_pop(&mut stack);
                let value = stack_pop(&mut stack);
                let _in_offset = stack_pop(&mut stack);
                let _in_size = stack_pop(&mut stack);
                let _out_offset = stack_pop(&mut stack);
                let _out_size = stack_pop(&mut stack);
                let id = out.calls.len();
                out.calls.push(CallSite {
                    pc: insn.pc,
                    gas,
                    value,
                    failure_reverts: false,
                    erc20_transfer_selector_seen: out.transfer_selector_seen,
                });
                stack.push(TrackedVal::CallResult(id));
            }
            0x57 => {
                let _dest = stack_pop(&mut stack);
                let cond = stack_pop(&mut stack);
                out.branch_cond = Some(cond);
            }
            0x56 => {
                let _dest = stack_pop(&mut stack);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = stack_pop(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(TrackedVal::Other);
                }
            }
        }
    }

    out.branch_true_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    out.branch_false_pc = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);

    if let Some(cond) = &out.branch_cond {
        match cond {
            TrackedVal::CallResult(id) => {
                if let Some(call) = out.calls.get_mut(*id)
                    && out
                        .branch_false_pc
                        .is_some_and(|pc| block_leads_to_revert(cfg, pc, 2))
                {
                    call.failure_reverts = true;
                }
            }
            TrackedVal::CallFailure(id) => {
                if let Some(call) = out.calls.get_mut(*id)
                    && out
                        .branch_true_pc
                        .is_some_and(|pc| block_leads_to_revert(cfg, pc, 2))
                {
                    call.failure_reverts = true;
                }
            }
            TrackedVal::Compare {
                involves_gas: true, ..
            } => {
                let true_reverts = out
                    .branch_true_pc
                    .is_some_and(|pc| block_leads_to_revert(cfg, pc, 2));
                let false_reverts = out
                    .branch_false_pc
                    .is_some_and(|pc| block_leads_to_revert(cfg, pc, 2));
                out.gas_check_reverts = true_reverts || false_reverts;
            }
            _ => {}
        }
    }

    out
}

fn find_natural_loops(cfg: &ControlFlowGraph, reachable: &BTreeSet<usize>) -> Vec<NaturalLoop> {
    if !reachable.contains(&0) || !cfg.blocks.contains_key(&0) {
        return Vec::new();
    }

    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &block_pc in reachable {
        if let Some(blk) = cfg.blocks.get(&block_pc) {
            for edge in &blk.edges {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().push(block_pc);
                }
            }
        }
    }

    let mut state: BTreeMap<usize, u8> = BTreeMap::new();
    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();
    let mut back_edges: Vec<(usize, usize)> = Vec::new();
    state.insert(0, 1);
    dfs_stack.push((0, 0));

    while let Some((u, edge_idx)) = dfs_stack.pop() {
        let Some(blk) = cfg.blocks.get(&u) else {
            state.insert(u, 2);
            continue;
        };
        if edge_idx < blk.edges.len() {
            dfs_stack.push((u, edge_idx + 1));
            let v = blk.edges[edge_idx].target_pc;
            if !reachable.contains(&v) {
                continue;
            }
            match state.get(&v).copied().unwrap_or(0) {
                0 => {
                    state.insert(v, 1);
                    dfs_stack.push((v, 0));
                }
                1 => back_edges.push((u, v)),
                _ => {}
            }
        } else {
            state.insert(u, 2);
        }
    }

    back_edges.sort_unstable();
    let mut seen = BTreeSet::new();
    let mut loops = Vec::new();

    for (latch_pc, header_pc) in back_edges {
        if loops.len() >= MAX_LOOPS {
            break;
        }
        let mut nodes = BTreeSet::new();
        nodes.insert(header_pc);
        let mut work = VecDeque::new();
        if nodes.insert(latch_pc) {
            work.push_back(latch_pc);
        }
        if latch_pc == header_pc {
            work.push_back(latch_pc);
        }
        while let Some(node) = work.pop_front() {
            if node == header_pc {
                continue;
            }
            if let Some(ps) = preds.get(&node) {
                for &pred in ps {
                    if nodes.insert(pred) {
                        work.push_back(pred);
                    }
                }
            }
        }
        let key = (header_pc, nodes.iter().copied().collect::<Vec<_>>());
        if seen.insert(key) {
            loops.push(NaturalLoop {
                header_pc,
                blocks: nodes,
            });
        }
    }

    loops
}

fn relayer_selectors() -> BTreeSet<String> {
    RELAYER_SIGNATURES
        .iter()
        .map(|sig| {
            let hash = keccak256_hex(sig.as_bytes());
            format!("0x{}", &hash[2..10])
        })
        .collect()
}

fn selector_for_block(
    functions: &[FunctionEntry],
    reach: &BTreeMap<String, BTreeSet<usize>>,
    block_pc: usize,
) -> Option<(String, usize)> {
    for func in functions {
        if let Some(blocks) = reach.get(&func.selector)
            && blocks.contains(&block_pc)
        {
            return Some((func.selector.clone(), func.entry_pc));
        }
    }
    None
}

fn sorted_findings(mut findings: Vec<GasFinding>) -> Vec<GasFinding> {
    let severity_rank = |s: &str| match s {
        "High" => 0,
        "Medium" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.anti_pattern.cmp(&b.anti_pattern))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.loop_header_pc.cmp(&b.loop_header_pc))
            .then_with(|| a.call_pc.cmp(&b.call_pc))
            .then_with(|| a.selector.cmp(&b.selector))
    });
    findings
}

fn analyze_gas_griefing(raw_bytecode: &[u8]) -> GasGriefingReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let reachable = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);

    let mut sims: BTreeMap<usize, BlockSim> = BTreeMap::new();
    for &block_pc in &reachable {
        if let Some(blk) = cfg.blocks.get(&block_pc) {
            sims.insert(block_pc, simulate_block(&insns, &cfg, blk));
        }
    }

    let mut func_reach: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for func in &analysis.dispatch.functions {
        let blocks = cfg.reachable_from(func.entry_pc, MAX_FUNCTION_BLOCKS);
        func_reach.insert(func.selector.clone(), blocks);
    }

    let mut findings: Vec<GasFinding> = Vec::new();
    let loops = find_natural_loops(&cfg, &reachable);

    // Detector 1 and 4: natural-loop patterns.
    for lp in &loops {
        let mut loop_calls: Vec<(usize, CallSite)> = Vec::new();
        let mut loop_has_transfer_selector = false;
        let mut has_sstore = false;
        let mut has_sload = false;
        let mut has_calldataload = false;
        let mut capped = false;
        let mut first_sstore_pc: Option<(usize, usize)> = None;

        for &block_pc in &lp.blocks {
            let Some(sim) = sims.get(&block_pc) else {
                continue;
            };
            if sim.transfer_selector_seen {
                loop_has_transfer_selector = true;
            }
            for call in &sim.calls {
                loop_calls.push((block_pc, call.clone()));
            }
            if !sim.sstore_pcs.is_empty() {
                has_sstore = true;
                for &sstore_pc in &sim.sstore_pcs {
                    if first_sstore_pc.is_none_or(|(pc, _)| sstore_pc < pc) {
                        first_sstore_pc = Some((sstore_pc, block_pc));
                    }
                }
            }
            if !sim.sload_pcs.is_empty() {
                has_sload = true;
            }
            if !sim.calldataload_pcs.is_empty() {
                has_calldataload = true;
            }
            if let Some(TrackedVal::Compare {
                dynamic_const_operand: Some(v),
                ..
            }) = &sim.branch_cond
                && *v <= LOOP_CONST_CAP_MAX
            {
                capped = true;
            }
        }

        for (call_block_pc, call) in loop_calls {
            let eth_transfer = matches!(call.value, TrackedVal::Const(v) if v > 0)
                || matches!(call.value, TrackedVal::CallValue);
            let erc20_transfer = call.erc20_transfer_selector_seen || loop_has_transfer_selector;
            if (eth_transfer || erc20_transfer) && call.failure_reverts {
                let (selector, function_entry_pc) = match selector_for_block(
                    &analysis.dispatch.functions,
                    &func_reach,
                    call_block_pc,
                ) {
                    Some((sel, entry)) => (Some(sel), Some(entry)),
                    None => (None, None),
                };
                findings.push(GasFinding {
                    anti_pattern: "PushPaymentLoopDos".to_string(),
                    severity: "High".to_string(),
                    pc: call.pc,
                    call_pc: Some(call.pc),
                    loop_header_pc: Some(lp.header_pc),
                    selector,
                    function_entry_pc,
                    detail: "Payment CALL inside natural loop reverts the whole transaction on call failure"
                        .to_string(),
                });
            }
        }

        if has_sstore && (has_sload || has_calldataload) && !capped {
            let (sstore_pc, sstore_block_pc) =
                first_sstore_pc.unwrap_or((lp.header_pc, lp.header_pc));
            let (selector, function_entry_pc) = match selector_for_block(
                &analysis.dispatch.functions,
                &func_reach,
                sstore_block_pc,
            ) {
                Some((sel, entry)) => (Some(sel), Some(entry)),
                None => (None, None),
            };
            let severity = if has_sload { "High" } else { "Medium" };
            let bound_kind = if has_sload { "SLOAD" } else { "CALLDATALOAD" };
            findings.push(GasFinding {
                anti_pattern: "UnboundedStorageWriteLoop".to_string(),
                severity: severity.to_string(),
                pc: sstore_pc,
                call_pc: None,
                loop_header_pc: Some(lp.header_pc),
                selector,
                function_entry_pc,
                detail: format!(
                    "SSTORE inside {bound_kind}-bounded natural loop without a constant upper-bound cap"
                ),
            });
        }
    }

    // Detector 2: hardcoded / implicit 2300-gas stipend CALLs.
    for (&block_pc, sim) in &sims {
        for call in &sim.calls {
            let hardcoded_2300 = matches!(call.gas, TrackedVal::Const(2300));
            let implicit_2300 = matches!(call.gas, TrackedVal::Const(0))
                && call.value.as_const().is_some_and(|v| v > 0);
            if hardcoded_2300 || implicit_2300 {
                let (selector, function_entry_pc) =
                    match selector_for_block(&analysis.dispatch.functions, &func_reach, block_pc) {
                        Some((sel, entry)) => (Some(sel), Some(entry)),
                        None => (None, None),
                    };
                let detail = if hardcoded_2300 {
                    "CALL forwards hardcoded 2300 gas (0x08fc) stipend to callee"
                } else {
                    "CALL with gas=0 and non-zero value relies on implicit 2300 gas stipend"
                };
                findings.push(GasFinding {
                    anti_pattern: "Hardcoded2300GasStipend".to_string(),
                    severity: "Medium".to_string(),
                    pc: call.pc,
                    call_pc: Some(call.pc),
                    loop_header_pc: None,
                    selector,
                    function_entry_pc,
                    detail: detail.to_string(),
                });
            }
        }
    }

    // Detector 3: relayer / meta-transaction gas griefing.
    let relayer_selectors = relayer_selectors();
    for func in &analysis.dispatch.functions {
        if !relayer_selectors.contains(&func.selector) {
            continue;
        }
        let Some(freach) = func_reach.get(&func.selector) else {
            continue;
        };
        let has_sstore = freach
            .iter()
            .any(|pc| sims.get(pc).is_some_and(|sim| !sim.sstore_pcs.is_empty()));
        if !has_sstore {
            continue;
        }
        let has_gas_check = freach
            .iter()
            .any(|pc| sims.get(pc).is_some_and(|sim| sim.gas_check_reverts));
        if has_gas_check {
            continue;
        }
        for &block_pc in freach {
            let Some(sim) = sims.get(&block_pc) else {
                continue;
            };
            for call in &sim.calls {
                if call.failure_reverts {
                    continue;
                }
                findings.push(GasFinding {
                    anti_pattern: "RelayerGasGriefing".to_string(),
                    severity: "High".to_string(),
                    pc: call.pc,
                    call_pc: Some(call.pc),
                    loop_header_pc: None,
                    selector: Some(func.selector.clone()),
                    function_entry_pc: Some(func.entry_pc),
                    detail: "Relayer marks state/nonce used while swallowing inner CALL failure without a GAS min / EIP-150 63/64th check"
                        .to_string(),
                });
            }
        }
    }

    let findings = sorted_findings(findings);
    let mut counts = FindingCounts::default();
    for finding in &findings {
        match finding.severity.as_str() {
            "High" => counts.high += 1,
            "Medium" => counts.medium += 1,
            _ => counts.info += 1,
        }
        counts.total += 1;
    }

    GasGriefingReport {
        schema_version: "gas-griefing-research-v1".to_string(),
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        instruction_count: analysis.instruction_count,
        block_count: analysis.block_count,
        function_count: analysis.dispatch.functions.len(),
        findings,
        counts,
    }
}

// ---------------------------------------------------------------------------
// Compact label-resolving assembler for synthetic test bytecode.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Item {
    Byte(u8),
    Push(Vec<u8>),
    Label(String),
    Jump(String),
    JumpI(String),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
struct Asm {
    items: Vec<Item>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(mut self, byte: u8) -> Self {
        self.items.push(Item::Byte(byte));
        self
    }

    fn push(mut self, bytes: &[u8]) -> Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.items.push(Item::Push(bytes.to_vec()));
        self
    }

    fn push_u8(self, value: u8) -> Self {
        self.push(&[value])
    }

    fn push_u16(self, value: u16) -> Self {
        self.push(&value.to_be_bytes())
    }

    fn selector(self, sel: [u8; 4]) -> Self {
        self.push(&sel)
    }

    fn label(mut self, name: &str) -> Self {
        self.items.push(Item::Label(name.to_string()));
        self
    }

    fn jump(mut self, target: &str) -> Self {
        self.items.push(Item::Jump(target.to_string()));
        self
    }

    fn jumpi(mut self, target: &str) -> Self {
        self.items.push(Item::JumpI(target.to_string()));
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.items.push(Item::Raw(bytes.to_vec()));
        self
    }

    fn build(&self) -> Vec<u8> {
        let mut labels: BTreeMap<&str, usize> = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                Item::Byte(_) => pc += 1,
                Item::Push(bytes) => pc += 1 + bytes.len(),
                Item::Label(name) => {
                    labels.insert(name.as_str(), pc);
                }
                Item::Jump(_) | Item::JumpI(_) => pc += 4,
                Item::Raw(bytes) => pc += bytes.len(),
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                Item::Byte(b) => out.push(*b),
                Item::Push(bytes) => {
                    out.push(0x60 + (bytes.len() as u8 - 1));
                    out.extend_from_slice(bytes);
                }
                Item::Label(_) => {}
                Item::Jump(name) | Item::JumpI(name) => {
                    let target = *labels.get(name.as_str()).expect("label defined");
                    assert!(target <= u16::MAX as usize);
                    out.push(0x61);
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                    out.push(if matches!(item, Item::Jump(_)) {
                        0x56
                    } else {
                        0x57
                    });
                }
                Item::Raw(bytes) => out.extend_from_slice(bytes),
            }
        }
        out
    }
}

fn selector_bytes(signature: &str) -> [u8; 4] {
    let hash = keccak256_hex(signature.as_bytes());
    let value = u32::from_str_radix(&hash[2..10], 16).expect("valid selector hex");
    value.to_be_bytes()
}

/// Wrap a single-selector function body in a minimal Solidity-style dispatcher.
fn wrap_function<F>(signature: &str, body: F) -> Vec<u8>
where
    F: FnOnce(Asm) -> Asm,
{
    let sel = selector_bytes(signature);
    let asm = Asm::new()
        .push_u8(0x04)
        .op(0x36) // CALLDATASIZE
        .op(0x10) // LT: calldatasize < 4
        .jumpi("dispatch_revert")
        .op(0x5f)
        .op(0x35) // CALLDATALOAD(0)
        .push_u8(0xe0)
        .op(0x1c) // SHR(224)
        .op(0x80) // DUP1
        .selector(sel)
        .op(0x14) // EQ
        .jumpi("function_body")
        .jump("dispatch_revert")
        .label("dispatch_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .label("function_body")
        .op(0x5b);
    body(asm).build()
}

impl Asm {
    fn then_gas(self, gas: Asm) -> Asm {
        let mut combined = self;
        combined.items.extend(gas.items);
        combined
    }
}

fn push_call_args_with_gas(value: u8, gas: Asm) -> Asm {
    Asm::new()
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(value)
        .push_u8(0xaa)
        .then_gas(gas)
}

fn push_payment_loop_body(transfer_selector: bool) -> Asm {
    let mut asm = Asm::new().label("pay_loop").op(0x5b);
    if transfer_selector {
        asm = asm.selector(ERC20_TRANSFER_SELECTOR).op(0x50);
    }
    asm.push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .op(0x5a) // GAS
        .op(0xf1) // CALL
        .op(0x15) // ISZERO
        .jumpi("pay_revert")
        .jump("pay_loop")
        .label("pay_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
}

fn findings_of<'a>(report: &'a GasGriefingReport, kind: &str) -> Vec<&'a GasFinding> {
    report
        .findings
        .iter()
        .filter(|finding| finding.anti_pattern == kind)
        .collect()
}

// ---------------------------------------------------------------------------
// Tests: >= 14 offline research tests.
// ---------------------------------------------------------------------------

#[test]
fn push_payment_loop_dos_eth_call_revert_is_high() {
    let code = push_payment_loop_body(false).build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "PushPaymentLoopDos");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "High");
    assert!(hits[0].call_pc.is_some());
    assert!(hits[0].loop_header_pc.is_some());
    assert_eq!(report.counts.high, 1);
}

#[test]
fn push_payment_loop_dos_erc20_transfer_revert_is_high() {
    let code = push_payment_loop_body(true).build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "PushPaymentLoopDos");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "High");
}

#[test]
fn pull_payment_withdraw_outside_loop_is_safe() {
    let code = Asm::new()
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .op(0x5a)
        .op(0xf1)
        .op(0x15)
        .jumpi("withdraw_revert")
        .op(0x00)
        .label("withdraw_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "PushPaymentLoopDos").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn best_effort_loop_swallowing_failure_is_safe() {
    let code = Asm::new()
        .label("best_effort_loop")
        .op(0x5b)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .op(0x5a)
        .op(0xf1)
        .op(0x50) // ignore call result, no revert branch
        .jump("best_effort_loop")
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "PushPaymentLoopDos").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn hardcoded_2300_gas_stipend_is_medium() {
    let code = Asm::new()
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .push_u16(2300)
        .op(0xf1)
        .op(0x50)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "Hardcoded2300GasStipend");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "Medium");
    assert_eq!(report.counts.medium, 1);
}

#[test]
fn implicit_2300_stipend_zero_gas_nonzero_value_is_medium() {
    let code = Asm::new()
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .op(0x5f) // gas = 0
        .op(0xf1)
        .op(0x50)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "Hardcoded2300GasStipend");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "Medium");
}

#[test]
fn call_with_gas_opcode_is_safe() {
    let code = push_call_args_with_gas(0x01, Asm::new().op(0x5a))
        .op(0xf1)
        .op(0x50)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "Hardcoded2300GasStipend").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn call_zero_gas_zero_value_is_safe() {
    let code = push_call_args_with_gas(0x00, Asm::new().op(0x5f))
        .op(0xf1)
        .op(0x50)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "Hardcoded2300GasStipend").is_empty());
    assert!(report.findings.is_empty());
}

fn relayer_body(with_revert: bool, with_gas_check: bool) -> Vec<u8> {
    wrap_function("execute(address,bytes)", |mut asm| {
        if with_gas_check {
            asm = asm
                .push_u16(10_000)
                .op(0x5a) // GAS
                .op(0x10) // LT: gas < minGas
                .jumpi("body_gas_revert");
        }
        asm = asm
            .push_u8(0x00)
            .push_u8(0x00)
            .push_u8(0x00)
            .push_u8(0x00)
            .push_u8(0x00)
            .push_u8(0xbb)
            .push_u8(0x24)
            .op(0x35) // CALLDATALOAD(0x24) as user-controlled gas
            .op(0xf1); // CALL
        if with_revert {
            asm = asm.op(0x15).jumpi("body_call_revert");
        } else {
            asm = asm.op(0x50); // swallow inner call failure
        }
        asm = asm
            .push_u8(0x01)
            .push_u8(0x00)
            .op(0x55) // SSTORE nonce/executed marker
            .op(0x00);
        if with_revert {
            asm = asm
                .label("body_call_revert")
                .op(0x5b)
                .op(0x5f)
                .op(0x5f)
                .op(0xfd);
        }
        if with_gas_check {
            asm = asm
                .label("body_gas_revert")
                .op(0x5b)
                .op(0x5f)
                .op(0x5f)
                .op(0xfd);
        }
        asm
    })
}

#[test]
fn relayer_swallow_call_failure_no_gas_check_is_high() {
    let code = relayer_body(false, false);
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "RelayerGasGriefing");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "High");
    assert_eq!(
        hits[0].selector.as_deref(),
        Some(selector_hex("execute(address,bytes)").as_str())
    );
    assert!(hits[0].function_entry_pc.is_some());
}

fn selector_hex(signature: &str) -> String {
    let bytes = selector_bytes(signature);
    format!("0x{}", hex::encode(bytes))
}

#[test]
fn relayer_reverting_on_failure_is_safe() {
    let code = relayer_body(true, false);
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "RelayerGasGriefing").is_empty());
}

#[test]
fn relayer_with_gas_min_check_is_safe() {
    let code = relayer_body(false, true);
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "RelayerGasGriefing").is_empty());
}

#[test]
fn unbounded_sstore_loop_sload_bounded_is_high() {
    let code = Asm::new()
        .label("sstore_loop")
        .op(0x5b)
        .push_u8(0x00)
        .op(0x54) // SLOAD(0) dynamic bound
        .push_u8(0x00)
        .op(0x35) // CALLDATALOAD(0) dynamic counter
        .op(0x10) // LT
        .op(0x15) // ISZERO
        .jumpi("sstore_done")
        .push_u8(0x01)
        .push_u8(0x02)
        .op(0x55) // SSTORE
        .jump("sstore_loop")
        .label("sstore_done")
        .op(0x5b)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "UnboundedStorageWriteLoop");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "High");
    assert!(hits[0].loop_header_pc.is_some());
}

#[test]
fn unbounded_sstore_loop_calldataload_bounded_is_medium() {
    let code = Asm::new()
        .label("cd_loop")
        .op(0x5b)
        .push_u8(0x00)
        .op(0x35)
        .push_u8(0x20)
        .op(0x35)
        .op(0x10) // LT
        .op(0x15)
        .jumpi("cd_done")
        .push_u8(0x01)
        .push_u8(0x02)
        .op(0x55)
        .jump("cd_loop")
        .label("cd_done")
        .op(0x5b)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    let hits = findings_of(&report, "UnboundedStorageWriteLoop");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, "Medium");
}

#[test]
fn constant_bounded_sstore_loop_is_safe() {
    let code = Asm::new()
        .label("capped_loop")
        .op(0x5b)
        .push_u8(0x00)
        .op(0x54)
        .push_u8(0x08) // constant cap 8
        .op(0x10) // LT
        .op(0x15)
        .jumpi("capped_done")
        .push_u8(0x01)
        .push_u8(0x02)
        .op(0x55)
        .jump("capped_loop")
        .label("capped_done")
        .op(0x5b)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(findings_of(&report, "UnboundedStorageWriteLoop").is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn plain_erc20_has_zero_findings() {
    let transfer = selector_bytes("transfer(address,uint256)");
    let balance = selector_bytes("balanceOf(address)");
    let code = Asm::new()
        .push_u8(0x04)
        .op(0x36)
        .op(0x10)
        .jumpi("erc20_revert")
        .op(0x5f)
        .op(0x35)
        .push_u8(0xe0)
        .op(0x1c)
        .op(0x80)
        .selector(transfer)
        .op(0x14)
        .jumpi("erc20_transfer")
        .op(0x80)
        .selector(balance)
        .op(0x14)
        .jumpi("erc20_balance")
        .jump("erc20_revert")
        .label("erc20_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .label("erc20_transfer")
        .op(0x5b)
        .push_u8(0x01)
        .push_u8(0x00)
        .op(0x55) // SSTORE balance/allowance update
        .op(0x00)
        .label("erc20_balance")
        .op(0x5b)
        .push_u8(0x00)
        .op(0x54) // SLOAD balance
        .op(0x50)
        .op(0x00)
        .build();
    let report = analyze_gas_griefing(&code);
    assert_eq!(report.function_count, 2);
    assert!(
        report.findings.is_empty(),
        "plain ERC-20 should produce no findings: {:?}",
        report.findings
    );
}

#[test]
fn data_section_0x08fc_is_not_false_positive() {
    // Reachable prefix has an unrelated PUSH2 0x08fc value constant, then STOP. Appended data
    // bytes include PUSH2 0x08fc followed by CALL-like bytes, but are unreachable.
    let code = Asm::new()
        .push_u16(0x08fc)
        .op(0x50)
        .op(0x00)
        .raw(&[0x61, 0x08, 0xfc, 0x5f, 0xaa, 0xf1, 0x00])
        .build();
    let report = analyze_gas_griefing(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn empty_bytecode_is_safe_and_serializes() {
    let report = analyze_gas_griefing(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.instruction_count, 0);
    assert!(report.findings.is_empty());
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(json.contains("\"schema_version\":\"gas-griefing-research-v1\""));
}

#[test]
fn adversarial_24k_bytecode_has_bounded_latency_and_no_panics() {
    let mut bytes = vec![0u8; 24 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut bytes {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *b = (state >> 33) as u8;
    }
    let first = analyze_gas_griefing(&bytes);
    let second = analyze_gas_griefing(&bytes);
    assert_eq!(first.raw_len, 24 * 1024);
    assert_eq!(first, second);
    assert!(first.findings.len() <= 1024);
    let json_a = serde_json::to_string(&first).expect("serialize");
    let json_b = serde_json::to_string(&second).expect("serialize");
    assert_eq!(json_a, json_b);
}

#[test]
fn deterministic_json_report_orders_findings_stably() {
    // Combined contract: loop payment DoS and hardcoded 2300 CALL in one code object.
    let code = Asm::new()
        .label("det_loop")
        .op(0x5b)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x01)
        .push_u8(0xaa)
        .push_u16(2300)
        .op(0xf1)
        .op(0x15)
        .jumpi("det_revert")
        .jump("det_loop")
        .label("det_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .build();

    let report_a = analyze_gas_griefing(&code);
    let report_b = analyze_gas_griefing(&code);
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.counts.high, 1);
    assert_eq!(report_a.counts.medium, 1);
    assert_eq!(report_a.counts.total, 2);
    // High findings must precede Medium findings and remain deterministic.
    assert_eq!(report_a.findings[0].severity, "High");
    assert_eq!(report_a.findings[1].severity, "Medium");
    let json = serde_json::to_string_pretty(&report_a).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["counts"]["total"], 2);
    assert_eq!(parsed["findings"][0]["anti_pattern"], "PushPaymentLoopDos");
    assert_eq!(
        parsed["findings"][1]["anti_pattern"],
        "Hardcoded2300GasStipend"
    );
}
