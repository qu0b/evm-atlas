//! Stage-3 research prototype: multi-strategy selector dispatcher recovery and differential audit.
//!
//! This is a standalone integration-test module: it intentionally does not modify
//! `crates/evm-re/src/` so it stays conflict-free with Wave-1 work. It reuses the public
//! disassembler, metadata stripper, CFG builder and `evm_re::analyze_bytecode` pipeline, then
//! runs a stricter dispatcher-focused extractor and diffs the two across a broad offline corpus.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_DISPATCH_VISITS: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ExtractionMode {
    Unknown,
    RightAlignedShr,
    LegacyDiv,
    LeftAlignedPush32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DispatchKind {
    RightAlignedShr,
    LegacyDiv,
    LeftAlignedPush32,
    SubEquality,
    XorEquality,
    EqEquality,
    DiamondDynamic,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DispatchLayout {
    Linear,
    BinaryPivotLt,
    BinaryPivotGt,
    DiamondDynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stage3Selector {
    selector: String,
    body_pc: usize,
    dispatch_kind: DispatchKind,
    layout: DispatchLayout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DiamondDispatch {
    block_pc: usize,
    extraction: ExtractionMode,
    slot: Option<String>,
    has_keccak: bool,
    has_sload: bool,
    has_delegatecall: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stage3Analysis {
    selectors: Vec<Stage3Selector>,
    extraction_modes: Vec<ExtractionMode>,
    has_receive: bool,
    receive_pc: Option<usize>,
    has_fallback: bool,
    fallback_pc: Option<usize>,
    diamond: Option<DiamondDispatch>,
    has_dynamic_mapping: bool,
    dispatcher_blocks: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisitContext {
    Entry,
    Dispatch,
    ShortCalldataStub,
}

#[derive(Debug, Clone, Copy)]
struct WorkItem {
    pc: usize,
    mode: ExtractionMode,
    layout: DispatchLayout,
    ctx: VisitContext,
}

#[derive(Debug, Clone, Copy, Default)]
struct BlockFlags {
    call_dataload: bool,
    call_datasize: bool,
    call_value: bool,
}

impl BlockFlags {
    fn scan(b: &[Instruction]) -> Self {
        let mut f = Self::default();
        for insn in b {
            match insn.opcode.byte {
                0x35 => f.call_dataload = true,
                0x36 => f.call_datasize = true,
                0x34 => f.call_value = true,
                _ => {}
            }
        }
        f
    }
}

#[derive(Debug, Clone)]
enum BranchMatch {
    Selector {
        selector: [u8; 4],
        body_pc: usize,
        kind: DispatchKind,
        next_pc: Option<usize>,
    },
    Pivot {
        is_lt: bool,
        true_pc: Option<usize>,
        false_pc: Option<usize>,
    },
}

#[derive(Debug, Clone, Copy)]
enum CalldataGuard {
    Zero {
        zero_pc: Option<usize>,
        nonzero_pc: Option<usize>,
    },
    Short {
        short_pc: Option<usize>,
        not_short_pc: Option<usize>,
    },
}

fn format_selector(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

fn edge_target(block: &BasicBlock, kind: EdgeKind) -> Option<usize> {
    block
        .edges
        .iter()
        .find(|edge| edge.kind == kind)
        .map(|edge| edge.target_pc)
}

fn block_is_revert_sink(cfg: &ControlFlowGraph, pc: usize) -> bool {
    let mut current = pc;
    let mut seen = BTreeSet::new();
    for _ in 0..16 {
        if !seen.insert(current) {
            return false;
        }
        let Some(block) = cfg.blocks.get(&current) else {
            return false;
        };
        if block.ends_with_revert {
            return true;
        }
        if block.edges.len() == 1 && block.edges[0].kind == EdgeKind::Jump {
            current = block.edges[0].target_pc;
            continue;
        }
        return false;
    }
    false
}

fn looks_like_dispatch_block(cfg: &ControlFlowGraph, insns: &[Instruction], pc: usize) -> bool {
    fn inner(cfg: &ControlFlowGraph, insns: &[Instruction], pc: usize, depth: usize) -> bool {
        if depth > 2 {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            return false;
        };
        let b = &insns[block.insn_start..block.insn_end];
        let Some(last) = b.last() else {
            return false;
        };
        if last.opcode.byte == 0x57 {
            return true;
        }
        if last.opcode.byte == 0x56 {
            return block.edges.iter().any(|edge| {
                edge.kind == EdgeKind::Jump && inner(cfg, insns, edge.target_pc, depth + 1)
            });
        }
        b.iter()
            .any(|insn| matches!(insn.opcode.byte, 0x35 | 0x04 | 0x1c | 0x16))
    }
    inner(cfg, insns, pc, 0)
}

fn find_push_before(b: &[Instruction], idx: usize, max_steps: usize) -> Option<usize> {
    let mut i = idx;
    for _ in 0..max_steps {
        if i == 0 {
            break;
        }
        i -= 1;
        if b[i].opcode.is_push() {
            return Some(i);
        }
        if b[i].opcode.is_dup() || b[i].opcode.is_swap() {
            continue;
        }
        return None;
    }
    None
}

fn is_two_pow_224(word: &[u8; 32]) -> bool {
    word[0] == 0
        && word[1] == 0
        && word[2] == 0
        && word[3] == 1
        && word[4..].iter().all(|byte| *byte == 0)
}

fn is_left_aligned_mask(word: &[u8; 32]) -> bool {
    word[0..4].iter().all(|byte| *byte == 0xff) && word[4..].iter().all(|byte| *byte == 0)
}

/// Result of selector-extraction pattern detection within one basic block.
#[derive(Debug, Clone)]
struct ExtractionInfo {
    mode: ExtractionMode,
    /// Push indices that are extraction constants (calldata offset, shift count, divisor, mask)
    /// and must never be mistaken for selector comparison immediates.
    constants: BTreeSet<usize>,
}

/// Find a `PUSH0`/`PUSH1 0x00; CALLDATALOAD` immediately before `end_idx`.
fn find_zero_calldataload_before(
    b: &[Instruction],
    end_idx: usize,
    max_steps: usize,
) -> Option<usize> {
    let mut j = end_idx;
    let floor = end_idx.saturating_sub(max_steps);
    while j > floor {
        j -= 1;
        if b[j].opcode.byte == 0x35 {
            if j > 0 && b[j - 1].opcode.is_push() && b[j - 1].imm_as_u64() == Some(0) {
                return Some(j);
            }
            return None;
        }
        if !b[j].opcode.is_dup() && !b[j].opcode.is_swap() {
            return None;
        }
    }
    None
}

/// Detect selector extraction operations in one basic block and return the push indices that
/// belong to extraction constants (calldata offset, shift count, divisor, AND mask) so they are
/// never mistaken for selector comparison immediates. Extraction is only recognized when it is
/// rooted in `CALLDATALOAD(0)` and uses the exact 224-bit shift/divisor or a left-aligned
/// 4-byte AND mask; arbitrary body `PUSH32`/`AND` comparisons are not extraction.
fn detect_extraction(b: &[Instruction]) -> ExtractionInfo {
    let mut constants = BTreeSet::new();
    let mut saw_shr = false;
    let mut saw_div = false;
    let mut saw_and = false;
    for (i, insn) in b.iter().enumerate() {
        match insn.opcode.byte {
            0x1c => {
                if let Some(j) = find_push_before(b, i, 2)
                    && b[j].imm_as_u64() == Some(224)
                    && let Some(call_idx) = find_zero_calldataload_before(b, j, 2)
                {
                    constants.insert(j);
                    constants.insert(call_idx.saturating_sub(1));
                    saw_shr = true;
                }
            }
            0x04 => {
                if let Some(j) = find_push_before(b, i, 4)
                    && let Some(word) = b[j].imm_as_word32()
                    && is_two_pow_224(&word)
                    && let Some(call_idx) = find_zero_calldataload_before(b, j, 2)
                {
                    constants.insert(j);
                    constants.insert(call_idx.saturating_sub(1));
                    saw_div = true;
                }
            }
            0x16 => {
                if let Some(j) = find_push_before(b, i, 3)
                    && let Some(word) = b[j].imm_as_word32()
                    && is_left_aligned_mask(&word)
                    && let Some(call_idx) = find_zero_calldataload_before(b, j, 2)
                {
                    constants.insert(j);
                    constants.insert(call_idx.saturating_sub(1));
                    saw_and = true;
                }
            }
            _ => {}
        }
    }
    let mode = if saw_and {
        ExtractionMode::LeftAlignedPush32
    } else if saw_shr {
        ExtractionMode::RightAlignedShr
    } else if saw_div {
        ExtractionMode::LegacyDiv
    } else {
        ExtractionMode::Unknown
    };
    ExtractionInfo { mode, constants }
}

/// Minimal abstract stack provenance used to prove that a comparison actually operates on the
/// extracted selector rather than on some unrelated calldata word/body value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prov {
    Selector,
    CalldataWord,
    ConstZero,
    ConstShift224,
    ConstPow224,
    ConstLeftMask,
    ConstOther,
    Other,
}

impl Prov {
    fn is_const(self) -> bool {
        matches!(
            self,
            Prov::ConstZero
                | Prov::ConstShift224
                | Prov::ConstPow224
                | Prov::ConstLeftMask
                | Prov::ConstOther
        )
    }
}

fn push_prov(insn: &Instruction) -> Prov {
    if insn.opcode.byte == 0x5f {
        return Prov::ConstZero;
    }
    if let Some(value) = insn.imm_as_u64() {
        if value == 0 {
            return Prov::ConstZero;
        }
        if value == 224 {
            return Prov::ConstShift224;
        }
    }
    if let Some(word) = insn.imm_as_word32() {
        if is_two_pow_224(&word) {
            return Prov::ConstPow224;
        }
        if is_left_aligned_mask(&word) {
            return Prov::ConstLeftMask;
        }
    }
    Prov::ConstOther
}

fn pop_prov(stack: &mut Vec<Prov>) -> Prov {
    stack.pop().unwrap_or(Prov::Other)
}

/// Simulate the abstract provenance stack up to (but not including) instruction index `upto`.
/// For continuation dispatcher blocks the carried selector is seeded as the initial stack top.
fn simulate_stack_before(b: &[Instruction], upto: usize, seed_selector: bool) -> Vec<Prov> {
    let mut stack: Vec<Prov> = Vec::new();
    if seed_selector {
        stack.push(Prov::Selector);
    }
    let end = upto.min(b.len());
    for insn in &b[..end] {
        let op = insn.opcode.byte;
        match op {
            0x5f..=0x7f => stack.push(push_prov(insn)),
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let value = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    Prov::Other
                };
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = stack.pop();
            }
            0x35 => {
                let offset = pop_prov(&mut stack);
                stack.push(if offset == Prov::ConstZero {
                    Prov::CalldataWord
                } else {
                    Prov::Other
                });
            }
            0x1c => {
                // SHR pops the shift count first (top), then the value.
                let shift = pop_prov(&mut stack);
                let value = pop_prov(&mut stack);
                stack.push(
                    if shift == Prov::ConstShift224 && value == Prov::CalldataWord {
                        Prov::Selector
                    } else {
                        Prov::Other
                    },
                );
            }
            0x04 => {
                // DIV pops the dividend first (top), then the divisor.
                let dividend = pop_prov(&mut stack);
                let divisor = pop_prov(&mut stack);
                stack.push(
                    if dividend == Prov::CalldataWord && divisor == Prov::ConstPow224 {
                        Prov::Selector
                    } else {
                        Prov::Other
                    },
                );
            }
            0x16 => {
                let a = pop_prov(&mut stack);
                let b = pop_prov(&mut stack);
                let masked = (a == Prov::CalldataWord && b == Prov::ConstLeftMask)
                    || (a == Prov::ConstLeftMask && b == Prov::CalldataWord);
                stack.push(if masked { Prov::Selector } else { Prov::Other });
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = stack.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Prov::Other);
                }
            }
        }
    }
    stack
}

fn merge_mode(current: ExtractionMode, detected: ExtractionMode) -> ExtractionMode {
    if detected == ExtractionMode::Unknown {
        current
    } else {
        detected
    }
}

fn kind_for_eq(mode: ExtractionMode) -> DispatchKind {
    match mode {
        ExtractionMode::RightAlignedShr => DispatchKind::RightAlignedShr,
        ExtractionMode::LegacyDiv => DispatchKind::LegacyDiv,
        ExtractionMode::LeftAlignedPush32 => DispatchKind::LeftAlignedPush32,
        ExtractionMode::Unknown => DispatchKind::EqEquality,
    }
}

fn selector_from_constant(insn: &Instruction, mode: ExtractionMode) -> Option<[u8; 4]> {
    if insn.opcode.byte == 0x5f {
        return Some([0, 0, 0, 0]);
    }
    let word = insn.imm_as_word32()?;
    match mode {
        ExtractionMode::LeftAlignedPush32 => {
            if word[4..].iter().all(|byte| *byte == 0) {
                Some([word[0], word[1], word[2], word[3]])
            } else {
                None
            }
        }
        ExtractionMode::RightAlignedShr | ExtractionMode::LegacyDiv => {
            if word[..28].iter().all(|byte| *byte == 0) {
                Some([word[28], word[29], word[30], word[31]])
            } else {
                None
            }
        }
        ExtractionMode::Unknown => {
            if word[..28].iter().all(|byte| *byte == 0) {
                Some([word[28], word[29], word[30], word[31]])
            } else if word[4..].iter().all(|byte| *byte == 0) {
                Some([word[0], word[1], word[2], word[3]])
            } else {
                None
            }
        }
    }
}

fn find_compare_push(
    b: &[Instruction],
    cmp_idx: usize,
    extraction_constants: &BTreeSet<usize>,
) -> Option<usize> {
    let mut i = cmp_idx;
    let floor = cmp_idx.saturating_sub(6);
    while i > floor {
        i -= 1;
        let insn = &b[i];
        if insn.opcode.is_push() {
            if extraction_constants.contains(&i) {
                continue;
            }
            return Some(i);
        }
        if insn.opcode.is_dup() || insn.opcode.is_swap() {
            continue;
        }
        break;
    }
    None
}

fn classify_calldatasize_guard(b: &[Instruction], block: &BasicBlock) -> Option<CalldataGuard> {
    let n = b.len();
    if n < 3 || b[n - 1].opcode.byte != 0x57 {
        return None;
    }
    let true_pc = edge_target(block, EdgeKind::ConditionalJumpTrue);
    let false_pc = edge_target(block, EdgeKind::ConditionalJumpFalse);
    let cmp_idx = n - 3;
    match b[cmp_idx].opcode.byte {
        0x15 => {
            let mut pre = cmp_idx;
            if pre >= 1 && b[pre - 1].opcode.byte == 0x80 {
                pre -= 1;
            }
            if pre >= 1 && b[pre - 1].opcode.byte == 0x36 {
                return Some(CalldataGuard::Zero {
                    zero_pc: true_pc,
                    nonzero_pc: false_pc,
                });
            }
            None
        }
        0x10 | 0x11 => {
            let mut call_idx = None;
            let mut push_idx = None;
            let mut j = cmp_idx;
            let floor = cmp_idx.saturating_sub(4);
            while j > floor {
                j -= 1;
                let insn = &b[j];
                if insn.opcode.byte == 0x36 {
                    if call_idx.is_some() {
                        return None;
                    }
                    call_idx = Some(j);
                } else if insn.opcode.is_push() {
                    if push_idx.is_some()
                        || !insn.imm_as_u64().is_some_and(|v| (1..=4).contains(&v))
                    {
                        return None;
                    }
                    push_idx = Some(j);
                } else {
                    return None;
                }
                if let (Some(c), Some(p)) = (call_idx, push_idx) {
                    // The operand pushed later is the top of stack (first LT/GT operand).
                    let call_is_top = c > p;
                    let short_on_true = if b[cmp_idx].opcode.byte == 0x10 {
                        call_is_top
                    } else {
                        !call_is_top
                    };
                    let (short_pc, not_short_pc) = if short_on_true {
                        (true_pc, false_pc)
                    } else {
                        (false_pc, true_pc)
                    };
                    return Some(CalldataGuard::Short {
                        short_pc,
                        not_short_pc,
                    });
                }
            }
            None
        }
        0x14 => {
            let mut call_seen = false;
            let mut zero_seen = false;
            let mut j = cmp_idx;
            let floor = cmp_idx.saturating_sub(3);
            while j > floor {
                j -= 1;
                let insn = &b[j];
                if insn.opcode.byte == 0x36 {
                    if call_seen {
                        return None;
                    }
                    call_seen = true;
                } else if insn.opcode.is_push() {
                    if zero_seen || insn.imm_as_u64() != Some(0) {
                        return None;
                    }
                    zero_seen = true;
                } else {
                    return None;
                }
                if call_seen && zero_seen {
                    return Some(CalldataGuard::Zero {
                        zero_pc: true_pc,
                        nonzero_pc: false_pc,
                    });
                }
            }
            None
        }
        _ => None,
    }
}

fn classify_selector_branch(
    b: &[Instruction],
    block: &BasicBlock,
    mode: ExtractionMode,
    extraction_constants: &BTreeSet<usize>,
    flags: BlockFlags,
    seed_selector: bool,
) -> Option<BranchMatch> {
    let n = b.len();
    if n < 3 || b[n - 1].opcode.byte != 0x57 || !b[n - 2].opcode.is_push() {
        return None;
    }
    let true_pc = edge_target(block, EdgeKind::ConditionalJumpTrue);
    let false_pc = edge_target(block, EdgeKind::ConditionalJumpFalse);
    let mut idx = n - 3;
    let mut is_zero = false;

    if b[idx].opcode.byte == 0x15 {
        // Mined zero-selector comparison: `DUP1; ISZERO; PUSH <body>; JUMPI`.
        if idx >= 1
            && b[idx - 1].opcode.byte == 0x80
            && mode != ExtractionMode::Unknown
            && !flags.call_datasize
            && !flags.call_value
        {
            let stack = simulate_stack_before(b, idx, seed_selector);
            if stack.last() != Some(&Prov::Selector) {
                return None;
            }
            return Some(BranchMatch::Selector {
                selector: [0, 0, 0, 0],
                body_pc: true_pc?,
                kind: kind_for_eq(mode),
                next_pc: false_pc,
            });
        }
        is_zero = true;
        if idx == 0 {
            return None;
        }
        idx -= 1;
    }

    let op = b[idx].opcode.byte;
    if !matches!(op, 0x14 | 0x03 | 0x18 | 0x10 | 0x11) {
        return None;
    }
    if mode == ExtractionMode::Unknown {
        return None;
    }
    // Provenance check: one comparison operand must be the extracted selector and the other a
    // constant push. This rejects body `EQ(CALLDATALOAD(4), PUSH4 ...)` and `PUSH0 CALLDATALOAD`
    // comparisons without rejecting carried-selector continuation checks.
    let stack = simulate_stack_before(b, idx, seed_selector);
    if stack.len() < 2 {
        return None;
    }
    let top = stack[stack.len() - 1];
    let second = stack[stack.len() - 2];
    let selector_operands = (top == Prov::Selector && second.is_const())
        || (second == Prov::Selector && top.is_const());
    if !selector_operands {
        return None;
    }

    if matches!(op, 0x10 | 0x11) {
        find_compare_push(b, idx, extraction_constants)?;
        return Some(BranchMatch::Pivot {
            is_lt: op == 0x10,
            true_pc,
            false_pc,
        });
    }

    let const_idx = find_compare_push(b, idx, extraction_constants)?;
    let selector = selector_from_constant(&b[const_idx], mode)?;
    let kind = match op {
        0x03 => DispatchKind::SubEquality,
        0x18 => DispatchKind::XorEquality,
        _ => kind_for_eq(mode),
    };
    let (body_pc, next_pc) = if op == 0x14 {
        if is_zero {
            (false_pc, true_pc)
        } else {
            (true_pc, false_pc)
        }
    } else if is_zero {
        (true_pc, false_pc)
    } else {
        (false_pc, true_pc)
    };
    Some(BranchMatch::Selector {
        selector,
        body_pc: body_pc?,
        kind,
        next_pc,
    })
}

fn detect_diamond_dispatch(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    fallback_pc: Option<usize>,
    has_static_selectors: bool,
) -> Option<DiamondDispatch> {
    let candidate_pcs = if let Some(fallback) = fallback_pc {
        cfg.reachable_from(fallback, 64)
    } else if !has_static_selectors {
        cfg.reachable_from(0, 128)
    } else {
        BTreeSet::new()
    };
    if candidate_pcs.is_empty() {
        return None;
    }

    let mut has_load = false;
    let mut has_keccak = false;
    let mut has_sload = false;
    let mut has_delegatecall = false;
    let mut extraction = ExtractionMode::Unknown;
    let mut block_pc = None;
    let mut slot = None;

    for pc in candidate_pcs {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let b = &insns[block.insn_start..block.insn_end];
        let detected = detect_extraction(b);
        if detected.mode != ExtractionMode::Unknown {
            extraction = detected.mode;
        }
        for insn in b {
            match insn.opcode.byte {
                0x35 => has_load = true,
                0x20 => {
                    has_keccak = true;
                    if block_pc.is_none() {
                        block_pc = Some(insn.pc);
                    }
                }
                0x54 => {
                    has_sload = true;
                    if block_pc.is_none() {
                        block_pc = Some(insn.pc);
                    }
                }
                0xf4 => has_delegatecall = true,
                0x7f => {
                    if slot.is_none()
                        && let Some(word) = insn.imm_as_word32()
                        && word.iter().any(|byte| *byte != 0)
                        && !is_left_aligned_mask(&word)
                        && !is_two_pow_224(&word)
                        && !word[4..].iter().all(|byte| *byte == 0)
                    {
                        slot = Some(format!("0x{}", hex::encode(word)));
                    }
                }
                _ => {}
            }
        }
    }

    if has_load && has_keccak && has_sload && has_delegatecall {
        Some(DiamondDispatch {
            block_pc: block_pc.unwrap_or(0),
            extraction,
            slot,
            has_keccak,
            has_sload,
            has_delegatecall,
        })
    } else {
        None
    }
}

/// Stage-3 research dispatcher analysis. Never panics on malformed or truncated bytecode.
fn analyze_stage3_dispatch(raw_bytecode: &[u8]) -> Stage3Analysis {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let mut selector_map: BTreeMap<[u8; 4], Stage3Selector> = BTreeMap::new();
    let mut extraction_modes: BTreeSet<ExtractionMode> = BTreeSet::new();
    let mut dispatcher_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut visited: BTreeSet<(usize, ExtractionMode, DispatchLayout, u8)> = BTreeSet::new();
    let mut queue: VecDeque<WorkItem> = VecDeque::new();
    let mut receive_pc: Option<usize> = None;
    let mut fallback_pc: Option<usize> = None;

    if cfg.blocks.contains_key(&0) {
        queue.push_back(WorkItem {
            pc: 0,
            mode: ExtractionMode::Unknown,
            layout: DispatchLayout::Linear,
            ctx: VisitContext::Entry,
        });
    }

    let mut visits = 0usize;
    while let Some(item) = queue.pop_front() {
        if visits >= MAX_DISPATCH_VISITS {
            break;
        }
        let ctx_key = match item.ctx {
            VisitContext::Entry => 0u8,
            VisitContext::Dispatch => 1u8,
            VisitContext::ShortCalldataStub => 2u8,
        };
        if !visited.insert((item.pc, item.mode, item.layout, ctx_key)) {
            continue;
        }
        visits += 1;
        let Some(block) = cfg.blocks.get(&item.pc) else {
            continue;
        };
        let b = &insns[block.insn_start..block.insn_end];
        if b.is_empty() {
            continue;
        }
        dispatcher_blocks.insert(item.pc);

        let extraction = detect_extraction(b);
        let detected_mode = extraction.mode;
        let mode = merge_mode(item.mode, detected_mode);
        if detected_mode != ExtractionMode::Unknown {
            extraction_modes.insert(detected_mode);
        }
        let flags = BlockFlags::scan(b);
        let last = &b[b.len() - 1];
        let mut handled = false;

        if last.opcode.byte == 0x57 {
            if flags.call_datasize
                && !flags.call_dataload
                && let Some(guard) = classify_calldatasize_guard(b, block)
            {
                match guard {
                    CalldataGuard::Zero {
                        zero_pc,
                        nonzero_pc,
                    } => {
                        if let Some(target) = zero_pc
                            && !block_is_revert_sink(&cfg, target)
                        {
                            receive_pc = Some(target);
                        }
                        match item.ctx {
                            VisitContext::ShortCalldataStub => {
                                if let Some(target) = nonzero_pc
                                    && !block_is_revert_sink(&cfg, target)
                                {
                                    fallback_pc = Some(target);
                                }
                            }
                            _ => {
                                if let Some(target) = nonzero_pc
                                    && cfg.blocks.contains_key(&target)
                                    && !block_is_revert_sink(&cfg, target)
                                {
                                    queue.push_back(WorkItem {
                                        pc: target,
                                        mode,
                                        layout: item.layout,
                                        ctx: VisitContext::Dispatch,
                                    });
                                }
                            }
                        }
                    }
                    CalldataGuard::Short {
                        short_pc,
                        not_short_pc,
                    } => {
                        if let Some(target) = short_pc
                            && !block_is_revert_sink(&cfg, target)
                        {
                            queue.push_back(WorkItem {
                                pc: target,
                                mode,
                                layout: item.layout,
                                ctx: VisitContext::ShortCalldataStub,
                            });
                        }
                        if let Some(target) = not_short_pc
                            && cfg.blocks.contains_key(&target)
                            && !block_is_revert_sink(&cfg, target)
                        {
                            queue.push_back(WorkItem {
                                pc: target,
                                mode,
                                layout: item.layout,
                                ctx: VisitContext::Dispatch,
                            });
                        }
                    }
                }
                continue;
            }

            let seed_selector = item.mode != ExtractionMode::Unknown;
            if let Some(branch) = classify_selector_branch(
                b,
                block,
                mode,
                &extraction.constants,
                flags,
                seed_selector,
            ) {
                match branch {
                    BranchMatch::Selector {
                        selector,
                        body_pc,
                        kind,
                        next_pc,
                    } => {
                        selector_map
                            .entry(selector)
                            .or_insert_with(|| Stage3Selector {
                                selector: format_selector(selector),
                                body_pc,
                                dispatch_kind: kind,
                                layout: item.layout,
                            });
                        if let Some(target) = next_pc
                            && !block_is_revert_sink(&cfg, target)
                        {
                            if looks_like_dispatch_block(&cfg, &insns, target)
                                || item.ctx == VisitContext::ShortCalldataStub
                            {
                                queue.push_back(WorkItem {
                                    pc: target,
                                    mode,
                                    layout: item.layout,
                                    ctx: VisitContext::Dispatch,
                                });
                            } else if fallback_pc.is_none() {
                                fallback_pc = Some(target);
                            }
                        }
                    }
                    BranchMatch::Pivot {
                        is_lt,
                        true_pc,
                        false_pc,
                    } => {
                        let pivot_layout = if is_lt {
                            DispatchLayout::BinaryPivotLt
                        } else {
                            DispatchLayout::BinaryPivotGt
                        };
                        let child_layout = if item.layout == DispatchLayout::Linear {
                            pivot_layout
                        } else {
                            item.layout
                        };
                        for target in [true_pc, false_pc].into_iter().flatten() {
                            if cfg.blocks.contains_key(&target) {
                                queue.push_back(WorkItem {
                                    pc: target,
                                    mode,
                                    layout: child_layout,
                                    ctx: item.ctx,
                                });
                            }
                        }
                    }
                }
                handled = true;
            }
        }

        if handled {
            continue;
        }

        if item.ctx == VisitContext::ShortCalldataStub
            && !block.ends_with_revert
            && block.edges.iter().all(|edge| {
                edge.kind != EdgeKind::ConditionalJumpTrue
                    && edge.kind != EdgeKind::ConditionalJumpFalse
            })
            && fallback_pc.is_none()
        {
            fallback_pc = Some(item.pc);
        }

        let mut followed_any = false;
        for edge in &block.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) || block_is_revert_sink(&cfg, target) {
                continue;
            }
            if flags.call_datasize
                && edge.kind == EdgeKind::ConditionalJumpTrue
                && !looks_like_dispatch_block(&cfg, &insns, target)
            {
                if fallback_pc.is_none() {
                    fallback_pc = Some(target);
                }
                followed_any = true;
                continue;
            }
            if looks_like_dispatch_block(&cfg, &insns, target) || mode == ExtractionMode::Unknown {
                queue.push_back(WorkItem {
                    pc: target,
                    mode,
                    layout: item.layout,
                    ctx: item.ctx,
                });
                followed_any = true;
            } else if item.ctx == VisitContext::ShortCalldataStub {
                if fallback_pc.is_none() {
                    fallback_pc = Some(target);
                }
                followed_any = true;
            } else if fallback_pc.is_none() && !selector_map.is_empty() {
                fallback_pc = Some(target);
                followed_any = true;
            }
        }
        if !followed_any
            && !block.ends_with_revert
            && item.ctx == VisitContext::Dispatch
            && !selector_map.is_empty()
            && fallback_pc.is_none()
        {
            fallback_pc = Some(item.pc);
        }
    }

    let selectors: Vec<Stage3Selector> = selector_map.into_values().collect();
    let has_static_selectors = !selectors.is_empty();
    let diamond = detect_diamond_dispatch(&insns, &cfg, fallback_pc, has_static_selectors);
    let has_dynamic_mapping = diamond.is_some();

    Stage3Analysis {
        selectors,
        extraction_modes: extraction_modes.into_iter().collect(),
        has_receive: receive_pc.is_some(),
        receive_pc,
        has_fallback: fallback_pc.is_some(),
        fallback_pc,
        diamond,
        has_dynamic_mapping,
        dispatcher_blocks: dispatcher_blocks.into_iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// Tiny deterministic test assembler with PUSH2 label fixups.
// ---------------------------------------------------------------------------

struct Assembler {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Assembler {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.op(0x60 + bytes.len() as u8 - 1);
        self.raw(bytes);
    }

    fn push_u256_min(&mut self, word: &[u8; 32]) {
        if word.iter().all(|byte| *byte == 0) {
            self.push0();
            return;
        }
        let first = word.iter().position(|byte| *byte != 0).unwrap();
        self.push_slice(&word[first..]);
    }

    fn ref_push2(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.raw(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jump(&mut self, label: &str) {
        self.ref_push2(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.ref_push2(label);
        self.op(0x57);
    }

    fn label(&mut self, name: &str) -> usize {
        let pc = self.code.len();
        self.op(0x5b);
        self.labels.insert(name.to_string(), pc);
        pc
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("missing assembler label: {label}"));
            let value = u16::try_from(target).expect("label PC must fit in PUSH2");
            self.code[*pos..*pos + 2].copy_from_slice(&value.to_be_bytes());
        }
        self.code
    }
}

#[derive(Debug, Clone, Copy)]
enum ExtractStyle {
    Shr,
    Div,
    LeftAnd,
}

#[derive(Debug, Clone, Copy)]
enum CompareStyle {
    Eq,
    SubIsZero,
    XorIsZero,
    SubPlainNext,
    XorPlainNext,
    EqIsZeroNext,
}

fn emit_extraction(a: &mut Assembler, style: ExtractStyle) {
    match style {
        ExtractStyle::Shr => {
            a.push0();
            a.op(0x35); // CALLDATALOAD
            a.push_slice(&[0xe0]);
            a.op(0x1c); // SHR
        }
        ExtractStyle::Div => {
            a.push_slice(&[0x00]);
            a.op(0x35); // CALLDATALOAD
            let mut divisor = [0u8; 32];
            divisor[3] = 1; // 2^224
            a.push_u256_min(&divisor); // PUSH29 0x01 followed by 28 zero bytes
            a.op(0x90); // SWAP1
            a.op(0x04); // DIV
        }
        ExtractStyle::LeftAnd => {
            a.push0();
            a.op(0x35); // CALLDATALOAD
            let mut mask = [0u8; 32];
            mask[0..4].fill(0xff);
            a.push_slice(&mask); // PUSH32 0xffffffff000...000
            a.op(0x16); // AND
        }
    }
}

fn emit_selector_constant(a: &mut Assembler, style: ExtractStyle, sel: [u8; 4]) {
    match style {
        ExtractStyle::Shr | ExtractStyle::Div => {
            if sel.iter().all(|byte| *byte == 0) {
                a.push0();
            } else {
                let first = sel.iter().position(|byte| *byte != 0).unwrap();
                a.push_slice(&sel[first..]);
            }
        }
        ExtractStyle::LeftAnd => {
            let mut word = [0u8; 32];
            word[0..4].copy_from_slice(&sel);
            a.push_u256_min(&word);
        }
    }
}

struct Built {
    code: Vec<u8>,
    body_pcs: BTreeMap<[u8; 4], usize>,
}

fn build_linear(extract: ExtractStyle, cmp_style: CompareStyle, selectors: &[[u8; 4]]) -> Built {
    let mut a = Assembler::new();
    emit_extraction(&mut a, extract);
    let mut body_pcs = BTreeMap::new();

    match cmp_style {
        CompareStyle::Eq | CompareStyle::SubIsZero | CompareStyle::XorIsZero => {
            for (i, sel) in selectors.iter().enumerate() {
                let body_label = format!("body_{i}");
                a.op(0x80); // DUP1
                emit_selector_constant(&mut a, extract, *sel);
                match cmp_style {
                    CompareStyle::Eq => a.op(0x14),
                    CompareStyle::SubIsZero => {
                        a.op(0x03);
                        a.op(0x15);
                    }
                    CompareStyle::XorIsZero => {
                        a.op(0x18);
                        a.op(0x15);
                    }
                    _ => unreachable!(),
                }
                a.jumpi(&body_label);
            }
            a.push0();
            a.push0();
            a.op(0xfd); // default REVERT
            for (i, sel) in selectors.iter().enumerate() {
                let label = format!("body_{i}");
                let pc = a.label(&label);
                body_pcs.insert(*sel, pc);
                a.op(0x00); // STOP
            }
        }
        CompareStyle::SubPlainNext | CompareStyle::XorPlainNext | CompareStyle::EqIsZeroNext => {
            for (i, sel) in selectors.iter().enumerate() {
                let next_label = format!("next_{i}");
                let body_label = format!("body_{i}");
                a.op(0x80);
                emit_selector_constant(&mut a, extract, *sel);
                match cmp_style {
                    CompareStyle::SubPlainNext => a.op(0x03),
                    CompareStyle::XorPlainNext => a.op(0x18),
                    CompareStyle::EqIsZeroNext => {
                        a.op(0x14);
                        a.op(0x15);
                    }
                    _ => unreachable!(),
                }
                a.jumpi(&next_label);
                let pc = a.label(&body_label);
                body_pcs.insert(*sel, pc);
                a.op(0x00); // fallthrough body
                a.label(&next_label);
            }
            a.push0();
            a.push0();
            a.op(0xfd);
        }
    }
    Built {
        code: a.finish(),
        body_pcs,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_tree(
    a: &mut Assembler,
    extract: ExtractStyle,
    pivot_op: u8,
    entries: &[([u8; 4], String)],
    default_label: &str,
    counter: &mut usize,
    skewed: bool,
) {
    if entries.len() == 1 {
        let (sel, body_label) = &entries[0];
        a.op(0x80);
        emit_selector_constant(a, extract, *sel);
        a.op(0x14); // EQ
        a.jumpi(body_label);
        a.jump(default_label);
        return;
    }
    let mid = if skewed { 1 } else { entries.len() / 2 };
    let (left, right) = entries.split_at(mid);
    let pivot_sel = if pivot_op == 0x11 {
        left.last().unwrap().0
    } else {
        right.first().unwrap().0
    };
    let id = *counter;
    *counter += 1;
    let target_label = format!("pivot_target_{id}");
    a.op(0x80);
    emit_selector_constant(a, extract, pivot_sel);
    if pivot_op == 0x11 {
        a.op(0x11); // GT: true -> right subtree
        a.jumpi(&target_label);
        emit_tree(a, extract, pivot_op, left, default_label, counter, skewed);
        a.label(&target_label);
        emit_tree(a, extract, pivot_op, right, default_label, counter, skewed);
    } else {
        a.op(0x10); // LT: true -> left subtree, fallthrough right
        a.jumpi(&target_label);
        emit_tree(a, extract, pivot_op, right, default_label, counter, skewed);
        a.label(&target_label);
        emit_tree(a, extract, pivot_op, left, default_label, counter, skewed);
    }
}

fn build_tree_with_shape(
    extract: ExtractStyle,
    pivot_op: u8,
    selectors: &[[u8; 4]],
    body_padding_repeats: usize,
    skewed: bool,
) -> Built {
    assert!(!selectors.is_empty());
    let mut a = Assembler::new();
    emit_extraction(&mut a, extract);
    let entries: Vec<([u8; 4], String)> = selectors
        .iter()
        .enumerate()
        .map(|(i, sel)| (*sel, format!("body_{i}")))
        .collect();
    let mut counter = 0usize;
    emit_tree(
        &mut a,
        extract,
        pivot_op,
        &entries,
        "default_revert",
        &mut counter,
        skewed,
    );
    a.label("default_revert");
    a.push0();
    a.push0();
    a.op(0xfd); // default REVERT
    let mut body_pcs = BTreeMap::new();
    for (sel, label) in &entries {
        let pc = a.label(label);
        body_pcs.insert(*sel, pc);
        for _ in 0..body_padding_repeats {
            a.push_slice(&[0x00]);
            a.op(0x50); // PUSH1 0; POP padding
        }
        a.op(0x00); // STOP
    }
    Built {
        code: a.finish(),
        body_pcs,
    }
}

fn build_binary_tree(
    extract: ExtractStyle,
    pivot_op: u8,
    selectors: &[[u8; 4]],
    body_padding_repeats: usize,
) -> Built {
    build_tree_with_shape(extract, pivot_op, selectors, body_padding_repeats, false)
}

fn build_skewed_tree(
    extract: ExtractStyle,
    pivot_op: u8,
    selectors: &[[u8; 4]],
    body_padding_repeats: usize,
) -> Built {
    build_tree_with_shape(extract, pivot_op, selectors, body_padding_repeats, true)
}

fn build_shared_body_dispatcher(selectors: &[[u8; 4]], body_padding_repeats: usize) -> Built {
    let mut a = Assembler::new();
    emit_extraction(&mut a, ExtractStyle::Shr);
    for sel in selectors {
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::Shr, *sel);
        a.op(0x14);
        a.jumpi("shared_body");
    }
    a.push0();
    a.push0();
    a.op(0xfd);
    let body_pc = a.label("shared_body");
    for _ in 0..body_padding_repeats {
        a.push_slice(&[0x00]);
        a.op(0x50);
    }
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    for sel in selectors {
        body_pcs.insert(*sel, body_pc);
    }
    Built {
        code: a.finish(),
        body_pcs,
    }
}

fn generated_selectors(count: usize) -> Vec<[u8; 4]> {
    let mut set = BTreeSet::new();
    let mut i = 0u32;
    while set.len() < count {
        let value = 0x1000_0000u32.wrapping_add(i.wrapping_mul(7919));
        if value != 0 {
            set.insert(value.to_be_bytes());
        }
        i += 1;
    }
    set.into_iter().collect()
}

fn diamond_slot() -> [u8; 32] {
    let mut slot = [0u8; 32];
    for (i, byte) in slot.iter_mut().enumerate() {
        *byte = 0x11u8.wrapping_add((i as u8).wrapping_mul(3));
    }
    slot
}

fn emit_diamond_fallback(a: &mut Assembler) {
    // Selector extraction, keccak256(sel, slot) -> SLOAD -> DELEGATECALL.
    a.push0();
    a.op(0x35); // CALLDATALOAD
    a.push_slice(&[0xe0]);
    a.op(0x1c); // SHR
    a.push_slice(&diamond_slot());
    a.op(0x20); // KECCAK256
    a.op(0x54); // SLOAD
    for _ in 0..6 {
        a.push0();
    }
    a.op(0xf4); // DELEGATECALL
    a.op(0x50); // POP success flag
    a.push0();
    a.push0();
    a.op(0xf3); // RETURN
}

struct Fixture {
    name: &'static str,
    bytecode: Vec<u8>,
    expected_selectors: Vec<[u8; 4]>,
    expected_body_pcs: BTreeMap<[u8; 4], usize>,
    expected_receive_pc: Option<usize>,
    expected_fallback_pc: Option<usize>,
    expected_dynamic_mapping: bool,
}

fn make_linear_fixture(
    name: &'static str,
    extract: ExtractStyle,
    cmp_style: CompareStyle,
    selectors: &[[u8; 4]],
) -> Fixture {
    let built = build_linear(extract, cmp_style, selectors);
    Fixture {
        name,
        bytecode: built.code,
        expected_selectors: built.body_pcs.keys().copied().collect(),
        expected_body_pcs: built.body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn make_tree_fixture(
    name: &'static str,
    extract: ExtractStyle,
    pivot_op: u8,
    selectors: &[[u8; 4]],
    padding: usize,
) -> Fixture {
    let built = build_binary_tree(extract, pivot_op, selectors, padding);
    Fixture {
        name,
        bytecode: built.code,
        expected_selectors: built.body_pcs.keys().copied().collect(),
        expected_body_pcs: built.body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn make_skewed_tree_fixture(
    name: &'static str,
    extract: ExtractStyle,
    pivot_op: u8,
    selectors: &[[u8; 4]],
    padding: usize,
) -> Fixture {
    let built = build_skewed_tree(extract, pivot_op, selectors, padding);
    Fixture {
        name,
        bytecode: built.code,
        expected_selectors: built.body_pcs.keys().copied().collect(),
        expected_body_pcs: built.body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn make_shared_body_fixture(name: &'static str, selectors: &[[u8; 4]], padding: usize) -> Fixture {
    let built = build_shared_body_dispatcher(selectors, padding);
    Fixture {
        name,
        bytecode: built.code,
        expected_selectors: built.body_pcs.keys().copied().collect(),
        expected_body_pcs: built.body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn build_zero_special_fixture() -> Fixture {
    let mut a = Assembler::new();
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80); // DUP1
    a.op(0x15); // ISZERO
    a.jumpi("body_0");
    a.push0();
    a.push0();
    a.op(0xfd);
    let body_pc = a.label("body_0");
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert([0u8; 4], body_pc);
    Fixture {
        name: "leading_zero_zero_special",
        bytecode: a.finish(),
        expected_selectors: vec![[0u8; 4]],
        expected_body_pcs: body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn build_receive_fallback_fixture() -> Fixture {
    let selector = 0x1816_0dddu32.to_be_bytes();
    let mut a = Assembler::new();
    a.push_slice(&[0x04]);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // LT (calldatasize < 4)
    a.jumpi("stub");
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80);
    emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
    a.op(0x14);
    a.jumpi("body_0");
    a.jump("fallback_body");
    a.label("stub");
    a.op(0x36); // CALLDATASIZE
    a.op(0x15); // ISZERO
    a.jumpi("receive_body");
    let fallback_pc = a.label("fallback_body");
    a.op(0x00);
    let body_pc = a.label("body_0");
    a.op(0x00);
    let receive_pc = a.label("receive_body");
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert(selector, body_pc);
    Fixture {
        name: "receive_and_fallback_shared_stub",
        bytecode: a.finish(),
        expected_selectors: vec![selector],
        expected_body_pcs: body_pcs,
        expected_receive_pc: Some(receive_pc),
        expected_fallback_pc: Some(fallback_pc),
        expected_dynamic_mapping: false,
    }
}

fn build_fallback_only_fixture() -> Fixture {
    let selector = 0x70a0_8231u32.to_be_bytes();
    let mut a = Assembler::new();
    a.push_slice(&[0x04]);
    a.op(0x36);
    a.op(0x10); // LT (calldatasize < 4)
    a.jumpi("fallback_body");
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80);
    emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
    a.op(0x14);
    a.jumpi("body_0");
    a.jump("fallback_body");
    let fallback_pc = a.label("fallback_body");
    a.op(0x00);
    let body_pc = a.label("body_0");
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert(selector, body_pc);
    Fixture {
        name: "fallback_only_no_receive",
        bytecode: a.finish(),
        expected_selectors: vec![selector],
        expected_body_pcs: body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: Some(fallback_pc),
        expected_dynamic_mapping: false,
    }
}

fn build_receive_only_fixture() -> Fixture {
    let selector = 0x095e_a7b3u32.to_be_bytes();
    let mut a = Assembler::new();
    a.op(0x36); // CALLDATASIZE
    a.op(0x15); // ISZERO
    a.jumpi("receive_body");
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80);
    emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
    a.op(0x14);
    a.jumpi("body_0");
    a.push0();
    a.push0();
    a.op(0xfd);
    let body_pc = a.label("body_0");
    a.op(0x00);
    let receive_pc = a.label("receive_body");
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert(selector, body_pc);
    Fixture {
        name: "receive_only_no_fallback",
        bytecode: a.finish(),
        expected_selectors: vec![selector],
        expected_body_pcs: body_pcs,
        expected_receive_pc: Some(receive_pc),
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn build_diamond_only_fixture() -> Fixture {
    let mut a = Assembler::new();
    a.push_slice(&[0x04]);
    a.op(0x36);
    a.op(0x10); // LT (calldatasize < 4)
    a.jumpi("fallback_body");
    a.jump("fallback_body");
    let fallback_pc = a.label("fallback_body");
    emit_diamond_fallback(&mut a);
    Fixture {
        name: "diamond_dynamic_mapping",
        bytecode: a.finish(),
        expected_selectors: Vec::new(),
        expected_body_pcs: BTreeMap::new(),
        expected_receive_pc: None,
        expected_fallback_pc: Some(fallback_pc),
        expected_dynamic_mapping: true,
    }
}

fn build_diamond_plus_static_fixture() -> Fixture {
    let selectors = [0x1816_0dddu32.to_be_bytes(), 0x095e_a7b3u32.to_be_bytes()];
    let mut a = Assembler::new();
    a.push_slice(&[0x04]);
    a.op(0x36);
    a.op(0x10); // LT (calldatasize < 4)
    a.jumpi("fallback_body");
    emit_extraction(&mut a, ExtractStyle::Shr);
    for (i, sel) in selectors.iter().enumerate() {
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::Shr, *sel);
        a.op(0x14);
        a.jumpi(&format!("body_{i}"));
    }
    a.jump("fallback_body");
    let fallback_pc = a.label("fallback_body");
    emit_diamond_fallback(&mut a);
    let mut body_pcs = BTreeMap::new();
    for (i, sel) in selectors.iter().enumerate() {
        let body_pc = a.label(&format!("body_{i}"));
        body_pcs.insert(*sel, body_pc);
        a.op(0x00);
    }
    Fixture {
        name: "diamond_plus_loupe_static_selectors",
        bytecode: a.finish(),
        expected_selectors: body_pcs.keys().copied().collect(),
        expected_body_pcs: body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: Some(fallback_pc),
        expected_dynamic_mapping: true,
    }
}

fn build_non_fp_body_constants_fixture() -> Fixture {
    let selector = 0x1816_0dddu32.to_be_bytes();
    let mut a = Assembler::new();
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80);
    emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
    a.op(0x14);
    a.jumpi("body_a");
    a.push0();
    a.push0();
    a.op(0xfd);
    let body_pc = a.label("body_a");
    // Outbound call selectors, custom-error selectors and arithmetic bitmasks inside a function
    // body must never be recovered as contract entrypoints.
    for bytes in [
        [0xa9, 0x05, 0x9c, 0xbb],
        [0x08, 0xc3, 0x79, 0xa0],
        [0x70, 0xa0, 0x82, 0x31],
        [0xde, 0xad, 0xbe, 0xef],
    ] {
        a.push_slice(&bytes);
        a.op(0x50); // POP
    }
    a.push0();
    a.push0();
    a.op(0xfd);
    let mut code = a.finish();
    // Unreachable trailing data section with a fake dispatcher-shaped sequence.
    code.extend_from_slice(&[
        0x5f, 0x35, 0x60, 0xe0, 0x1c, // selector extraction
        0x80, 0x63, 0xba, 0xad, 0xf0, 0x0d, 0x14, 0x61, 0x00, 0x00,
        0x57, // DUP1 PUSH4 EQ PUSH2 0 JUMPI
        0x00, 0x00,
    ]);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert(selector, body_pc);
    Fixture {
        name: "body_and_data_push4_non_fp",
        bytecode: code,
        expected_selectors: vec![selector],
        expected_body_pcs: body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn build_call_datasize_lt4_revert_fixture(reversed_order: bool) -> Fixture {
    let selector = 0x1816_0dddu32.to_be_bytes();
    let name = if reversed_order {
        "call_datasize_lt4_revert_reversed_order"
    } else {
        "call_datasize_lt4_revert_no_endpoints"
    };
    let mut a = Assembler::new();
    if reversed_order {
        // `CALLDATASIZE; PUSH1 4; LT` computes `4 < calldatasize` (true for >= 5 bytes), so the
        // short-calldata REVERT is on the fallthrough branch.
        a.op(0x36);
        a.push_slice(&[0x04]);
        a.op(0x10);
        a.jumpi("dispatch");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("dispatch");
    } else {
        // Canonical solc order `PUSH1 4; CALLDATASIZE; LT` computes `calldatasize < 4`.
        a.push_slice(&[0x04]);
        a.op(0x36);
        a.op(0x10);
        a.jumpi("revert_label");
    }
    emit_extraction(&mut a, ExtractStyle::Shr);
    a.op(0x80);
    emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
    a.op(0x14);
    a.jumpi("body_0");
    a.push0();
    a.push0();
    a.op(0xfd);
    if !reversed_order {
        a.label("revert_label");
        a.push0();
        a.push0();
        a.op(0xfd);
    }
    let body_pc = a.label("body_0");
    a.op(0x00);
    let mut body_pcs = BTreeMap::new();
    body_pcs.insert(selector, body_pc);
    Fixture {
        name,
        bytecode: a.finish(),
        expected_selectors: vec![selector],
        expected_body_pcs: body_pcs,
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn build_push0_calldataload_nonfp_fixture() -> Fixture {
    let mut a = Assembler::new();
    // `PUSH0; CALLDATALOAD; PUSH0; EQ; JUMPI` compares the calldata word with zero; it is not a
    // selector extraction and must never be reported as a `0x00000000` entrypoint.
    a.push0();
    a.op(0x35);
    a.push0();
    a.op(0x14);
    a.jumpi("body");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.label("body");
    a.op(0x00);
    Fixture {
        name: "push0_calldataload_word_zero_nonfp",
        bytecode: a.finish(),
        expected_selectors: Vec::new(),
        expected_body_pcs: BTreeMap::new(),
        expected_receive_pc: None,
        expected_fallback_pc: None,
        expected_dynamic_mapping: false,
    }
}

fn all_fixtures() -> Vec<Fixture> {
    let mut fixtures = vec![
        make_linear_fixture(
            "shr_linear_single",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[0x1816_0dddu32.to_be_bytes()],
        ),
        make_linear_fixture(
            "shr_linear_four",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[
                0x095e_a7b3u32.to_be_bytes(),
                0x1816_0dddu32.to_be_bytes(),
                0x70a0_8231u32.to_be_bytes(),
                0xa905_9cbbu32.to_be_bytes(),
            ],
        ),
        make_tree_fixture(
            "shr_binary_pivot_32_gt",
            ExtractStyle::Shr,
            0x11,
            &generated_selectors(32),
            1,
        ),
        make_tree_fixture(
            "shr_binary_pivot_16_lt",
            ExtractStyle::Shr,
            0x10,
            &generated_selectors(16),
            0,
        ),
        make_linear_fixture(
            "div_legacy_linear_three",
            ExtractStyle::Div,
            CompareStyle::Eq,
            &[
                0x095e_a7b3u32.to_be_bytes(),
                0x1816_0dddu32.to_be_bytes(),
                0xa905_9cbbu32.to_be_bytes(),
            ],
        ),
        make_tree_fixture(
            "div_legacy_binary_pivot_32_gt",
            ExtractStyle::Div,
            0x11,
            &generated_selectors(32)
                .into_iter()
                .rev()
                .collect::<Vec<_>>(),
            1,
        ),
        make_linear_fixture(
            "left_aligned_push32_linear",
            ExtractStyle::LeftAnd,
            CompareStyle::Eq,
            &[
                0x095e_a7b3u32.to_be_bytes(),
                0x1816_0dddu32.to_be_bytes(),
                0xa905_9cbbu32.to_be_bytes(),
            ],
        ),
        make_tree_fixture(
            "left_aligned_push32_binary_pivot_8",
            ExtractStyle::LeftAnd,
            0x11,
            &generated_selectors(8),
            0,
        ),
        make_linear_fixture(
            "yul_sub_equality_iszero",
            ExtractStyle::Shr,
            CompareStyle::SubIsZero,
            &[
                0x095e_a7b3u32.to_be_bytes(),
                0x1816_0dddu32.to_be_bytes(),
                0x70a0_8231u32.to_be_bytes(),
            ],
        ),
        make_linear_fixture(
            "yul_sub_plain_fallthrough",
            ExtractStyle::Shr,
            CompareStyle::SubPlainNext,
            &[0x095e_a7b3u32.to_be_bytes(), 0x1816_0dddu32.to_be_bytes()],
        ),
        make_linear_fixture(
            "solady_xor_equality_iszero",
            ExtractStyle::Shr,
            CompareStyle::XorIsZero,
            &[
                0x095e_a7b3u32.to_be_bytes(),
                0x1816_0dddu32.to_be_bytes(),
                0xa905_9cbbu32.to_be_bytes(),
            ],
        ),
        make_linear_fixture(
            "solady_xor_plain_fallthrough",
            ExtractStyle::Shr,
            CompareStyle::XorPlainNext,
            &[0x095e_a7b3u32.to_be_bytes(), 0x1816_0dddu32.to_be_bytes()],
        ),
        make_linear_fixture(
            "eq_iszero_inverted_fallthrough",
            ExtractStyle::Shr,
            CompareStyle::EqIsZeroNext,
            &[0x095e_a7b3u32.to_be_bytes(), 0x1816_0dddu32.to_be_bytes()],
        ),
        make_linear_fixture(
            "leading_zero_push0_eq",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[[0, 0, 0, 0]],
        ),
        build_zero_special_fixture(),
        make_linear_fixture(
            "leading_zero_push1",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[[0, 0, 0, 0x42]],
        ),
        make_linear_fixture(
            "leading_zero_push2",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[[0, 0, 0xae, 0x28]],
        ),
        make_linear_fixture(
            "leading_zero_push3",
            ExtractStyle::Shr,
            CompareStyle::Eq,
            &[[0, 0xa7, 0x18, 0xa9]],
        ),
        build_receive_fallback_fixture(),
        build_fallback_only_fixture(),
        build_receive_only_fixture(),
        build_diamond_only_fixture(),
        build_diamond_plus_static_fixture(),
        build_non_fp_body_constants_fixture(),
        build_call_datasize_lt4_revert_fixture(false),
        build_call_datasize_lt4_revert_fixture(true),
        build_push0_calldataload_nonfp_fixture(),
        Fixture {
            name: "empty_bytecode",
            bytecode: Vec::new(),
            expected_selectors: Vec::new(),
            expected_body_pcs: BTreeMap::new(),
            expected_receive_pc: None,
            expected_fallback_pc: None,
            expected_dynamic_mapping: false,
        },
    ];
    fixtures.shrink_to_fit();
    fixtures
}

fn fixture_by_name(name: &str) -> Fixture {
    all_fixtures()
        .into_iter()
        .find(|fixture| fixture.name == name)
        .unwrap_or_else(|| panic!("unknown fixture: {name}"))
}

// ---------------------------------------------------------------------------
// Differential scorecard vs evm_re::analyze_bytecode
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Metric {
    correct: usize,
    total: usize,
    permille: u32,
}

fn metric(correct: usize, total: usize) -> Metric {
    let permille = if total == 0 {
        1000
    } else {
        ((correct as u64 * 1000) / total as u64) as u32
    };
    Metric {
        correct,
        total,
        permille,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GapEntry {
    fixture: String,
    selector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FixtureScore {
    fixture: String,
    expected_selectors: Vec<String>,
    main_selectors: Vec<String>,
    stage3_selectors: Vec<String>,
    main_recall: Metric,
    stage3_recall: Metric,
    main_precision: Metric,
    stage3_precision: Metric,
    main_missed: Vec<String>,
    stage3_missed: Vec<String>,
    main_false_positives: Vec<String>,
    stage3_false_positives: Vec<String>,
    main_body_pc_mismatches: Vec<String>,
    stage3_body_pc_mismatches: Vec<String>,
    main_has_fallback_or_receive: bool,
    stage3_has_receive: bool,
    stage3_has_fallback: bool,
    stage3_dynamic_mapping: bool,
    stage3_selector_details: Vec<Stage3Selector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    fixtures: usize,
    expected_selectors: usize,
    main_true_positives: usize,
    stage3_true_positives: usize,
    main_found: usize,
    stage3_found: usize,
    main_recall: Metric,
    stage3_recall: Metric,
    main_precision: Metric,
    stage3_precision: Metric,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DifferentialReport {
    fixtures: Vec<FixtureScore>,
    main_gaps: Vec<GapEntry>,
    totals: Totals,
}

fn differential_report(fixtures: &[Fixture]) -> DifferentialReport {
    let mut scores = Vec::with_capacity(fixtures.len());
    let mut gaps = Vec::new();
    let mut total_expected = 0usize;
    let mut total_main_tp = 0usize;
    let mut total_stage3_tp = 0usize;
    let mut total_main_found = 0usize;
    let mut total_stage3_found = 0usize;

    for fixture in fixtures {
        let (main_analysis, _, _) = evm_re::analyze_bytecode(&fixture.bytecode);
        let stage3 = analyze_stage3_dispatch(&fixture.bytecode);

        let expected: BTreeSet<String> = fixture
            .expected_selectors
            .iter()
            .map(|sel| format_selector(*sel))
            .collect();
        let main_entries: BTreeMap<String, usize> = main_analysis
            .dispatch
            .functions
            .iter()
            .map(|function| (function.selector.clone(), function.entry_pc))
            .collect();
        let main_set: BTreeSet<String> = main_entries.keys().cloned().collect();
        let stage3_entries: BTreeMap<String, usize> = stage3
            .selectors
            .iter()
            .map(|entry| (entry.selector.clone(), entry.body_pc))
            .collect();
        let stage3_set: BTreeSet<String> = stage3_entries.keys().cloned().collect();

        let expected_map: BTreeMap<String, usize> = fixture
            .expected_body_pcs
            .iter()
            .map(|(sel, pc)| (format_selector(*sel), *pc))
            .collect();

        let main_tp = expected.intersection(&main_set).count();
        let stage3_tp = expected.intersection(&stage3_set).count();

        let main_missed: Vec<String> = expected.difference(&main_set).cloned().collect();
        let stage3_missed: Vec<String> = expected.difference(&stage3_set).cloned().collect();
        let main_false_positives: Vec<String> = main_set.difference(&expected).cloned().collect();
        let stage3_false_positives: Vec<String> =
            stage3_set.difference(&expected).cloned().collect();

        let main_body_pc_mismatches: Vec<String> = expected_map
            .iter()
            .filter_map(|(sel, expected_pc)| match main_entries.get(sel) {
                Some(pc) if pc == expected_pc => None,
                Some(_) => Some(sel.clone()),
                None => None,
            })
            .collect();
        let stage3_body_pc_mismatches: Vec<String> = expected_map
            .iter()
            .filter_map(|(sel, expected_pc)| match stage3_entries.get(sel) {
                Some(pc) if pc == expected_pc => None,
                Some(_) => Some(sel.clone()),
                None => None,
            })
            .collect();

        for missed in &main_missed {
            gaps.push(GapEntry {
                fixture: fixture.name.to_string(),
                selector: missed.clone(),
            });
        }

        total_expected += expected.len();
        total_main_tp += main_tp;
        total_stage3_tp += stage3_tp;
        total_main_found += main_set.len();
        total_stage3_found += stage3_set.len();

        scores.push(FixtureScore {
            fixture: fixture.name.to_string(),
            expected_selectors: expected.into_iter().collect(),
            main_selectors: main_set.into_iter().collect(),
            stage3_selectors: stage3_set.into_iter().collect(),
            main_recall: metric(main_tp, fixture.expected_selectors.len()),
            stage3_recall: metric(stage3_tp, fixture.expected_selectors.len()),
            main_precision: metric(main_tp, main_entries.len()),
            stage3_precision: metric(stage3_tp, stage3.selectors.len()),
            main_missed,
            stage3_missed,
            main_false_positives,
            stage3_false_positives,
            main_body_pc_mismatches,
            stage3_body_pc_mismatches,
            main_has_fallback_or_receive: main_analysis.dispatch.has_fallback_or_receive,
            stage3_has_receive: stage3.has_receive,
            stage3_has_fallback: stage3.has_fallback,
            stage3_dynamic_mapping: stage3.has_dynamic_mapping,
            stage3_selector_details: stage3.selectors,
        });
    }

    let totals = Totals {
        fixtures: fixtures.len(),
        expected_selectors: total_expected,
        main_true_positives: total_main_tp,
        stage3_true_positives: total_stage3_tp,
        main_found: total_main_found,
        stage3_found: total_stage3_found,
        main_recall: metric(total_main_tp, total_expected),
        stage3_recall: metric(total_stage3_tp, total_expected),
        main_precision: metric(total_main_tp, total_main_found),
        stage3_precision: metric(total_stage3_tp, total_stage3_found),
    };

    DifferentialReport {
        fixtures: scores,
        main_gaps: gaps,
        totals,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_fixture_exact(fixture: &Fixture, analysis: &Stage3Analysis) {
        let got: BTreeMap<String, usize> = analysis
            .selectors
            .iter()
            .map(|entry| (entry.selector.clone(), entry.body_pc))
            .collect();
        let expected: BTreeMap<String, usize> = fixture
            .expected_body_pcs
            .iter()
            .map(|(sel, pc)| (format_selector(*sel), *pc))
            .collect();
        assert_eq!(
            got, expected,
            "fixture {} selectors/body_pcs mismatch",
            fixture.name
        );
        assert_eq!(
            analysis.has_receive,
            fixture.expected_receive_pc.is_some(),
            "fixture {} receive flag",
            fixture.name
        );
        assert_eq!(
            analysis.receive_pc, fixture.expected_receive_pc,
            "fixture {} receive pc",
            fixture.name
        );
        assert_eq!(
            analysis.has_fallback,
            fixture.expected_fallback_pc.is_some(),
            "fixture {} fallback flag",
            fixture.name
        );
        assert_eq!(
            analysis.fallback_pc, fixture.expected_fallback_pc,
            "fixture {} fallback pc",
            fixture.name
        );
        assert_eq!(
            analysis.has_dynamic_mapping, fixture.expected_dynamic_mapping,
            "fixture {} dynamic mapping flag",
            fixture.name
        );
    }

    #[test]
    fn recovers_right_aligned_shr_linear_and_binary_pivot() {
        for name in ["shr_linear_single", "shr_linear_four"] {
            let fixture = fixture_by_name(name);
            let analysis = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(&fixture, &analysis);
            assert!(
                analysis
                    .selectors
                    .iter()
                    .all(|entry| entry.dispatch_kind == DispatchKind::RightAlignedShr)
            );
            assert!(
                analysis
                    .selectors
                    .iter()
                    .all(|entry| entry.layout == DispatchLayout::Linear)
            );
        }

        let fixture = fixture_by_name("shr_binary_pivot_32_gt");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_eq!(analysis.selectors.len(), 32);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.layout == DispatchLayout::BinaryPivotGt)
        );
        assert!(analysis.dispatcher_blocks.len() > 32);

        let fixture = fixture_by_name("shr_binary_pivot_16_lt");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_eq!(analysis.selectors.len(), 16);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.layout == DispatchLayout::BinaryPivotLt)
        );
    }

    #[test]
    fn recovers_legacy_div_linear_and_binary_pivot() {
        let fixture = fixture_by_name("div_legacy_linear_three");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.dispatch_kind == DispatchKind::LegacyDiv)
        );

        let fixture = fixture_by_name("div_legacy_binary_pivot_32_gt");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_eq!(analysis.selectors.len(), 32);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.layout == DispatchLayout::BinaryPivotGt)
        );
    }

    #[test]
    fn recovers_left_aligned_push32_dispatcher() {
        for name in [
            "left_aligned_push32_linear",
            "left_aligned_push32_binary_pivot_8",
        ] {
            let fixture = fixture_by_name(name);
            let analysis = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(&fixture, &analysis);
            assert!(
                analysis
                    .selectors
                    .iter()
                    .all(|entry| entry.dispatch_kind == DispatchKind::LeftAlignedPush32)
            );
            assert!(
                analysis
                    .extraction_modes
                    .contains(&ExtractionMode::LeftAlignedPush32)
            );
        }
    }

    #[test]
    fn recovers_yul_sub_equality_dispatchers() {
        let fixture = fixture_by_name("yul_sub_equality_iszero");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.dispatch_kind == DispatchKind::SubEquality)
        );

        let fixture = fixture_by_name("yul_sub_plain_fallthrough");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.dispatch_kind == DispatchKind::SubEquality)
        );
    }

    #[test]
    fn recovers_solady_xor_and_inverted_eq_dispatchers() {
        for name in ["solady_xor_equality_iszero", "solady_xor_plain_fallthrough"] {
            let fixture = fixture_by_name(name);
            let analysis = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(&fixture, &analysis);
            assert!(
                analysis
                    .selectors
                    .iter()
                    .all(|entry| entry.dispatch_kind == DispatchKind::XorEquality)
            );
        }

        let fixture = fixture_by_name("eq_iszero_inverted_fallthrough");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
    }

    #[test]
    fn recovers_leading_zero_push1_selector() {
        let fixture = fixture_by_name("leading_zero_push1");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert_eq!(analysis.selectors[0].selector, "0x00000042");
    }

    #[test]
    fn recovers_leading_zero_push2_and_push3_selectors() {
        let push2 = fixture_by_name("leading_zero_push2");
        let a2 = analyze_stage3_dispatch(&push2.bytecode);
        assert_fixture_exact(&push2, &a2);
        assert_eq!(a2.selectors[0].selector, "0x0000ae28");

        let push3 = fixture_by_name("leading_zero_push3");
        let a3 = analyze_stage3_dispatch(&push3.bytecode);
        assert_fixture_exact(&push3, &a3);
        assert_eq!(a3.selectors[0].selector, "0x00a718a9");
    }

    #[test]
    fn recovers_leading_zero_push0_and_zero_special() {
        for name in ["leading_zero_push0_eq", "leading_zero_zero_special"] {
            let fixture = fixture_by_name(name);
            let analysis = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(&fixture, &analysis);
            assert_eq!(analysis.selectors[0].selector, "0x00000000");
        }
    }

    #[test]
    fn separates_receive_and_fallback_entrypoints() {
        let both = fixture_by_name("receive_and_fallback_shared_stub");
        let analysis = analyze_stage3_dispatch(&both.bytecode);
        assert_fixture_exact(&both, &analysis);
        assert!(analysis.has_receive && analysis.has_fallback);
        assert_ne!(analysis.receive_pc, analysis.fallback_pc);
        let (main_analysis, _, _) = evm_re::analyze_bytecode(&both.bytecode);
        assert!(main_analysis.dispatch.has_fallback_or_receive);

        let fallback_only = fixture_by_name("fallback_only_no_receive");
        let analysis = analyze_stage3_dispatch(&fallback_only.bytecode);
        assert_fixture_exact(&fallback_only, &analysis);
        assert!(!analysis.has_receive && analysis.has_fallback);

        let receive_only = fixture_by_name("receive_only_no_fallback");
        let analysis = analyze_stage3_dispatch(&receive_only.bytecode);
        assert_fixture_exact(&receive_only, &analysis);
        assert!(analysis.has_receive && !analysis.has_fallback);
    }

    #[test]
    fn recognizes_diamond_dynamic_mapping_dispatcher() {
        let fixture = fixture_by_name("diamond_dynamic_mapping");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert!(analysis.selectors.is_empty());
        let diamond = analysis
            .diamond
            .as_ref()
            .expect("diamond dispatch detected");
        assert_eq!(diamond.extraction, ExtractionMode::RightAlignedShr);
        assert!(diamond.has_keccak && diamond.has_sload && diamond.has_delegatecall);
        assert_eq!(
            diamond.slot,
            Some(format!("0x{}", hex::encode(diamond_slot())))
        );

        let fixture = fixture_by_name("diamond_plus_loupe_static_selectors");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert_eq!(analysis.selectors.len(), 2);
        assert!(analysis.diamond.is_some());
        assert!(
            !analysis
                .selectors
                .iter()
                .any(|entry| entry.selector == "0xdeadbeef")
        );
    }

    #[test]
    fn isolates_function_body_and_data_section_push4_constants() {
        let fixture = fixture_by_name("body_and_data_push4_non_fp");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert_eq!(analysis.selectors.len(), 1);
        assert_eq!(analysis.selectors[0].selector, "0x18160ddd");
        for forbidden in [
            "0xa9059cbb",
            "0x08c379a0",
            "0x70a08231",
            "0xdeadbeef",
            "0xbaadf00d",
        ] {
            assert!(
                !analysis
                    .selectors
                    .iter()
                    .any(|entry| entry.selector == forbidden),
                "body/data selector {forbidden} leaked into entrypoints"
            );
        }
        let (main_analysis, _, _) = evm_re::analyze_bytecode(&fixture.bytecode);
        assert_eq!(main_analysis.dispatch.functions.len(), 1);
        assert_eq!(main_analysis.dispatch.functions[0].selector, "0x18160ddd");
    }

    #[test]
    fn differential_scorecard_vs_evm_re_analyze() {
        let fixtures = all_fixtures();
        assert!(fixtures.len() >= 18, "need at least 18 dispatcher fixtures");
        let report = differential_report(&fixtures);
        assert_eq!(report.fixtures.len(), fixtures.len());
        assert_eq!(report.totals.fixtures, fixtures.len());
        assert!(report.totals.expected_selectors >= 80);
        assert_eq!(
            report.totals.stage3_recall.correct,
            report.totals.expected_selectors
        );
        assert_eq!(report.totals.stage3_precision.permille, 1000);
        assert!(
            report.totals.main_recall.correct < report.totals.expected_selectors,
            "differential audit must expose at least one gap in main"
        );
        assert!(
            report.totals.stage3_recall.permille > report.totals.main_recall.permille,
            "stage-3 prototype should outperform main on this corpus"
        );
        assert!(
            report
                .main_gaps
                .iter()
                .any(|gap| gap.fixture == "left_aligned_push32_linear"),
            "left-aligned PUSH32 gap should be visible in report"
        );
        for score in &report.fixtures {
            assert!(
                score.stage3_missed.is_empty(),
                "{} missed by stage3: {:?}",
                score.fixture,
                score.stage3_missed
            );
            assert!(
                score.stage3_false_positives.is_empty(),
                "{} false positives: {:?}",
                score.fixture,
                score.stage3_false_positives
            );
            assert!(
                score.main_body_pc_mismatches.is_empty(),
                "{} main body pc mismatches: {:?}",
                score.fixture,
                score.main_body_pc_mismatches
            );
            assert!(
                score.stage3_body_pc_mismatches.is_empty(),
                "{} stage3 body pc mismatches: {:?}",
                score.fixture,
                score.stage3_body_pc_mismatches
            );
        }
    }

    #[test]
    fn empty_bytecode_is_clean() {
        let fixture = fixture_by_name("empty_bytecode");
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        assert_fixture_exact(&fixture, &analysis);
        assert!(analysis.selectors.is_empty());
        assert!(analysis.diamond.is_none());
        assert!(!analysis.has_receive && !analysis.has_fallback);
        assert!(analysis.dispatcher_blocks.is_empty());
        let (main_analysis, _, _) = evm_re::analyze_bytecode(&fixture.bytecode);
        assert!(main_analysis.dispatch.functions.is_empty());
    }

    #[test]
    fn adversarial_24kib_500_selector_tree_is_bounded_and_exact() {
        let selectors = generated_selectors(500);
        let fixture = make_tree_fixture(
            "adversarial_500_tree",
            ExtractStyle::Shr,
            0x11,
            &selectors,
            9,
        );
        assert!(
            fixture.bytecode.len() >= 24 * 1024,
            "expected >= 24 KiB corpus tree, got {} bytes",
            fixture.bytecode.len()
        );
        let started = Instant::now();
        let analysis = analyze_stage3_dispatch(&fixture.bytecode);
        let elapsed = started.elapsed();
        assert_fixture_exact(&fixture, &analysis);
        assert_eq!(analysis.selectors.len(), 500);
        assert!(
            elapsed < Duration::from_millis(200),
            "500-selector recovery took {elapsed:?}"
        );
    }

    #[test]
    fn sub_plain_fallthrough_recovers_exact_body_pc_after_jumpi() {
        let selectors = [
            0x095e_a7b3u32.to_be_bytes(),
            0x1816_0dddu32.to_be_bytes(),
            0x70a0_8231u32.to_be_bytes(),
        ];
        let mut a = Assembler::new();
        emit_extraction(&mut a, ExtractStyle::Shr);
        let mut expected = BTreeMap::new();
        for (i, sel) in selectors.iter().enumerate() {
            let next = format!("next_{i}");
            a.op(0x80);
            emit_selector_constant(&mut a, ExtractStyle::Shr, *sel);
            a.op(0x03); // SUB
            a.jumpi(&next);
            // Fallthrough body deliberately has no JUMPDEST: body_pc is exactly the PC after JUMPI.
            let body_pc = a.code.len();
            expected.insert(*sel, body_pc);
            a.push_slice(&[0x01]);
            a.op(0x50);
            a.op(0x00);
            a.label(&next);
        }
        a.push0();
        a.push0();
        a.op(0xfd);
        let analysis = analyze_stage3_dispatch(&a.finish());
        let got: BTreeMap<String, usize> = analysis
            .selectors
            .iter()
            .map(|entry| (entry.selector.clone(), entry.body_pc))
            .collect();
        let want: BTreeMap<String, usize> = expected
            .iter()
            .map(|(sel, pc)| (format_selector(*sel), *pc))
            .collect();
        assert_eq!(got, want);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.dispatch_kind == DispatchKind::SubEquality)
        );
        assert!(!analysis.has_receive && !analysis.has_fallback);
    }

    #[test]
    fn xor_plain_fallthrough_recovers_exact_body_pc_after_jumpi() {
        let selectors = [
            0x095e_a7b3u32.to_be_bytes(),
            0x1816_0dddu32.to_be_bytes(),
            0x70a0_8231u32.to_be_bytes(),
        ];
        let mut a = Assembler::new();
        emit_extraction(&mut a, ExtractStyle::Shr);
        let mut expected = BTreeMap::new();
        for (i, sel) in selectors.iter().enumerate() {
            let next = format!("next_{i}");
            a.op(0x80);
            emit_selector_constant(&mut a, ExtractStyle::Shr, *sel);
            a.op(0x18); // XOR
            a.jumpi(&next);
            // Fallthrough body deliberately has no JUMPDEST: body_pc is exactly the PC after JUMPI.
            let body_pc = a.code.len();
            expected.insert(*sel, body_pc);
            a.push_slice(&[0x01]);
            a.op(0x50);
            a.op(0x00);
            a.label(&next);
        }
        a.push0();
        a.push0();
        a.op(0xfd);
        let analysis = analyze_stage3_dispatch(&a.finish());
        let got: BTreeMap<String, usize> = analysis
            .selectors
            .iter()
            .map(|entry| (entry.selector.clone(), entry.body_pc))
            .collect();
        let want: BTreeMap<String, usize> = expected
            .iter()
            .map(|(sel, pc)| (format_selector(*sel), *pc))
            .collect();
        assert_eq!(got, want);
        assert!(
            analysis
                .selectors
                .iter()
                .all(|entry| entry.dispatch_kind == DispatchKind::XorEquality)
        );
        assert!(!analysis.has_receive && !analysis.has_fallback);
    }

    #[test]
    fn push0_calldataload_never_hallucinates_zero_selector() {
        let nonfp = fixture_by_name("push0_calldataload_word_zero_nonfp");
        let analysis = analyze_stage3_dispatch(&nonfp.bytecode);
        assert_fixture_exact(&nonfp, &analysis);
        assert!(analysis.selectors.is_empty());

        let real_zero = fixture_by_name("leading_zero_push0_eq");
        let analysis = analyze_stage3_dispatch(&real_zero.bytecode);
        assert_fixture_exact(&real_zero, &analysis);
        assert_eq!(analysis.selectors.len(), 1);
        assert_eq!(analysis.selectors[0].selector, "0x00000000");

        // Even in a continuation block after a legitimate extraction, a `PUSH0 CALLDATALOAD`
        // word comparison must not add a spurious `0x00000000` entrypoint.
        let selector = 0x1816_0dddu32.to_be_bytes();
        let mut a = Assembler::new();
        emit_extraction(&mut a, ExtractStyle::Shr);
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
        a.op(0x14);
        a.jumpi("body");
        a.push0();
        a.op(0x35);
        a.push0();
        a.op(0x14);
        a.jumpi("word_zero");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("word_zero");
        a.op(0x00);
        a.label("body");
        a.op(0x00);
        let analysis = analyze_stage3_dispatch(&a.finish());
        let selectors: Vec<String> = analysis
            .selectors
            .iter()
            .map(|entry| entry.selector.clone())
            .collect();
        assert_eq!(selectors, vec![format_selector(selector)]);
    }

    #[test]
    fn call_datasize_lt4_revert_has_no_receive_or_fallback() {
        for name in [
            "call_datasize_lt4_revert_no_endpoints",
            "call_datasize_lt4_revert_reversed_order",
        ] {
            let fixture = fixture_by_name(name);
            let analysis = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(&fixture, &analysis);
            assert!(!analysis.has_receive, "{name} falsely reported receive");
            assert!(!analysis.has_fallback, "{name} falsely reported fallback");
        }

        // A short-calldata REVERT reached through a trampoline chain is still a revert sink.
        let selector = 0x1816_0dddu32.to_be_bytes();
        let mut a = Assembler::new();
        a.push_slice(&[0x04]);
        a.op(0x36);
        a.op(0x10);
        a.jumpi("tramp");
        emit_extraction(&mut a, ExtractStyle::Shr);
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
        a.op(0x14);
        a.jumpi("body");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("tramp");
        a.jump("mid");
        a.label("mid");
        a.jump("revert_label");
        a.label("revert_label");
        a.push0();
        a.push0();
        a.op(0xfd);
        let body_pc = a.label("body");
        a.op(0x00);
        let analysis = analyze_stage3_dispatch(&a.finish());
        assert_eq!(analysis.selectors.len(), 1);
        assert_eq!(analysis.selectors[0].body_pc, body_pc);
        assert!(!analysis.has_receive);
        assert!(!analysis.has_fallback);
    }

    #[test]
    fn body_calldataload_eq_push4_and_bytes32_comparisons_are_not_entrypoints() {
        let selector = 0x1816_0dddu32.to_be_bytes();
        let mut a = Assembler::new();
        emit_extraction(&mut a, ExtractStyle::Shr);
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
        a.op(0x14);
        a.jumpi("body");
        // Fallthrough/default block contains error/outbound PUSH4 constants and a
        // body-style `EQ(CALLDATALOAD(4), PUSH4 deadbeef)` comparison ending in JUMPI.
        a.push_slice(&[0x08, 0xc3, 0x79, 0xa0]);
        a.push0();
        a.op(0x52); // MSTORE(0, Error(string))
        a.push_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
        a.push0();
        a.op(0x52); // MSTORE(0, transfer)
        a.push_slice(&[0x04]);
        a.op(0x35);
        a.push_slice(&[0xde, 0xad, 0xbe, 0xef]);
        a.op(0x14);
        a.jumpi("arg_zero");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("arg_zero");
        a.op(0x00);
        a.label("body");
        a.op(0x00);
        let analysis = analyze_stage3_dispatch(&a.finish());
        assert_eq!(analysis.selectors.len(), 1);
        assert_eq!(analysis.selectors[0].selector, format_selector(selector));
        for forbidden in ["0x08c379a0", "0xa9059cbb", "0xdeadbeef"] {
            assert!(
                !analysis
                    .selectors
                    .iter()
                    .any(|entry| entry.selector == forbidden),
                "body constant {forbidden} leaked as entrypoint"
            );
        }

        // Left-aligned dispatcher: arbitrary PUSH32 bytes32 comparisons in the block after the
        // last selector check must not be treated as left-aligned selectors.
        let mut a = Assembler::new();
        emit_extraction(&mut a, ExtractStyle::LeftAnd);
        a.op(0x80);
        emit_selector_constant(&mut a, ExtractStyle::LeftAnd, selector);
        a.op(0x14);
        a.jumpi("body");
        a.push_slice(&[0x04]);
        a.op(0x35);
        let mut arbitrary = [0u8; 32];
        for (i, byte) in arbitrary.iter_mut().enumerate() {
            *byte = 0xa5u8.wrapping_add((i as u8).wrapping_mul(7));
        }
        a.push_slice(&arbitrary);
        a.op(0x14);
        a.jumpi("other");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("other");
        a.op(0x00);
        a.label("body");
        a.op(0x00);
        let analysis = analyze_stage3_dispatch(&a.finish());
        assert_eq!(analysis.selectors.len(), 1);
        assert_eq!(analysis.selectors[0].selector, format_selector(selector));
    }

    #[test]
    fn receive_fallback_guard_handles_equivalent_operand_orders() {
        let selector = 0x1816_0dddu32.to_be_bytes();
        for reversed in [false, true] {
            let mut a = Assembler::new();
            if reversed {
                // `CALLDATASIZE PUSH1 4 GT` == `4 > calldatasize` == `calldatasize < 4`.
                a.op(0x36);
                a.push_slice(&[0x04]);
                a.op(0x11);
            } else {
                // `PUSH1 4 CALLDATASIZE LT` == `calldatasize < 4`.
                a.push_slice(&[0x04]);
                a.op(0x36);
                a.op(0x10);
            }
            a.jumpi("stub");
            emit_extraction(&mut a, ExtractStyle::Shr);
            a.op(0x80);
            emit_selector_constant(&mut a, ExtractStyle::Shr, selector);
            a.op(0x14);
            a.jumpi("body");
            a.jump("fallback_body");
            a.label("stub");
            a.op(0x36);
            a.op(0x15);
            a.jumpi("receive_body");
            let fallback_pc = a.label("fallback_body");
            a.op(0x00);
            let body_pc = a.label("body");
            a.op(0x00);
            let receive_pc = a.label("receive_body");
            a.op(0x00);
            let analysis = analyze_stage3_dispatch(&a.finish());
            assert_eq!(analysis.receive_pc, Some(receive_pc), "reversed={reversed}");
            assert_eq!(
                analysis.fallback_pc,
                Some(fallback_pc),
                "reversed={reversed}"
            );
            assert_eq!(analysis.selectors.len(), 1);
            assert_eq!(analysis.selectors[0].body_pc, body_pc);
        }
    }

    #[test]
    fn adversarial_24kib_skewed_and_shared_body_dispatchers_are_bounded() {
        let selectors = generated_selectors(500);
        let skewed = make_skewed_tree_fixture(
            "adversarial_500_skewed_tree",
            ExtractStyle::Shr,
            0x11,
            &selectors,
            9,
        );
        assert!(
            skewed.bytecode.len() >= 24 * 1024,
            "expected >= 24 KiB skewed tree, got {} bytes",
            skewed.bytecode.len()
        );
        let shared = make_shared_body_fixture("adversarial_500_shared_body", &selectors, 7000);
        assert!(
            shared.bytecode.len() >= 24 * 1024,
            "expected >= 24 KiB shared-body dispatcher, got {} bytes",
            shared.bytecode.len()
        );
        for fixture in [&skewed, &shared] {
            let started = Instant::now();
            let first = analyze_stage3_dispatch(&fixture.bytecode);
            let elapsed = started.elapsed();
            let second = analyze_stage3_dispatch(&fixture.bytecode);
            assert_fixture_exact(fixture, &first);
            assert_eq!(first, second);
            assert_eq!(first.selectors.len(), 500);
            let mut sorted = first.selectors.clone();
            sorted.sort_by(|a, b| a.selector.cmp(&b.selector));
            assert_eq!(first.selectors, sorted);
            assert!(
                elapsed < Duration::from_millis(200),
                "{} recovery took {elapsed:?}",
                fixture.name
            );
        }
    }

    #[test]
    fn differential_report_json_is_deterministic() {
        let fixtures = all_fixtures();
        let first = differential_report(&fixtures);
        let second = differential_report(&fixtures);
        assert_eq!(first, second);
        let json_a = serde_json::to_string_pretty(&first).expect("serialize report");
        let json_b = serde_json::to_string_pretty(&second).expect("serialize report");
        assert_eq!(json_a, json_b);
        assert!(json_a.contains("\"totals\""));
        assert!(json_a.contains("\"main_gaps\""));
        assert!(json_a.contains("\"left_aligned_push32_linear\""));
    }

    #[test]
    fn truncated_and_unreachable_malformed_bytecode_never_panics() {
        let samples: &[&[u8]] = &[
            &[],
            &[0x5f],
            &[0x7f, 0x01, 0x02],
            &[0x61, 0x00],
            &[0x36, 0x60, 0x04, 0x10, 0x61, 0x00, 0x00, 0x57],
            &[0xfe, 0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x80, 0x63, 0xde, 0xad],
        ];
        for sample in samples {
            let _ = analyze_stage3_dispatch(sample);
            let _ = evm_re::analyze_bytecode(sample);
        }
    }

    #[test]
    fn receive_fallback_and_diamond_flags_are_reported_in_scorecard() {
        let fixtures = all_fixtures();
        let report = differential_report(&fixtures);
        let both = report
            .fixtures
            .iter()
            .find(|score| score.fixture == "receive_and_fallback_shared_stub")
            .expect("receive/fallback fixture present");
        assert!(both.stage3_has_receive && both.stage3_has_fallback);
        let diamond = report
            .fixtures
            .iter()
            .find(|score| score.fixture == "diamond_dynamic_mapping")
            .expect("diamond fixture present");
        assert!(diamond.stage3_dynamic_mapping);
        assert!(diamond.stage3_selectors.is_empty());
    }
}
