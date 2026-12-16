//! Stage-3 research prototype: DeFi/EVM arithmetic precision-loss and unchecked-arithmetic
//! analyzer over runtime bytecode.
//!
//! This integration test is intentionally standalone and self-contained: it only uses public
//! `evm-re` APIs (`disassemble`, `ControlFlowGraph`, `analyze_dispatch_and_events`) and adds no
//! production source changes. The analyzer lifts bounded symbolic expressions through a linear
//! stack pass (with a strict expression-depth cap and node budget), records path guards observed
//! at revert-oriented `JUMPI`s, and emits a deterministic JSON risk report for:
//!
//! - `DivideBeforeMultiply` (precision loss from `MUL(DIV(a, b), c)`, excluding power-of-two
//!   memory-alignment padding such as `(len + 31) / 32 * 32`),
//! - `UnsafeDowncast` (narrowing `AND` bitmasks without a dominating `GT`/`SHR` range guard,
//!   excluding benign 160-bit address and 1-bit bool masks),
//! - `UncheckedSubUnderflow` (balance-style `SSTORE(slot, SUB(SLOAD(slot), x))` without a
//!   dominating `LT`/`Panic(0x11)` check),
//! - `UncheckedAssemblyDivByZero` (symbolic `DIV`/`MOD` divisor without an `ISZERO`/`Panic(0x12)`
//!   check, excluding non-zero constant divisors).

use evm_re::cfg::{BasicBlock, ControlFlowGraph};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::ir::SymExpr;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

// ---------------------------------------------------------------------------
// Public report schema (deterministic JSON)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ArithmeticRiskKind {
    DivideBeforeMultiply,
    UnsafeDowncast,
    UncheckedSubUnderflow,
    UncheckedAssemblyDivByZero,
}

impl ArithmeticRiskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DivideBeforeMultiply => "DivideBeforeMultiply",
            Self::UnsafeDowncast => "UnsafeDowncast",
            Self::UncheckedSubUnderflow => "UncheckedSubUnderflow",
            Self::UncheckedAssemblyDivByZero => "UncheckedAssemblyDivByZero",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Info => "Info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArithmeticRiskFinding {
    pub kind: ArithmeticRiskKind,
    pub severity: Severity,
    pub pc: usize,
    pub selector: Option<String>,
    pub expression: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArithmeticAnalysisStats {
    pub instruction_count: usize,
    pub block_count: usize,
    pub expressions_allocated: usize,
    pub max_expression_depth: u8,
    pub truncated_expressions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArithmeticRiskReport {
    pub schema_version: u32,
    pub findings: Vec<ArithmeticRiskFinding>,
    pub stats: ArithmeticAnalysisStats,
}

impl ArithmeticRiskReport {
    /// Serialize this report as deterministic JSON (struct field order + sorted findings).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("ArithmeticRiskReport is always serializable")
    }
}

// ---------------------------------------------------------------------------
// Bounded symbolic expression DAG
// ---------------------------------------------------------------------------

/// Strict maximum nesting depth of tracked symbolic expressions. Deeper expressions collapse to
/// `Opaque`, bounding work on adversarial `DUP1/ADD` chains.
pub const MAX_EXPR_DEPTH: u8 = 12;
/// Strict maximum number of expression nodes allocated per analysis run.
pub const MAX_EXPR_NODES: usize = 8192;

type Word = [u8; 32];

#[derive(Clone)]
struct Expr {
    node: Rc<ExprNode>,
}

struct ExprNode {
    kind: ExprKind,
    depth: u8,
    fp: u64,
    is_const: bool,
    is_opaque: bool,
}

#[derive(Clone)]
enum ExprKind {
    Const(Word),
    /// Source value tagged by originating opcode, with an optional operand expression.
    Source {
        tag: u8,
        child: Option<Expr>,
    },
    StackInput(usize),
    Bin {
        op: u8,
        lhs: Expr,
        rhs: Expr,
    },
    Unary {
        op: u8,
        arg: Expr,
    },
    Opaque,
}

impl Expr {
    fn depth(&self) -> u8 {
        self.node.depth
    }

    fn fp(&self) -> u64 {
        self.node.fp
    }

    fn is_const(&self) -> bool {
        self.node.is_const
    }

    fn is_opaque(&self) -> bool {
        self.node.is_opaque
    }

    fn is_symbolic(&self) -> bool {
        !self.node.is_const && !self.node.is_opaque
    }

    fn const_word(&self) -> Option<Word> {
        match &self.node.kind {
            ExprKind::Const(w) => Some(*w),
            _ => None,
        }
    }

    fn bin_parts(&self) -> Option<(u8, &Expr, &Expr)> {
        match &self.node.kind {
            ExprKind::Bin { op, lhs, rhs } => Some((*op, lhs, rhs)),
            _ => None,
        }
    }

    fn unary_parts(&self) -> Option<(u8, &Expr)> {
        match &self.node.kind {
            ExprKind::Unary { op, arg } => Some((*op, arg)),
            _ => None,
        }
    }

    fn is_sload(&self) -> Option<&Expr> {
        match &self.node.kind {
            ExprKind::Source { tag: 0x54, child } => child.as_ref(),
            _ => None,
        }
    }

    /// Short, bounded human-readable rendering for report findings.
    fn render(&self) -> String {
        let mut out = String::new();
        self.render_into(&mut out, 0);
        if out.len() > 160 {
            out.truncate(157);
            out.push_str("...");
        }
        out
    }

    fn render_into(&self, out: &mut String, depth: u8) {
        if depth > MAX_EXPR_DEPTH || out.len() > 160 {
            out.push_str("...");
            return;
        }
        match &self.node.kind {
            ExprKind::Const(w) => {
                out.push_str("0x");
                let hex = hex::encode(w);
                let trimmed = hex.trim_start_matches('0');
                if trimmed.is_empty() {
                    out.push('0');
                } else {
                    out.push_str(trimmed);
                }
            }
            ExprKind::Source { tag, child } => {
                out.push_str(source_name(*tag));
                if let Some(c) = child {
                    out.push('(');
                    c.render_into(out, depth + 1);
                    out.push(')');
                }
            }
            ExprKind::StackInput(i) => {
                out.push_str(&format!("stack_input[{i}]"));
            }
            ExprKind::Bin { op, lhs, rhs } => {
                out.push('(');
                lhs.render_into(out, depth + 1);
                out.push(' ');
                out.push_str(op_name(*op));
                out.push(' ');
                rhs.render_into(out, depth + 1);
                out.push(')');
            }
            ExprKind::Unary { op, arg } => {
                out.push('(');
                out.push_str(op_name(*op));
                out.push(' ');
                arg.render_into(out, depth + 1);
                out.push(')');
            }
            ExprKind::Opaque => out.push_str("opaque"),
        }
    }
}

struct ExprTracker {
    allocated: usize,
    max_depth_seen: u8,
    truncated: usize,
    opaque: Expr,
    next_stack_input: usize,
}

impl ExprTracker {
    fn new() -> Self {
        let opaque = Expr {
            node: Rc::new(ExprNode {
                kind: ExprKind::Opaque,
                depth: 1,
                fp: 0x6f706171_75650001,
                is_const: false,
                is_opaque: true,
            }),
        };
        Self {
            allocated: 0,
            max_depth_seen: 0,
            truncated: 0,
            opaque,
            next_stack_input: 0,
        }
    }

    fn next_stack_input(&mut self) -> Expr {
        let id = self.next_stack_input;
        self.next_stack_input += 1;
        self.make(
            ExprKind::StackInput(id),
            1,
            false,
            false,
            0x5354_4143_4b00_0000 ^ (id as u64),
        )
    }

    fn make(
        &mut self,
        kind: ExprKind,
        depth: u8,
        is_const: bool,
        is_opaque: bool,
        fp: u64,
    ) -> Expr {
        if depth > MAX_EXPR_DEPTH || self.allocated >= MAX_EXPR_NODES {
            self.truncated += 1;
            return self.opaque.clone();
        }
        self.allocated += 1;
        self.max_depth_seen = self.max_depth_seen.max(depth);
        Expr {
            node: Rc::new(ExprNode {
                kind,
                depth,
                fp,
                is_const,
                is_opaque,
            }),
        }
    }

    fn constant(&mut self, word: Word) -> Expr {
        let fp = hash_word(0x434f_4e53_5400_0001, &word);
        self.make(ExprKind::Const(word), 1, true, false, fp)
    }

    fn source(&mut self, tag: u8, child: Option<Expr>) -> Expr {
        let depth = child.as_ref().map_or(1, |c| c.depth().saturating_add(1));
        let child_fp = child.as_ref().map_or(0, |c| c.fp());
        let child_opaque = child.as_ref().is_some_and(Expr::is_opaque);
        let fp = hash_u64_pair(0x534f_5552_4345_0002 ^ ((tag as u64) << 8), child_fp);
        self.make(
            ExprKind::Source { tag, child },
            depth,
            false,
            child_opaque,
            fp,
        )
    }

    fn unary(&mut self, op: u8, arg: Expr) -> Expr {
        let depth = arg.depth().saturating_add(1);
        let is_const = arg.is_const();
        let is_opaque = arg.is_opaque();
        let fp = hash_u64_pair(0x554e_4152_5900_0003 ^ ((op as u64) << 16), arg.fp());
        self.make(ExprKind::Unary { op, arg }, depth, is_const, is_opaque, fp)
    }

    fn bin(&mut self, op: u8, lhs: Expr, rhs: Expr) -> Expr {
        let depth = lhs.depth().max(rhs.depth()).saturating_add(1);
        let is_const = lhs.is_const() && rhs.is_const();
        let is_opaque = lhs.is_opaque() || rhs.is_opaque();
        let fp_l = hash_u64_pair(0x4249_4e4c_4853_0004 ^ ((op as u64) << 16), lhs.fp());
        let fp = hash_u64_pair(fp_l, rhs.fp());
        self.make(
            ExprKind::Bin { op, lhs, rhs },
            depth,
            is_const,
            is_opaque,
            fp,
        )
    }

    fn stats(&self) -> (usize, u8, usize) {
        (self.allocated, self.max_depth_seen, self.truncated)
    }
}

fn hash_bytes(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn hash_word(seed: u64, word: &Word) -> u64 {
    hash_bytes(seed, word)
}

fn hash_u64_pair(seed: u64, value: u64) -> u64 {
    hash_bytes(seed, &value.to_le_bytes())
}

// ---------------------------------------------------------------------------
// 256-bit word helpers (big-endian `[u8; 32]`)
// ---------------------------------------------------------------------------

fn word_zero() -> Word {
    [0u8; 32]
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_is_power_of_two(w: &Word) -> bool {
    let count: u32 = w.iter().map(|b| b.count_ones()).sum();
    count == 1
}

fn word_bit_len(w: &Word) -> u16 {
    for (i, &b) in w.iter().enumerate() {
        if b != 0 {
            let bits_in_byte = 8 - b.leading_zeros() as u16;
            return (31 - i as u16) * 8 + bits_in_byte;
        }
    }
    0
}

fn word_bit(w: &Word, bit: usize) -> bool {
    let byte_idx = 31 - (bit / 8);
    let bit_in_byte = bit % 8;
    ((w[byte_idx] >> bit_in_byte) & 1) != 0
}

/// If `w == 2^bits - 1` for some `bits >= 1`, return `bits`. Zero is not a valid mask.
fn mask_bit_width(w: &Word) -> Option<u16> {
    let bits = word_bit_len(w);
    if bits == 0 || bits > 256 {
        return None;
    }
    for bit in 0..bits as usize {
        if !word_bit(w, bit) {
            return None;
        }
    }
    Some(bits)
}

fn word_cmp(a: &Word, b: &Word) -> std::cmp::Ordering {
    for i in 0..32 {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// Wrapping `w + 1`; returns `None` on overflow.
fn word_add_one(w: &Word) -> Option<Word> {
    let mut out = *w;
    for i in (0..32).rev() {
        let (v, carry) = out[i].overflowing_add(1);
        out[i] = v;
        if !carry {
            return Some(out);
        }
    }
    None
}

fn word_as_usize(w: &Word) -> Option<usize> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..32]);
    usize::try_from(u64::from_be_bytes(buf)).ok()
}

// ---------------------------------------------------------------------------
// Guard facts (recorded at revert-oriented JUMPIs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rel {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GuardFact {
    NonZero {
        value_fp: u64,
    },
    Relation {
        rel: Rel,
        lhs_fp: u64,
        lhs_const: Option<Word>,
        rhs_fp: u64,
        rhs_const: Option<Word>,
    },
    ShiftedZero {
        value_fp: u64,
        shift: Word,
    },
}

#[derive(Clone, Debug)]
struct GuardRecord {
    fact: GuardFact,
    guard_idx: usize,
    guard_block_start: usize,
    safe_entry_pc: usize,
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

struct Analyzer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    tracker: ExprTracker,
    stack: Vec<Expr>,
    guards: Vec<GuardRecord>,
    findings: Vec<ArithmeticRiskFinding>,
    insn_block_start: Vec<usize>,
}

const MAX_STACK: usize = 1024;
const MAX_DOMINANCE_BLOCKS: usize = 4096;

fn analyze_arithmetic_risks(bytecode: &[u8]) -> ArithmeticRiskReport {
    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut insn_block_start = vec![0usize; insns.len()];
    for blk in cfg.blocks.values() {
        for slot in &mut insn_block_start[blk.insn_start..blk.insn_end] {
            *slot = blk.start_pc;
        }
    }

    let mut analyzer = Analyzer {
        insns: &insns,
        cfg: &cfg,
        tracker: ExprTracker::new(),
        stack: Vec::with_capacity(64),
        guards: Vec::new(),
        findings: Vec::new(),
        insn_block_start,
    };
    analyzer.run();

    // Attach selectors deterministically: a finding belongs to the lexicographically first
    // selector whose reachable blocks contain the finding's basic block.
    let function_reachability: Vec<(String, BTreeSet<usize>)> = dispatch
        .functions
        .iter()
        .map(|f| {
            (
                f.selector.clone(),
                cfg.reachable_from(f.entry_pc, MAX_DOMINANCE_BLOCKS),
            )
        })
        .collect();

    for finding in &mut analyzer.findings {
        let block_start = insns
            .iter()
            .position(|i| i.pc == finding.pc)
            .map(|idx| analyzer.insn_block_start[idx])
            .unwrap_or(0);
        for (selector, reach) in &function_reachability {
            if reach.contains(&block_start) {
                finding.selector = Some(selector.clone());
                break;
            }
        }
    }

    analyzer.findings.sort_by(|a, b| {
        (a.pc, a.kind, a.expression.as_str()).cmp(&(b.pc, b.kind, b.expression.as_str()))
    });
    analyzer
        .findings
        .dedup_by(|a, b| a.pc == b.pc && a.kind == b.kind);

    let (expressions_allocated, max_expression_depth, truncated_expressions) =
        analyzer.tracker.stats();
    ArithmeticRiskReport {
        schema_version: 1,
        findings: analyzer.findings,
        stats: ArithmeticAnalysisStats {
            instruction_count: insns.len(),
            block_count: cfg.blocks.len(),
            expressions_allocated,
            max_expression_depth,
            truncated_expressions,
        },
    }
}

impl<'a> Analyzer<'a> {
    fn run(&mut self) {
        for idx in 0..self.insns.len() {
            let insn = &self.insns[idx];
            let byte = insn.opcode.byte;
            match byte {
                // PUSH0 / PUSH1..PUSH32
                0x5f => {
                    let w = insn.imm_as_word32().unwrap_or_else(word_zero);
                    let e = self.tracker.constant(w);
                    self.push(e);
                }
                0x60..=0x7f => {
                    let w = insn.imm_as_word32().unwrap_or_else(word_zero);
                    let e = self.tracker.constant(w);
                    self.push(e);
                }
                // DUP1..DUP16
                0x80..=0x8f => {
                    let depth = (byte - 0x80) as usize;
                    let value = if self.stack.len() > depth {
                        self.stack[self.stack.len() - 1 - depth].clone()
                    } else {
                        self.tracker.next_stack_input()
                    };
                    self.push(value);
                }
                // SWAP1..SWAP16
                0x90..=0x9f => {
                    let depth = (byte - 0x90 + 1) as usize;
                    if self.stack.len() > depth {
                        let top = self.stack.len() - 1;
                        self.stack.swap(top, top - depth);
                    }
                }
                // POP
                0x50 => {
                    let _ = self.pop();
                }
                // Binary arithmetic / bitwise / comparison ops (may contain detections)
                0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11
                | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
                    // EVM operand order: top of stack is the right-hand operand.
                    let rhs = self.pop();
                    let lhs = self.pop();
                    match byte {
                        0x02 => self.check_divide_before_multiply(idx, &lhs, &rhs),
                        0x16 => self.check_unsafe_downcast(idx, &lhs, &rhs),
                        0x04 | 0x06 => self.check_div_by_zero(idx, &lhs, &rhs),
                        _ => {}
                    }
                    let result = self.tracker.bin(byte, lhs, rhs);
                    self.push(result);
                }
                // Ternary modular arithmetic
                0x08 | 0x09 => {
                    let _c = self.pop();
                    let _b = self.pop();
                    let _a = self.pop();
                    let result = self.tracker.source(byte, None);
                    self.push(result);
                }
                // Unary ops
                0x15 | 0x19 | 0x1e => {
                    let arg = self.pop();
                    let result = self.tracker.unary(byte, arg);
                    self.push(result);
                }
                // CALLDATALOAD
                0x35 => {
                    let off = self.pop();
                    let result = self.tracker.source(byte, Some(off));
                    self.push(result);
                }
                // SLOAD / TLOAD / MLOAD
                0x54 | 0x5c | 0x51 => {
                    let slot = self.pop();
                    let result = self.tracker.source(byte, Some(slot));
                    self.push(result);
                }
                // SSTORE: top is slot, second is value
                0x55 => {
                    let slot = self.pop();
                    let value = self.pop();
                    self.check_unchecked_sub_underflow(idx, &slot, &value);
                }
                // JUMP / JUMPI
                0x56 => {
                    let _dest = self.pop();
                }
                0x57 => {
                    let dest = self.pop();
                    let cond = self.pop();
                    self.record_jumpi_guard(idx, &dest, &cond);
                }
                // Generic opcodes
                _ => {
                    let inputs = insn.opcode.inputs as usize;
                    let outputs = insn.opcode.outputs as usize;
                    for _ in 0..inputs {
                        let _ = self.pop();
                    }
                    for _ in 0..outputs {
                        let result = self.tracker.source(byte, None);
                        self.push(result);
                    }
                }
            }
        }
    }

    fn push(&mut self, expr: Expr) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(expr);
    }

    fn pop(&mut self) -> Expr {
        self.stack
            .pop()
            .unwrap_or_else(|| self.tracker.next_stack_input())
    }

    // -- Guard recording / dominance ---------------------------------------

    fn record_jumpi_guard(&mut self, idx: usize, dest: &Expr, cond: &Expr) {
        let Some(dest_word) = dest.const_word() else {
            return;
        };
        let Some(target_pc) = word_as_usize(&dest_word) else {
            return;
        };
        if !self.cfg.blocks.contains_key(&target_pc) {
            return;
        }
        let Some(false_pc) = self.insns.get(idx + 1).map(|i| i.pc) else {
            return;
        };
        let true_revert = self.block_is_revert_like(target_pc, 4);
        let false_revert = if self.cfg.blocks.contains_key(&false_pc) {
            self.block_is_revert_like(false_pc, 4)
        } else {
            false
        };
        if true_revert == false_revert {
            return;
        }
        let safe_on_true = !true_revert;
        let safe_entry_pc = if safe_on_true { target_pc } else { false_pc };
        let guard_block_start = self.insn_block_start.get(idx).copied().unwrap_or(0);
        let polarity_true = safe_on_true;
        let mut facts = Vec::new();
        derive_guard_facts(cond, polarity_true, &mut facts);
        for fact in facts {
            self.guards.push(GuardRecord {
                fact,
                guard_idx: idx,
                guard_block_start,
                safe_entry_pc,
            });
        }
    }

    fn block_is_revert_like(&self, block_pc: usize, max_hops: usize) -> bool {
        let mut current = block_pc;
        for _ in 0..=max_hops {
            let Some(block) = self.cfg.blocks.get(&current) else {
                return false;
            };
            if block_has_revert(self.insns, block) {
                return true;
            }
            if block.edges.len() == 1 {
                let edge = &block.edges[0];
                if matches!(edge.kind, evm_re::cfg::EdgeKind::Jump)
                    && edge.target_pc != current
                    && self.cfg.blocks.contains_key(&edge.target_pc)
                {
                    current = edge.target_pc;
                    continue;
                }
            }
            return false;
        }
        false
    }

    fn guard_dominates(&self, guard: &GuardRecord, cand_idx: usize) -> bool {
        if guard.guard_idx >= cand_idx {
            return false;
        }
        let cand_block = self.insn_block_start.get(cand_idx).copied().unwrap_or(0);
        if guard.guard_block_start == cand_block {
            return guard.guard_idx < cand_idx;
        }
        let Some(guard_block) = self.cfg.blocks.get(&guard.guard_block_start) else {
            return false;
        };
        // Safe path must actually begin at the safe branch edge (static sanity check).
        let safe_edge_ok = guard_block
            .edges
            .iter()
            .any(|e| e.target_pc == guard.safe_entry_pc);
        if !safe_edge_ok {
            return false;
        }
        if self.cfg.blocks.contains_key(&guard.safe_entry_pc) {
            let reach = self
                .cfg
                .reachable_from(guard.safe_entry_pc, MAX_DOMINANCE_BLOCKS);
            reach.contains(&cand_block)
        } else {
            false
        }
    }

    fn has_guards(&self, cand_idx: usize, pred: impl Fn(&GuardFact) -> bool) -> bool {
        self.guards
            .iter()
            .any(|g| pred(&g.fact) && self.guard_dominates(g, cand_idx))
    }

    // -- Detectors ----------------------------------------------------------

    fn check_divide_before_multiply(&mut self, idx: usize, lhs: &Expr, rhs: &Expr) {
        let (div, other) = if lhs.bin_parts().is_some_and(|(op, _, _)| op == 0x04) {
            (lhs, rhs)
        } else if rhs.bin_parts().is_some_and(|(op, _, _)| op == 0x04) {
            (rhs, lhs)
        } else {
            return;
        };
        let Some((_, _numerator, divisor)) = div.bin_parts() else {
            return;
        };
        if !div.is_symbolic() {
            return;
        }
        // Exclude benign power-of-two/32-byte memory word alignment padding:
        // `(x / 2^k) * 2^k` where both constants match.
        if let (Some(div_word), Some(other_word)) = (divisor.const_word(), other.const_word())
            && word_is_power_of_two(&div_word)
            && div_word == other_word
        {
            return;
        }
        let pc = self.insns[idx].pc;
        let kind = ArithmeticRiskKind::DivideBeforeMultiply;
        self.findings.push(ArithmeticRiskFinding {
            kind,
            severity: Severity::High,
            pc,
            selector: None,
            expression: format!(
                "MUL(DIV({}, {}), {})",
                div.bin_parts()
                    .map(|(_, l, _)| l.render())
                    .unwrap_or_default(),
                divisor.render(),
                other.render()
            ),
        });
    }

    fn check_unsafe_downcast(&mut self, idx: usize, lhs: &Expr, rhs: &Expr) {
        let (value, mask_word) = if let Some(w) = rhs.const_word() {
            (lhs, w)
        } else if let Some(w) = lhs.const_word() {
            (rhs, w)
        } else {
            return;
        };
        let Some(width) = mask_bit_width(&mask_word) else {
            return;
        };
        // Exclude 160-bit address decoding masks and 1-bit bool masks; only narrowing masks
        // in the 8..=248-bit range are interesting.
        if width == 160 || width == 1 || !(8..=248).contains(&width) {
            return;
        }
        if !value.is_symbolic() {
            return;
        }
        let value_fp = value.fp();
        let mask_word_copy = mask_word;
        let mask_plus_one = word_add_one(&mask_word);
        let guarded = self.has_guards(idx, |fact| match fact {
            GuardFact::Relation {
                rel,
                lhs_fp,
                lhs_const,
                rhs_fp,
                rhs_const,
            } => {
                // value <= c (or value < c)
                if *lhs_fp == value_fp && lhs_const.is_none() {
                    if let Some(c) = rhs_const {
                        match rel {
                            Rel::Le => word_cmp(c, &mask_word_copy).is_le(),
                            Rel::Lt => {
                                // value < c is safe if c <= mask + 1
                                match &mask_plus_one {
                                    Some(limit) => word_cmp(c, limit).is_le(),
                                    None => true,
                                }
                            }
                            _ => false,
                        }
                    } else {
                        false
                    }
                } else if *rhs_fp == value_fp && rhs_const.is_none() {
                    if let Some(c) = lhs_const {
                        match rel {
                            Rel::Ge => word_cmp(c, &mask_word_copy).is_le(),
                            Rel::Gt => match &mask_plus_one {
                                Some(limit) => word_cmp(c, limit).is_le(),
                                None => true,
                            },
                            _ => false,
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            GuardFact::ShiftedZero {
                value_fp: gfp,
                shift,
            } => *gfp == value_fp && word_bit_len(shift) <= 16 && shift_fits_mask(shift, width),
            _ => false,
        });
        if guarded {
            return;
        }
        let pc = self.insns[idx].pc;
        self.findings.push(ArithmeticRiskFinding {
            kind: ArithmeticRiskKind::UnsafeDowncast,
            severity: Severity::High,
            pc,
            selector: None,
            expression: format!(
                "AND({}, 0x{:x} /* {width}-bit mask */)",
                value.render(),
                word_bit_len(&mask_word)
            ),
        });
    }

    fn check_unchecked_sub_underflow(&mut self, idx: usize, slot: &Expr, value: &Expr) {
        let Some((op, lhs, rhs)) = value.bin_parts() else {
            return;
        };
        if op != 0x03 {
            return;
        }
        let Some(sload_slot) = lhs.is_sload() else {
            return;
        };
        if rhs.const_word().is_some_and(|w| word_is_zero(&w)) {
            return;
        }
        if !lhs.is_symbolic() || !rhs.is_symbolic() {
            return;
        }
        // Require the SSTORE target slot to structurally match the loaded balance slot.
        if slot.fp() != sload_slot.fp() {
            return;
        }
        let sload_fp = lhs.fp();
        let rhs_fp = rhs.fp();
        let guarded = self.has_guards(idx, |fact| match fact {
            GuardFact::Relation {
                rel,
                lhs_fp,
                rhs_fp: g_rhs_fp,
                ..
            } => {
                (*lhs_fp == sload_fp && *g_rhs_fp == rhs_fp && matches!(rel, Rel::Ge | Rel::Gt))
                    || (*lhs_fp == rhs_fp
                        && *g_rhs_fp == sload_fp
                        && matches!(rel, Rel::Le | Rel::Lt))
            }
            _ => false,
        });
        if guarded {
            return;
        }
        let pc = self.insns[idx].pc;
        self.findings.push(ArithmeticRiskFinding {
            kind: ArithmeticRiskKind::UncheckedSubUnderflow,
            severity: Severity::Critical,
            pc,
            selector: None,
            expression: format!(
                "SSTORE({}, SUB({}, {}))",
                slot.render(),
                lhs.render(),
                rhs.render()
            ),
        });
    }

    fn check_div_by_zero(&mut self, idx: usize, lhs: &Expr, rhs: &Expr) {
        let _ = lhs;
        // Top operand (rhs) is the divisor in EVM DIV/MOD.
        let divisor = rhs;
        if divisor.is_const() || !divisor.is_symbolic() {
            // Exclude non-zero constant divisors (and pure constant / truncated expressions).
            return;
        }
        if self.has_guards(idx, |fact| fact_is_nonzero(fact, divisor.fp())) {
            return;
        }
        let pc = self.insns[idx].pc;
        self.findings.push(ArithmeticRiskFinding {
            kind: ArithmeticRiskKind::UncheckedAssemblyDivByZero,
            severity: Severity::High,
            pc,
            selector: None,
            expression: format!(
                "{}({}, {})",
                op_name(self.insns[idx].opcode.byte),
                lhs.render(),
                divisor.render()
            ),
        });
    }
}

fn shift_fits_mask(shift: &Word, width: u16) -> bool {
    let Some(v) = word_as_u64(shift) else {
        return false;
    };
    v <= width as u64
}

fn word_as_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(buf))
}

fn block_has_revert(insns: &[Instruction], block: &BasicBlock) -> bool {
    if block.ends_with_revert {
        return true;
    }
    insns[block.insn_start..block.insn_end]
        .iter()
        .any(|i| matches!(i.opcode.byte, 0xfd | 0xfe))
}

fn fact_is_nonzero(fact: &GuardFact, value_fp: u64) -> bool {
    match fact {
        GuardFact::NonZero { value_fp: g } => *g == value_fp,
        GuardFact::Relation {
            rel,
            lhs_fp,
            lhs_const,
            rhs_fp,
            rhs_const,
        } => {
            let lhs_is_zero = lhs_const.as_ref().is_some_and(word_is_zero);
            let rhs_is_zero = rhs_const.as_ref().is_some_and(word_is_zero);
            match rel {
                Rel::Ne => {
                    (*lhs_fp == value_fp && rhs_is_zero) || (*rhs_fp == value_fp && lhs_is_zero)
                }
                Rel::Gt => *lhs_fp == value_fp && rhs_is_zero,
                Rel::Lt => *rhs_fp == value_fp && lhs_is_zero,
                _ => false,
            }
        }
        _ => false,
    }
}

fn derive_guard_facts(cond: &Expr, cond_true_on_safe_path: bool, out: &mut Vec<GuardFact>) {
    // Normalize condition truth/polarity through `ISZERO`.
    if let Some((op, arg)) = cond.unary_parts() {
        if op == 0x15 {
            // ISZERO(arg): negate polarity and simplify arg.
            derive_guard_facts(arg, !cond_true_on_safe_path, out);
            return;
        }
        return;
    }
    if let Some((op, lhs, rhs)) = cond.bin_parts() {
        match op {
            0x10..=0x14 => {
                let base_rel = match op {
                    0x10 => Rel::Lt,
                    0x11 => Rel::Gt,
                    0x12 => Rel::Lt,
                    0x13 => Rel::Gt,
                    _ => Rel::Eq,
                };
                let rel = if cond_true_on_safe_path {
                    base_rel
                } else {
                    negate_rel(base_rel)
                };
                out.push(GuardFact::Relation {
                    rel,
                    lhs_fp: lhs.fp(),
                    lhs_const: lhs.const_word(),
                    rhs_fp: rhs.fp(),
                    rhs_const: rhs.const_word(),
                });
            }
            0x1c if !cond_true_on_safe_path => {
                // SHR(value, shift); safe path requires it to be zero for an overflow guard.
                if let Some(shift) = rhs.const_word() {
                    out.push(GuardFact::ShiftedZero {
                        value_fp: lhs.fp(),
                        shift,
                    });
                }
            }
            _ => {}
        }
        return;
    }
    if cond_true_on_safe_path && cond.is_symbolic() {
        out.push(GuardFact::NonZero {
            value_fp: cond.fp(),
        });
    }
}

fn negate_rel(rel: Rel) -> Rel {
    match rel {
        Rel::Lt => Rel::Ge,
        Rel::Le => Rel::Gt,
        Rel::Gt => Rel::Le,
        Rel::Ge => Rel::Lt,
        Rel::Eq => Rel::Ne,
        Rel::Ne => Rel::Eq,
    }
}

fn op_name(op: u8) -> &'static str {
    match op {
        0x01 => "ADD",
        0x02 => "MUL",
        0x03 => "SUB",
        0x04 => "DIV",
        0x05 => "SDIV",
        0x06 => "MOD",
        0x07 => "SMOD",
        0x08 => "ADDMOD",
        0x09 => "MULMOD",
        0x0a => "EXP",
        0x0b => "SIGNEXTEND",
        0x10 => "LT",
        0x11 => "GT",
        0x12 => "SLT",
        0x13 => "SGT",
        0x14 => "EQ",
        0x15 => "ISZERO",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x19 => "NOT",
        0x1b => "SHL",
        0x1c => "SHR",
        0x1d => "SAR",
        _ => "OP",
    }
}

fn source_name(tag: u8) -> &'static str {
    match tag {
        0x30 => "address",
        0x31 => "balance",
        0x32 => "origin",
        0x33 => "caller",
        0x34 => "callvalue",
        0x35 => "calldataload",
        0x36 => "calldatasize",
        0x38 => "codesize",
        0x42 => "timestamp",
        0x43 => "number",
        0x44 => "prevrandao",
        0x45 => "gaslimit",
        0x46 => "chainid",
        0x47 => "selfbalance",
        0x48 => "basefee",
        0x51 => "mload",
        0x54 => "sload",
        0x5c => "tload",
        _ => "op",
    }
}

// Keep `SymExpr` referenced so the prototype documents that the upstream symbolic IR is the
// reference model for expression recovery even though this test-only analyzer uses its own
// bounded DAG representation.
#[allow(dead_code)]
fn upstream_symexpr_reference(expr: &SymExpr) -> String {
    expr.format_short()
}

// ---------------------------------------------------------------------------
// Tiny test bytecode assembler
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    fn push_u64(&mut self, value: u64) -> &mut Self {
        if value == 0 {
            self.code.push(0x5f);
            return self;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - first;
        self.code.push(0x5f + len as u8);
        self.code.extend_from_slice(&bytes[first..]);
        self
    }

    fn push_word(&mut self, word: &Word) -> &mut Self {
        let first = word.iter().position(|&b| b != 0);
        match first {
            None => {
                self.code.push(0x5f);
            }
            Some(start) => {
                let len = 32 - start;
                // Fold small constants into shorter PUSHes for readability.
                if len <= 32 {
                    self.code.push(0x5f + len as u8);
                    self.code.extend_from_slice(&word[start..]);
                }
            }
        }
        self
    }

    fn mask(bit_width: usize) -> Word {
        let mut w = [0u8; 32];
        for i in 0..(bit_width / 8) {
            w[31 - i] = 0xff;
        }
        if !bit_width.is_multiple_of(8) {
            w[31 - bit_width / 8] = ((1u16 << (bit_width % 8)) - 1) as u8;
        }
        w
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.code.push(0x5b); // JUMPDEST
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        // Always reserve a 2-byte PUSH2 immediate for label patching.
        self.code.push(0x61);
        let imm_pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((imm_pos, name.to_string()));
        self
    }

    fn build(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups.drain(..) {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unknown test label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn findings_of(
    report: &ArithmeticRiskReport,
    kind: ArithmeticRiskKind,
) -> Vec<&ArithmeticRiskFinding> {
    report.findings.iter().filter(|f| f.kind == kind).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn empty_bytecode_is_safe_and_deterministic() {
    let report = analyze_arithmetic_risks(&[]);
    assert!(report.findings.is_empty());
    assert_eq!(report.stats.instruction_count, 0);
    assert_eq!(report.stats.block_count, 0);
    assert_eq!(report.to_json(), analyze_arithmetic_risks(&[]).to_json());
}

#[test]
fn detects_divide_before_multiply() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // calldataload(4) -> amount
    a.push_u64(1000).op(0x04); // amount / 1000
    a.push_u64(10_000).op(0x02); // * 10000 (scale)
    a.op(0x00); // STOP
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);

    let hits = findings_of(&report, ArithmeticRiskKind::DivideBeforeMultiply);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert_eq!(hits[0].severity, Severity::High);
    // PUSH1 4 (2) + CALLDATALOAD (1) + PUSH2 1000 (3) + DIV (1) + PUSH2 10000 (3) + MUL
    assert_eq!(hits[0].pc, 2 + 1 + 3 + 1 + 3);
    assert!(hits[0].expression.contains("MUL(DIV("));
    assert!(hits[0].selector.is_none());
}

#[test]
fn safe_multiply_before_divide_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // amount
    a.push_u64(10_000).op(0x02); // amount * scale
    a.push_u64(1000).op(0x04); // / price
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(
        findings_of(&report, ArithmeticRiskKind::DivideBeforeMultiply).is_empty(),
        "report: {}",
        report.to_json()
    );
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn alignment_padding_divide_before_multiply_not_flagged() {
    // Solidity memory word alignment: ((len + 31) / 32) * 32
    let mut a = Asm::new();
    a.op(0x36); // CALLDATASIZE (len)
    a.push_u64(31).op(0x01); // len + 31
    a.push_u64(32).op(0x04); // / 32
    a.push_u64(32).op(0x02); // * 32
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(
        findings_of(&report, ArithmeticRiskKind::DivideBeforeMultiply).is_empty(),
        "benign 32-byte alignment must not be flagged: {}",
        report.to_json()
    );
}

#[test]
fn alignment_power_of_two_other_than_32_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_u64(64).op(0x04); // / 64
    a.push_u64(64).op(0x02); // * 64
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(findings_of(&report, ArithmeticRiskKind::DivideBeforeMultiply).is_empty());
}

#[test]
fn detects_unsafe_downcast() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // calldataload(4)
    a.push_word(&Asm::mask(96)).op(0x16); // AND 0xffff..96bits
    a.op(0x00);
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);

    let hits = findings_of(&report, ArithmeticRiskKind::UnsafeDowncast);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert_eq!(hits[0].severity, Severity::High);
    assert!(hits[0].expression.contains("96-bit mask"));
}

#[test]
fn safe_downcast_with_gt_revert_guard_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // x
    a.op(0x80); // DUP1
    a.push_word(&Asm::mask(96)).op(0x11); // GT: x > max(uint96)
    a.push_label("revert").op(0x57); // JUMPI revert
    a.push_word(&Asm::mask(96)).op(0x16); // AND mask (downcast)
    a.op(0x00); // STOP
    a.label("revert");
    a.push_u64(0x11).push_u64(0).op(0x52); // mstore(0, 0x11)
    a.push_u64(0x24).push_u64(0).op(0xfd); // revert(0, 0x24)
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);
    assert!(
        findings_of(&report, ArithmeticRiskKind::UnsafeDowncast).is_empty(),
        "SafeCast guard should suppress finding: {}",
        report.to_json()
    );
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn downcast_with_insufficient_guard_still_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // x
    a.op(0x80); // DUP1
    a.push_word(&Asm::mask(128)).op(0x11); // x > max(uint128)
    a.push_label("revert").op(0x57);
    a.push_word(&Asm::mask(96)).op(0x16); // still truncates to uint96
    a.op(0x00);
    a.label("revert");
    a.push_u64(0x11).push_u64(0).op(0x52);
    a.push_u64(0x24).push_u64(0).op(0xfd);
    let report = analyze_arithmetic_risks(&a.build());
    assert_eq!(
        findings_of(&report, ArithmeticRiskKind::UnsafeDowncast).len(),
        1,
        "u128 guard does not make a u96 downcast safe: {}",
        report.to_json()
    );
}

#[test]
fn safe_downcast_with_shr_guard_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // x
    a.op(0x80); // DUP1
    a.push_u64(96).op(0x1c); // x >> 96
    a.push_label("revert").op(0x57); // if nonzero -> revert
    a.push_word(&Asm::mask(96)).op(0x16); // AND mask
    a.op(0x00);
    a.label("revert");
    a.push_u64(0x11).push_u64(0).op(0x52);
    a.push_u64(0x24).push_u64(0).op(0xfd);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(
        findings_of(&report, ArithmeticRiskKind::UnsafeDowncast).is_empty(),
        "SHR range guard should make downcast safe: {}",
        report.to_json()
    );
}

#[test]
fn address_160_bit_mask_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_word(&Asm::mask(160)).op(0x16); // address ABI mask
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn bool_one_bit_mask_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_u64(1).op(0x16); // bool mask
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn detects_unchecked_sub_underflow() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x54); // SLOAD(0) -> balance
    a.push_u64(4).op(0x35); // amount
    a.op(0x03); // SUB(balance, amount)
    a.push_u64(0).op(0x55); // SSTORE(0, balance - amount)
    a.op(0x00);
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);

    let hits = findings_of(&report, ArithmeticRiskKind::UncheckedSubUnderflow);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert_eq!(hits[0].severity, Severity::Critical);
    assert!(hits[0].expression.contains("SSTORE(0x0, SUB(sload(0x0)"));
}

#[test]
fn checked_sub_with_lt_revert_guard_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(0).op(0x54); // bal = SLOAD(0)
    a.op(0x80); // DUP1 -> [bal, bal]
    a.push_u64(4).op(0x35); // amount -> [bal, bal, amount]
    a.op(0x10); // LT(bal, amount): bal < amount
    a.push_label("revert").op(0x57); // revert on underflow
    a.push_u64(4).op(0x35); // reload amount -> [bal, amount]
    a.op(0x03); // SUB(bal, amount)
    a.push_u64(0).op(0x55); // SSTORE(0, ...)
    a.op(0x00);
    a.label("revert");
    a.push_u64(0x11).push_u64(0).op(0x52); // Panic(0x11) marker
    a.push_u64(0x24).push_u64(0).op(0xfd);
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);
    assert!(
        findings_of(&report, ArithmeticRiskKind::UncheckedSubUnderflow).is_empty(),
        "LT underflow guard should suppress finding: {}",
        report.to_json()
    );
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn detects_unchecked_assembly_div_by_zero() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // dividend
    a.push_u64(36).op(0x35); // symbolic divisor
    a.op(0x04); // DIV
    a.op(0x00);
    let code = a.build();
    let report = analyze_arithmetic_risks(&code);
    let hits = findings_of(&report, ArithmeticRiskKind::UncheckedAssemblyDivByZero);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert_eq!(hits[0].severity, Severity::High);
    assert!(hits[0].expression.starts_with("DIV("));
}

#[test]
fn detects_unchecked_assembly_mod_by_zero() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_u64(36).op(0x35);
    a.op(0x06); // MOD
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    let hits = findings_of(&report, ArithmeticRiskKind::UncheckedAssemblyDivByZero);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert!(hits[0].expression.starts_with("MOD("));
}

#[test]
fn safe_assembly_div_with_iszero_guard_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35); // dividend
    a.push_u64(36).op(0x35); // divisor
    a.op(0x80); // DUP1 divisor
    a.op(0x15); // ISZERO(divisor)
    a.push_label("revert").op(0x57); // revert if zero
    a.op(0x04); // DIV
    a.op(0x00);
    a.label("revert");
    a.push_u64(0x12).push_u64(0).op(0x52); // Panic(0x12) marker
    a.push_u64(0x24).push_u64(0).op(0xfd);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(
        findings_of(&report, ArithmeticRiskKind::UncheckedAssemblyDivByZero).is_empty(),
        "ISZERO divisor guard should suppress finding: {}",
        report.to_json()
    );
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn constant_nonzero_divisor_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_u64(10_000).op(0x04);
    a.push_u64(4).op(0x35);
    a.push_u64(7).op(0x06);
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn pure_constant_math_not_flagged() {
    let mut a = Asm::new();
    a.push_u64(10).push_u64(3).op(0x04); // 10 / 3
    a.push_u64(5).op(0x02); // * 5
    a.push_u64(0x1234).push_word(&Asm::mask(96)).op(0x16); // constant AND mask
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(report.findings.is_empty(), "report: {}", report.to_json());
}

#[test]
fn expression_depth_and_node_budget_are_bounded() {
    // Repeated DUP1 ADD would grow an unbounded expression tree without caps.
    let mut a = Asm::new();
    a.push_u64(1);
    for _ in 0..128 {
        a.op(0x80).op(0x01); // DUP1 ADD
    }
    a.op(0x00);
    let report = analyze_arithmetic_risks(&a.build());
    assert!(report.stats.max_expression_depth <= MAX_EXPR_DEPTH);
    assert!(report.stats.expressions_allocated <= MAX_EXPR_NODES);
    assert!(report.stats.truncated_expressions > 0);
    assert!(report.findings.is_empty());
}

#[test]
fn stress_24kib_adversarial_bytecode_stays_bounded() {
    let target_len = 24 * 1024;
    let mut code = Vec::with_capacity(target_len);
    code.push(0x5f); // PUSH0
    while code.len() + 2 < target_len {
        code.extend_from_slice(&[0x80, 0x01]); // DUP1 ADD
    }
    while code.len() < target_len - 1 {
        code.push(0x50); // POP
    }
    code.push(0x00); // STOP
    assert_eq!(code.len(), target_len);

    let report = analyze_arithmetic_risks(&code);
    assert!(report.stats.instruction_count > 0);
    assert!(report.stats.max_expression_depth <= MAX_EXPR_DEPTH);
    assert!(report.stats.expressions_allocated <= MAX_EXPR_NODES);
    assert!(report.findings.is_empty());
}

#[test]
fn report_json_is_deterministic_and_structured() {
    let mut a = Asm::new();
    a.push_u64(4).op(0x35);
    a.push_word(&Asm::mask(96)).op(0x16); // UnsafeDowncast
    a.push_u64(4).op(0x35);
    a.push_u64(1000).op(0x04);
    a.push_u64(10_000).op(0x02); // DivideBeforeMultiply
    a.push_u64(4).op(0x35);
    a.push_u64(36).op(0x35);
    a.op(0x04); // UncheckedAssemblyDivByZero
    a.push_u64(0).op(0x54);
    a.push_u64(4).op(0x35);
    a.op(0x03);
    a.push_u64(0).op(0x55); // UncheckedSubUnderflow
    a.op(0x00);
    let code = a.build();

    let first = analyze_arithmetic_risks(&code);
    let second = analyze_arithmetic_risks(&code);
    assert_eq!(first.to_json(), second.to_json());
    assert_eq!(first, second);
    assert_eq!(first.findings.len(), 4, "report: {}", first.to_json());

    let json: serde_json::Value = serde_json::from_str(&first.to_json()).unwrap();
    assert_eq!(json["schema_version"], 1);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 4);
    for f in findings {
        assert!(f["pc"].is_u64());
        assert!(f["kind"].is_string());
        assert!(f["severity"].is_string());
        assert!(f["expression"].is_string());
    }
    let kinds: BTreeSet<String> = findings
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(kinds.len(), 4);
    let severities: BTreeSet<String> = findings
        .iter()
        .map(|f| f["severity"].as_str().unwrap().to_string())
        .collect();
    assert!(severities.contains("Critical"));
    assert!(severities.contains("High"));
}

#[test]
fn selector_attribution_records_dispatcher_selector() {
    // Minimal dispatcher:
    // 00: CALLDATASIZE; PUSH1 04; LT; PUSH1 <revert_dispatch>; JUMPI
    // 07: PUSH0; CALLDATALOAD; PUSH1 e0; SHR   // selector
    // 0c: DUP1; PUSH4 deadbeef; EQ; PUSH1 <body>; JUMPI
    // 16: PUSH1 <revert_dispatch>; JUMP
    // 19: body JUMPDEST: unsafe 96-bit downcast; STOP
    // ...: revert JUMPDEST; PUSH0; PUSH0; REVERT
    let mut a = Asm::new();
    a.op(0x36)
        .push_u64(4)
        .op(0x10)
        .push_label("revert")
        .op(0x57);
    a.op(0x5f).op(0x35).push_u64(0xe0).op(0x1c);
    a.op(0x80).raw(&[0x63, 0xde, 0xad, 0xbe, 0xef]).op(0x14);
    a.push_label("body").op(0x57);
    a.push_label("revert").op(0x56);
    a.label("body");
    a.push_u64(4).op(0x35);
    a.push_word(&Asm::mask(96)).op(0x16);
    a.op(0x00);
    a.label("revert");
    a.op(0x5f).op(0x5f).op(0xfd);
    let code = a.build();

    let report = analyze_arithmetic_risks(&code);
    let hits = findings_of(&report, ArithmeticRiskKind::UnsafeDowncast);
    assert_eq!(hits.len(), 1, "report: {}", report.to_json());
    assert_eq!(hits[0].selector.as_deref(), Some("0xdeadbeef"));
}
