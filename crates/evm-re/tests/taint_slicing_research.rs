//! Stage-3 research prototype: inter-block forward taint analysis and backward
//! program slicing over EVM bytecode.
//!
//! This module is intentionally a standalone integration test so it stays
//! conflict-free with concurrent implementation work in `src/`. It reuses only
//! the public disassembler, opcode table, and static CFG builder from `evm-re`.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------
// Bounds: every fixpoint and abstract domain has a strict cap so malformed or
// adversarial bytecode always terminates with bounded latency and no panics.
// ---------------------------------------------------------------------------

const MAX_STACK: usize = 1024;
const MAX_MEM_SLOTS: usize = 256;
const MAX_TAINT_ITERS: usize = 20_000;
const MAX_PROV_ITERS: usize = 8_192;
const MAX_SLICE_INSNS: usize = 4096;
const MAX_SLICE_BLOCKS: usize = 1024;
const MAX_POSTDOM_ITERS: usize = 2048;

// ---------------------------------------------------------------------------
// Taint bitset and provenance lattice
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Taint(u16);

impl Taint {
    const EMPTY: Self = Self(0);
    const CALLDATA: Self = Self(1 << 0);
    const CALLVALUE: Self = Self(1 << 1);
    const CALLER: Self = Self(1 << 2);
    const TX_ORIGIN: Self = Self(1 << 3);
    const BLOCK_ENV: Self = Self(1 << 4);
    const RETURN_DATA: Self = Self(1 << 5);
    const STORAGE: Self = Self(1 << 6);

    fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    fn join(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ConstVal {
    #[default]
    Bottom,
    Known(u64),
    Unknown,
}

impl ConstVal {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, x) | (x, Self::Bottom) => x,
            (Self::Known(a), Self::Known(b)) if a == b => Self::Known(a),
            _ => Self::Unknown,
        }
    }

    fn as_known(self) -> Option<u64> {
        match self {
            Self::Known(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Flow {
    taint: Taint,
    /// Taint bits that have *not* passed through `KECCAK256` (mapping sanitization).
    unhashed: Taint,
    /// `BlockEnv` taint bits that have passed through weak-randomness mixing (`MOD`/`KECCAK256`).
    random_mix: Taint,
}

impl Flow {
    fn source(bit: Taint) -> Self {
        Self {
            taint: bit,
            unhashed: bit,
            random_mix: Taint::EMPTY,
        }
    }

    fn join(self, other: Self) -> Self {
        Self {
            taint: self.taint.join(other.taint),
            unhashed: self.unhashed.join(other.unhashed),
            random_mix: self.random_mix.join(other.random_mix),
        }
    }

    fn sanitize_keccak(self) -> Self {
        let mixed = if self.taint.contains(Taint::BLOCK_ENV) {
            Taint::BLOCK_ENV
        } else {
            Taint::EMPTY
        };
        Self {
            taint: self.taint,
            unhashed: Taint::EMPTY,
            random_mix: self.random_mix.join(mixed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AbsVal {
    flow: Flow,
    cval: ConstVal,
}

impl AbsVal {
    fn bottom() -> Self {
        Self::default()
    }

    fn constant(v: u64) -> Self {
        Self {
            flow: Flow::default(),
            cval: ConstVal::Known(v),
        }
    }

    fn unknown() -> Self {
        Self {
            flow: Flow::default(),
            cval: ConstVal::Unknown,
        }
    }

    fn source(bit: Taint) -> Self {
        Self {
            flow: Flow::source(bit),
            cval: ConstVal::Unknown,
        }
    }

    fn join(self, other: Self) -> Self {
        Self {
            flow: self.flow.join(other.flow),
            cval: self.cval.join(other.cval),
        }
    }

    fn known(self) -> Option<u64> {
        self.cval.as_known()
    }
}

/// Join two values while keeping the destination's constant information when the
/// other side only contributes provenance/taint (used for wildcard memory joins).
fn join_preserving_const(base: AbsVal, incoming: AbsVal) -> AbsVal {
    AbsVal {
        flow: base.flow.join(incoming.flow),
        cval: if incoming.cval == ConstVal::Bottom {
            base.cval
        } else {
            base.cval.join(incoming.cval)
        },
    }
}

// ---------------------------------------------------------------------------
// Sinks and findings
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SinkKind {
    DelegatecallTarget,
    CallTarget,
    CallValue,
    CallPayload,
    SelfdestructBeneficiary,
    SstoreSlot,
    SstoreValue,
    Create2Salt,
    BranchCondition,
}

impl SinkKind {
    fn is_weak_randomness_sink(self) -> bool {
        matches!(
            self,
            Self::SstoreSlot
                | Self::SstoreValue
                | Self::BranchCondition
                | Self::CallTarget
                | Self::CallValue
                | Self::CallPayload
                | Self::Create2Salt
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum FindingKind {
    TaintedDelegatecallTarget,
    TaintedSelfdestruct,
    ArbitraryStorageWrite,
    WeakOnchainRandomness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Finding {
    kind: FindingKind,
    pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TaintAnalysis {
    sinks: BTreeMap<(usize, SinkKind), Flow>,
    findings: Vec<Finding>,
    iterations: usize,
    converged: bool,
    truncated_stack: bool,
    truncated_memory: bool,
}

impl TaintAnalysis {
    fn flow_at(&self, pc: usize, kind: SinkKind) -> Option<Flow> {
        self.sinks.get(&(pc, kind)).copied()
    }

    fn has_finding(&self, kind: FindingKind, pc: usize) -> bool {
        self.findings.iter().any(|f| f.kind == kind && f.pc == pc)
    }
}

// ---------------------------------------------------------------------------
// Forward taint abstract state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TaintState {
    stack: Vec<AbsVal>,
    mem: BTreeMap<u64, AbsVal>,
    mem_unknown: AbsVal,
    mem_unknown_dirty: bool,
}

impl TaintState {
    fn join(&self, other: &Self) -> Self {
        let max_len = self.stack.len().max(other.stack.len());
        let mut stack = Vec::with_capacity(max_len.min(MAX_STACK));
        for i in 0..max_len.min(MAX_STACK) {
            let a = if i < self.stack.len() {
                self.stack[i]
            } else {
                AbsVal::bottom()
            };
            let b = if i < other.stack.len() {
                other.stack[i]
            } else {
                AbsVal::bottom()
            };
            stack.push(a.join(b));
        }

        let mut mem = self.mem.clone();
        let mut mem_unknown = self.mem_unknown.join(other.mem_unknown);
        let mut mem_unknown_dirty = self.mem_unknown_dirty || other.mem_unknown_dirty;
        for (k, v) in &other.mem {
            if mem.len() >= MAX_MEM_SLOTS && !mem.contains_key(k) {
                mem_unknown = mem_unknown.join(*v);
                mem_unknown_dirty = true;
                continue;
            }
            let joined = match mem.get(k) {
                Some(existing) => existing.join(*v),
                None => *v,
            };
            mem.insert(*k, joined);
        }

        Self {
            stack,
            mem,
            mem_unknown,
            mem_unknown_dirty,
        }
    }

    fn push(&mut self, val: AbsVal) -> bool {
        if self.stack.len() >= MAX_STACK {
            return false;
        }
        self.stack.push(val);
        true
    }

    fn pop(&mut self) -> AbsVal {
        self.stack.pop().unwrap_or_else(AbsVal::bottom)
    }

    fn peek(&self, depth: usize) -> AbsVal {
        let len = self.stack.len();
        if depth < len {
            self.stack[len - 1 - depth]
        } else {
            AbsVal::bottom()
        }
    }

    fn mem_write(&mut self, offset: AbsVal, val: AbsVal, truncated: &mut bool) {
        if let Some(off) = offset.known() {
            if self.mem.contains_key(&off) || self.mem.len() < MAX_MEM_SLOTS {
                // Strong update: a store at a known offset replaces the previous
                // value (killing stale taint), mirroring EVM overwrite semantics.
                self.mem.insert(off, val);
            } else {
                *truncated = true;
                self.mem_unknown = self.mem_unknown.join(val);
                self.mem_unknown_dirty = true;
            }
        } else {
            // Symbolic/unknown offset: conservatively taint every read that
            // could alias this write instead of dropping provenance.
            self.mem_unknown = self.mem_unknown.join(val);
            self.mem_unknown_dirty = true;
        }
    }

    fn mem_read(&self, offset: AbsVal) -> AbsVal {
        let mut out = if self.mem_unknown_dirty {
            self.mem_unknown
        } else {
            AbsVal::bottom()
        };
        if let Some(off) = offset.known() {
            if let Some(v) = self.mem.get(&off) {
                out = join_preserving_const(*v, out);
                if self.mem_unknown_dirty {
                    out.cval = ConstVal::Unknown;
                }
            }
        } else {
            for v in self.mem.values() {
                out = out.join(*v);
            }
            if !self.mem.is_empty() {
                out.cval = ConstVal::Unknown;
            }
        }
        out
    }

    fn mem_range_flow(&self, offset: AbsVal, size: AbsVal) -> Flow {
        let mut flow = Flow::default();
        if self.mem_unknown_dirty {
            flow = flow.join(self.mem_unknown.flow);
        }
        match (offset.known(), size.known()) {
            (Some(off), Some(sz)) => {
                let end = off.saturating_add(sz);
                for (_, v) in self.mem.range(off..end) {
                    flow = flow.join(v.flow);
                }
            }
            _ => {
                for v in self.mem.values() {
                    flow = flow.join(v.flow);
                }
            }
        }
        flow
    }
}

// ---------------------------------------------------------------------------
// Taint engine driver
// ---------------------------------------------------------------------------

fn analyze_taint(insns: &[Instruction], cfg: &ControlFlowGraph) -> TaintAnalysis {
    let mut in_states: BTreeMap<usize, TaintState> = BTreeMap::new();
    let mut sinks: BTreeMap<(usize, SinkKind), Flow> = BTreeMap::new();
    let mut iterations = 0usize;
    let mut converged = true;
    let mut truncated_stack = false;
    let mut truncated_memory = false;

    if insns.is_empty() || cfg.blocks.is_empty() {
        return TaintAnalysis {
            sinks,
            findings: Vec::new(),
            iterations,
            converged,
            truncated_stack,
            truncated_memory,
        };
    }

    let entry_pc = cfg.blocks.keys().next().copied().unwrap_or(0);
    in_states.insert(entry_pc, TaintState::default());
    let mut worklist = VecDeque::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();
    worklist.push_back(entry_pc);
    queued.insert(entry_pc);

    while let Some(block_pc) = worklist.pop_front() {
        queued.remove(&block_pc);
        if iterations >= MAX_TAINT_ITERS {
            converged = false;
            break;
        }
        iterations += 1;

        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(state) = in_states.get(&block_pc) else {
            continue;
        };
        let mut st = state.clone();
        for insn in &insns[block.insn_start..block.insn_end] {
            exec_taint_insn(
                insn,
                &mut st,
                &mut sinks,
                &mut truncated_stack,
                &mut truncated_memory,
            );
        }

        for edge in &block.edges {
            let Some(_target) = cfg.blocks.get(&edge.target_pc) else {
                continue;
            };
            let changed = match in_states.get(&edge.target_pc) {
                Some(existing) => {
                    let joined = existing.join(&st);
                    if joined == *existing {
                        false
                    } else {
                        in_states.insert(edge.target_pc, joined);
                        true
                    }
                }
                None => {
                    in_states.insert(edge.target_pc, st.clone());
                    true
                }
            };
            if changed && queued.insert(edge.target_pc) {
                worklist.push_back(edge.target_pc);
            }
        }
    }

    let findings = derive_findings(&sinks);
    TaintAnalysis {
        sinks,
        findings,
        iterations,
        converged,
        truncated_stack,
        truncated_memory,
    }
}

fn record_sink(
    sinks: &mut BTreeMap<(usize, SinkKind), Flow>,
    pc: usize,
    kind: SinkKind,
    flow: Flow,
) {
    let entry = sinks.entry((pc, kind)).or_default();
    *entry = entry.join(flow);
}

fn derive_findings(sinks: &BTreeMap<(usize, SinkKind), Flow>) -> Vec<Finding> {
    let mut findings: BTreeSet<Finding> = BTreeSet::new();
    for (&(pc, kind), flow) in sinks {
        match kind {
            SinkKind::DelegatecallTarget if flow.taint.contains(Taint::CALLDATA) => {
                findings.insert(Finding {
                    kind: FindingKind::TaintedDelegatecallTarget,
                    pc,
                });
            }
            SinkKind::SelfdestructBeneficiary if flow.taint.contains(Taint::CALLDATA) => {
                findings.insert(Finding {
                    kind: FindingKind::TaintedSelfdestruct,
                    pc,
                });
            }
            SinkKind::SstoreSlot if flow.unhashed.contains(Taint::CALLDATA) => {
                findings.insert(Finding {
                    kind: FindingKind::ArbitraryStorageWrite,
                    pc,
                });
            }
            _ => {}
        }
        if kind.is_weak_randomness_sink() && flow.random_mix.contains(Taint::BLOCK_ENV) {
            findings.insert(Finding {
                kind: FindingKind::WeakOnchainRandomness,
                pc,
            });
        }
    }
    findings.into_iter().collect()
}

fn apply_binop(
    op: u8,
    a: AbsVal,
    b: AbsVal,
    insn_pc: usize,
    sinks: &mut BTreeMap<(usize, SinkKind), Flow>,
) -> AbsVal {
    let mut flow = a.flow.join(b.flow);
    if matches!(op, 0x06 | 0x07) {
        // MOD/SMOD are common weak-randomness reducers.
        let block_env = a
            .flow
            .taint
            .join(b.flow.taint)
            .join(a.flow.random_mix)
            .join(b.flow.random_mix);
        if block_env.contains(Taint::BLOCK_ENV) {
            flow.random_mix = flow.random_mix.join(Taint::BLOCK_ENV);
        }
    }
    let cval = match (a.known(), b.known()) {
        (Some(x), Some(y)) => ConstVal::Known(match op {
            0x01 => x.wrapping_add(y),
            0x02 => x.wrapping_mul(y),
            0x03 => x.wrapping_sub(y),
            0x04 if y != 0 => x / y,
            0x06 if y != 0 => x % y,
            0x10 if x < y => 1,
            0x10 => 0,
            0x11 if x > y => 1,
            0x11 => 0,
            0x14 if x == y => 1,
            0x14 => 0,
            0x16 => x & y,
            0x17 => x | y,
            0x18 => x ^ y,
            0x1b if x < 64 => y.wrapping_shl(x as u32),
            0x1c if x < 64 => y.wrapping_shr(x as u32),
            0x1d if x < 64 => {
                let shift = x as u32;
                let y = y as i64;
                (y >> shift) as u64
            }
            _ => {
                // Unknown result constant.
                let _ = insn_pc;
                let _ = sinks;
                return AbsVal {
                    flow,
                    cval: ConstVal::Unknown,
                };
            }
        }),
        _ => ConstVal::Unknown,
    };
    AbsVal { flow, cval }
}

fn exec_taint_insn(
    insn: &Instruction,
    st: &mut TaintState,
    sinks: &mut BTreeMap<(usize, SinkKind), Flow>,
    truncated_stack: &mut bool,
    truncated_memory: &mut bool,
) {
    let b = insn.opcode.byte;
    match b {
        0x5f => {
            if !st.push(AbsVal::constant(0)) {
                *truncated_stack = true;
            }
        }
        0x60..=0x7f => {
            let cval = insn
                .imm_as_u64()
                .map(ConstVal::Known)
                .unwrap_or(ConstVal::Unknown);
            if !st.push(AbsVal {
                flow: Flow::default(),
                cval,
            }) {
                *truncated_stack = true;
            }
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let v = st.peek(depth);
            if !st.push(v) {
                *truncated_stack = true;
            }
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            let len = st.stack.len();
            if len > depth {
                st.stack.swap(len - 1, len - 1 - depth);
            }
        }
        0x50 => {
            let _ = st.pop();
        }
        // Unary ops
        0x15 | 0x19 | 0x1e => {
            let a = st.pop();
            let cval = match a.known() {
                Some(v) => ConstVal::Known(match b {
                    0x15 => u64::from(v == 0),
                    0x19 => !v,
                    0x1e => v.leading_zeros() as u64,
                    _ => v,
                }),
                None => ConstVal::Unknown,
            };
            if !st.push(AbsVal { flow: a.flow, cval }) {
                *truncated_stack = true;
            }
        }
        // Binary arithmetic / comparison / bitwise
        0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
        | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
            let a = st.pop();
            let c = st.pop();
            let out = apply_binop(b, a, c, insn.pc, sinks);
            if !st.push(out) {
                *truncated_stack = true;
            }
        }
        // Ternary arithmetic
        0x08 | 0x09 => {
            let a = st.pop();
            let c = st.pop();
            let d = st.pop();
            let mut flow = a.flow.join(c.flow).join(d.flow);
            if flow.taint.contains(Taint::BLOCK_ENV) {
                flow.random_mix = flow.random_mix.join(Taint::BLOCK_ENV);
            }
            if !st.push(AbsVal {
                flow,
                cval: ConstVal::Unknown,
            }) {
                *truncated_stack = true;
            }
        }
        // Environment sources
        0x30 => {
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x32 => {
            if !st.push(AbsVal::source(Taint::TX_ORIGIN)) {
                *truncated_stack = true;
            }
        }
        0x33 => {
            if !st.push(AbsVal::source(Taint::CALLER)) {
                *truncated_stack = true;
            }
        }
        0x34 => {
            if !st.push(AbsVal::source(Taint::CALLVALUE)) {
                *truncated_stack = true;
            }
        }
        0x35 => {
            let _off = st.pop();
            if !st.push(AbsVal::source(Taint::CALLDATA)) {
                *truncated_stack = true;
            }
        }
        0x36 => {
            if !st.push(AbsVal::source(Taint::CALLDATA)) {
                *truncated_stack = true;
            }
        }
        0x37 => {
            let dest = st.pop();
            let _src = st.pop();
            let size = st.pop();
            if size.known() != Some(0) {
                let tainted = AbsVal::source(Taint::CALLDATA);
                st.mem_write(dest, tainted, truncated_memory);
            }
        }
        0x38 => {
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x39 => {
            let dest = st.pop();
            let _src = st.pop();
            let _size = st.pop();
            st.mem_write(dest, AbsVal::unknown(), truncated_memory);
        }
        0x3a => {
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x3b | 0x3f => {
            let _addr = st.pop();
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x3c => {
            let _addr = st.pop();
            let dest = st.pop();
            let _src = st.pop();
            let _size = st.pop();
            st.mem_write(dest, AbsVal::unknown(), truncated_memory);
        }
        0x3d => {
            if !st.push(AbsVal::source(Taint::RETURN_DATA)) {
                *truncated_stack = true;
            }
        }
        0x3e => {
            let dest = st.pop();
            let _src = st.pop();
            let size = st.pop();
            if size.known() != Some(0) {
                let tainted = AbsVal::source(Taint::RETURN_DATA);
                st.mem_write(dest, tainted, truncated_memory);
            }
        }
        // Block environment sources
        0x40 => {
            let _block = st.pop();
            if !st.push(AbsVal::source(Taint::BLOCK_ENV)) {
                *truncated_stack = true;
            }
        }
        0x41 | 0x45 | 0x46 | 0x48 | 0x4a => {
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x42..=0x44 => {
            if !st.push(AbsVal::source(Taint::BLOCK_ENV)) {
                *truncated_stack = true;
            }
        }
        0x47 => {
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0x49 => {
            let _idx = st.pop();
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        // MLOAD / MSTORE / MSTORE8 / MCOPY
        0x51 => {
            let off = st.pop();
            let v = st.mem_read(off);
            if !st.push(v) {
                *truncated_stack = true;
            }
        }
        0x52 | 0x53 => {
            let off = st.pop();
            let val = st.pop();
            st.mem_write(off, val, truncated_memory);
        }
        0x5e => {
            let dest = st.pop();
            let src = st.pop();
            let size = st.pop();
            if size.known() != Some(0) {
                let flow = st.mem_range_flow(src, size);
                let val = AbsVal {
                    flow,
                    cval: ConstVal::Unknown,
                };
                st.mem_write(dest, val, truncated_memory);
            }
        }
        // KECCAK256
        0x20 => {
            let off = st.pop();
            let size = st.pop();
            let mut flow = st.mem_range_flow(off, size).join(off.flow).join(size.flow);
            flow = flow.sanitize_keccak();
            if !st.push(AbsVal {
                flow,
                cval: ConstVal::Unknown,
            }) {
                *truncated_stack = true;
            }
        }
        // SLOAD / SSTORE / TLOAD / TSTORE
        0x54 => {
            let _slot = st.pop();
            if !st.push(AbsVal::source(Taint::STORAGE)) {
                *truncated_stack = true;
            }
        }
        0x55 => {
            let slot = st.pop();
            let value = st.pop();
            record_sink(sinks, insn.pc, SinkKind::SstoreSlot, slot.flow);
            record_sink(sinks, insn.pc, SinkKind::SstoreValue, value.flow);
        }
        0x5c => {
            let _slot = st.pop();
            if !st.push(AbsVal::source(Taint::STORAGE)) {
                *truncated_stack = true;
            }
        }
        0x5d => {
            let _slot = st.pop();
            let _value = st.pop();
        }
        // PC / MSIZE / GAS / JUMPDEST
        0x58 => {
            if !st.push(AbsVal::constant(insn.pc as u64)) {
                *truncated_stack = true;
            }
        }
        0x59..=0x5b => {
            if b != 0x5b && !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        // JUMP / JUMPI
        0x56 => {
            let _dest = st.pop();
        }
        0x57 => {
            let _dest = st.pop();
            let cond = st.pop();
            record_sink(sinks, insn.pc, SinkKind::BranchCondition, cond.flow);
        }
        // LOG0..LOG4
        0xa0 => {
            let _off = st.pop();
            let _size = st.pop();
        }
        0xa1..=0xa4 => {
            let _off = st.pop();
            let _size = st.pop();
            for _ in 0..(b - 0xa0) {
                let _ = st.pop();
            }
        }
        // CREATE / CREATE2
        0xf0 => {
            let value = st.pop();
            let _off = st.pop();
            let _size = st.pop();
            record_sink(sinks, insn.pc, SinkKind::CallValue, value.flow);
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        0xf5 => {
            let value = st.pop();
            let _off = st.pop();
            let _size = st.pop();
            let salt = st.pop();
            record_sink(sinks, insn.pc, SinkKind::CallValue, value.flow);
            record_sink(sinks, insn.pc, SinkKind::Create2Salt, salt.flow);
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        // CALL / CALLCODE
        0xf1 | 0xf2 => {
            let _gas = st.pop();
            let target = st.pop();
            let value = st.pop();
            let args_off = st.pop();
            let args_len = st.pop();
            let ret_off = st.pop();
            let ret_len = st.pop();
            record_sink(sinks, insn.pc, SinkKind::CallTarget, target.flow);
            record_sink(sinks, insn.pc, SinkKind::CallValue, value.flow);
            let payload = st
                .mem_range_flow(args_off, args_len)
                .join(args_off.flow)
                .join(args_len.flow);
            record_sink(sinks, insn.pc, SinkKind::CallPayload, payload);
            if ret_len.known() != Some(0) {
                st.mem_write(
                    ret_off,
                    AbsVal::source(Taint::RETURN_DATA),
                    truncated_memory,
                );
            }
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        // DELEGATECALL / STATICCALL
        0xf4 | 0xfa => {
            let _gas = st.pop();
            let target = st.pop();
            let args_off = st.pop();
            let args_len = st.pop();
            let ret_off = st.pop();
            let ret_len = st.pop();
            let target_kind = if b == 0xf4 {
                SinkKind::DelegatecallTarget
            } else {
                SinkKind::CallTarget
            };
            record_sink(sinks, insn.pc, target_kind, target.flow);
            let payload = st
                .mem_range_flow(args_off, args_len)
                .join(args_off.flow)
                .join(args_len.flow);
            record_sink(sinks, insn.pc, SinkKind::CallPayload, payload);
            if ret_len.known() != Some(0) {
                st.mem_write(
                    ret_off,
                    AbsVal::source(Taint::RETURN_DATA),
                    truncated_memory,
                );
            }
            if !st.push(AbsVal::unknown()) {
                *truncated_stack = true;
            }
        }
        // SELFDESTRUCT
        0xff => {
            let beneficiary = st.pop();
            record_sink(
                sinks,
                insn.pc,
                SinkKind::SelfdestructBeneficiary,
                beneficiary.flow,
            );
        }
        // RETURN / REVERT / INVALID / STOP / unknown
        0x00 | 0xf3 | 0xfd | 0xfe => {}
        _ => {
            // Model generic opcode stack effect so unknown opcodes cannot desync.
            for _ in 0..insn.opcode.inputs {
                let _ = st.pop();
            }
            for _ in 0..insn.opcode.outputs {
                if !st.push(AbsVal::unknown()) {
                    *truncated_stack = true;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Data-dependence provenance engine (for backward slicing)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ProvVal {
    cval: ConstVal,
    defs: BTreeSet<usize>,
}

impl ProvVal {
    fn bottom() -> Self {
        Self::default()
    }

    fn from_def(pc: usize) -> Self {
        let mut defs = BTreeSet::new();
        defs.insert(pc);
        Self {
            cval: ConstVal::Unknown,
            defs,
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut defs = self.defs.clone();
        defs.extend(other.defs.iter().copied());
        Self {
            cval: self.cval.join(other.cval),
            defs,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ProvState {
    stack: Vec<ProvVal>,
    mem: BTreeMap<u64, ProvVal>,
    mem_unknown: ProvVal,
    mem_unknown_dirty: bool,
}

impl ProvState {
    fn join(&self, other: &Self) -> Self {
        let max_len = self.stack.len().max(other.stack.len()).min(MAX_STACK);
        let mut stack = Vec::with_capacity(max_len);
        for i in 0..max_len {
            let a = if i < self.stack.len() {
                self.stack[i].clone()
            } else {
                ProvVal::bottom()
            };
            let b = if i < other.stack.len() {
                other.stack[i].clone()
            } else {
                ProvVal::bottom()
            };
            stack.push(a.join(&b));
        }

        let mut mem = self.mem.clone();
        let mut mem_unknown = self.mem_unknown.join(&other.mem_unknown);
        let mut mem_unknown_dirty = self.mem_unknown_dirty || other.mem_unknown_dirty;
        for (k, v) in &other.mem {
            if mem.len() >= MAX_MEM_SLOTS && !mem.contains_key(k) {
                // Never silently drop provenance when the slot map is full.
                mem_unknown = mem_unknown.join(v);
                mem_unknown_dirty = true;
                continue;
            }
            let joined = match mem.get(k) {
                Some(existing) => existing.join(v),
                None => v.clone(),
            };
            mem.insert(*k, joined);
        }

        Self {
            stack,
            mem,
            mem_unknown,
            mem_unknown_dirty,
        }
    }

    fn push(&mut self, v: ProvVal) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(v);
        }
    }

    fn pop(&mut self) -> ProvVal {
        self.stack.pop().unwrap_or_else(ProvVal::bottom)
    }

    fn peek(&self, depth: usize) -> ProvVal {
        let len = self.stack.len();
        if depth < len {
            self.stack[len - 1 - depth].clone()
        } else {
            ProvVal::bottom()
        }
    }

    fn mem_write(&mut self, offset: ProvVal, val: ProvVal) {
        if let Some(off) = offset.cval.as_known() {
            if self.mem.contains_key(&off) || self.mem.len() < MAX_MEM_SLOTS {
                // Strong update matches the forward taint engine.
                self.mem.insert(off, val);
            } else {
                self.mem_unknown = self.mem_unknown.join(&val);
                self.mem_unknown_dirty = true;
            }
        } else {
            self.mem_unknown = self.mem_unknown.join(&val);
            self.mem_unknown_dirty = true;
        }
    }

    fn mem_read(&self, offset: ProvVal) -> ProvVal {
        let mut out = if self.mem_unknown_dirty {
            self.mem_unknown.clone()
        } else {
            ProvVal::bottom()
        };
        if let Some(off) = offset.cval.as_known() {
            if let Some(v) = self.mem.get(&off) {
                out = out.join(v);
                if self.mem_unknown_dirty {
                    out.cval = ConstVal::Unknown;
                }
            }
        } else {
            for v in self.mem.values() {
                out = out.join(v);
            }
            if !self.mem.is_empty() {
                out.cval = ConstVal::Unknown;
            }
        }
        out
    }

    /// Collect provenance for all memory words overlapping `[offset, offset + size)`.
    fn mem_range(&self, offset: ProvVal, size: ProvVal) -> ProvVal {
        let mut out = if self.mem_unknown_dirty {
            self.mem_unknown.clone()
        } else {
            ProvVal::bottom()
        };
        match (offset.cval.as_known(), size.cval.as_known()) {
            (Some(off), Some(sz)) => {
                let end = off.saturating_add(sz);
                for (_, v) in self.mem.range(off..end) {
                    out = out.join(v);
                }
                if self.mem_unknown_dirty {
                    out.cval = ConstVal::Unknown;
                }
            }
            _ => {
                for v in self.mem.values() {
                    out = out.join(v);
                }
                if !self.mem.is_empty() {
                    out.cval = ConstVal::Unknown;
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProvResult {
    deps: BTreeMap<usize, BTreeSet<usize>>,
    converged: bool,
    iterations: usize,
}

fn add_deps(deps: &mut BTreeMap<usize, BTreeSet<usize>>, pc: usize, vals: &[&ProvVal]) {
    let entry = deps.entry(pc).or_default();
    for v in vals {
        entry.extend(v.defs.iter().copied());
    }
}

fn analyze_provenance(insns: &[Instruction], cfg: &ControlFlowGraph) -> ProvResult {
    let mut in_states: BTreeMap<usize, ProvState> = BTreeMap::new();
    let mut deps: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut iterations = 0usize;
    let mut converged = true;

    if insns.is_empty() || cfg.blocks.is_empty() {
        return ProvResult {
            deps,
            converged,
            iterations,
        };
    }

    let entry_pc = cfg.blocks.keys().next().copied().unwrap_or(0);
    in_states.insert(entry_pc, ProvState::default());
    let mut worklist = VecDeque::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();
    worklist.push_back(entry_pc);
    queued.insert(entry_pc);

    while let Some(block_pc) = worklist.pop_front() {
        queued.remove(&block_pc);
        if iterations >= MAX_PROV_ITERS {
            converged = false;
            break;
        }
        iterations += 1;

        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(state) = in_states.get(&block_pc) else {
            continue;
        };
        let mut st = state.clone();
        for insn in &insns[block.insn_start..block.insn_end] {
            exec_prov_insn(insn, &mut st, &mut deps);
        }

        for edge in &block.edges {
            if !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            let changed = match in_states.get(&edge.target_pc) {
                Some(existing) => {
                    let joined = existing.join(&st);
                    if joined == *existing {
                        false
                    } else {
                        in_states.insert(edge.target_pc, joined);
                        true
                    }
                }
                None => {
                    in_states.insert(edge.target_pc, st.clone());
                    true
                }
            };
            if changed && queued.insert(edge.target_pc) {
                worklist.push_back(edge.target_pc);
            }
        }
    }

    ProvResult {
        deps,
        converged,
        iterations,
    }
}

fn exec_prov_insn(
    insn: &Instruction,
    st: &mut ProvState,
    deps: &mut BTreeMap<usize, BTreeSet<usize>>,
) {
    let b = insn.opcode.byte;
    let pc = insn.pc;
    match b {
        0x5f => st.push(ProvVal {
            cval: ConstVal::Known(0),
            defs: {
                let mut s = BTreeSet::new();
                s.insert(pc);
                s
            },
        }),
        0x60..=0x7f => {
            let cval = insn
                .imm_as_u64()
                .map(ConstVal::Known)
                .unwrap_or(ConstVal::Unknown);
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            st.push(ProvVal { cval, defs });
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let src = st.peek(depth);
            add_deps(deps, pc, &[&src]);
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            st.push(ProvVal {
                cval: src.cval,
                defs,
            });
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            let len = st.stack.len();
            if len > depth {
                let top_idx = len - 1;
                let other_idx = len - 1 - depth;
                let top = st.stack[top_idx].clone();
                let other = st.stack[other_idx].clone();
                add_deps(deps, pc, &[&top, &other]);
                let mut defs = BTreeSet::new();
                defs.insert(pc);
                // Values swap positions; both outputs are defined by this SWAP pc.
                st.stack[top_idx] = ProvVal {
                    cval: other.cval,
                    defs: defs.clone(),
                };
                st.stack[other_idx] = ProvVal {
                    cval: top.cval,
                    defs,
                };
            }
        }
        0x50 => {
            let v = st.pop();
            add_deps(deps, pc, &[&v]);
        }
        // General stack/pure ops
        0x01..=0x0b | 0x10..=0x1e => {
            let mut popped = Vec::new();
            for _ in 0..insn.opcode.inputs {
                popped.push(st.pop());
            }
            let refs: Vec<&ProvVal> = popped.iter().collect();
            add_deps(deps, pc, &refs);
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            let cval = if popped.len() == 2 {
                fold_prov_binop(b, popped[0].cval, popped[1].cval)
            } else {
                ConstVal::Unknown
            };
            for _ in 0..insn.opcode.outputs {
                st.push(ProvVal {
                    cval,
                    defs: defs.clone(),
                });
            }
        }
        0x20 => {
            let off = st.pop();
            let size = st.pop();
            add_deps(deps, pc, &[&off, &size]);
            let mut mem_defs = ProvVal::bottom();
            if let (Some(o), Some(s)) = (off.cval.as_known(), size.cval.as_known()) {
                for (_, v) in st.mem.range(o..o.saturating_add(s)) {
                    mem_defs = mem_defs.join(v);
                }
            } else {
                for v in st.mem.values() {
                    mem_defs = mem_defs.join(v);
                }
            }
            if st.mem_unknown_dirty {
                mem_defs = mem_defs.join(&st.mem_unknown);
            }
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            for d in mem_defs.defs {
                deps.entry(pc).or_default().insert(d);
            }
            st.push(ProvVal {
                cval: ConstVal::Unknown,
                defs,
            });
        }
        0x30 | 0x32..=0x36 | 0x3a | 0x3d | 0x40..=0x44 | 0x46 | 0x49 | 0x4a => {
            // Source-producing env ops (some pop args).
            if insn.opcode.inputs > 0 {
                let mut popped = Vec::new();
                for _ in 0..insn.opcode.inputs {
                    popped.push(st.pop());
                }
                let refs: Vec<&ProvVal> = popped.iter().collect();
                add_deps(deps, pc, &refs);
            }
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            for _ in 0..insn.opcode.outputs {
                st.push(ProvVal {
                    cval: ConstVal::Unknown,
                    defs: defs.clone(),
                });
            }
        }
        0x51 => {
            let off = st.pop();
            add_deps(deps, pc, &[&off]);
            let mem_val = st.mem_read(off.clone());
            let _ = &mem_val;
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            for d in mem_val.defs {
                deps.entry(pc).or_default().insert(d);
            }
            st.push(ProvVal {
                cval: ConstVal::Unknown,
                defs,
            });
        }
        0x52 | 0x53 => {
            let off = st.pop();
            let val = st.pop();
            add_deps(deps, pc, &[&off, &val]);
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            st.mem_write(
                off,
                ProvVal {
                    cval: val.cval,
                    defs,
                },
            );
        }
        0x5e => {
            let dest = st.pop();
            let src = st.pop();
            let size = st.pop();
            let src_mem = st.mem_range(src.clone(), size.clone());
            add_deps(deps, pc, &[&dest, &src, &size, &src_mem]);
            st.mem_write(dest, ProvVal::from_def(pc));
        }
        0x37 | 0x39 | 0x3c | 0x3e => {
            let mut popped = Vec::new();
            for _ in 0..insn.opcode.inputs {
                popped.push(st.pop());
            }
            let refs: Vec<&ProvVal> = popped.iter().collect();
            add_deps(deps, pc, &refs);
            let dest = popped[0].clone();
            st.mem_write(dest, ProvVal::from_def(pc));
        }
        0x54 | 0x5c => {
            let slot = st.pop();
            add_deps(deps, pc, &[&slot]);
            st.push(ProvVal::from_def(pc));
        }
        0x55 => {
            let slot = st.pop();
            let val = st.pop();
            add_deps(deps, pc, &[&slot, &val]);
        }
        0x5d => {
            let slot = st.pop();
            let val = st.pop();
            add_deps(deps, pc, &[&slot, &val]);
        }
        0x56 => {
            let dest = st.pop();
            add_deps(deps, pc, &[&dest]);
        }
        0x57 => {
            let dest = st.pop();
            let cond = st.pop();
            add_deps(deps, pc, &[&dest, &cond]);
        }
        0xf0 => {
            let value = st.pop();
            let off = st.pop();
            let size = st.pop();
            add_deps(deps, pc, &[&value, &off, &size]);
            st.push(ProvVal::from_def(pc));
        }
        0xf5 => {
            let value = st.pop();
            let off = st.pop();
            let size = st.pop();
            let salt = st.pop();
            add_deps(deps, pc, &[&value, &off, &size, &salt]);
            st.push(ProvVal::from_def(pc));
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            let mut popped = Vec::new();
            for _ in 0..insn.opcode.inputs {
                popped.push(st.pop());
            }
            let refs: Vec<&ProvVal> = popped.iter().collect();
            add_deps(deps, pc, &refs);
            if popped.len() >= 7 {
                // CALL/CALLCODE: gas, addr, value, argsOff, argsSize, retOff, retSize.
                let payload = st.mem_range(popped[3].clone(), popped[4].clone());
                add_deps(deps, pc, &[&payload]);
                let ret_off = popped[5].clone();
                let ret_len = popped[6].clone();
                if ret_len.cval.as_known() != Some(0) {
                    st.mem_write(ret_off, ProvVal::from_def(pc));
                }
            } else if popped.len() >= 6 {
                // DELEGATECALL/STATICCALL: gas, addr, argsOff, argsSize, retOff, retSize.
                let payload = st.mem_range(popped[2].clone(), popped[3].clone());
                add_deps(deps, pc, &[&payload]);
                let ret_off = popped[4].clone();
                let ret_len = popped[5].clone();
                if ret_len.cval.as_known() != Some(0) {
                    st.mem_write(ret_off, ProvVal::from_def(pc));
                }
            }
            st.push(ProvVal::from_def(pc));
        }
        0xff => {
            let beneficiary = st.pop();
            add_deps(deps, pc, &[&beneficiary]);
        }
        0xa0..=0xa4 => {
            let mut popped = Vec::new();
            for _ in 0..insn.opcode.inputs {
                popped.push(st.pop());
            }
            let refs: Vec<&ProvVal> = popped.iter().collect();
            add_deps(deps, pc, &refs);
        }
        0x58 => {
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            st.push(ProvVal {
                cval: ConstVal::Known(pc as u64),
                defs,
            });
        }
        0x5b | 0x00 | 0xf3 | 0xfd | 0xfe => {}
        _ => {
            let mut popped = Vec::new();
            for _ in 0..insn.opcode.inputs {
                popped.push(st.pop());
            }
            if !popped.is_empty() {
                let refs: Vec<&ProvVal> = popped.iter().collect();
                add_deps(deps, pc, &refs);
            }
            let mut defs = BTreeSet::new();
            defs.insert(pc);
            for _ in 0..insn.opcode.outputs {
                st.push(ProvVal {
                    cval: ConstVal::Unknown,
                    defs: defs.clone(),
                });
            }
        }
    }
}

fn fold_prov_binop(op: u8, a: ConstVal, b: ConstVal) -> ConstVal {
    match (a, b) {
        (ConstVal::Known(x), ConstVal::Known(y)) => ConstVal::Known(match op {
            0x01 => x.wrapping_add(y),
            0x02 => x.wrapping_mul(y),
            0x03 => x.wrapping_sub(y),
            0x04 if y != 0 => x / y,
            0x06 if y != 0 => x % y,
            0x10 if x < y => 1,
            0x10 => 0,
            0x11 if x > y => 1,
            0x11 => 0,
            0x14 if x == y => 1,
            0x14 => 0,
            0x16 => x & y,
            0x17 => x | y,
            0x18 => x ^ y,
            0x1b if x < 64 => y.wrapping_shl(x as u32),
            0x1c if x < 64 => y.wrapping_shr(x as u32),
            0x1d if x < 64 => {
                let shift = x as u32;
                ((y as i64) >> shift) as u64
            }
            _ => return ConstVal::Unknown,
        }),
        _ => ConstVal::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Post-dominators and control dependence (post-dominator tree edge walk)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct ControlDependence {
    /// Block start PC -> set of controlling branch block start PCs.
    controllers: BTreeMap<usize, BTreeSet<usize>>,
    /// Block start PC -> JUMPI instruction PC for branch blocks.
    branch_pc: BTreeMap<usize, usize>,
    reachable_blocks: usize,
}

fn compute_control_dependence(insns: &[Instruction], cfg: &ControlFlowGraph) -> ControlDependence {
    let mut controllers: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut branch_pc: BTreeMap<usize, usize> = BTreeMap::new();
    if insns.is_empty() || cfg.blocks.is_empty() {
        return ControlDependence {
            controllers,
            branch_pc,
            reachable_blocks: 0,
        };
    }

    let entry_pc = cfg.blocks.keys().next().copied().unwrap_or(0);
    let reachable_set = cfg.reachable_from(entry_pc, MAX_SLICE_BLOCKS);
    let reachable: Vec<usize> = reachable_set.iter().copied().collect();
    let n = reachable.len();
    if n == 0 || n > MAX_SLICE_BLOCKS {
        return ControlDependence {
            controllers,
            branch_pc,
            reachable_blocks: n,
        };
    }
    let index: BTreeMap<usize, usize> = reachable
        .iter()
        .enumerate()
        .map(|(i, &pc)| (pc, i))
        .collect();
    let exit = n;

    // Successor adjacency including virtual exit for terminal blocks.
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (i, &pc) in reachable.iter().enumerate() {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if block.insn_end <= block.insn_start || block.insn_end > insns.len() {
            succ[i].push(exit);
            continue;
        }
        let last = &insns[block.insn_end - 1];
        if last.opcode.byte == 0x57 {
            branch_pc.insert(pc, last.pc);
        }
        for edge in &block.edges {
            if let Some(&j) = index.get(&edge.target_pc)
                && !succ[i].contains(&j)
            {
                succ[i].push(j);
            }
        }
        if last.opcode.is_terminator && succ[i].is_empty() {
            succ[i].push(exit);
        }
        // Halting terminators (and blocks with no static edges) go to exit.
        if succ[i].is_empty() {
            succ[i].push(exit);
        }
    }

    // Iterative post-dominator sets. pdom[i] is a bitset over n+1 nodes.
    let words = (n + 2).div_ceil(64);
    let all_ones = |words: usize| -> Vec<u64> {
        let mut v = vec![u64::MAX; words];
        let last_bits = (n + 2) % 64;
        if last_bits != 0 {
            let mask = (1u64 << last_bits) - 1;
            if let Some(last) = v.last_mut() {
                *last = mask;
            }
        }
        v
    };
    let set_bit = |bits: &mut [u64], idx: usize| {
        bits[idx / 64] |= 1u64 << (idx % 64);
    };
    let has_bit =
        |bits: &[u64], idx: usize| -> bool { (bits[idx / 64] & (1u64 << (idx % 64))) != 0 };
    let intersection =
        |a: &[u64], b: &[u64]| -> Vec<u64> { a.iter().zip(b.iter()).map(|(x, y)| x & y).collect() };
    let mut pdom: Vec<Vec<u64>> = vec![all_ones(words); n + 1];
    pdom[exit] = vec![0u64; words];
    set_bit(&mut pdom[exit], exit);

    for _ in 0..MAX_POSTDOM_ITERS {
        let mut changed = false;
        for i in 0..n {
            if succ[i].is_empty() {
                continue;
            }
            let mut iter = pdom[succ[i][0]].clone();
            for &s in &succ[i][1..] {
                iter = intersection(&iter, &pdom[s]);
            }
            set_bit(&mut iter, i);
            if iter != pdom[i] {
                pdom[i] = iter;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Immediate post-dominator: strict post-dominator with the largest pdom set.
    let mut ipdom: Vec<Option<usize>> = vec![None; n + 1];
    for i in 0..n {
        let mut best: Option<(usize, usize)> = None;
        for p in 0..=n {
            if p == i || !has_bit(&pdom[i], p) {
                continue;
            }
            let size = pdom[p].iter().map(|w| w.count_ones() as usize).sum();
            if best.is_none_or(|(_, best_size)| size > best_size) {
                best = Some((p, size));
            }
        }
        ipdom[i] = best.map(|(p, _)| p);
        if i == 0 {
            let _ = &pdom[i];
        }
    }
    ipdom[exit] = None;

    // Control dependence: for each branch block A and successor B, if B does not
    // post-dominate A, walk up the post-dom tree from B to ipdom(A), marking A as a
    // controller of every block on the path.
    for a in 0..n {
        if succ[a].len() < 2 {
            continue;
        }
        let ip = ipdom[a].unwrap_or(exit);
        for &b in &succ[a] {
            // Skip a successor that post-dominates the branch: it is executed on
            // every path out of `a`, so no control dependence on `a` exists.
            if b == exit || has_bit(&pdom[a], b) {
                continue;
            }
            let mut cur = b;
            let mut steps = 0usize;
            while cur != ip && cur != exit && steps <= n {
                controllers
                    .entry(reachable[cur])
                    .or_default()
                    .insert(reachable[a]);
                let Some(parent) = ipdom[cur] else {
                    break;
                };
                if parent == cur {
                    break;
                }
                cur = parent;
                steps += 1;
            }
        }
    }

    // Also include JUMPI blocks that do not have two static successors? They are
    // unreachable or malformed; no control dependence to record.
    let _ = EdgeKind::Fallthrough;

    ControlDependence {
        controllers,
        branch_pc,
        reachable_blocks: n,
    }
}

// ---------------------------------------------------------------------------
// Backward program slicer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct SliceReport {
    sink_pc: usize,
    slice_pcs: Vec<usize>,
    total_insns: usize,
    ratio: f64,
    data_insns: usize,
    control_insns: usize,
    truncated: bool,
}

fn slice_for_sink(insns: &[Instruction], cfg: &ControlFlowGraph, sink_pc: usize) -> SliceReport {
    let total_insns = insns.len();
    if insns.is_empty() || !insns.iter().any(|i| i.pc == sink_pc) {
        return SliceReport {
            sink_pc,
            slice_pcs: Vec::new(),
            total_insns,
            ratio: 0.0,
            data_insns: 0,
            control_insns: 0,
            truncated: false,
        };
    }
    if total_insns > MAX_SLICE_INSNS || cfg.blocks.len() > MAX_SLICE_BLOCKS {
        return SliceReport {
            sink_pc,
            slice_pcs: vec![sink_pc],
            total_insns,
            ratio: 1.0 / (total_insns.max(1) as f64),
            data_insns: 1,
            control_insns: 0,
            truncated: true,
        };
    }

    // Map instruction PC -> containing block start PC.
    let mut insn_to_block: BTreeMap<usize, usize> = BTreeMap::new();
    for (&bpc, block) in &cfg.blocks {
        for insn in &insns[block.insn_start..block.insn_end] {
            insn_to_block.insert(insn.pc, bpc);
        }
    }

    let prov = analyze_provenance(insns, cfg);
    let cd = compute_control_dependence(insns, cfg);

    // 1) Pure data-dependence closure from the sink (stack + symbolic memory).
    let mut slice: BTreeSet<usize> = BTreeSet::new();
    let mut data_work = vec![sink_pc];
    while let Some(pc) = data_work.pop() {
        if !slice.insert(pc) {
            continue;
        }
        if let Some(ds) = prov.deps.get(&pc) {
            for &d in ds {
                data_work.push(d);
            }
        }
    }

    // 2) Control-dependence closure: retain controlling JUMPIs (e.g. onlyOwner)
    //    and the data dependencies of their conditions, transitively.
    let mut control_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut block_work: Vec<usize> = slice
        .iter()
        .filter_map(|pc| insn_to_block.get(pc).copied())
        .collect();
    let mut pending_ctrl_deps: Vec<usize> = Vec::new();
    let mut seen_cd_blocks: BTreeSet<usize> = BTreeSet::new();
    loop {
        while let Some(bpc) = block_work.pop() {
            if !seen_cd_blocks.insert(bpc) {
                continue;
            }
            if let Some(ctrls) = cd.controllers.get(&bpc) {
                for &ctrl_block in ctrls {
                    if let Some(&jumpi_pc) = cd.branch_pc.get(&ctrl_block)
                        && slice.insert(jumpi_pc)
                    {
                        control_pcs.insert(jumpi_pc);
                        pending_ctrl_deps.push(jumpi_pc);
                        if let Some(&b) = insn_to_block.get(&jumpi_pc) {
                            block_work.push(b);
                        }
                    }
                }
            }
        }
        while let Some(pc) = pending_ctrl_deps.pop() {
            if let Some(ds) = prov.deps.get(&pc) {
                for &d in ds {
                    if slice.insert(d) {
                        if let Some(&b) = insn_to_block.get(&d) {
                            block_work.push(b);
                        }
                        pending_ctrl_deps.push(d);
                    }
                }
            }
        }
        if block_work.is_empty() && pending_ctrl_deps.is_empty() {
            break;
        }
    }

    let data_insns = slice.len().saturating_sub(control_pcs.len());
    let control_insns = control_pcs.len();

    let slice_pcs: Vec<usize> = slice.into_iter().collect();
    let ratio = slice_pcs.len() as f64 / total_insns.max(1) as f64;
    SliceReport {
        sink_pc,
        slice_pcs,
        total_insns,
        ratio,
        data_insns,
        control_insns,
        truncated: false,
    }
}

// ---------------------------------------------------------------------------
// Minimal bytecode assembler for deterministic, self-contained fixtures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
    pcs: BTreeMap<String, usize>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn mark(&mut self, name: &str) -> usize {
        let pc = self.code.len();
        self.pcs.insert(name.to_string(), pc);
        pc
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push4(&mut self, v: u32) {
        self.code.push(0x63);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push20(&mut self, bytes: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&bytes);
    }

    fn push32(&mut self, bytes: [u8; 32]) {
        self.code.push(0x7f);
        self.code.extend_from_slice(&bytes);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unresolved assembler label: {label}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

struct Fixture {
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    bytecode: Vec<u8>,
    pcs: BTreeMap<String, usize>,
}

fn fixture(asm: Asm) -> Fixture {
    let pcs = asm.pcs.clone();
    let bytecode = asm.finish();
    let insns = disassemble(&bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    Fixture {
        insns,
        cfg,
        bytecode,
        pcs,
    }
}

fn eip1967_slot() -> [u8; 32] {
    let hex_slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
    let raw = hex_slot.as_bytes();
    let mut out = [0u8; 32];
    for (i, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn build_tainted_delegatecall() -> Fixture {
    let mut a = Asm::new();
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.op(0x5f); // PUSH0
    a.mark("calldataload");
    a.op(0x35); // CALLDATALOAD
    a.op(0x5f); // PUSH0
    a.mark("mstore");
    a.op(0x52); // MSTORE
    a.op(0x5f); // PUSH0
    a.mark("mload");
    a.op(0x51); // MLOAD
    a.push1(0xff);
    a.mark("delegatecall");
    a.op(0xf4);
    a.op(0x00);
    fixture(a)
}

fn build_eip1967_delegatecall() -> Fixture {
    let mut a = Asm::new();
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.push32(eip1967_slot());
    a.mark("sload");
    a.op(0x54);
    a.push1(0xff);
    a.mark("delegatecall");
    a.op(0xf4);
    a.op(0x00);
    fixture(a)
}

fn build_cross_memory_write() -> Fixture {
    let mut a = Asm::new();
    a.push1(1);
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.op(0x5f);
    a.mark("mstore");
    a.op(0x52);
    a.op(0x5f);
    a.mark("mload");
    a.op(0x51);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_tainted_selfdestruct() -> Fixture {
    let mut a = Asm::new();
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.mark("selfdestruct");
    a.op(0xff);
    a.op(0x00);
    fixture(a)
}

fn build_constant_selfdestruct() -> Fixture {
    let mut a = Asm::new();
    a.push20([0x11; 20]);
    a.mark("selfdestruct");
    a.op(0xff);
    a.op(0x00);
    fixture(a)
}

fn build_direct_calldata_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(1);
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_mapping_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(1);
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.op(0x5f);
    a.mark("mstore_key");
    a.op(0x52);
    a.push1(0x03);
    a.push1(0x20);
    a.mark("mstore_slot");
    a.op(0x52);
    a.push1(0x40);
    a.op(0x5f);
    a.mark("keccak");
    a.op(0x20);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_constant_slot_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x2a);
    a.push1(0x05);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_timestamp_keccak_mod_jumpi() -> Fixture {
    let mut a = Asm::new();
    a.op(0x42); // TIMESTAMP
    a.op(0x5f);
    a.mark("mstore");
    a.op(0x52);
    a.push1(0x20);
    a.op(0x5f);
    a.mark("keccak");
    a.op(0x20);
    a.push1(0x64);
    a.mark("mod");
    a.op(0x06);
    a.push_label("target");
    a.mark("jumpi");
    a.op(0x57);
    a.op(0x00);
    a.label("target");
    a.op(0x00);
    fixture(a)
}

fn build_prevrandao_mod_sstore() -> Fixture {
    let mut a = Asm::new();
    a.op(0x44); // PREVRANDAO
    a.push1(0x0a);
    a.mark("mod");
    a.op(0x06);
    a.push1(0x01);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_blockhash_mod_jumpi() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x01);
    a.mark("blockhash");
    a.op(0x40);
    a.push1(0x07);
    a.mark("mod");
    a.op(0x06);
    a.push_label("target");
    a.mark("jumpi");
    a.op(0x57);
    a.op(0x00);
    a.label("target");
    a.op(0x00);
    fixture(a)
}

fn build_deadline_check() -> Fixture {
    let mut a = Asm::new();
    a.op(0x42); // TIMESTAMP
    a.push1(0x64);
    a.mark("gt");
    a.op(0x11);
    a.mark("iszero");
    a.op(0x15);
    a.push_label("revert");
    a.mark("guard_jumpi");
    a.op(0x57);
    a.op(0x00);
    a.label("revert");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    fixture(a)
}

fn build_diamond_join() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x01);
    a.push_label("branch_a");
    a.mark("entry_jumpi");
    a.op(0x57);
    // Clean fallthrough branch.
    a.push1(0x00);
    a.push_label("join");
    a.mark("clean_jump");
    a.op(0x56);
    // Tainted branch.
    a.label("branch_a");
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.push_label("join");
    a.mark("tainted_jump");
    a.op(0x56);
    a.label("join");
    a.op(0x5f);
    a.mark("mstore");
    a.op(0x52);
    a.push1(0x01);
    a.op(0x5f);
    a.mark("mload");
    a.op(0x51);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_loop_fixpoint() -> Fixture {
    let mut a = Asm::new();
    a.push_label("header");
    a.mark("entry_jump");
    a.op(0x56);
    a.label("header");
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35);
    a.op(0x5f);
    a.mark("mstore");
    a.op(0x52);
    a.op(0x5f);
    a.mark("mload");
    a.op(0x51);
    a.push_label("header");
    a.mark("loop_jumpi");
    a.op(0x57);
    // Fallthrough after loop.
    a.push1(0x01);
    a.op(0x5f);
    a.mark("out_mload");
    a.op(0x51);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_call_sinks() -> Fixture {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35);
    a.op(0x5f);
    a.mark("mstore");
    a.op(0x52);
    a.push1(0x00); // retSize
    a.push1(0x00); // retOffset
    a.push1(0x20); // argsSize
    a.push1(0x00); // argsOffset
    a.mark("callvalue");
    a.op(0x34);
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35); // CALL target
    a.push1(0xff); // gas
    a.mark("call");
    a.op(0xf1);
    a.op(0x00);
    fixture(a)
}

fn build_create2_salt() -> Fixture {
    let mut a = Asm::new();
    a.op(0x5f);
    a.mark("calldataload");
    a.op(0x35); // salt
    a.push1(0x00); // size
    a.push1(0x00); // offset
    a.push1(0x00); // value
    a.mark("create2");
    a.op(0xf5);
    a.op(0x00);
    fixture(a)
}

fn build_const_slot_calldata_value_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x04);
    a.mark("calldataload_value");
    a.op(0x35); // value = CALLDATALOAD(4)
    a.push1(0x05); // constant storage slot
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_calldata_slot_const_value_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x2a); // constant value
    a.push1(0x04);
    a.mark("calldataload_slot");
    a.op(0x35); // slot = CALLDATALOAD(4)
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_mstore_overwrite_taint_kill() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x04);
    a.op(0x35); // tainted value
    a.push1(0x80);
    a.mark("tainted_mstore");
    a.op(0x52);
    a.push1(0x42); // clean constant
    a.push1(0x80);
    a.mark("clean_mstore");
    a.op(0x52);
    a.push1(0x80);
    a.mark("mload");
    a.op(0x51);
    a.push1(0x00);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_calldatacopy_mload_delegatecall() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x20); // size
    a.push1(0x00); // src
    a.push1(0x00); // dest
    a.mark("calldatacopy");
    a.op(0x37);
    a.push1(0x00); // retSize
    a.push1(0x00); // retOffset
    a.push1(0x00); // argsSize
    a.push1(0x00); // argsOffset
    a.push1(0x00);
    a.mark("mload");
    a.op(0x51);
    a.push1(0xff); // gas
    a.mark("delegatecall");
    a.op(0xf4);
    a.op(0x00);
    fixture(a)
}

fn build_returndatacopy_mload_sstore() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x20); // size
    a.push1(0x00); // src
    a.push1(0x00); // dest
    a.mark("returndatacopy");
    a.op(0x3e);
    a.push1(0x00);
    a.mark("mload");
    a.op(0x51);
    a.push1(0x01); // constant slot
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_mcopy_taint_provenance() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x04);
    a.mark("calldataload");
    a.op(0x35);
    a.push1(0x00);
    a.mark("source_mstore");
    a.op(0x52);
    a.push1(0x20); // size
    a.push1(0x00); // src
    a.push1(0x20); // dest
    a.mark("mcopy");
    a.op(0x5e);
    a.push1(0x20);
    a.mark("dest_mload");
    a.op(0x51);
    a.push1(0x00);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_symbolic_mstore_conservative() -> Fixture {
    let mut a = Asm::new();
    a.push1(0x04);
    a.mark("calldataload_value");
    a.op(0x35);
    a.push1(0x00);
    a.mark("calldataload_offset");
    a.op(0x35);
    a.mark("symbolic_mstore");
    a.op(0x52);
    a.push1(0x80);
    a.mark("known_mload");
    a.op(0x51);
    a.push1(0x00);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_nested_guards_slice() -> Fixture {
    let mut a = Asm::new();
    a.mark("outer_caller");
    a.op(0x33); // CALLER
    a.push20([0xaa; 20]);
    a.mark("outer_eq");
    a.op(0x14);
    a.mark("outer_iszero");
    a.op(0x15);
    a.push_label("revert_outer");
    a.mark("outer_jumpi");
    a.op(0x57);

    // Second, inner guard block.
    a.push1(0x00);
    a.mark("inner_sload");
    a.op(0x54);
    a.push1(0x01);
    a.mark("inner_eq");
    a.op(0x14);
    a.mark("inner_iszero");
    a.op(0x15);
    a.push_label("revert_inner");
    a.mark("inner_jumpi");
    a.op(0x57);

    // Guarded sink body: SSTORE(const slot, calldata value).
    a.push1(0x04);
    a.mark("data_calldataload");
    a.op(0x35);
    a.push1(0x00);
    a.mark("sink_sstore");
    a.op(0x55);
    a.op(0x00);

    a.label("revert_outer");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);

    a.label("revert_inner");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);

    a.mark("dead_block");
    a.label("dead_block");
    a.push1(0x01);
    a.push1(0x02);
    a.op(0x01);
    a.op(0x50);
    a.op(0x00);
    fixture(a)
}

fn build_timestamp_mod_sstore() -> Fixture {
    let mut a = Asm::new();
    a.op(0x42); // TIMESTAMP
    a.push1(0x0a);
    a.mark("mod");
    a.op(0x06);
    a.push1(0x01);
    a.mark("sstore");
    a.op(0x55);
    a.op(0x00);
    fixture(a)
}

fn build_multi_function() -> Fixture {
    let mut a = Asm::new();
    // Dispatcher: selector = calldataload(0) >> 0xe0
    a.op(0x5f);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c); // SHR
    a.op(0x80); // DUP1
    a.push4(0x1111_1111);
    a.op(0x14); // EQ
    a.push_label("func_a");
    a.mark("dispatcher_a_jumpi");
    a.op(0x57);
    a.op(0x80);
    a.push4(0x2222_2222);
    a.op(0x14);
    a.push_label("func_b");
    a.mark("dispatcher_b_jumpi");
    a.op(0x57);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);

    // Function A: onlyOwner guard then vulnerable SSTORE fed by calldata via memory.
    a.label("func_a");
    a.mark("guard_caller");
    a.op(0x33); // CALLER
    a.push20([0xaa; 20]);
    a.mark("guard_eq");
    a.op(0x14); // EQ
    a.mark("guard_iszero");
    a.op(0x15); // ISZERO
    a.push_label("revert_path");
    a.mark("guard_jumpi");
    a.op(0x57);
    a.push1(0x01);
    a.op(0x5f);
    a.mark("data_calldataload");
    a.op(0x35);
    a.op(0x5f);
    a.mark("data_mstore");
    a.op(0x52);
    a.op(0x5f);
    a.mark("data_mload");
    a.op(0x51);
    a.mark("sink_sstore");
    a.op(0x55);
    a.op(0x00);

    // Function B: unrelated body with unique PCs.
    a.label("func_b");
    a.mark("unrelated_body");
    a.push1(0x2a);
    a.push1(0x09);
    a.op(0x55);
    a.push1(0x01);
    a.push1(0x02);
    a.op(0x01);
    a.op(0x50);
    a.push1(0x03);
    a.push1(0x04);
    a.op(0x02);
    a.op(0x50);
    a.push1(0x05);
    a.push1(0x06);
    a.op(0x18);
    a.op(0x50);
    a.push1(0x07);
    a.op(0x50);
    a.op(0x00);

    // Revert target for the owner guard, then unreachable dead code.
    a.label("revert_path");
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.mark("dead_code");
    a.label("dead_jumpdest");
    a.push1(0x01);
    a.push1(0x02);
    a.op(0x01);
    a.op(0x50);
    a.op(0x00);
    fixture(a)
}

fn adversarial_24k_bytecode() -> Vec<u8> {
    // 12-byte repeating pattern * 2048 = 24576 bytes (24 KiB). It contains
    // JUMPDEST, stack underflow, calldata loads, memory writes, storage writes,
    // and a backward JUMPI edge to PC 0.
    const PATTERN: [u8; 12] = [
        0x5b, 0x5f, 0x35, 0x5f, 0x52, 0x5f, 0x51, 0x5f, 0x55, 0x60, 0x00, 0x57,
    ];
    let mut code = Vec::with_capacity(24 * 1024);
    for _ in 0..(24 * 1024 / PATTERN.len()) {
        code.extend_from_slice(&PATTERN);
    }
    code
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn tainted_delegatecall_through_memory_is_flagged() {
    let f = build_tainted_delegatecall();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["delegatecall"];
    assert!(analysis.has_finding(FindingKind::TaintedDelegatecallTarget, pc));
    let flow = analysis
        .flow_at(pc, SinkKind::DelegatecallTarget)
        .expect("delegatecall target sink recorded");
    assert!(flow.taint.contains(Taint::CALLDATA));
    assert!(flow.unhashed.contains(Taint::CALLDATA));
    assert_eq!(analysis.findings.len(), 1);
    assert!(analysis.converged);
}

#[test]
fn constant_eip1967_delegatecall_is_safe() {
    let f = build_eip1967_delegatecall();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["delegatecall"];
    let flow = analysis
        .flow_at(pc, SinkKind::DelegatecallTarget)
        .expect("delegatecall target sink recorded");
    assert!(flow.taint.contains(Taint::STORAGE));
    assert!(!flow.taint.contains(Taint::CALLDATA));
    assert!(!analysis.has_finding(FindingKind::TaintedDelegatecallTarget, pc));
    assert!(analysis.findings.is_empty());
}

#[test]
fn cross_memory_mstore_mload_propagates_taint() {
    let f = build_cross_memory_write();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let flow = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    assert!(flow.taint.contains(Taint::CALLDATA));
    assert!(flow.unhashed.contains(Taint::CALLDATA));
    assert!(analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
}

#[test]
fn tainted_selfdestruct_from_calldata_is_flagged() {
    let f = build_tainted_selfdestruct();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["selfdestruct"];
    assert!(analysis.has_finding(FindingKind::TaintedSelfdestruct, pc));
    let flow = analysis
        .flow_at(pc, SinkKind::SelfdestructBeneficiary)
        .expect("selfdestruct beneficiary sink recorded");
    assert!(flow.taint.contains(Taint::CALLDATA));
}

#[test]
fn constant_beneficiary_selfdestruct_is_safe() {
    let f = build_constant_selfdestruct();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["selfdestruct"];
    let flow = analysis
        .flow_at(pc, SinkKind::SelfdestructBeneficiary)
        .expect("selfdestruct beneficiary sink recorded");
    assert!(flow.taint.is_empty());
    assert!(analysis.findings.is_empty());
}

#[test]
fn direct_calldata_sstore_slot_is_arbitrary_write() {
    let f = build_direct_calldata_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    assert!(analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    assert!(slot.unhashed.contains(Taint::CALLDATA));
    assert!(!slot.unhashed.is_empty());
}

#[test]
fn keccak256_mapping_slot_is_sanitized() {
    let f = build_mapping_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    assert!(slot.taint.contains(Taint::CALLDATA));
    assert!(slot.unhashed.is_empty());
    assert!(!analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
    assert!(analysis.findings.is_empty());
}

#[test]
fn constant_slot_sstore_is_safe() {
    let f = build_constant_slot_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(slot.taint.is_empty());
    assert!(value.taint.is_empty());
    assert!(analysis.findings.is_empty());
}

#[test]
fn timestamp_keccak_mod_branch_is_weak_randomness() {
    let f = build_timestamp_keccak_mod_jumpi();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["jumpi"];
    assert!(analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));
    let cond = analysis
        .flow_at(pc, SinkKind::BranchCondition)
        .expect("branch condition sink recorded");
    assert!(cond.taint.contains(Taint::BLOCK_ENV));
    assert!(cond.random_mix.contains(Taint::BLOCK_ENV));
}

#[test]
fn prevrandao_mod_sstore_is_weak_randomness() {
    let f = build_prevrandao_mod_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    assert!(analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(value.random_mix.contains(Taint::BLOCK_ENV));
}

#[test]
fn blockhash_mod_branch_is_weak_randomness() {
    let f = build_blockhash_mod_jumpi();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["jumpi"];
    assert!(analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));
    let cond = analysis
        .flow_at(pc, SinkKind::BranchCondition)
        .expect("branch condition sink recorded");
    assert!(cond.random_mix.contains(Taint::BLOCK_ENV));
}

#[test]
fn timestamp_deadline_check_is_not_weak_randomness() {
    let f = build_deadline_check();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["guard_jumpi"];
    let cond = analysis
        .flow_at(pc, SinkKind::BranchCondition)
        .expect("branch condition sink recorded");
    assert!(cond.taint.contains(Taint::BLOCK_ENV));
    assert!(!cond.random_mix.contains(Taint::BLOCK_ENV));
    assert!(!analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));
    assert!(analysis.findings.is_empty());
}

#[test]
fn diamond_join_preserves_taint_from_one_branch() {
    let f = build_diamond_join();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    assert!(slot.taint.contains(Taint::CALLDATA));
    assert!(slot.unhashed.contains(Taint::CALLDATA));
    assert!(analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
}

#[test]
fn loop_taint_fixpoint_converges() {
    let f = build_loop_fixpoint();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    assert!(analysis.converged);
    assert!(analysis.iterations <= 16);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    assert!(slot.taint.contains(Taint::CALLDATA));
    assert!(analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
    let branch = analysis
        .flow_at(f.pcs["loop_jumpi"], SinkKind::BranchCondition)
        .expect("loop branch condition recorded");
    assert!(branch.taint.contains(Taint::CALLDATA));
}

#[test]
fn call_sinks_track_target_value_and_payload() {
    let f = build_call_sinks();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["call"];
    let target = analysis
        .flow_at(pc, SinkKind::CallTarget)
        .expect("call target sink");
    let value = analysis
        .flow_at(pc, SinkKind::CallValue)
        .expect("call value sink");
    let payload = analysis
        .flow_at(pc, SinkKind::CallPayload)
        .expect("call payload sink");
    assert!(target.taint.contains(Taint::CALLDATA));
    assert!(value.taint.contains(Taint::CALLVALUE));
    assert!(payload.taint.contains(Taint::CALLDATA));
}

#[test]
fn create2_salt_sink_is_tracked() {
    let f = build_create2_salt();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["create2"];
    let salt = analysis
        .flow_at(pc, SinkKind::Create2Salt)
        .expect("create2 salt sink");
    assert!(salt.taint.contains(Taint::CALLDATA));
}

#[test]
fn backward_slice_retains_data_dependencies_and_owner_guard() {
    let f = build_multi_function();
    let sink_pc = f.pcs["sink_sstore"];
    let report = slice_for_sink(&f.insns, &f.cfg, sink_pc);
    assert!(!report.truncated);
    assert_eq!(report.sink_pc, sink_pc);
    let slice: BTreeSet<usize> = report.slice_pcs.iter().copied().collect();
    assert!(slice.contains(&sink_pc));
    assert!(slice.contains(&f.pcs["data_calldataload"]));
    assert!(slice.contains(&f.pcs["data_mstore"]));
    assert!(slice.contains(&f.pcs["data_mload"]));
    // Controlling onlyOwner JUMPI and its guard data dependencies.
    assert!(slice.contains(&f.pcs["guard_jumpi"]));
    assert!(slice.contains(&f.pcs["guard_caller"]));
    assert!(slice.contains(&f.pcs["guard_eq"]));
    assert!(slice.contains(&f.pcs["guard_iszero"]));
    assert!(report.control_insns >= 1);
    assert!(report.data_insns >= 5);
}

#[test]
fn backward_slice_excludes_unrelated_functions_and_dead_code() {
    let f = build_multi_function();
    let sink_pc = f.pcs["sink_sstore"];
    let report = slice_for_sink(&f.insns, &f.cfg, sink_pc);
    let slice: BTreeSet<usize> = report.slice_pcs.iter().copied().collect();
    assert!(!slice.contains(&f.pcs["unrelated_body"]));
    assert!(!slice.contains(&f.pcs["dead_code"]));
    assert!(!slice.contains(&f.pcs["dispatcher_b_jumpi"]));
    // The dispatcher check that routes to function A is a transitive guard.
    assert!(slice.contains(&f.pcs["dispatcher_a_jumpi"]));
    // Slice is sorted and contains no duplicates.
    let sorted: Vec<usize> = slice.iter().copied().collect();
    assert_eq!(report.slice_pcs, sorted);
    assert!(report.ratio > 0.0 && report.ratio < 0.75);
    assert!(
        (report.ratio - report.slice_pcs.len() as f64 / report.total_insns as f64).abs() < 1e-12
    );
}

#[test]
fn empty_bytecode_is_handled_without_panics() {
    let insns = disassemble(&[]);
    let cfg = ControlFlowGraph::build(&insns);
    let analysis = analyze_taint(&insns, &cfg);
    assert!(analysis.findings.is_empty());
    assert_eq!(analysis.iterations, 0);
    assert!(analysis.converged);
    let report = slice_for_sink(&insns, &cfg, 0);
    assert!(report.slice_pcs.is_empty());
    assert_eq!(report.total_insns, 0);
    assert_eq!(report.ratio, 0.0);
    let cd = compute_control_dependence(&insns, &cfg);
    assert_eq!(cd.reachable_blocks, 0);
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
    let code = adversarial_24k_bytecode();
    assert_eq!(code.len(), 24 * 1024);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert!(cfg.blocks.len() > MAX_SLICE_BLOCKS);
    let analysis = analyze_taint(&insns, &cfg);
    assert!(analysis.iterations <= MAX_TAINT_ITERS);
    assert!(analysis.converged);
    // The repeating pattern always stores a tainted value at constant slot 0,
    // and never derives the slot from calldata.
    assert!(
        !analysis
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ArbitraryStorageWrite)
    );
    // Slicing degrades gracefully to a bounded fallback on large CFGs.
    let report = slice_for_sink(&insns, &cfg, 8);
    assert!(report.truncated);
    assert_eq!(report.slice_pcs, vec![8]);
}

#[test]
fn analysis_and_slicing_are_deterministic() {
    let f = build_multi_function();
    let a1 = analyze_taint(&f.insns, &f.cfg);
    let a2 = analyze_taint(&f.insns, &f.cfg);
    assert_eq!(a1, a2);
    let s1 = slice_for_sink(&f.insns, &f.cfg, f.pcs["sink_sstore"]);
    let s2 = slice_for_sink(&f.insns, &f.cfg, f.pcs["sink_sstore"]);
    assert_eq!(s1, s2);

    let code = adversarial_24k_bytecode();
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let a3 = analyze_taint(&insns, &cfg);
    let a4 = analyze_taint(&insns, &cfg);
    assert_eq!(a3, a4);
    let _ = f.bytecode.len();
}

#[test]
fn constant_slot_with_calldata_value_is_not_arbitrary_write() {
    let f = build_const_slot_calldata_value_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(slot.taint.is_empty());
    assert!(slot.unhashed.is_empty());
    assert!(value.taint.contains(Taint::CALLDATA));
    assert!(value.unhashed.contains(Taint::CALLDATA));
    assert!(!analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
    assert!(analysis.findings.is_empty());
}

#[test]
fn calldata_slot_with_constant_value_is_arbitrary_write() {
    let f = build_calldata_slot_const_value_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let slot = analysis
        .flow_at(pc, SinkKind::SstoreSlot)
        .expect("sstore slot sink recorded");
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(slot.taint.contains(Taint::CALLDATA));
    assert!(slot.unhashed.contains(Taint::CALLDATA));
    assert!(value.taint.is_empty());
    assert!(analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
}

#[test]
fn mstore_clean_overwrite_kills_prior_taint() {
    let f = build_mstore_overwrite_taint_kill();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(value.taint.is_empty());
    assert!(analysis.findings.is_empty());
}

#[test]
fn calldatacopy_mload_delegatecall_is_tainted() {
    let f = build_calldatacopy_mload_delegatecall();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["delegatecall"];
    let target = analysis
        .flow_at(pc, SinkKind::DelegatecallTarget)
        .expect("delegatecall target sink recorded");
    assert!(target.taint.contains(Taint::CALLDATA));
    assert!(analysis.has_finding(FindingKind::TaintedDelegatecallTarget, pc));
}

#[test]
fn returndatacopy_propagates_return_data_taint() {
    let f = build_returndatacopy_mload_sstore();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(value.taint.contains(Taint::RETURN_DATA));
    assert!(!value.taint.contains(Taint::CALLDATA));
    assert!(!analysis.has_finding(FindingKind::ArbitraryStorageWrite, pc));
}

#[test]
fn mcopy_propagates_taint_and_backward_slice() {
    let f = build_mcopy_taint_provenance();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(value.taint.contains(Taint::CALLDATA));
    assert!(analysis.findings.is_empty());

    let report = slice_for_sink(&f.insns, &f.cfg, pc);
    let slice: BTreeSet<usize> = report.slice_pcs.iter().copied().collect();
    assert!(slice.contains(&f.pcs["mcopy"]));
    assert!(slice.contains(&f.pcs["dest_mload"]));
    assert!(slice.contains(&f.pcs["source_mstore"]));
    assert!(slice.contains(&f.pcs["calldataload"]));
}

#[test]
fn symbolic_mstore_taint_is_not_dropped() {
    let f = build_symbolic_mstore_conservative();
    let analysis = analyze_taint(&f.insns, &f.cfg);
    let pc = f.pcs["sstore"];
    let value = analysis
        .flow_at(pc, SinkKind::SstoreValue)
        .expect("sstore value sink recorded");
    assert!(value.taint.contains(Taint::CALLDATA));
}

#[test]
fn nested_guard_backward_slice_retains_both_guards() {
    let f = build_nested_guards_slice();
    let sink_pc = f.pcs["sink_sstore"];
    let report = slice_for_sink(&f.insns, &f.cfg, sink_pc);
    assert!(!report.truncated);
    let slice: BTreeSet<usize> = report.slice_pcs.iter().copied().collect();
    // Inner guard and its dependencies.
    assert!(slice.contains(&f.pcs["inner_jumpi"]));
    assert!(slice.contains(&f.pcs["inner_sload"]));
    assert!(slice.contains(&f.pcs["inner_eq"]));
    assert!(slice.contains(&f.pcs["inner_iszero"]));
    // Outer transitive guard and its dependencies.
    assert!(slice.contains(&f.pcs["outer_jumpi"]));
    assert!(slice.contains(&f.pcs["outer_caller"]));
    assert!(slice.contains(&f.pcs["outer_eq"]));
    assert!(slice.contains(&f.pcs["outer_iszero"]));
    // Data path to the sink.
    assert!(slice.contains(&f.pcs["data_calldataload"]));
    // Unreachable dead code is stripped.
    assert!(!slice.contains(&f.pcs["dead_block"]));
    assert!(report.control_insns >= 2);
}

#[test]
fn prevrandao_weak_randomness_vs_timestamp_deadline_safe() {
    let prevrandao = build_prevrandao_mod_sstore();
    let analysis = analyze_taint(&prevrandao.insns, &prevrandao.cfg);
    let pc = prevrandao.pcs["sstore"];
    assert!(analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));

    let timestamp_mod = build_timestamp_mod_sstore();
    let analysis = analyze_taint(&timestamp_mod.insns, &timestamp_mod.cfg);
    let pc = timestamp_mod.pcs["sstore"];
    assert!(analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));

    let deadline = build_deadline_check();
    let analysis = analyze_taint(&deadline.insns, &deadline.cfg);
    let pc = deadline.pcs["guard_jumpi"];
    let cond = analysis
        .flow_at(pc, SinkKind::BranchCondition)
        .expect("branch condition sink recorded");
    assert!(cond.taint.contains(Taint::BLOCK_ENV));
    assert!(!cond.random_mix.contains(Taint::BLOCK_ENV));
    assert!(!analysis.has_finding(FindingKind::WeakOnchainRandomness, pc));
    assert!(analysis.findings.is_empty());
}
